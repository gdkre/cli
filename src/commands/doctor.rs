//! `gdk doctor [--json] [--fix]` — agent-friendly environment diagnostics with
//! exact runnable `remediation` commands.

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use gdk_install::settings::{load_settings_map, resolve_settings_file};
use gdk_install::{
    current_target_id_lossy, list_installed_engines, read_active_version,
    repair_velopack_active_pointers, set_active_engine,
};

use crate::RuntimeContext;
use crate::commands::uninstall::sync_cli_install_state;
use crate::commands::{auth, desktop, engine, plugins};
use crate::output::CliError;
use crate::schema::{DoctorCheck, DoctorPayload};

pub fn dispatch(ctx: &RuntimeContext, fix: bool) -> Result<(), CliError> {
    let mut checks = Vec::new();
    let mut fixes_applied = Vec::new();

    // 1. CLI metadata check.
    checks.push(DoctorCheck {
        id: "cli".to_string(),
        status: "ok".to_string(),
        summary: format!(
            "gdk-cli v{} (ABI {}, target {})",
            env!("CARGO_PKG_VERSION"),
            gdk_api::ffi::ABI_VERSION,
            current_target_id_lossy()
        ),
        remediation: None,
    });

    // 2. Data directory layout check (auto-fixable with `--fix`).
    let required_dirs = [
        ctx.layout.engines_dir(),
        ctx.layout.desktops_dir(),
        ctx.layout.plugins_dir(),
        ctx.layout.config_dir(),
        ctx.layout.logs_dir(),
    ];
    let missing_dirs: Vec<String> = required_dirs
        .iter()
        .filter(|d| !d.is_dir())
        .map(|d| d.display().to_string())
        .collect();
    if missing_dirs.is_empty() {
        checks.push(DoctorCheck {
            id: "data_dir".to_string(),
            status: "ok".to_string(),
            summary: format!("data layout ready at {}", ctx.layout.root().display()),
            remediation: None,
        });
    } else if fix {
        ctx.layout
            .ensure_base_dirs()
            .map_err(CliError::runtime_failure)?;
        fixes_applied.push(format!(
            "created canonical data directories under {}",
            ctx.layout.root().display()
        ));
        checks.push(DoctorCheck {
            id: "data_dir".to_string(),
            status: "ok".to_string(),
            summary: format!(
                "initialized canonical data layout at {}",
                ctx.layout.root().display()
            ),
            remediation: None,
        });
    } else {
        checks.push(DoctorCheck {
            id: "data_dir".to_string(),
            status: "warn".to_string(),
            summary: format!(
                "{} canonical subdirectory(ies) not yet initialized under {}",
                missing_dirs.len(),
                ctx.layout.root().display()
            ),
            remediation: Some("gdk doctor --fix".to_string()),
        });
    }

    // 3. Authentication & license check.
    let auth_status = auth::detect_auth_status(ctx);
    if auth_status.authenticated {
        checks.push(DoctorCheck {
            id: "auth".to_string(),
            status: "ok".to_string(),
            summary: format!(
                "authenticated via {} (origin {})",
                auth_status.source.as_deref().unwrap_or("credentials"),
                auth_status.origin
            ),
            remediation: None,
        });
    } else {
        checks.push(DoctorCheck {
            id: "auth".to_string(),
            status: "error".to_string(),
            summary: "no active GDK credentials or license file found".to_string(),
            remediation: Some("gdk auth login".to_string()),
        });
    }

    // 4. Active gdk-engine check (auto-repairs dangling active.json with `--fix`).
    if fix
        && ctx.velopack.is_none()
        && let Ok(repaired) = repair_velopack_active_pointers(&ctx.layout)
    {
        if repaired.engine_repaired {
            fixes_applied.push("repaired dangling velopack engine pointer".to_string());
        }
        if repaired.desktop_repaired {
            fixes_applied.push("repaired dangling velopack desktop pointer".to_string());
        }
    }
    let mut active_engine = engine::resolve_active_engine(ctx);
    if active_engine.is_none() && fix {
        let engines_dir = ctx.layout.engines_dir();
        let installed = list_installed_engines(&engines_dir, None);
        if let Some(first) = installed.first()
            && set_active_engine(&engines_dir, &first.version).is_ok()
        {
            fixes_applied.push(format!(
                "repaired active engine pointer to v{}",
                first.version
            ));
            active_engine = engine::resolve_active_engine(ctx);
        }
    }
    if let Some(eng) = &active_engine {
        checks.push(DoctorCheck {
            id: "engine".to_string(),
            status: "ok".to_string(),
            summary: format!(
                "gdk-engine v{} [{}] at {} (ABI {})",
                eng.version,
                eng.source,
                eng.path,
                gdk_api::ffi::ABI_VERSION
            ),
            remediation: None,
        });
    } else {
        let dangling = read_active_version(&ctx.layout.engines_dir());
        let summary = match dangling {
            Some(ver) => format!("active engine v{ver} is missing its backend library"),
            None => "no gdk-engine installation found".to_string(),
        };
        checks.push(DoctorCheck {
            id: "engine".to_string(),
            status: "error".to_string(),
            summary,
            remediation: Some("gdk engine install latest".to_string()),
        });
    }

    // 5. Active gdk-desktop check.
    if let Some(desk) = desktop::resolve_active_desktop(ctx) {
        checks.push(DoctorCheck {
            id: "desktop".to_string(),
            status: "ok".to_string(),
            summary: format!(
                "gdk-desktop v{} [{}] at {}",
                desk.version, desk.source, desk.path
            ),
            remediation: None,
        });
    } else {
        checks.push(DoctorCheck {
            id: "desktop".to_string(),
            status: "warn".to_string(),
            summary: "no gdk-desktop installation detected".to_string(),
            remediation: Some("gdk desktop install latest".to_string()),
        });
    }

    // 6. Installed plugins & manifest validation.
    let installed_plugins = plugins::scan_installed_plugins(ctx);
    let mut invalid_plugins = Vec::new();
    for p in &installed_plugins {
        if let Ok(res) = plugins::verify_plugin_dir(Path::new(&p.path), false)
            && !res.valid
        {
            invalid_plugins.push((p.id.clone(), p.path.clone()));
        }
    }
    if invalid_plugins.is_empty() {
        checks.push(DoctorCheck {
            id: "plugins".to_string(),
            status: "ok".to_string(),
            summary: format!(
                "{} installed plugin(s); all manifests valid",
                installed_plugins.len()
            ),
            remediation: None,
        });
    } else {
        let first_path = &invalid_plugins[0].1;
        let ids: Vec<&str> = invalid_plugins.iter().map(|(id, _)| id.as_str()).collect();
        checks.push(DoctorCheck {
            id: "plugins".to_string(),
            status: "warn".to_string(),
            summary: format!("invalid plugin manifest(s): {}", ids.join(", ")),
            remediation: Some(format!("gdk plugins verify \"{first_path}\"")),
        });
    }

    // 7. Scripting runtime check (Python on PATH + built-in Rhai).
    let python_ver = detect_python_version();
    match python_ver {
        Some(ver) => checks.push(DoctorCheck {
            id: "scripting".to_string(),
            status: "ok".to_string(),
            summary: format!("Rhai built-in; {ver} available on PATH"),
            remediation: None,
        }),
        None => checks.push(DoctorCheck {
            id: "scripting".to_string(),
            status: "warn".to_string(),
            summary: "Rhai built-in; Python 3 not found on PATH".to_string(),
            remediation: Some(
                "Install Python 3 and ensure `python` / `python3` is on PATH".to_string(),
            ),
        }),
    }

    // 8. MCP HTTP endpoint reachability check.
    let (mcp_host, mcp_port) = resolve_mcp_host_port(ctx);
    let endpoint = format!("http://{mcp_host}:{mcp_port}/mcp");
    if probe_tcp(&mcp_host, mcp_port, Duration::from_millis(250)) {
        checks.push(DoctorCheck {
            id: "mcp".to_string(),
            status: "ok".to_string(),
            summary: format!("GDK MCP server reachable at {endpoint}"),
            remediation: None,
        });
    } else {
        checks.push(DoctorCheck {
            id: "mcp".to_string(),
            status: "warn".to_string(),
            summary: format!("GDK MCP server is not listening at {endpoint}"),
            remediation: Some("gdk mcp serve".to_string()),
        });
    }

    if fix {
        sync_cli_install_state(ctx);
    }

    let healthy = checks.iter().all(|c| c.status != "error");
    let payload = DoctorPayload {
        healthy,
        fixes_applied,
        checks,
    };

    if ctx.output.json {
        return ctx.output.emit_json("doctor", &payload);
    }

    let mut lines = vec![format!(
        "GDK Doctor: {}",
        if payload.healthy {
            "healthy"
        } else {
            "issues detected"
        }
    )];
    for check in &payload.checks {
        let badge = match check.status.as_str() {
            "ok" => "OK  ",
            "warn" => "WARN",
            _ => "FAIL",
        };
        lines.push(format!("  [{badge}] {:<10} {}", check.id, check.summary));
        if let Some(fix_cmd) = &check.remediation {
            lines.push(format!("         fix: {fix_cmd}"));
        }
    }
    ctx.output.emit_text(&lines.join("\n"))
}

pub fn resolve_mcp_host_port(ctx: &RuntimeContext) -> (String, u16) {
    let settings_path = resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
    let map = load_settings_map(&settings_path).unwrap_or_default();
    let host = map
        .get("mcp.host")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(gdk_api::mcp::DEFAULT_MCP_HOST)
        .to_string();
    let port = map
        .get("mcp.port")
        .and_then(|v| v.as_u64())
        .and_then(|n| u16::try_from(n).ok())
        .unwrap_or(gdk_api::mcp::DEFAULT_MCP_PORT);
    (host, port)
}

fn probe_tcp(host: &str, port: u16, timeout: Duration) -> bool {
    let Ok(addrs) = (host, port).to_socket_addrs() else {
        return false;
    };
    for addr in addrs.collect::<Vec<SocketAddr>>() {
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            return true;
        }
    }
    false
}

fn detect_python_version() -> Option<String> {
    for bin in ["python3", "python"] {
        if let Ok(out) = Command::new(bin).arg("--version").output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
            let err = String::from_utf8_lossy(&out.stderr);
            let err_trimmed = err.trim();
            if !err_trimmed.is_empty() {
                return Some(err_trimmed.to_string());
            }
        }
    }
    None
}
