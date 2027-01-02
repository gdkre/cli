//! `gdk doctor [--json] [--fix]` — agent-friendly environment diagnostics with
//! exact runnable `remediation` commands.

use std::collections::HashSet;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use gdk_install::settings::{load_settings_map, resolve_settings_file};
use gdk_install::{
    check_version_compatibility, clear_active_version, current_target_id_lossy,
    desktop_binary_filename, list_installed_desktops, list_installed_engines,
    measure_data_dir_usage, read_active_version, repair_velopack_active_pointers,
    set_active_desktop, set_active_engine, sweep_orphaned_artifacts, version_train,
    write_active_version,
};

use crate::RuntimeContext;
use crate::commands::current_cli_commit;
use crate::commands::uninstall::sync_cli_install_state;
use crate::commands::{auth, desktop, engine, plugins};
use crate::output::CliError;
use crate::schema::{DirDiskUsageItem, DoctorCheck, DoctorPayload};
use crate::style;

pub fn dispatch(ctx: &RuntimeContext, fix: bool) -> Result<(), CliError> {
    let mut checks = Vec::new();
    let mut fixes_applied = Vec::new();

    // 1. CLI metadata check.
    let cli_commit_suffix = current_cli_commit()
        .map(|c| format!(" [{c}]"))
        .unwrap_or_default();
    checks.push(DoctorCheck {
        id: "cli".to_string(),
        status: "ok".to_string(),
        summary: format!(
            "gdk-cli v{}{cli_commit_suffix} (ABI {}, target {})",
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
        if let Some(first) = installed.first() {
            if set_active_engine(&engines_dir, &first.version).is_ok() {
                fixes_applied.push(format!(
                    "repaired active engine pointer to v{}",
                    first.version
                ));
                active_engine = engine::resolve_active_engine(ctx);
            }
        } else if read_active_version(&engines_dir).is_some()
            && clear_active_version(&engines_dir).is_ok()
        {
            fixes_applied.push("cleared dangling engines/active.json".to_string());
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
        let (summary, remediation) = if let Some(override_path) = &ctx.engine_path_override {
            (
                format!(
                    "explicit --engine-path does not exist or has no backend library: {}",
                    override_path.display()
                ),
                Some("Pass a valid library file or directory to `--engine-path` / `GDK_ENGINE_PATH`.".to_string()),
            )
        } else {
            let summary = match dangling {
                Some(ver) => format!("active engine v{ver} is missing its backend library"),
                None => "no gdk-engine installation found".to_string(),
            };
            (summary, Some("gdk engine install latest".to_string()))
        };
        checks.push(DoctorCheck {
            id: "engine".to_string(),
            status: "error".to_string(),
            summary,
            remediation,
        });
    }

    // 5. Active gdk-desktop check (auto-repairs dangling or legacy "velopack" desktops/active.json with `--fix`).
    if fix {
        let desktops_dir = ctx.layout.desktops_dir();
        if read_active_version(&desktops_dir)
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("velopack"))
            && let Some(vp) = &ctx.velopack
            && !vp.version.eq_ignore_ascii_case("velopack")
            && write_active_version(&desktops_dir, &vp.version).is_ok()
        {
            fixes_applied.push(format!(
                "updated legacy desktops/active.json pointer to v{}",
                vp.version
            ));
        }
    }
    let mut active_desktop = desktop::resolve_active_desktop(ctx);
    if active_desktop.is_none() && fix {
        let desktops_dir = ctx.layout.desktops_dir();
        let installed = list_installed_desktops(&desktops_dir, None);
        if let Some(first) = installed.first() {
            if set_active_desktop(&desktops_dir, &first.version).is_ok() {
                fixes_applied.push(format!(
                    "repaired active desktop pointer to v{}",
                    first.version
                ));
                active_desktop = desktop::resolve_active_desktop(ctx);
            }
        } else if read_active_version(&desktops_dir).is_some()
            && clear_active_version(&desktops_dir).is_ok()
        {
            fixes_applied.push("cleared dangling desktops/active.json".to_string());
        }
    }
    if let Some(desk) = &active_desktop {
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

    // 5b. Cross-component train compatibility check (desktop <-> engine).
    if let (Some(desk), Some(eng)) = (&active_desktop, &active_engine) {
        let compat = check_version_compatibility(&desk.version, &eng.version, None, None);
        if compat.compatible {
            let train_label = version_train(&desk.version)
                .map(|(maj, min)| format!("{maj}.{min}.x train, "))
                .unwrap_or_default();
            checks.push(DoctorCheck {
                id: "compatibility".to_string(),
                status: "ok".to_string(),
                summary: format!(
                    "gdk-desktop v{} and gdk-engine v{} are compatible ({train_label}ABI {})",
                    desk.version,
                    eng.version,
                    gdk_api::ffi::ABI_VERSION
                ),
                remediation: None,
            });
        } else {
            let remediation = compat
                .suggested_engine
                .map(|v| format!("gdk engine install {v}"));
            checks.push(DoctorCheck {
                id: "compatibility".to_string(),
                status: "warn".to_string(),
                summary: compat.reason.unwrap_or_else(|| {
                    format!(
                        "gdk-desktop v{} and gdk-engine v{} are on different compatibility trains",
                        desk.version, eng.version
                    )
                }),
                remediation,
            });
        }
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

    // 7. Scripting runtime check (Python interpreter + gdkre importability + built-in Rhai).
    match detect_python() {
        Some((python_bin, python_ver)) => match detect_gdkre_version(&python_bin) {
            Some(gdkre_ver) => checks.push(DoctorCheck {
                id: "scripting".to_string(),
                status: "ok".to_string(),
                summary: format!(
                    "Rhai built-in; {python_bin} ({python_ver}) with gdkre {gdkre_ver}"
                ),
                remediation: None,
            }),
            None => checks.push(DoctorCheck {
                id: "scripting".to_string(),
                status: "warn".to_string(),
                summary: format!(
                    "Rhai built-in; {python_bin} ({python_ver}) found, but the gdkre Python package is not importable"
                ),
                remediation: Some(format!("{python_bin} -m pip install gdkre")),
            }),
        },
        None => checks.push(DoctorCheck {
            id: "scripting".to_string(),
            status: "warn".to_string(),
            summary: "Rhai built-in; Python 3 not found on PATH".to_string(),
            remediation: Some(
                "Install Python 3 and ensure `python` / `python3` is on PATH, then run `python -m pip install gdkre`"
                    .to_string(),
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

    // 9. Orphaned temporary artifacts check (`.staging-*`, `.setup-*`, `.old`, `.uninstall`).
    let orphans = sweep_orphaned_artifacts(&ctx.layout, !fix).map_err(CliError::runtime_failure)?;
    if orphans.is_empty() {
        checks.push(DoctorCheck {
            id: "artifacts".to_string(),
            status: "ok".to_string(),
            summary: "no orphaned staging, setup, or executable swap artifacts".to_string(),
            remediation: None,
        });
    } else if fix {
        fixes_applied.push(format!(
            "swept {} orphaned temporary artifact(s)",
            orphans.len()
        ));
        checks.push(DoctorCheck {
            id: "artifacts".to_string(),
            status: "ok".to_string(),
            summary: format!("swept {} orphaned temporary artifact(s)", orphans.len()),
            remediation: None,
        });
    } else {
        checks.push(DoctorCheck {
            id: "artifacts".to_string(),
            status: "warn".to_string(),
            summary: format!(
                "{} orphaned temporary artifact(s) found under {}",
                orphans.len(),
                ctx.layout.root().display()
            ),
            remediation: Some("gdk doctor --fix".to_string()),
        });
    }

    // 10. PATH shadowing & CLI vs Desktop `gdk` disambiguation check.
    let path_check = inspect_path_hygiene(ctx);
    checks.push(path_check);

    // 11. Per-subdirectory disk usage report.
    let disk_usage: Vec<DirDiskUsageItem> = measure_data_dir_usage(&ctx.layout)
        .into_iter()
        .map(|u| DirDiskUsageItem {
            name: u.name,
            path: u.path.display().to_string(),
            bytes: u.bytes,
        })
        .collect();
    let total_bytes: u64 = disk_usage.iter().map(|d| d.bytes).sum();
    checks.push(DoctorCheck {
        id: "disk_usage".to_string(),
        status: "ok".to_string(),
        summary: format!(
            "{} across {} GDK data subdirectory(ies)",
            format_bytes(total_bytes),
            disk_usage.len()
        ),
        remediation: None,
    });

    if fix {
        sync_cli_install_state(ctx);
    }

    let healthy = checks.iter().all(|c| c.status != "error");
    let payload = DoctorPayload {
        healthy,
        fixes_applied,
        disk_usage,
        checks,
    };

    if ctx.output.json {
        return ctx.output.emit_json("doctor", &payload);
    }

    let status_text = if payload.healthy {
        style::paint(style::VALID, "healthy")
    } else {
        style::paint(style::ERROR, "issues detected")
    };
    let mut lines = vec![format!(
        "{} {status_text}",
        style::paint(style::HEADER, "GDK Doctor:")
    )];
    for check in &payload.checks {
        let badge = match check.status.as_str() {
            "ok" => style::paint(style::VALID, "[OK  ]"),
            "warn" => style::paint(style::WARNING, "[WARN]"),
            _ => style::paint(style::ERROR, "[FAIL]"),
        };
        let id = style::paint(style::LITERAL, format!("{:<10}", check.id));
        lines.push(format!("  {badge} {id} {}", check.summary));
        if let Some(fix_cmd) = &check.remediation {
            let fix_label = style::paint(style::HINT, "fix:");
            lines.push(format!("         {fix_label} {fix_cmd}"));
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

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn is_velopack_gdk_binary(path: &Path, ctx: &RuntimeContext) -> bool {
    if let Some(vp) = &ctx.velopack
        && path.starts_with(&vp.root_dir)
    {
        return true;
    }
    let norm = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    norm.contains("/gdk/current/gdk") || norm.contains("gdk.app/contents/macos/gdk")
}

fn inspect_path_hygiene(ctx: &RuntimeContext) -> DoctorCheck {
    let Some(raw_path) = std::env::var_os("PATH") else {
        return DoctorCheck {
            id: "path".to_string(),
            status: "warn".to_string(),
            summary: "PATH environment variable is unset".to_string(),
            remediation: None,
        };
    };

    let bin_name = desktop_binary_filename();
    let mut gdk_hits: Vec<PathBuf> = Vec::new();
    let mut seen_dirs: HashSet<String> = HashSet::new();
    let mut duplicate_gdk_dirs = 0usize;

    for dir in std::env::split_paths(&raw_path) {
        let norm = dir
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        let candidate = dir.join(bin_name);
        if candidate.is_file() {
            if !seen_dirs.insert(norm) {
                duplicate_gdk_dirs += 1;
                continue;
            }
            gdk_hits.push(candidate);
        }
    }

    if gdk_hits.len() >= 2 {
        let first_is_vp = is_velopack_gdk_binary(&gdk_hits[0], ctx);
        let has_cli = gdk_hits.iter().any(|p| !is_velopack_gdk_binary(p, ctx));
        let has_vp = gdk_hits.iter().any(|p| is_velopack_gdk_binary(p, ctx));
        if first_is_vp && has_cli {
            return DoctorCheck {
                id: "path".to_string(),
                status: "warn".to_string(),
                summary: format!(
                    "Velopack desktop binary ({}) shadows gdk-cli on PATH",
                    gdk_hits[0].display()
                ),
                remediation: Some(format!(
                    "Place {} earlier on PATH than {}",
                    ctx.layout.bin_dir().display(),
                    gdk_hits[0].parent().unwrap_or(&gdk_hits[0]).display()
                )),
            };
        }
        if has_vp && has_cli {
            return DoctorCheck {
                id: "path".to_string(),
                status: "ok".to_string(),
                summary: format!(
                    "gdk-cli ({}) takes precedence on PATH over Velopack binary",
                    gdk_hits[0].display()
                ),
                remediation: None,
            };
        }
    }

    if duplicate_gdk_dirs > 0 {
        return DoctorCheck {
            id: "path".to_string(),
            status: "warn".to_string(),
            summary: format!("{duplicate_gdk_dirs} duplicate GDK bin entry(ies) on PATH"),
            remediation: None,
        };
    }

    DoctorCheck {
        id: "path".to_string(),
        status: "ok".to_string(),
        summary: match gdk_hits.first() {
            Some(first) => format!("`gdk` resolves to {}", first.display()),
            None => "no conflicting `gdk` binaries found on PATH".to_string(),
        },
        remediation: None,
    }
}

fn detect_python() -> Option<(String, String)> {
    let mut candidates: Vec<String> = std::env::var("GDK_PYTHON")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .into_iter()
        .collect();
    candidates.extend(["python3".to_string(), "python".to_string()]);
    for bin in candidates {
        if let Ok(out) = Command::new(&bin).arg("--version").output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some((bin, trimmed.to_string()));
            }
            let err = String::from_utf8_lossy(&out.stderr);
            let err_trimmed = err.trim();
            if !err_trimmed.is_empty() {
                return Some((bin, err_trimmed.to_string()));
            }
        }
    }
    None
}

fn detect_gdkre_version(python_bin: &str) -> Option<String> {
    let probe = "import gdk, importlib.metadata as m; print(getattr(gdk, '__version__', '') or m.version('gdkre'))";
    let out = Command::new(python_bin).args(["-c", probe]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!version.is_empty()).then_some(version)
}
