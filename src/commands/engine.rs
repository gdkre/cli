//! `gdk engine` version manager (`list`, `install`, `use`, `uninstall`, `prune`).

use std::fs;

use gdk_install::{
    EngineDownloadDescriptor, EngineManifest, WipeOptions, backend_library_filename,
    clear_active_version, current_target_id, install_engine_archive, list_installed_engines,
    prune_managed_engines, read_active_version, set_active_engine, uninstall_managed_engine,
    validate_engine_abi, wipe_gdk_data, write_active_version,
};

use crate::RuntimeContext;
use crate::cli::EngineCommand;
use crate::commands::uninstall::{
    confirm_destructive, preflight_process_locks, summarize_wipe_report, sync_cli_install_state,
};
use crate::http::{build_client, encode_query_value, map_http_error, require_auth_token};
use crate::output::CliError;
use crate::schema::{
    ActiveComponentInfo, EngineInstallPayload, EngineListPayload, EnginePrunePayload,
    EngineUninstallPayload, EngineUsePayload, InstalledVersionItem, RemoteReleaseItem,
};

const ENGINE_ABI_VERSION: u32 = gdk_api::ffi::ABI_VERSION;

pub fn dispatch(ctx: &RuntimeContext, action: EngineCommand) -> Result<(), CliError> {
    match action {
        EngineCommand::List { remote } => cmd_list(ctx, remote),
        EngineCommand::Install {
            version,
            activate,
            no_activate,
        } => cmd_install(ctx, &version, activate && !no_activate),
        EngineCommand::Use { version } => cmd_use(ctx, &version),
        EngineCommand::Uninstall {
            version,
            all,
            wipe,
            include_projects,
            dry_run,
            force,
        } => cmd_uninstall(
            ctx,
            version.as_deref(),
            all,
            wipe,
            include_projects,
            dry_run,
            force,
        ),
        EngineCommand::Prune { keep } => cmd_prune(ctx, keep),
    }
}

/// Resolves the currently active `gdk-engine`, honoring `--engine-path` / `GDK_ENGINE_PATH`,
/// `--engine-version` override, `engines/active.json`, and falling back to a Velopack-bundled
/// `gdk_backend`.
pub fn resolve_active_engine(ctx: &RuntimeContext) -> Option<ActiveComponentInfo> {
    let engines_dir = ctx.layout.engines_dir();
    let lib_name = backend_library_filename();

    if let Some(override_path) = &ctx.engine_path_override {
        let resolved = if override_path.is_file() {
            Some(override_path.clone())
        } else if override_path.is_dir() {
            let candidate = override_path.join(lib_name);
            candidate.is_file().then_some(candidate)
        } else {
            None
        };
        return resolved.map(|path| ActiveComponentInfo {
            version: "local".to_string(),
            source: "override".to_string(),
            path: path.display().to_string(),
        });
    }

    let requested = ctx
        .engine_override
        .clone()
        .or_else(|| read_active_version(&engines_dir));

    if let Some(ver) = requested {
        if ver.eq_ignore_ascii_case("velopack") {
            if let Some(vp) = &ctx.velopack
                && let Some(engine_path) = &vp.bundled_engine
            {
                return Some(ActiveComponentInfo {
                    version: vp.version.clone(),
                    source: "velopack".to_string(),
                    path: engine_path.display().to_string(),
                });
            }
            return None;
        }

        let managed_lib = engines_dir.join(&ver).join(lib_name);
        if managed_lib.is_file() {
            return Some(ActiveComponentInfo {
                version: ver,
                source: "managed".to_string(),
                path: managed_lib.display().to_string(),
            });
        }

        if let Some(vp) = &ctx.velopack
            && vp.version == ver
            && let Some(engine_path) = &vp.bundled_engine
        {
            return Some(ActiveComponentInfo {
                version: vp.version.clone(),
                source: "velopack".to_string(),
                path: engine_path.display().to_string(),
            });
        }

        return None;
    }

    // Fallback: pair automatically with a Velopack-bundled engine when no managed engine is active.
    if let Some(vp) = &ctx.velopack
        && let Some(engine_path) = &vp.bundled_engine
    {
        return Some(ActiveComponentInfo {
            version: vp.version.clone(),
            source: "velopack".to_string(),
            path: engine_path.display().to_string(),
        });
    }

    None
}

pub fn fetch_remote_manifest(ctx: &RuntimeContext) -> Result<EngineManifest, CliError> {
    let token = require_auth_token(&ctx.layout)?;
    let target = current_target_id().map_err(CliError::runtime_failure)?;
    let url = format!(
        "{}/api/engine/manifest?abi={}&target={}",
        ctx.origin, ENGINE_ABI_VERSION, target
    );

    let resp = build_client(60)?
        .get(&url)
        .bearer_auth(token)
        .send()
        .map_err(|e| CliError::runtime_failure(format!("failed to fetch engine manifest: {e}")))?;

    if !resp.status().is_success() {
        return Err(map_http_error(resp, "fetch engine manifest"));
    }

    resp.json::<EngineManifest>()
        .map_err(|e| CliError::runtime_failure(format!("invalid engine manifest JSON: {e}")))
}

fn cmd_list(ctx: &RuntimeContext, include_remote: bool) -> Result<(), CliError> {
    let engines_dir = ctx.layout.engines_dir();
    let active = resolve_active_engine(ctx);

    let mut installed: Vec<InstalledVersionItem> = list_installed_engines(&engines_dir, None)
        .into_iter()
        .map(|item| {
            let is_active = active
                .as_ref()
                .is_some_and(|a| a.source == "managed" && a.version == item.version);
            InstalledVersionItem {
                version: item.version,
                path: item.path.display().to_string(),
                active: is_active,
                source: "managed".to_string(),
            }
        })
        .collect();

    if let Some(vp) = &ctx.velopack
        && let Some(engine_path) = &vp.bundled_engine
    {
        let is_active = active.as_ref().is_some_and(|a| a.source == "velopack");
        installed.push(InstalledVersionItem {
            version: vp.version.clone(),
            path: engine_path.display().to_string(),
            active: is_active,
            source: "velopack".to_string(),
        });
    }

    let (remote_latest, remote) = if include_remote {
        let target = current_target_id().map_err(CliError::runtime_failure)?;
        let manifest = fetch_remote_manifest(ctx)?;
        let items: Vec<RemoteReleaseItem> = manifest
            .releases
            .into_iter()
            .map(|rel| {
                let art = rel.artifacts.get(target);
                let is_installed = installed.iter().any(|i| i.version == rel.version);
                RemoteReleaseItem {
                    version: rel.version,
                    abi_version: rel.abi_version,
                    abi_compatible: rel.abi_version == ENGINE_ABI_VERSION,
                    api_version: rel.api_version,
                    min_engine_version: rel.min_engine_version,
                    recommended_engine_version: rel.recommended_engine_version,
                    published_at: rel.published_at,
                    filename: art.map(|a| a.filename.clone()),
                    size: art.map(|a| a.size),
                    installed: is_installed,
                }
            })
            .collect();
        (manifest.latest, Some(items))
    } else {
        (None, None)
    };

    let payload = EngineListPayload {
        data_dir: ctx.layout.root().display().to_string(),
        engines_dir: engines_dir.display().to_string(),
        active_version: active.as_ref().map(|a| a.version.clone()),
        active_source: active.as_ref().map(|a| a.source.clone()),
        installed,
        remote_latest,
        remote,
    };

    if ctx.output.json {
        return ctx.output.emit_json("engine.list", &payload);
    }

    let mut lines = Vec::new();
    if payload.installed.is_empty() {
        lines.push("No gdk-engine versions installed.".to_string());
    } else {
        lines.push("Installed gdk-engine versions:".to_string());
        for item in &payload.installed {
            let marker = if item.active { "*" } else { " " };
            lines.push(format!(
                "{marker} {} [{}] ({})",
                item.version, item.source, item.path
            ));
        }
    }

    if let Some(remote_items) = &payload.remote {
        lines.push(String::new());
        lines.push(format!(
            "Remote releases (latest: {}):",
            payload.remote_latest.as_deref().unwrap_or("none")
        ));
        if remote_items.is_empty() {
            lines.push("  (no compatible releases available)".to_string());
        } else {
            for rel in remote_items {
                let installed_tag = if rel.installed { " [installed]" } else { "" };
                let abi_tag = if rel.abi_compatible {
                    format!("abi {}", rel.abi_version)
                } else {
                    format!("abi {} (incompatible)", rel.abi_version)
                };
                lines.push(format!("  {} ({abi_tag}){installed_tag}", rel.version));
            }
        }
    }

    ctx.output.emit_text(&lines.join("\n"))
}

pub fn install_engine_version(
    ctx: &RuntimeContext,
    version: &str,
    activate: bool,
) -> Result<EngineInstallPayload, CliError> {
    let token = require_auth_token(&ctx.layout)?;
    let target = current_target_id().map_err(CliError::runtime_failure)?;
    let requested = version.trim();
    if requested.is_empty() {
        return Err(CliError::invalid_usage("engine version cannot be empty"));
    }

    let meta_url = format!(
        "{}/api/engine/download?version={}&target={}&abi={}&format=json",
        ctx.origin,
        encode_query_value(requested),
        target,
        ENGINE_ABI_VERSION
    );

    ctx.output.log_info(&format!(
        "Resolving gdk-engine '{requested}' for {target} (ABI {ENGINE_ABI_VERSION})..."
    ));
    let client = build_client(180)?;
    let meta_resp = client
        .get(&meta_url)
        .bearer_auth(&token)
        .send()
        .map_err(|e| CliError::runtime_failure(format!("failed to query engine download: {e}")))?;

    if !meta_resp.status().is_success() {
        return Err(map_http_error(meta_resp, "resolve gdk-engine download"));
    }

    let desc: EngineDownloadDescriptor = meta_resp.json().map_err(|e| {
        CliError::runtime_failure(format!("invalid engine download descriptor: {e}"))
    })?;

    let effective_abi =
        validate_engine_abi(&desc, ENGINE_ABI_VERSION).map_err(CliError::runtime_failure)?;

    ctx.output
        .log_info(&format!("Downloading {}...", desc.filename));
    let archive_resp = client.get(&desc.url).send().map_err(|e| {
        CliError::runtime_failure(format!("failed to download engine archive: {e}"))
    })?;

    if !archive_resp.status().is_success() {
        return Err(map_http_error(archive_resp, "download gdk-engine archive"));
    }

    let bytes = archive_resp.bytes().map_err(|e| {
        CliError::runtime_failure(format!("failed to read engine archive bytes: {e}"))
    })?;

    let engines_dir = ctx.layout.engines_dir();
    let installed =
        install_engine_archive(&engines_dir, &desc, &bytes, ENGINE_ABI_VERSION, activate).map_err(
            |msg| {
                if msg.contains("invalid version") {
                    CliError::invalid_usage(msg)
                } else {
                    CliError::runtime_failure(msg)
                }
            },
        )?;

    sync_cli_install_state(ctx);

    Ok(EngineInstallPayload {
        version: installed.version,
        path: installed.path.display().to_string(),
        active: installed.active,
        abi_version: effective_abi,
        sha256: (!desc.sha256.trim().is_empty()).then_some(desc.sha256),
    })
}

fn cmd_install(ctx: &RuntimeContext, version: &str, activate: bool) -> Result<(), CliError> {
    let payload = install_engine_version(ctx, version, activate)?;
    if ctx.output.json {
        return ctx.output.emit_json("engine.install", &payload);
    }
    let active_note = if payload.active { " (active)" } else { "" };
    ctx.output.emit_text(&format!(
        "Installed gdk-engine v{} to {}{active_note}",
        payload.version, payload.path
    ))
}

fn cmd_use(ctx: &RuntimeContext, version: &str) -> Result<(), CliError> {
    let trimmed = version.trim();
    if trimmed.is_empty() {
        return Err(CliError::invalid_usage("engine version cannot be empty"));
    }

    let engines_dir = ctx.layout.engines_dir();

    if trimmed.eq_ignore_ascii_case("velopack") {
        let Some(vp) = &ctx.velopack else {
            return Err(CliError::not_found(
                "no Velopack GDK Desktop installation found",
            ));
        };
        let Some(engine_path) = &vp.bundled_engine else {
            return Err(CliError::not_found(format!(
                "Velopack install v{} does not include a bundled {}",
                vp.version,
                backend_library_filename()
            )));
        };
        write_active_version(&engines_dir, "velopack").map_err(CliError::runtime_failure)?;
        let payload = EngineUsePayload {
            version: vp.version.clone(),
            source: "velopack".to_string(),
            path: engine_path.display().to_string(),
        };
        if ctx.output.json {
            return ctx.output.emit_json("engine.use", &payload);
        }
        return ctx.output.emit_text(&format!(
            "Active gdk-engine set to v{} [velopack] ({})",
            payload.version, payload.path
        ));
    }

    match set_active_engine(&engines_dir, trimmed) {
        Ok(dir) => {
            let payload = EngineUsePayload {
                version: trimmed.to_string(),
                source: "managed".to_string(),
                path: dir.display().to_string(),
            };
            if ctx.output.json {
                return ctx.output.emit_json("engine.use", &payload);
            }
            ctx.output.emit_text(&format!(
                "Active gdk-engine set to v{} ({})",
                payload.version, payload.path
            ))
        }
        Err(_) => {
            if let Some(vp) = &ctx.velopack
                && vp.version == trimmed
                && let Some(engine_path) = &vp.bundled_engine
            {
                write_active_version(&engines_dir, "velopack")
                    .map_err(CliError::runtime_failure)?;
                let payload = EngineUsePayload {
                    version: vp.version.clone(),
                    source: "velopack".to_string(),
                    path: engine_path.display().to_string(),
                };
                if ctx.output.json {
                    return ctx.output.emit_json("engine.use", &payload);
                }
                return ctx.output.emit_text(&format!(
                    "Active gdk-engine set to v{} [velopack] ({})",
                    payload.version, payload.path
                ));
            }
            Err(
                CliError::not_found(format!("gdk-engine v{trimmed} is not installed"))
                    .with_remediation(format!("Run `gdk engine install {trimmed}` first.")),
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_uninstall(
    ctx: &RuntimeContext,
    version: Option<&str>,
    all: bool,
    wipe: bool,
    include_projects: bool,
    dry_run: bool,
    force: bool,
) -> Result<(), CliError> {
    if wipe {
        let prompt = if include_projects {
            "Uninstall gdk-engine and FACTORY WIPE all GDK data including projects/?"
        } else {
            "Uninstall gdk-engine and wipe all GDK managed data (preserving projects/)?"
        };
        confirm_destructive(
            ctx,
            prompt,
            "Re-run with `gdk engine uninstall --wipe --yes` (or `--dry-run` to preview).",
            dry_run,
        )?;
    }

    let _ = preflight_process_locks(ctx, force, dry_run)?;

    let engines_dir = ctx.layout.engines_dir();
    let installed = list_installed_engines(&engines_dir, None);

    let mut removed_versions = Vec::new();
    let mut primary_version = String::new();
    let primary_removed_path;
    let mut new_active_version = None;

    if all || (wipe && version.is_none()) {
        if installed.is_empty() && !wipe {
            if ctx
                .velopack
                .as_ref()
                .and_then(|vp| vp.bundled_engine.as_ref())
                .is_some()
            {
                return Err(CliError::invalid_usage(
                    "only the Velopack-bundled engine is installed (managed by GDK Desktop)",
                )
                .with_remediation(
                    "Run `gdk desktop uninstall velopack` or `gdk uninstall` to remove it.",
                ));
            }
            return Err(CliError::not_found(
                "no managed gdk-engine installations found",
            ));
        }

        for item in &installed {
            if !dry_run {
                fs::remove_dir_all(&item.path).map_err(|e| {
                    CliError::runtime_failure(format!(
                        "failed to remove {}: {e}",
                        item.path.display()
                    ))
                })?;
            }
            removed_versions.push(item.version.clone());
        }
        if !dry_run && engines_dir.is_dir() {
            clear_active_version(&engines_dir).map_err(CliError::runtime_failure)?;
        }
        if let Some(first) = installed.first() {
            primary_version = first.version.clone();
            primary_removed_path = first.path.display().to_string();
        } else {
            primary_removed_path = engines_dir.display().to_string();
        }
    } else {
        let target_ver: String = if let Some(raw) = version.map(str::trim).filter(|v| !v.is_empty())
        {
            raw.to_string()
        } else {
            // Default to the unambiguous active managed engine (or sole installed engine).
            let active_managed = read_active_version(&engines_dir)
                .filter(|v| installed.iter().any(|i| i.version == *v));
            if let Some(active) = active_managed {
                active
            } else if installed.len() == 1 {
                installed[0].version.clone()
            } else if installed.is_empty() {
                if ctx
                    .velopack
                    .as_ref()
                    .and_then(|vp| vp.bundled_engine.as_ref())
                    .is_some()
                {
                    return Err(CliError::invalid_usage(
                        "only the Velopack-bundled engine is installed (managed by GDK Desktop)",
                    )
                    .with_remediation(
                        "Run `gdk desktop uninstall velopack` to remove the Velopack install.",
                    ));
                }
                return Err(CliError::not_found(
                    "no managed gdk-engine installations found",
                ));
            } else {
                let list: Vec<&str> = installed.iter().map(|i| i.version.as_str()).collect();
                return Err(CliError::invalid_usage(format!(
                    "multiple gdk-engine versions are installed ({}); specify a version or pass `--all`",
                    list.join(", ")
                ))
                .with_remediation("Run `gdk engine uninstall <version>` or `gdk engine uninstall --all`."));
            }
        };

        if target_ver.eq_ignore_ascii_case("velopack") {
            return Err(CliError::invalid_usage(
                "the Velopack-bundled engine is managed by GDK Desktop",
            )
            .with_remediation(
                "Run `gdk desktop uninstall velopack` or `gdk uninstall` to remove the Velopack install.",
            ));
        }

        if dry_run {
            let clean =
                gdk_install::validate_version(&target_ver).map_err(CliError::invalid_usage)?;
            let version_dir = engines_dir.join(clean);
            if !version_dir.is_dir() {
                return Err(CliError::not_found(format!(
                    "gdk-engine v{clean} is not installed"
                )));
            }
            primary_version = clean.to_string();
            primary_removed_path = version_dir.display().to_string();
            removed_versions.push(clean.to_string());
            let was_active = read_active_version(&engines_dir).as_deref() == Some(clean);
            new_active_version = if was_active {
                installed
                    .iter()
                    .find(|i| i.version != clean)
                    .map(|i| i.version.clone())
            } else {
                read_active_version(&engines_dir)
            };
        } else {
            let outcome = uninstall_managed_engine(&engines_dir, &target_ver).map_err(|msg| {
                if msg.contains("not installed") {
                    CliError::not_found(msg)
                } else if msg.contains("invalid version") {
                    CliError::invalid_usage(msg)
                } else {
                    CliError::runtime_failure(msg)
                }
            })?;
            primary_version = outcome.version.clone();
            primary_removed_path = outcome.removed_path.display().to_string();
            removed_versions.push(outcome.version);
            new_active_version = outcome.new_active_version;
        }
    }

    let velopack_notice = if wipe
        && let Some(vp) = &ctx.velopack
        && vp.bundled_engine.is_some()
    {
        Some(format!(
            "Velopack GDK Desktop v{} still bundles {} at {}. Run `gdk desktop uninstall velopack` or `gdk uninstall --wipe` to remove it as well.",
            vp.version,
            backend_library_filename(),
            vp.root_dir.display()
        ))
    } else {
        None
    };

    let wipe_report = if wipe {
        let report = wipe_gdk_data(
            &ctx.layout,
            &WipeOptions {
                include_projects,
                remove_current_exe: false,
                clean_path: false,
                dry_run,
                current_exe: None,
                secondary_config_dir: None,
            },
        )
        .map_err(CliError::runtime_failure)?;
        new_active_version = None;
        Some(summarize_wipe_report(&report))
    } else {
        if !dry_run {
            sync_cli_install_state(ctx);
        }
        None
    };

    let payload = EngineUninstallPayload {
        version: primary_version,
        removed_path: primary_removed_path,
        removed: removed_versions,
        new_active_version,
        wiped: wipe,
        dry_run,
        wipe_report,
        velopack_notice,
    };

    if ctx.output.json {
        return ctx.output.emit_json("engine.uninstall", &payload);
    }

    let prefix = if dry_run {
        "[dry-run] Would uninstall"
    } else {
        "Uninstalled"
    };
    let mut text = if payload.removed.is_empty() && payload.wiped {
        format!(
            "{} GDK managed data{}",
            if dry_run {
                "[dry-run] Would wipe"
            } else {
                "Wiped"
            },
            if include_projects {
                " (including projects/)"
            } else {
                " (preserved projects/)"
            }
        )
    } else {
        let next_note = match &payload.new_active_version {
            Some(ver) => format!(" Active engine is now v{ver}."),
            None => String::new(),
        };
        let wipe_note = if payload.wiped {
            if include_projects {
                " Wiped all GDK data including projects/."
            } else {
                " Wiped GDK managed data (preserved projects/)."
            }
        } else {
            ""
        };
        format!(
            "{prefix} gdk-engine {} ({}).{next_note}{wipe_note}",
            payload.removed.join(", "),
            payload.removed_path
        )
    };
    if let Some(ref notice) = payload.velopack_notice {
        text.push_str(&format!("\nNote: {notice}"));
    }
    ctx.output.emit_text(&text)
}

fn cmd_prune(ctx: &RuntimeContext, keep: usize) -> Result<(), CliError> {
    let engines_dir = ctx.layout.engines_dir();
    let removed = prune_managed_engines(&engines_dir, ctx.engine_override.as_deref(), keep)
        .map_err(CliError::runtime_failure)?;
    let kept_active = resolve_active_engine(ctx).map(|a| a.version);
    sync_cli_install_state(ctx);

    let payload = EnginePrunePayload {
        removed: removed
            .into_iter()
            .map(|item| InstalledVersionItem {
                version: item.version,
                path: item.path.display().to_string(),
                active: false,
                source: "managed".to_string(),
            })
            .collect(),
        kept_active,
    };

    if ctx.output.json {
        return ctx.output.emit_json("engine.prune", &payload);
    }

    if payload.removed.is_empty() {
        return ctx
            .output
            .emit_text("No unused gdk-engine versions to prune.");
    }
    let versions: Vec<&str> = payload.removed.iter().map(|r| r.version.as_str()).collect();
    ctx.output.emit_text(&format!(
        "Pruned {} unused gdk-engine version(s): {}",
        versions.len(),
        versions.join(", ")
    ))
}
