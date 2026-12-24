//! `gdk engine` version manager (`list`, `install`, `use`, `uninstall`, `prune`).

use gdk_install::{
    EngineDownloadDescriptor, EngineManifest, StagingDir, backend_library_filename,
    current_target_id, extract_archive_safely, list_installed_engines, prune_managed_engines,
    read_active_version, set_active_engine, uninstall_managed_engine, verify_sha256,
    write_active_version,
};

use crate::RuntimeContext;
use crate::cli::EngineCommand;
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
        EngineCommand::Uninstall { version } => cmd_uninstall(ctx, &version),
        EngineCommand::Prune { keep } => cmd_prune(ctx, keep),
    }
}

/// Resolves the currently active `gdk-engine`, honoring `--engine-version` override,
/// `engines/active.json`, and falling back to a Velopack-bundled `gdk_backend`.
pub fn resolve_active_engine(ctx: &RuntimeContext) -> Option<ActiveComponentInfo> {
    let engines_dir = ctx.layout.engines_dir();
    let lib_name = backend_library_filename();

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

    if let Some(abi) = desc.abi_version
        && abi != ENGINE_ABI_VERSION
    {
        return Err(CliError::runtime_failure(format!(
            "gdk-engine v{} uses ABI v{abi}, but this gdk-cli requires ABI v{ENGINE_ABI_VERSION}",
            desc.version
        )));
    }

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

    verify_sha256(&bytes, &desc.sha256, &desc.filename).map_err(CliError::runtime_failure)?;

    let engines_dir = ctx.layout.engines_dir();
    let stage =
        StagingDir::create_in(&engines_dir, ".staging").map_err(CliError::runtime_failure)?;
    extract_archive_safely(&desc.filename, &bytes, stage.path())
        .map_err(CliError::runtime_failure)?;

    let expected_lib = stage.path().join(backend_library_filename());
    if !expected_lib.is_file() {
        return Err(CliError::runtime_failure(format!(
            "downloaded engine archive did not contain {}",
            backend_library_filename()
        )));
    }

    let dest_dir = ctx
        .layout
        .engine_version_dir(&desc.version)
        .map_err(CliError::invalid_usage)?;
    stage
        .commit_replace(&dest_dir)
        .map_err(CliError::runtime_failure)?;

    let active = if activate {
        set_active_engine(&engines_dir, &desc.version).map_err(CliError::runtime_failure)?;
        true
    } else {
        read_active_version(&engines_dir).as_deref() == Some(desc.version.as_str())
    };

    Ok(EngineInstallPayload {
        version: desc.version,
        path: dest_dir.display().to_string(),
        active,
        abi_version: desc.abi_version.unwrap_or(ENGINE_ABI_VERSION),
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

fn cmd_uninstall(ctx: &RuntimeContext, version: &str) -> Result<(), CliError> {
    let trimmed = version.trim();
    if trimmed.eq_ignore_ascii_case("velopack") {
        return Err(CliError::invalid_usage(
            "the Velopack-bundled engine is managed by GDK Desktop",
        )
        .with_remediation("Run `gdk desktop uninstall velopack` to remove the Velopack install."));
    }

    let engines_dir = ctx.layout.engines_dir();
    let outcome = uninstall_managed_engine(&engines_dir, trimmed).map_err(|msg| {
        if msg.contains("not installed") {
            CliError::not_found(msg)
        } else if msg.contains("invalid version") {
            CliError::invalid_usage(msg)
        } else {
            CliError::runtime_failure(msg)
        }
    })?;

    let payload = EngineUninstallPayload {
        version: outcome.version,
        removed_path: outcome.removed_path.display().to_string(),
        new_active_version: outcome.new_active_version,
    };

    if ctx.output.json {
        return ctx.output.emit_json("engine.uninstall", &payload);
    }

    let next_note = match &payload.new_active_version {
        Some(ver) => format!(" Active engine is now v{ver}."),
        None => String::new(),
    };
    ctx.output.emit_text(&format!(
        "Uninstalled gdk-engine v{} ({}).{next_note}",
        payload.version, payload.removed_path
    ))
}

fn cmd_prune(ctx: &RuntimeContext, keep: usize) -> Result<(), CliError> {
    let engines_dir = ctx.layout.engines_dir();
    let removed = prune_managed_engines(&engines_dir, ctx.engine_override.as_deref(), keep)
        .map_err(CliError::runtime_failure)?;
    let kept_active = resolve_active_engine(ctx).map(|a| a.version);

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
