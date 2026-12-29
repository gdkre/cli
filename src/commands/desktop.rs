//! `gdk desktop` version manager (`list`, `install`, `use`, `uninstall`, `launch`),
//! supporting both side-by-side managed installations and existing Velopack installations.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use gdk_install::{
    EngineDownloadDescriptor, EngineManifest, StagingDir, VelopackInstall, WipeOptions,
    check_version_compatibility, clear_active_version, clear_velopack_install_state,
    current_target_id, desktop_binary_filename, extract_archive_safely, inspect_velopack_dir,
    list_installed_desktops, read_active_version, repair_velopack_active_pointers,
    resolve_desktop_executable, set_active_desktop, uninstall_managed_desktop,
    uninstall_velopack_bundle, verify_sha256, wait_for_velopack_install,
    wait_for_velopack_install_in_dir, wait_for_velopack_removal, wipe_gdk_data,
    write_active_version,
};

use crate::RuntimeContext;
use crate::cli::DesktopCommand;
use crate::commands::engine;
use crate::commands::uninstall::{
    confirm_destructive, preflight_process_locks, summarize_wipe_report, sync_cli_install_state,
};
use crate::http::{build_client, encode_query_value, map_http_error, require_auth_token};
use crate::output::CliError;
use crate::schema::{
    ActiveComponentInfo, DesktopInstallPayload, DesktopLaunchPayload, DesktopListPayload,
    DesktopUninstallPayload, DesktopUsePayload, InstalledVersionItem, RemoteReleaseItem,
};

const VELOPACK_SYNC_TIMEOUT: Duration = Duration::from_secs(15);

pub fn dispatch(ctx: &RuntimeContext, action: DesktopCommand) -> Result<(), CliError> {
    match action {
        DesktopCommand::List { remote } => cmd_list(ctx, remote),
        DesktopCommand::Install {
            version,
            portable,
            setup,
            no_activate,
        } => cmd_install(ctx, &version, portable, setup, !no_activate),
        DesktopCommand::Use { version } => cmd_use(ctx, &version),
        DesktopCommand::Uninstall {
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
        DesktopCommand::Launch { target, version } => {
            cmd_launch(ctx, target.as_deref(), version.as_deref())
        }
    }
}

/// Resolves the active `gdk-desktop` installation, honoring `desktops/active.json`
/// and pairing automatically with a detected Velopack installation.
pub fn resolve_active_desktop(ctx: &RuntimeContext) -> Option<ActiveComponentInfo> {
    let desktops_dir = ctx.layout.desktops_dir();

    if let Some(ver) = read_active_version(&desktops_dir) {
        if ver.eq_ignore_ascii_case("velopack") {
            return ctx.velopack.as_ref().map(|vp| ActiveComponentInfo {
                version: vp.version.clone(),
                source: "velopack".to_string(),
                path: vp.executable.display().to_string(),
            });
        }
        let version_dir = desktops_dir.join(&ver);
        if let Some(exec_path) = resolve_desktop_executable(&version_dir) {
            let source = if inspect_velopack_dir(&version_dir).is_some() {
                "velopack"
            } else {
                "managed"
            };
            return Some(ActiveComponentInfo {
                version: ver,
                source: source.to_string(),
                path: exec_path.display().to_string(),
            });
        }
        if let Some(vp) = &ctx.velopack
            && vp.version == ver
        {
            return Some(ActiveComponentInfo {
                version: vp.version.clone(),
                source: "velopack".to_string(),
                path: vp.executable.display().to_string(),
            });
        }
    }

    if let Some(vp) = &ctx.velopack {
        return Some(ActiveComponentInfo {
            version: vp.version.clone(),
            source: "velopack".to_string(),
            path: vp.executable.display().to_string(),
        });
    }

    list_installed_desktops(&desktops_dir, None)
        .into_iter()
        .find_map(|item| {
            let exec_path = resolve_desktop_executable(&item.path)?;
            let source = if inspect_velopack_dir(&item.path).is_some() {
                "velopack"
            } else {
                "managed"
            };
            Some(ActiveComponentInfo {
                version: item.version,
                source: source.to_string(),
                path: exec_path.display().to_string(),
            })
        })
}

pub fn fetch_remote_manifest(ctx: &RuntimeContext) -> Result<EngineManifest, CliError> {
    let token = require_auth_token(&ctx.layout)?;
    let target = current_target_id().map_err(CliError::runtime_failure)?;
    let url = format!("{}/api/desktop/manifest?target={target}", ctx.origin);

    let resp = build_client(60)?
        .get(&url)
        .bearer_auth(token)
        .send()
        .map_err(|e| CliError::runtime_failure(format!("failed to fetch desktop manifest: {e}")))?;

    if !resp.status().is_success() {
        return Err(map_http_error(resp, "fetch desktop manifest"));
    }

    resp.json::<EngineManifest>()
        .map_err(|e| CliError::runtime_failure(format!("invalid desktop manifest JSON: {e}")))
}

fn cmd_list(ctx: &RuntimeContext, include_remote: bool) -> Result<(), CliError> {
    let desktops_dir = ctx.layout.desktops_dir();
    let active = resolve_active_desktop(ctx);

    let mut installed: Vec<InstalledVersionItem> = list_installed_desktops(&desktops_dir, None)
        .into_iter()
        .map(|item| {
            let vp_dir = inspect_velopack_dir(&item.path);
            let source = if vp_dir.is_some() {
                "velopack"
            } else {
                "managed"
            };
            let display_path = vp_dir
                .map(|vp| vp.executable)
                .unwrap_or_else(|| item.path.clone());
            let is_active = active
                .as_ref()
                .is_some_and(|a| a.version == item.version && a.source == source);
            InstalledVersionItem {
                version: item.version,
                path: display_path.display().to_string(),
                active: is_active,
                source: source.to_string(),
            }
        })
        .collect();

    if let Some(vp) = &ctx.velopack
        && !vp.root_dir.starts_with(&desktops_dir)
    {
        let is_active = active
            .as_ref()
            .is_some_and(|a| a.source == "velopack" && a.path == vp.executable.display().to_string());
        installed.push(InstalledVersionItem {
            version: vp.version.clone(),
            path: vp.executable.display().to_string(),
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
                    abi_compatible: true,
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

    let payload = DesktopListPayload {
        data_dir: ctx.layout.root().display().to_string(),
        desktops_dir: desktops_dir.display().to_string(),
        active_version: active.as_ref().map(|a| a.version.clone()),
        active_source: active.as_ref().map(|a| a.source.clone()),
        installed,
        remote_latest,
        remote,
    };

    if ctx.output.json {
        return ctx.output.emit_json("desktop.list", &payload);
    }

    let mut lines = Vec::new();
    if payload.installed.is_empty() {
        lines.push("No gdk-desktop versions installed.".to_string());
    } else {
        lines.push("Installed gdk-desktop versions:".to_string());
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
            "Remote desktop releases (latest: {}):",
            payload.remote_latest.as_deref().unwrap_or("none")
        ));
        if remote_items.is_empty() {
            lines.push("  (no desktop releases available)".to_string());
        } else {
            for rel in remote_items {
                let installed_tag = if rel.installed { " [installed]" } else { "" };
                let compat_tag = match (
                    rel.min_engine_version.as_deref(),
                    rel.recommended_engine_version.as_deref(),
                ) {
                    (Some(min_e), Some(rec_e)) => {
                        format!(" (engine >= {min_e}, recommended {rec_e})")
                    }
                    (Some(min_e), None) => format!(" (engine >= {min_e})"),
                    (None, Some(rec_e)) => format!(" (recommended engine {rec_e})"),
                    (None, None) => String::new(),
                };
                lines.push(format!("  {}{compat_tag}{installed_tag}", rel.version));
            }
        }
    }

    ctx.output.emit_text(&lines.join("\n"))
}

fn find_extracted_desktop_binary(dir: &Path) -> Option<PathBuf> {
    let bin = desktop_binary_filename();
    [
        dir.join(bin),
        dir.join("GDK.app").join("Contents").join("MacOS").join(bin),
        dir.join("current").join(bin),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

pub fn install_desktop_version(
    ctx: &RuntimeContext,
    version: &str,
    portable: bool,
    setup: bool,
    activate: bool,
) -> Result<DesktopInstallPayload, CliError> {
    let token = require_auth_token(&ctx.layout)?;
    let target = current_target_id().map_err(CliError::runtime_failure)?;
    let requested = version.trim();
    if requested.is_empty() {
        return Err(CliError::invalid_usage("desktop version cannot be empty"));
    }

    let requested_mode = if portable {
        Some("portable")
    } else if setup || cfg!(target_os = "windows") {
        Some("setup")
    } else {
        None
    };

    let base_meta_url = format!(
        "{}/api/desktop/download?version={}&target={}&format=json",
        ctx.origin,
        encode_query_value(requested),
        target
    );
    let mode_meta_url = requested_mode.map(|mode| {
        format!(
            "{}/api/desktop/download?version={}&target={}&mode={}&format=json",
            ctx.origin,
            encode_query_value(requested),
            target,
            mode
        )
    });

    ctx.output.log_info(&format!(
        "Resolving gdk-desktop '{requested}' for {target}..."
    ));
    let client = build_client(300)?;
    let meta_resp = if let Some(ref url) = mode_meta_url {
        let resp = client.get(url).bearer_auth(&token).send().map_err(|e| {
            CliError::runtime_failure(format!("failed to query desktop download: {e}"))
        })?;
        // Fall back to the legacy mode-less endpoint when talking to older servers
        // or single-artifact manifests.
        if resp.status().as_u16() == 404 {
            client
                .get(&base_meta_url)
                .bearer_auth(&token)
                .send()
                .map_err(|e| {
                    CliError::runtime_failure(format!("failed to query desktop download: {e}"))
                })?
        } else {
            resp
        }
    } else {
        client
            .get(&base_meta_url)
            .bearer_auth(&token)
            .send()
            .map_err(|e| {
                CliError::runtime_failure(format!("failed to query desktop download: {e}"))
            })?
    };

    if !meta_resp.status().is_success() {
        return Err(map_http_error(meta_resp, "resolve gdk-desktop download"));
    }

    let desc: EngineDownloadDescriptor = meta_resp.json().map_err(|e| {
        CliError::runtime_failure(format!("invalid desktop download descriptor: {e}"))
    })?;

    ctx.output
        .log_info(&format!("Downloading {}...", desc.filename));
    let artifact_resp = client.get(&desc.url).send().map_err(|e| {
        CliError::runtime_failure(format!("failed to download desktop package: {e}"))
    })?;

    if !artifact_resp.status().is_success() {
        return Err(map_http_error(
            artifact_resp,
            "download gdk-desktop package",
        ));
    }

    let bytes = artifact_resp.bytes().map_err(|e| {
        CliError::runtime_failure(format!("failed to read desktop package bytes: {e}"))
    })?;

    verify_sha256(&bytes, &desc.sha256, &desc.filename).map_err(CliError::runtime_failure)?;

    let lower = desc.filename.to_ascii_lowercase();
    let desktops_dir = ctx.layout.desktops_dir();

    if lower.ends_with(".zip") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        if setup {
            return Err(CliError::invalid_usage(format!(
                "--setup was requested, but release artifact '{}' is a portable archive",
                desc.filename
            ))
            .with_remediation("Re-run with `--portable` or without `--setup`."));
        }
        let stage =
            StagingDir::create_in(&desktops_dir, ".staging").map_err(CliError::runtime_failure)?;
        extract_archive_safely(&desc.filename, &bytes, stage.path())
            .map_err(CliError::runtime_failure)?;

        let Some(found_bin) = find_extracted_desktop_binary(stage.path()) else {
            return Err(CliError::runtime_failure(format!(
                "downloaded desktop archive did not contain {}",
                desktop_binary_filename()
            )));
        };

        // Ensure canonical `<version>/<desktop_binary>` exists even when unpacked from a nested bundle.
        let canonical_bin = stage.path().join(desktop_binary_filename());
        if found_bin != canonical_bin {
            fs::copy(&found_bin, &canonical_bin).map_err(|e| {
                CliError::runtime_failure(format!("failed to stage desktop binary: {e}"))
            })?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&canonical_bin, fs::Permissions::from_mode(0o755));
        }

        let dest_dir = ctx
            .layout
            .desktop_version_dir(&desc.version)
            .map_err(CliError::invalid_usage)?;
        stage
            .commit_replace(&dest_dir)
            .map_err(CliError::runtime_failure)?;

        let active = if activate {
            set_active_desktop(&desktops_dir, &desc.version).map_err(CliError::runtime_failure)?;
            true
        } else {
            read_active_version(&desktops_dir).as_deref() == Some(desc.version.as_str())
        };

        sync_cli_install_state(ctx);
        let compat_warning = check_active_engine_compat(
            ctx,
            &desc.version,
            desc.min_engine_version.as_deref(),
            desc.recommended_engine_version.as_deref(),
        );

        return Ok(DesktopInstallPayload {
            version: desc.version,
            mode: "portable".to_string(),
            path: dest_dir.display().to_string(),
            active,
            sha256: (!desc.sha256.trim().is_empty()).then_some(desc.sha256),
            api_version: desc.api_version,
            min_engine_version: desc.min_engine_version,
            recommended_engine_version: desc.recommended_engine_version,
            engine_compatibility_warning: compat_warning,
        });
    }

    if lower.ends_with(".appimage") {
        let stage =
            StagingDir::create_in(&desktops_dir, ".staging").map_err(CliError::runtime_failure)?;
        let bin_path = stage.path().join(desktop_binary_filename());
        fs::write(&bin_path, &bytes).map_err(|e| {
            CliError::runtime_failure(format!("failed to write AppImage binary: {e}"))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).map_err(|e| {
                CliError::runtime_failure(format!("failed to mark AppImage executable: {e}"))
            })?;
        }
        let dest_dir = ctx
            .layout
            .desktop_version_dir(&desc.version)
            .map_err(CliError::invalid_usage)?;
        stage
            .commit_replace(&dest_dir)
            .map_err(CliError::runtime_failure)?;

        let active = if activate {
            set_active_desktop(&desktops_dir, &desc.version).map_err(CliError::runtime_failure)?;
            true
        } else {
            read_active_version(&desktops_dir).as_deref() == Some(desc.version.as_str())
        };

        sync_cli_install_state(ctx);
        let compat_warning = check_active_engine_compat(
            ctx,
            &desc.version,
            desc.min_engine_version.as_deref(),
            desc.recommended_engine_version.as_deref(),
        );

        return Ok(DesktopInstallPayload {
            version: desc.version,
            mode: "portable".to_string(),
            path: dest_dir.display().to_string(),
            active,
            sha256: (!desc.sha256.trim().is_empty()).then_some(desc.sha256),
            api_version: desc.api_version,
            min_engine_version: desc.min_engine_version,
            recommended_engine_version: desc.recommended_engine_version,
            engine_compatibility_warning: compat_warning,
        });
    }

    if lower.ends_with(".exe") || lower.ends_with(".pkg") {
        if portable {
            return Err(CliError::invalid_usage(format!(
                "--portable was requested, but release artifact '{}' is a native setup installer",
                desc.filename
            ))
            .with_remediation("Re-run with `--setup` or without `--portable`."));
        }

        let stage =
            StagingDir::create_in(&desktops_dir, ".setup").map_err(CliError::runtime_failure)?;
        let installer_path = stage.path().join(&desc.filename);
        fs::write(&installer_path, &bytes).map_err(|e| {
            CliError::runtime_failure(format!("failed to write setup installer: {e}"))
        })?;

        let dest_dir = ctx
            .layout
            .desktop_version_dir(&desc.version)
            .map_err(CliError::invalid_usage)?;

        ctx.output.log_info(&format!(
            "Running native installer {} -> {}...",
            installer_path.display(),
            dest_dir.display()
        ));

        let status = if lower.ends_with(".exe") {
            let mut cmd = Command::new(&installer_path);
            cmd.arg("--installto").arg(&dest_dir);
            if ctx.output.non_interactive {
                cmd.arg("--silent");
            }
            if ctx.isolated_data_dir {
                cmd.env("GDK_DATA_DIR", ctx.layout.root());
            }
            cmd.status()
        } else {
            Command::new("open").arg("-W").arg(&installer_path).status()
        }
        .map_err(|e| CliError::runtime_failure(format!("failed to launch installer: {e}")))?;

        if !status.success() {
            return Err(CliError::runtime_failure(format!(
                "desktop installer exited with status {status}"
            )));
        }

        // Wait for Velopack's asynchronous child helpers to finish writing `current/` and `Update.exe`.
        let detected = if lower.ends_with(".exe") {
            wait_for_velopack_install_in_dir(
                &dest_dir,
                Some(&desc.version),
                VELOPACK_SYNC_TIMEOUT,
            )
            .or_else(|| {
                wait_for_velopack_install(
                    ctx.isolated_data_dir,
                    Some(&desc.version),
                    Duration::from_secs(3),
                )
            })
        } else {
            wait_for_velopack_install(
                ctx.isolated_data_dir,
                Some(&desc.version),
                VELOPACK_SYNC_TIMEOUT,
            )
        };
        let installed_version = detected
            .as_ref()
            .map(|vp| vp.version.clone())
            .filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case("velopack"))
            .unwrap_or_else(|| desc.version.clone());
        let install_path = detected
            .as_ref()
            .map(|vp| vp.executable.display().to_string())
            .unwrap_or_else(|| dest_dir.display().to_string());

        let active = if activate {
            write_active_version(&desktops_dir, &installed_version)
                .map_err(CliError::runtime_failure)?;
            true
        } else {
            read_active_version(&desktops_dir).as_deref() == Some(installed_version.as_str())
        };

        sync_cli_install_state(ctx);
        let compat_warning = check_active_engine_compat(
            ctx,
            &installed_version,
            desc.min_engine_version.as_deref(),
            desc.recommended_engine_version.as_deref(),
        );

        return Ok(DesktopInstallPayload {
            version: installed_version,
            mode: "setup".to_string(),
            path: install_path,
            active,
            sha256: (!desc.sha256.trim().is_empty()).then_some(desc.sha256),
            api_version: desc.api_version,
            min_engine_version: desc.min_engine_version,
            recommended_engine_version: desc.recommended_engine_version,
            engine_compatibility_warning: compat_warning,
        });
    }

    Err(CliError::runtime_failure(format!(
        "unsupported desktop package format: {}",
        desc.filename
    )))
}

fn check_active_engine_compat(
    ctx: &RuntimeContext,
    desktop_version: &str,
    min_engine_version: Option<&str>,
    recommended_engine_version: Option<&str>,
) -> Option<String> {
    let active_engine = engine::resolve_active_engine(ctx)?;
    let compat = check_version_compatibility(
        desktop_version,
        &active_engine.version,
        min_engine_version,
        recommended_engine_version,
    );
    if compat.compatible {
        return None;
    }
    let reason = compat.reason.unwrap_or_else(|| {
        format!(
            "gdk-desktop v{desktop_version} may not be compatible with active gdk-engine v{}",
            active_engine.version
        )
    });
    let msg = match compat.suggested_engine {
        Some(suggested) => {
            format!("{reason}; run `gdk engine install {suggested}` to align versions")
        }
        None => reason,
    };
    ctx.output.log_info(&format!("Warning: {msg}"));
    Some(msg)
}

fn cmd_install(
    ctx: &RuntimeContext,
    version: &str,
    portable: bool,
    setup: bool,
    activate: bool,
) -> Result<(), CliError> {
    let payload = install_desktop_version(ctx, version, portable, setup, activate)?;
    if ctx.output.json {
        return ctx.output.emit_json("desktop.install", &payload);
    }
    let active_note = if payload.active { " (active)" } else { "" };
    let mut text = format!(
        "Installed gdk-desktop v{} [{}] at {}{active_note}",
        payload.version, payload.mode, payload.path
    );
    if let Some(warning) = &payload.engine_compatibility_warning {
        text.push_str(&format!("\nWarning: {warning}"));
    }
    ctx.output.emit_text(&text)
}

fn cmd_use(ctx: &RuntimeContext, version: &str) -> Result<(), CliError> {
    let trimmed = version.trim();
    if trimmed.is_empty() {
        return Err(CliError::invalid_usage("desktop version cannot be empty"));
    }

    let desktops_dir = ctx.layout.desktops_dir();

    if trimmed.eq_ignore_ascii_case("velopack") {
        let Some(vp) = &ctx.velopack else {
            return Err(CliError::not_found(
                "no Velopack GDK Desktop installation found",
            ));
        };
        let target_ver = if vp.version.eq_ignore_ascii_case("velopack") {
            "velopack"
        } else {
            vp.version.as_str()
        };
        write_active_version(&desktops_dir, target_ver).map_err(CliError::runtime_failure)?;
        let payload = DesktopUsePayload {
            version: vp.version.clone(),
            source: "velopack".to_string(),
            path: vp.executable.display().to_string(),
        };
        if ctx.output.json {
            return ctx.output.emit_json("desktop.use", &payload);
        }
        return ctx.output.emit_text(&format!(
            "Active gdk-desktop set to v{} [velopack] ({})",
            payload.version, payload.path
        ));
    }

    match set_active_desktop(&desktops_dir, trimmed) {
        Ok(dir) => {
            let source = if inspect_velopack_dir(&dir).is_some() {
                "velopack"
            } else {
                "managed"
            };
            let payload = DesktopUsePayload {
                version: trimmed.to_string(),
                source: source.to_string(),
                path: dir.display().to_string(),
            };
            if ctx.output.json {
                return ctx.output.emit_json("desktop.use", &payload);
            }
            ctx.output.emit_text(&format!(
                "Active gdk-desktop set to v{} ({})",
                payload.version, payload.path
            ))
        }
        Err(_) => {
            if let Some(vp) = &ctx.velopack
                && vp.version == trimmed
            {
                write_active_version(&desktops_dir, &vp.version)
                    .map_err(CliError::runtime_failure)?;
                let payload = DesktopUsePayload {
                    version: vp.version.clone(),
                    source: "velopack".to_string(),
                    path: vp.executable.display().to_string(),
                };
                if ctx.output.json {
                    return ctx.output.emit_json("desktop.use", &payload);
                }
                return ctx.output.emit_text(&format!(
                    "Active gdk-desktop set to v{} [velopack] ({})",
                    payload.version, payload.path
                ));
            }
            Err(
                CliError::not_found(format!("gdk-desktop v{trimmed} is not installed"))
                    .with_remediation(format!("Run `gdk desktop install {trimmed}` first.")),
            )
        }
    }
}

/// Uninstalls an existing Velopack / native GDK Desktop installation across
/// Windows (`Update.exe --uninstall` + async removal polling) and macOS/Linux
/// (`.app` / AppImage / `.desktop` bundle cleanup).
pub fn uninstall_velopack_install(
    ctx: &RuntimeContext,
    wipe: bool,
    dry_run: bool,
) -> Result<String, CliError> {
    let Some(vp) = &ctx.velopack else {
        return Err(CliError::not_found(
            "no Velopack GDK Desktop installation found",
        ));
    };
    uninstall_specific_velopack(ctx, vp, wipe, dry_run)
}

fn uninstall_specific_velopack(
    ctx: &RuntimeContext,
    vp: &VelopackInstall,
    wipe: bool,
    dry_run: bool,
) -> Result<String, CliError> {
    if dry_run {
        if vp.updater.is_none() {
            let _ = uninstall_velopack_bundle(vp, true).map_err(CliError::runtime_failure)?;
        }
        return Ok(format!("{} (velopack)", vp.version));
    }

    if let Some(updater) = &vp.updater {
        ctx.output.log_info(&format!(
            "Running Velopack uninstaller {}...",
            updater.display()
        ));
        let mut cmd = Command::new(updater);
        cmd.arg("--uninstall");
        if ctx.output.non_interactive {
            cmd.arg("--silent");
        }
        // Keep the Velopack uninstall hook focused on removing its own app bundle,
        // shortcuts, and OS uninstall registration; the CLI owns any `--wipe` pass
        // afterward so the hook never races with remaining desktop/CLI cleanup.
        cmd.env("GDK_UNINSTALL_WIPE", "0");
        if ctx.isolated_data_dir {
            cmd.env("GDK_DATA_DIR", ctx.layout.root());
        }

        let status = cmd.status().map_err(|e| {
            CliError::runtime_failure(format!("failed to run Velopack uninstaller: {e}"))
        })?;
        if !status.success() {
            return Err(CliError::runtime_failure(format!(
                "Velopack uninstaller exited with status {status}"
            )));
        }

        // Wait for Velopack's asynchronous cleanup helper to finish removing `current/` and `Update.exe`.
        if !wait_for_velopack_removal(&vp.root_dir, VELOPACK_SYNC_TIMEOUT) {
            ctx.output.log_info(&format!(
                "Velopack cleanup at {} is still finalizing in the background.",
                vp.root_dir.display()
            ));
        } else if vp.root_dir.exists() && inspect_velopack_dir(&vp.root_dir).is_none() {
            let _ = fs::remove_dir_all(&vp.root_dir);
        }
    } else {
        ctx.output.log_info(&format!(
            "Removing GDK Desktop bundle at {}...",
            vp.root_dir.display()
        ));
        uninstall_velopack_bundle(vp, false).map_err(CliError::runtime_failure)?;
    }

    if !wipe {
        let _ = repair_velopack_active_pointers(&ctx.layout);
        let _ = clear_velopack_install_state(&ctx.layout);
        let desktops_dir = ctx.layout.desktops_dir();
        if read_active_version(&desktops_dir).as_deref() == Some(vp.version.as_str())
            && resolve_desktop_executable(&desktops_dir.join(&vp.version)).is_none()
        {
            let remaining = list_installed_desktops(&desktops_dir, None);
            if let Some(next) = remaining.first() {
                let _ = write_active_version(&desktops_dir, &next.version);
            } else {
                let _ = clear_active_version(&desktops_dir);
            }
        }
    }

    Ok(format!("{} (velopack)", vp.version))
}

/// Uninstalls every installed `gdk-desktop` (both managed/Velopack entries under
/// `<data_dir>/desktops/` and any legacy OS-global Velopack installation outside
/// `desktops/`), running Velopack's uninstaller before removing directories.
pub(crate) fn uninstall_all_desktops(
    ctx: &RuntimeContext,
    wipe: bool,
    dry_run: bool,
) -> Result<Vec<String>, CliError> {
    let desktops_dir = ctx.layout.desktops_dir();
    let mut removed = Vec::new();
    let mut handled_vp_roots = Vec::new();

    for item in list_installed_desktops(&desktops_dir, None) {
        if let Some(vp) = inspect_velopack_dir(&item.path) {
            handled_vp_roots.push(vp.root_dir.clone());
            removed.push(uninstall_specific_velopack(ctx, &vp, wipe, dry_run)?);
        } else {
            if !dry_run {
                fs::remove_dir_all(&item.path).map_err(|e| {
                    CliError::runtime_failure(format!(
                        "failed to remove {}: {e}",
                        item.path.display()
                    ))
                })?;
            }
            removed.push(item.version);
        }
    }

    if !dry_run && desktops_dir.is_dir() {
        clear_active_version(&desktops_dir).map_err(CliError::runtime_failure)?;
    }

    if let Some(vp) = &ctx.velopack
        && !vp.root_dir.starts_with(&desktops_dir)
        && !handled_vp_roots.iter().any(|root| root == &vp.root_dir)
    {
        removed.push(uninstall_specific_velopack(ctx, vp, wipe, dry_run)?);
    }

    Ok(removed)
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
            "Uninstall gdk-desktop and FACTORY WIPE all GDK data including projects/?"
        } else {
            "Uninstall gdk-desktop and wipe all GDK managed data (preserving projects/)?"
        };
        confirm_destructive(
            ctx,
            prompt,
            "Re-run with `gdk desktop uninstall --wipe --yes` (or `--dry-run` to preview).",
            dry_run,
        )?;
    }

    let _ = preflight_process_locks(ctx, force, dry_run)?;

    let desktops_dir = ctx.layout.desktops_dir();
    let mut removed = Vec::new();
    let mut new_active_version = None;

    if all || (wipe && version.is_none()) {
        removed = uninstall_all_desktops(ctx, wipe, dry_run)?;
        if removed.is_empty() && !wipe {
            return Err(CliError::not_found("no gdk-desktop installations found"));
        }
    } else {
        let ver = version
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                CliError::invalid_usage("specify a desktop version, `--all`, or `--wipe`")
            })?;

        if ver.eq_ignore_ascii_case("velopack") {
            removed.push(uninstall_velopack_install(ctx, wipe, dry_run)?);
            new_active_version = read_active_version(&desktops_dir);
        } else if dry_run {
            let clean = gdk_install::validate_version(ver).map_err(CliError::invalid_usage)?;
            let version_dir = desktops_dir.join(clean);
            if version_dir.is_dir() {
                removed.push(clean.to_string());
                let remaining = list_installed_desktops(&desktops_dir, None);
                let was_active = read_active_version(&desktops_dir).as_deref() == Some(clean);
                new_active_version = if was_active {
                    remaining
                        .into_iter()
                        .find(|d| d.version != clean)
                        .map(|d| d.version)
                } else {
                    read_active_version(&desktops_dir)
                };
            } else if ctx.velopack.as_ref().is_some_and(|vp| vp.version == ver) {
                removed.push(uninstall_velopack_install(ctx, wipe, true)?);
                new_active_version = read_active_version(&desktops_dir);
            } else {
                return Err(CliError::not_found(format!(
                    "gdk-desktop v{clean} is not installed"
                )));
            }
        } else if let Some(vp) = inspect_velopack_dir(&desktops_dir.join(ver)) {
            removed.push(uninstall_specific_velopack(ctx, &vp, wipe, false)?);
            new_active_version = read_active_version(&desktops_dir);
        } else {
            match uninstall_managed_desktop(&desktops_dir, ver) {
                Ok(outcome) => {
                    removed.push(outcome.version);
                    new_active_version = outcome.new_active_version;
                }
                Err(msg) if msg.contains("not installed") => {
                    if ctx.velopack.as_ref().is_some_and(|vp| vp.version == ver) {
                        removed.push(uninstall_velopack_install(ctx, wipe, false)?);
                        new_active_version = read_active_version(&desktops_dir);
                    } else {
                        return Err(CliError::not_found(msg));
                    }
                }
                Err(msg) if msg.contains("invalid version") => {
                    return Err(CliError::invalid_usage(msg));
                }
                Err(msg) => return Err(CliError::runtime_failure(msg)),
            }
        }
    }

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

    let payload = DesktopUninstallPayload {
        removed,
        new_active_version,
        purged_data: wipe,
        wiped: wipe,
        dry_run,
        wipe_report,
    };

    if ctx.output.json {
        return ctx.output.emit_json("desktop.uninstall", &payload);
    }

    let verb = if dry_run {
        "[dry-run] Would uninstall"
    } else {
        "Uninstalled"
    };
    let purge_note = if payload.wiped {
        if include_projects {
            " (wiped all GDK data including projects/)"
        } else {
            " (wiped managed data; preserved projects/)"
        }
    } else {
        ""
    };
    ctx.output.emit_text(&format!(
        "{verb} gdk-desktop: {}{purge_note}",
        payload.removed.join(", ")
    ))
}

fn cmd_launch(
    ctx: &RuntimeContext,
    target: Option<&Path>,
    version: Option<&str>,
) -> Result<(), CliError> {
    let chosen = if let Some(ver) = version {
        let trimmed = ver.trim();
        let desktops_dir = ctx.layout.desktops_dir();
        if trimmed.eq_ignore_ascii_case("velopack") {
            ctx.velopack.as_ref().map(|vp| ActiveComponentInfo {
                version: vp.version.clone(),
                source: "velopack".to_string(),
                path: vp.executable.display().to_string(),
            })
        } else {
            let version_dir = desktops_dir.join(trimmed);
            if let Some(exec_path) = resolve_desktop_executable(&version_dir) {
                let source = if inspect_velopack_dir(&version_dir).is_some() {
                    "velopack"
                } else {
                    "managed"
                };
                Some(ActiveComponentInfo {
                    version: trimmed.to_string(),
                    source: source.to_string(),
                    path: exec_path.display().to_string(),
                })
            } else if let Some(vp) = &ctx.velopack
                && vp.version == trimmed
            {
                Some(ActiveComponentInfo {
                    version: vp.version.clone(),
                    source: "velopack".to_string(),
                    path: vp.executable.display().to_string(),
                })
            } else {
                None
            }
        }
        .ok_or_else(|| {
            CliError::not_found(format!("gdk-desktop v{trimmed} is not installed"))
                .with_remediation(format!("Run `gdk desktop install {trimmed}` first."))
        })?
    } else {
        resolve_active_desktop(ctx).ok_or_else(|| {
            CliError::not_found("no gdk-desktop installation found")
                .with_remediation("Run `gdk desktop install latest` first.")
        })?
    };

    if let Some(t) = target
        && !t.exists()
    {
        return Err(CliError::not_found(format!(
            "target path does not exist: {}",
            t.display()
        )));
    }

    let mut cmd = Command::new(&chosen.path);
    if let Some(t) = target {
        cmd.arg(t);
    }
    if ctx.isolated_data_dir {
        cmd.env("GDK_DATA_DIR", ctx.layout.root());
    }
    if let Some(eng) = &ctx.engine_override {
        cmd.env("GDK_ENGINE_VERSION", eng);
    }
    if let Some(eng_path) = &ctx.engine_path_override {
        cmd.env("GDK_ENGINE_PATH", eng_path);
    }

    let child = cmd
        .spawn()
        .map_err(|e| CliError::runtime_failure(format!("failed to launch {}: {e}", chosen.path)))?;

    let payload = DesktopLaunchPayload {
        version: chosen.version,
        source: chosen.source,
        executable: chosen.path,
        pid: child.id(),
        target: target.map(|t| t.display().to_string()),
    };

    if ctx.output.json {
        return ctx.output.emit_json("desktop.launch", &payload);
    }

    ctx.output.emit_text(&format!(
        "Launched gdk-desktop v{} [{}] (pid {})",
        payload.version, payload.source, payload.pid
    ))
}
