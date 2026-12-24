//! `gdk desktop` version manager (`list`, `install`, `use`, `uninstall`, `launch`),
//! supporting both side-by-side managed installations and existing Velopack installations.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use gdk_install::{
    EngineDownloadDescriptor, EngineManifest, StagingDir, clear_active_version, current_target_id,
    desktop_binary_filename, detect_velopack_install, extract_archive_safely,
    list_installed_desktops, read_active_version, remove_managed_app_state, set_active_desktop,
    uninstall_managed_desktop, verify_sha256, write_active_version,
};

use crate::RuntimeContext;
use crate::cli::DesktopCommand;
use crate::http::{build_client, encode_query_value, map_http_error, require_auth_token};
use crate::output::CliError;
use crate::schema::{
    ActiveComponentInfo, DesktopInstallPayload, DesktopLaunchPayload, DesktopListPayload,
    DesktopUninstallPayload, DesktopUsePayload, InstalledVersionItem, RemoteReleaseItem,
};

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
            purge_data,
        } => cmd_uninstall(ctx, version.as_deref(), all, purge_data),
        DesktopCommand::Launch { target, version } => {
            cmd_launch(ctx, target.as_deref(), version.as_deref())
        }
    }
}

/// Resolves the active `gdk-desktop` installation, honoring `desktops/active.json`
/// and pairing automatically with a detected Velopack installation.
pub fn resolve_active_desktop(ctx: &RuntimeContext) -> Option<ActiveComponentInfo> {
    let desktops_dir = ctx.layout.desktops_dir();
    let bin_name = desktop_binary_filename();

    if let Some(ver) = read_active_version(&desktops_dir) {
        if ver.eq_ignore_ascii_case("velopack") {
            return ctx.velopack.as_ref().map(|vp| ActiveComponentInfo {
                version: vp.version.clone(),
                source: "velopack".to_string(),
                path: vp.executable.display().to_string(),
            });
        }
        let managed_bin = desktops_dir.join(&ver).join(bin_name);
        if managed_bin.is_file() {
            return Some(ActiveComponentInfo {
                version: ver,
                source: "managed".to_string(),
                path: managed_bin.display().to_string(),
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

    ctx.velopack.as_ref().map(|vp| ActiveComponentInfo {
        version: vp.version.clone(),
        source: "velopack".to_string(),
        path: vp.executable.display().to_string(),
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

    if let Some(vp) = &ctx.velopack {
        let is_active = active.as_ref().is_some_and(|a| a.source == "velopack");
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
                lines.push(format!("  {}{installed_tag}", rel.version));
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

    let meta_url = format!(
        "{}/api/desktop/download?version={}&target={}&format=json",
        ctx.origin,
        encode_query_value(requested),
        target
    );

    ctx.output.log_info(&format!(
        "Resolving gdk-desktop '{requested}' for {target}..."
    ));
    let client = build_client(300)?;
    let meta_resp = client
        .get(&meta_url)
        .bearer_auth(&token)
        .send()
        .map_err(|e| CliError::runtime_failure(format!("failed to query desktop download: {e}")))?;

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

        return Ok(DesktopInstallPayload {
            version: desc.version,
            mode: "portable".to_string(),
            path: dest_dir.display().to_string(),
            active,
            sha256: (!desc.sha256.trim().is_empty()).then_some(desc.sha256),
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

        return Ok(DesktopInstallPayload {
            version: desc.version,
            mode: "portable".to_string(),
            path: dest_dir.display().to_string(),
            active,
            sha256: (!desc.sha256.trim().is_empty()).then_some(desc.sha256),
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

        ctx.output.log_info(&format!(
            "Running native installer {}...",
            installer_path.display()
        ));

        let status = if lower.ends_with(".exe") {
            let mut cmd = Command::new(&installer_path);
            if ctx.output.non_interactive {
                cmd.arg("--silent");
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

        let detected = detect_velopack_install(ctx.isolated_data_dir);
        let install_path = detected
            .as_ref()
            .map(|vp| vp.executable.display().to_string())
            .unwrap_or_else(|| installer_path.display().to_string());

        let active = if activate {
            write_active_version(&desktops_dir, "velopack").map_err(CliError::runtime_failure)?;
            true
        } else {
            false
        };

        return Ok(DesktopInstallPayload {
            version: detected
                .as_ref()
                .map(|vp| vp.version.clone())
                .unwrap_or(desc.version),
            mode: "setup".to_string(),
            path: install_path,
            active,
            sha256: (!desc.sha256.trim().is_empty()).then_some(desc.sha256),
        });
    }

    Err(CliError::runtime_failure(format!(
        "unsupported desktop package format: {}",
        desc.filename
    )))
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
    ctx.output.emit_text(&format!(
        "Installed gdk-desktop v{} [{}] at {}{active_note}",
        payload.version, payload.mode, payload.path
    ))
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
        write_active_version(&desktops_dir, "velopack").map_err(CliError::runtime_failure)?;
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
            let payload = DesktopUsePayload {
                version: trimmed.to_string(),
                source: "managed".to_string(),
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
                write_active_version(&desktops_dir, "velopack")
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

fn uninstall_velopack(ctx: &RuntimeContext) -> Result<String, CliError> {
    let Some(vp) = &ctx.velopack else {
        return Err(CliError::not_found(
            "no Velopack GDK Desktop installation found",
        ));
    };
    let Some(updater) = &vp.updater else {
        return Err(CliError::runtime_failure(format!(
            "Velopack updater not found under {}",
            vp.root_dir.display()
        )));
    };
    ctx.output.log_info(&format!(
        "Running Velopack uninstaller {}...",
        updater.display()
    ));
    let mut cmd = Command::new(updater);
    cmd.arg("--uninstall");
    if ctx.output.non_interactive {
        cmd.arg("--silent");
    }
    let status = cmd.status().map_err(|e| {
        CliError::runtime_failure(format!("failed to run Velopack uninstaller: {e}"))
    })?;
    if !status.success() {
        return Err(CliError::runtime_failure(format!(
            "Velopack uninstaller exited with status {status}"
        )));
    }
    let desktops_dir = ctx.layout.desktops_dir();
    if read_active_version(&desktops_dir)
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("velopack"))
    {
        let _ = clear_active_version(&desktops_dir);
    }
    Ok(format!("{} (velopack)", vp.version))
}

fn cmd_uninstall(
    ctx: &RuntimeContext,
    version: Option<&str>,
    all: bool,
    purge_data: bool,
) -> Result<(), CliError> {
    let desktops_dir = ctx.layout.desktops_dir();
    let mut removed = Vec::new();
    let mut new_active_version = None;

    if all {
        for item in list_installed_desktops(&desktops_dir, None) {
            fs::remove_dir_all(&item.path).map_err(|e| {
                CliError::runtime_failure(format!("failed to remove {}: {e}", item.path.display()))
            })?;
            removed.push(item.version);
        }
        clear_active_version(&desktops_dir).map_err(CliError::runtime_failure)?;
        if ctx.velopack.is_some() {
            removed.push(uninstall_velopack(ctx)?);
        }
        if removed.is_empty() {
            return Err(CliError::not_found("no gdk-desktop installations found"));
        }
    } else {
        let ver = version
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| CliError::invalid_usage("specify a desktop version or `--all`"))?;

        if ver.eq_ignore_ascii_case("velopack") {
            removed.push(uninstall_velopack(ctx)?);
            new_active_version = read_active_version(&desktops_dir);
        } else {
            match uninstall_managed_desktop(&desktops_dir, ver) {
                Ok(outcome) => {
                    removed.push(outcome.version);
                    new_active_version = outcome.new_active_version;
                }
                Err(msg) if msg.contains("not installed") => {
                    if ctx.velopack.as_ref().is_some_and(|vp| vp.version == ver) {
                        removed.push(uninstall_velopack(ctx)?);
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

    if purge_data {
        remove_managed_app_state(ctx.layout.root()).map_err(CliError::runtime_failure)?;
    }

    let payload = DesktopUninstallPayload {
        removed,
        new_active_version,
        purged_data: purge_data,
    };

    if ctx.output.json {
        return ctx.output.emit_json("desktop.uninstall", &payload);
    }

    let purge_note = if payload.purged_data {
        " (purged managed data; preserved projects/)"
    } else {
        ""
    };
    ctx.output.emit_text(&format!(
        "Uninstalled gdk-desktop: {}{purge_note}",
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
            let managed = desktops_dir.join(trimmed).join(desktop_binary_filename());
            if managed.is_file() {
                Some(ActiveComponentInfo {
                    version: trimmed.to_string(),
                    source: "managed".to_string(),
                    path: managed.display().to_string(),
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
