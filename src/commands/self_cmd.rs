//! `gdk self update` and `gdk self uninstall`.

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::process::Command;

use gdk_install::{
    EngineDownloadDescriptor, StagingDir, WipeOptions, atomic_swap_executable,
    clean_gdk_path_entries, cleanup_old_executable, compare_versions, current_target_id,
    extract_archive_safely, verify_sha256, wipe_gdk_data,
};

use crate::RuntimeContext;
use crate::cli::SelfCommand;
use crate::commands::current_cli_commit;
use crate::commands::uninstall::{
    confirm_destructive, summarize_path_cleanups, summarize_wipe_report,
};
use crate::http::{build_client, encode_query_value, map_http_error, resolve_auth_token};
use crate::output::CliError;
use crate::schema::{SelfUninstallPayload, SelfUpdatePayload};

const GITHUB_CLI_RELEASES_API: &str = "https://api.github.com/repos/gdkre/cli/releases";

fn github_releases_api_base() -> String {
    std::env::var("GDK_CLI_RELEASES_API")
        .ok()
        .map(|v| v.trim().trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| GITHUB_CLI_RELEASES_API.to_string())
}

fn extract_sha256_from_manifest(body: &serde_json::Value, target: &str) -> Option<String> {
    if let Some(sha) = body
        .get("artifacts")
        .and_then(|a| a.get(target))
        .and_then(|t| t.get("sha256"))
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(sha.to_string());
    }
    body.get("releases")
        .and_then(|r| r.as_array())
        .and_then(|arr| arr.first())
        .and_then(|rel| rel.get("artifacts"))
        .and_then(|a| a.get(target))
        .and_then(|t| t.get("sha256"))
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn parse_sha256sums_for_file(text: &str, filename: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(file) = parts.next() else {
            continue;
        };
        let normalized = file.trim_start_matches('*').trim_start_matches("./");
        if normalized == filename && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

struct ParsedManifestMeta {
    version: Option<String>,
    commit: Option<String>,
    filename: Option<String>,
    sha256: Option<String>,
    url: Option<String>,
    size: Option<u64>,
}

fn normalize_commit_sha(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() >= 7 && trimmed.len() <= 40 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

fn commits_match(a: &str, b: &str) -> bool {
    let na = a.trim().to_ascii_lowercase();
    let nb = b.trim().to_ascii_lowercase();
    !na.is_empty() && !nb.is_empty() && (na.starts_with(&nb) || nb.starts_with(&na))
}

fn is_rolling_tag(tag: &str) -> bool {
    matches!(
        tag.trim().to_ascii_lowercase().as_str(),
        "latest" | "main" | "rolling" | "nightly" | "edge"
    )
}

fn extract_manifest_meta(body: &serde_json::Value, target: &str) -> ParsedManifestMeta {
    let version = body
        .get("version")
        .or_else(|| body.get("latest"))
        .or_else(|| {
            body.get("releases")
                .and_then(|r| r.as_array())
                .and_then(|arr| arr.first())
                .and_then(|rel| rel.get("version"))
        })
        .and_then(|v| v.as_str())
        .map(|s| s.trim().trim_start_matches('v').to_string())
        .filter(|s| !s.is_empty());

    let commit = body
        .get("commit")
        .or_else(|| {
            body.get("releases")
                .and_then(|r| r.as_array())
                .and_then(|arr| arr.first())
                .and_then(|rel| rel.get("commit"))
        })
        .and_then(|v| v.as_str())
        .and_then(normalize_commit_sha);

    let artifact = body
        .get("artifacts")
        .and_then(|a| a.get(target))
        .or_else(|| {
            body.get("releases")
                .and_then(|r| r.as_array())
                .and_then(|arr| arr.first())
                .and_then(|rel| rel.get("artifacts"))
                .and_then(|a| a.get(target))
        });

    let filename = artifact
        .and_then(|t| t.get("filename"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let url = artifact
        .and_then(|t| t.get("url"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let size = artifact
        .and_then(|t| t.get("size"))
        .and_then(|v| v.as_u64());
    let sha256 = extract_sha256_from_manifest(body, target);

    ParsedManifestMeta {
        version,
        commit,
        filename,
        sha256,
        url,
        size,
    }
}

fn is_cli_update_available(
    requested: &str,
    current_version: &str,
    current_commit: Option<&str>,
    latest_version: &str,
    latest_commit: Option<&str>,
) -> bool {
    let cur_clean = current_version.trim().trim_start_matches('v');
    let lat_clean = latest_version.trim().trim_start_matches('v');
    if requested.trim().eq_ignore_ascii_case("latest") {
        match compare_versions(lat_clean, cur_clean) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => match latest_commit.and_then(normalize_commit_sha) {
                Some(remote_sha) => match current_commit.and_then(normalize_commit_sha) {
                    Some(local_sha) => !commits_match(&local_sha, &remote_sha),
                    None => true,
                },
                None => false,
            },
        }
    } else if lat_clean != cur_clean {
        true
    } else if let Some(remote_sha) = latest_commit.and_then(normalize_commit_sha) {
        current_commit
            .and_then(normalize_commit_sha)
            .is_none_or(|local_sha| !commits_match(&local_sha, &remote_sha))
    } else {
        false
    }
}

fn fetch_github_manifest_meta(
    client: &reqwest::blocking::Client,
    assets: &[serde_json::Value],
    target: &str,
) -> Option<ParsedManifestMeta> {
    let manifest_url = assets.iter().find_map(|a| {
        (a.get("name").and_then(|n| n.as_str()) == Some("manifest.json"))
            .then(|| a.get("browser_download_url").and_then(|u| u.as_str()))
            .flatten()
    })?;
    let resp = client.get(manifest_url).send().ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let json = resp.json::<serde_json::Value>().ok()?;
    Some(extract_manifest_meta(&json, target))
}

fn resolve_github_sha256sums(
    client: &reqwest::blocking::Client,
    assets: &[serde_json::Value],
    filename: &str,
) -> Option<String> {
    let sums_url = assets.iter().find_map(|a| {
        (a.get("name").and_then(|n| n.as_str()) == Some("SHA256SUMS.txt"))
            .then(|| a.get("browser_download_url").and_then(|u| u.as_str()))
            .flatten()
    })?;
    let resp = client.get(sums_url).send().ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let text = resp.text().ok()?;
    parse_sha256sums_for_file(&text, filename)
}

pub fn dispatch(ctx: &RuntimeContext, action: SelfCommand) -> Result<(), CliError> {
    match action {
        SelfCommand::Update { version, check } => cmd_update(ctx, &version, check),
        SelfCommand::Uninstall {
            wipe,
            include_projects,
            dry_run,
        } => cmd_uninstall(ctx, wipe, include_projects, dry_run),
    }
}

fn cli_binary_filename() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "gdk.exe"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "gdk"
    }
}

fn fetch_cli_descriptor(
    ctx: &RuntimeContext,
    version: &str,
    target: &str,
) -> Result<Option<EngineDownloadDescriptor>, CliError> {
    let client = build_client(120)?;
    let requested = version.trim();
    let origin_url = format!(
        "{}/api/cli/download?version={}&target={}&format=json",
        ctx.origin,
        encode_query_value(requested),
        target
    );

    let mut req = client.get(&origin_url);
    if let Some(token) = resolve_auth_token(&ctx.layout) {
        req = req.bearer_auth(token);
    }

    if let Ok(resp) = req.send() {
        if resp.status().is_success() {
            return resp
                .json::<EngineDownloadDescriptor>()
                .map(Some)
                .map_err(|e| {
                    CliError::runtime_failure(format!("invalid CLI download descriptor: {e}"))
                });
        }
        // Only fall back to GitHub Releases when targeting the default public origin and endpoint is absent.
        if resp.status().as_u16() != 404 || ctx.origin != crate::DEFAULT_ORIGIN {
            return Err(map_http_error(resp, "resolve gdk-cli release"));
        }
    } else if ctx.origin != crate::DEFAULT_ORIGIN {
        return Err(CliError::runtime_failure(format!(
            "failed to reach {} for gdk-cli update",
            ctx.origin
        )));
    }

    // Fallback to public GitHub Releases on github.com/gdkre/cli.
    let gh_base = github_releases_api_base();
    let is_latest = requested.eq_ignore_ascii_case("latest");
    let gh_url = if is_latest {
        // `latest` is an explicit rolling channel tag. Do not use GitHub's
        // `/releases/latest` marker, which can be taken over by a published
        // semver release.
        format!("{gh_base}/tags/latest")
    } else {
        let tag = if requested.starts_with('v') {
            requested.to_string()
        } else {
            format!("v{requested}")
        };
        format!("{gh_base}/tags/{tag}")
    };

    let resp = client
        .get(&gh_url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .map_err(|e| CliError::runtime_failure(format!("failed to query GitHub Releases: {e}")))?;

    let body: serde_json::Value = if resp.status().is_success() {
        resp.json()
            .map_err(|e| CliError::runtime_failure(format!("invalid GitHub Releases JSON: {e}")))?
    } else if is_latest && resp.status().as_u16() == 404 {
        // No rolling channel has been published yet.
        return Ok(None);
    } else {
        return Err(map_http_error(resp, "query GitHub Releases for gdk-cli"));
    };

    let raw_tag = body
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CliError::runtime_failure("GitHub release missing tag_name"))?;

    let assets = body
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| CliError::not_found("GitHub release has no downloadable assets"))?;

    let manifest_meta = fetch_github_manifest_meta(&client, assets, target);
    let resolved_ver = if is_rolling_tag(raw_tag) {
        manifest_meta
            .as_ref()
            .and_then(|m| m.version.clone())
            .unwrap_or_else(|| raw_tag.to_string())
    } else {
        let stripped = raw_tag.trim_start_matches('v');
        if stripped.is_empty() {
            manifest_meta
                .as_ref()
                .and_then(|m| m.version.clone())
                .unwrap_or_else(|| raw_tag.to_string())
        } else {
            stripped.to_string()
        }
    };
    let resolved_commit = manifest_meta
        .as_ref()
        .and_then(|m| m.commit.clone())
        .or_else(|| {
            body.get("target_commitish")
                .and_then(|v| v.as_str())
                .and_then(normalize_commit_sha)
        });

    // The channel manifest points directly at immutable commit-addressed
    // archives. Prefer those descriptor fields over searching the channel
    // release's own asset list (which only contains the manifest and legacy
    // compatibility copies).
    if let Some(meta) = manifest_meta.as_ref()
        && let (Some(filename), Some(url)) = (meta.filename.clone(), meta.url.clone())
    {
        let mut sha256 = meta.sha256.clone().unwrap_or_default();
        if sha256.trim().is_empty() {
            sha256 = assets
                .iter()
                .find(|a| a.get("name").and_then(|n| n.as_str()) == Some(filename.as_str()))
                .and_then(|a| a.get("digest"))
                .and_then(|d| d.as_str())
                .and_then(|d| d.strip_prefix("sha256:"))
                .unwrap_or_default()
                .to_string();
        }
        if sha256.trim().is_empty() {
            sha256 = resolve_github_sha256sums(&client, assets, &filename).unwrap_or_default();
        }
        let size = meta.size.or_else(|| {
            assets
                .iter()
                .find(|a| a.get("name").and_then(|n| n.as_str()) == Some(filename.as_str()))
                .and_then(|a| a.get("size"))
                .and_then(|v| v.as_u64())
        });
        return Ok(Some(EngineDownloadDescriptor {
            version: resolved_ver,
            abi_version: None,
            api_version: None,
            min_engine_version: None,
            recommended_engine_version: None,
            commit: resolved_commit,
            target: Some(target.to_string()),
            mode: None,
            filename,
            sha256,
            size,
            url,
        }));
    }

    let preferred_filename = manifest_meta.as_ref().and_then(|m| m.filename.as_deref());
    let asset = preferred_filename
        .and_then(|expected| {
            assets
                .iter()
                .find(|a| a.get("name").and_then(|n| n.as_str()) == Some(expected))
        })
        .or_else(|| {
            assets.iter().find(|a| {
                a.get("name").and_then(|n| n.as_str()).is_some_and(|name| {
                    let lower = name.to_ascii_lowercase();
                    lower.contains(target)
                        && (lower.ends_with(".zip")
                            || lower.ends_with(".tar.gz")
                            || lower.ends_with(".tgz"))
                })
            })
        })
        .ok_or_else(|| {
            CliError::not_found(format!(
                "no gdk-cli asset found for target '{target}' in release v{resolved_ver}"
            ))
        })?;

    let filename = asset
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let dl_url = asset
        .get("browser_download_url")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let mut sha256 = asset
        .get("digest")
        .and_then(|v| v.as_str())
        .and_then(|d| d.strip_prefix("sha256:"))
        .unwrap_or_default()
        .to_string();
    if sha256.trim().is_empty() {
        sha256 = manifest_meta
            .as_ref()
            .and_then(|m| m.sha256.clone())
            .or_else(|| resolve_github_sha256sums(&client, assets, &filename))
            .unwrap_or_default();
    }

    Ok(Some(EngineDownloadDescriptor {
        version: resolved_ver,
        abi_version: None,
        api_version: None,
        min_engine_version: None,
        recommended_engine_version: None,
        commit: resolved_commit,
        target: Some(target.to_string()),
        mode: None,
        filename,
        sha256,
        size: asset.get("size").and_then(|v| v.as_u64()),
        url: dl_url,
    }))
}

fn find_cli_binary(dir: &Path) -> Option<PathBuf> {
    let bin = cli_binary_filename();
    let direct = dir.join(bin);
    if direct.is_file() {
        return Some(direct);
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() && p.join(bin).is_file() {
                return Some(p.join(bin));
            }
        }
    }
    None
}

pub fn run_self_update(
    ctx: &RuntimeContext,
    version: &str,
    check_only: bool,
) -> Result<SelfUpdatePayload, CliError> {
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let current_commit = current_cli_commit();
    let current_exe = std::env::current_exe().map_err(|e| {
        CliError::runtime_failure(format!("could not resolve current executable path: {e}"))
    })?;
    let target = current_target_id().map_err(CliError::runtime_failure)?;

    let Some(desc) = fetch_cli_descriptor(ctx, version, target)? else {
        return Ok(SelfUpdatePayload {
            current_version,
            current_commit,
            latest_version: None,
            latest_commit: None,
            update_available: false,
            updated: false,
            binary_path: current_exe.display().to_string(),
            sha256: None,
        });
    };
    let latest_clean = desc.version.trim_start_matches('v').to_string();
    let latest_commit = desc.commit.as_deref().and_then(normalize_commit_sha);
    let update_available = is_cli_update_available(
        version,
        &current_version,
        current_commit.as_deref(),
        &latest_clean,
        latest_commit.as_deref(),
    );

    if check_only || !update_available {
        return Ok(SelfUpdatePayload {
            current_version,
            current_commit,
            latest_version: Some(latest_clean),
            latest_commit,
            update_available,
            updated: false,
            binary_path: current_exe.display().to_string(),
            sha256: (!desc.sha256.trim().is_empty()).then_some(desc.sha256),
        });
    }

    let commit_label = latest_commit
        .as_deref()
        .map(|c| format!(" ({c})"))
        .unwrap_or_default();
    ctx.output.log_info(&format!(
        "Downloading gdk-cli v{latest_clean}{commit_label} ({})...",
        desc.filename
    ));
    let client = build_client(180)?;
    let resp = client.get(&desc.url).send().map_err(|e| {
        CliError::runtime_failure(format!("failed to download gdk-cli release: {e}"))
    })?;

    if !resp.status().is_success() {
        return Err(map_http_error(resp, "download gdk-cli release"));
    }

    let bytes = resp.bytes().map_err(|e| {
        CliError::runtime_failure(format!("failed to read gdk-cli download bytes: {e}"))
    })?;

    verify_sha256(&bytes, &desc.sha256, &desc.filename).map_err(CliError::runtime_failure)?;

    let stage_parent = ctx.layout.cache_dir();
    let stage =
        StagingDir::create_in(&stage_parent, ".self-update").map_err(CliError::runtime_failure)?;

    let lower = desc.filename.to_ascii_lowercase();
    let replacement =
        if lower.ends_with(".zip") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            extract_archive_safely(&desc.filename, &bytes, stage.path())
                .map_err(CliError::runtime_failure)?;
            find_cli_binary(stage.path()).ok_or_else(|| {
                CliError::runtime_failure(format!(
                    "downloaded gdk-cli archive did not contain {}",
                    cli_binary_filename()
                ))
            })?
        } else {
            let bin_path = stage.path().join(cli_binary_filename());
            fs::write(&bin_path, &bytes).map_err(|e| {
                CliError::runtime_failure(format!("failed to stage new gdk-cli binary: {e}"))
            })?;
            bin_path
        };

    atomic_swap_executable(&current_exe, &replacement).map_err(CliError::runtime_failure)?;

    Ok(SelfUpdatePayload {
        current_version,
        current_commit,
        latest_version: Some(latest_clean),
        latest_commit,
        update_available: true,
        updated: true,
        binary_path: current_exe.display().to_string(),
        sha256: (!desc.sha256.trim().is_empty()).then_some(desc.sha256),
    })
}

fn format_ver_with_commit(version: &str, commit: Option<&str>) -> String {
    match commit {
        Some(c) if !c.is_empty() => format!("v{version} ({c})"),
        _ => format!("v{version}"),
    }
}

fn cmd_update(ctx: &RuntimeContext, version: &str, check: bool) -> Result<(), CliError> {
    let payload = run_self_update(ctx, version, check)?;
    if ctx.output.json {
        return ctx.output.emit_json("self.update", &payload);
    }
    let cur_label =
        format_ver_with_commit(&payload.current_version, payload.current_commit.as_deref());
    let lat_label = format_ver_with_commit(
        payload.latest_version.as_deref().unwrap_or("unknown"),
        payload.latest_commit.as_deref(),
    );
    if payload.updated {
        ctx.output.emit_text(&format!(
            "Updated gdk-cli {cur_label} -> {lat_label} ({})",
            payload.binary_path
        ))
    } else if payload.update_available {
        ctx.output.emit_text(&format!(
            "Update available: gdk-cli {cur_label} -> {lat_label} (run `gdk self update` to apply)"
        ))
    } else if payload.latest_version.is_none() {
        ctx.output.emit_text(&format!(
            "gdk-cli {cur_label} is up to date (no remote release published yet)."
        ))
    } else {
        ctx.output
            .emit_text(&format!("gdk-cli {cur_label} is already up to date."))
    }
}

fn cmd_uninstall(
    ctx: &RuntimeContext,
    wipe: bool,
    include_projects: bool,
    dry_run: bool,
) -> Result<(), CliError> {
    let current_exe = std::env::current_exe().map_err(|e| {
        CliError::runtime_failure(format!("could not resolve current executable path: {e}"))
    })?;

    let prompt = format!(
        "Uninstall gdk-cli at {}{}?",
        current_exe.display(),
        if wipe && include_projects {
            " and FACTORY WIPE all GDK data including projects/"
        } else if wipe {
            " and wipe GDK managed data (preserving projects/)"
        } else {
            ""
        }
    );
    confirm_destructive(
        ctx,
        &prompt,
        "Re-run with `gdk self uninstall --yes` (or `--dry-run` to preview).",
        dry_run,
    )?;

    let mut path_cleanups = Vec::new();
    let wipe_report = if wipe {
        let report = wipe_gdk_data(
            &ctx.layout,
            &WipeOptions {
                include_projects,
                remove_current_exe: false,
                clean_path: !ctx.isolated_data_dir,
                dry_run,
                current_exe: Some(current_exe.clone()),
                secondary_config_dir: None,
            },
        )
        .map_err(CliError::runtime_failure)?;
        path_cleanups = summarize_path_cleanups(&report.path_cleanups);
        Some(summarize_wipe_report(&report))
    } else {
        if !ctx.isolated_data_dir {
            let results =
                clean_gdk_path_entries(&ctx.layout, dry_run).map_err(CliError::runtime_failure)?;
            path_cleanups = summarize_path_cleanups(&results);
        }
        None
    };

    let scheduled_removal = if dry_run {
        cfg!(target_os = "windows")
    } else {
        remove_cli_binary_and_artifacts(&current_exe, wipe.then(|| ctx.layout.root()))?
    };

    let payload = SelfUninstallPayload {
        binary_path: current_exe.display().to_string(),
        scheduled_removal,
        purged_data: wipe,
        wiped: wipe,
        dry_run,
        wipe_report,
        path_cleanups,
    };

    if ctx.output.json {
        return ctx.output.emit_json("self.uninstall", &payload);
    }

    let verb = if dry_run {
        "[dry-run] Would uninstall"
    } else {
        "Uninstalled"
    };
    ctx.output.emit_text(&format!(
        "{verb} gdk-cli ({}){}",
        payload.binary_path,
        if payload.wiped {
            if include_projects {
                " and wiped all GDK data including projects/"
            } else {
                " and wiped managed data (projects/ preserved)"
            }
        } else {
            ""
        }
    ))
}

/// Removes the running `gdk-cli` executable, cleans up leftover `.old` swap
/// files, and removes the parent `bin/` directory (and optionally `empty_data_dir`
/// on `--wipe`) if they become empty.
pub fn remove_cli_binary_and_artifacts(
    current_exe: &Path,
    empty_data_dir: Option<&Path>,
) -> Result<bool, CliError> {
    cleanup_old_executable(current_exe);

    #[cfg(target_os = "windows")]
    {
        let mut renamed = current_exe.as_os_str().to_os_string();
        renamed.push(".uninstall");
        let renamed_path = PathBuf::from(renamed);
        if renamed_path.exists() {
            let _ = fs::remove_file(&renamed_path);
        }
        fs::rename(current_exe, &renamed_path).map_err(|e| {
            CliError::runtime_failure(format!(
                "failed to stage gdk binary for removal ({}): {e}",
                current_exe.display()
            ))
        })?;
        // Schedule deletion right after this process exits without interpolating
        // paths into a shell string; also clean empty `bin/` and `<data_dir>` if empty.
        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "Start-Sleep -Seconds 2; Remove-Item -LiteralPath $env:GDK_UNINSTALL_TARGET -Force -ErrorAction SilentlyContinue; if ($env:GDK_UNINSTALL_BIN_DIR -and (Test-Path -LiteralPath $env:GDK_UNINSTALL_BIN_DIR) -and ((Get-ChildItem -LiteralPath $env:GDK_UNINSTALL_BIN_DIR -Force | Measure-Object).Count -eq 0)) { Remove-Item -LiteralPath $env:GDK_UNINSTALL_BIN_DIR -Force -ErrorAction SilentlyContinue }; if ($env:GDK_UNINSTALL_DATA_DIR -and (Test-Path -LiteralPath $env:GDK_UNINSTALL_DATA_DIR) -and ((Get-ChildItem -LiteralPath $env:GDK_UNINSTALL_DATA_DIR -Force | Measure-Object).Count -eq 0)) { Remove-Item -LiteralPath $env:GDK_UNINSTALL_DATA_DIR -Force -ErrorAction SilentlyContinue }",
        ])
        .env("GDK_UNINSTALL_TARGET", &renamed_path);
        if let Some(parent) = current_exe.parent()
            && parent
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("bin"))
        {
            cmd.env("GDK_UNINSTALL_BIN_DIR", parent);
        }
        if let Some(data_dir) = empty_data_dir {
            cmd.env("GDK_UNINSTALL_DATA_DIR", data_dir);
        }
        let _ = cmd.spawn();
        Ok(true)
    }

    #[cfg(not(target_os = "windows"))]
    {
        fs::remove_file(current_exe).map_err(|e| {
            CliError::runtime_failure(format!("failed to remove {}: {e}", current_exe.display()))
        })?;
        if let Some(parent) = current_exe.parent()
            && parent
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "bin")
        {
            let _ = fs::remove_dir(parent);
        }
        if let Some(data_dir) = empty_data_dir {
            let _ = fs::remove_dir(data_dir);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extracts_sha256_from_flat_and_versioned_cli_manifests() {
        let flat = json!({
            "version": "0.1.0",
            "artifacts": {
                "win-x64": { "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
            }
        });
        assert_eq!(
            extract_sha256_from_manifest(&flat, "win-x64").as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );

        let versioned = json!({
            "schema_version": 1,
            "latest": "0.1.0",
            "releases": [{
                "version": "0.1.0",
                "artifacts": {
                    "linux-arm64": { "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
                }
            }]
        });
        assert_eq!(
            extract_sha256_from_manifest(&versioned, "linux-arm64").as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
    }

    #[test]
    fn parses_sha256sums_lines_for_exact_filename() {
        let sums = "\
# checksums
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  gdk-cli-0.1.0-win-x64.zip
fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *./gdk-cli-0.1.0-linux-x64.tar.gz
";
        assert_eq!(
            parse_sha256sums_for_file(sums, "gdk-cli-0.1.0-win-x64.zip").as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            parse_sha256sums_for_file(sums, "gdk-cli-0.1.0-linux-x64.tar.gz").as_deref(),
            Some("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
        );
        assert_eq!(parse_sha256sums_for_file(sums, "missing.zip"), None);
    }

    #[test]
    fn commit_aware_update_detects_new_main_commits_within_same_version() {
        // Newer SemVer always updates.
        assert!(is_cli_update_available(
            "latest",
            "0.2.0",
            Some("aaaaaaaaaaaa"),
            "0.2.1",
            Some("aaaaaaaaaaaa")
        ));
        // Older remote SemVer never downgrades on `latest`.
        assert!(!is_cli_update_available(
            "latest",
            "0.2.1",
            Some("aaaaaaaaaaaa"),
            "0.2.0",
            Some("bbbbbbbbbbbb")
        ));
        // Same SemVer with different commit updates automatically.
        assert!(is_cli_update_available(
            "latest",
            "0.2.1",
            Some("aaaaaaaaaaaa"),
            "0.2.1",
            Some("bbbbbbbbbbbb")
        ));
        // Same SemVer with matching commit (short vs full SHA) is up to date.
        assert!(!is_cli_update_available(
            "latest",
            "0.2.1",
            Some("abcdef123456"),
            "0.2.1",
            Some("abcdef1234567890abcdef1234567890abcdef12")
        ));
        // Same SemVer without local commit updates when remote advertises a commit.
        assert!(is_cli_update_available(
            "latest",
            "0.2.1",
            None,
            "0.2.1",
            Some("abcdef123456")
        ));
        // Same SemVer with no remote commit is up to date.
        assert!(!is_cli_update_available(
            "latest",
            "0.2.1",
            Some("abcdef123456"),
            "0.2.1",
            None
        ));
    }

    #[test]
    fn extracts_version_commit_and_sha256_from_rolling_manifest() {
        let manifest = json!({
            "schema_version": 1,
            "latest": "0.2.1",
            "version": "0.2.1",
            "commit": "abcdef123456",
            "artifacts": {
                "win-x64": {
                    "filename": "gdk-cli-0.2.1-abcdef123456-win-x64.zip",
                    "url": "https://github.com/gdkre/cli/releases/download/rolling-abcdef123456/gdk-cli-0.2.1-abcdef123456-win-x64.zip",
                    "sha256": "1111111111111111111111111111111111111111111111111111111111111111",
                    "size": 128
                }
            }
        });
        let meta = extract_manifest_meta(&manifest, "win-x64");
        assert_eq!(meta.version.as_deref(), Some("0.2.1"));
        assert_eq!(meta.commit.as_deref(), Some("abcdef123456"));
        assert_eq!(
            meta.filename.as_deref(),
            Some("gdk-cli-0.2.1-abcdef123456-win-x64.zip")
        );
        assert_eq!(
            meta.url.as_deref(),
            Some(
                "https://github.com/gdkre/cli/releases/download/rolling-abcdef123456/gdk-cli-0.2.1-abcdef123456-win-x64.zip"
            )
        );
        assert_eq!(
            meta.sha256.as_deref(),
            Some("1111111111111111111111111111111111111111111111111111111111111111")
        );
        assert_eq!(meta.size, Some(128));
    }
}
