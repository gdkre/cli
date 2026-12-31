//! `gdk plugins` package manager and scaffolder (`search`, `list`, `info`,
//! `install`, `update`, `remove`, `enable`, `disable`, `scaffold`, `verify`).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use gdk_install::settings::{
    load_disabled_plugins_from_map, load_settings_map, resolve_settings_file, save_settings_map,
    set_disabled_plugins_in_map,
};
use gdk_install::{
    PluginCatalog, PluginDownloadDescriptor, PluginRelease, StagingDir, archive_plugin_dir,
    current_target_id_lossy, extract_archive_safely, sha256_hex, validate_plugin_id,
    validate_relative_archive_path, validate_version, verify_sha256,
};
use serde_json::Value;

use crate::RuntimeContext;
use crate::cli::{PluginTemplate, PluginsCommand};
use crate::http::{build_client, encode_query_value, map_http_error, resolve_auth_token};
use crate::output::CliError;
use crate::schema::{
    InstalledPluginItem, InstalledPluginToolSummary, PluginArtifactSummary, PluginCatalogItem,
    PluginInfoPayload, PluginInstallPayload, PluginListPayload, PluginRemovePayload,
    PluginScaffoldPayload, PluginSearchPayload, PluginTogglePayload, PluginUpdateItem,
    PluginUpdatePayload, PluginVerifyPayload,
};

const MAX_PLUGIN_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
const VALID_RUNTIMES: &[&str] = &["native", "wasm", "luau", "declarative"];

pub fn dispatch(ctx: &RuntimeContext, action: PluginsCommand) -> Result<(), CliError> {
    match action {
        PluginsCommand::Search { query, runtime } => {
            cmd_search(ctx, query.as_deref(), runtime.as_deref())
        }
        PluginsCommand::List {
            installed,
            available,
        } => cmd_list(ctx, installed, available),
        PluginsCommand::Info { id } => cmd_info(ctx, &id),
        PluginsCommand::Install {
            spec,
            allow_capabilities,
        } => cmd_install(ctx, &spec, &allow_capabilities),
        PluginsCommand::Update { id, all } => cmd_update(ctx, id.as_deref(), all),
        PluginsCommand::Remove { id, purge } => cmd_remove(ctx, &id, purge),
        PluginsCommand::Enable { id } => cmd_toggle(ctx, &id, true),
        PluginsCommand::Disable { id } => cmd_toggle(ctx, &id, false),
        PluginsCommand::Scaffold { id, template, dir } => {
            cmd_scaffold(ctx, &id, template, dir.as_deref())
        }
        PluginsCommand::Verify { path, strict } => cmd_verify(ctx, &path, strict),
    }
}

/// Fetches the marketplace catalog from `<origin>/api/plugins/catalog`.
pub fn fetch_catalog(ctx: &RuntimeContext) -> Result<PluginCatalog, CliError> {
    let platform = current_target_id_lossy();
    let url = format!(
        "{}/api/plugins/catalog?platform={}",
        ctx.origin,
        encode_query_value(&platform)
    );
    let mut req = build_client(60)?.get(&url);
    if let Some(token) = resolve_auth_token(&ctx.layout) {
        req = req.bearer_auth(token);
    }
    let resp = req
        .send()
        .map_err(|e| CliError::runtime_failure(format!("failed to fetch plugin catalog: {e}")))?;
    if !resp.status().is_success() {
        return Err(map_http_error(resp, "fetch plugin catalog"));
    }
    resp.json::<PluginCatalog>()
        .map_err(|e| CliError::runtime_failure(format!("invalid plugin catalog JSON: {e}")))
}

fn load_disabled_set(ctx: &RuntimeContext) -> HashSet<String> {
    let settings_path = resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
    load_settings_map(&settings_path)
        .map(|m| load_disabled_plugins_from_map(&m))
        .unwrap_or_default()
}

/// Scans `<data_dir>/plugins/` and returns all locally installed plugins.
pub fn scan_installed_plugins(ctx: &RuntimeContext) -> Vec<InstalledPluginItem> {
    let plugins_dir = ctx.layout.plugins_dir();
    let disabled = load_disabled_set(ctx);
    let mut installed = Vec::new();
    let Ok(entries) = fs::read_dir(&plugins_dir) else {
        return installed;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(dir_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if dir_name.starts_with('.') {
            continue;
        }
        let manifest = fs::read_to_string(path.join("plugin.json"))
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok());
        let id = manifest
            .as_ref()
            .and_then(|m| m.get("id"))
            .and_then(|v| v.as_str())
            .unwrap_or(dir_name)
            .to_string();
        let name = manifest
            .as_ref()
            .and_then(|m| m.get("name"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let version = manifest
            .as_ref()
            .and_then(|m| m.get("version"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let runtime = manifest
            .as_ref()
            .and_then(|m| m.get("runtime"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let capabilities = manifest
            .as_ref()
            .and_then(|m| m.get("capabilities"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let tools = manifest
            .as_ref()
            .and_then(|m| m.get("mcpTools"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|t| {
                        let name = t.get("name")?.as_str()?.trim();
                        if name.is_empty() {
                            return None;
                        }
                        let description = t
                            .get("description")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_string();
                        let explicit_write = t
                            .get("isWrite")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let cap_write = t
                            .get("capabilities")
                            .and_then(|v| v.as_array())
                            .is_some_and(|caps| {
                                caps.iter().any(|c| {
                                    matches!(
                                        c.as_str(),
                                        Some("analysis_write" | "project_write")
                                    )
                                })
                            });
                        Some(InstalledPluginToolSummary {
                            name: name.to_string(),
                            description,
                            is_write: explicit_write || cap_write,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let enabled = !disabled.iter().any(|d| d.eq_ignore_ascii_case(&id));
        installed.push(InstalledPluginItem {
            id,
            name,
            version,
            runtime,
            path: path.display().to_string(),
            enabled,
            capabilities,
            tools,
        });
    }
    installed.sort_by(|a, b| a.id.cmp(&b.id));
    installed
}

fn to_catalog_item(rel: &PluginRelease) -> PluginCatalogItem {
    let runtime = if rel.runtime.is_empty() {
        if rel.artifacts.values().any(|a| a.platform == "wasm") {
            "wasm".to_string()
        } else {
            "native".to_string()
        }
    } else {
        rel.runtime.clone()
    };
    let artifacts = rel
        .artifacts
        .iter()
        .map(|(target, art)| PluginArtifactSummary {
            target: target.clone(),
            platform: art.platform.clone(),
            filename: art.filename.clone(),
            size: art.size,
            sha256: art.sha256.clone(),
        })
        .collect();
    PluginCatalogItem {
        id: rel.id.clone(),
        name: rel.name.clone(),
        version: rel.version.clone(),
        runtime,
        publisher: rel.publisher.clone(),
        description: rel.description.clone(),
        changelog: rel.changelog.clone(),
        kind: if rel.kind.is_empty() {
            "plugin".to_string()
        } else {
            rel.kind.clone()
        },
        available: rel.available(),
        artifacts,
    }
}

fn cmd_search(
    ctx: &RuntimeContext,
    query: Option<&str>,
    runtime_filter: Option<&str>,
) -> Result<(), CliError> {
    if let Some(rt) = runtime_filter
        && !VALID_RUNTIMES.contains(&rt.to_ascii_lowercase().as_str())
    {
        return Err(CliError::invalid_usage(format!(
            "unsupported runtime '{rt}' (expected one of: native, wasm, luau, declarative)"
        )));
    }
    let catalog = fetch_catalog(ctx)?;
    let needle = query.map(|q| q.trim().to_ascii_lowercase());
    let rt_lc = runtime_filter.map(|r| r.trim().to_ascii_lowercase());

    let results: Vec<PluginCatalogItem> = catalog
        .plugins
        .iter()
        .map(to_catalog_item)
        .filter(|item| {
            if let Some(rt) = &rt_lc
                && !item.runtime.eq_ignore_ascii_case(rt)
            {
                return false;
            }
            if let Some(q) = &needle
                && !q.is_empty()
            {
                let hay = format!(
                    "{} {} {} {}",
                    item.id, item.name, item.description, item.publisher
                )
                .to_ascii_lowercase();
                if !hay.contains(q) {
                    return false;
                }
            }
            true
        })
        .collect();

    let payload = PluginSearchPayload {
        query: query.map(ToString::to_string),
        runtime: runtime_filter.map(ToString::to_string),
        platform: current_target_id_lossy(),
        results,
    };

    if ctx.output.json {
        return ctx.output.emit_json("plugins.search", &payload);
    }

    if payload.results.is_empty() {
        return ctx.output.emit_text("No matching plugins found.");
    }
    let lines: Vec<String> = payload
        .results
        .iter()
        .map(|p| {
            let avail = if p.available { "" } else { " [unavailable]" };
            format!(
                "{} v{} [{}]{avail} - {}",
                p.id, p.version, p.runtime, p.description
            )
        })
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_list(
    ctx: &RuntimeContext,
    only_installed: bool,
    include_available: bool,
) -> Result<(), CliError> {
    let plugins_dir = ctx.layout.plugins_dir();
    let installed = scan_installed_plugins(ctx);

    let available = if include_available {
        let catalog = fetch_catalog(ctx)?;
        Some(
            catalog
                .plugins
                .iter()
                .map(to_catalog_item)
                .collect::<Vec<_>>(),
        )
    } else {
        None
    };

    let payload = PluginListPayload {
        plugins_dir: plugins_dir.display().to_string(),
        installed,
        available,
    };
    if ctx.output.json {
        return ctx.output.emit_json("plugins.list", &payload);
    }

    let mut lines = Vec::new();
    if !include_available || only_installed {
        if payload.installed.is_empty() {
            lines.push("No plugins installed.".to_string());
        } else {
            lines.push("Installed plugins:".to_string());
            for item in &payload.installed {
                let state = if item.enabled { "enabled" } else { "disabled" };
                let ver = item.version.as_deref().unwrap_or("unknown");
                lines.push(format!("  {} ({ver}) [{state}]", item.id));
            }
        }
    }
    if let Some(avail) = &payload.available {
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.push("Available marketplace plugins:".to_string());
        if avail.is_empty() {
            lines.push("  (catalog empty)".to_string());
        } else {
            for item in avail {
                let installed_tag = if payload.installed.iter().any(|i| i.id == item.id) {
                    " [installed]"
                } else {
                    ""
                };
                lines.push(format!(
                    "  {} v{} [{}]{installed_tag}",
                    item.id, item.version, item.runtime
                ));
            }
        }
    }
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_info(ctx: &RuntimeContext, id: &str) -> Result<(), CliError> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err(CliError::invalid_usage("plugin id cannot be empty"));
    }

    let installed = scan_installed_plugins(ctx)
        .into_iter()
        .find(|p| p.id.eq_ignore_ascii_case(trimmed));

    let catalog = fetch_catalog(ctx).ok().and_then(|c| {
        c.plugins
            .into_iter()
            .find(|p| p.id.eq_ignore_ascii_case(trimmed) || p.slug.eq_ignore_ascii_case(trimmed))
            .map(|r| to_catalog_item(&r))
    });

    if installed.is_none() && catalog.is_none() {
        return Err(CliError::not_found(format!("plugin '{trimmed}' not found"))
            .with_remediation("Run `gdk plugins search` to browse available plugins."));
    }

    let canonical_id = installed
        .as_ref()
        .map(|i| i.id.clone())
        .or_else(|| catalog.as_ref().map(|c| c.id.clone()))
        .unwrap_or_else(|| trimmed.to_string());

    let payload = PluginInfoPayload {
        id: canonical_id,
        installed,
        catalog,
    };
    if ctx.output.json {
        return ctx.output.emit_json("plugins.info", &payload);
    }

    let mut lines = vec![format!("Plugin: {}", payload.id)];
    if let Some(inst) = &payload.installed {
        lines.push(format!(
            "  installed: {} ({}) [{}]",
            inst.version.as_deref().unwrap_or("unknown"),
            inst.path,
            if inst.enabled { "enabled" } else { "disabled" }
        ));
        if !inst.capabilities.is_empty() {
            lines.push(format!("  capabilities: {}", inst.capabilities.join(", ")));
        }
        if !inst.tools.is_empty() {
            lines.push(format!("  tools ({}):", inst.tools.len()));
            for tool in &inst.tools {
                let badge = if tool.is_write { "write" } else { "read" };
                if tool.description.is_empty() {
                    lines.push(format!("    - {} [{badge}]", tool.name));
                } else {
                    lines.push(format!(
                        "    - {} [{badge}]  {}",
                        tool.name, tool.description
                    ));
                }
            }
        }
    }
    if let Some(cat) = &payload.catalog {
        lines.push(format!("  name: {}", cat.name));
        lines.push(format!("  latest: {} ({})", cat.version, cat.runtime));
        if !cat.publisher.is_empty() {
            lines.push(format!("  publisher: {}", cat.publisher));
        }
        if !cat.description.is_empty() {
            lines.push(format!("  description: {}", cat.description));
        }
        if !cat.changelog.is_empty() {
            lines.push(format!("  changelog: {}", cat.changelog));
        }
        if !cat.artifacts.is_empty() {
            let targets: Vec<&str> = cat.artifacts.iter().map(|a| a.target.as_str()).collect();
            lines.push(format!("  artifacts: {}", targets.join(", ")));
        }
    }
    ctx.output.emit_text(&lines.join("\n"))
}

fn check_allowed_capabilities(
    declared: &[String],
    allow_capabilities: &[String],
) -> Result<(), CliError> {
    if allow_capabilities.is_empty() {
        return Ok(());
    }
    let allowed: HashSet<String> = allow_capabilities
        .iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let denied: Vec<&String> = declared
        .iter()
        .filter(|cap| !allowed.contains(&cap.to_ascii_lowercase()))
        .collect();
    if !denied.is_empty() {
        let list: Vec<&str> = denied.iter().map(|s| s.as_str()).collect();
        return Err(CliError::invalid_usage(format!(
            "plugin declares disallowed capabilities: {}",
            list.join(", ")
        ))
        .with_remediation(format!(
            "Re-run with `--allow-capabilities {}` to authorize them.",
            declared.join(",")
        )));
    }
    Ok(())
}

fn copy_dir_recursively(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("failed to create {}: {e}", dst.display()))?;
    let entries =
        fs::read_dir(src).map_err(|e| format!("failed to read {}: {e}", src.display()))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "target" || name_str == ".git" {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        let meta = fs::symlink_metadata(&from).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to copy symlink {}", from.display()));
        }
        if meta.is_dir() {
            copy_dir_recursively(&from, &to)?;
        } else if meta.is_file() {
            fs::copy(&from, &to).map_err(|e| format!("failed to copy {}: {e}", from.display()))?;
        }
    }
    Ok(())
}

fn commit_staged_plugin(
    ctx: &RuntimeContext,
    stage: StagingDir,
    id: &str,
    version: String,
    sha256: Option<String>,
    manifest_sha256: Option<String>,
    entry_sha256: Option<String>,
) -> Result<PluginInstallPayload, CliError> {
    let dest = ctx.layout.plugin_dir(id).map_err(CliError::invalid_usage)?;
    fs::create_dir_all(ctx.layout.plugins_dir())
        .map_err(|e| CliError::runtime_failure(format!("failed to create plugins dir: {e}")))?;

    let backup = if dest.exists() {
        Some(archive_plugin_dir(ctx.layout.root(), &dest).map_err(CliError::runtime_failure)?)
    } else {
        None
    };

    if let Err(err) = stage.commit_into(&dest) {
        if let Some(prev) = backup {
            let _ = fs::rename(&prev, &dest);
        }
        return Err(CliError::runtime_failure(err));
    }

    Ok(PluginInstallPayload {
        id: id.to_string(),
        version,
        path: dest.display().to_string(),
        sha256,
        manifest_sha256,
        entry_sha256,
        archived_previous: backup.map(|p| p.display().to_string()),
    })
}

fn install_from_local_dir(
    ctx: &RuntimeContext,
    dir: &Path,
    allow_capabilities: &[String],
) -> Result<PluginInstallPayload, CliError> {
    let verify = verify_plugin_dir(dir, false)?;
    if !verify.valid {
        return Err(CliError::invalid_usage(format!(
            "plugin verification failed: {}",
            verify.errors.join("; ")
        )));
    }
    check_allowed_capabilities(&verify.capabilities, allow_capabilities)?;
    let id = verify
        .id
        .ok_or_else(|| CliError::invalid_usage("plugin.json missing id"))?;
    let version = verify
        .version
        .ok_or_else(|| CliError::invalid_usage("plugin.json missing version"))?;

    let stage = StagingDir::create_in(ctx.layout.root(), ".plugin-stage")
        .map_err(CliError::runtime_failure)?;
    copy_dir_recursively(dir, stage.path()).map_err(CliError::runtime_failure)?;

    commit_staged_plugin(
        ctx,
        stage,
        &id,
        version,
        None,
        verify.manifest_sha256,
        verify.entry_sha256,
    )
}

#[derive(Default)]
struct ExpectedArchiveMeta<'a> {
    id: Option<&'a str>,
    version: Option<&'a str>,
    manifest_sha256: Option<&'a str>,
    entry: Option<&'a str>,
    entry_sha256: Option<&'a str>,
}

fn install_from_archive_bytes(
    ctx: &RuntimeContext,
    filename: &str,
    bytes: &[u8],
    expected: ExpectedArchiveMeta<'_>,
    allow_capabilities: &[String],
) -> Result<PluginInstallPayload, CliError> {
    let archive_sha = sha256_hex(bytes);
    let stage = StagingDir::create_in(ctx.layout.root(), ".plugin-stage")
        .map_err(CliError::runtime_failure)?;
    extract_archive_safely(filename, bytes, stage.path()).map_err(CliError::runtime_failure)?;

    let verify = verify_plugin_dir(stage.path(), true)?;
    if !verify.valid {
        return Err(CliError::runtime_failure(format!(
            "extracted plugin failed verification: {}",
            verify.errors.join("; ")
        )));
    }
    check_allowed_capabilities(&verify.capabilities, allow_capabilities)?;

    let id = verify
        .id
        .ok_or_else(|| CliError::runtime_failure("extracted plugin.json missing id"))?;
    let version = verify
        .version
        .ok_or_else(|| CliError::runtime_failure("extracted plugin.json missing version"))?;

    if let Some(exp_id) = expected.id
        && !id.eq_ignore_ascii_case(exp_id)
    {
        return Err(CliError::runtime_failure(format!(
            "plugin archive id mismatch (expected '{exp_id}', got '{id}')"
        )));
    }
    if let Some(exp_ver) = expected.version
        && version != exp_ver
    {
        return Err(CliError::runtime_failure(format!(
            "plugin archive version mismatch (expected '{exp_ver}', got '{version}')"
        )));
    }

    let manifest_bytes = fs::read(stage.path().join("plugin.json")).map_err(|e| {
        CliError::runtime_failure(format!("failed to read staged plugin.json: {e}"))
    })?;
    if let Some(exp_msha) = expected.manifest_sha256 {
        verify_sha256(&manifest_bytes, exp_msha, "plugin.json")
            .map_err(CliError::runtime_failure)?;
    }

    if let Some(exp_esha) = expected.entry_sha256
        && !exp_esha.trim().is_empty()
    {
        let entry_rel = expected
            .entry
            .or(verify.entry.as_deref())
            .ok_or_else(|| CliError::runtime_failure("plugin manifest missing entry file"))?;
        let rel = validate_relative_archive_path(Path::new(entry_rel))
            .map_err(CliError::runtime_failure)?;
        let entry_bytes = fs::read(stage.path().join(&rel)).map_err(|e| {
            CliError::runtime_failure(format!(
                "failed to read plugin entry '{}': {e}",
                rel.display()
            ))
        })?;
        verify_sha256(&entry_bytes, exp_esha, entry_rel).map_err(CliError::runtime_failure)?;
    }

    commit_staged_plugin(
        ctx,
        stage,
        &id,
        version,
        Some(archive_sha),
        verify.manifest_sha256,
        verify.entry_sha256,
    )
}

pub fn install_marketplace_plugin(
    ctx: &RuntimeContext,
    id: &str,
    version: Option<&str>,
    allow_capabilities: &[String],
) -> Result<PluginInstallPayload, CliError> {
    let platform = current_target_id_lossy();
    let mut url = format!(
        "{}/api/plugins/download?id={}&platform={}&format=json",
        ctx.origin,
        encode_query_value(id),
        encode_query_value(&platform),
    );
    if let Some(ver) = version {
        url.push_str("&version=");
        url.push_str(&encode_query_value(ver));
    }

    ctx.output
        .log_info(&format!("Resolving plugin '{id}' for {platform}..."));
    let client = build_client(120)?;
    let mut req = client.get(&url).header("Accept", "application/json");
    if let Some(token) = resolve_auth_token(&ctx.layout) {
        req = req.bearer_auth(token);
    }
    let meta_resp = req.send().map_err(|e| {
        CliError::runtime_failure(format!("failed to query plugin download endpoint: {e}"))
    })?;
    if !meta_resp.status().is_success() {
        return Err(map_http_error(meta_resp, "resolve plugin download"));
    }

    let desc: PluginDownloadDescriptor = meta_resp.json().map_err(|e| {
        CliError::runtime_failure(format!("invalid plugin download descriptor: {e}"))
    })?;

    if let Some(size) = desc.size
        && (size == 0 || size > MAX_PLUGIN_ARCHIVE_BYTES)
    {
        return Err(CliError::runtime_failure(format!(
            "unsupported plugin download size: {size} bytes"
        )));
    }

    ctx.output
        .log_info(&format!("Downloading {}...", desc.filename));
    let dl_resp = client.get(&desc.url).send().map_err(|e| {
        CliError::runtime_failure(format!("failed to download plugin archive: {e}"))
    })?;
    if !dl_resp.status().is_success() {
        return Err(map_http_error(dl_resp, "download plugin archive"));
    }
    let bytes = dl_resp.bytes().map_err(|e| {
        CliError::runtime_failure(format!("failed to read plugin archive bytes: {e}"))
    })?;

    if let Some(expected_size) = desc.size
        && bytes.len() as u64 != expected_size
    {
        return Err(CliError::runtime_failure(format!(
            "plugin download size mismatch for {} (expected {expected_size}, got {})",
            desc.filename,
            bytes.len()
        )));
    }
    verify_sha256(&bytes, &desc.sha256, &desc.filename).map_err(CliError::runtime_failure)?;

    install_from_archive_bytes(
        ctx,
        &desc.filename,
        &bytes,
        ExpectedArchiveMeta {
            id: Some(&desc.id),
            version: Some(&desc.version),
            manifest_sha256: desc.manifest_sha256.as_deref(),
            entry: desc.entry.as_deref(),
            entry_sha256: desc.entry_sha256.as_deref(),
        },
        allow_capabilities,
    )
}

fn cmd_install(
    ctx: &RuntimeContext,
    spec: &str,
    allow_capabilities: &[String],
) -> Result<(), CliError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(CliError::invalid_usage("plugin spec cannot be empty"));
    }

    let payload = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let parsed = url::Url::parse(trimmed)
            .map_err(|e| CliError::invalid_usage(format!("invalid plugin URL '{trimmed}': {e}")))?;
        if parsed.scheme() == "http" {
            let is_loopback = parsed.host_str().is_some_and(|h| {
                h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1"
            });
            if !is_loopback {
                return Err(CliError::invalid_usage(
                    "refusing to download plugin archive over insecure `http://` (use `https://`)",
                ));
            }
        }
        ctx.output
            .log_info(&format!("Downloading plugin archive from {trimmed}..."));
        let resp = build_client(120)?
            .get(parsed.as_str())
            .send()
            .map_err(|e| CliError::runtime_failure(format!("failed to download archive: {e}")))?;
        if !resp.status().is_success() {
            return Err(map_http_error(resp, "download plugin archive"));
        }
        let bytes = resp
            .bytes()
            .map_err(|e| CliError::runtime_failure(format!("failed to read archive bytes: {e}")))?;
        if bytes.len() as u64 > MAX_PLUGIN_ARCHIVE_BYTES {
            return Err(CliError::runtime_failure(format!(
                "plugin download exceeds maximum allowed size ({MAX_PLUGIN_ARCHIVE_BYTES} bytes)"
            )));
        }
        let filename = parsed
            .path_segments()
            .and_then(|mut segs| segs.next_back())
            .filter(|s| !s.is_empty())
            .unwrap_or("plugin.zip");
        install_from_archive_bytes(
            ctx,
            filename,
            &bytes,
            ExpectedArchiveMeta::default(),
            allow_capabilities,
        )?
    } else {
        let local_path = Path::new(trimmed);
        if local_path.is_dir() {
            install_from_local_dir(ctx, local_path, allow_capabilities)?
        } else if local_path.is_file() {
            let bytes = fs::read(local_path).map_err(|e| {
                CliError::runtime_failure(format!("failed to read {}: {e}", local_path.display()))
            })?;
            let filename = local_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("plugin.zip");
            install_from_archive_bytes(
                ctx,
                filename,
                &bytes,
                ExpectedArchiveMeta::default(),
                allow_capabilities,
            )?
        } else if trimmed.starts_with("./")
            || trimmed.starts_with(".\\")
            || trimmed.starts_with('/')
            || trimmed.contains('\\')
        {
            return Err(CliError::not_found(format!(
                "local plugin path does not exist: {trimmed}"
            )));
        } else {
            let (id, version) = match trimmed.split_once('@') {
                Some((i, v)) => (i.trim(), Some(v.trim()).filter(|s| !s.is_empty())),
                None => (trimmed, None),
            };
            validate_plugin_id(id).map_err(CliError::invalid_usage)?;
            install_marketplace_plugin(ctx, id, version, allow_capabilities)?
        }
    };

    if ctx.output.json {
        return ctx.output.emit_json("plugins.install", &payload);
    }
    ctx.output.emit_text(&format!(
        "Installed plugin {} v{} to {}",
        payload.id, payload.version, payload.path
    ))
}

pub fn update_plugins(
    ctx: &RuntimeContext,
    target_id: Option<&str>,
) -> Result<PluginUpdatePayload, CliError> {
    let installed = scan_installed_plugins(ctx);
    let catalog = fetch_catalog(ctx)?;

    let targets: Vec<InstalledPluginItem> = match target_id {
        Some(id) => {
            let found = installed
                .into_iter()
                .find(|p| p.id.eq_ignore_ascii_case(id))
                .ok_or_else(|| {
                    CliError::not_found(format!("plugin '{id}' is not installed"))
                        .with_remediation(format!("Run `gdk plugins install {id}` first."))
                })?;
            vec![found]
        }
        None => installed,
    };

    let mut updates = Vec::new();
    for item in targets {
        let Some(remote) = catalog
            .plugins
            .iter()
            .find(|r| r.id.eq_ignore_ascii_case(&item.id))
        else {
            updates.push(PluginUpdateItem {
                id: item.id,
                status: "skipped".to_string(),
                previous_version: item.version,
                new_version: None,
                detail: "not found in marketplace catalog".to_string(),
            });
            continue;
        };

        if item.version.as_deref() == Some(remote.version.as_str()) {
            updates.push(PluginUpdateItem {
                id: item.id,
                status: "up_to_date".to_string(),
                previous_version: item.version,
                new_version: Some(remote.version.clone()),
                detail: format!("already at v{}", remote.version),
            });
            continue;
        }

        let res = install_marketplace_plugin(ctx, &remote.id, Some(&remote.version), &[])?;
        updates.push(PluginUpdateItem {
            id: res.id,
            status: "updated".to_string(),
            previous_version: item.version,
            new_version: Some(res.version.clone()),
            detail: format!("updated to v{}", res.version),
        });
    }

    Ok(PluginUpdatePayload { updates })
}

fn cmd_update(ctx: &RuntimeContext, id: Option<&str>, all: bool) -> Result<(), CliError> {
    if id.is_none() && !all {
        return Err(CliError::invalid_usage(
            "specify a plugin `<id>` or pass `--all`",
        ));
    }
    let payload = update_plugins(ctx, if all { None } else { id })?;
    if ctx.output.json {
        return ctx.output.emit_json("plugins.update", &payload);
    }
    if payload.updates.is_empty() {
        return ctx.output.emit_text("No installed plugins to update.");
    }
    let lines: Vec<String> = payload
        .updates
        .iter()
        .map(|u| format!("{} [{}] {}", u.id, u.status, u.detail))
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_remove(ctx: &RuntimeContext, id: &str, purge: bool) -> Result<(), CliError> {
    let clean_id = validate_plugin_id(id.trim()).map_err(CliError::invalid_usage)?;
    let dest = ctx
        .layout
        .plugin_dir(clean_id)
        .map_err(CliError::invalid_usage)?;
    if !dest.is_dir() {
        return Err(CliError::not_found(format!(
            "plugin '{clean_id}' is not installed"
        )));
    }

    let archived_path = if purge {
        fs::remove_dir_all(&dest)
            .map_err(|e| CliError::runtime_failure(format!("failed to purge plugin: {e}")))?;
        None
    } else {
        let archived =
            archive_plugin_dir(ctx.layout.root(), &dest).map_err(CliError::runtime_failure)?;
        Some(archived.display().to_string())
    };

    let payload = PluginRemovePayload {
        id: clean_id.to_string(),
        archived_path,
        purged: purge,
    };
    if ctx.output.json {
        return ctx.output.emit_json("plugins.remove", &payload);
    }
    if payload.purged {
        ctx.output
            .emit_text(&format!("Permanently removed plugin {}", payload.id))
    } else {
        ctx.output.emit_text(&format!(
            "Archived plugin {} to {}",
            payload.id,
            payload.archived_path.as_deref().unwrap_or("")
        ))
    }
}

fn cmd_toggle(ctx: &RuntimeContext, id: &str, enable: bool) -> Result<(), CliError> {
    let clean_id = validate_plugin_id(id.trim()).map_err(CliError::invalid_usage)?;
    let dest = ctx
        .layout
        .plugin_dir(clean_id)
        .map_err(CliError::invalid_usage)?;
    if !dest.is_dir() {
        return Err(CliError::not_found(format!(
            "plugin '{clean_id}' is not installed"
        )));
    }

    let settings_path = resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
    let mut map = load_settings_map(&settings_path).map_err(CliError::runtime_failure)?;
    let mut disabled = load_disabled_plugins_from_map(&map);
    if enable {
        disabled.remove(clean_id);
    } else {
        disabled.insert(clean_id.to_string());
    }
    set_disabled_plugins_in_map(&mut map, &disabled);
    save_settings_map(&settings_path, &map).map_err(CliError::runtime_failure)?;

    let payload = PluginTogglePayload {
        id: clean_id.to_string(),
        enabled: enable,
        settings_file: settings_path.display().to_string(),
    };
    let command_id = if enable {
        "plugins.enable"
    } else {
        "plugins.disable"
    };
    if ctx.output.json {
        return ctx.output.emit_json(command_id, &payload);
    }
    ctx.output.emit_text(&format!(
        "Plugin {} is now {}",
        payload.id,
        if enable { "enabled" } else { "disabled" }
    ))
}

fn native_plugin_entry_filename(crate_name: &str) -> String {
    let stem = crate_name.replace('-', "_");
    #[cfg(target_os = "windows")]
    {
        format!("{stem}.dll")
    }
    #[cfg(target_os = "macos")]
    {
        format!("lib{stem}.dylib")
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        format!("lib{stem}.so")
    }
}

fn cmd_scaffold(
    ctx: &RuntimeContext,
    id: &str,
    template: PluginTemplate,
    dir: Option<&Path>,
) -> Result<(), CliError> {
    let clean_id = validate_plugin_id(id.trim()).map_err(CliError::invalid_usage)?;
    let out_dir = match dir {
        Some(p) => p.to_path_buf(),
        None => PathBuf::from(clean_id),
    };
    if out_dir.exists()
        && fs::read_dir(&out_dir)
            .map(|mut it| it.next().is_some())
            .unwrap_or(false)
    {
        return Err(CliError::invalid_usage(format!(
            "target directory '{}' already exists and is not empty",
            out_dir.display()
        )));
    }
    fs::create_dir_all(&out_dir).map_err(|e| {
        CliError::runtime_failure(format!("failed to create {}: {e}", out_dir.display()))
    })?;

    let crate_name = clean_id.replace('.', "-");
    let display_name = clean_id
        .split(['.', '-', '_'])
        .filter(|s| !s.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ");

    let mut created_files = Vec::new();
    let runtime_str;

    match template {
        PluginTemplate::Rust => {
            runtime_str = "native";
            let entry = native_plugin_entry_filename(&crate_name);
            let manifest = serde_json::json!({
                "apiVersion": gdk_api::API_VERSION,
                "id": clean_id,
                "name": display_name,
                "version": "0.1.0",
                "runtime": "native",
                "entry": entry,
                "publisher": "example.org",
                "description": format!("Native Rust GDK plugin ({clean_id})"),
                "capabilities": ["analysis_read"]
            });
            write_scaffold_file(
                &out_dir,
                "plugin.json",
                &serde_json::to_string_pretty(&manifest).unwrap(),
                &mut created_files,
            )?;
            write_scaffold_file(
                &out_dir,
                "Cargo.toml",
                &format!(
                    "[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[dependencies]\nserde = {{ version = \"1\", features = [\"derive\"] }}\nserde_json = \"1\"\n"
                ),
                &mut created_files,
            )?;
            write_scaffold_file(
                &out_dir,
                "src/lib.rs",
                "// Starter native GDK plugin entrypoint.\n\npub fn plugin_info() -> &'static str {\n    \"GDK native plugin scaffold\"\n}\n",
                &mut created_files,
            )?;
        }
        PluginTemplate::Wasm => {
            runtime_str = "wasm";
            let manifest = serde_json::json!({
                "apiVersion": gdk_api::API_VERSION,
                "id": clean_id,
                "name": display_name,
                "version": "0.1.0",
                "runtime": "wasm",
                "entry": "backend.wasm",
                "publisher": "example.org",
                "description": format!("Sandboxed WebAssembly GDK plugin ({clean_id})"),
                "capabilities": ["analysis_read"]
            });
            write_scaffold_file(
                &out_dir,
                "plugin.json",
                &serde_json::to_string_pretty(&manifest).unwrap(),
                &mut created_files,
            )?;
            write_scaffold_file(
                &out_dir,
                "Cargo.toml",
                &format!(
                    "[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\ncrate-type = [\"cdylib\"]\n"
                ),
                &mut created_files,
            )?;
            write_scaffold_file(
                &out_dir,
                "src/lib.rs",
                "// Starter wasm32-unknown-unknown GDK plugin.\n\n#[unsafe(no_mangle)]\npub extern \"C\" fn gdk_plugin_abi_version() -> u32 {\n    1\n}\n",
                &mut created_files,
            )?;
            // Minimal valid empty WebAssembly module header (`\0asm` + version 1).
            let wasm_path = out_dir.join("backend.wasm");
            fs::write(&wasm_path, [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]).map_err(
                |e| CliError::runtime_failure(format!("failed to write backend.wasm: {e}")),
            )?;
            created_files.push("backend.wasm".to_string());
        }
        PluginTemplate::Luau => {
            runtime_str = "luau";
            let manifest = serde_json::json!({
                "apiVersion": gdk_api::API_VERSION,
                "id": clean_id,
                "name": display_name,
                "version": "0.1.0",
                "runtime": "luau",
                "entry": "plugin.luau",
                "publisher": "example.org",
                "description": format!("Sandboxed Luau GDK plugin ({clean_id})"),
                "capabilities": ["analysis_read"]
            });
            write_scaffold_file(
                &out_dir,
                "plugin.json",
                &serde_json::to_string_pretty(&manifest).unwrap(),
                &mut created_files,
            )?;
            write_scaffold_file(
                &out_dir,
                "plugin.luau",
                "-- Starter Luau GDK plugin\nlocal M = {}\n\nfunction M.on_load(ctx)\n    return { ok = true, plugin = \"luau\" }\nend\n\nreturn M\n",
                &mut created_files,
            )?;
        }
    }

    let payload = PluginScaffoldPayload {
        id: clean_id.to_string(),
        template: runtime_str.to_string(),
        path: out_dir.display().to_string(),
        files: created_files,
    };
    if ctx.output.json {
        return ctx.output.emit_json("plugins.scaffold", &payload);
    }
    ctx.output.emit_text(&format!(
        "Scaffolded {} plugin '{}' at {} ({} files)",
        payload.template,
        payload.id,
        payload.path,
        payload.files.len()
    ))
}

fn write_scaffold_file(
    root: &Path,
    rel: &str,
    content: &str,
    created: &mut Vec<String>,
) -> Result<(), CliError> {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| CliError::runtime_failure(format!("failed to create dir: {e}")))?;
    }
    fs::write(&path, content)
        .map_err(|e| CliError::runtime_failure(format!("failed to write {rel}: {e}")))?;
    created.push(rel.to_string());
    Ok(())
}

/// Validates a plugin directory (or `plugin.json` file) for manifest schema,
/// ABI/runtime compatibility, capabilities, and entry artifact integrity.
pub fn verify_plugin_dir(path: &Path, strict: bool) -> Result<PluginVerifyPayload, CliError> {
    let (dir, manifest_path) = if path.is_file()
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("plugin.json"))
    {
        (
            path.parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf(),
            path.to_path_buf(),
        )
    } else if path.is_dir() {
        (path.to_path_buf(), path.join("plugin.json"))
    } else {
        return Err(CliError::not_found(format!(
            "plugin path does not exist: {}",
            path.display()
        )));
    };

    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if !manifest_path.is_file() {
        return Ok(PluginVerifyPayload {
            path: dir.display().to_string(),
            valid: false,
            id: None,
            version: None,
            runtime: None,
            api_version: None,
            entry: None,
            capabilities: Vec::new(),
            manifest_sha256: None,
            entry_sha256: None,
            errors: vec![format!("missing {}", manifest_path.display())],
            warnings,
        });
    }

    let manifest_bytes = fs::read(&manifest_path).map_err(|e| {
        CliError::runtime_failure(format!("failed to read {}: {e}", manifest_path.display()))
    })?;
    let manifest_sha = Some(sha256_hex(&manifest_bytes));

    let parsed: Value = match serde_json::from_slice(&manifest_bytes) {
        Ok(v) => v,
        Err(e) => {
            return Ok(PluginVerifyPayload {
                path: dir.display().to_string(),
                valid: false,
                id: None,
                version: None,
                runtime: None,
                api_version: None,
                entry: None,
                capabilities: Vec::new(),
                manifest_sha256: manifest_sha,
                entry_sha256: None,
                errors: vec![format!("invalid JSON in plugin.json: {e}")],
                warnings,
            });
        }
    };
    if !parsed.is_object() {
        return Ok(PluginVerifyPayload {
            path: dir.display().to_string(),
            valid: false,
            id: None,
            version: None,
            runtime: None,
            api_version: None,
            entry: None,
            capabilities: Vec::new(),
            manifest_sha256: manifest_sha,
            entry_sha256: None,
            errors: vec!["plugin.json root must be a JSON object".to_string()],
            warnings,
        });
    }

    let api_version = parsed
        .get("apiVersion")
        .and_then(|v| v.as_u64())
        .and_then(|n| u32::try_from(n).ok());
    match api_version {
        Some(v) if v == gdk_api::API_VERSION => {}
        Some(v) => errors.push(format!(
            "unsupported apiVersion {v} (expected {})",
            gdk_api::API_VERSION
        )),
        None => errors.push("missing or invalid integer field `apiVersion`".to_string()),
    }

    let id = parsed
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    match &id {
        Some(i) => {
            if let Err(err) = validate_plugin_id(i) {
                errors.push(err);
            }
        }
        None => errors.push("missing required field `id`".to_string()),
    }

    if parsed
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .is_none_or(|s| s.is_empty())
    {
        errors.push("missing required field `name`".to_string());
    }

    let version = parsed
        .get("version")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    match &version {
        Some(v) => {
            if let Err(err) = validate_version(v) {
                errors.push(err);
            }
        }
        None => errors.push("missing required field `version`".to_string()),
    }

    let runtime = parsed
        .get("runtime")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "declarative".to_string());
    if !VALID_RUNTIMES.contains(&runtime.as_str()) {
        errors.push(format!(
            "unsupported runtime '{runtime}' (expected one of: native, wasm, luau, declarative)"
        ));
    }

    let mut capabilities = Vec::new();
    if let Some(caps_val) = parsed.get("capabilities") {
        match caps_val.as_array() {
            Some(arr) => {
                for item in arr {
                    if let Some(cap_str) = item.as_str() {
                        match serde_json::from_value::<gdk_api::Capability>(item.clone()) {
                            Ok(_) => capabilities.push(cap_str.to_string()),
                            Err(_) => errors.push(format!("unknown capability '{cap_str}'")),
                        }
                    } else {
                        errors.push("capabilities entries must be strings".to_string());
                    }
                }
            }
            None => errors.push("`capabilities` must be an array of capability names".to_string()),
        }
    }

    let entry = parsed
        .get("entry")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let mut entry_sha256 = None;
    if runtime != "declarative" {
        match &entry {
            None => errors.push(format!("runtime '{runtime}' requires an `entry` path")),
            Some(rel_str) => match validate_relative_archive_path(Path::new(rel_str)) {
                Err(err) => errors.push(err),
                Ok(rel) => {
                    let entry_path = dir.join(&rel);
                    if entry_path.is_file() {
                        match fs::read(&entry_path) {
                            Ok(bytes) => {
                                entry_sha256 = Some(sha256_hex(&bytes));
                                if runtime == "wasm" && (bytes.len() < 8 || &bytes[..4] != b"\0asm")
                                {
                                    errors.push(format!(
                                        "entry '{}' is not a valid WebAssembly module (missing \\0asm magic)",
                                        rel.display()
                                    ));
                                } else if runtime == "luau" && std::str::from_utf8(&bytes).is_err()
                                {
                                    errors.push(format!(
                                        "Luau entry '{}' is not valid UTF-8",
                                        rel.display()
                                    ));
                                }
                            }
                            Err(e) => errors.push(format!(
                                "failed to read entry '{}': {e}",
                                entry_path.display()
                            )),
                        }
                    } else if runtime == "native"
                        && !strict
                        && dir.join("Cargo.toml").is_file()
                        && dir.join("src").join("lib.rs").is_file()
                    {
                        warnings.push(format!(
                            "native entry '{}' not built yet; run `cargo build --release` before packaging",
                            rel.display()
                        ));
                    } else {
                        errors.push(format!(
                            "declared entry file '{}' does not exist",
                            rel.display()
                        ));
                    }
                }
            },
        }
    }

    Ok(PluginVerifyPayload {
        path: dir.display().to_string(),
        valid: errors.is_empty(),
        id,
        version,
        runtime: Some(runtime),
        api_version,
        entry,
        capabilities,
        manifest_sha256: manifest_sha,
        entry_sha256,
        errors,
        warnings,
    })
}

fn cmd_verify(ctx: &RuntimeContext, path: &Path, strict: bool) -> Result<(), CliError> {
    let payload = verify_plugin_dir(path, strict)?;
    if payload.valid {
        if ctx.output.json {
            return ctx.output.emit_json("plugins.verify", &payload);
        }
        ctx.output.emit_text(&format!(
            "OK: {} v{} [{}] ({})",
            payload.id.as_deref().unwrap_or("unknown"),
            payload.version.as_deref().unwrap_or("unknown"),
            payload.runtime.as_deref().unwrap_or("unknown"),
            payload.path
        ))?;
        for w in &payload.warnings {
            ctx.output.log_warn(w);
        }
        return Ok(());
    }

    if !ctx.output.json {
        for err in &payload.errors {
            ctx.output.log_warn(err);
        }
    }
    let mut cli_err = CliError::invalid_usage(format!(
        "plugin verification failed with {} error(s): {}",
        payload.errors.len(),
        payload.errors.join("; ")
    ));
    if let Ok(details) = serde_json::to_value(&payload) {
        cli_err = cli_err.with_details(details);
    }
    Err(cli_err)
}
