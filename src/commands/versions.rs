//! Multi-version binary snapshot and function recovery commands (`gdk versions list|commit|diff|recover`)
//! backed dynamically by the active `gdk-engine` MCP tool router.

use std::path::{Path, PathBuf};

use gdk_api::{AnalysisOptions, McpSettings};
use serde_json::{Value, json};

use crate::RuntimeContext;
use crate::cli::{RecoveryPresetArg, RecoveryScopeArg, VersionsCommand};
use crate::commands::dissect::load_active_engine;
use crate::output::CliError;
use crate::schema::VersionsResultPayload;

pub fn dispatch(ctx: &RuntimeContext, action: VersionsCommand) -> Result<(), CliError> {
    match action {
        VersionsCommand::List { project, lineage } => cmd_list(ctx, &project, lineage.as_deref()),
        VersionsCommand::Commit {
            project,
            binary,
            lineage,
            tag,
            notes,
            no_signatures,
        } => cmd_commit(
            ctx,
            &project,
            &binary,
            lineage.as_deref(),
            tag.as_deref(),
            notes.as_deref(),
            !no_signatures,
        ),
        VersionsCommand::Diff {
            project,
            from,
            to,
            lineage,
        } => cmd_diff(ctx, &project, &from, &to, lineage.as_deref()),
        VersionsCommand::Recover {
            target,
            baseline,
            project,
            lineage,
            from,
            preset,
            scope,
            no_plugin_anchors,
            apply,
            limit,
        } => cmd_recover(
            ctx,
            &target,
            baseline.as_deref(),
            project.as_deref(),
            lineage.as_deref(),
            &from,
            preset,
            scope,
            !no_plugin_anchors,
            apply,
            limit,
        ),
    }
}

fn resolve_project_dir(ctx: &RuntimeContext, spec: &str) -> Result<PathBuf, CliError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(CliError::invalid_usage(
            "project name or path cannot be empty",
        ));
    }
    let direct = PathBuf::from(trimmed);
    if direct.is_file() {
        return Ok(direct.parent().map(Path::to_path_buf).unwrap_or(direct));
    }
    if direct.is_dir() {
        return Ok(direct);
    }
    let named = ctx.layout.projects_dir().join(trimmed);
    if named.is_dir() {
        return Ok(named);
    }
    Err(
        CliError::not_found(format!("GDK project '{trimmed}' not found"))
            .with_remediation("Run `gdk project list` to inspect available projects."),
    )
}

fn create_tool_runner(
    ctx: &RuntimeContext,
    read_only: bool,
    attach_plugins: bool,
) -> Result<
    (
        gdk_api::Engine,
        gdk_api::McpServer,
        Option<gdk_api::PluginManager>,
        String,
    ),
    CliError,
> {
    let (engine, active) = load_active_engine(ctx)?;
    let settings = McpSettings {
        read_only,
        ..McpSettings::default()
    };
    let server = engine
        .mcp_server(settings)
        .map_err(CliError::from_api_error)?;
    let plugins = if attach_plugins {
        let mut mgr = engine.plugins();
        let _ = mgr.discover();
        let _ = server.attach_plugins(&mut mgr);
        Some(mgr)
    } else {
        None
    };
    Ok((engine, server, plugins, active.version))
}

fn emit_versions_result(
    ctx: &RuntimeContext,
    command_id: &str,
    engine_version: String,
    result: Value,
    human_summary: String,
) -> Result<(), CliError> {
    if ctx.output.json {
        let payload = VersionsResultPayload {
            engine_version,
            result,
        };
        return ctx.output.emit_json(command_id, &payload);
    }
    ctx.output.emit_text(&human_summary)
}

fn cmd_list(ctx: &RuntimeContext, project: &str, lineage: Option<&str>) -> Result<(), CliError> {
    let project_dir = resolve_project_dir(ctx, project)?;
    let (_engine, server, _plugins, ver) = create_tool_runner(ctx, true, false)?;
    let mut args = json!({
        "projectPath": project_dir.display().to_string(),
    });
    if let Some(l) = lineage {
        args["lineageId"] = json!(l);
    }
    let res = server
        .call_tool("list_binary_versions", args)
        .map_err(CliError::from_api_error)?;

    let mut lines = Vec::new();
    if let Some(arr) = res.get("lineages").and_then(Value::as_array) {
        if arr.is_empty() {
            lines.push(format!(
                "No version snapshots found in {}.",
                project_dir.display()
            ));
        } else {
            for lin in arr {
                let lid = lin["lineageId"].as_str().unwrap_or("binary");
                let count = lin["commitCount"].as_u64().unwrap_or(0);
                let head = lin["headVersionId"].as_str().unwrap_or("none");
                lines.push(format!("Lineage `{lid}` — {count} commit(s), HEAD={head}"));
                if let Some(commits) = lin.get("commits").and_then(Value::as_array) {
                    for c in commits {
                        let seq = c["sequence"].as_u64().unwrap_or(0);
                        let vid = c["version_id"].as_str().unwrap_or("");
                        let tag = c["tag"]
                            .as_str()
                            .map(|t| format!(" [{t}]"))
                            .unwrap_or_default();
                        lines.push(format!("  v{seq} {vid}{tag}"));
                    }
                }
            }
        }
    }
    emit_versions_result(ctx, "versions.list", ver, res, lines.join("\n"))
}

fn cmd_commit(
    ctx: &RuntimeContext,
    project: &str,
    binary: &Path,
    lineage: Option<&str>,
    tag: Option<&str>,
    notes: Option<&str>,
    generate_signatures: bool,
) -> Result<(), CliError> {
    if !binary.is_file() {
        return Err(CliError::not_found(format!(
            "binary does not exist: {}",
            binary.display()
        )));
    }
    let project_dir = resolve_project_dir(ctx, project)?;
    let (engine, server, _plugins, ver) = create_tool_runner(ctx, false, false)?;
    let mut image = engine.open(binary).map_err(CliError::from_api_error)?;
    image
        .analyze_with_options(AnalysisOptions::default(), |_, _, _, _| {})
        .map_err(CliError::from_api_error)?;
    let bin_id = server
        .register_workspace_image(&image)
        .map_err(CliError::from_api_error)?;

    let mut args = json!({
        "projectPath": project_dir.display().to_string(),
        "binaryId": bin_id,
        "generateSignatures": generate_signatures,
    });
    if let Some(l) = lineage {
        args["lineageId"] = json!(l);
    }
    if let Some(t) = tag {
        args["tag"] = json!(t);
    }
    if let Some(n) = notes {
        args["notes"] = json!(n);
    }

    let res = server
        .call_tool("commit_binary_snapshot", args)
        .map_err(CliError::from_api_error)?;
    let summary = format!(
        "Committed snapshot v{} ({}) in lineage `{}` -> {}",
        res["sequence"].as_u64().unwrap_or(0),
        res["versionId"].as_str().unwrap_or(""),
        res["lineageId"].as_str().unwrap_or(""),
        res["commitDir"].as_str().unwrap_or(""),
    );
    emit_versions_result(ctx, "versions.commit", ver, res, summary)
}

fn cmd_diff(
    ctx: &RuntimeContext,
    project: &str,
    from: &str,
    to: &str,
    lineage: Option<&str>,
) -> Result<(), CliError> {
    let project_dir = resolve_project_dir(ctx, project)?;
    let (_engine, server, _plugins, ver) = create_tool_runner(ctx, true, false)?;
    let mut args = json!({
        "projectPath": project_dir.display().to_string(),
        "fromRef": from,
        "toRef": to,
    });
    if let Some(l) = lineage {
        args["lineageId"] = json!(l);
    }
    let res = server
        .call_tool("diff_binary_versions", args)
        .map_err(CliError::from_api_error)?;
    let d = &res["annotationDeltaSummary"];
    let summary = format!(
        "Version diff `{}` ({from}..{to}): binaryChanged={} | +{} added, -{} removed, ~{} modified",
        res["lineageId"].as_str().unwrap_or(""),
        res["binaryChanged"].as_bool().unwrap_or(false),
        d["added"].as_u64().unwrap_or(0),
        d["removed"].as_u64().unwrap_or(0),
        d["modified"].as_u64().unwrap_or(0),
    );
    emit_versions_result(ctx, "versions.diff", ver, res, summary)
}

#[allow(clippy::too_many_arguments)]
fn cmd_recover(
    ctx: &RuntimeContext,
    target_path: &Path,
    baseline_path: Option<&Path>,
    project: Option<&str>,
    lineage: Option<&str>,
    from_ref: &str,
    preset: RecoveryPresetArg,
    scope: Option<RecoveryScopeArg>,
    enable_plugin_anchors: bool,
    apply: bool,
    limit: usize,
) -> Result<(), CliError> {
    if !target_path.is_file() {
        return Err(CliError::not_found(format!(
            "target binary does not exist: {}",
            target_path.display()
        )));
    }
    let project_dir = project.map(|p| resolve_project_dir(ctx, p)).transpose()?;

    let (engine, server, _plugins, ver) = create_tool_runner(ctx, !apply, enable_plugin_anchors)?;

    let mut target_img = engine.open(target_path).map_err(CliError::from_api_error)?;
    target_img
        .analyze_with_options(AnalysisOptions::default(), |_, _, _, _| {})
        .map_err(CliError::from_api_error)?;
    let target_id = server
        .register_workspace_image(&target_img)
        .map_err(CliError::from_api_error)?;

    let baseline_id = if let Some(bp) = baseline_path {
        if !bp.is_file() {
            return Err(CliError::not_found(format!(
                "baseline binary does not exist: {}",
                bp.display()
            )));
        }
        let mut base_img = engine.open(bp).map_err(CliError::from_api_error)?;
        base_img
            .analyze_with_options(AnalysisOptions::default(), |_, _, _, _| {})
            .map_err(CliError::from_api_error)?;
        Some(
            server
                .register_workspace_image(&base_img)
                .map_err(CliError::from_api_error)?,
        )
    } else {
        None
    };

    let mut args = json!({
        "targetBinaryId": target_id,
        "versionRef": from_ref,
        "preset": preset.as_key(),
        "collectPluginAnchors": enable_plugin_anchors,
        "apply": apply,
        "limit": limit.clamp(1, 50_000),
    });
    if let Some(pdir) = project_dir {
        args["projectPath"] = json!(pdir.display().to_string());
    }
    if let Some(l) = lineage {
        args["lineageId"] = json!(l);
    }
    if let Some(bid) = baseline_id {
        args["baselineBinaryId"] = json!(bid);
    }
    if let Some(sc) = scope {
        args["scope"] = json!(sc.as_key());
    }

    let res = server
        .call_tool("recover_annotations_from_version", args)
        .map_err(CliError::from_api_error)?;
    let s = &res["summary"];
    let summary = format!(
        "Recovery ({}) complete in {} ms: auto={} | review={} | ambiguous={} | unmatched={} | applied={}",
        preset.as_key(),
        s["elapsedMs"].as_u64().unwrap_or(0),
        s["autoAppliedCount"].as_u64().unwrap_or(0),
        s["needsReviewCount"].as_u64().unwrap_or(0),
        s["ambiguousCount"].as_u64().unwrap_or(0),
        s["unmatchedCount"].as_u64().unwrap_or(0),
        s["appliedCount"].as_u64().unwrap_or(0),
    );
    emit_versions_result(ctx, "versions.recover", ver, res, summary)
}
