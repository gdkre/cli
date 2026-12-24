//! Thin local GDK project inspection commands (`gdk project list`, `gdk project info`).

use std::fs;
use std::path::{Path, PathBuf};

use crate::RuntimeContext;
use crate::cli::ProjectCommand;
use crate::output::CliError;
use crate::schema::{ProjectInfoPayload, ProjectItem, ProjectListPayload};

pub fn dispatch(ctx: &RuntimeContext, action: ProjectCommand) -> Result<(), CliError> {
    match action {
        ProjectCommand::List => cmd_list(ctx),
        ProjectCommand::Info { target } => cmd_info(ctx, &target),
    }
}

fn inspect_project_path(path: &Path) -> Option<ProjectItem> {
    let project_file = if path.is_file()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("gdkp"))
    {
        path.to_path_buf()
    } else if path.is_dir() {
        let candidate = path.join("project.gdkp");
        if candidate.is_file() {
            candidate
        } else {
            fs::read_dir(path)
                .ok()?
                .flatten()
                .map(|e| e.path())
                .find(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("gdkp"))
                })?
        }
    } else {
        return None;
    };

    let meta = fs::metadata(&project_file).ok()?;
    let default_name = project_file
        .parent()
        .and_then(|p| p.file_name())
        .or_else(|| project_file.file_stem())
        .and_then(|n| n.to_str())
        .unwrap_or("project")
        .to_string();

    let parsed = fs::read_to_string(&project_file)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok());
    let name = parsed
        .as_ref()
        .and_then(|v| v.get("name").and_then(|s| s.as_str()))
        .map(ToString::to_string)
        .unwrap_or(default_name);

    Some(ProjectItem {
        name,
        path: project_file.display().to_string(),
        size_bytes: meta.len(),
    })
}

fn scan_projects(ctx: &RuntimeContext) -> Vec<ProjectItem> {
    let dir = ctx.layout.projects_dir();
    let mut projects = Vec::new();
    let Ok(entries) = fs::read_dir(&dir) else {
        return projects;
    };
    for entry in entries.flatten() {
        if let Some(item) = inspect_project_path(&entry.path()) {
            projects.push(item);
        }
    }
    projects.sort_by(|a, b| a.name.cmp(&b.name));
    projects
}

fn cmd_list(ctx: &RuntimeContext) -> Result<(), CliError> {
    let projects_dir = ctx.layout.projects_dir();
    let projects = scan_projects(ctx);
    let payload = ProjectListPayload {
        projects_dir: projects_dir.display().to_string(),
        projects,
    };
    if ctx.output.json {
        return ctx.output.emit_json("project.list", &payload);
    }
    if payload.projects.is_empty() {
        return ctx.output.emit_text(&format!(
            "No GDK projects found in {}.",
            payload.projects_dir
        ));
    }
    let lines: Vec<String> = payload
        .projects
        .iter()
        .map(|p| format!("{} ({} bytes) - {}", p.name, p.size_bytes, p.path))
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_info(ctx: &RuntimeContext, target: &str) -> Result<(), CliError> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(CliError::invalid_usage(
            "project name or path cannot be empty",
        ));
    }
    let candidate = PathBuf::from(trimmed);
    let found = if candidate.exists() {
        inspect_project_path(&candidate)
    } else {
        scan_projects(ctx)
            .into_iter()
            .find(|p| p.name.eq_ignore_ascii_case(trimmed))
            .or_else(|| inspect_project_path(&ctx.layout.projects_dir().join(trimmed)))
    };

    let Some(project) = found else {
        return Err(
            CliError::not_found(format!("GDK project '{trimmed}' not found"))
                .with_remediation("Run `gdk project list --json` to list local projects."),
        );
    };

    let payload = ProjectInfoPayload { project };
    if ctx.output.json {
        return ctx.output.emit_json("project.info", &payload);
    }
    ctx.output.emit_text(&format!(
        "Project: {}\n  path: {}\n  size: {} bytes",
        payload.project.name, payload.project.path, payload.project.size_bytes
    ))
}
