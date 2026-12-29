//! `gdk skill install` — idempotent installation of the official GDK agent skill (`SKILL.md`).

use std::fs;
use std::path::{Path, PathBuf};

use crate::RuntimeContext;
use crate::cli::{InstallScope, SkillCommand, SkillTarget};
use crate::commands::mcp::{create_backup_file, resolve_user_home};
use crate::output::CliError;
use crate::schema::{SkillInstallItem, SkillInstallPayload};

/// Ultra-thin Blood-style bootstrap skill (`SKILL.md`) shipped inside `gdk-cli`.
pub const OFFICIAL_GDK_SKILL_MD: &str = r#"---
name: gdk
description: Operate the GDK headless reverse-engineering CLI (`gdk`), warm multi-binary sessions, and progressive `gdk guide` documentation.
---

# GDK Reverse-Engineering CLI

- Always pass `--json --yes` in agent shells (`stdout` is strict JSON; logs go to `stderr`).
- Discover workflows and installed plugin guides on demand via `gdk guide` and `gdk guide list` (never guess flags).
- Run `gdk open <binary-or-project.gdkp> [--name <alias>] --json` to open a warm headless session, inspect active sessions with `gdk sessions --json`, persist edits with `gdk save --json`, and finish with `gdk close --json`.
- Target concurrent sessions explicitly with `--session <id|name>` or `GDK_SESSION`.
"#;

pub fn dispatch(ctx: &RuntimeContext, action: SkillCommand) -> Result<(), CliError> {
    match action {
        SkillCommand::Install {
            target,
            scope,
            dry_run,
            dir,
        } => cmd_install(ctx, target, scope, dry_run, dir.as_deref()),
    }
}

fn resolve_skill_file(target: SkillTarget, scope: InstallScope) -> Result<PathBuf, CliError> {
    let base = match scope {
        InstallScope::User => resolve_user_home()?,
        InstallScope::Project => std::env::current_dir().map_err(|e| {
            CliError::runtime_failure(format!("could not read current directory: {e}"))
        })?,
    };
    let path = match (target, scope) {
        (SkillTarget::Claude, _) => base
            .join(".claude")
            .join("skills")
            .join("gdk")
            .join("SKILL.md"),
        (SkillTarget::Cursor, _) => base
            .join(".cursor")
            .join("skills")
            .join("gdk")
            .join("SKILL.md"),
        (SkillTarget::Codex, _) => base
            .join(".codex")
            .join("skills")
            .join("gdk")
            .join("SKILL.md"),
        (SkillTarget::Antigravity, InstallScope::User) => base
            .join(".gemini")
            .join("config")
            .join("skills")
            .join("gdk")
            .join("SKILL.md"),
        (SkillTarget::Antigravity, InstallScope::Project) => base
            .join(".gemini")
            .join("skills")
            .join("gdk")
            .join("SKILL.md"),
        (SkillTarget::All, _) => unreachable!("expanded before path resolution"),
    };
    Ok(path)
}

fn install_single_skill(
    label: &str,
    dest: PathBuf,
    dry_run: bool,
) -> Result<SkillInstallItem, CliError> {
    let existing = fs::read_to_string(&dest).ok();
    let changed = existing.as_deref() != Some(OFFICIAL_GDK_SKILL_MD);
    let mut backup_path = None;

    if changed && !dry_run {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                CliError::runtime_failure(format!("failed to create {}: {e}", parent.display()))
            })?;
        }
        if existing.is_some() {
            backup_path = Some(create_backup_file(&dest)?.display().to_string());
        }
        fs::write(&dest, OFFICIAL_GDK_SKILL_MD).map_err(|e| {
            CliError::runtime_failure(format!("failed to write {}: {e}", dest.display()))
        })?;
    }

    Ok(SkillInstallItem {
        target: label.to_string(),
        path: dest.display().to_string(),
        backup_path,
        changed,
    })
}

fn cmd_install(
    ctx: &RuntimeContext,
    target: SkillTarget,
    scope: InstallScope,
    dry_run: bool,
    dir_override: Option<&Path>,
) -> Result<(), CliError> {
    let mut installed = Vec::new();

    if let Some(dir) = dir_override {
        let dest = if dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("SKILL.md"))
        {
            dir.to_path_buf()
        } else {
            dir.join("gdk").join("SKILL.md")
        };
        installed.push(install_single_skill("custom", dest, dry_run)?);
    } else {
        let targets: Vec<SkillTarget> = match target {
            SkillTarget::All => vec![
                SkillTarget::Claude,
                SkillTarget::Cursor,
                SkillTarget::Codex,
                SkillTarget::Antigravity,
            ],
            other => vec![other],
        };
        for t in targets {
            let dest = resolve_skill_file(t, scope)?;
            installed.push(install_single_skill(t.as_str(), dest, dry_run)?);
        }
    }

    let payload = SkillInstallPayload {
        scope: scope.as_str().to_string(),
        dry_run,
        installed,
    };

    if ctx.output.json {
        return ctx.output.emit_json("skill.install", &payload);
    }

    let lines: Vec<String> = payload
        .installed
        .iter()
        .map(|item| {
            let verb = if dry_run {
                if item.changed {
                    "would install"
                } else {
                    "already up to date"
                }
            } else if item.changed {
                "installed"
            } else {
                "up to date"
            };
            format!("{:<12} [{verb}] {}", item.target, item.path)
        })
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}
