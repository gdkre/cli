//! `gdk skill install` — idempotent installation of the official GDK agent skill (`SKILL.md`).

use std::fs;
use std::path::{Path, PathBuf};

use crate::RuntimeContext;
use crate::cli::{InstallScope, SkillCommand, SkillTarget};
use crate::commands::mcp::{create_backup_file, resolve_user_home};
use crate::output::CliError;
use crate::schema::{SkillInstallItem, SkillInstallPayload};

/// Official GDK agent skill (`SKILL.md`) shipped directly inside `gdk-cli`.
pub const OFFICIAL_GDK_SKILL_MD: &str = r#"---
name: gdk
description: Operate the GDK CLI toolchain, MCP reverse-engineering server, WinDbg-style console, and Rhai/Python scripting workflows for binary analysis and debugging.
---

# GDK Reverse-Engineering & Toolchain Skill

Use `gdk` (`gdk-cli`) and the GDK MCP server (`http://127.0.0.1:47325/mcp` or `gdk mcp stdio`) to inspect binaries, manage toolchains/plugins, and automate reverse-engineering tasks.

## 1. Agent-First CLI Contract
- Always pass `--json` for machine-readable output on `stdout` (logs go strictly to `stderr`).
- Always pass `--non-interactive` (`--yes`) in automated shells so commands never block on prompts.
- Discover commands and exact JSON Schemas before guessing flags or output shapes:
  ```bash
  gdk commands --json
  gdk schema plugins.install
  gdk doctor --json
  ```
- Deterministic exit codes:
  - `0` — Success
  - `2` — Invalid usage / arguments
  - `3` — Authentication or license required (`gdk auth login`)
  - `4` — Resource, version, symbol, or plugin not found
  - `5` — Engine / runtime / analysis failure

## 2. Toolchain, Auth & Plugin Setup
```bash
# Diagnose environment and follow remediation commands
gdk doctor --json

# Authenticate (headless CI/agent or browser)
gdk auth login --api-key "$GDK_API_KEY" --json
gdk auth status --json

# Manage gdk-engine and gdk-desktop versions
gdk engine list --remote --json
gdk engine install latest --json
gdk engine use <version> --json

# Manage plugins
gdk plugins search --json
gdk plugins install <plugin-id> --json
gdk plugins verify ./my-plugin --json
```

## 3. Unified Dot-Scoped Configuration
Settings live in `<data_dir>/config/settings.json` using flat dot-scoped keys shared between GDK CLI and GDK Desktop:
```bash
gdk config list --json
gdk config get mcp.port --json
gdk config set mcp.readOnly true --json
```

## 4. MCP Reverse-Engineering Workflows
- Configure your agent host automatically: `gdk mcp install <claude|cursor|codex|antigravity|windsurf>`
- Probe server health: `gdk mcp diagnose --json`
- Start a headless server: `gdk mcp serve` or `gdk mcp stdio`
- Core analysis tools: `open_binary`, `get_image_summary`, `list_sections`, `list_functions`, `list_strings`, `find_references`, `disassemble_function`, `decompile_function`, `rename_symbol`, `set_comment`, `set_function_signature`.

## 5. Console & Scripting Idioms
- **WinDbg-style commands**: `lm` (list modules), `x <mod>!<pattern>` (resolve symbols), `u <addr>` (unassemble), `dd`/`dq <addr>` (dump memory), `k` (stack trace), `bp <addr>` / `g` (breakpoints & execution).
- **Rhai / Python automation**: Prefer deterministic JSON outputs, query function/symbol tables before editing, and verify binary patches or renames by re-reading decompilation or xrefs afterward.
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
