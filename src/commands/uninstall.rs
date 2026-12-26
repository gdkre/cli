//! Unified top-level `gdk uninstall` command and shared uninstall helpers
//! (confirmation prompts, lock preflight, integration cleanup, and install-state sync).

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

use gdk_install::{
    ComponentReceipt, PathCleanupResult, WipeOptions, WipeReport, clean_gdk_path_entries,
    clear_active_version, detect_running_gdk_processes, list_installed_desktops,
    list_installed_engines, repair_velopack_active_pointers, sync_install_state,
    terminate_gdk_processes, wipe_gdk_data,
};
use serde_json::Value;

use crate::RuntimeContext;
use crate::commands::desktop::uninstall_velopack_install;
use crate::commands::mcp::resolve_user_home;
use crate::commands::self_cmd::remove_cli_binary_and_artifacts;
use crate::output::CliError;
use crate::schema::{PathCleanupSummary, UninstallPayload, WipeSummary};

/// Converts `gdk-install`'s `PathCleanupResult` list into JSON-schema summaries.
pub fn summarize_path_cleanups(items: &[PathCleanupResult]) -> Vec<PathCleanupSummary> {
    items
        .iter()
        .map(|r| PathCleanupSummary {
            target: r.target.clone(),
            removed_entries: r.removed_entries.clone(),
            modified: r.modified,
        })
        .collect()
}

/// Converts a `gdk-install` `WipeReport` into a JSON-schema `WipeSummary`.
pub fn summarize_wipe_report(report: &WipeReport) -> WipeSummary {
    WipeSummary {
        root: report.root.display().to_string(),
        dry_run: report.dry_run,
        include_projects: report.include_projects,
        removed: report
            .removed
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
        preserved: report
            .preserved
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
        path_cleanups: summarize_path_cleanups(&report.path_cleanups),
    }
}

/// Prompts for confirmation on destructive operations unless `--yes` /
/// `--non-interactive` or `--dry-run` is active. In `--json` mode without
/// `--yes`, returns deterministic exit code `2` (`invalid_usage`).
pub fn confirm_destructive(
    ctx: &RuntimeContext,
    prompt: &str,
    remediation: &str,
    dry_run: bool,
) -> Result<(), CliError> {
    if dry_run || ctx.output.non_interactive {
        return Ok(());
    }
    if ctx.output.json {
        return Err(CliError::invalid_usage(
            "refusing to run destructive uninstall in `--json` mode without `--yes` / `--non-interactive`",
        )
        .with_remediation(remediation));
    }
    let mut stderr = io::stderr().lock();
    let _ = write!(stderr, "{prompt} [y/N]: ");
    let _ = stderr.flush();
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|e| CliError::runtime_failure(format!("failed to read confirmation: {e}")))?;
    let trimmed = input.trim();
    if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err(CliError::invalid_usage("uninstall canceled"))
    }
}

/// Checks for running GDK processes that may lock `gdk.exe` or `gdk_backend.dll`.
/// When `force` is `true`, gracefully terminates them before returning their PIDs;
/// otherwise fails cleanly with actionable remediation before mutating disk.
pub fn preflight_process_locks(
    ctx: &RuntimeContext,
    force: bool,
    dry_run: bool,
) -> Result<Vec<u32>, CliError> {
    let running =
        detect_running_gdk_processes(&ctx.layout, ctx.velopack.as_ref(), ctx.isolated_data_dir);
    if running.is_empty() || dry_run {
        return Ok(Vec::new());
    }
    if !force {
        let details: Vec<String> = running
            .iter()
            .map(|p| format!("{} (pid {}, {})", p.name, p.pid, p.kind))
            .collect();
        return Err(CliError::runtime_failure(format!(
            "cannot uninstall while GDK processes are running: {}",
            details.join(", ")
        ))
        .with_remediation("Close running GDK applications/servers or re-run with `--force`."));
    }
    ctx.output.log_info(&format!(
        "Stopping {} running GDK process(es)...",
        running.len()
    ));
    terminate_gdk_processes(&running, Duration::from_secs(5)).map_err(CliError::runtime_failure)
}

/// Refreshes `<data_dir>/install-state.json` (best-effort) after CLI install or
/// non-wipe uninstall operations so CLI and Desktop installer hooks stay in sync.
pub fn sync_cli_install_state(ctx: &RuntimeContext) {
    let cli_receipt = std::env::current_exe().ok().map(|exe| ComponentReceipt {
        version: env!("CARGO_PKG_VERSION").to_string(),
        path: exe,
        source: Some("cli".to_string()),
        updated_at_unix: None,
    });
    let _ = sync_install_state(&ctx.layout, ctx.isolated_data_dir, cli_receipt);
}

fn strip_codex_gdk_section(existing: &str) -> (String, bool) {
    let mut out = String::new();
    let mut skipping = false;
    let mut removed = false;

    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == "[mcp_servers.gdk]" {
            skipping = true;
            removed = true;
            continue;
        }
        if skipping && trimmed.starts_with('[') && trimmed.ends_with(']') {
            skipping = false;
        }
        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }

    if !removed {
        return (existing.to_string(), false);
    }
    let cleaned = out.trim_end().to_string();
    let final_str = if cleaned.is_empty() {
        String::new()
    } else {
        format!("{cleaned}\n")
    };
    (final_str, true)
}

/// Removes GDK MCP server entries and GDK `SKILL.md` files from user-scope
/// coding-agent configurations (`GDK_HOME` / `$HOME` / `%USERPROFILE%`).
pub fn clean_agent_integrations(dry_run: bool) -> Result<Vec<String>, CliError> {
    let Ok(home) = resolve_user_home() else {
        return Ok(Vec::new());
    };

    let mut cleaned = Vec::new();

    // 1. JSON MCP host configs.
    let json_configs = [
        home.join(".claude.json"),
        home.join(".cursor").join("mcp.json"),
        home.join(".gemini")
            .join("antigravity")
            .join("mcp_config.json"),
        home.join(".codeium")
            .join("windsurf")
            .join("mcp_config.json"),
    ];
    for path in json_configs {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(mut root) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let removed_entry = root
            .as_object_mut()
            .and_then(|obj| obj.get_mut("mcpServers"))
            .and_then(|v| v.as_object_mut())
            .is_some_and(|servers| servers.remove("gdk").is_some());
        if removed_entry {
            if !dry_run {
                let pretty = serde_json::to_string_pretty(&root).map_err(|e| {
                    CliError::runtime_failure(format!("failed to serialize JSON: {e}"))
                })?;
                fs::write(&path, format!("{pretty}\n")).map_err(|e| {
                    CliError::runtime_failure(format!("failed to update {}: {e}", path.display()))
                })?;
            }
            cleaned.push(format!("mcp:{}", path.display()));
        }
    }

    // 2. Codex TOML MCP config.
    let codex_cfg = home.join(".codex").join("config.toml");
    if let Ok(raw) = fs::read_to_string(&codex_cfg) {
        let (updated, changed) = strip_codex_gdk_section(&raw);
        if changed {
            if !dry_run {
                fs::write(&codex_cfg, updated).map_err(|e| {
                    CliError::runtime_failure(format!(
                        "failed to update {}: {e}",
                        codex_cfg.display()
                    ))
                })?;
            }
            cleaned.push(format!("mcp:{}", codex_cfg.display()));
        }
    }

    // 3. Installed GDK SKILL.md files.
    let skill_files: [PathBuf; 4] = [
        home.join(".claude")
            .join("skills")
            .join("gdk")
            .join("SKILL.md"),
        home.join(".cursor")
            .join("skills")
            .join("gdk")
            .join("SKILL.md"),
        home.join(".codex")
            .join("skills")
            .join("gdk")
            .join("SKILL.md"),
        home.join(".gemini")
            .join("config")
            .join("skills")
            .join("gdk")
            .join("SKILL.md"),
    ];
    for skill_path in skill_files {
        if skill_path.is_file() {
            if !dry_run {
                fs::remove_file(&skill_path).map_err(|e| {
                    CliError::runtime_failure(format!(
                        "failed to remove {}: {e}",
                        skill_path.display()
                    ))
                })?;
                if let Some(parent) = skill_path.parent() {
                    let _ = fs::remove_dir(parent);
                }
            }
            cleaned.push(format!("skill:{}", skill_path.display()));
        }
    }

    Ok(cleaned)
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_uninstall(
    ctx: &RuntimeContext,
    keep_cli: bool,
    wipe: bool,
    include_projects: bool,
    clean_integrations: bool,
    dry_run: bool,
    force: bool,
) -> Result<(), CliError> {
    let prompt = if wipe && include_projects {
        "Uninstall GDK (desktop, engines, CLI) and FACTORY WIPE all GDK data including projects/?"
    } else if wipe {
        "Uninstall GDK (desktop, engines, CLI) and wipe GDK managed data (preserving projects/)?"
    } else if keep_cli {
        "Uninstall GDK Desktop and managed engines (keeping CLI and user data)?"
    } else {
        "Uninstall GDK Desktop, managed engines, and gdk-cli (keeping user data)?"
    };
    confirm_destructive(
        ctx,
        prompt,
        "Re-run with `gdk uninstall --yes` (or `--dry-run` to preview).",
        dry_run,
    )?;

    let terminated_pids = preflight_process_locks(ctx, force, dry_run)?;

    // 1. Uninstall Velopack + all managed desktop installs.
    let mut removed_desktops = Vec::new();
    let desktops_dir = ctx.layout.desktops_dir();
    for item in list_installed_desktops(&desktops_dir, None) {
        if !dry_run {
            fs::remove_dir_all(&item.path).map_err(|e| {
                CliError::runtime_failure(format!("failed to remove {}: {e}", item.path.display()))
            })?;
        }
        removed_desktops.push(item.version);
    }
    if !dry_run && desktops_dir.is_dir() {
        let _ = clear_active_version(&desktops_dir);
    }
    if ctx.velopack.is_some() {
        removed_desktops.push(uninstall_velopack_install(ctx, wipe, dry_run)?);
    }

    // 2. Uninstall all managed engine installs.
    let mut removed_engines = Vec::new();
    let engines_dir = ctx.layout.engines_dir();
    for item in list_installed_engines(&engines_dir, None) {
        if !dry_run {
            fs::remove_dir_all(&item.path).map_err(|e| {
                CliError::runtime_failure(format!("failed to remove {}: {e}", item.path.display()))
            })?;
        }
        removed_engines.push(item.version);
    }
    if !dry_run && engines_dir.is_dir() {
        let _ = clear_active_version(&engines_dir);
    }

    // 3. Optionally clean coding-agent MCP & skill registrations.
    let cleaned_integrations = if clean_integrations {
        clean_agent_integrations(dry_run)?
    } else {
        Vec::new()
    };

    // 4. Wipe GDK data if requested, otherwise repair active pointers & keep user data intact.
    let mut path_cleanups = Vec::new();
    let wipe_report = if wipe {
        let report = wipe_gdk_data(
            &ctx.layout,
            &WipeOptions {
                include_projects,
                remove_current_exe: false,
                clean_path: !keep_cli && !ctx.isolated_data_dir,
                dry_run,
                current_exe: None,
                secondary_config_dir: None,
            },
        )
        .map_err(CliError::runtime_failure)?;
        path_cleanups = summarize_path_cleanups(&report.path_cleanups);
        Some(summarize_wipe_report(&report))
    } else {
        if !dry_run {
            let _ = repair_velopack_active_pointers(&ctx.layout);
        }
        if !keep_cli && !ctx.isolated_data_dir {
            let results =
                clean_gdk_path_entries(&ctx.layout, dry_run).map_err(CliError::runtime_failure)?;
            path_cleanups = summarize_path_cleanups(&results);
        }
        None
    };

    // 5. Remove CLI binary unless `--keep-cli`.
    let (cli_binary_path, cli_scheduled_removal) = if keep_cli {
        if !dry_run && !wipe {
            sync_cli_install_state(ctx);
        }
        (None, false)
    } else {
        let current_exe = std::env::current_exe().map_err(|e| {
            CliError::runtime_failure(format!("could not resolve current executable path: {e}"))
        })?;
        let scheduled = if dry_run {
            cfg!(target_os = "windows")
        } else {
            remove_cli_binary_and_artifacts(&current_exe)?
        };
        (Some(current_exe.display().to_string()), scheduled)
    };

    let payload = UninstallPayload {
        dry_run,
        wiped: wipe,
        include_projects,
        keep_cli,
        removed_desktops,
        removed_engines,
        cleaned_integrations,
        terminated_pids,
        wipe_report,
        path_cleanups,
        cli_binary_path,
        cli_scheduled_removal,
    };

    if ctx.output.json {
        return ctx.output.emit_json("uninstall", &payload);
    }

    let prefix = if dry_run { "[dry-run] Would " } else { "" };
    let mut lines = Vec::new();
    if !payload.removed_desktops.is_empty() {
        lines.push(format!(
            "{prefix}Removed desktop(s): {}",
            payload.removed_desktops.join(", ")
        ));
    }
    if !payload.removed_engines.is_empty() {
        lines.push(format!(
            "{prefix}Removed engine(s): {}",
            payload.removed_engines.join(", ")
        ));
    }
    if !payload.cleaned_integrations.is_empty() {
        lines.push(format!(
            "{prefix}Cleaned {} agent integration(s)",
            payload.cleaned_integrations.len()
        ));
    }
    if let Some(ref report) = payload.wipe_report {
        lines.push(format!(
            "{prefix}Wiped {} managed path(s) (preserved {})",
            report.removed.len(),
            report.preserved.len()
        ));
    } else {
        lines.push("Preserved GDK user data (config, licenses, plugins, projects).".to_string());
    }
    if let Some(ref bin) = payload.cli_binary_path {
        lines.push(format!("{prefix}Removed gdk-cli binary ({bin})"));
    }
    if lines.is_empty() {
        lines.push("Nothing to uninstall.".to_string());
    }
    ctx.output.emit_text(&lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_codex_gdk_section_removes_only_gdk_block() {
        let toml = "[other]\nfoo = 1\n\n[mcp_servers.gdk]\ncommand = \"gdk\"\nargs = [\"mcp\", \"stdio\"]\n\n[mcp_servers.other]\nurl = \"https://example.com\"\n";
        let (out, changed) = strip_codex_gdk_section(toml);
        assert!(changed);
        assert!(!out.contains("[mcp_servers.gdk]"));
        assert!(out.contains("[other]"));
        assert!(out.contains("[mcp_servers.other]"));
    }
}
