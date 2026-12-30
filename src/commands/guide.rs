//! Progressive on-demand CLI documentation (`gdk guide [topic]` and `gdk guide list`)
//! with compact built-in core topics and dynamic discovery of plugin-provided guides.

use std::fs;
use std::path::{Path, PathBuf};

use gdk_install::validate_relative_archive_path;
use serde_json::Value;

use crate::RuntimeContext;
use crate::commands::plugins::scan_installed_plugins;
use crate::output::CliError;
use crate::schema::{GuideListItem, GuideListPayload, GuidePayload};
use crate::style;

struct BuiltinGuide {
    topic: &'static str,
    summary: &'static str,
    content: &'static str,
}

const OVERVIEW_GUIDE: &str = "\
GDK CLI — Agent-First Headless Reverse Engineering

Conventions:
  - Always pass `--json --yes` in automated/agent shells.
  - Open warm headless sessions once; never re-analyze binaries per command.
  - Target sessions explicitly with `--session <id|name>` or `GDK_SESSION`.

Quick workflow:
  gdk open ./example.exe --name app --json
  gdk functions --session app --filter main --json
  gdk decompile entry --session app --tier c --json
  gdk rename 0x140001000 init_app --session app --json
  gdk save --session app --out ./app.gdkp --json
  gdk close --session app --json

Run `gdk guide list` for all core and installed plugin topics, or `gdk guide <topic>`.";

const BUILTIN_GUIDES: &[BuiltinGuide] = &[
    BuiltinGuide {
        topic: "sessions",
        summary: "Headless daemon lifecycle, concurrent sessions, targeting, locking, and saving",
        content: "\
# Headless Sessions (`gdk open`, `gdk sessions`, `gdk save`, `gdk close`, `gdk daemon`)

Architecture:
  - `gdk open` auto-starts the local daemon (`gdk daemon`) and spawns 1 isolated worker
    process per open session. A crash/OOM in one binary never affects other sessions.
  - The daemon auto-exits after an idle timeout only when 0 sessions remain.

Targeting (no global mutable active session):
  1. Explicit `--session <id|name>` (accepted on every command)
  2. `GDK_SESSION=<id|name>` environment variable
  3. Smart fallback: auto-selects when exactly 1 session is open, or matches by binary path

Commands:
  gdk open <binary-or-project.gdkp> [--name <alias>] [--mode fast|balanced|deep] [--pdb <path>] [--read-only]
  gdk sessions                              (alias: `gdk session list`)
  gdk save [--session <id>] [--out <path.gdkp>]
  gdk close [--session <id> | --all] [--save | --discard] [--out <path.gdkp>]
  gdk daemon status | start | stop [--force]

Safety:
  - `gdk close` refuses to drop unsaved edits unless `--save` or `--discard` is passed.
  - Opening an already-open `.gdkp` attaches to the existing session or rejects concurrent
    writers unless `--read-only` is passed.",
    },
    BuiltinGuide {
        topic: "analyze",
        summary: "Warm read commands (info, sections, functions, symbols, strings, disasm, decompile, lift, xrefs)",
        content: "\
# Warm Analysis & Inspection Commands

All read commands automatically use a warm session when `--session`, `GDK_SESSION`, an
omitted binary (single open session), or a matching open binary path is provided:

  gdk info [binary] --json
  gdk sections [binary] --json
  gdk functions [binary] [--filter <text>] [--offset N] [--limit N] --json
  gdk symbols [binary] [--kind all|import|export] [--filter <text>] [--limit N] --json
  gdk strings [binary] [--filter <text>] [--min-len N] [--limit N] --json
  gdk disasm [binary] <target> [--count N] --json
  gdk decompile [binary] <target> [--tier c|cpp|rust|hlil|mlil|llil|...] [--raw] [--limit N] --json
  gdk lift [binary] <target> [--tier llil|llil-ssa] [--raw] [--limit N] --json
  gdk xrefs [binary] <target> [--direction both|to|from] [--limit N] --json

Targets:
  - `<target>` accepts a hex VA (`0x140001000`), `entry`, or a function/renamed symbol name.
  - `decompile` and `lift` also accept comma-separated targets or `all --limit N`.",
    },
    BuiltinGuide {
        topic: "edit",
        summary: "Mutating session state (rename, comment, sig, type, bookmark, import-types, call)",
        content: "\
# Editing Session State & Calling Plugin Tools

Mutations apply live to the warm session worker (invalidating affected decompile caches),
mark the session dirty, and persist via `gdk save`:

  gdk rename <target> <new-name> [--local <old-var>] [--session <id>] --json
  gdk comment <addr> <text> [--placement above|inline|below] [--session <id>] --json
  gdk sig <target> \"<c-signature>\" [--session <id>] --json
  gdk type <target> <var> \"<c-type>\" [--session <id>] --json
  gdk bookmark add <target> <label> [--session <id>] --json
  gdk bookmark list [--session <id>] --json
  gdk bookmark remove <target-or-label> [--session <id>] --json
  gdk import-types <header.h-or-inline-c> [--session <id>] --json

Plugin & Engine Tools:
  gdk p --list [--session <id>] --json
  gdk p <plugin> --help
  gdk p <plugin> <method> [--<arg> <val> ...] [--args '{\"k\":\"v\"}'] [--session <id>] --json
  gdk call --list [--session <id>] --json
  gdk call <tool> [key=value ...] [--args '{\"k\":\"v\"}'] [--session <id>] --json

Persistence:
  gdk save [--session <id>] [--out ./project.gdkp] --json",
    },
    BuiltinGuide {
        topic: "types",
        summary: "Importing C struct/typedef headers, retyping local variables, and function signatures",
        content: "\
# Types & Signatures (`import-types`, `type`, `sig`)

Import C struct/typedef definitions from a header file or inline C snippet:
  gdk import-types ./headers/example.h --session app --json
  gdk import-types \"typedef struct Header { uint32_t magic; void *ctx; } Header;\" --session app --json

Apply types to local variables/parameters and function prototypes:
  gdk sig 0x140001000 \"int __fastcall parse_hdr(Header *hdr, size_t len)\" --session app --json
  gdk type 0x140001000 arg1 \"Header*\" --session app --json

Verify updated decompilation immediately:
  gdk decompile 0x140001000 --session app --tier c --json
  gdk save --session app --json",
    },
    BuiltinGuide {
        topic: "diff",
        summary: "Binary diffing (`diff`) and multi-version symbol recovery (`versions`)",
        content: "\
# Binary Diffing & Multi-Version Symbol Recovery

Compare two binaries structurally and semantically:
  gdk diff v1.exe v2.exe --mode fast --status modified --show-matches --json
  gdk diff v1.exe v2.exe --mode balanced --min-confidence 0.85 --json

Manage versioned snapshots and recover symbols across builds:
  gdk versions list <project> --json
  gdk versions commit <project> ./v1.exe --tag v1.0.0 --json
  gdk versions diff <project> --from v1 --to HEAD --json
  gdk versions recover ./v2.exe --project <project> --preset balanced --apply --json",
    },
    BuiltinGuide {
        topic: "scripts",
        summary: "Automation patterns, JSON envelopes, exit codes, and parallel agents",
        content: "\
# Scripting & Parallel Agent Automation

Contract:
  - `--json` emits `{ ok, command, data }` or `{ ok: false, command, error }` on stdout.
  - Human logs and progress always go to stderr (silence with `--quiet`).
  - Pass `--yes` (`--non-interactive`) in automation so commands never prompt.
  - Introspect schemas without guessing: `gdk commands --json`, `gdk schema <command>`.

Exit codes:
  0  Success
  2  Invalid usage / arguments / dirty close refused / lock conflict
  3  Authentication or license required (`gdk auth login`)
  4  Resource, session, symbol, or plugin not found
  5  Engine / runtime / worker failure

Parallel agents:
  Each terminal/agent opens its own session with a unique `--name` and passes
  `--session <name>` (or exports `GDK_SESSION=<name>`) so parallel tasks never clobber.",
    },
    BuiltinGuide {
        topic: "mcp",
        summary: "Unified MCP HTTP/stdio servers bridged to live daemon sessions",
        content: "\
# MCP Server & Daemon Unification (`gdk mcp`)

Commands:
  gdk mcp serve [--host 127.0.0.1] [--port 47325] [--read-only] [--daemon]
  gdk mcp stdio [--host 127.0.0.1] [--port 47325] [--daemon]
  gdk mcp diagnose [--host ...] [--port ...] --json
  gdk mcp install <claude|cursor|codex|antigravity|windsurf> [--scope user|project] [--transport stdio|http]

Daemon Unification:
  - Pass `--daemon` to `gdk mcp serve` or `gdk mcp stdio` to bridge MCP tool calls directly
    into the local daemon's live headless sessions so CLI edits and MCP queries share state.
  - `gdk mcp stdio` also auto-bridges to an active local daemon when no standalone HTTP
    MCP server is listening on the configured port.",
    },
];

struct DiscoveredPluginGuide {
    topic: String,
    plugin_id: String,
    summary: String,
    path: PathBuf,
}

fn discover_plugin_guides(ctx: &RuntimeContext) -> Vec<DiscoveredPluginGuide> {
    let mut out = Vec::new();
    for plugin in scan_installed_plugins(ctx) {
        if !plugin.enabled {
            continue;
        }
        let dir = PathBuf::from(&plugin.path);
        let manifest = fs::read_to_string(dir.join("plugin.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok());
        let default_summary = manifest
            .as_ref()
            .and_then(|m| m.get("description").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("Plugin guide for {}", plugin.id));

        let mut added_for_plugin = false;

        if let Some(m) = &manifest {
            if let Some(guide_val) = m.get("guide") {
                if let Some(rel) = guide_val.as_str() {
                    if let Some(resolved) = resolve_safe_guide_path(&dir, rel) {
                        out.push(DiscoveredPluginGuide {
                            topic: plugin.id.clone(),
                            plugin_id: plugin.id.clone(),
                            summary: default_summary.clone(),
                            path: resolved,
                        });
                        added_for_plugin = true;
                    }
                } else if let Some(obj) = guide_val.as_object()
                    && let Some(rel) = obj.get("path").and_then(Value::as_str)
                    && let Some(resolved) = resolve_safe_guide_path(&dir, rel)
                {
                    let topic = obj
                        .get("topic")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&plugin.id)
                        .to_string();
                    let summary = obj
                        .get("summary")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| default_summary.clone());
                    out.push(DiscoveredPluginGuide {
                        topic,
                        plugin_id: plugin.id.clone(),
                        summary,
                        path: resolved,
                    });
                    added_for_plugin = true;
                }
            }

            if let Some(arr) = m.get("guides").and_then(Value::as_array) {
                for item in arr {
                    let Some(obj) = item.as_object() else {
                        continue;
                    };
                    let Some(rel) = obj.get("path").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(resolved) = resolve_safe_guide_path(&dir, rel) else {
                        continue;
                    };
                    let topic = obj
                        .get("topic")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&plugin.id)
                        .to_string();
                    let summary = obj
                        .get("summary")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| default_summary.clone());
                    out.push(DiscoveredPluginGuide {
                        topic,
                        plugin_id: plugin.id.clone(),
                        summary,
                        path: resolved,
                    });
                    added_for_plugin = true;
                }
            }
        }

        // Conventional fallback: `<plugin_dir>/guide.md`.
        if !added_for_plugin {
            let conventional = dir.join("guide.md");
            if conventional.is_file() {
                out.push(DiscoveredPluginGuide {
                    topic: plugin.id.clone(),
                    plugin_id: plugin.id.clone(),
                    summary: default_summary,
                    path: conventional,
                });
            }
        }
    }
    out.sort_by(|a, b| a.topic.cmp(&b.topic));
    out
}

fn resolve_safe_guide_path(plugin_dir: &Path, rel: &str) -> Option<PathBuf> {
    let safe = validate_relative_archive_path(Path::new(rel)).ok()?;
    let full = plugin_dir.join(safe);
    full.is_file().then_some(full)
}

pub fn cmd_guide(ctx: &RuntimeContext, topic: Option<&str>) -> Result<(), CliError> {
    let plugin_guides = discover_plugin_guides(ctx);

    let Some(raw_topic) = topic.map(str::trim).filter(|s| !s.is_empty()) else {
        let mut content = OVERVIEW_GUIDE.to_string();
        if !plugin_guides.is_empty() {
            content.push_str("\n\nInstalled plugin guides:");
            for pg in &plugin_guides {
                content.push_str(&format!("\n  {:<24} {}", pg.topic, pg.summary));
            }
        }
        let payload = GuidePayload {
            topic: "overview".to_string(),
            source: "core".to_string(),
            summary: "GDK headless CLI quickstart and topic index".to_string(),
            content,
            path: None,
        };
        if ctx.output.json {
            return ctx.output.emit_json("guide", &payload);
        }
        return ctx.output.emit_text(&payload.content);
    };

    if raw_topic.eq_ignore_ascii_case("list") {
        let mut guides = Vec::with_capacity(BUILTIN_GUIDES.len() + plugin_guides.len());
        for g in BUILTIN_GUIDES {
            guides.push(GuideListItem {
                topic: g.topic.to_string(),
                source: "core".to_string(),
                summary: g.summary.to_string(),
                path: None,
            });
        }
        for pg in plugin_guides {
            guides.push(GuideListItem {
                topic: pg.topic,
                source: pg.plugin_id,
                summary: pg.summary,
                path: Some(pg.path.display().to_string()),
            });
        }
        let payload = GuideListPayload { guides };
        if ctx.output.json {
            return ctx.output.emit_json("guide.list", &payload);
        }
        let mut lines = vec![style::paint(style::HEADER, "Available GDK guides:")];
        for g in &payload.guides {
            let src = if g.source == "core" {
                String::new()
            } else {
                format!(" [plugin: {}]", g.source)
            };
            lines.push(format!(
                "  {} {}{src}",
                style::paint(style::LITERAL, format!("{:<20}", g.topic)),
                g.summary
            ));
        }
        return ctx.output.emit_text(&lines.join("\n"));
    }

    // Match built-in core topic.
    if let Some(core) = BUILTIN_GUIDES
        .iter()
        .find(|g| g.topic.eq_ignore_ascii_case(raw_topic))
    {
        let payload = GuidePayload {
            topic: core.topic.to_string(),
            source: "core".to_string(),
            summary: core.summary.to_string(),
            content: core.content.to_string(),
            path: None,
        };
        if ctx.output.json {
            return ctx.output.emit_json("guide", &payload);
        }
        return ctx.output.emit_text(&payload.content);
    }

    // Match dynamically discovered plugin guide by topic or plugin ID.
    if let Some(pg) = plugin_guides.into_iter().find(|g| {
        g.topic.eq_ignore_ascii_case(raw_topic) || g.plugin_id.eq_ignore_ascii_case(raw_topic)
    }) {
        let content = fs::read_to_string(&pg.path).map_err(|e| {
            CliError::runtime_failure(format!(
                "failed to read plugin guide '{}': {e}",
                pg.path.display()
            ))
        })?;
        let payload = GuidePayload {
            topic: pg.topic,
            source: pg.plugin_id,
            summary: pg.summary,
            content,
            path: Some(pg.path.display().to_string()),
        };
        if ctx.output.json {
            return ctx.output.emit_json("guide", &payload);
        }
        return ctx.output.emit_text(&payload.content);
    }

    Err(
        CliError::not_found(format!("unknown guide topic '{raw_topic}'"))
            .with_remediation("Run `gdk guide list` to see available core and plugin guides."),
    )
}
