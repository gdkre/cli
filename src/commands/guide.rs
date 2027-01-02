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
GDK CLI — Agent-First Reverse Engineering, Plugins & Debugging

Conventions:
  - Always pass `--json --yes` in automated/agent shells.
  - Open warm headless sessions once, or attach directly to a live GDK Desktop window.
  - Target sessions explicitly with `--session <id|name|desktop>` or `GDK_SESSION`.

Quick workflow:
  gdk sessions --json                                      # list headless & Desktop sessions
  gdk open ./example.exe --name app --json                 # open warm headless session
  gdk functions --session app --filter main --json
  gdk decompile entry --session app --tier c --json
  gdk p --list --json                                      # discover plugin CLI methods
  gdk dbg launch ./example.exe --break-on-entry --json     # start backend-agnostic debugger
  gdk dbg bp add main --json && gdk dbg continue --wait --timeout 30s --json
  gdk save --session app --out ./app.gdkp --json

Run `gdk guide list` for all core and installed plugin topics (`debug`, `desktop`, `sessions`, `plugins`, ...).";

const BUILTIN_GUIDES: &[BuiltinGuide] = &[
    BuiltinGuide {
        topic: "sessions",
        summary: "Unified headless daemon & live Desktop session discovery, targeting, locking, and saving",
        content: "\
# Unified Sessions (`gdk open`, `gdk sessions`, `gdk save`, `gdk close`, `gdk daemon`)

Architecture:
  - `gdk sessions --json` lists BOTH headless worker sessions (`kind: \"headless\"`) and
    live GDK Desktop windows (`kind: \"desktop\"`) in one unified registry.
  - `gdk open` auto-starts the local daemon (`gdk daemon`) and spawns 1 isolated worker
    process per headless session. A crash/OOM in one binary never affects other sessions.
  - Live Desktop sessions advertise via same-user loopback IPC with a random auth token
    (see `gdk guide desktop`).

Targeting (no global mutable active session):
  1. Explicit `--session <id|name|desktop>` (accepted on every command)
  2. `GDK_SESSION=<id|name|desktop>` environment variable
  3. Smart fallback: auto-selects when exactly 1 session (Desktop or headless) is open,
     or matches by canonical binary/project path

Commands:
  gdk open <binary-or-project.gdkp> [--name <alias>] [--mode fast|balanced|deep] [--pdb <path>] [--read-only]
           [--debug-policy off|inspect|allow] [--allow-debug] [--allow-debug-launch] [--allow-debug-attach] [--new]
  gdk sessions                              (alias: `gdk session list`)
  gdk session attach [desktop|id|name] [--env] [--shell sh|bash|zsh|fish|powershell] [--all-regs]
  gdk session snapshot [desktop|id|name]
  gdk session events [desktop|id|name] [--after <seq>] [--limit <n>]
  gdk session jobs [desktop|id|name]
  gdk session job-submit decompile <addr|symbol> [--tier c|cpp|rust|hlil|mlil|llil] [--request-id <id>]
  gdk session job-stop <job-id> [--run <run-id>]
  gdk session job-pause <job-id> [--run <run-id>]
  gdk session job-resume <job-id> [--run <run-id>]
  gdk session job-status <job-id> [--run <run-id>]
  gdk session detach [desktop|id|name] [--client-id <id>]
  gdk save [--session <id|desktop>] [--out <path.gdkp>]
  gdk close [--session <id> | --all] [--save | --discard] [--out <path.gdkp>]
  gdk daemon status | start | stop [--force]

Ownership, Reconnect & Events:
  - Each session has a stable ID derived from canonical binary identity/revision and project scope.
    `gdk open` joins a unique authorized live match by default. Use `--new` for an isolated
    sibling; multiple matches return the choices and require `--session <id|name>` or `--new`.
  - Snapshot/event RPCs are authenticated and worker-owned. Events carry a monotonic `seq`,
    `source` (`cli`, `desktop`, `mcp`, ...), optional `actor`, `target`, `job_id`, `state`,
    permissions, changes, and results. Resume with `gdk session events --after <seq>`; if the
    cursor fell outside the retained log, `gap_detected: true` returns a fresh snapshot.
  - Detach (`gdk session detach`) leaves jobs, edits, and the worker alive. Abandoned client
    leases expire automatically. Explicit `gdk close`/end protects unsaved edits.
  - Background jobs (for example decompile) and native agent jobs belong to the worker, survive
    detach/reconnect, and are stopped independently with `gdk session job-stop` or agent controls.
  - Networking is enforced from the published policy file in every worker, including detached
    workers. Offline/missing policy fails closed for outbound work while local IPC and analysis
    remain available.

Safety:
  - `gdk session attach` verifies a live session and prints its workspace + debugger state
    without writing global mutable state (swarm-safe; use `--env` for shell-local `GDK_SESSION`).
  - `gdk close` refuses to drop unsaved edits unless `--save` or `--discard` is passed,
    and refuses to terminate a live Desktop window.
  - Opening an already-open `.gdkp` attaches to the existing session or rejects concurrent
    writers unless `--read-only` is passed.",
    },
    BuiltinGuide {
        topic: "desktop",
        summary: "Attaching CLI commands to a live GDK Desktop window with UI sync, undo, and read-only gating",
        content: "\
# Live GDK Desktop Session Attach (`--session desktop`)

How It Works:
  - GDK Desktop runs a token-authenticated loopback IPC bridge on `127.0.0.1` by default
    and publishes `<data_dir>/daemon/desktop-<pid>.json` (pruned automatically on exit).
  - Run `gdk sessions --json` to inspect open Desktop sessions (`kind: \"desktop\"`,
    `window_label`, `read_only`, `dirty`, `debugger_attached`).

Targeting Desktop:
  - Run `gdk session attach desktop --json` (or `gdk session status desktop`) to verify
    connectivity and inspect live workspace + debugger state in one call.
  - If GDK Desktop is the only open session, every `gdk` command auto-targets it.
  - When multiple sessions are open, pass `--session desktop`, `--session <id>`, or set
    shell-local `GDK_SESSION` via `gdk session attach desktop --env`.

Live UI Sync & Undo:
  - Analysis reads (`info`, `functions`, `disasm`, `decompile`, `xrefs`), plugin commands
    (`gdk p <plugin> <method>`), and debugger commands (`gdk dbg ...`) run directly against
    Desktop's live workspace.
  - Mutations (`rename`, `comment`, `sig`, `type`, `bookmark`, `import-types`, `save`)
    update Desktop's UI in real time and record reversible undo entries (`Ctrl+Z`).

Security, Debug Authorization & Settings:
  - `sessionBridge.enabled` (bool, default `true`): toggle Desktop's loopback IPC bridge.
  - `sessionBridge.readOnly` (bool, default `false`): allow reads while rejecting edits
    and mutating debugger/plugin calls with exit code `2` (`code: \"read_only\"`).
  - `sessionBridge.debugPolicy` (`off` | `inspect` | `allow`, default `inspect`):
    * `off`: block all `gdk dbg` commands (`code: \"debug_unauthorized\"`).
    * `inspect`: allow read-only state inspection (`status`, `regs`, `bt`, `mem read`, `wait`).
    * `allow`: permit execution control (`bp`, `continue`, `step`, `break`, `mem write`).
  - `sessionBridge.debugAllowLaunch` (bool, default `false`): independently gates `gdk dbg launch`.
  - `sessionBridge.debugAllowAttach` (bool, default `false`): independently gates `gdk dbg attach|connect|dump`.
  - Per-session in-memory overrides in Desktop Settings authorize only the active window
    and reset automatically on close or binary switch.",
    },
    BuiltinGuide {
        topic: "debug",
        summary: "Backend-agnostic CLI debugger (`gdk dbg`), composite stop snapshots, blocking waits, and ASLR rebasing",
        content: "\
# Backend-Agnostic CLI Debugger (`gdk dbg`)

Works identically against both headless `gdk-cli` session workers (loading installed native
debugger plugins like `gdk.windbg`, GDB, or LLDB) and live GDK Desktop debugger sessions
(syncing breakpoints, active thread, and current IP with the Desktop UI).

Authorization (Default: `inspect`, launch & attach off):
  - `off`: all `gdk dbg` commands rejected (`code: \"debug_unauthorized\"`, exit `2`).
  - `inspect`: read-only inspection (`engines`, `status`, `wait`, `regs`, `bt`, `threads`, `modules`, `bp list`, `mem read`, `eval`).
  - `allow`: execution control; `dbg launch` also requires `debugAllowLaunch`, and
    `dbg attach|connect|dump` also requires `debugAllowAttach`.
  - Authorize per headless session via `gdk open <bin> --allow-debug` (or `--debug-policy` /
    `--allow-debug-launch` / `--allow-debug-attach`), or per Desktop window in Settings -> Local Session Bridge.

Target Lifecycle:
  gdk dbg engines --json
  gdk dbg launch <exe> [--args <arg>...] [--cwd <dir>] [--break-on-entry] [--engine <id>] --json
  gdk dbg attach <pid|name> [--engine <id>] [--minimal] --json
  gdk dbg connect <uri> [--engine <id>] --json
  gdk dbg dump <crash.dmp> [--symbol-path <path>] --json
  gdk dbg detach --json | gdk dbg terminate --json

Breakpoints & ASLR Rebasing:
  gdk dbg bp add <addr|sym> [--hw|--read|--write|--rw] [--size 1|2|4|8] [--cond <expr>] [--static] --json
  gdk dbg bp list --json | remove <id> | enable <id> | disable <id>
  - Static image VAs and symbol names are automatically rebased to live ASLR addresses.

Execution Control & Composite Stop Snapshots:
  gdk dbg continue [--wait] [--timeout 30s] [--all-regs] --json
  gdk dbg wait [--timeout 30s] [--all-regs] --json
  gdk dbg step in|over|out [--thread <id>] [--all-regs] --json
  gdk dbg break [--all-regs] --json
  gdk dbg status [--all-regs] --json

Agent-Forward Stop Snapshot (`DebugStopSnapshot`):
  - `status`, `wait`, `continue --wait`, `step`, and `break` return a single JSON snapshot
    containing: `execution_state` (`running|paused|exited|detached`), `stop_reason`
    (`breakpoint|single_step|exception|access_violation|manual_break|initial_break`),
    `hit_breakpoint`, `active_thread_id`, `ip` + `static_ip` + `ip_symbol` + `ip_info`,
    `registers` (GP by default; `--all-regs` adds vector/float/debug/system),
    `stack` (top 16 frames with module/symbol/static_ip), `disassembly` around IP,
    `recent_events`, and `timed_out`.
  - Timeouts are non-destructive (exit code `0`, `timed_out: true`, `execution_state: \"running\"`)
    so agents can inspect state and choose `gdk dbg break` or `gdk dbg wait` again.

Granular State & Memory Inspection:
  gdk dbg regs [--category gp|fp|vec|debug|sys|all] [--thread <id>] --json
  gdk dbg reg-set <name> <value> --json
  gdk dbg mem read <addr|sym> <size> [--format hex|raw|ascii] [--static] --json
  gdk dbg mem write <addr|sym> <hex> [--static] --json
  gdk dbg mem regions --json
  gdk dbg bt [--max-frames 64] [--thread <id>] --json
  gdk dbg threads --json | gdk dbg thread <id> --json | gdk dbg modules --json
  gdk dbg eval \"<expr>\" --json | gdk dbg exec \"<native-cmd>\" --json",
    },
    BuiltinGuide {
        topic: "plugins",
        summary: "Installing plugins and invoking first-class typed plugin CLI methods (`gdk p <plugin> <method>`)",
        content: "\
# Plugins & First-Class Plugin CLI (`gdk p <plugin> <method>`)

Plugin Lifecycle:
  gdk plugins search [query] [--runtime native|wasm|luau|declarative] --json
  gdk plugins install <id[@ver]|path|url> --json
  gdk plugins list [--installed] [--available] --json
  gdk plugins enable <id> | disable <id> | update [--all] | remove <id>

First-Class Session Plugin CLI (`gdk p`, alias `gdk run`):
  - Every plugin loaded in the targeted headless or live Desktop session automatically
    projects its tools into typed CLI subcommands with schema-derived flags and validation.
  - Discover plugins and methods:
      gdk p --list [--session <id|desktop>] --json
      gdk p <plugin> --help
      gdk p <plugin> <method> --help
  - Invoke with typed flags, positional args, booleans, repeatable arrays, or `--args '{...}'`:
      gdk p unity dump --va 0x140001000 --limit 50 --recursive --json
      gdk p unity dump 0x140001000 --tag a --tag b --json
  - Dynamic introspection: when a session is active, `gdk commands --json` includes all
    projected plugin commands under `plugin_commands`, and `gdk schema p.<slug>.<method>`
    emits both output and argument `input_schema`.
  - Fallback: `gdk call <tool> [key=val ...]` remains available for direct tool calls.",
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
        summary: "Python scripting (`gdk script`), JSON envelopes, exit codes, and parallel agents",
        content: "\
# Python Scripting & Parallel Agent Automation

Python SDK (`pip install gdkre` -> `import gdk`):
  gdk script run <file|name> [--session <id|name|desktop>] [--binary <path>] [--project <path>] [--arg k=v ...] [--timeout <secs>] [--json] [-- <script-args>...]
  gdk script run decrypt.py --session app --arg target=main --arg key=0x42 --json
  gdk script run xrefs --binary ./example.exe --json
  gdk script eval \"import gdk; gdk.emit_result(len(gdk.connect().functions))\" --session desktop --json
  echo 'print(1 + 1)' | gdk script eval - --json
  gdk script load ./decrypt.py --global --json
  gdk script load ./xrefs.py --as call-graph --project --json
  gdk script list --session desktop --json
  gdk script new decrypt --template decrypt --global --json

Script resolution order:
  1. Explicit filesystem path
  2. Active project `<project>/scripts/`
  3. Global `<data_dir>/scripts/`
  4. Built-in templates (`decrypt`, `xrefs`, `rename`, `struct`, `blank`)

Execution contract:
  - `@gdk.script` functions and top-level `run(session, ...)` entrypoints are
    invoked automatically; other scripts execute their top-level code normally.
  - Child processes receive `GDK_IPC_ADDR`, `GDK_IPC_TOKEN`, `GDK_SESSION_ID`,
    `GDK_SESSION_KIND`, and `GDK_SCRIPT_ARGS_JSON` (from repeatable `--arg`).
  - `gdk.emit_result(payload)` is captured separately from stdout logs; `--json`
    returns `{ ok, exit_code, elapsed_ms, session, session_kind, script, result,
    stdout, stderr, edits_applied }`.
  - `--python <exe>` / `GDK_PYTHON` selects the interpreter; `--uv` runs through
    `uv run` and honors PEP 723 inline `# /// script` dependencies.
  - `--timeout <secs>` and Ctrl+C terminate the full child process tree promptly;
    child exit codes are forwarded verbatim (124 timeout, 130 interrupted).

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
