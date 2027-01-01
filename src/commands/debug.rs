//! Backend-agnostic CLI debugger (`gdk dbg`) supporting both live GDK Desktop
//! sessions and headless `gdk-cli` session workers.

use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use gdk_install::settings::{
    load_disabled_plugins_from_map, load_session_bridge_debug_permissions, load_settings_map,
    resolve_settings_file,
};
use serde_json::{Value, json};

use crate::RuntimeContext;
use crate::cli::{
    AnalysisMode, DbgBpCommand, DbgCommand, DbgMemCommand, DbgMemFormat, DbgRegCategory,
    DbgStepKind,
};
use crate::output::CliError;
use crate::session::client::{
    DaemonClient, forward_to_session, forward_to_session_required, list_all_sessions,
};
use crate::session::debugger::{
    NO_ENGINE_REMEDIATION, discover_debugger_backends, query_process_image_path,
    resolve_process_pid,
};
use crate::session::protocol::{DaemonRequest, DebugRequest, SessionOpenPayload, WorkerRequest};
use crate::style;

const OPEN_TIMEOUT: Duration = Duration::from_secs(600);

/// Parses a human-friendly duration string (`500ms`, `30s`, `2m`, `1h`, or bare seconds) into milliseconds.
pub fn parse_duration_ms(raw: &str) -> Result<u64, CliError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err(CliError::invalid_usage("timeout duration cannot be empty"));
    }
    let (num_str, mult) = if let Some(s) = trimmed.strip_suffix("ms") {
        (s, 1u64)
    } else if let Some(s) = trimmed.strip_suffix('s') {
        (s, 1_000u64)
    } else if let Some(s) = trimmed.strip_suffix('m') {
        (s, 60_000u64)
    } else if let Some(s) = trimmed.strip_suffix('h') {
        (s, 3_600_000u64)
    } else {
        (trimmed.as_str(), 1_000u64)
    };
    let val = num_str.trim().parse::<u64>().map_err(|_| {
        CliError::invalid_usage(format!(
            "invalid duration '{raw}' (expected e.g. `30s`, `500ms`, `2m`, or seconds)"
        ))
    })?;
    let ms = val
        .checked_mul(mult)
        .ok_or_else(|| CliError::invalid_usage(format!("timeout duration '{raw}' is too large")))?;
    if ms > crate::session::debugger::MAX_WAIT_TIMEOUT_MS {
        return Err(CliError::invalid_usage(format!(
            "timeout duration '{raw}' exceeds maximum supported wait (24h)"
        )));
    }
    Ok(ms)
}

/// Entrypoint for all `gdk dbg <subcommand>` invocations.
pub fn dispatch(ctx: &RuntimeContext, action: DbgCommand) -> Result<(), CliError> {
    match action {
        DbgCommand::Engines => cmd_engines(ctx),
        DbgCommand::Attach {
            target,
            engine,
            minimal,
        } => cmd_attach(ctx, &target, engine.as_deref(), minimal),
        DbgCommand::Launch {
            path,
            args,
            cwd,
            break_on_entry,
            engine,
        } => cmd_launch(
            ctx,
            &path,
            args,
            cwd.as_deref(),
            break_on_entry,
            engine.as_deref(),
        ),
        DbgCommand::Connect { uri, engine } => cmd_connect(ctx, &uri, engine.as_deref()),
        DbgCommand::Dump {
            path,
            symbol_path,
            engine,
        } => cmd_dump(ctx, &path, symbol_path.as_deref(), engine.as_deref()),
        DbgCommand::Detach => cmd_detach(ctx, false),
        DbgCommand::Terminate => cmd_detach(ctx, true),
        DbgCommand::Bp { action } => dispatch_bp(ctx, action),
        DbgCommand::Continue {
            wait,
            timeout,
            all_regs,
        } => cmd_continue(ctx, wait, timeout.as_deref(), all_regs),
        DbgCommand::Break { all_regs } => cmd_break(ctx, all_regs),
        DbgCommand::Step {
            kind,
            thread,
            all_regs,
        } => cmd_step(ctx, kind, thread, all_regs),
        DbgCommand::Wait { timeout, all_regs } => cmd_wait(ctx, timeout.as_deref(), all_regs),
        DbgCommand::Status { all_regs } => cmd_status(ctx, all_regs),
        DbgCommand::Regs { category, thread } => cmd_regs(ctx, category, thread),
        DbgCommand::RegSet {
            name,
            value,
            thread,
        } => cmd_reg_set(ctx, &name, &value, thread),
        DbgCommand::Mem { action } => dispatch_mem(ctx, action),
        DbgCommand::Bt { max_frames, thread } => cmd_bt(ctx, max_frames, thread),
        DbgCommand::Threads => cmd_threads(ctx),
        DbgCommand::Thread { id } => cmd_select_thread(ctx, id),
        DbgCommand::Modules => cmd_modules(ctx),
        DbgCommand::Eval { expression, thread } => cmd_eval(ctx, &expression, thread),
        DbgCommand::Exec { command } => cmd_exec(ctx, &command),
    }
}

fn ensure_session_for_binary(
    ctx: &RuntimeContext,
    binary_path: &Path,
    require_launch: bool,
    require_attach: bool,
) -> Result<Option<String>, CliError> {
    if ctx.session.is_some() {
        return Ok(None);
    }
    let sessions = list_all_sessions(ctx)?.sessions;
    if !sessions.is_empty() {
        return Ok(None);
    }
    if !binary_path.is_file() {
        return Ok(None);
    }

    let settings_path = resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
    let perms = load_settings_map(&settings_path)
        .map(|m| load_session_bridge_debug_permissions(&m))
        .unwrap_or_default();
    if require_launch && !perms.allows_launch() {
        return Err(CliError::invalid_usage(
            "launching executables under the debugger is not authorized by default (`sessionBridge.debugPolicy` / `sessionBridge.debugAllowLaunch`)",
        )
        .with_code("debug_unauthorized")
        .with_remediation(
            "Open a session with `gdk open <binary> --allow-debug` (or `--debug-policy allow --allow-debug-launch`), or enable `sessionBridge.debugAllowLaunch` in Desktop Settings.",
        ));
    }
    if require_attach && !perms.allows_attach() {
        return Err(CliError::invalid_usage(
            "attaching a debugger is not authorized by default (`sessionBridge.debugPolicy` / `sessionBridge.debugAllowAttach`)",
        )
        .with_code("debug_unauthorized")
        .with_remediation(
            "Open a session with `gdk open <binary> --allow-debug` (or `--debug-policy allow --allow-debug-attach`), or enable `sessionBridge.debugAllowAttach` in Desktop Settings.",
        ));
    }

    let conn = DaemonClient::ensure_running(ctx, None)?;
    let open: SessionOpenPayload = conn.request(
        DaemonRequest::Open {
            target: binary_path.display().to_string(),
            name: None,
            mode: AnalysisMode::Fast.as_str().to_string(),
            threads: None,
            pdb: None,
            read_only: false,
            debug_policy: perms.policy.as_str().to_string(),
            debug_allow_launch: perms.allow_launch,
            debug_allow_attach: perms.allow_attach,
            engine_override: ctx.engine_override.clone(),
            engine_path_override: ctx
                .engine_path_override
                .as_ref()
                .map(|p| p.display().to_string()),
            new_session: false,
        },
        OPEN_TIMEOUT,
    )?;
    Ok(Some(open.id))
}

fn forward_debug(
    ctx: &RuntimeContext,
    session_override: Option<&str>,
    request: DebugRequest,
) -> Result<Value, CliError> {
    if let Some(sess_id) = session_override {
        let mut owned = ctx.clone();
        owned.session = Some(sess_id.to_string());
        return forward_to_session_required(&owned, WorkerRequest::Debug { request });
    }
    forward_to_session_required(ctx, WorkerRequest::Debug { request })
}

fn cmd_engines(ctx: &RuntimeContext) -> Result<(), CliError> {
    let payload: Value = if let Some(val) = forward_to_session(
        ctx,
        None,
        false,
        WorkerRequest::Debug {
            request: DebugRequest::Engines,
        },
    )? {
        val
    } else {
        let settings_path = resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
        let disabled: HashSet<String> = load_settings_map(&settings_path)
            .map(|m| load_disabled_plugins_from_map(&m))
            .unwrap_or_default();
        let (registry, metadata, errors) =
            discover_debugger_backends(&ctx.layout.plugins_dir(), &disabled);
        let active_id = registry.active_id().map(ToString::to_string);
        let engines: Vec<Value> = metadata
            .iter()
            .map(|m| {
                json!({
                    "id": m.id,
                    "name": m.name,
                    "version": m.version,
                    "description": m.description,
                    "author": m.author,
                    "plugin_id": m.plugin_id,
                    "active": active_id.as_deref() == Some(m.id.as_str()),
                    "platforms": m.platforms,
                    "architectures": m.architectures,
                    "capabilities": m.capabilities,
                })
            })
            .collect();
        let remediation = engines
            .is_empty()
            .then(|| NO_ENGINE_REMEDIATION.to_string());
        json!({
            "active_engine": active_id,
            "engines": engines,
            "errors": errors,
            "remediation": remediation,
        })
    };

    if ctx.output.json {
        return ctx.output.emit_json("dbg.engines", &payload);
    }

    let engines = payload["engines"].as_array().cloned().unwrap_or_default();
    if engines.is_empty() {
        return ctx.output.emit_text(&format!(
            "No debugger backend plugins installed.\n  {NO_ENGINE_REMEDIATION}"
        ));
    }
    let mut lines = vec![style::paint(style::HEADER, "Debugger engines:")];
    for e in engines {
        let active = if e["active"].as_bool().unwrap_or(false) {
            "*"
        } else {
            " "
        };
        let id = e["id"].as_str().unwrap_or("");
        let name = e["name"].as_str().unwrap_or(id);
        let version = e["version"].as_str().unwrap_or("");
        let desc = e["description"].as_str().unwrap_or("");
        lines.push(format!(
            "  {active} {:<14} v{:<8} {} — {}",
            style::paint(style::LITERAL, id),
            version,
            name,
            desc
        ));
    }
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_attach(
    ctx: &RuntimeContext,
    target: &str,
    engine: Option<&str>,
    minimal: bool,
) -> Result<(), CliError> {
    let auto_session = if ctx.session.is_none()
        && let Ok(pid) = resolve_process_pid(target)
        && let Some(exe_path) = query_process_image_path(pid)
    {
        ensure_session_for_binary(ctx, &exe_path, false, true)?
    } else {
        None
    };

    let payload = forward_debug(
        ctx,
        auto_session.as_deref(),
        DebugRequest::Attach {
            target: target.to_string(),
            engine: engine.map(ToString::to_string),
            minimal,
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.attach", &payload);
    }
    emit_status_text(ctx, &payload)
}

fn cmd_launch(
    ctx: &RuntimeContext,
    path: &Path,
    args: Vec<String>,
    cwd: Option<&Path>,
    break_on_entry: bool,
    engine: Option<&str>,
) -> Result<(), CliError> {
    let auto_session = ensure_session_for_binary(ctx, path, true, false)?;
    let payload = forward_debug(
        ctx,
        auto_session.as_deref(),
        DebugRequest::Launch {
            path: path.display().to_string(),
            args,
            cwd: cwd.map(|p| p.display().to_string()),
            break_on_entry,
            engine: engine.map(ToString::to_string),
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.launch", &payload);
    }
    emit_status_text(ctx, &payload)
}

fn cmd_connect(ctx: &RuntimeContext, uri: &str, engine: Option<&str>) -> Result<(), CliError> {
    let payload = forward_debug(
        ctx,
        None,
        DebugRequest::Connect {
            uri: uri.to_string(),
            engine: engine.map(ToString::to_string),
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.connect", &payload);
    }
    emit_status_text(ctx, &payload)
}

fn cmd_dump(
    ctx: &RuntimeContext,
    path: &Path,
    symbol_path: Option<&str>,
    engine: Option<&str>,
) -> Result<(), CliError> {
    let payload = forward_debug(
        ctx,
        None,
        DebugRequest::Dump {
            path: path.display().to_string(),
            symbol_path: symbol_path.map(ToString::to_string),
            engine: engine.map(ToString::to_string),
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.dump", &payload);
    }
    emit_status_text(ctx, &payload)
}

fn cmd_detach(ctx: &RuntimeContext, terminate: bool) -> Result<(), CliError> {
    let req = if terminate {
        DebugRequest::Terminate
    } else {
        DebugRequest::Detach
    };
    let cmd_id = if terminate {
        "dbg.terminate"
    } else {
        "dbg.detach"
    };
    let payload = forward_debug(ctx, None, req)?;
    if ctx.output.json {
        return ctx.output.emit_json(cmd_id, &payload);
    }
    let verb = if terminate {
        "Terminated"
    } else {
        "Detached from"
    };
    ctx.output.emit_text(&format!("{verb} debug target."))
}

fn dispatch_bp(ctx: &RuntimeContext, action: DbgBpCommand) -> Result<(), CliError> {
    match action {
        DbgBpCommand::Add {
            target,
            hw,
            read,
            write,
            rw,
            size,
            cond,
            is_static,
        } => {
            let kind = if hw {
                "hw"
            } else if write {
                "write"
            } else if read {
                "read"
            } else if rw {
                "rw"
            } else {
                "sw"
            };
            let payload = forward_debug(
                ctx,
                None,
                DebugRequest::BpAdd {
                    target,
                    kind: kind.to_string(),
                    size,
                    condition: cond,
                    is_static,
                },
            )?;
            if ctx.output.json {
                return ctx.output.emit_json("dbg.bp.add", &payload);
            }
            let bp = &payload["breakpoint"];
            ctx.output.emit_text(&format!(
                "Added breakpoint #{} ({}) at {} (static: {})",
                bp["id"].as_u64().unwrap_or(0),
                bp["kind"].as_str().unwrap_or(kind),
                bp["address"].as_str().unwrap_or("<unresolved>"),
                bp["static_address"].as_str().unwrap_or("-"),
            ))
        }
        DbgBpCommand::List => {
            let payload = forward_debug(ctx, None, DebugRequest::BpList)?;
            if ctx.output.json {
                return ctx.output.emit_json("dbg.bp.list", &payload);
            }
            let bps = payload["breakpoints"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if bps.is_empty() {
                return ctx.output.emit_text("No breakpoints set.");
            }
            let mut lines = vec![style::paint(style::HEADER, "Breakpoints:")];
            for bp in bps {
                let id = bp["id"].as_u64().unwrap_or(0);
                let enabled = if bp["enabled"].as_bool().unwrap_or(true) {
                    "on "
                } else {
                    "off"
                };
                let kind = bp["kind"].as_str().unwrap_or("software");
                let addr = bp["address"].as_str().unwrap_or("<unresolved>");
                let static_addr = bp["static_address"].as_str().unwrap_or("-");
                let sym = bp["symbol"]
                    .as_str()
                    .map(|s| format!(" ({s})"))
                    .unwrap_or_default();
                let hits = bp["hit_count"].as_u64().unwrap_or(0);
                lines.push(format!(
                    "  #{:<3} [{}] {:<16} {} (static {}) hits={}{}",
                    id, enabled, kind, addr, static_addr, hits, sym
                ));
            }
            ctx.output.emit_text(&lines.join("\n"))
        }
        DbgBpCommand::Remove { id } => {
            let payload = forward_debug(ctx, None, DebugRequest::BpRemove { id })?;
            if ctx.output.json {
                return ctx.output.emit_json("dbg.bp.remove", &payload);
            }
            ctx.output.emit_text(&format!("Removed breakpoint #{id}."))
        }
        DbgBpCommand::Enable { id } => {
            let payload =
                forward_debug(ctx, None, DebugRequest::BpSetEnabled { id, enabled: true })?;
            if ctx.output.json {
                return ctx.output.emit_json("dbg.bp.enable", &payload);
            }
            ctx.output.emit_text(&format!("Enabled breakpoint #{id}."))
        }
        DbgBpCommand::Disable { id } => {
            let payload =
                forward_debug(ctx, None, DebugRequest::BpSetEnabled { id, enabled: false })?;
            if ctx.output.json {
                return ctx.output.emit_json("dbg.bp.disable", &payload);
            }
            ctx.output.emit_text(&format!("Disabled breakpoint #{id}."))
        }
    }
}

fn cmd_continue(
    ctx: &RuntimeContext,
    wait: bool,
    timeout: Option<&str>,
    all_regs: bool,
) -> Result<(), CliError> {
    let timeout_ms = timeout.map(parse_duration_ms).transpose()?;
    let payload = forward_debug(
        ctx,
        None,
        DebugRequest::Continue {
            wait,
            timeout_ms,
            all_regs,
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.continue", &payload);
    }
    emit_status_text(ctx, &payload)
}

fn cmd_break(ctx: &RuntimeContext, all_regs: bool) -> Result<(), CliError> {
    let payload = forward_debug(ctx, None, DebugRequest::Break { all_regs })?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.break", &payload);
    }
    emit_status_text(ctx, &payload)
}

fn cmd_step(
    ctx: &RuntimeContext,
    kind: DbgStepKind,
    thread_id: Option<u64>,
    all_regs: bool,
) -> Result<(), CliError> {
    let payload = forward_debug(
        ctx,
        None,
        DebugRequest::Step {
            kind: kind.as_str().to_string(),
            thread_id,
            all_regs,
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.step", &payload);
    }
    emit_status_text(ctx, &payload)
}

fn cmd_wait(ctx: &RuntimeContext, timeout: Option<&str>, all_regs: bool) -> Result<(), CliError> {
    let timeout_ms = timeout.map(parse_duration_ms).transpose()?;
    let payload = forward_debug(
        ctx,
        None,
        DebugRequest::Wait {
            timeout_ms,
            all_regs,
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.wait", &payload);
    }
    emit_status_text(ctx, &payload)
}

fn cmd_status(ctx: &RuntimeContext, all_regs: bool) -> Result<(), CliError> {
    let payload = forward_debug(ctx, None, DebugRequest::Status { all_regs })?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.status", &payload);
    }
    emit_status_text(ctx, &payload)
}

fn emit_status_text(ctx: &RuntimeContext, payload: &Value) -> Result<(), CliError> {
    let attached = payload["attached"].as_bool().unwrap_or(false);
    let state = payload["execution_state"]
        .as_str()
        .or_else(|| payload["state"].as_str())
        .unwrap_or("detached");
    if !attached {
        let exit_suffix = payload["exit_code"]
            .as_i64()
            .map(|c| format!(" (exit_code={c})"))
            .unwrap_or_default();
        return ctx
            .output
            .emit_text(&format!("Debugger: {state}{exit_suffix} (not attached)"));
    }
    let engine = payload["engine_id"].as_str().unwrap_or("unknown");
    let pid = payload["pid"]
        .as_u64()
        .map(|p| format!(" pid={p}"))
        .unwrap_or_default();
    let tid = payload["active_thread_id"]
        .as_u64()
        .map(|t| format!(" tid={t}"))
        .unwrap_or_default();
    let exit_suffix = payload["exit_code"]
        .as_i64()
        .map(|c| format!(" exit_code={c}"))
        .unwrap_or_default();
    let reason = payload["stop_reason"]
        .as_str()
        .map(|r| format!(" ({r})"))
        .unwrap_or_default();
    let timed_out = if payload["timed_out"].as_bool().unwrap_or(false) {
        " [timed out]"
    } else {
        ""
    };

    let mut lines = vec![format!(
        "Debugger [{engine}]: {state}{reason}{pid}{tid}{exit_suffix}{timed_out}"
    )];

    if let Some(ip) = payload["ip"].as_str() {
        let static_ip = payload["static_ip"]
            .as_str()
            .filter(|s| *s != ip)
            .map(|v| format!(" (static {v})"))
            .unwrap_or_default();
        let sym = payload["ip_symbol"]
            .as_str()
            .map(|s| format!("  {s}"))
            .unwrap_or_default();
        lines.push(format!("  IP: {ip}{static_ip}{sym}"));
    }

    if let Some(bp) = payload.get("hit_breakpoint").filter(|v| v.is_object()) {
        let id = bp["id"].as_u64().unwrap_or(0);
        let kind = bp["kind"].as_str().unwrap_or("software");
        let sym = bp["symbol"]
            .as_str()
            .map(|s| format!(" ({s})"))
            .unwrap_or_default();
        lines.push(format!("  Hit breakpoint #{id} [{kind}]{sym}"));
    }

    if let Some(regs) = payload["registers"].as_array()
        && !regs.is_empty()
    {
        lines.push(style::paint(style::HEADER, "Registers:"));
        for chunk in regs.chunks(4) {
            let row = chunk
                .iter()
                .map(|r| {
                    format!(
                        "{:<5}={:<18}",
                        r["name"].as_str().unwrap_or(""),
                        r["display"].as_str().unwrap_or("")
                    )
                })
                .collect::<Vec<_>>()
                .join(" ");
            lines.push(format!("  {row}"));
        }
    }

    if let Some(stack) = payload["stack"].as_array()
        && !stack.is_empty()
    {
        lines.push(style::paint(style::HEADER, "Stack:"));
        for f in stack.iter().take(8) {
            let idx = f["index"].as_u64().unwrap_or(0);
            let fip = f["instruction_pointer"].as_str().unwrap_or("0x0");
            let module = f["module_name"].as_str().unwrap_or("");
            let sym = f["symbol_name"].as_str().unwrap_or("");
            let loc = match (module.is_empty(), sym.is_empty()) {
                (false, false) => format!("{module}!{sym}"),
                (false, true) => module.to_string(),
                (true, false) => sym.to_string(),
                (true, true) => String::new(),
            };
            lines.push(format!("  #{idx:<2} {fip}  {loc}"));
        }
    }

    if let Some(disasm) = payload["disassembly"].as_array()
        && !disasm.is_empty()
    {
        lines.push(style::paint(style::HEADER, "Disassembly:"));
        for insn in disasm.iter().take(10) {
            let mark = if insn["is_current_ip"].as_bool().unwrap_or(false) {
                "=>"
            } else {
                "  "
            };
            let addr = insn["address"].as_str().unwrap_or("0x0");
            let mnem = insn["mnemonic"].as_str().unwrap_or("");
            let ops = insn["operands"].as_str().unwrap_or("");
            lines.push(format!("  {mark} {addr}  {mnem:<8} {ops}"));
        }
    }

    if let Some(events) = payload["recent_events"].as_array()
        && !events.is_empty()
    {
        lines.push(format!("Recent events: {}", events.len()));
    }

    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_regs(
    ctx: &RuntimeContext,
    category: DbgRegCategory,
    thread_id: Option<u64>,
) -> Result<(), CliError> {
    let payload = forward_debug(
        ctx,
        None,
        DebugRequest::Regs {
            category: category.as_str().to_string(),
            thread_id,
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.regs", &payload);
    }
    let regs = payload["registers"].as_array().cloned().unwrap_or_default();
    if regs.is_empty() {
        return ctx.output.emit_text("No registers returned.");
    }
    let mut lines = vec![style::paint(style::HEADER, "Registers:")];
    for r in regs {
        let name = r["name"].as_str().unwrap_or("");
        let display = r["display"].as_str().unwrap_or("");
        lines.push(format!(
            "  {:<10} {}",
            style::paint(style::LITERAL, name),
            display
        ));
    }
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_reg_set(
    ctx: &RuntimeContext,
    name: &str,
    value: &str,
    thread_id: Option<u64>,
) -> Result<(), CliError> {
    let payload = forward_debug(
        ctx,
        None,
        DebugRequest::RegSet {
            name: name.to_string(),
            value: value.to_string(),
            thread_id,
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.reg-set", &payload);
    }
    ctx.output.emit_text(&format!(
        "Set {} = {}",
        payload["name"].as_str().unwrap_or(name),
        payload["value"].as_str().unwrap_or(value)
    ))
}

fn dispatch_mem(ctx: &RuntimeContext, action: DbgMemCommand) -> Result<(), CliError> {
    match action {
        DbgMemCommand::Read {
            addr,
            size,
            format,
            is_static,
        } => {
            let payload = forward_debug(
                ctx,
                None,
                DebugRequest::MemRead {
                    target: addr,
                    size,
                    is_static,
                },
            )?;
            if ctx.output.json {
                return ctx.output.emit_json("dbg.mem.read", &payload);
            }
            let b64 = payload["bytes_base64"].as_str().unwrap_or("");
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap_or_default();
            match format {
                DbgMemFormat::Raw => {
                    let hex = payload["hex"].as_str().unwrap_or("");
                    ctx.output.emit_text(hex)
                }
                DbgMemFormat::Ascii => {
                    let s: String = bytes
                        .iter()
                        .map(|&b| {
                            if b.is_ascii_graphic() || b == b' ' {
                                b as char
                            } else {
                                '.'
                            }
                        })
                        .collect();
                    ctx.output.emit_text(&s)
                }
                DbgMemFormat::Hex => {
                    let base = payload["address"]
                        .as_str()
                        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                        .unwrap_or(0);
                    ctx.output.emit_text(&format_hexdump(base, &bytes))
                }
            }
        }
        DbgMemCommand::Write {
            addr,
            hex,
            is_static,
        } => {
            let payload = forward_debug(
                ctx,
                None,
                DebugRequest::MemWrite {
                    target: addr,
                    hex_bytes: hex,
                    is_static,
                },
            )?;
            if ctx.output.json {
                return ctx.output.emit_json("dbg.mem.write", &payload);
            }
            ctx.output.emit_text(&format!(
                "Wrote {} byte(s) at {}",
                payload["written"].as_u64().unwrap_or(0),
                payload["address"].as_str().unwrap_or("?")
            ))
        }
        DbgMemCommand::Regions => {
            let payload = forward_debug(ctx, None, DebugRequest::MemRegions)?;
            if ctx.output.json {
                return ctx.output.emit_json("dbg.mem.regions", &payload);
            }
            let regions = payload["regions"].as_array().cloned().unwrap_or_default();
            if regions.is_empty() {
                return ctx.output.emit_text("No memory regions reported.");
            }
            let mut lines = vec![style::paint(style::HEADER, "Memory regions:")];
            for r in regions {
                let base = r["base"].as_str().unwrap_or("0x0");
                let size = r["size"].as_str().unwrap_or("0x0");
                let p = &r["protection"];
                let rwx = format!(
                    "{}{}{}",
                    if p["read"].as_bool().unwrap_or(false) {
                        'r'
                    } else {
                        '-'
                    },
                    if p["write"].as_bool().unwrap_or(false) {
                        'w'
                    } else {
                        '-'
                    },
                    if p["execute"].as_bool().unwrap_or(false) {
                        'x'
                    } else {
                        '-'
                    },
                );
                let name = r["name"].as_str().unwrap_or("");
                lines.push(format!("  {:<18} {:<12} {}  {}", base, size, rwx, name));
            }
            ctx.output.emit_text(&lines.join("\n"))
        }
    }
}

fn format_hexdump(base: u64, bytes: &[u8]) -> String {
    let mut lines = Vec::new();
    for (idx, chunk) in bytes.chunks(16).enumerate() {
        let addr = base.saturating_add((idx * 16) as u64);
        let mut hex_part = String::new();
        let mut ascii_part = String::new();
        for i in 0..16 {
            if let Some(&b) = chunk.get(i) {
                use std::fmt::Write as _;
                let _ = write!(hex_part, "{b:02x} ");
                ascii_part.push(if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                });
            } else {
                hex_part.push_str("   ");
            }
        }
        lines.push(format!("0x{addr:016x}  {hex_part} |{ascii_part}|"));
    }
    lines.join("\n")
}

fn cmd_bt(ctx: &RuntimeContext, max_frames: usize, thread_id: Option<u64>) -> Result<(), CliError> {
    let payload = forward_debug(
        ctx,
        None,
        DebugRequest::Backtrace {
            max_frames,
            thread_id,
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.bt", &payload);
    }
    let frames = payload["frames"].as_array().cloned().unwrap_or_default();
    if frames.is_empty() {
        return ctx.output.emit_text("No stack frames.");
    }
    let mut lines = vec![style::paint(style::HEADER, "Backtrace:")];
    for f in frames {
        let idx = f["index"].as_u64().unwrap_or(0);
        let ip = f["instruction_pointer"].as_str().unwrap_or("0x0");
        let module = f["module_name"].as_str().unwrap_or("");
        let sym = f["symbol_name"].as_str().unwrap_or("");
        let loc = match (module.is_empty(), sym.is_empty()) {
            (false, false) => format!("{module}!{sym}"),
            (false, true) => module.to_string(),
            (true, false) => sym.to_string(),
            (true, true) => String::new(),
        };
        lines.push(format!("  #{idx:<2} {ip}  {loc}"));
    }
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_threads(ctx: &RuntimeContext) -> Result<(), CliError> {
    let payload = forward_debug(ctx, None, DebugRequest::Threads)?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.threads", &payload);
    }
    let threads = payload["threads"].as_array().cloned().unwrap_or_default();
    if threads.is_empty() {
        return ctx.output.emit_text("No threads reported.");
    }
    let mut lines = vec![style::paint(style::HEADER, "Threads:")];
    for t in threads {
        let cur = if t["isCurrent"].as_bool().unwrap_or(false) {
            "*"
        } else {
            " "
        };
        let id = t["id"].as_u64().unwrap_or(0);
        let state = t["state"].as_str().unwrap_or("unknown");
        let ip = t["instructionPointer"].as_str().unwrap_or("-");
        let name = t["name"].as_str().unwrap_or("");
        lines.push(format!("  {cur} tid={id:<8} {state:<10} ip={ip} {name}"));
    }
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_select_thread(ctx: &RuntimeContext, thread_id: u64) -> Result<(), CliError> {
    let payload = forward_debug(ctx, None, DebugRequest::SelectThread { thread_id })?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.thread", &payload);
    }
    ctx.output
        .emit_text(&format!("Selected thread {thread_id}."))
}

fn cmd_modules(ctx: &RuntimeContext) -> Result<(), CliError> {
    let payload = forward_debug(ctx, None, DebugRequest::Modules)?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.modules", &payload);
    }
    let modules = payload["modules"].as_array().cloned().unwrap_or_default();
    if modules.is_empty() {
        return ctx.output.emit_text("No modules reported.");
    }
    let mut lines = vec![style::paint(style::HEADER, "Modules:")];
    for m in modules {
        let base = m["base"].as_str().unwrap_or("0x0");
        let size = m["size"].as_str().unwrap_or("0x0");
        let name = m["name"].as_str().unwrap_or("");
        lines.push(format!("  {:<18} {:<12} {}", base, size, name));
    }
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_eval(
    ctx: &RuntimeContext,
    expression: &str,
    thread_id: Option<u64>,
) -> Result<(), CliError> {
    let payload = forward_debug(
        ctx,
        None,
        DebugRequest::Eval {
            expression: expression.to_string(),
            thread_id,
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.eval", &payload);
    }
    ctx.output
        .emit_text(payload["display"].as_str().unwrap_or(""))
}

fn cmd_exec(ctx: &RuntimeContext, command: &str) -> Result<(), CliError> {
    let payload = forward_debug(
        ctx,
        None,
        DebugRequest::Exec {
            command: command.to_string(),
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("dbg.exec", &payload);
    }
    ctx.output
        .emit_text(payload["output"].as_str().unwrap_or(""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_ms_handles_units_and_rejects_invalid() {
        assert_eq!(parse_duration_ms("500ms").unwrap(), 500);
        assert_eq!(parse_duration_ms("30s").unwrap(), 30_000);
        assert_eq!(parse_duration_ms("2m").unwrap(), 120_000);
        assert_eq!(parse_duration_ms("1h").unwrap(), 3_600_000);
        assert_eq!(parse_duration_ms("15").unwrap(), 15_000);
        assert!(parse_duration_ms("").is_err());
        assert!(parse_duration_ms("abc").is_err());
    }
}
