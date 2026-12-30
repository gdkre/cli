//! Headless session lifecycle (`open`, `sessions`, `save`, `close`, `daemon`),
//! core edit commands (`rename`, `comment`, `sig`, `type`, `bookmark`, `import-types`),
//! and generic plugin/session tool invocation (`call`).

use std::path::Path;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::RuntimeContext;
use crate::cli::{
    AnalysisMode, BookmarkCommand, CommentPlacementArg, DaemonCommand, SessionCommand,
};
use crate::output::CliError;
use crate::schema::{
    BookmarksPayload, CallToolPayload, EditResultPayload, ImportTypesPayload, ToolsListPayload,
};
use crate::session::client::{
    DaemonClient, discover_desktop_sessions, forward_to_session_required, list_all_sessions,
};
use crate::session::daemon::{daemon_state_path, resolve_idle_timeout_secs, run_daemon};
use crate::session::protocol::{
    DaemonRequest, DaemonStatusPayload, SessionClosePayload, SessionOpenPayload,
    SessionSavePayload, WorkerRequest,
};
use crate::session::worker::{WorkerStartArgs, run_worker};
use crate::style;

const OPEN_TIMEOUT: Duration = Duration::from_secs(600);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);

pub fn dispatch_daemon(ctx: &RuntimeContext, action: DaemonCommand) -> Result<(), CliError> {
    match action {
        DaemonCommand::Status => cmd_daemon_status(ctx),
        DaemonCommand::Start { idle_timeout } => cmd_daemon_start(ctx, idle_timeout),
        DaemonCommand::Stop { force } => cmd_daemon_stop(ctx, force),
        DaemonCommand::Serve { idle_timeout } => run_daemon(ctx, idle_timeout),
        DaemonCommand::Worker {
            session_id,
            target,
            mode,
            threads,
            pdb,
            read_only,
            parent_pid,
        } => run_worker(
            ctx,
            WorkerStartArgs {
                session_id,
                target,
                mode,
                threads,
                pdb,
                read_only,
                parent_pid,
            },
        ),
    }
}

pub fn dispatch_session(ctx: &RuntimeContext, action: SessionCommand) -> Result<(), CliError> {
    match action {
        SessionCommand::List => cmd_sessions(ctx),
    }
}

pub fn cmd_daemon_status(ctx: &RuntimeContext) -> Result<(), CliError> {
    let payload = if let Some(conn) = DaemonClient::try_connect(ctx) {
        conn.request::<DaemonStatusPayload>(DaemonRequest::Status, CONTROL_TIMEOUT)?
    } else {
        DaemonStatusPayload {
            running: false,
            pid: None,
            addr: None,
            version: None,
            uptime_secs: 0,
            idle_timeout_secs: resolve_idle_timeout_secs(None),
            session_count: 0,
            dirty_session_count: 0,
            state_file: daemon_state_path(ctx).display().to_string(),
            stopped: false,
        }
    };

    if ctx.output.json {
        return ctx.output.emit_json("daemon.status", &payload);
    }
    if payload.running {
        ctx.output.emit_text(&format!(
            "GDK session daemon running (pid {}, addr {}, uptime {}s, idle timeout {}s)\n  sessions: {} ({} dirty)",
            payload.pid.unwrap_or(0),
            payload.addr.as_deref().unwrap_or("unknown"),
            payload.uptime_secs,
            payload.idle_timeout_secs,
            payload.session_count,
            payload.dirty_session_count,
        ))
    } else {
        ctx.output
            .emit_text("GDK session daemon is not running (auto-starts on `gdk open`).")
    }
}

pub fn cmd_daemon_start(ctx: &RuntimeContext, idle_timeout: Option<u64>) -> Result<(), CliError> {
    let conn = DaemonClient::ensure_running(ctx, idle_timeout)?;
    let payload: DaemonStatusPayload =
        conn.request(DaemonRequest::Status, CONTROL_TIMEOUT)?;
    if ctx.output.json {
        return ctx.output.emit_json("daemon.start", &payload);
    }
    ctx.output.emit_text(&format!(
        "GDK session daemon running (pid {}, addr {}, idle timeout {}s)",
        payload.pid.unwrap_or(0),
        payload.addr.as_deref().unwrap_or("unknown"),
        payload.idle_timeout_secs,
    ))
}

pub fn cmd_daemon_stop(ctx: &RuntimeContext, force: bool) -> Result<(), CliError> {
    let payload = if let Some(conn) = DaemonClient::try_connect(ctx) {
        conn.request::<DaemonStatusPayload>(DaemonRequest::Stop { force }, CONTROL_TIMEOUT)?
    } else {
        DaemonStatusPayload {
            running: false,
            pid: None,
            addr: None,
            version: None,
            uptime_secs: 0,
            idle_timeout_secs: resolve_idle_timeout_secs(None),
            session_count: 0,
            dirty_session_count: 0,
            state_file: daemon_state_path(ctx).display().to_string(),
            stopped: false,
        }
    };

    if ctx.output.json {
        return ctx.output.emit_json("daemon.stop", &payload);
    }
    if payload.stopped {
        ctx.output.emit_text(&format!(
            "Stopped GDK session daemon (pid {}).",
            payload.pid.unwrap_or(0)
        ))
    } else {
        ctx.output
            .emit_text("GDK session daemon is already stopped.")
    }
}

pub fn cmd_open(
    ctx: &RuntimeContext,
    target: &Path,
    name: Option<&str>,
    mode: AnalysisMode,
    threads: Option<u32>,
    pdb: Option<&Path>,
    read_only: bool,
) -> Result<(), CliError> {
    if !target.exists() {
        return Err(CliError::not_found(format!(
            "target binary or project does not exist: {}",
            target.display()
        )));
    }
    let resolved_target = clean_display_path(
        std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf()),
    );
    let resolved_pdb = pdb.map(|p| {
        clean_display_path(std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()))
    });

    let conn = DaemonClient::ensure_running(ctx, None)?;
    ctx.output.log_info(&format!(
        "Opening headless session for {} ({} mode)...",
        resolved_target.display(),
        mode.as_str()
    ));

    let payload: SessionOpenPayload = conn.request(
        DaemonRequest::Open {
            target: resolved_target.display().to_string(),
            name: name.map(ToString::to_string),
            mode: mode.as_str().to_string(),
            threads,
            pdb: resolved_pdb.map(|p| p.display().to_string()),
            read_only,
            engine_override: ctx.engine_override.clone(),
            engine_path_override: ctx
                .engine_path_override
                .as_ref()
                .map(|p| p.display().to_string()),
        },
        OPEN_TIMEOUT,
    )?;

    if ctx.output.json {
        return ctx.output.emit_json("open", &payload);
    }

    let action = if payload.attached { "Attached to" } else { "Opened" };
    let alias_part = payload
        .name
        .as_deref()
        .map(|n| format!(" ({n})"))
        .unwrap_or_default();
    let ro_tag = if payload.read_only { " [read-only]" } else { "" };
    let proj_line = payload
        .project
        .as_deref()
        .map(|p| format!("\n  project: {p}"))
        .unwrap_or_default();

    ctx.output.emit_text(&format!(
        "{action} session {}{alias_part}{ro_tag} in {} ms (worker pid {})\n  binary: {} ({}, {}-bit){proj_line}\n  image base: {}, entry: {}\n  sections: {}, functions: {}, data findings: {}",
        style::paint(style::LITERAL, &payload.id),
        payload.elapsed_ms,
        payload.worker_pid,
        payload.binary,
        payload.architecture,
        payload.bitness,
        payload.image_base,
        payload.entry_point.as_deref().unwrap_or("none"),
        payload.section_count,
        payload.function_count,
        payload.data_finding_count,
    ))
}

pub fn cmd_sessions(ctx: &RuntimeContext) -> Result<(), CliError> {
    let payload = list_all_sessions(ctx)?;

    if ctx.output.json {
        return ctx.output.emit_json("sessions", &payload);
    }

    if payload.sessions.is_empty() {
        return ctx.output.emit_text(
            "No active headless or Desktop sessions. Open a binary in GDK Desktop or run `gdk open <binary-or-project.gdkp>`.",
        );
    }

    let daemon_note = match payload.daemon_pid {
        Some(pid) => format!("daemon pid {pid}"),
        None => "daemon stopped".to_string(),
    };
    let mut lines = Vec::with_capacity(payload.sessions.len() + 1);
    lines.push(style::paint(
        style::HEADER,
        format!("Active sessions ({}) [{daemon_note}]:", payload.sessions.len()),
    ));
    for s in &payload.sessions {
        let name = s.name.as_deref().unwrap_or("-");
        let mut state = if s.dirty {
            format!("dirty({})", s.edit_count)
        } else if s.read_only {
            "read-only".to_string()
        } else {
            "clean".to_string()
        };
        if s.debugger_attached {
            state.push_str(" [dbg]");
        }
        let target = s
            .project
            .as_deref()
            .filter(|p| !p.is_empty())
            .or_else(|| (!s.binary.is_empty()).then_some(s.binary.as_str()))
            .or(s.window_label.as_deref())
            .unwrap_or("(no binary open)");
        lines.push(format!(
            "  {} [{:<8}] name={:<12} {:<14} pid={:<7} up={:<5}s {}",
            style::paint(style::LITERAL, format!("{:<14}", s.id)),
            s.kind,
            name,
            state,
            s.worker_pid,
            s.uptime_secs,
            target
        ));
    }
    ctx.output.emit_text(&lines.join("\n"))
}

pub fn cmd_save(ctx: &RuntimeContext, out: Option<&Path>, force: bool) -> Result<(), CliError> {
    let out_str = out.map(|p| {
        if p.is_absolute() {
            p.display().to_string()
        } else if let Ok(cwd) = std::env::current_dir() {
            cwd.join(p).display().to_string()
        } else {
            p.display().to_string()
        }
    });
    let payload: SessionSavePayload = forward_to_session_required(
        ctx,
        WorkerRequest::Save {
            out: out_str,
            force,
        },
    )?;

    if ctx.output.json {
        return ctx.output.emit_json("save", &payload);
    }
    ctx.output.emit_text(&format!(
        "Saved session {} -> {}\n  renames: {}, comments: {}, signatures: {}, locals: {}, bookmarks: {}, type sources: {}",
        payload.session_id,
        payload.project_path,
        payload.saved_renames,
        payload.saved_comments,
        payload.saved_signatures,
        payload.saved_local_edits,
        payload.saved_bookmarks,
        payload.saved_type_sources,
    ))
}

pub fn cmd_close(
    ctx: &RuntimeContext,
    all: bool,
    save: bool,
    discard: bool,
    out: Option<&Path>,
) -> Result<(), CliError> {
    if let Some(sel) = ctx.session.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let targets_desktop = sel.eq_ignore_ascii_case("desktop")
            || discover_desktop_sessions(ctx).iter().any(|d| {
                d.descriptor.id.eq_ignore_ascii_case(sel)
                    || d.descriptor
                        .name
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case(sel))
            });
        if targets_desktop {
            return Err(CliError::invalid_usage(
                "cannot close a live GDK Desktop session from the CLI",
            )
            .with_remediation(
                "Close the project or window in GDK Desktop directly, or disable the Local Session Bridge in Desktop Settings.",
            ));
        }
    }

    let Some(conn) = DaemonClient::try_connect(ctx) else {
        if all {
            let empty = SessionClosePayload {
                closed: Vec::new(),
                remaining_sessions: 0,
            };
            if ctx.output.json {
                return ctx.output.emit_json("close", &empty);
            }
            return ctx.output.emit_text("No active headless sessions to close.");
        }
        let desktops = discover_desktop_sessions(ctx);
        if !desktops.is_empty() {
            return Err(CliError::invalid_usage(
                "no headless sessions are open; live GDK Desktop sessions cannot be closed via `gdk close`",
            )
            .with_remediation("Close the window or project in GDK Desktop directly."));
        }
        return Err(CliError::not_found("no headless sessions are currently open")
            .with_remediation("Run `gdk open <binary-or-project.gdkp>` to open a session."));
    };

    let out_str = out.map(|p| {
        if p.is_absolute() {
            p.display().to_string()
        } else if let Ok(cwd) = std::env::current_dir() {
            cwd.join(p).display().to_string()
        } else {
            p.display().to_string()
        }
    });

    let payload: SessionClosePayload = conn.request(
        DaemonRequest::Close {
            session: ctx.session.clone(),
            all,
            save,
            discard,
            out: out_str,
        },
        OPEN_TIMEOUT,
    )?;

    if ctx.output.json {
        return ctx.output.emit_json("close", &payload);
    }
    if payload.closed.is_empty() {
        return ctx.output.emit_text("No active headless sessions to close.");
    }
    let lines: Vec<String> = payload
        .closed
        .iter()
        .map(|c| {
            let note = if c.saved {
                format!(
                    " [saved -> {}]",
                    c.project_path.as_deref().unwrap_or("project")
                )
            } else if c.discarded_edits {
                " [discarded edits]".to_string()
            } else {
                String::new()
            };
            format!("Closed session {}{note} ({})", c.id, c.binary)
        })
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}

pub fn cmd_rename(
    ctx: &RuntimeContext,
    target: &str,
    new_name: &str,
    local_var: Option<&str>,
) -> Result<(), CliError> {
    let payload: EditResultPayload = forward_to_session_required(
        ctx,
        WorkerRequest::Rename {
            target: target.to_string(),
            new_name: new_name.to_string(),
            local_var: local_var.map(ToString::to_string),
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("rename", &payload);
    }
    ctx.output
        .emit_text(&format!("[{}] {}", payload.session_id, payload.detail))
}

pub fn cmd_comment(
    ctx: &RuntimeContext,
    target: &str,
    text: &str,
    placement: CommentPlacementArg,
) -> Result<(), CliError> {
    let payload: EditResultPayload = forward_to_session_required(
        ctx,
        WorkerRequest::Comment {
            target: target.to_string(),
            text: text.to_string(),
            placement: placement.as_str().to_string(),
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("comment", &payload);
    }
    ctx.output
        .emit_text(&format!("[{}] {}", payload.session_id, payload.detail))
}

pub fn cmd_sig(ctx: &RuntimeContext, target: &str, signature: &str) -> Result<(), CliError> {
    let payload: EditResultPayload = forward_to_session_required(
        ctx,
        WorkerRequest::Sig {
            target: target.to_string(),
            signature: signature.to_string(),
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("sig", &payload);
    }
    ctx.output
        .emit_text(&format!("[{}] {}", payload.session_id, payload.detail))
}

pub fn cmd_type(
    ctx: &RuntimeContext,
    target: &str,
    var: &str,
    c_type: &str,
) -> Result<(), CliError> {
    let payload: EditResultPayload = forward_to_session_required(
        ctx,
        WorkerRequest::SetType {
            target: target.to_string(),
            var: var.to_string(),
            c_type: c_type.to_string(),
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("type", &payload);
    }
    ctx.output
        .emit_text(&format!("[{}] {}", payload.session_id, payload.detail))
}

pub fn dispatch_bookmark(ctx: &RuntimeContext, action: BookmarkCommand) -> Result<(), CliError> {
    let (cmd_id, req) = match action {
        BookmarkCommand::Add { target, label } => {
            ("bookmark.add", WorkerRequest::BookmarkAdd { target, label })
        }
        BookmarkCommand::List => ("bookmark.list", WorkerRequest::BookmarkList),
        BookmarkCommand::Remove { target } => (
            "bookmark.remove",
            WorkerRequest::BookmarkRemove { target },
        ),
    };
    let payload: BookmarksPayload = forward_to_session_required(ctx, req)?;
    if ctx.output.json {
        return ctx.output.emit_json(cmd_id, &payload);
    }
    if payload.bookmarks.is_empty() {
        return ctx.output.emit_text("No bookmarks in session.");
    }
    let lines: Vec<String> = payload
        .bookmarks
        .iter()
        .map(|b| format!("{:<18} {:<24} ({})", b.address, b.label, b.location))
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}

pub fn cmd_import_types(ctx: &RuntimeContext, header_or_file: &str) -> Result<(), CliError> {
    let candidate = Path::new(header_or_file);
    let (source, is_file) = if candidate.is_file() {
        let abs = std::fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
        (abs.display().to_string(), true)
    } else {
        (header_or_file.to_string(), false)
    };
    let payload: ImportTypesPayload =
        forward_to_session_required(ctx, WorkerRequest::ImportTypes { source, is_file })?;
    if ctx.output.json {
        return ctx.output.emit_json("import-types", &payload);
    }
    ctx.output.emit_text(&format!(
        "[{}] Imported {} struct(s): {}",
        payload.session_id,
        payload.imported_structs,
        if payload.struct_names.is_empty() {
            "(stored raw declarations)".to_string()
        } else {
            payload.struct_names.join(", ")
        }
    ))
}

pub fn cmd_call(
    ctx: &RuntimeContext,
    tool: Option<&str>,
    args_json: Option<&str>,
    kv_args: &[String],
    list: bool,
) -> Result<(), CliError> {
    if list || tool.is_none() {
        let payload: ToolsListPayload =
            forward_to_session_required(ctx, WorkerRequest::ListTools)?;
        if ctx.output.json {
            return ctx.output.emit_json("call", &payload);
        }
        if payload.tools.is_empty() {
            return ctx.output.emit_text("No tools available in this session.");
        }
        let lines: Vec<String> = payload
            .tools
            .iter()
            .map(|t| {
                let rw = if t.is_write { "write" } else { "read" };
                format!("{:<28} [{:<10} {:<5}] {}", t.name, t.source, rw, t.description)
            })
            .collect();
        return ctx.output.emit_text(&lines.join("\n"));
    }

    let tool_name = tool.unwrap();
    let args = parse_call_args(args_json, kv_args)?;
    let payload: CallToolPayload = forward_to_session_required(
        ctx,
        WorkerRequest::CallTool {
            tool: tool_name.to_string(),
            args,
        },
    )?;

    if ctx.output.json {
        return ctx.output.emit_json("call", &payload);
    }
    let pretty = serde_json::to_string_pretty(&payload.result)
        .unwrap_or_else(|_| payload.result.to_string());
    ctx.output.emit_text(&pretty)
}

fn parse_call_args(args_json: Option<&str>, kv_args: &[String]) -> Result<Value, CliError> {
    let mut obj = Map::new();
    if let Some(raw) = args_json.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed: Value = serde_json::from_str(raw)
            .map_err(|e| CliError::invalid_usage(format!("invalid JSON in `--args`: {e}")))?;
        let Some(map) = parsed.as_object() else {
            return Err(CliError::invalid_usage("`--args` must be a JSON object"));
        };
        for (k, v) in map {
            obj.insert(k.clone(), v.clone());
        }
    }

    for item in kv_args {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            let parsed: Value = serde_json::from_str(trimmed)
                .map_err(|e| CliError::invalid_usage(format!("invalid JSON argument: {e}")))?;
            let Some(map) = parsed.as_object() else {
                return Err(CliError::invalid_usage("JSON payload must be an object"));
            };
            for (k, v) in map {
                obj.insert(k.clone(), v.clone());
            }
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(CliError::invalid_usage(format!(
                "invalid tool argument '{trimmed}'; pass `key=value` pairs or `--args '{{...}}'`"
            )));
        };
        let key = k.trim();
        if key.is_empty() {
            return Err(CliError::invalid_usage(format!(
                "invalid tool argument '{trimmed}'; key name cannot be empty"
            )));
        }
        let parsed_val = serde_json::from_str::<Value>(v)
            .unwrap_or_else(|_| Value::String(v.to_string()));
        obj.insert(key.to_string(), parsed_val);
    }

    Ok(Value::Object(obj))
}

fn clean_display_path(path: std::path::PathBuf) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        if let Some(stripped) = raw.strip_prefix(r"\\?\")
            && !stripped.starts_with("UNC\\")
        {
            return std::path::PathBuf::from(stripped);
        }
    }
    path
}
