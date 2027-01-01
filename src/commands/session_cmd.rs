//! Headless session lifecycle (`open`, `sessions`, `save`, `close`, `daemon`),
//! core edit commands (`rename`, `comment`, `sig`, `type`, `bookmark`, `import-types`),
//! and generic plugin/session tool invocation (`call`).

use std::path::Path;
use std::time::Duration;

use gdk_install::settings::{
    load_session_bridge_debug_permissions, load_settings_map, resolve_settings_file,
};
use gdk_install::{DebugAccessPolicy, DebugPermissions};
use serde_json::{Map, Value};

use crate::RuntimeContext;
use crate::cli::{
    AnalysisMode, AttachShell, BookmarkCommand, CommentPlacementArg, DaemonCommand, DebugPolicyArg,
    SessionCommand,
};
use crate::output::CliError;
use crate::schema::{
    BookmarksPayload, CallToolPayload, EditResultPayload, ImportTypesPayload, SessionAttachPayload,
    ToolsListPayload,
};
use crate::session::client::{
    DaemonClient, discover_desktop_sessions, forward_to_session_required, inspect_session_attach,
    list_all_sessions,
};
use crate::session::daemon::{daemon_state_path, resolve_idle_timeout_secs, run_daemon};
use crate::session::protocol::{
    ClosedSessionItem, DaemonRequest, DaemonStatusPayload, JobCommandAddress, JobCommandRequest,
    JobQuery, SessionClosePayload, SessionEventsPayload, SessionJob, SessionJobsPayload,
    SessionOpenPayload, SessionSavePayload, SessionSnapshot, WorkerRequest,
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
            debug_policy,
            allow_debug_launch,
            allow_debug_attach,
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
                debug_permissions: DebugPermissions {
                    policy: DebugAccessPolicy::parse_str(&debug_policy).unwrap_or_default(),
                    allow_launch: allow_debug_launch,
                    allow_attach: allow_debug_attach,
                },
                parent_pid,
            },
        ),
    }
}

pub fn dispatch_session(ctx: &RuntimeContext, action: SessionCommand) -> Result<(), CliError> {
    match action {
        SessionCommand::List => cmd_sessions(ctx),
        SessionCommand::Attach {
            target,
            env,
            shell,
            all_regs,
        } => cmd_session_attach(ctx, target.as_deref(), env, shell, all_regs),
        SessionCommand::Snapshot { target } => {
            cmd_session_snapshot(&ctx_for_target(ctx, target.as_deref()))
        }
        SessionCommand::Events {
            target,
            after,
            limit,
        } => cmd_session_events(&ctx_for_target(ctx, target.as_deref()), after, limit),
        SessionCommand::Jobs { target } => {
            cmd_session_jobs(&ctx_for_target(ctx, target.as_deref()))
        }
        SessionCommand::JobSubmit {
            kind,
            target,
            tier,
            request_id,
            session_target,
        } => cmd_session_job_submit(
            &ctx_for_target(ctx, session_target.as_deref()),
            &kind,
            &target,
            tier.as_deref(),
            request_id.as_deref(),
        ),
        SessionCommand::JobStop {
            job_id,
            run_id,
            session_target,
        } => cmd_session_job_stop(
            &ctx_for_target(ctx, session_target.as_deref()),
            &job_id,
            run_id,
        ),
        SessionCommand::JobPause {
            job_id,
            run_id,
            session_target,
        } => cmd_session_job_pause(
            &ctx_for_target(ctx, session_target.as_deref()),
            &job_id,
            run_id,
        ),
        SessionCommand::JobResume {
            job_id,
            run_id,
            session_target,
        } => cmd_session_job_resume(
            &ctx_for_target(ctx, session_target.as_deref()),
            &job_id,
            run_id,
        ),
        SessionCommand::JobStatus {
            job_id,
            run_id,
            session_target,
        } => cmd_session_job_status(
            &ctx_for_target(ctx, session_target.as_deref()),
            &job_id,
            run_id,
        ),
        SessionCommand::Detach { target, client_id } => cmd_session_detach(
            &ctx_for_target(ctx, target.as_deref()),
            client_id.as_deref(),
        ),
    }
}

fn ctx_for_target(ctx: &RuntimeContext, target: Option<&str>) -> RuntimeContext {
    let mut effective = ctx.clone();
    if let Some(selector) = target.map(str::trim).filter(|s| !s.is_empty()) {
        effective.session = Some(selector.to_string());
    }
    effective
}

fn cmd_session_snapshot(ctx: &RuntimeContext) -> Result<(), CliError> {
    let snapshot: SessionSnapshot = forward_to_session_required(ctx, WorkerRequest::Snapshot)?;
    if ctx.output.json {
        return ctx.output.emit_json("session.snapshot", &snapshot);
    }
    let dirty = if snapshot.dirty {
        format!("dirty ({} edits)", snapshot.edit_count)
    } else {
        "clean".to_string()
    };
    ctx.output.emit_text(&format!(
        "Session {} [{}]\n  binary: {}\n  state: {}\n  permissions: {}{}\n  jobs: {} ({} active)\n  events: {}\n  attached clients: {}",
        style::paint(style::LITERAL, &snapshot.session_id),
        snapshot.kind,
        snapshot.binary,
        dirty,
        format_debug_permissions_badge(
            &snapshot.permissions.debug_policy,
            snapshot.permissions.debug_allow_launch,
            snapshot.permissions.debug_allow_attach,
        ),
        if snapshot.permissions.read_only {
            " [read-only]"
        } else {
            ""
        },
        snapshot.jobs.len() + snapshot.agent_jobs.len(),
        snapshot.jobs.iter().filter(|j| j.is_active()).count(),
        snapshot.event_seq,
        snapshot.attached_clients.len(),
    ))
}

fn cmd_session_events(ctx: &RuntimeContext, after: u64, limit: usize) -> Result<(), CliError> {
    let payload: SessionEventsPayload = forward_to_session_required(
        ctx,
        WorkerRequest::Events {
            after_seq: after,
            limit,
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("session.events", &payload);
    }
    let gap = if payload.gap_detected {
        " (gap detected; fresh snapshot attached)"
    } else {
        ""
    };
    let mut lines = vec![format!(
        "Session {} events {after}..{} ({} returned){gap}",
        payload.session_id,
        payload.next_seq,
        payload.events.len()
    )];
    for event in &payload.events {
        lines.push(format!(
            "  #{} {} {}{}{}",
            event.seq,
            event.kind,
            event.source,
            event
                .target
                .as_deref()
                .map(|target| format!(" -> {target}"))
                .unwrap_or_default(),
            event
                .state
                .as_deref()
                .map(|state| format!(" [{state}]"))
                .unwrap_or_default(),
        ));
    }
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_session_jobs(ctx: &RuntimeContext) -> Result<(), CliError> {
    let payload: SessionJobsPayload = forward_to_session_required(ctx, WorkerRequest::JobList)?;
    if ctx.output.json {
        return ctx.output.emit_json("session.jobs", &payload);
    }
    if payload.jobs.is_empty() && payload.agent_jobs.is_empty() {
        return ctx.output.emit_text("No jobs in this session.");
    }
    let mut lines = Vec::new();
    for job in &payload.jobs {
        lines.push(format!(
            "{} [{}] {} ({})",
            job.id, job.state, job.title, job.kind
        ));
    }
    for job in &payload.agent_jobs {
        let id = job.get("id").and_then(Value::as_str).unwrap_or("agent-job");
        let state = job
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let title = job
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("agent job");
        lines.push(format!("{id} [{state}] {title} (agent)"));
    }
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_session_job_submit(
    ctx: &RuntimeContext,
    kind: &str,
    target: &str,
    tier: Option<&str>,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    let mut args = Map::new();
    args.insert("target".to_string(), Value::String(target.to_string()));
    if let Some(tier) = tier {
        args.insert("tier".to_string(), Value::String(tier.to_string()));
    }
    if let Some(request_id) = request_id {
        args.insert(
            "request_id".to_string(),
            Value::String(request_id.to_string()),
        );
    }
    let job: SessionJob = forward_to_session_required(
        ctx,
        WorkerRequest::JobSubmit {
            kind: kind.to_string(),
            args: Value::Object(args),
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("session.job-submit", &job);
    }
    ctx.output.emit_text(&format!(
        "Submitted {} job {} ({})",
        job.kind, job.id, job.state
    ))
}

fn cmd_session_job_stop(
    ctx: &RuntimeContext,
    job_id: &str,
    run_id: Option<u64>,
) -> Result<(), CliError> {
    let (session_id, run_id) = resolve_job_command(ctx, job_id, run_id)?;
    let job: SessionJob = forward_to_session_required(
        ctx,
        WorkerRequest::JobStopRun {
            command: job_command(session_id, job_id, run_id),
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("session.job-stop", &job);
    }
    let verb = if job.state == "stopping" {
        "Stopping"
    } else {
        "Stopped"
    };
    ctx.output
        .emit_text(&format!("{verb} job {} ({})", job.id, job.state))
}

fn resolve_job_command(
    ctx: &RuntimeContext,
    job_id: &str,
    run_id: Option<u64>,
) -> Result<(String, u64), CliError> {
    let snapshot: SessionSnapshot = forward_to_session_required(ctx, WorkerRequest::Snapshot)?;
    let current = snapshot
        .jobs
        .iter()
        .find(|job| job.id == job_id)
        .map(|job| job.run_id)
        .ok_or_else(|| {
            CliError::not_found(format!(
                "job '{job_id}' was not found in session '{}'",
                snapshot.session_id
            ))
        })?;
    Ok((snapshot.session_id, run_id.unwrap_or(current)))
}

fn job_command(session_id: String, job_id: &str, run_id: u64) -> JobCommandRequest {
    JobCommandRequest {
        command_id: uuid::Uuid::new_v4().to_string(),
        address: JobCommandAddress {
            session_id,
            job_id: job_id.to_string(),
            run_id,
        },
    }
}

fn cmd_session_job_pause(
    ctx: &RuntimeContext,
    job_id: &str,
    run_id: Option<u64>,
) -> Result<(), CliError> {
    let (session_id, run_id) = resolve_job_command(ctx, job_id, run_id)?;
    let job: SessionJob = forward_to_session_required(
        ctx,
        WorkerRequest::JobPause {
            command: job_command(session_id, job_id, run_id),
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("session.job-pause", &job);
    }
    let verb = if job.state == "paused" {
        "Paused"
    } else {
        "Pausing"
    };
    ctx.output
        .emit_text(&format!("{verb} job {} ({})", job.id, job.state))
}

fn cmd_session_job_resume(
    ctx: &RuntimeContext,
    job_id: &str,
    run_id: Option<u64>,
) -> Result<(), CliError> {
    let (session_id, run_id) = resolve_job_command(ctx, job_id, run_id)?;
    let job: SessionJob = forward_to_session_required(
        ctx,
        WorkerRequest::JobResume {
            command: job_command(session_id, job_id, run_id),
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("session.job-resume", &job);
    }
    ctx.output
        .emit_text(&format!("Resuming job {} ({})", job.id, job.state))
}

fn cmd_session_job_status(
    ctx: &RuntimeContext,
    job_id: &str,
    run_id: Option<u64>,
) -> Result<(), CliError> {
    let snapshot: SessionSnapshot = forward_to_session_required(ctx, WorkerRequest::Snapshot)?;
    let job: SessionJob = forward_to_session_required(
        ctx,
        WorkerRequest::JobStatus {
            query: JobQuery {
                session_id: snapshot.session_id,
                job_id: job_id.to_string(),
                run_id,
            },
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("session.job-status", &job);
    }
    let progress = match (job.progress_current, job.progress_total) {
        (Some(current), Some(total)) if total > 0 => {
            format!(
                " {current}/{total} {}",
                job.progress_unit.as_deref().unwrap_or("units")
            )
        }
        _ => String::new(),
    };
    ctx.output.emit_text(&format!(
        "{} [{}] run {} {}{}",
        job.id, job.state, job.run_id, job.phase, progress
    ))
}

fn cmd_session_detach(ctx: &RuntimeContext, client_id: Option<&str>) -> Result<(), CliError> {
    let client_id = client_id
        .map(str::to_string)
        .or_else(|| {
            std::env::var("GDK_CLIENT_ID")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| format!("cli-{}", std::process::id()));
    let value: Value = forward_to_session_required(
        ctx,
        WorkerRequest::Detach {
            client_id: Some(client_id),
        },
    )?;
    if ctx.output.json {
        return ctx.output.emit_json("session.detach", &value);
    }
    ctx.output.emit_text(&format!(
        "Detached client from session {} (session remains live)",
        value
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
    ))
}

fn format_shell_session_export(session_id: &str, shell: AttachShell) -> String {
    let resolved = match shell {
        AttachShell::Auto => {
            #[cfg(windows)]
            {
                AttachShell::Powershell
            }
            #[cfg(not(windows))]
            {
                AttachShell::Sh
            }
        }
        other => other,
    };
    match resolved {
        AttachShell::Powershell => format!("$env:GDK_SESSION = \"{session_id}\""),
        AttachShell::Fish => format!("set -gx GDK_SESSION '{session_id}'"),
        AttachShell::Sh | AttachShell::Bash | AttachShell::Zsh | AttachShell::Auto => {
            format!("export GDK_SESSION='{session_id}'")
        }
    }
}

fn format_debug_permissions_badge(policy: &str, allow_launch: bool, allow_attach: bool) -> String {
    let mut parts = vec![format!("dbg:{policy}")];
    if policy == "allow" {
        if allow_launch {
            parts.push("+launch".to_string());
        }
        if allow_attach {
            parts.push("+attach".to_string());
        }
    }
    parts.join(",")
}

/// Connects to a running headless or live Desktop session without mutating any
/// global default target, inspects its current workspace + debugger state, and
/// optionally prints a shell-local `GDK_SESSION` export command.
pub fn cmd_session_attach(
    ctx: &RuntimeContext,
    target: Option<&str>,
    env_only: bool,
    shell: AttachShell,
    all_regs: bool,
) -> Result<(), CliError> {
    let (session, debug_override_active, debugger) = inspect_session_attach(ctx, target, all_regs)?;
    // Best-effort attachment lease registration. Legacy Desktop bridges that
    // do not implement the control-plane RPC remain inspectable.
    let client_id = std::env::var("GDK_CLIENT_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("cli-{}", std::process::id()));
    let _ = forward_to_session_required::<SessionSnapshot>(
        &ctx_for_target(ctx, target),
        WorkerRequest::Attach {
            client_id: Some(client_id),
            source: Some("cli".to_string()),
            actor: std::env::var("GDK_ACTOR").ok(),
        },
    );
    let env_export = format_shell_session_export(&session.id, shell);
    let payload = SessionAttachPayload {
        session: session.clone(),
        debug_override_active,
        debugger: debugger.clone(),
        env_var: "GDK_SESSION".to_string(),
        env_export: env_export.clone(),
    };

    if ctx.output.json {
        return ctx.output.emit_json("session.attach", &payload);
    }
    if env_only {
        return ctx.output.emit_text(&env_export);
    }

    ctx.output.emit_text(&render_session_attach_text(&payload))
}

fn render_session_attach_text(payload: &SessionAttachPayload) -> String {
    let session = &payload.session;
    let alias_part = session
        .name
        .as_deref()
        .map(|n| format!(" ({n})"))
        .unwrap_or_default();
    let ro_tag = if session.read_only {
        " [read-only]"
    } else {
        ""
    };
    let dirty_tag = if session.dirty {
        format!("dirty ({} edits)", session.edit_count)
    } else {
        "clean".to_string()
    };
    let dbg_badge = format_debug_permissions_badge(
        &session.debug_policy,
        session.debug_allow_launch,
        session.debug_allow_attach,
    );
    let ov_note = if payload.debug_override_active {
        " [session override]"
    } else {
        ""
    };

    let mut lines = vec![format!(
        "Session {} [{}]{alias_part}{ro_tag} (pid {}, up {}s)",
        style::paint(style::LITERAL, &session.id),
        session.kind,
        session.worker_pid,
        session.uptime_secs
    )];
    if let Some(label) = session.window_label.as_deref().filter(|s| !s.is_empty()) {
        lines.push(format!("  window:   {label}"));
    }
    lines.push(format!(
        "  binary:   {} ({}, {}-bit)",
        if session.binary.is_empty() {
            "(none)"
        } else {
            &session.binary
        },
        session.architecture,
        session.bitness
    ));
    if let Some(proj) = session.project.as_deref().filter(|s| !s.is_empty()) {
        lines.push(format!("  project:  {proj}"));
    }
    lines.push(format!("  state:    {dirty_tag}"));
    lines.push(format!("  debugger: {dbg_badge}{ov_note}"));

    if let Some(snap) = &payload.debugger {
        if snap.attached {
            let engine = snap.engine_id.as_deref().unwrap_or("unknown");
            let reason = snap
                .stop_reason
                .as_deref()
                .map(|r| format!(" ({r})"))
                .unwrap_or_default();
            let ip = snap.ip.as_deref().unwrap_or("-");
            let sym = snap
                .ip_symbol
                .as_deref()
                .map(|s| format!(" {s}"))
                .unwrap_or_default();
            lines.push(format!(
                "  live dbg: [{engine}] {}{reason} ip={ip}{sym}",
                snap.execution_state
            ));
        } else {
            lines.push(format!(
                "  live dbg: {} (not attached)",
                snap.execution_state
            ));
        }
    } else if session.debug_policy == "off" {
        lines.push("  live dbg: disabled (`debug_policy = off`)".to_string());
    }

    lines.push(format!(
        "  target:   `--session {}` or `{}`",
        session.id, payload.env_export
    ));
    lines.join("\n")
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
    let payload: DaemonStatusPayload = conn.request(DaemonRequest::Status, CONTROL_TIMEOUT)?;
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

/// Options passed to `gdk open` when creating or attaching to a headless session.
pub struct OpenSessionOptions<'a> {
    pub target: &'a Path,
    pub name: Option<&'a str>,
    pub mode: AnalysisMode,
    pub threads: Option<u32>,
    pub pdb: Option<&'a Path>,
    pub read_only: bool,
    pub debug_policy: Option<DebugPolicyArg>,
    pub allow_debug: bool,
    pub allow_debug_launch: bool,
    pub allow_debug_attach: bool,
    /// Always create an isolated worker instead of joining a matching session.
    pub new_session: bool,
}

/// Resolves effective per-session debugger permissions from `settings.json` defaults
/// plus any explicit per-session CLI flags.
pub fn resolve_session_debug_permissions(
    ctx: &RuntimeContext,
    debug_policy: Option<DebugPolicyArg>,
    allow_debug: bool,
    allow_debug_launch: bool,
    allow_debug_attach: bool,
) -> DebugPermissions {
    let settings_path = resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
    let mut perms = load_settings_map(&settings_path)
        .map(|m| load_session_bridge_debug_permissions(&m))
        .unwrap_or_default();

    if allow_debug {
        perms = DebugPermissions::full();
    }
    if let Some(p) = debug_policy {
        perms.policy = p.to_policy();
    }
    if allow_debug_launch {
        perms.allow_launch = true;
    }
    if allow_debug_attach {
        perms.allow_attach = true;
    }
    perms
}

pub fn cmd_open(ctx: &RuntimeContext, opts: OpenSessionOptions<'_>) -> Result<(), CliError> {
    if !opts.target.exists() {
        return Err(CliError::not_found(format!(
            "target binary or project does not exist: {}",
            opts.target.display()
        )));
    }
    let resolved_target = clean_display_path(
        std::fs::canonicalize(opts.target).unwrap_or_else(|_| opts.target.to_path_buf()),
    );
    let resolved_pdb = opts
        .pdb
        .map(|p| clean_display_path(std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())));
    let debug_perms = resolve_session_debug_permissions(
        ctx,
        opts.debug_policy,
        opts.allow_debug,
        opts.allow_debug_launch,
        opts.allow_debug_attach,
    );

    let target_identity = crate::session::daemon::compute_session_identity(opts.target)?;
    let desktop_matches: Vec<_> = if opts.new_session {
        Vec::new()
    } else {
        discover_desktop_sessions(ctx)
            .into_iter()
            .filter(|desktop| {
                desktop.descriptor.attachable
                    && desktop.descriptor.read_only == opts.read_only
                    && desktop
                        .join_identity()
                        .is_some_and(|identity| identity.matches_revision(&target_identity))
            })
            .collect()
    };
    let headless_matches: Vec<_> = if opts.new_session {
        Vec::new()
    } else if let Some(conn) = DaemonClient::try_connect(ctx) {
        conn.request::<crate::session::protocol::SessionsListPayload>(
            DaemonRequest::ListSessions,
            CONTROL_TIMEOUT,
        )
        .map(|list| {
            list.sessions
                .into_iter()
                .filter(|session| {
                    session.kind == "headless"
                        && session.read_only == opts.read_only
                        && session.identity.matches_revision(&target_identity)
                })
                .collect()
        })
        .unwrap_or_default()
    } else {
        Vec::new()
    };
    let total_matches = desktop_matches.len() + headless_matches.len();
    if total_matches > 1 {
        let mut choices: Vec<String> = desktop_matches
            .iter()
            .map(|d| format!("{} [desktop]", d.descriptor.id))
            .collect();
        choices.extend(
            headless_matches
                .iter()
                .map(|s| format!("{} [headless]", s.id)),
        );
        return Err(CliError::invalid_usage(format!(
            "multiple live sessions match this binary revision and project scope: {}",
            choices.join(", ")
        ))
        .with_remediation(
            "Choose one with `--session <id|name>`, or pass `--new` to open another isolated session.",
        ));
    }

    let payload: SessionOpenPayload = if let Some(desktop) = desktop_matches.into_iter().next() {
        let client_id = std::env::var("GDK_CLIENT_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("cli-{}", std::process::id()));
        let _ = desktop.request::<SessionSnapshot>(
            WorkerRequest::Attach {
                client_id: Some(client_id),
                source: Some("cli".to_string()),
                actor: std::env::var("GDK_ACTOR").ok(),
            },
            CONTROL_TIMEOUT,
        );
        let d = desktop.descriptor;
        SessionOpenPayload {
            id: d.id,
            identity: target_identity,
            name: d.name,
            binary: d.binary,
            project: d.project,
            status: if d.read_only { "read-only" } else { "ready" }.to_string(),
            dirty: d.dirty,
            read_only: d.read_only,
            attachable: d.attachable,
            debug_policy: d.debug_permissions.policy.as_str().to_string(),
            debug_allow_launch: d.debug_permissions.allow_launch,
            debug_allow_attach: d.debug_permissions.allow_attach,
            attached: true,
            worker_pid: d.pid,
            mode: "desktop".to_string(),
            engine_version: d.engine_version,
            architecture: d.architecture,
            bitness: d.bitness,
            image_base: String::new(),
            entry_point: None,
            section_count: 0,
            function_count: 0,
            data_finding_count: 0,
            elapsed_ms: 0,
        }
    } else {
        let conn = DaemonClient::ensure_running(ctx, None)?;
        ctx.output.log_info(&format!(
            "Opening headless session for {} ({} mode)...",
            resolved_target.display(),
            opts.mode.as_str()
        ));

        conn.request(
            DaemonRequest::Open {
                target: resolved_target.display().to_string(),
                name: opts.name.map(ToString::to_string),
                mode: opts.mode.as_str().to_string(),
                threads: opts.threads,
                pdb: resolved_pdb.map(|p| p.display().to_string()),
                read_only: opts.read_only,
                debug_policy: debug_perms.policy.as_str().to_string(),
                debug_allow_launch: debug_perms.allow_launch,
                debug_allow_attach: debug_perms.allow_attach,
                engine_override: ctx.engine_override.clone(),
                engine_path_override: ctx
                    .engine_path_override
                    .as_ref()
                    .map(|p| p.display().to_string()),
                new_session: opts.new_session,
            },
            OPEN_TIMEOUT,
        )?
    };

    if ctx.output.json {
        return ctx.output.emit_json("open", &payload);
    }

    let action = if payload.attached {
        "Attached to"
    } else {
        "Opened"
    };
    let alias_part = payload
        .name
        .as_deref()
        .map(|n| format!(" ({n})"))
        .unwrap_or_default();
    let ro_tag = if payload.read_only {
        " [read-only]"
    } else {
        ""
    };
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
        format!(
            "Active sessions ({}) [{daemon_note}]:",
            payload.sessions.len()
        ),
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
        let dbg_badge = format_debug_permissions_badge(
            &s.debug_policy,
            s.debug_allow_launch,
            s.debug_allow_attach,
        );
        lines.push(format!(
            "  {} [{:<8}] name={:<12} {:<14} {:<18} pid={:<7} up={:<5}s {}",
            style::paint(style::LITERAL, format!("{:<14}", s.id)),
            s.kind,
            name,
            state,
            dbg_badge,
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
    if let Some(sel) = ctx
        .session
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let targets_desktop = sel.eq_ignore_ascii_case("desktop")
            || discover_desktop_sessions(ctx).iter().any(|d| {
                d.descriptor.id.eq_ignore_ascii_case(sel)
                    || d.descriptor
                        .name
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case(sel))
            });
        if targets_desktop {
            let desktops: Vec<_> = discover_desktop_sessions(ctx)
                .into_iter()
                .filter(|d| {
                    sel.eq_ignore_ascii_case("desktop")
                        || d.descriptor.id.eq_ignore_ascii_case(sel)
                        || d.descriptor
                            .name
                            .as_deref()
                            .is_some_and(|n| n.eq_ignore_ascii_case(sel))
                })
                .collect();
            if desktops.is_empty() {
                return Err(CliError::not_found(format!("session '{sel}' not found")));
            }
            let closed = close_desktop_sessions(&desktops, save, discard, out)?;
            return emit_close_payload(
                ctx,
                &SessionClosePayload {
                    closed,
                    remaining_sessions: 0,
                },
            );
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
            return ctx
                .output
                .emit_text("No active headless sessions to close.");
        }
        let desktops = discover_desktop_sessions(ctx);
        if !desktops.is_empty() {
            if all {
                let closed = close_desktop_sessions(&desktops, save, discard, out)?;
                return emit_close_payload(
                    ctx,
                    &SessionClosePayload {
                        closed,
                        remaining_sessions: 0,
                    },
                );
            }
            return Err(CliError::invalid_usage(
                "no headless sessions are open; target a worker-backed Desktop session with `--session desktop` or pass `--all`",
            )
            .with_remediation("Pass `--session <desktop-id>` or `--all`; UI-owned Desktop bridges remain detach-only."));
        }
        return Err(
            CliError::not_found("no headless sessions are currently open")
                .with_remediation("Run `gdk open <binary-or-project.gdkp>` to open a session."),
        );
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

    let mut payload: SessionClosePayload = conn.request(
        DaemonRequest::Close {
            session: ctx.session.clone(),
            all,
            save,
            discard,
            out: out_str,
        },
        OPEN_TIMEOUT,
    )?;
    if all {
        let desktops: Vec<_> = discover_desktop_sessions(ctx)
            .into_iter()
            .filter(|d| {
                d.request::<Value>(WorkerRequest::Ping, CONTROL_TIMEOUT)
                    .ok()
                    .and_then(|p| {
                        p.get("kind")
                            .and_then(Value::as_str)
                            .map(ToString::to_string)
                    })
                    .as_deref()
                    == Some("desktop-worker")
            })
            .collect();
        if let Ok(mut closed) = close_desktop_sessions(&desktops, save, discard, out) {
            payload.closed.append(&mut closed);
        }
    }

    emit_close_payload(ctx, &payload)
}

fn emit_close_payload(ctx: &RuntimeContext, payload: &SessionClosePayload) -> Result<(), CliError> {
    if ctx.output.json {
        return ctx.output.emit_json("close", payload);
    }
    if payload.closed.is_empty() {
        return ctx
            .output
            .emit_text("No active headless sessions to close.");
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

fn close_desktop_sessions(
    desktops: &[crate::session::client::LiveDesktopSession],
    save: bool,
    discard: bool,
    out: Option<&Path>,
) -> Result<Vec<ClosedSessionItem>, CliError> {
    if save && discard {
        return Err(CliError::invalid_usage(
            "cannot combine `--save` and `--discard`",
        ));
    }
    let mut closed = Vec::new();
    for desktop in desktops {
        let d = &desktop.descriptor;
        if d.dirty && !save && !discard {
            return Err(CliError::invalid_usage(format!(
                "session '{}' has {} unsaved edit(s); refusing to close without `--save` or `--discard`",
                d.id,
                d.edit_count.max(1)
            ))
            .with_remediation(format!(
                "Pass `--save` to persist changes or `--discard` to close '{}' without saving.",
                d.id
            )));
        }
        let mut saved = false;
        let mut project_path = d.project.clone();
        if save {
            match desktop.request::<Value>(
                WorkerRequest::Save {
                    out: out.map(|p| p.display().to_string()),
                    force: false,
                },
                OPEN_TIMEOUT,
            ) {
                Ok(value) => {
                    saved = true;
                    if let Some(path) = value.get("project_path").and_then(Value::as_str) {
                        project_path = Some(path.to_string());
                    }
                }
                Err(err) => return Err(err),
            }
        }
        match desktop.request::<Value>(WorkerRequest::Shutdown, CONTROL_TIMEOUT) {
            Ok(_) => closed.push(ClosedSessionItem {
                id: d.id.clone(),
                name: d.name.clone(),
                binary: d.binary.clone(),
                saved,
                discarded_edits: d.dirty && discard,
                project_path,
            }),
            Err(err) if err.code == "invalid_usage" => {
                return Err(CliError::invalid_usage(format!(
                    "cannot close UI-owned GDK Desktop session '{}' from the CLI",
                    d.id
                ))
                .with_remediation(
                    "Close the window in GDK Desktop to detach. Worker-backed sessions can be shut down from the CLI.",
                ));
            }
            Err(err) => return Err(err),
        }
    }
    Ok(closed)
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
        BookmarkCommand::Remove { target } => {
            ("bookmark.remove", WorkerRequest::BookmarkRemove { target })
        }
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
    let Some(tool_name) = tool.filter(|_| !list) else {
        let payload: ToolsListPayload = forward_to_session_required(ctx, WorkerRequest::ListTools)?;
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
                format!(
                    "{:<28} [{:<10} {:<5}] {}",
                    t.name, t.source, rw, t.description
                )
            })
            .collect();
        return ctx.output.emit_text(&lines.join("\n"));
    };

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
        let parsed_val =
            serde_json::from_str::<Value>(v).unwrap_or_else(|_| Value::String(v.to_string()));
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
