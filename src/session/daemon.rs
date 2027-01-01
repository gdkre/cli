//! Local headless session daemon supervising 1 isolated worker process per open
//! session, handling session targeting, idle auto-exit, and unified MCP bridging.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::RuntimeContext;
use crate::output::CliError;
use crate::session::project_io::resolve_gdkp_path;
use crate::session::protocol::{
    ClosedSessionItem, DEFAULT_DAEMON_IDLE_SECS, DaemonRequest, DaemonRequestEnvelope,
    DaemonResponse, DaemonStateFile, DaemonStatusPayload, SessionClosePayload, SessionInfo,
    SessionOpenPayload, SessionsListPayload, WorkerOpenSummary, WorkerReadyHandshake,
    WorkerRequest, WorkerRequestEnvelope, WorkerResponse, now_unix_secs, read_json_line,
    tcp_rpc_roundtrip, write_json_line,
};

const WORKER_RPC_TIMEOUT: Duration = Duration::from_secs(600);
const WORKER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

struct ManagedSession {
    id: String,
    name: Option<String>,
    binary: String,
    canonical_binary: String,
    project: Option<String>,
    canonical_project: Option<String>,
    mode: String,
    engine_version: String,
    architecture: String,
    bitness: u8,
    image_base: String,
    entry_point: Option<String>,
    section_count: u64,
    function_count: u64,
    data_finding_count: u64,
    read_only: bool,
    debug_policy: String,
    debug_allow_launch: bool,
    debug_allow_attach: bool,
    dirty: bool,
    edit_count: usize,
    debugger_attached: bool,
    worker_pid: u32,
    worker_addr: String,
    worker_token: String,
    created_at: u64,
    child: Child,
}

impl ManagedSession {
    fn to_info(&self, now: u64) -> SessionInfo {
        SessionInfo {
            id: self.id.clone(),
            kind: "headless".to_string(),
            name: self.name.clone(),
            binary: self.binary.clone(),
            project: self.project.clone(),
            status: "ready".to_string(),
            dirty: self.dirty,
            read_only: self.read_only,
            debugger_attached: self.debugger_attached,
            debug_policy: self.debug_policy.clone(),
            debug_allow_launch: self.debug_allow_launch,
            debug_allow_attach: self.debug_allow_attach,
            window_label: None,
            worker_pid: self.worker_pid,
            mode: self.mode.clone(),
            engine_version: self.engine_version.clone(),
            architecture: self.architecture.clone(),
            bitness: self.bitness,
            edit_count: self.edit_count,
            created_at: self.created_at,
            uptime_secs: now.saturating_sub(self.created_at),
        }
    }

    fn to_open_payload(&self, attached: bool, elapsed_ms: u64) -> SessionOpenPayload {
        SessionOpenPayload {
            id: self.id.clone(),
            name: self.name.clone(),
            binary: self.binary.clone(),
            project: self.project.clone(),
            status: "ready".to_string(),
            dirty: self.dirty,
            read_only: self.read_only,
            debug_policy: self.debug_policy.clone(),
            debug_allow_launch: self.debug_allow_launch,
            debug_allow_attach: self.debug_allow_attach,
            attached,
            worker_pid: self.worker_pid,
            mode: self.mode.clone(),
            engine_version: self.engine_version.clone(),
            architecture: self.architecture.clone(),
            bitness: self.bitness,
            image_base: self.image_base.clone(),
            entry_point: self.entry_point.clone(),
            section_count: self.section_count,
            function_count: self.function_count,
            data_finding_count: self.data_finding_count,
            elapsed_ms,
        }
    }
}

struct DaemonRegistry {
    sessions: HashMap<String, ManagedSession>,
    last_activity: Instant,
    started_at: u64,
    idle_timeout: Duration,
    addr: String,
    state_file: PathBuf,
}

impl DaemonRegistry {
    fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    /// Reaps any worker processes that exited unexpectedly (crash / OOM) without
    /// affecting other live sessions.
    fn reap_dead_workers(&mut self) {
        let mut dead = Vec::new();
        for (id, sess) in &mut self.sessions {
            if let Ok(Some(_)) = sess.child.try_wait() {
                dead.push(id.clone());
            }
        }
        for id in dead {
            self.sessions.remove(&id);
        }
    }

    fn find_session_id(
        &self,
        selector: Option<&str>,
        binary_hint: Option<&str>,
    ) -> Result<String, CliError> {
        // 1. Explicit `--session <id|name>` or `GDK_SESSION`.
        if let Some(sel) = selector.map(str::trim).filter(|s| !s.is_empty()) {
            // Exact ID or exact name match first.
            if let Some(s) = self.sessions.values().find(|s| {
                s.id.eq_ignore_ascii_case(sel)
                    || s.name
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case(sel))
            }) {
                return Ok(s.id.clone());
            }
            // Unique ID prefix match.
            let prefix_matches: Vec<&ManagedSession> = self
                .sessions
                .values()
                .filter(|s| {
                    s.id.to_ascii_lowercase()
                        .starts_with(&sel.to_ascii_lowercase())
                })
                .collect();
            if prefix_matches.len() == 1 {
                return Ok(prefix_matches[0].id.clone());
            }
            if prefix_matches.len() > 1 {
                let ids: Vec<&str> = prefix_matches.iter().map(|s| s.id.as_str()).collect();
                return Err(CliError::invalid_usage(format!(
                    "ambiguous session prefix '{sel}'; matches: {}",
                    ids.join(", ")
                )));
            }
            return Err(
                CliError::not_found(format!("headless session '{sel}' not found"))
                    .with_remediation("Run `gdk sessions --json` to list open sessions."),
            );
        }

        // 2. Match by binary or project path when passed.
        if let Some(hint) = binary_hint.map(str::trim).filter(|s| !s.is_empty()) {
            let canon = canonical_key(Path::new(hint));
            let matches: Vec<&ManagedSession> = self
                .sessions
                .values()
                .filter(|s| {
                    s.canonical_binary == canon
                        || s.canonical_project.as_deref().is_some_and(|p| p == canon)
                })
                .collect();
            if matches.len() == 1 {
                return Ok(matches[0].id.clone());
            }
            if matches.len() > 1 {
                let list: Vec<String> = matches
                    .iter()
                    .map(|s| match &s.name {
                        Some(n) => format!("{} ({n})", s.id),
                        None => s.id.clone(),
                    })
                    .collect();
                return Err(CliError::invalid_usage(format!(
                    "multiple sessions have '{}' open ({}); pass `--session <id|name>`",
                    hint,
                    list.join(", ")
                )));
            }
            return Err(CliError::not_found(format!(
                "no open session matches '{hint}'"
            )));
        }

        // 3. Smart fallback: auto-select if exactly 1 session is open.
        if self.sessions.len() == 1 {
            return Ok(self.sessions.keys().next().unwrap().clone());
        }
        if self.sessions.is_empty() {
            return Err(
                CliError::not_found("no headless sessions are currently open").with_remediation(
                    "Open a session first with `gdk open <binary-or-project.gdkp>`.",
                ),
            );
        }

        let mut labels: Vec<String> = self
            .sessions
            .values()
            .map(|s| match &s.name {
                Some(n) => format!("{} ({n}: {})", s.id, file_basename(&s.binary)),
                None => format!("{} ({})", s.id, file_basename(&s.binary)),
            })
            .collect();
        labels.sort();
        Err(CliError::invalid_usage(format!(
            "multiple sessions are open ({}); specify `--session <id|name>` or set `GDK_SESSION`",
            labels.join(", ")
        ))
        .with_remediation("Pass `--session <id|name>` or run `gdk sessions --json`."))
    }
}

/// Returns the canonical path to `<data_dir>/daemon/state.json`.
pub fn daemon_state_path(ctx: &RuntimeContext) -> PathBuf {
    ctx.layout.daemon_dir().join("state.json")
}

/// Returns the effective daemon idle timeout in seconds (`GDK_DAEMON_IDLE_SECS` or override).
pub fn resolve_idle_timeout_secs(explicit: Option<u64>) -> u64 {
    if let Some(secs) = explicit {
        return secs;
    }
    if let Ok(raw) = std::env::var("GDK_DAEMON_IDLE_SECS")
        && let Ok(parsed) = raw.trim().parse::<u64>()
    {
        return parsed;
    }
    DEFAULT_DAEMON_IDLE_SECS
}

/// Runs the local headless session daemon foreground event loop (`gdk daemon serve`).
pub fn run_daemon(ctx: &RuntimeContext, idle_timeout_secs: Option<u64>) -> Result<(), CliError> {
    let daemon_dir = ctx.layout.daemon_dir();
    fs::create_dir_all(&daemon_dir).map_err(|e| {
        CliError::runtime_failure(format!(
            "failed to create daemon directory '{}': {e}",
            daemon_dir.display()
        ))
    })?;

    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| CliError::runtime_failure(format!("failed to bind daemon socket: {e}")))?;
    listener.set_nonblocking(true).map_err(|e| {
        CliError::runtime_failure(format!("failed to configure daemon socket: {e}"))
    })?;
    let addr = listener
        .local_addr()
        .map_err(|e| CliError::runtime_failure(format!("failed to inspect daemon addr: {e}")))?
        .to_string();

    let token = uuid::Uuid::new_v4().to_string();
    let started_at = now_unix_secs();
    let idle_secs = resolve_idle_timeout_secs(idle_timeout_secs);
    let state_file = daemon_state_path(ctx);

    let state_doc = DaemonStateFile {
        pid: std::process::id(),
        addr: addr.clone(),
        token: token.clone(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        started_at,
        idle_timeout_secs: idle_secs,
    };
    write_state_file_atomically(&state_file, &state_doc)?;

    let registry = Arc::new(Mutex::new(DaemonRegistry {
        sessions: HashMap::new(),
        last_activity: Instant::now(),
        started_at,
        idle_timeout: Duration::from_secs(idle_secs),
        addr,
        state_file: state_file.clone(),
    }));
    let shutdown = Arc::new(AtomicBool::new(false));

    // Ctrl+C / SIGTERM graceful shutdown handler.
    {
        let stop = Arc::clone(&shutdown);
        let _ = ctrlc::set_handler(move || {
            stop.store(true, Ordering::SeqCst);
        });
    }

    // Idle auto-exit & dead-worker reaper thread (exits ONLY when 0 sessions remain).
    {
        let reg = Arc::clone(&registry);
        let stop = Arc::clone(&shutdown);
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(500));
                if let Ok(mut guard) = reg.lock() {
                    guard.reap_dead_workers();
                    if guard.sessions.is_empty()
                        && guard.idle_timeout.as_secs() > 0
                        && guard.last_activity.elapsed() >= guard.idle_timeout
                    {
                        stop.store(true, Ordering::SeqCst);
                        break;
                    }
                }
            }
        });
    }

    let ctx_arc = Arc::new(ctx.clone());
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let reg = Arc::clone(&registry);
                let stop = Arc::clone(&shutdown);
                let expected_tok = token.clone();
                let ctx_clone = Arc::clone(&ctx_arc);
                thread::spawn(move || {
                    handle_client_conn(stream, &expected_tok, &ctx_clone, &reg, &stop);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => break,
        }
    }

    // Shut down all remaining worker processes cleanly.
    if let Ok(mut guard) = registry.lock() {
        let sessions: Vec<ManagedSession> = guard.sessions.drain().map(|(_, s)| s).collect();
        drop(guard);
        for sess in sessions {
            shutdown_worker(sess);
        }
    }

    // Only remove state.json if it still points to our PID.
    if let Ok(raw) = fs::read_to_string(&state_file)
        && let Ok(parsed) = serde_json::from_str::<DaemonStateFile>(&raw)
        && parsed.pid == std::process::id()
    {
        let _ = fs::remove_file(&state_file);
    }

    Ok(())
}

fn handle_client_conn(
    mut stream: TcpStream,
    expected_token: &str,
    ctx: &RuntimeContext,
    registry: &Arc<Mutex<DaemonRegistry>>,
    shutdown: &Arc<AtomicBool>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_nodelay(true);

    let read_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(read_stream);
    let envelope: DaemonRequestEnvelope = match read_json_line(&mut reader) {
        Ok(env) => env,
        Err(err) => {
            let _ = write_json_line(&mut stream, &DaemonResponse::err(err));
            return;
        }
    };

    if envelope.token != expected_token {
        let _ = write_json_line(
            &mut stream,
            &DaemonResponse::err(CliError::auth_required("invalid daemon IPC token")),
        );
        return;
    }

    let response = dispatch_daemon_request(ctx, registry, shutdown, envelope.request);
    let _ = write_json_line(&mut stream, &response);
}

fn dispatch_daemon_request(
    ctx: &RuntimeContext,
    registry: &Arc<Mutex<DaemonRegistry>>,
    shutdown: &Arc<AtomicBool>,
    request: DaemonRequest,
) -> DaemonResponse {
    match request {
        DaemonRequest::Ping => DaemonResponse::ok(json!({ "ok": true, "pid": std::process::id() })),
        DaemonRequest::Status => {
            let Ok(mut guard) = registry.lock() else {
                return DaemonResponse::err(CliError::runtime_failure("daemon lock poisoned"));
            };
            guard.reap_dead_workers();
            let now = now_unix_secs();
            let dirty_count = guard.sessions.values().filter(|s| s.dirty).count();
            let payload = DaemonStatusPayload {
                running: true,
                pid: Some(std::process::id()),
                addr: Some(guard.addr.clone()),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                uptime_secs: now.saturating_sub(guard.started_at),
                idle_timeout_secs: guard.idle_timeout.as_secs(),
                session_count: guard.sessions.len(),
                dirty_session_count: dirty_count,
                state_file: guard.state_file.display().to_string(),
                stopped: false,
            };
            DaemonResponse::ok(payload)
        }
        DaemonRequest::Stop { force } => {
            let Ok(mut guard) = registry.lock() else {
                return DaemonResponse::err(CliError::runtime_failure("daemon lock poisoned"));
            };
            guard.reap_dead_workers();
            let dirty_sessions: Vec<String> = guard
                .sessions
                .values()
                .filter(|s| s.dirty)
                .map(|s| match &s.name {
                    Some(n) => format!("{} ({n})", s.id),
                    None => s.id.clone(),
                })
                .collect();
            if !dirty_sessions.is_empty() && !force {
                return DaemonResponse::err(
                    CliError::invalid_usage(format!(
                        "refusing to stop daemon while {} session(s) have unsaved changes: {}",
                        dirty_sessions.len(),
                        dirty_sessions.join(", ")
                    ))
                    .with_remediation(
                        "Save or close dirty sessions (`gdk close --all --save` / `--discard`), or re-run `gdk daemon stop --force`.",
                    ),
                );
            }
            let now = now_unix_secs();
            let payload = DaemonStatusPayload {
                running: false,
                pid: Some(std::process::id()),
                addr: Some(guard.addr.clone()),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                uptime_secs: now.saturating_sub(guard.started_at),
                idle_timeout_secs: guard.idle_timeout.as_secs(),
                session_count: 0,
                dirty_session_count: 0,
                state_file: guard.state_file.display().to_string(),
                stopped: true,
            };
            let to_stop: Vec<ManagedSession> = guard.sessions.drain().map(|(_, s)| s).collect();
            drop(guard);
            for sess in to_stop {
                shutdown_worker(sess);
            }
            shutdown.store(true, Ordering::SeqCst);
            DaemonResponse::ok(payload)
        }
        DaemonRequest::ListSessions => {
            let Ok(mut guard) = registry.lock() else {
                return DaemonResponse::err(CliError::runtime_failure("daemon lock poisoned"));
            };
            guard.reap_dead_workers();
            guard.touch();
            let now = now_unix_secs();
            let mut sessions: Vec<SessionInfo> =
                guard.sessions.values().map(|s| s.to_info(now)).collect();
            sessions.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
            DaemonResponse::ok(SessionsListPayload {
                daemon_running: true,
                daemon_pid: Some(std::process::id()),
                sessions,
            })
        }
        DaemonRequest::Open {
            target,
            name,
            mode,
            threads,
            pdb,
            read_only,
            debug_policy,
            debug_allow_launch,
            debug_allow_attach,
            engine_override,
            engine_path_override,
        } => handle_open(
            ctx,
            registry,
            OpenParams {
                target,
                name,
                mode,
                threads,
                pdb,
                read_only,
                debug_policy,
                debug_allow_launch,
                debug_allow_attach,
                engine_override,
                engine_path_override,
            },
        ),
        DaemonRequest::Forward {
            session,
            binary_hint,
            worker_request,
        } => handle_forward(
            registry,
            session.as_deref(),
            binary_hint.as_deref(),
            worker_request,
        ),
        DaemonRequest::Save {
            session,
            out,
            force,
        } => handle_forward(
            registry,
            session.as_deref(),
            None,
            WorkerRequest::Save { out, force },
        ),
        DaemonRequest::Close {
            session,
            all,
            save,
            discard,
            out,
        } => handle_close(
            registry,
            session.as_deref(),
            all,
            save,
            discard,
            out.as_deref(),
        ),
        DaemonRequest::McpRpc {
            session,
            read_only,
            rpc,
        } => handle_mcp_rpc(ctx, registry, session.as_deref(), read_only, rpc),
    }
}

struct OpenParams {
    target: String,
    name: Option<String>,
    mode: String,
    threads: Option<u32>,
    pdb: Option<String>,
    read_only: bool,
    debug_policy: String,
    debug_allow_launch: bool,
    debug_allow_attach: bool,
    engine_override: Option<String>,
    engine_path_override: Option<String>,
}

fn handle_open(
    ctx: &RuntimeContext,
    registry: &Arc<Mutex<DaemonRegistry>>,
    params: OpenParams,
) -> DaemonResponse {
    let target_path = PathBuf::from(&params.target);
    let gdkp_path = resolve_gdkp_path(&target_path);
    let clean_name = params
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    if let Some(alias) = &clean_name
        && (alias.len() > 128 || alias.chars().any(|c| c.is_control() || c == '\0'))
    {
        return DaemonResponse::err(CliError::invalid_usage(
            "session alias must be <= 128 characters and cannot contain control or NUL characters",
        ));
    }

    // Pre-check duplicate alias or already-open `.gdkp` project under brief lock.
    {
        let Ok(mut guard) = registry.lock() else {
            return DaemonResponse::err(CliError::runtime_failure("daemon lock poisoned"));
        };
        guard.reap_dead_workers();
        guard.touch();

        if let Some(proj) = &gdkp_path {
            let canon_proj = canonical_key(proj);
            if let Some(existing) = guard
                .sessions
                .values()
                .find(|s| s.canonical_project.as_deref() == Some(canon_proj.as_str()))
            {
                let alias_conflict = clean_name.as_deref().is_some_and(|req| {
                    existing
                        .name
                        .as_deref()
                        .is_none_or(|cur| !cur.eq_ignore_ascii_case(req))
                });
                if !params.read_only && !alias_conflict {
                    return DaemonResponse::ok(existing.to_open_payload(true, 0));
                }
                if !params.read_only && alias_conflict {
                    return DaemonResponse::err(
                        CliError::invalid_usage(format!(
                            "project '{}' is already open in session '{}'",
                            proj.display(),
                            existing.id
                        ))
                        .with_remediation(format!(
                            "Target the existing session with `--session {}`, or pass `--read-only` to open a separate read-only session.",
                            existing.id
                        )),
                    );
                }
            }
        }

        if let Some(alias) = &clean_name
            && guard.sessions.values().any(|s| {
                s.name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(alias))
            })
        {
            return DaemonResponse::err(
                CliError::invalid_usage(format!("session name '{alias}' is already in use"))
                    .with_remediation("Choose a different `--name` or run `gdk sessions --json`."),
            );
        }
    }

    // Spawn isolated worker process OUTSIDE the daemon lock so concurrent opens run in parallel!
    let session_id = format!("s-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let spawned = spawn_isolated_worker(ctx, &session_id, &params);
    let (child, handshake) = match spawned {
        Ok(pair) => pair,
        Err(err) => return DaemonResponse::err(err),
    };

    if !handshake.ready {
        let mut child = child;
        let _ = child.kill();
        let _ = child.wait();
        let err = handshake
            .error
            .map(|e| e.into_cli_error())
            .unwrap_or_else(|| CliError::runtime_failure("session worker failed to initialize"));
        return DaemonResponse::err(err);
    }

    let (Some(worker_addr), Some(worker_token), Some(summary)) =
        (handshake.addr, handshake.token, handshake.summary)
    else {
        let mut child = child;
        let _ = child.kill();
        let _ = child.wait();
        return DaemonResponse::err(CliError::runtime_failure(
            "session worker returned incomplete ready handshake",
        ));
    };

    let elapsed_ms = summary.elapsed_ms;
    let managed = build_managed_session(
        session_id.clone(),
        clean_name.clone(),
        summary,
        handshake.pid,
        worker_addr,
        worker_token,
        child,
    );

    let Ok(mut guard) = registry.lock() else {
        shutdown_worker(managed);
        return DaemonResponse::err(CliError::runtime_failure("daemon lock poisoned"));
    };
    guard.reap_dead_workers();
    guard.touch();

    // Re-check alias race after spawning.
    if let Some(alias) = &clean_name
        && guard.sessions.values().any(|s| {
            s.name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(alias))
        })
    {
        drop(guard);
        shutdown_worker(managed);
        return DaemonResponse::err(
            CliError::invalid_usage(format!("session name '{alias}' is already in use"))
                .with_remediation("Choose a different `--name` or run `gdk sessions --json`."),
        );
    }

    let payload = managed.to_open_payload(false, elapsed_ms);
    guard.sessions.insert(session_id, managed);
    DaemonResponse::ok(payload)
}

fn build_managed_session(
    id: String,
    name: Option<String>,
    summary: WorkerOpenSummary,
    worker_pid: u32,
    worker_addr: String,
    worker_token: String,
    child: Child,
) -> ManagedSession {
    let canonical_binary = canonical_key(Path::new(&summary.binary));
    let canonical_project = summary
        .project
        .as_deref()
        .map(|p| canonical_key(Path::new(p)));
    ManagedSession {
        id,
        name,
        binary: summary.binary,
        canonical_binary,
        project: summary.project,
        canonical_project,
        mode: summary.mode,
        engine_version: summary.engine_version,
        architecture: summary.architecture,
        bitness: summary.bitness,
        image_base: summary.image_base,
        entry_point: summary.entry_point,
        section_count: summary.section_count,
        function_count: summary.function_count,
        data_finding_count: summary.data_finding_count,
        read_only: summary.read_only,
        debug_policy: summary.debug_policy,
        debug_allow_launch: summary.debug_allow_launch,
        debug_allow_attach: summary.debug_allow_attach,
        dirty: summary.dirty,
        edit_count: summary.edit_count,
        debugger_attached: false,
        worker_pid,
        worker_addr,
        worker_token,
        created_at: now_unix_secs(),
        child,
    }
}

fn spawn_isolated_worker(
    ctx: &RuntimeContext,
    session_id: &str,
    params: &OpenParams,
) -> Result<(Child, WorkerReadyHandshake), CliError> {
    let exe = std::env::current_exe().map_err(|e| {
        CliError::runtime_failure(format!("failed to resolve gdk executable path: {e}"))
    })?;

    let mut cmd = Command::new(&exe);
    cmd.arg("--data-dir").arg(ctx.layout.root());
    cmd.arg("--origin").arg(&ctx.origin);
    if let Some(ev) = params
        .engine_override
        .as_deref()
        .or(ctx.engine_override.as_deref())
    {
        cmd.arg("--engine-version").arg(ev);
    }
    if let Some(ep) = params.engine_path_override.as_deref() {
        cmd.arg("--engine-path").arg(ep);
    } else if let Some(ep) = ctx.engine_path_override.as_deref() {
        cmd.arg("--engine-path").arg(ep);
    }

    cmd.arg("daemon")
        .arg("worker")
        .arg("--session-id")
        .arg(session_id)
        .arg("--target")
        .arg(&params.target)
        .arg("--mode")
        .arg(&params.mode)
        .arg("--parent-pid")
        .arg(std::process::id().to_string());

    if let Some(t) = params.threads {
        cmd.arg("--threads").arg(t.to_string());
    }
    if let Some(pdb) = &params.pdb {
        cmd.arg("--pdb").arg(pdb);
    }
    if params.read_only {
        cmd.arg("--read-only");
    }
    cmd.arg("--debug-policy").arg(&params.debug_policy);
    if params.debug_allow_launch {
        cmd.arg("--allow-debug-launch");
    }
    if params.debug_allow_attach {
        cmd.arg("--allow-debug-attach");
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| CliError::runtime_failure(format!("failed to spawn session worker: {e}")))?;

    let stdout = child.stdout.take().ok_or_else(|| {
        let _ = child.kill();
        let _ = child.wait();
        CliError::runtime_failure("failed to capture worker handshake stdout")
    })?;

    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let n = reader.read_line(&mut line).map_err(|e| {
        let _ = child.kill();
        let _ = child.wait();
        CliError::runtime_failure(format!("failed reading worker handshake: {e}"))
    })?;
    if n == 0 {
        let status = child.wait().ok();
        return Err(CliError::runtime_failure(format!(
            "session worker exited before completing startup (status: {status:?})"
        )));
    }

    let handshake: WorkerReadyHandshake = serde_json::from_str(line.trim()).map_err(|e| {
        let _ = child.kill();
        let _ = child.wait();
        CliError::runtime_failure(format!("invalid worker handshake JSON: {e}"))
    })?;

    Ok((child, handshake))
}

fn handle_forward(
    registry: &Arc<Mutex<DaemonRegistry>>,
    session: Option<&str>,
    binary_hint: Option<&str>,
    worker_request: WorkerRequest,
) -> DaemonResponse {
    let (session_id, addr, token) = {
        let Ok(mut guard) = registry.lock() else {
            return DaemonResponse::err(CliError::runtime_failure("daemon lock poisoned"));
        };
        guard.reap_dead_workers();
        guard.touch();
        let id = match guard.find_session_id(session, binary_hint) {
            Ok(id) => id,
            Err(err) => return DaemonResponse::err(err),
        };
        let sess = &guard.sessions[&id];
        (id, sess.worker_addr.clone(), sess.worker_token.clone())
    };

    // Execute worker RPC outside the daemon lock so other sessions stay 100% unblocked!
    let rpc_timeout =
        crate::session::protocol::worker_rpc_timeout(&worker_request, WORKER_RPC_TIMEOUT);
    let env = WorkerRequestEnvelope {
        token,
        request: worker_request,
    };
    let worker_resp = match tcp_rpc_roundtrip::<_, WorkerResponse>(&addr, &env, rpc_timeout) {
        Ok(resp) => resp,
        Err(err) => {
            if let Ok(mut guard) = registry.lock() {
                guard.reap_dead_workers();
            }
            return DaemonResponse::err(
                CliError::runtime_failure(format!(
                    "worker for session '{session_id}' failed or crashed: {}",
                    err.message
                ))
                .with_remediation(
                    "Other active sessions are unaffected. Re-open this binary with `gdk open`.",
                ),
            );
        }
    };

    // Sync metadata returned by the worker back into the daemon registry.
    if let Ok(mut guard) = registry.lock() {
        guard.touch();
        if let Some(sess) = guard.sessions.get_mut(&session_id) {
            sess.dirty = worker_resp.dirty;
            sess.edit_count = worker_resp.edit_count;
            sess.debugger_attached = worker_resp.debugger_attached;
            if let Some(proj) = worker_resp.project.clone() {
                sess.canonical_project = Some(canonical_key(Path::new(&proj)));
                sess.project = Some(proj);
            }
        }
    }

    if worker_resp.ok {
        DaemonResponse::Ok {
            data: worker_resp.data.unwrap_or(Value::Null),
        }
    } else {
        let err = worker_resp
            .error
            .map(|e| e.into_cli_error())
            .unwrap_or_else(|| CliError::runtime_failure("worker returned an unspecified error"));
        DaemonResponse::err(err)
    }
}

fn handle_close(
    registry: &Arc<Mutex<DaemonRegistry>>,
    session: Option<&str>,
    all: bool,
    save: bool,
    discard: bool,
    out: Option<&str>,
) -> DaemonResponse {
    if save && discard {
        return DaemonResponse::err(CliError::invalid_usage(
            "cannot combine `--save` and `--discard`",
        ));
    }

    struct CloseTarget {
        id: String,
        name: Option<String>,
        binary: String,
        was_dirty: bool,
        project_path: Option<String>,
        addr: String,
        token: String,
    }

    // Determine target session IDs and verify dirty protection before shutting anything down.
    let targets: Vec<CloseTarget> = {
        let Ok(mut guard) = registry.lock() else {
            return DaemonResponse::err(CliError::runtime_failure("daemon lock poisoned"));
        };
        guard.reap_dead_workers();
        guard.touch();

        let ids: Vec<String> = if all {
            guard.sessions.keys().cloned().collect()
        } else {
            match guard.find_session_id(session, None) {
                Ok(id) => vec![id],
                Err(err) => return DaemonResponse::err(err),
            }
        };

        let mut list = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(s) = guard.sessions.get(&id) {
                if s.dirty && !save && !discard {
                    let label = match &s.name {
                        Some(n) => format!("{} ({n})", s.id),
                        None => s.id.clone(),
                    };
                    let hint = if s.project.is_some() {
                        format!(
                            "Pass `--save` to persist changes or `--discard` to close '{}' without saving.",
                            s.id
                        )
                    } else {
                        format!(
                            "Pass `--save --out <path.gdkp>` to save this standalone session, or `--discard` to close '{}' without saving.",
                            s.id
                        )
                    };
                    return DaemonResponse::err(
                        CliError::invalid_usage(format!(
                            "session '{label}' has {} unsaved edit(s); refusing to close without `--save` or `--discard`",
                            s.edit_count.max(1)
                        ))
                        .with_remediation(hint),
                    );
                }
                list.push(CloseTarget {
                    id: s.id.clone(),
                    name: s.name.clone(),
                    binary: s.binary.clone(),
                    was_dirty: s.dirty,
                    project_path: s.project.clone(),
                    addr: s.worker_addr.clone(),
                    token: s.worker_token.clone(),
                });
            }
        }
        list
    };

    if targets.len() > 1 && out.is_some() {
        return DaemonResponse::err(CliError::invalid_usage(
            "`--out` can only be used when closing a single session",
        ));
    }

    let mut closed = Vec::with_capacity(targets.len());
    for target in targets {
        let CloseTarget {
            id,
            name,
            binary,
            was_dirty,
            mut project_path,
            addr,
            token,
        } = target;
        let mut saved = false;
        if save && (was_dirty || out.is_some()) {
            let env = WorkerRequestEnvelope {
                token: token.clone(),
                request: WorkerRequest::Save {
                    out: out.map(ToString::to_string),
                    force: false,
                },
            };
            match tcp_rpc_roundtrip::<_, WorkerResponse>(&addr, &env, WORKER_RPC_TIMEOUT) {
                Ok(resp) if resp.ok => {
                    saved = true;
                    if let Some(p) = resp.project {
                        project_path = Some(p);
                    }
                }
                Ok(resp) => {
                    let err = resp
                        .error
                        .map(|e| e.into_cli_error())
                        .unwrap_or_else(|| CliError::runtime_failure("failed to save session"));
                    return DaemonResponse::err(err);
                }
                Err(err) => return DaemonResponse::err(err),
            }
        }

        let removed = registry
            .lock()
            .ok()
            .and_then(|mut g| g.sessions.remove(&id));
        if let Some(sess) = removed {
            shutdown_worker(sess);
        }

        closed.push(ClosedSessionItem {
            id,
            name,
            binary,
            saved,
            discarded_edits: was_dirty && discard,
            project_path,
        });
    }

    let remaining = registry
        .lock()
        .map(|mut g| {
            g.touch();
            g.sessions.len()
        })
        .unwrap_or(0);

    DaemonResponse::ok(SessionClosePayload {
        closed,
        remaining_sessions: remaining,
    })
}

fn handle_mcp_rpc(
    ctx: &RuntimeContext,
    registry: &Arc<Mutex<DaemonRegistry>>,
    default_session: Option<&str>,
    read_only: bool,
    rpc: Value,
) -> DaemonResponse {
    let id = rpc.get("id").cloned().unwrap_or(Value::Null);
    let method = rpc.get("method").and_then(Value::as_str).unwrap_or("");
    let params = rpc.get("params").cloned().unwrap_or_else(|| json!({}));

    let resp = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "gdk-cli",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        }),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => {
            let mut tools = daemon_mcp_core_tools(read_only);
            // Include any plugin tools exposed by the targeted or single open session.
            if let DaemonResponse::Ok { data } =
                handle_forward(registry, default_session, None, WorkerRequest::ListTools)
                && let Some(arr) = data.get("tools").and_then(Value::as_array)
            {
                for item in arr {
                    let Some(name) = item.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let is_write = item
                        .get("is_write")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if read_only && is_write {
                        continue;
                    }
                    if tools
                        .iter()
                        .any(|t| t.get("name").and_then(Value::as_str) == Some(name))
                    {
                        continue;
                    }
                    tools.push(json!({
                        "name": name,
                        "description": item.get("description").and_then(Value::as_str).unwrap_or(""),
                        "inputSchema": item.get("input_schema").cloned().unwrap_or_else(|| json!({ "type": "object", "properties": {} })),
                    }));
                }
            }
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tools }
            })
        }
        "tools/call" => {
            let tool_name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let raw_args = params.get("arguments");
            let args = match raw_args {
                None | Some(Value::Null) => json!({}),
                Some(v @ Value::Object(_)) => v.clone(),
                Some(_) => {
                    return DaemonResponse::ok(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": "tool arguments must be a JSON object" }],
                            "isError": true
                        }
                    }));
                }
            };
            let sess_override = args
                .get("session")
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .or_else(|| default_session.map(ToString::to_string));

            let call_res = dispatch_daemon_mcp_tool(
                ctx,
                registry,
                sess_override.as_deref(),
                read_only,
                tool_name,
                args,
            );
            match call_res {
                Ok(val) => {
                    let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into());
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }
                    })
                }
                Err(err) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": err.message }],
                        "isError": true
                    }
                }),
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("method not found: {method}")
            }
        }),
    };

    DaemonResponse::ok(resp)
}

fn daemon_mcp_core_tools(read_only: bool) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "list_sessions",
            "description": "List all open headless GDK sessions managed by the local daemon.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "open_binary",
            "description": "Open a native binary or .gdkp project in a warm isolated headless session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "name": { "type": "string" },
                    "mode": { "type": "string", "enum": ["fast", "balanced", "deep"] },
                    "readOnly": { "type": "boolean" }
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "get_image_summary",
            "description": "Return binary architecture, entry point, section and function counts for a warm session.",
            "inputSchema": {
                "type": "object",
                "properties": { "session": { "type": "string" } }
            }
        }),
        json!({
            "name": "list_sections",
            "description": "List sections of the binary in a warm session.",
            "inputSchema": {
                "type": "object",
                "properties": { "session": { "type": "string" } }
            }
        }),
        json!({
            "name": "list_functions",
            "description": "List or search functions in a warm session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": { "type": "string" },
                    "filter": { "type": "string" },
                    "offset": { "type": "integer" },
                    "limit": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "list_strings",
            "description": "List or search strings in a warm session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": { "type": "string" },
                    "filter": { "type": "string" },
                    "min_len": { "type": "integer" },
                    "limit": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "disassemble_function",
            "description": "Disassemble a function or address in a warm session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": { "type": "string" },
                    "address": { "type": "string" },
                    "count": { "type": "integer" }
                },
                "required": ["address"]
            }
        }),
        json!({
            "name": "decompile_function",
            "description": "Decompile a function in a warm session to c, cpp, rust, hlil, mlil, or llil.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": { "type": "string" },
                    "address": { "type": "string" },
                    "tier": { "type": "string" }
                },
                "required": ["address"]
            }
        }),
        json!({
            "name": "get_xrefs",
            "description": "Query cross-references to/from an address or symbol in a warm session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": { "type": "string" },
                    "address": { "type": "string" },
                    "direction": { "type": "string", "enum": ["both", "to", "from"] },
                    "limit": { "type": "integer" }
                },
                "required": ["address"]
            }
        }),
    ];

    if !read_only {
        tools.extend([
            json!({
                "name": "rename_symbol",
                "description": "Rename a function, symbol, or local variable in a warm session.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "target": { "type": "string" },
                        "name": { "type": "string" },
                        "local": { "type": "string" }
                    },
                    "required": ["target", "name"]
                }
            }),
            json!({
                "name": "set_comment",
                "description": "Set an address-anchored comment in a warm session.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "address": { "type": "string" },
                        "text": { "type": "string" }
                    },
                    "required": ["address", "text"]
                }
            }),
            json!({
                "name": "set_function_signature",
                "description": "Set a C function signature in a warm session.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "target": { "type": "string" },
                        "signature": { "type": "string" }
                    },
                    "required": ["target", "signature"]
                }
            }),
            json!({
                "name": "set_variable_type",
                "description": "Set a local variable or parameter type in a warm session.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "target": { "type": "string" },
                        "var": { "type": "string" },
                        "type": { "type": "string" }
                    },
                    "required": ["target", "var", "type"]
                }
            }),
            json!({
                "name": "add_bookmark",
                "description": "Add a bookmark at a target address or function in a warm session.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "target": { "type": "string" },
                        "label": { "type": "string" }
                    },
                    "required": ["target", "label"]
                }
            }),
            json!({
                "name": "import_c_types",
                "description": "Import C struct/typedef declarations into a warm session.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "source": { "type": "string" }
                    },
                    "required": ["source"]
                }
            }),
            json!({
                "name": "save_session",
                "description": "Persist session annotations to its .gdkp project (or a new --out path).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "out": { "type": "string" }
                    }
                }
            }),
        ]);
    }
    tools
}

fn dispatch_daemon_mcp_tool(
    ctx: &RuntimeContext,
    registry: &Arc<Mutex<DaemonRegistry>>,
    session: Option<&str>,
    read_only: bool,
    tool_name: &str,
    args: Value,
) -> Result<Value, CliError> {
    let unpack = |resp: DaemonResponse| -> Result<Value, CliError> {
        match resp {
            DaemonResponse::Ok { data } => Ok(data),
            DaemonResponse::Err { error } => Err(error.into_cli_error()),
        }
    };

    let str_arg = |keys: &[&str]| -> Option<String> {
        for &k in keys {
            if let Some(v) = args.get(k) {
                if let Some(s) = v.as_str() {
                    return Some(s.to_string());
                }
                if let Some(n) = v.as_u64() {
                    return Some(format!("0x{n:x}"));
                }
            }
        }
        None
    };

    match tool_name {
        "list_sessions" => {
            let Ok(mut guard) = registry.lock() else {
                return Err(CliError::runtime_failure("daemon lock poisoned"));
            };
            guard.reap_dead_workers();
            let now = now_unix_secs();
            let sessions: Vec<SessionInfo> =
                guard.sessions.values().map(|s| s.to_info(now)).collect();
            serde_json::to_value(sessions)
                .map_err(|e| CliError::runtime_failure(format!("serialization error: {e}")))
        }
        "open_binary" | "open_project" => {
            let path = str_arg(&["path"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'path'"))?;
            let settings_path =
                gdk_install::settings::resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
            let dbg_perms = gdk_install::settings::load_settings_map(&settings_path)
                .map(|m| gdk_install::settings::load_session_bridge_debug_permissions(&m))
                .unwrap_or_default();
            let resp = handle_open(
                ctx,
                registry,
                OpenParams {
                    target: path,
                    name: str_arg(&["name"]),
                    mode: str_arg(&["mode"]).unwrap_or_else(|| "balanced".to_string()),
                    threads: None,
                    pdb: str_arg(&["pdb"]),
                    read_only: read_only
                        || args
                            .get("readOnly")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    debug_policy: dbg_perms.policy.as_str().to_string(),
                    debug_allow_launch: dbg_perms.allow_launch,
                    debug_allow_attach: dbg_perms.allow_attach,
                    engine_override: None,
                    engine_path_override: None,
                },
            );
            unpack(resp)
        }
        "get_image_summary" => unpack(handle_forward(registry, session, None, WorkerRequest::Info)),
        "list_sections" => unpack(handle_forward(
            registry,
            session,
            None,
            WorkerRequest::Sections,
        )),
        "list_functions" => unpack(handle_forward(
            registry,
            session,
            None,
            WorkerRequest::Functions {
                filter: str_arg(&["filter", "query"]),
                offset: args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize,
                limit: args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize,
            },
        )),
        "list_strings" => unpack(handle_forward(
            registry,
            session,
            None,
            WorkerRequest::Strings {
                filter: str_arg(&["filter", "query"]),
                min_len: args.get("min_len").and_then(Value::as_u64).unwrap_or(4) as usize,
                limit: args.get("limit").and_then(Value::as_u64).unwrap_or(200) as usize,
            },
        )),
        "disassemble_function" => {
            let target = str_arg(&["address", "target"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'address'"))?;
            unpack(handle_forward(
                registry,
                session,
                None,
                WorkerRequest::Disasm {
                    target,
                    count: args
                        .get("count")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize),
                },
            ))
        }
        "decompile_function" => {
            let target = str_arg(&["address", "target"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'address'"))?;
            let tier = str_arg(&["tier"]).unwrap_or_else(|| "c".to_string());
            unpack(handle_forward(
                registry,
                session,
                None,
                WorkerRequest::Decompile {
                    command_id: "decompile".to_string(),
                    target,
                    tiers: vec![tier],
                    beautify: true,
                    raw: false,
                    limit: 100,
                },
            ))
        }
        "get_xrefs" | "find_references" => {
            let target = str_arg(&["address", "target"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'address'"))?;
            unpack(handle_forward(
                registry,
                session,
                None,
                WorkerRequest::Xrefs {
                    target,
                    direction: str_arg(&["direction"]).unwrap_or_else(|| "both".to_string()),
                    limit: args.get("limit").and_then(Value::as_u64).unwrap_or(200) as u32,
                },
            ))
        }
        "rename_symbol" => {
            if read_only {
                return Err(CliError::invalid_usage("MCP server is in read-only mode"));
            }
            let target = str_arg(&["target", "address"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'target'"))?;
            let new_name = str_arg(&["name", "new_name"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'name'"))?;
            unpack(handle_forward(
                registry,
                session,
                None,
                WorkerRequest::Rename {
                    target,
                    new_name,
                    local_var: str_arg(&["local", "var"]),
                },
            ))
        }
        "set_comment" => {
            if read_only {
                return Err(CliError::invalid_usage("MCP server is in read-only mode"));
            }
            let target = str_arg(&["address", "target"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'address'"))?;
            let text = str_arg(&["text", "comment"]).unwrap_or_default();
            unpack(handle_forward(
                registry,
                session,
                None,
                WorkerRequest::Comment {
                    target,
                    text,
                    placement: str_arg(&["placement"]).unwrap_or_else(|| "above".to_string()),
                },
            ))
        }
        "set_function_signature" => {
            if read_only {
                return Err(CliError::invalid_usage("MCP server is in read-only mode"));
            }
            let target = str_arg(&["target", "address"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'target'"))?;
            let signature = str_arg(&["signature"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'signature'"))?;
            unpack(handle_forward(
                registry,
                session,
                None,
                WorkerRequest::Sig { target, signature },
            ))
        }
        "set_variable_type" => {
            if read_only {
                return Err(CliError::invalid_usage("MCP server is in read-only mode"));
            }
            let target = str_arg(&["target", "address"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'target'"))?;
            let var = str_arg(&["var", "variable"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'var'"))?;
            let c_type = str_arg(&["type", "c_type"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'type'"))?;
            unpack(handle_forward(
                registry,
                session,
                None,
                WorkerRequest::SetType {
                    target,
                    var,
                    c_type,
                },
            ))
        }
        "add_bookmark" => {
            if read_only {
                return Err(CliError::invalid_usage("MCP server is in read-only mode"));
            }
            let target = str_arg(&["target", "address"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'target'"))?;
            let label = str_arg(&["label", "name"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'label'"))?;
            unpack(handle_forward(
                registry,
                session,
                None,
                WorkerRequest::BookmarkAdd { target, label },
            ))
        }
        "import_c_types" => {
            if read_only {
                return Err(CliError::invalid_usage("MCP server is in read-only mode"));
            }
            let source = str_arg(&["source", "header"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'source'"))?;
            unpack(handle_forward(
                registry,
                session,
                None,
                WorkerRequest::ImportTypes {
                    source,
                    is_file: false,
                },
            ))
        }
        "save_session" => {
            if read_only {
                return Err(CliError::invalid_usage("MCP server is in read-only mode"));
            }
            unpack(handle_forward(
                registry,
                session,
                None,
                WorkerRequest::Save {
                    out: str_arg(&["out", "path"]),
                    force: args.get("force").and_then(Value::as_bool).unwrap_or(false),
                },
            ))
        }
        other => {
            if read_only {
                let tools_val = unpack(handle_forward(
                    registry,
                    session,
                    None,
                    WorkerRequest::ListTools,
                ))?;
                let (plugin_hint, bare_name) = match other.split_once(':') {
                    Some((p, t)) if !p.trim().is_empty() && !t.trim().is_empty() => {
                        (Some(p.trim()), t.trim())
                    }
                    _ => (None, other),
                };
                let matched = tools_val
                    .get("tools")
                    .and_then(Value::as_array)
                    .and_then(|arr| {
                        arr.iter().find(|item| {
                            let name_ok =
                                item.get("name").and_then(Value::as_str) == Some(bare_name);
                            let src_ok = match plugin_hint {
                                Some(p) => item
                                    .get("source")
                                    .and_then(Value::as_str)
                                    .is_some_and(|s| s.eq_ignore_ascii_case(p)),
                                None => true,
                            };
                            name_ok && src_ok
                        })
                    });
                match matched {
                    Some(item)
                        if item
                            .get("is_write")
                            .and_then(Value::as_bool)
                            .unwrap_or(true) =>
                    {
                        return Err(CliError::invalid_usage(format!(
                            "MCP server is in read-only mode; cannot invoke write tool '{other}'"
                        )));
                    }
                    None => {
                        return Err(CliError::not_found(format!(
                            "tool '{other}' not found in target session"
                        )));
                    }
                    Some(_) => {}
                }
            }

            // Forward any other tool (e.g., plugin-provided tools) straight to the session worker!
            let mut clean_args = args;
            if let Some(obj) = clean_args.as_object_mut() {
                obj.remove("session");
            }
            unpack(handle_forward(
                registry,
                session,
                None,
                WorkerRequest::CallTool {
                    tool: other.to_string(),
                    args: clean_args,
                },
            ))
        }
    }
}

fn shutdown_worker(mut sess: ManagedSession) {
    let env = WorkerRequestEnvelope {
        token: sess.worker_token.clone(),
        request: WorkerRequest::Shutdown,
    };
    let _ = tcp_rpc_roundtrip::<_, WorkerResponse>(&sess.worker_addr, &env, Duration::from_secs(2));
    let deadline = Instant::now() + WORKER_SHUTDOWN_TIMEOUT;
    while Instant::now() < deadline {
        if let Ok(Some(_)) = sess.child.try_wait() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let _ = sess.child.kill();
    let _ = sess.child.wait();
}

fn write_state_file_atomically(path: &Path, state: &DaemonStateFile) -> Result<(), CliError> {
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| CliError::runtime_failure(format!("failed to encode daemon state: {e}")))?;
    let tmp = path.with_extension(format!("json.{}.tmp", uuid::Uuid::new_v4()));
    fs::write(&tmp, &bytes).map_err(|e| {
        CliError::runtime_failure(format!("failed to write {}: {e}", tmp.display()))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    if path.exists() {
        #[cfg(windows)]
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        CliError::runtime_failure(format!("failed to commit {}: {e}", path.display()))
    })
}

fn canonical_key(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(windows)]
    {
        resolved
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        resolved.to_string_lossy().into_owned()
    }
}

fn file_basename(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
        .to_string()
}
