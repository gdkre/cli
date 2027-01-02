//! Local headless session daemon supervising 1 isolated worker process per open
//! session, handling session targeting, idle auto-exit, and unified MCP bridging.

use std::collections::{HashMap, HashSet};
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
use crate::commands::dissect::parse_address_literal;
use crate::commands::search::{DEFAULT_MAX_HITS, MAX_MAX_HITS};
use crate::output::CliError;
use crate::session::project_io::{file_sha256_if_exists, load_gdkp_project, resolve_gdkp_path};
use crate::session::protocol::{
    ClientContext, ClosedSessionItem, DEFAULT_DAEMON_IDLE_SECS, DaemonRequest,
    DaemonRequestEnvelope, DaemonResponse, DaemonStateFile, DaemonStatusPayload, JobCommandAddress,
    JobCommandRequest, JobQuery, SessionClosePayload, SessionIdentity, SessionInfo,
    SessionOpenPayload, SessionsListPayload, WorkerEndpointPayload, WorkerOpenSummary,
    WorkerReadyHandshake, WorkerRequest, WorkerRequestEnvelope, WorkerResponse, now_unix_secs,
    read_json_line, tcp_rpc_roundtrip, write_json_line,
};

const WORKER_RPC_TIMEOUT: Duration = Duration::from_secs(600);
const WORKER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

struct ManagedSession {
    id: String,
    identity: SessionIdentity,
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
    attachable: bool,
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
            identity: self.identity.clone(),
            name: self.name.clone(),
            binary: self.binary.clone(),
            project: self.project.clone(),
            status: "ready".to_string(),
            dirty: self.dirty,
            read_only: self.read_only,
            attachable: self.attachable,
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
            identity: self.identity.clone(),
            name: self.name.clone(),
            binary: self.binary.clone(),
            project: self.project.clone(),
            status: "ready".to_string(),
            dirty: self.dirty,
            read_only: self.read_only,
            attachable: self.attachable,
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
    reserved_ids: HashSet<String>,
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
    crate::session::network_policy::ensure_policy_file(ctx)?;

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
        reserved_ids: HashSet::new(),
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

    let response =
        dispatch_daemon_request(ctx, registry, shutdown, envelope.request, envelope.client);
    let _ = write_json_line(&mut stream, &response);
}

fn dispatch_daemon_request(
    ctx: &RuntimeContext,
    registry: &Arc<Mutex<DaemonRegistry>>,
    shutdown: &Arc<AtomicBool>,
    request: DaemonRequest,
    client: Option<ClientContext>,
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
        DaemonRequest::WorkerEndpoint { session } => {
            let Ok(mut guard) = registry.lock() else {
                return DaemonResponse::err(CliError::runtime_failure("daemon lock poisoned"));
            };
            guard.reap_dead_workers();
            guard.touch();
            let id = match guard.find_session_id(session.as_deref(), None) {
                Ok(id) => id,
                Err(err) => return DaemonResponse::err(err),
            };
            let Some(sess) = guard.sessions.get(&id) else {
                return DaemonResponse::err(CliError::not_found(format!(
                    "session '{id}' not found"
                )));
            };
            DaemonResponse::ok(WorkerEndpointPayload {
                session_id: id,
                addr: sess.worker_addr.clone(),
                token: sess.worker_token.clone(),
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
            new_session,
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
                new_session,
            },
        ),
        DaemonRequest::Forward {
            session,
            binary_hint,
            worker_request,
        } => handle_forward_attributed(
            registry,
            session.as_deref(),
            binary_hint.as_deref(),
            worker_request,
            client,
        ),
        DaemonRequest::Save {
            session,
            out,
            force,
        } => handle_forward_attributed(
            registry,
            session.as_deref(),
            None,
            WorkerRequest::Save { out, force },
            client,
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
    new_session: bool,
}

fn handle_open(
    ctx: &RuntimeContext,
    registry: &Arc<Mutex<DaemonRegistry>>,
    params: OpenParams,
) -> DaemonResponse {
    let target_path = PathBuf::from(&params.target);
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

    let identity = match compute_session_identity(&target_path) {
        Ok(identity) => identity,
        Err(err) => return DaemonResponse::err(err),
    };
    let base_id = stable_session_id(&identity);

    // Join a unique authorized match by default, or allocate an isolated worker.
    let session_id = {
        let Ok(mut guard) = registry.lock() else {
            return DaemonResponse::err(CliError::runtime_failure("daemon lock poisoned"));
        };
        guard.reap_dead_workers();
        guard.touch();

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

        let mut matches: Vec<&ManagedSession> = guard
            .sessions
            .values()
            .filter(|s| s.identity.matches_revision(&identity) && s.read_only == params.read_only)
            .collect();
        matches.sort_by(|a, b| a.id.cmp(&b.id));

        if !params.new_session {
            if let [existing] = matches.as_slice() {
                let alias_conflict = clean_name.as_deref().is_some_and(|req| {
                    existing
                        .name
                        .as_deref()
                        .is_none_or(|cur| !cur.eq_ignore_ascii_case(req))
                });
                if alias_conflict {
                    return DaemonResponse::err(
                        CliError::invalid_usage(format!(
                            "matching session '{}' is already open with a different name",
                            existing.id
                        ))
                        .with_remediation(format!(
                            "Pass `--session {}`, omit `--name`, or pass `--new` to open a separate session.",
                            existing.id
                        )),
                    );
                }
                return DaemonResponse::ok(existing.to_open_payload(true, 0));
            }
            if matches.len() > 1 {
                let choices = matches
                    .iter()
                    .map(|s| match &s.name {
                        Some(name) => format!("{} ({name})", s.id),
                        None => s.id.clone(),
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                return DaemonResponse::err(
                    CliError::invalid_usage(format!(
                        "multiple live sessions match this binary revision and project scope: {choices}"
                    ))
                    .with_remediation(
                        "Choose one with `--session <id|name>`, or pass `--new` to open another isolated session.",
                    ),
                );
            }
        }

        // Reserve a deterministic primary ID; isolated siblings receive a
        // stable numeric suffix so the first session keeps its ID forever.
        let mut chosen = base_id.clone();
        let mut suffix = 2u32;
        while guard.sessions.contains_key(&chosen) || guard.reserved_ids.contains(&chosen) {
            chosen = format!("{base_id}-{suffix}");
            suffix += 1;
        }
        guard.reserved_ids.insert(chosen.clone());
        chosen
    };

    // Spawn isolated worker process OUTSIDE the daemon lock so concurrent opens run in parallel.
    let spawned = spawn_isolated_worker(ctx, &session_id, &params);
    let (child, handshake) = match spawned {
        Ok(pair) => pair,
        Err(err) => {
            if let Ok(mut guard) = registry.lock() {
                guard.reserved_ids.remove(&session_id);
            }
            return DaemonResponse::err(err);
        }
    };

    if !handshake.ready {
        if let Ok(mut guard) = registry.lock() {
            guard.reserved_ids.remove(&session_id);
        }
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
        if let Ok(mut guard) = registry.lock() {
            guard.reserved_ids.remove(&session_id);
        }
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
    guard.reserved_ids.remove(&session_id);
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
        identity: summary.identity,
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
        attachable: summary.attachable,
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
    cmd.env(
        crate::session::network_policy::POLICY_FILE_ENV,
        crate::session::network_policy::policy_path(ctx),
    );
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

fn handle_forward_mcp(
    registry: &Arc<Mutex<DaemonRegistry>>,
    session: Option<&str>,
    binary_hint: Option<&str>,
    worker_request: WorkerRequest,
) -> DaemonResponse {
    let client = ClientContext {
        id: Some(format!("mcp-{}", std::process::id())),
        source: Some("mcp".to_string()),
        actor: None,
    };
    handle_forward_attributed(registry, session, binary_hint, worker_request, Some(client))
}

fn handle_forward_attributed(
    registry: &Arc<Mutex<DaemonRegistry>>,
    session: Option<&str>,
    binary_hint: Option<&str>,
    worker_request: WorkerRequest,
    client: Option<ClientContext>,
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
        client: Some(client.unwrap_or_else(crate::session::client::cli_client_context)),
        keep_alive: false,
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
                client: Some(crate::session::client::cli_client_context()),
                keep_alive: false,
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
                handle_forward_mcp(registry, default_session, None, WorkerRequest::ListTools)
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
        json!({
            "name": "search_bytes",
            "description": "Search for a byte signature (IDA style, code style, or bytes plus mask) in a warm session. Scope with section, module, or start/end virtual addresses.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": { "type": "string" },
                    "pattern": { "type": "string", "description": "IDA style (`48 89 5C ?? 57`) or code style (`{ 0x48, 0x89, ?? }`, `\"\\x48\\x89\\x??\"`)." },
                    "mask": { "type": "string", "description": "Optional mask, one byte per pattern byte (`FF` exact, `0F` low nibble, `F0` high nibble, `00` wildcard)." },
                    "format": { "type": "string", "enum": ["auto", "ida", "code"] },
                    "section": { "type": "string" },
                    "module": { "type": "string" },
                    "start": { "type": ["string", "integer"] },
                    "end": { "type": ["string", "integer"] },
                    "whole_binary": { "type": "boolean" },
                    "max_hits": { "type": "integer" }
                },
                "required": ["pattern"]
            }
        }),
        json!({
            "name": "session_snapshot",
            "description": "Return the authoritative worker-owned snapshot for a live session.",
            "inputSchema": {
                "type": "object",
                "properties": { "session": { "type": "string" } }
            }
        }),
        json!({
            "name": "session_events",
            "description": "Replay ordered session events after a cursor; gaps return a fresh snapshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": { "type": "string" },
                    "after_seq": { "type": "integer" },
                    "limit": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "list_jobs",
            "description": "List worker-owned analysis, native agent, and swarm jobs.",
            "inputSchema": {
                "type": "object",
                "properties": { "session": { "type": "string" } }
            }
        }),
        json!({
            "name": "job_status",
            "description": "Read authoritative state, phase, progress, and checkpoint details for one worker-owned job or exact run.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session": { "type": "string" },
                    "job_id": { "type": "string" },
                    "run_id": { "type": "integer" }
                },
                "required": ["job_id"]
            }
        }),
        json!({
            "name": "agent_preferences",
            "description": "Read preferences from the session worker's native agent runtime.",
            "inputSchema": {
                "type": "object",
                "properties": { "session": { "type": "string" } }
            }
        }),
        json!({
            "name": "agent_threads",
            "description": "List native agent threads owned by the session worker.",
            "inputSchema": {
                "type": "object",
                "properties": { "session": { "type": "string" } }
            }
        }),
        json!({
            "name": "agent_swarms",
            "description": "List native agent swarm runs owned by the session worker.",
            "inputSchema": {
                "type": "object",
                "properties": { "session": { "type": "string" } }
            }
        }),
    ];

    if !read_only {
        tools.extend([
            json!({
                "name": "submit_job",
                "description": "Submit an asynchronous worker-owned job such as decompile.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "kind": { "type": "string" },
                        "target": { "type": "string" },
                        "tier": { "type": "string" },
                        "request_id": { "type": "string" }
                    },
                    "required": ["target"]
                }
            }),
            json!({
                "name": "stop_job",
                "description": "Stop one worker-owned job without detaching or ending the session.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "job_id": { "type": "string" },
                        "run_id": { "type": "integer" }
                    },
                    "required": ["job_id"]
                }
            }),
            json!({
                "name": "pause_job",
                "description": "Request a pause for one exact worker-owned run at its next safe checkpoint.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "job_id": { "type": "string" },
                        "run_id": { "type": "integer" }
                    },
                    "required": ["job_id"]
                }
            }),
            json!({
                "name": "resume_job",
                "description": "Resume the same paused worker-owned run from its last safe checkpoint.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "job_id": { "type": "string" },
                        "run_id": { "type": "integer" }
                    },
                    "required": ["job_id"]
                }
            }),
            json!({
                "name": "agent_prompt",
                "description": "Queue a prompt for a native agent thread running inside the session worker.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "thread_id": { "type": "string" },
                        "prompt": { "type": "string" },
                        "extra_system_prompt": { "type": "string" }
                    },
                    "required": ["prompt"]
                }
            }),
            json!({
                "name": "agent_launch_thread",
                "description": "Launch a native agent thread owned by the session worker.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "extra_system_prompt": { "type": "string" }
                    }
                }
            }),
            json!({
                "name": "agent_control_thread",
                "description": "Pause, resume, or cancel a native agent thread in the session worker.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "thread_id": { "type": "string" },
                        "operation": { "type": "string", "enum": ["pause", "resume", "cancel"] }
                    },
                    "required": ["thread_id", "operation"]
                }
            }),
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
    let u64_arg = |keys: &[&str]| -> Option<u64> {
        keys.iter()
            .find_map(|key| args.get(*key).and_then(Value::as_u64))
    };
    let job_address = |job_id: &str, run_id: Option<u64>| -> Result<(String, u64), CliError> {
        let snapshot = unpack(handle_forward_mcp(
            registry,
            session,
            None,
            WorkerRequest::Snapshot,
        ))?;
        let session_id = snapshot
            .get("session_id")
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::runtime_failure("worker snapshot is missing session_id"))?
            .to_string();
        let current_run = snapshot
            .get("jobs")
            .and_then(Value::as_array)
            .and_then(|jobs| {
                jobs.iter()
                    .find(|job| job.get("id").and_then(Value::as_str) == Some(job_id))
            })
            .and_then(|job| job.get("run_id"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        Ok((session_id, run_id.unwrap_or(current_run)))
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
                    new_session: false,
                },
            );
            unpack(resp)
        }
        "session_snapshot" => unpack(handle_forward_mcp(
            registry,
            session,
            None,
            WorkerRequest::Snapshot,
        )),
        "session_events" => unpack(handle_forward_mcp(
            registry,
            session,
            None,
            WorkerRequest::Events {
                after_seq: args
                    .get("after_seq")
                    .or_else(|| args.get("after"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                limit: args.get("limit").and_then(Value::as_u64).unwrap_or(256) as usize,
            },
        )),
        "list_jobs" => unpack(handle_forward_mcp(
            registry,
            session,
            None,
            WorkerRequest::JobList,
        )),
        "submit_job" => {
            if read_only {
                return Err(CliError::invalid_usage("MCP server is in read-only mode"));
            }
            let target = str_arg(&["target", "address"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'target'"))?;
            let mut job_args = serde_json::Map::new();
            job_args.insert("target".to_string(), Value::String(target));
            if let Some(tier) = str_arg(&["tier"]) {
                job_args.insert("tier".to_string(), Value::String(tier));
            }
            if let Some(request_id) = str_arg(&["request_id"]) {
                job_args.insert("request_id".to_string(), Value::String(request_id));
            }
            unpack(handle_forward_mcp(
                registry,
                session,
                None,
                WorkerRequest::JobSubmit {
                    kind: str_arg(&["kind"]).unwrap_or_else(|| "decompile".to_string()),
                    args: Value::Object(job_args),
                },
            ))
        }
        "stop_job" => {
            if read_only {
                return Err(CliError::invalid_usage("MCP server is in read-only mode"));
            }
            let job_id = str_arg(&["job_id", "id"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'job_id'"))?;
            let (session_id, run_id) = job_address(&job_id, u64_arg(&["run_id"]))?;
            unpack(handle_forward_mcp(
                registry,
                session,
                None,
                WorkerRequest::JobStopRun {
                    command: JobCommandRequest {
                        command_id: uuid::Uuid::new_v4().to_string(),
                        address: JobCommandAddress {
                            session_id,
                            job_id,
                            run_id,
                        },
                    },
                },
            ))
        }
        "pause_job" | "resume_job" => {
            if read_only {
                return Err(CliError::invalid_usage("MCP server is in read-only mode"));
            }
            let job_id = str_arg(&["job_id", "id"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'job_id'"))?;
            let (session_id, run_id) = job_address(&job_id, u64_arg(&["run_id"]))?;
            let command = JobCommandRequest {
                command_id: uuid::Uuid::new_v4().to_string(),
                address: JobCommandAddress {
                    session_id,
                    job_id,
                    run_id,
                },
            };
            let request = if tool_name == "pause_job" {
                WorkerRequest::JobPause { command }
            } else {
                WorkerRequest::JobResume { command }
            };
            unpack(handle_forward_mcp(registry, session, None, request))
        }
        "job_status" => {
            let job_id = str_arg(&["job_id", "id"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'job_id'"))?;
            let (session_id, run_id) = job_address(&job_id, u64_arg(&["run_id"]))?;
            unpack(handle_forward_mcp(
                registry,
                session,
                None,
                WorkerRequest::JobStatus {
                    query: JobQuery {
                        session_id,
                        job_id,
                        run_id: Some(run_id),
                    },
                },
            ))
        }
        "agent_preferences" => unpack(handle_forward_mcp(
            registry,
            session,
            None,
            WorkerRequest::Agent {
                request: crate::session::protocol::AgentRequest::Preferences,
            },
        )),
        "agent_threads" => unpack(handle_forward_mcp(
            registry,
            session,
            None,
            WorkerRequest::Agent {
                request: crate::session::protocol::AgentRequest::ListThreads,
            },
        )),
        "agent_swarms" => unpack(handle_forward_mcp(
            registry,
            session,
            None,
            WorkerRequest::Agent {
                request: crate::session::protocol::AgentRequest::ListSwarms,
            },
        )),
        "agent_launch_thread" => {
            if read_only {
                return Err(CliError::invalid_usage("MCP server is in read-only mode"));
            }
            unpack(handle_forward_mcp(
                registry,
                session,
                None,
                WorkerRequest::Agent {
                    request: crate::session::protocol::AgentRequest::LaunchThread {
                        extra_system_prompt: str_arg(&["extra_system_prompt"]),
                    },
                },
            ))
        }
        "agent_prompt" => {
            if read_only {
                return Err(CliError::invalid_usage("MCP server is in read-only mode"));
            }
            let prompt = str_arg(&["prompt"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'prompt'"))?;
            unpack(handle_forward_mcp(
                registry,
                session,
                None,
                WorkerRequest::Agent {
                    request: crate::session::protocol::AgentRequest::Prompt {
                        thread_id: str_arg(&["thread_id"]),
                        prompt,
                        extra_system_prompt: str_arg(&["extra_system_prompt"]),
                    },
                },
            ))
        }
        "agent_control_thread" => {
            if read_only {
                return Err(CliError::invalid_usage("MCP server is in read-only mode"));
            }
            let thread_id = str_arg(&["thread_id", "id"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'thread_id'"))?;
            let operation = str_arg(&["operation", "action"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'operation'"))?;
            unpack(handle_forward_mcp(
                registry,
                session,
                None,
                WorkerRequest::Agent {
                    request: crate::session::protocol::AgentRequest::ControlThread {
                        thread_id,
                        operation,
                    },
                },
            ))
        }
        "get_image_summary" => unpack(handle_forward_mcp(
            registry,
            session,
            None,
            WorkerRequest::Info,
        )),
        "list_sections" => unpack(handle_forward_mcp(
            registry,
            session,
            None,
            WorkerRequest::Sections,
        )),
        "list_functions" => unpack(handle_forward_mcp(
            registry,
            session,
            None,
            WorkerRequest::Functions {
                filter: str_arg(&["filter", "query"]),
                offset: args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize,
                limit: args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize,
            },
        )),
        "list_strings" => unpack(handle_forward_mcp(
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
            unpack(handle_forward_mcp(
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
            unpack(handle_forward_mcp(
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
            unpack(handle_forward_mcp(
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
        "search_bytes" | "search" | "find_bytes" => {
            let request = parse_search_mcp_request(&args, &str_arg)?;
            unpack(handle_forward_mcp(registry, session, None, request))
        }
        "rename_symbol" => {
            if read_only {
                return Err(CliError::invalid_usage("MCP server is in read-only mode"));
            }
            let target = str_arg(&["target", "address"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'target'"))?;
            let new_name = str_arg(&["name", "new_name"])
                .ok_or_else(|| CliError::invalid_usage("missing required argument 'name'"))?;
            unpack(handle_forward_mcp(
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
            unpack(handle_forward_mcp(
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
            unpack(handle_forward_mcp(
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
            unpack(handle_forward_mcp(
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
            unpack(handle_forward_mcp(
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
            unpack(handle_forward_mcp(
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
            unpack(handle_forward_mcp(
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
                let tools_val = unpack(handle_forward_mcp(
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
            unpack(handle_forward_mcp(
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

fn parse_search_mcp_request(
    args: &Value,
    str_arg: &impl Fn(&[&str]) -> Option<String>,
) -> Result<WorkerRequest, CliError> {
    let pattern = str_arg(&["pattern", "query", "bytes", "signature"])
        .ok_or_else(|| CliError::invalid_usage("missing required argument 'pattern'"))?;
    let parse_bound = |key: &str| -> Result<Option<u64>, CliError> {
        let Some(raw) = str_arg(&[key]) else {
            return Ok(None);
        };
        parse_address_literal(&raw)
            .map(Some)
            .ok_or_else(|| CliError::invalid_usage(format!("invalid {key} address `{raw}`")))
    };
    let whole_binary = args
        .get("whole_binary")
        .or_else(|| args.get("wholeBinary"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let max_hits = args
        .get("max_hits")
        .or_else(|| args.get("maxHits"))
        .or_else(|| args.get("limit"))
        .and_then(Value::as_u64)
        .map_or(DEFAULT_MAX_HITS, |n| {
            usize::try_from(n).unwrap_or(MAX_MAX_HITS)
        });
    Ok(WorkerRequest::Search {
        pattern,
        mask: str_arg(&["mask"]),
        format: str_arg(&["format"]).unwrap_or_else(|| "auto".to_string()),
        section: str_arg(&["section"]),
        module: str_arg(&["module"]),
        start: parse_bound("start")?,
        end: parse_bound("end")?,
        whole_binary,
        max_hits,
    })
}

fn shutdown_worker(mut sess: ManagedSession) {
    let env = WorkerRequestEnvelope {
        token: sess.worker_token.clone(),
        request: WorkerRequest::Shutdown,
        client: None,
        keep_alive: false,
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
        let raw = resolved.to_string_lossy();
        let trimmed = raw
            .strip_prefix(r"\\?\")
            .filter(|s| !s.starts_with("UNC\\"))
            .unwrap_or(&raw);
        trimmed.replace('/', "\\").to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        resolved.to_string_lossy().into_owned()
    }
}

/// Computes the exact binary/project identity used to join live workers.
///
/// The binary hash makes different revisions distinct even when they share a
/// path or filename. The project path is part of the identity only for scoped
/// `.gdkp` opens; unscoped binaries therefore never join a project session.
pub(crate) fn compute_session_identity(target: &Path) -> Result<SessionIdentity, CliError> {
    let (binary_path, project_path, project_revision) =
        if let Some(gdkp_path) = resolve_gdkp_path(target) {
            let loaded = load_gdkp_project(&gdkp_path, 8)?;
            (
                loaded.binary_path,
                Some(loaded.project_path),
                Some(loaded.disk_sha256),
            )
        } else {
            (target.to_path_buf(), None, None)
        };
    if !binary_path.is_file() {
        return Err(CliError::not_found(format!(
            "target binary does not exist: {}",
            binary_path.display()
        )));
    }
    let binary_sha =
        file_sha256_if_exists(&binary_path)?.unwrap_or_else(|| "sha256-unavailable".to_string());
    let binary_revision = if binary_sha != "sha256-unavailable" {
        binary_sha.clone()
    } else {
        let meta = fs::metadata(&binary_path).map_err(|e| {
            CliError::not_found(format!(
                "failed to stat binary '{}': {e}",
                binary_path.display()
            ))
        })?;
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("stat:{}:{modified}", meta.len())
    };

    Ok(SessionIdentity {
        binary_path: binary_path.display().to_string(),
        binary_identity: canonical_key(&binary_path),
        binary_sha256: binary_sha,
        binary_revision,
        project_identity: project_path.as_deref().map(canonical_key),
        project_path: project_path.map(|p| p.display().to_string()),
        project_revision,
    })
}

/// Derives a stable primary worker ID from binary identity/revision and scope.
fn stable_session_id(identity: &SessionIdentity) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(identity.stable_id_material().as_bytes());
    let mut id = String::from("s-");
    for byte in &digest[..5] {
        use std::fmt::Write as _;
        let _ = write!(id, "{byte:02x}");
    }
    id
}

fn file_basename(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_session_id_is_deterministic_and_scope_sensitive() {
        let unscoped = SessionIdentity {
            binary_identity: "c:/example/app.exe".to_string(),
            binary_sha256: "sha-a".to_string(),
            binary_revision: "sha-a".to_string(),
            ..Default::default()
        };
        let scoped = SessionIdentity {
            project_identity: Some("c:/example/app.gdkp".to_string()),
            project_revision: Some("project-rev-1".to_string()),
            ..unscoped.clone()
        };
        let saved = SessionIdentity {
            project_revision: Some("project-rev-2".to_string()),
            ..scoped.clone()
        };
        assert_eq!(
            stable_session_id(&unscoped),
            stable_session_id(&unscoped.clone())
        );
        assert_ne!(stable_session_id(&unscoped), stable_session_id(&scoped));
        assert_eq!(stable_session_id(&scoped), stable_session_id(&saved));
        assert!(stable_session_id(&unscoped).starts_with("s-"));
        assert_eq!(stable_session_id(&unscoped).len(), 12);
    }
}
