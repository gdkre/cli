//! Thin CLI client for connecting to, auto-starting, and issuing RPCs to the
//! local GDK headless session daemon.

use std::fs::{self, OpenOptions};
use std::io::{BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use gdk_install::{DebugAccessPolicy, DesktopSessionDescriptor, scan_and_prune_desktop_sessions};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::RuntimeContext;
use crate::output::CliError;
use crate::schema::DebugStopSnapshot;
use crate::session::daemon::{daemon_state_path, resolve_idle_timeout_secs};
use crate::session::project_io::is_pid_alive;
use crate::session::protocol::{
    ClientContext, DaemonRequest, DaemonRequestEnvelope, DaemonResponse, DaemonStateFile,
    DebugRequest, SessionInfo, SessionsListPayload, WorkerRequest, WorkerRequestEnvelope,
    WorkerResponse, now_unix_secs, read_json_line, tcp_rpc_roundtrip, write_json_line,
};

const PING_TIMEOUT: Duration = Duration::from_secs(2);
const DAEMON_START_TIMEOUT: Duration = Duration::from_secs(12);
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(600);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);

/// Active connection details for a reachable local session daemon.
#[derive(Clone, Debug)]
pub struct DaemonConnection {
    pub state: DaemonStateFile,
}

/// Reusable keep-alive worker connection for low-latency request loops.
///
/// Each request opts into keep-alive on the wire; one-shot clients remain
/// compatible because workers close connections whose envelope omits it.
pub struct WorkerConnection {
    writer: TcpStream,
    reader: BufReader<TcpStream>,
    token: String,
}

impl WorkerConnection {
    /// Connects to a worker endpoint and prepares an opted-in keep-alive stream.
    pub fn connect(addr: &str, token: &str) -> Result<Self, CliError> {
        let writer = TcpStream::connect(addr).map_err(|e| {
            CliError::runtime_failure(format!(
                "failed to connect to local worker endpoint {addr}: {e}"
            ))
        })?;
        let _ = writer.set_nodelay(true);
        let _ = writer.set_write_timeout(Some(Duration::from_secs(30)));
        let reader_stream = writer.try_clone().map_err(|e| {
            CliError::runtime_failure(format!("failed to clone worker stream: {e}"))
        })?;
        Ok(Self {
            writer,
            reader: BufReader::new(reader_stream),
            token: token.to_string(),
        })
    }

    /// Sends one request over the persistent stream and decodes its response.
    pub fn request<T: DeserializeOwned>(
        &mut self,
        request: WorkerRequest,
        timeout: Duration,
    ) -> Result<T, CliError> {
        let _ = self.reader.get_ref().set_read_timeout(Some(timeout));
        let env = WorkerRequestEnvelope {
            token: self.token.clone(),
            request,
            client: Some(cli_client_context()),
            keep_alive: true,
        };
        write_json_line(&mut self.writer, &env)?;
        let resp: WorkerResponse = read_json_line(&mut self.reader)?;
        if !resp.ok {
            let err = resp
                .error
                .map(|e| e.into_cli_error())
                .unwrap_or_else(|| CliError::runtime_failure("worker request failed"));
            return Err(err);
        }
        let data = resp.data.unwrap_or(Value::Null);
        serde_json::from_value(data).map_err(|e| {
            CliError::runtime_failure(format!("failed to decode worker response: {e}"))
        })
    }
}

impl DaemonConnection {
    pub fn request_raw(
        &self,
        request: DaemonRequest,
        timeout: Duration,
    ) -> Result<Value, CliError> {
        let env = DaemonRequestEnvelope {
            token: self.state.token.clone(),
            request,
            client: Some(cli_client_context()),
        };
        let resp: DaemonResponse = tcp_rpc_roundtrip(&self.state.addr, &env, timeout)?;
        match resp {
            DaemonResponse::Ok { data } => Ok(data),
            DaemonResponse::Err { error } => Err(error.into_cli_error()),
        }
    }

    pub fn request<T: DeserializeOwned>(
        &self,
        request: DaemonRequest,
        timeout: Duration,
    ) -> Result<T, CliError> {
        let data = self.request_raw(request, timeout)?;
        serde_json::from_value(data).map_err(|e| {
            CliError::runtime_failure(format!("failed to decode daemon response: {e}"))
        })
    }

    pub fn forward_worker<T: DeserializeOwned>(
        &self,
        session: Option<&str>,
        binary_hint: Option<&str>,
        worker_request: WorkerRequest,
    ) -> Result<T, CliError> {
        let timeout =
            crate::session::protocol::worker_rpc_timeout(&worker_request, DEFAULT_RPC_TIMEOUT);
        self.request(
            DaemonRequest::Forward {
                session: session.map(ToString::to_string),
                binary_hint: binary_hint.map(ToString::to_string),
                worker_request,
            },
            timeout,
        )
    }
}

/// Attribution attached to requests originating from this CLI process.
#[must_use]
pub fn cli_client_context() -> ClientContext {
    ClientContext {
        id: Some(format!("cli-{}", std::process::id())),
        source: Some("cli".to_string()),
        actor: std::env::var("GDK_ACTOR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
    }
}

/// Helper facade for connecting to or auto-starting the local session daemon.
pub struct DaemonClient;

impl DaemonClient {
    /// Connects to an already-running daemon for `ctx.layout` without auto-starting one.
    pub fn try_connect(ctx: &RuntimeContext) -> Option<DaemonConnection> {
        let state_path = daemon_state_path(ctx);
        let raw = fs::read_to_string(&state_path).ok()?;
        let state: DaemonStateFile = serde_json::from_str(&raw).ok()?;
        if !is_pid_alive(state.pid) {
            let _ = fs::remove_file(&state_path);
            return None;
        }
        let conn = DaemonConnection { state };
        if conn.request_raw(DaemonRequest::Ping, PING_TIMEOUT).is_ok() {
            Some(conn)
        } else {
            None
        }
    }

    /// Connects to the local daemon, transparently auto-starting it if needed.
    pub fn ensure_running(
        ctx: &RuntimeContext,
        idle_timeout_secs: Option<u64>,
    ) -> Result<DaemonConnection, CliError> {
        if let Some(conn) = Self::try_connect(ctx) {
            return Ok(conn);
        }

        let daemon_dir = ctx.layout.daemon_dir();
        fs::create_dir_all(&daemon_dir).map_err(|e| {
            CliError::runtime_failure(format!(
                "failed to create daemon directory '{}': {e}",
                daemon_dir.display()
            ))
        })?;

        // Coordinate concurrent auto-starts with a short-lived lock file so parallel
        // `gdk open` calls in separate terminals share a single daemon cleanly.
        let start_lock = daemon_dir.join("start.lock");
        let acquired_start_lock = try_acquire_start_lock(&start_lock);
        if acquired_start_lock {
            // Re-check after acquiring lock in case another process just started it.
            if let Some(conn) = Self::try_connect(ctx) {
                let _ = fs::remove_file(&start_lock);
                return Ok(conn);
            }
            if let Err(err) = spawn_detached_daemon(ctx, idle_timeout_secs) {
                let _ = fs::remove_file(&start_lock);
                return Err(err);
            }
        }

        let deadline = Instant::now() + DAEMON_START_TIMEOUT;
        let mut backoff_ms = 25u64;
        while Instant::now() < deadline {
            if let Some(conn) = Self::try_connect(ctx) {
                if acquired_start_lock {
                    let _ = fs::remove_file(&start_lock);
                }
                return Ok(conn);
            }
            thread::sleep(Duration::from_millis(backoff_ms));
            backoff_ms = (backoff_ms + 25).min(150);
        }

        if acquired_start_lock {
            let _ = fs::remove_file(&start_lock);
        }
        Err(
            CliError::runtime_failure("timed out waiting for local GDK session daemon to start")
                .with_remediation("Check `gdk doctor --json` or try `gdk daemon start --json`."),
        )
    }
}

/// Verified, live Desktop session discovered via `<data_dir>/daemon/desktop-*.json`.
#[derive(Clone, Debug)]
pub struct LiveDesktopSession {
    pub descriptor: DesktopSessionDescriptor,
    pub debug_override_active: bool,
}

impl LiveDesktopSession {
    /// Returns the descriptor's join identity when the Desktop instance
    /// advertises a content revision (older bridges may leave it empty).
    pub fn join_identity(&self) -> Option<crate::session::protocol::SessionIdentity> {
        let d = &self.descriptor;
        if d.binary.is_empty() || d.binary_revision.is_empty() && d.binary_sha256.is_empty() {
            return None;
        }
        Some(crate::session::protocol::SessionIdentity {
            binary_path: d.binary.clone(),
            binary_identity: canonical_path_key(Path::new(&d.binary)),
            binary_sha256: d.binary_sha256.clone(),
            binary_revision: if d.binary_revision.is_empty() {
                d.binary_sha256.clone()
            } else {
                d.binary_revision.clone()
            },
            project_path: d.project.clone(),
            project_identity: d
                .project
                .as_deref()
                .map(|p| canonical_path_key(Path::new(p))),
            project_revision: d.project_revision.clone(),
        })
    }

    pub fn to_session_info(&self, now: u64) -> SessionInfo {
        let d = &self.descriptor;
        SessionInfo {
            id: d.id.clone(),
            kind: "desktop".to_string(),
            identity: crate::session::protocol::SessionIdentity {
                binary_path: d.binary.clone(),
                binary_identity: crate::session::client::canonical_path_key(Path::new(&d.binary)),
                binary_sha256: d.binary_sha256.clone(),
                binary_revision: if d.binary_revision.is_empty() {
                    d.binary_sha256.clone()
                } else {
                    d.binary_revision.clone()
                },
                project_path: d.project.clone(),
                project_identity: d
                    .project
                    .as_deref()
                    .map(|p| crate::session::client::canonical_path_key(Path::new(p))),
                project_revision: d.project_revision.clone(),
            },
            name: d.name.clone(),
            binary: d.binary.clone(),
            project: d.project.clone(),
            status: if d.binary.is_empty() {
                "idle".to_string()
            } else {
                "ready".to_string()
            },
            dirty: d.dirty,
            read_only: d.read_only,
            attachable: d.attachable,
            debugger_attached: d.debugger_attached,
            debug_policy: d.debug_permissions.policy.as_str().to_string(),
            debug_allow_launch: d.debug_permissions.allow_launch,
            debug_allow_attach: d.debug_permissions.allow_attach,
            window_label: (!d.window_label.is_empty()).then(|| d.window_label.clone()),
            worker_pid: d.pid,
            mode: "desktop".to_string(),
            engine_version: d.engine_version.clone(),
            architecture: d.architecture.clone(),
            bitness: d.bitness,
            edit_count: d.edit_count,
            created_at: d.started_at,
            uptime_secs: now.saturating_sub(d.started_at),
        }
    }

    pub fn request<T: DeserializeOwned>(
        &self,
        worker_request: WorkerRequest,
        timeout: Duration,
    ) -> Result<T, CliError> {
        let env = WorkerRequestEnvelope {
            token: self.descriptor.token.clone(),
            request: worker_request,
            client: None,
            keep_alive: false,
        };
        let resp: WorkerResponse = tcp_rpc_roundtrip(&self.descriptor.addr, &env, timeout)?;
        if !resp.ok {
            let err = resp
                .error
                .map(|e| e.into_cli_error())
                .unwrap_or_else(|| CliError::runtime_failure("Desktop session request failed"));
            return Err(err);
        }
        let data = resp.data.unwrap_or(Value::Null);
        serde_json::from_value(data).map_err(|e| {
            CliError::runtime_failure(format!("failed to decode Desktop session response: {e}"))
        })
    }
}

/// Merges live metadata from a Desktop `Ping` response into its cached descriptor,
/// returning whether an in-memory per-session debug override is active.
fn merge_ping_metadata(desc: &mut DesktopSessionDescriptor, data: &Value) -> bool {
    if let Some(v) = data.get("name").and_then(Value::as_str) {
        desc.name = (!v.is_empty()).then(|| v.to_string());
    } else if data.get("name").is_some_and(Value::is_null) {
        desc.name = None;
    }
    if let Some(v) = data.get("window_label").and_then(Value::as_str) {
        desc.window_label = v.to_string();
    }
    if let Some(v) = data.get("binary").and_then(Value::as_str) {
        desc.binary = v.to_string();
    }
    if let Some(v) = data.get("project").and_then(Value::as_str) {
        desc.project = (!v.is_empty()).then(|| v.to_string());
    } else if data.get("project").is_some_and(Value::is_null) {
        desc.project = None;
    }
    if let Some(v) = data.get("engine_version").and_then(Value::as_str) {
        desc.engine_version = v.to_string();
    }
    if let Some(v) = data.get("architecture").and_then(Value::as_str) {
        desc.architecture = v.to_string();
    }
    if let Some(v) = data.get("bitness").and_then(Value::as_u64) {
        desc.bitness = v as u8;
    }
    if let Some(v) = data.get("read_only").and_then(Value::as_bool) {
        desc.read_only = v;
    }
    if let Some(v) = data.get("dirty").and_then(Value::as_bool) {
        desc.dirty = v;
    }
    if let Some(v) = data.get("edit_count").and_then(Value::as_u64) {
        desc.edit_count = v as usize;
    }
    if let Some(v) = data.get("debugger_attached").and_then(Value::as_bool) {
        desc.debugger_attached = v;
    }
    if let Some(v) = data
        .get("debug_policy")
        .and_then(Value::as_str)
        .and_then(DebugAccessPolicy::parse_str)
    {
        desc.debug_permissions.policy = v;
    }
    if let Some(v) = data.get("debug_allow_launch").and_then(Value::as_bool) {
        desc.debug_permissions.allow_launch = v;
    }
    if let Some(v) = data.get("debug_allow_attach").and_then(Value::as_bool) {
        desc.debug_permissions.allow_attach = v;
    }
    if let Some(v) = data.get("started_at").and_then(Value::as_u64) {
        desc.started_at = v;
    }
    data.get("debug_override_active")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// Discovers live Desktop sessions under `<data_dir>/daemon/desktop-*.json`,
/// pruning stale PID descriptors and verifying each endpoint via authenticated `Ping`.
pub fn discover_desktop_sessions(ctx: &RuntimeContext) -> Vec<LiveDesktopSession> {
    let descriptors = scan_and_prune_desktop_sessions(&ctx.layout.daemon_dir());
    let mut live = Vec::with_capacity(descriptors.len());
    for mut desc in descriptors {
        let env = WorkerRequestEnvelope {
            token: desc.token.clone(),
            request: WorkerRequest::Ping,
            client: None,
            keep_alive: false,
        };
        let Ok(resp) = tcp_rpc_roundtrip::<_, WorkerResponse>(&desc.addr, &env, PING_TIMEOUT)
        else {
            continue;
        };
        if !resp.ok {
            continue;
        }
        let debug_override_active = resp
            .data
            .as_ref()
            .map(|data| merge_ping_metadata(&mut desc, data))
            .unwrap_or(false);
        live.push(LiveDesktopSession {
            descriptor: desc,
            debug_override_active,
        });
    }
    live
}

/// Lists all active headless daemon sessions and live Desktop sessions together.
pub fn list_all_sessions(ctx: &RuntimeContext) -> Result<SessionsListPayload, CliError> {
    let mut payload = if let Some(conn) = DaemonClient::try_connect(ctx) {
        conn.request::<SessionsListPayload>(DaemonRequest::ListSessions, CONTROL_TIMEOUT)?
    } else {
        SessionsListPayload {
            daemon_running: false,
            daemon_pid: None,
            sessions: Vec::new(),
        }
    };

    let now = now_unix_secs();
    for desktop in discover_desktop_sessions(ctx) {
        payload.sessions.push(desktop.to_session_info(now));
    }
    payload
        .sessions
        .sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    Ok(payload)
}

enum ResolvedTarget {
    Headless {
        conn: DaemonConnection,
        session_id: Option<String>,
    },
    Desktop(Box<LiveDesktopSession>),
}

fn canonical_path_key(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(windows)]
    {
        let raw = resolved.to_string_lossy();
        let trimmed = raw
            .strip_prefix(r"\\?\")
            .filter(|s| !s.starts_with("UNC\\"))
            .unwrap_or(&raw);
        trimmed.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        resolved.to_string_lossy().into_owned()
    }
}

fn session_file_basename(path: &str) -> &str {
    if path.is_empty() {
        return "idle";
    }
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
}

fn format_session_choices(headless: &[SessionInfo], desktops: &[LiveDesktopSession]) -> String {
    let mut labels = Vec::with_capacity(headless.len() + desktops.len());
    for s in headless {
        let base = session_file_basename(&s.binary);
        match &s.name {
            Some(n) => labels.push(format!("{} [headless] ({n}: {base})", s.id)),
            None => labels.push(format!("{} [headless] ({base})", s.id)),
        }
    }
    for d in desktops {
        let base = session_file_basename(&d.descriptor.binary);
        match &d.descriptor.name {
            Some(n) => labels.push(format!("{} [desktop] ({n}: {base})", d.descriptor.id)),
            None => labels.push(format!("{} [desktop] ({base})", d.descriptor.id)),
        }
    }
    labels.sort();
    labels.join(", ")
}

/// Resolves a candidate match set across Desktop and headless sessions.
/// Returns `Ok(None)` when zero candidates match, `Ok(Some(_))` on a unique match,
/// or an ambiguity error when more than one session matches.
fn select_unique_match(
    desktops: &[&LiveDesktopSession],
    headless: &[&SessionInfo],
    daemon_conn: Option<&DaemonConnection>,
    format_ambiguity: impl FnOnce(String) -> CliError,
) -> Result<Option<ResolvedTarget>, CliError> {
    let total = desktops.len() + headless.len();
    if total == 0 {
        return Ok(None);
    }
    if total > 1 {
        let ids: Vec<&str> = desktops
            .iter()
            .map(|d| d.descriptor.id.as_str())
            .chain(headless.iter().map(|h| h.id.as_str()))
            .collect();
        return Err(format_ambiguity(ids.join(", ")));
    }
    if let Some(desktop) = desktops.first() {
        return Ok(Some(ResolvedTarget::Desktop(Box::new((*desktop).clone()))));
    }
    if let (Some(conn), Some(session)) = (daemon_conn, headless.first()) {
        return Ok(Some(ResolvedTarget::Headless {
            conn: conn.clone(),
            session_id: Some(session.id.clone()),
        }));
    }
    Ok(None)
}

fn resolve_explicit_selector(
    sel: &str,
    desktop_sessions: &[LiveDesktopSession],
    headless_sessions: &[SessionInfo],
    daemon_conn: Option<&DaemonConnection>,
) -> Result<ResolvedTarget, CliError> {
    if sel.eq_ignore_ascii_case("desktop") {
        return match desktop_sessions.len() {
            1 => Ok(ResolvedTarget::Desktop(Box::new(
                desktop_sessions[0].clone(),
            ))),
            0 => Err(CliError::not_found("no live GDK Desktop session found").with_remediation(
                "Open GDK Desktop (with Local Session Bridge enabled in Settings) or run `gdk sessions --json`.",
            )),
            _ => {
                let ids: Vec<&str> = desktop_sessions
                    .iter()
                    .map(|d| d.descriptor.id.as_str())
                    .collect();
                Err(CliError::invalid_usage(format!(
                    "multiple GDK Desktop sessions are open ({}); specify `--session <id>`",
                    ids.join(", ")
                )))
            }
        };
    }

    // Exact ID or case-insensitive alias match first.
    let desktop_exact: Vec<&LiveDesktopSession> = desktop_sessions
        .iter()
        .filter(|d| {
            d.descriptor.id.eq_ignore_ascii_case(sel)
                || d.descriptor
                    .name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(sel))
        })
        .collect();
    let headless_exact: Vec<&SessionInfo> = headless_sessions
        .iter()
        .filter(|s| {
            s.id.eq_ignore_ascii_case(sel)
                || s.name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(sel))
        })
        .collect();
    if let Some(target) =
        select_unique_match(&desktop_exact, &headless_exact, daemon_conn, |ids| {
            CliError::invalid_usage(format!(
                "ambiguous session selector '{sel}'; matches: {ids}"
            ))
        })?
    {
        return Ok(target);
    }

    // Fallback to unique ID prefix match across both registries.
    let sel_lc = sel.to_ascii_lowercase();
    let desktop_prefix: Vec<&LiveDesktopSession> = desktop_sessions
        .iter()
        .filter(|d| d.descriptor.id.to_ascii_lowercase().starts_with(&sel_lc))
        .collect();
    let headless_prefix: Vec<&SessionInfo> = headless_sessions
        .iter()
        .filter(|s| s.id.to_ascii_lowercase().starts_with(&sel_lc))
        .collect();
    if let Some(target) =
        select_unique_match(&desktop_prefix, &headless_prefix, daemon_conn, |ids| {
            CliError::invalid_usage(format!("ambiguous session prefix '{sel}'; matches: {ids}"))
        })?
    {
        return Ok(target);
    }

    Err(CliError::not_found(format!("session '{sel}' not found"))
        .with_remediation("Run `gdk sessions --json` to list open headless and Desktop sessions."))
}

fn path_matches_canonical(candidate: &str, canonical_target: &str) -> bool {
    !candidate.is_empty() && canonical_path_key(Path::new(candidate)) == canonical_target
}

fn resolve_binary_hint(
    hint: &str,
    must_use_session: bool,
    desktop_sessions: &[LiveDesktopSession],
    headless_sessions: &[SessionInfo],
    daemon_conn: Option<&DaemonConnection>,
) -> Result<Option<ResolvedTarget>, CliError> {
    let canon = canonical_path_key(Path::new(hint));
    let matching_desktops: Vec<&LiveDesktopSession> = desktop_sessions
        .iter()
        .filter(|d| {
            path_matches_canonical(&d.descriptor.binary, &canon)
                || d.descriptor
                    .project
                    .as_deref()
                    .is_some_and(|p| path_matches_canonical(p, &canon))
        })
        .collect();
    let matching_headless: Vec<&SessionInfo> = headless_sessions
        .iter()
        .filter(|s| {
            path_matches_canonical(&s.binary, &canon)
                || s.project
                    .as_deref()
                    .is_some_and(|p| path_matches_canonical(p, &canon))
        })
        .collect();

    if let Some(target) = select_unique_match(
        &matching_desktops,
        &matching_headless,
        daemon_conn,
        |ids| {
            CliError::invalid_usage(format!(
                "multiple sessions have '{hint}' open ({ids}); pass `--session desktop` or `--session <id>`"
            ))
        },
    )? {
        return Ok(Some(target));
    }

    if !must_use_session {
        return Ok(None);
    }
    Err(CliError::not_found(format!(
        "no open session matches '{hint}'"
    )))
}

fn resolve_sole_session(
    must_use_session: bool,
    desktop_sessions: &[LiveDesktopSession],
    headless_sessions: &[SessionInfo],
    daemon_conn: Option<&DaemonConnection>,
) -> Result<Option<ResolvedTarget>, CliError> {
    let total = headless_sessions.len() + desktop_sessions.len();
    if total == 1 {
        if let Some(desktop) = desktop_sessions.first() {
            return Ok(Some(ResolvedTarget::Desktop(Box::new(desktop.clone()))));
        }
        if let (Some(conn), Some(session)) = (daemon_conn, headless_sessions.first()) {
            return Ok(Some(ResolvedTarget::Headless {
                conn: conn.clone(),
                session_id: Some(session.id.clone()),
            }));
        }
    }

    if total == 0 {
        if !must_use_session {
            return Ok(None);
        }
        return Err(
            CliError::not_found("no active headless or Desktop sessions found").with_remediation(
                "Open a binary in GDK Desktop or run `gdk open <binary-or-project.gdkp>`.",
            ),
        );
    }

    Err(CliError::invalid_usage(format!(
        "multiple sessions are open ({}); specify `--session desktop`, `--session <id|name>`, or set `GDK_SESSION`",
        format_session_choices(headless_sessions, desktop_sessions)
    ))
    .with_remediation("Pass `--session desktop` / `--session <id|name>` or run `gdk sessions --json`."))
}

fn resolve_unified_target(
    ctx: &RuntimeContext,
    binary_hint: Option<&str>,
    must_use_session: bool,
) -> Result<Option<ResolvedTarget>, CliError> {
    let daemon_conn = DaemonClient::try_connect(ctx);
    let headless_sessions: Vec<SessionInfo> = match &daemon_conn {
        Some(conn) => conn
            .request::<SessionsListPayload>(DaemonRequest::ListSessions, CONTROL_TIMEOUT)
            .map(|p| p.sessions)
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let desktop_sessions = discover_desktop_sessions(ctx);

    if let Some(sel) = ctx
        .session
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return resolve_explicit_selector(
            sel,
            &desktop_sessions,
            &headless_sessions,
            daemon_conn.as_ref(),
        )
        .map(Some);
    }

    if let Some(hint) = binary_hint.map(str::trim).filter(|s| !s.is_empty()) {
        return resolve_binary_hint(
            hint,
            must_use_session,
            &desktop_sessions,
            &headless_sessions,
            daemon_conn.as_ref(),
        );
    }

    resolve_sole_session(
        must_use_session,
        &desktop_sessions,
        &headless_sessions,
        daemon_conn.as_ref(),
    )
}

/// Routes a `WorkerRequest` to a matching headless daemon session or live Desktop
/// session. Returns `Ok(None)` only when `must_use_session == false` and no warm
/// session matched `binary_hint`.
pub fn forward_to_session<T: DeserializeOwned>(
    ctx: &RuntimeContext,
    binary_hint: Option<&str>,
    must_use_session: bool,
    worker_request: WorkerRequest,
) -> Result<Option<T>, CliError> {
    let Some(target) = resolve_unified_target(ctx, binary_hint, must_use_session)? else {
        return Ok(None);
    };
    match target {
        ResolvedTarget::Desktop(desktop) => {
            let timeout =
                crate::session::protocol::worker_rpc_timeout(&worker_request, DEFAULT_RPC_TIMEOUT);
            let payload = desktop.request(worker_request, timeout)?;
            Ok(Some(payload))
        }
        ResolvedTarget::Headless { conn, session_id } => {
            let payload = conn.forward_worker(session_id.as_deref(), None, worker_request)?;
            Ok(Some(payload))
        }
    }
}

/// Routes a `WorkerRequest` to the resolved headless or live Desktop session,
/// returning a `NotFound` or `InvalidUsage` error if no unambiguous session exists.
pub fn forward_to_session_required<T: DeserializeOwned>(
    ctx: &RuntimeContext,
    worker_request: WorkerRequest,
) -> Result<T, CliError> {
    forward_to_session(ctx, None, true, worker_request)?
        .ok_or_else(|| CliError::not_found("no active headless or Desktop sessions found"))
}

/// Resolves and verifies a live headless or Desktop session without mutating any
/// global default target, returning its current metadata, whether a Desktop
/// per-session debug override is active, and (when debugger inspection is allowed)
/// its live [`DebugStopSnapshot`].
pub fn inspect_session_attach(
    ctx: &RuntimeContext,
    target: Option<&str>,
    all_regs: bool,
) -> Result<(SessionInfo, bool, Option<DebugStopSnapshot>), CliError> {
    let mut effective_ctx = ctx.clone();
    if let Some(sel) = target.map(str::trim).filter(|s| !s.is_empty()) {
        effective_ctx.session = Some(sel.to_string());
    }

    let resolved = resolve_unified_target(&effective_ctx, None, true)?
        .ok_or_else(|| CliError::not_found("no active headless or Desktop sessions found"))?;

    let now = now_unix_secs();
    match resolved {
        ResolvedTarget::Desktop(desktop) => {
            let info = desktop.to_session_info(now);
            let override_active = desktop.debug_override_active;
            let debugger = if desktop.descriptor.debug_permissions.allows_inspect() {
                desktop
                    .request::<DebugStopSnapshot>(
                        WorkerRequest::Debug {
                            request: DebugRequest::Status { all_regs },
                        },
                        CONTROL_TIMEOUT,
                    )
                    .ok()
            } else {
                None
            };
            Ok((info, override_active, debugger))
        }
        ResolvedTarget::Headless { conn, session_id } => {
            let list: SessionsListPayload =
                conn.request(DaemonRequest::ListSessions, CONTROL_TIMEOUT)?;
            let sid = session_id.as_deref().unwrap_or_default();
            let info = list
                .sessions
                .into_iter()
                .find(|s| s.id == sid)
                .ok_or_else(|| CliError::not_found(format!("session '{sid}' not found")))?;
            let policy = DebugAccessPolicy::parse_str(&info.debug_policy).unwrap_or_default();
            let debugger = if !matches!(policy, DebugAccessPolicy::Off) {
                conn.forward_worker::<DebugStopSnapshot>(
                    Some(&info.id),
                    None,
                    WorkerRequest::Debug {
                        request: DebugRequest::Status { all_regs },
                    },
                )
                .ok()
            } else {
                None
            };
            Ok((info, false, debugger))
        }
    }
}

fn try_acquire_start_lock(path: &PathBuf) -> bool {
    for attempt in 0..2 {
        match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(mut f) => {
                let _ = write!(f, "{}", std::process::id());
                return true;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Clean up stale start lock if holder process is dead.
                if attempt == 0
                    && let Ok(raw) = fs::read_to_string(path)
                    && let Ok(pid) = raw.trim().parse::<u32>()
                    && !is_pid_alive(pid)
                {
                    let _ = fs::remove_file(path);
                    continue;
                }
                return false;
            }
            Err(_) => return false,
        }
    }
    false
}

fn spawn_detached_daemon(
    ctx: &RuntimeContext,
    idle_timeout_secs: Option<u64>,
) -> Result<(), CliError> {
    let exe = std::env::current_exe().map_err(|e| {
        CliError::runtime_failure(format!("failed to resolve gdk executable path: {e}"))
    })?;

    let mut args: Vec<std::ffi::OsString> = vec![
        "--data-dir".into(),
        ctx.layout.root().as_os_str().to_os_string(),
        "--origin".into(),
        ctx.origin.clone().into(),
    ];
    if let Some(ev) = &ctx.engine_override {
        args.push("--engine-version".into());
        args.push(ev.clone().into());
    }
    if let Some(ep) = &ctx.engine_path_override {
        args.push("--engine-path".into());
        args.push(ep.as_os_str().to_os_string());
    }
    args.push("daemon".into());
    args.push("serve".into());
    args.push("--idle-timeout".into());
    args.push(
        resolve_idle_timeout_secs(idle_timeout_secs)
            .to_string()
            .into(),
    );

    #[cfg(windows)]
    {
        spawn_detached_windows(&exe, &args)
    }

    #[cfg(not(windows))]
    {
        let mut cmd = Command::new(&exe);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.spawn()
            .map_err(|e| CliError::runtime_failure(format!("failed to start gdk daemon: {e}")))?;
        Ok(())
    }
}

#[cfg(windows)]
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Spawns the background daemon on Windows with `bInheritHandles = FALSE` so the
/// daemon never holds open parent stdout/stderr pipes captured by shells or tests.
#[cfg(windows)]
fn spawn_detached_windows(
    exe: &std::path::Path,
    args: &[std::ffi::OsString],
) -> Result<(), CliError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    type Handle = isize;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: Handle,
        h_std_output: Handle,
        h_std_error: Handle,
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: Handle,
        h_thread: Handle,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateProcessW(
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *const std::ffi::c_void,
            lp_thread_attributes: *const std::ffi::c_void,
            b_inherit_handles: i32,
            dw_creation_flags: u32,
            lp_environment: *const std::ffi::c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    let mut cmd_str = quote_windows_arg(&exe.to_string_lossy());
    for arg in args {
        cmd_str.push(' ');
        cmd_str.push_str(&quote_windows_arg(&arg.to_string_lossy()));
    }

    let app_w: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut cmd_w: Vec<u16> = OsStr::new(&cmd_str).encode_wide().chain(Some(0)).collect();

    let si = StartupInfoW {
        cb: std::mem::size_of::<StartupInfoW>() as u32,
        lp_reserved: std::ptr::null_mut(),
        lp_desktop: std::ptr::null_mut(),
        lp_title: std::ptr::null_mut(),
        dw_x: 0,
        dw_y: 0,
        dw_x_size: 0,
        dw_y_size: 0,
        dw_x_count_chars: 0,
        dw_y_count_chars: 0,
        dw_fill_attribute: 0,
        dw_flags: 0,
        w_show_window: 0,
        cb_reserved2: 0,
        lp_reserved2: std::ptr::null_mut(),
        h_std_input: 0,
        h_std_output: 0,
        h_std_error: 0,
    };
    let mut pi = ProcessInformation {
        h_process: 0,
        h_thread: 0,
        dw_process_id: 0,
        dw_thread_id: 0,
    };

    let base_flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS;
    let mut ok = unsafe {
        CreateProcessW(
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0, // bInheritHandles = FALSE
            base_flags | CREATE_BREAKAWAY_FROM_JOB,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        // Fallback when running inside a restricted Windows Job Object that disallows breakaway.
        ok = unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0, // bInheritHandles = FALSE
                base_flags,
                std::ptr::null(),
                std::ptr::null(),
                &si,
                &mut pi,
            )
        };
    }
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        return Err(CliError::runtime_failure(format!(
            "failed to start gdk daemon: {err}"
        )));
    }
    unsafe {
        if pi.h_thread != 0 {
            let _ = CloseHandle(pi.h_thread);
        }
        if pi.h_process != 0 {
            let _ = CloseHandle(pi.h_process);
        }
    }
    Ok(())
}
