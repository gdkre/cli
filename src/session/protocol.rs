//! Wire protocol and shared payload types for CLI <-> daemon <-> worker IPC.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::output::{CliError, CliExitCode};

/// Maximum single IPC frame size (64 MiB) to accommodate large function tables
/// and multi-function decompile/lift responses.
pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Default idle timeout before the daemon auto-exits when zero sessions remain.
pub const DEFAULT_DAEMON_IDLE_SECS: u64 = 300;

/// Maximum blocking wait duration accepted for debugger `wait` / `continue --wait` (24 hours).
pub const MAX_DEBUG_WAIT_TIMEOUT_MS: u64 = 86_400_000;

/// Computes the minimum TCP RPC timeout needed for a `WorkerRequest`, expanding
/// automatically when blocking debugger waits request a long timeout.
pub fn worker_rpc_timeout(request: &WorkerRequest, default_timeout: Duration) -> Duration {
    match request {
        WorkerRequest::Debug {
            request:
                DebugRequest::Wait { timeout_ms, .. }
                | DebugRequest::Continue {
                    wait: true,
                    timeout_ms,
                    ..
                },
        } => {
            let wait_ms = timeout_ms.unwrap_or(30_000).min(MAX_DEBUG_WAIT_TIMEOUT_MS);
            default_timeout
                .max(Duration::from_millis(wait_ms).saturating_add(Duration::from_secs(30)))
        }
        _ => default_timeout,
    }
}

/// On-disk descriptor written to `<data_dir>/daemon/state.json` by the active daemon.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonStateFile {
    pub pid: u32,
    pub addr: String,
    pub token: String,
    pub version: String,
    pub started_at: u64,
    pub idle_timeout_secs: u64,
}

/// Single-line JSON handshake printed by a spawned isolated worker on stdout once ready.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkerReadyHandshake {
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default)]
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<WorkerOpenSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

/// Summary metadata reported by a worker once its binary/project is open and analyzed.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct WorkerOpenSummary {
    pub binary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub engine_version: String,
    pub engine_source: String,
    pub mode: String,
    pub architecture: String,
    pub bitness: u8,
    pub image_base: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_point: Option<String>,
    pub section_count: u64,
    pub function_count: u64,
    pub data_finding_count: u64,
    pub elapsed_ms: u64,
    pub read_only: bool,
    #[serde(default = "default_debug_policy")]
    pub debug_policy: String,
    #[serde(default)]
    pub debug_allow_launch: bool,
    #[serde(default)]
    pub debug_allow_attach: bool,
    pub dirty: bool,
    pub edit_count: usize,
}

/// Structured RPC error preserving `CliError` exit codes and remediation hints.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcError {
    pub exit_code: i32,
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl RpcError {
    pub fn from_cli_error(err: &CliError) -> Self {
        Self {
            exit_code: err.exit_code.code(),
            code: err.code.clone(),
            message: err.message.clone(),
            remediation: err.remediation.clone(),
            details: err.details.clone(),
        }
    }

    pub fn into_cli_error(self) -> CliError {
        let exit_code = match self.exit_code {
            0 => CliExitCode::Success,
            2 => CliExitCode::InvalidUsage,
            3 => CliExitCode::AuthRequired,
            4 => CliExitCode::NotFound,
            _ => CliExitCode::RuntimeFailure,
        };
        CliError {
            exit_code,
            code: self.code,
            message: self.message,
            remediation: self.remediation,
            details: self.details,
        }
    }
}

/// Authenticated request envelope sent from CLI client to local daemon.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonRequestEnvelope {
    pub token: String,
    pub request: DaemonRequest,
}

/// Operations handled by the local session daemon.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonRequest {
    Ping,
    Status,
    Stop {
        force: bool,
    },
    Open {
        target: String,
        #[serde(default)]
        name: Option<String>,
        mode: String,
        #[serde(default)]
        threads: Option<u32>,
        #[serde(default)]
        pdb: Option<String>,
        #[serde(default)]
        read_only: bool,
        #[serde(default = "default_debug_policy")]
        debug_policy: String,
        #[serde(default)]
        debug_allow_launch: bool,
        #[serde(default)]
        debug_allow_attach: bool,
        #[serde(default)]
        engine_override: Option<String>,
        #[serde(default)]
        engine_path_override: Option<String>,
    },
    ListSessions,
    Forward {
        #[serde(default)]
        session: Option<String>,
        #[serde(default)]
        binary_hint: Option<String>,
        worker_request: WorkerRequest,
    },
    Save {
        #[serde(default)]
        session: Option<String>,
        #[serde(default)]
        out: Option<String>,
        #[serde(default)]
        force: bool,
    },
    Close {
        #[serde(default)]
        session: Option<String>,
        #[serde(default)]
        all: bool,
        #[serde(default)]
        save: bool,
        #[serde(default)]
        discard: bool,
        #[serde(default)]
        out: Option<String>,
    },
    McpRpc {
        #[serde(default)]
        session: Option<String>,
        #[serde(default)]
        read_only: bool,
        rpc: Value,
    },
}

/// Response returned from the local daemon to a CLI client.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DaemonResponse {
    Ok { data: Value },
    Err { error: RpcError },
}

impl DaemonResponse {
    pub fn ok(data: impl Serialize) -> Self {
        match serde_json::to_value(data) {
            Ok(v) => Self::Ok { data: v },
            Err(e) => Self::err(CliError::runtime_failure(format!(
                "failed to encode daemon response: {e}"
            ))),
        }
    }

    pub fn err(err: CliError) -> Self {
        Self::Err {
            error: RpcError::from_cli_error(&err),
        }
    }
}

/// Authenticated request envelope sent from daemon to an isolated session worker.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkerRequestEnvelope {
    pub token: String,
    pub request: WorkerRequest,
}

/// Operations executed inside an isolated per-session worker process.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WorkerRequest {
    Ping,
    Info,
    Sections,
    Functions {
        #[serde(default)]
        filter: Option<String>,
        offset: usize,
        limit: usize,
    },
    Symbols {
        kind: String,
        #[serde(default)]
        filter: Option<String>,
        limit: usize,
    },
    Strings {
        #[serde(default)]
        filter: Option<String>,
        min_len: usize,
        limit: usize,
    },
    Disasm {
        target: String,
        #[serde(default)]
        count: Option<usize>,
    },
    Decompile {
        command_id: String,
        target: String,
        tiers: Vec<String>,
        beautify: bool,
        raw: bool,
        limit: usize,
    },
    Xrefs {
        target: String,
        direction: String,
        limit: u32,
    },
    Rename {
        target: String,
        new_name: String,
        #[serde(default)]
        local_var: Option<String>,
    },
    Comment {
        target: String,
        text: String,
        placement: String,
    },
    Sig {
        target: String,
        signature: String,
    },
    SetType {
        target: String,
        var: String,
        c_type: String,
    },
    BookmarkAdd {
        target: String,
        label: String,
    },
    BookmarkList,
    BookmarkRemove {
        target: String,
    },
    ImportTypes {
        source: String,
        is_file: bool,
    },
    ListTools,
    CallTool {
        tool: String,
        args: Value,
    },
    Save {
        #[serde(default)]
        out: Option<String>,
        #[serde(default)]
        force: bool,
    },
    Debug {
        request: DebugRequest,
    },
    Shutdown,
}

/// Backend-agnostic debugger RPC operations forwarded to a headless worker
/// or a live GDK Desktop session.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum DebugRequest {
    Engines,
    Attach {
        target: String,
        #[serde(default)]
        engine: Option<String>,
        #[serde(default)]
        minimal: bool,
    },
    Launch {
        path: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        break_on_entry: bool,
        #[serde(default)]
        engine: Option<String>,
    },
    Connect {
        uri: String,
        #[serde(default)]
        engine: Option<String>,
    },
    Dump {
        path: String,
        #[serde(default)]
        symbol_path: Option<String>,
        #[serde(default)]
        engine: Option<String>,
    },
    Detach,
    Terminate,
    Status {
        #[serde(default)]
        all_regs: bool,
    },
    Continue {
        #[serde(default)]
        wait: bool,
        #[serde(default)]
        timeout_ms: Option<u64>,
        #[serde(default)]
        all_regs: bool,
    },
    Break {
        #[serde(default)]
        all_regs: bool,
    },
    Step {
        kind: String,
        #[serde(default)]
        thread_id: Option<u64>,
        #[serde(default)]
        all_regs: bool,
    },
    Wait {
        #[serde(default)]
        timeout_ms: Option<u64>,
        #[serde(default)]
        all_regs: bool,
    },
    BpAdd {
        target: String,
        #[serde(default = "default_bp_kind")]
        kind: String,
        #[serde(default = "default_bp_size")]
        size: u32,
        #[serde(default)]
        condition: Option<String>,
        #[serde(default)]
        is_static: bool,
    },
    BpList,
    BpRemove {
        id: u64,
    },
    BpSetEnabled {
        id: u64,
        enabled: bool,
    },
    Regs {
        #[serde(default = "default_reg_category")]
        category: String,
        #[serde(default)]
        thread_id: Option<u64>,
    },
    RegSet {
        name: String,
        value: String,
        #[serde(default)]
        thread_id: Option<u64>,
    },
    MemRead {
        target: String,
        size: usize,
        #[serde(default)]
        is_static: bool,
    },
    MemWrite {
        target: String,
        hex_bytes: String,
        #[serde(default)]
        is_static: bool,
    },
    MemRegions,
    Backtrace {
        #[serde(default = "default_bt_frames")]
        max_frames: usize,
        #[serde(default)]
        thread_id: Option<u64>,
    },
    Threads,
    SelectThread {
        thread_id: u64,
    },
    Modules,
    Eval {
        expression: String,
        #[serde(default)]
        thread_id: Option<u64>,
    },
    Exec {
        command: String,
    },
    RawCommand {
        command: gdk_api::debugger::DebugCommand,
    },
}

fn default_bp_kind() -> String {
    "sw".to_string()
}

fn default_bp_size() -> u32 {
    1
}

fn default_reg_category() -> String {
    "gp".to_string()
}

fn default_bt_frames() -> usize {
    64
}

fn default_debug_policy() -> String {
    gdk_install::DebugAccessPolicy::default()
        .as_str()
        .to_string()
}

impl DebugRequest {
    /// Returns `true` if this request launches a new executable under the debugger.
    pub fn is_launch(&self) -> bool {
        matches!(self, Self::Launch { .. })
    }

    /// Returns `true` if this request attaches to a process, remote URI, or crash dump.
    pub fn is_attach(&self) -> bool {
        matches!(
            self,
            Self::Attach { .. } | Self::Connect { .. } | Self::Dump { .. }
        )
    }

    /// Returns `true` if this request mutates or invasively controls the debug target.
    pub fn is_mutating(&self) -> bool {
        !matches!(
            self,
            Self::Engines
                | Self::Status { .. }
                | Self::Wait { .. }
                | Self::BpList
                | Self::Regs { .. }
                | Self::MemRead { .. }
                | Self::MemRegions
                | Self::Backtrace { .. }
                | Self::Threads
                | Self::Modules
                | Self::Eval { .. }
        )
    }
}

/// Response returned from an isolated worker back to the daemon.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkerResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
    #[serde(default)]
    pub dirty: bool,
    #[serde(default)]
    pub edit_count: usize,
    #[serde(default)]
    pub debugger_attached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

impl WorkerResponse {
    pub fn ok(data: Value, dirty: bool, edit_count: usize, project: Option<String>) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
            dirty,
            edit_count,
            debugger_attached: false,
            project,
        }
    }

    pub fn err(err: CliError, dirty: bool, edit_count: usize, project: Option<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(RpcError::from_cli_error(&err)),
            dirty,
            edit_count,
            debugger_attached: false,
            project,
        }
    }

    pub fn with_debugger_attached(mut self, attached: bool) -> Self {
        self.debugger_attached = attached;
        self
    }
}

fn default_session_kind() -> String {
    "headless".to_string()
}

/// Public session descriptor returned by `gdk sessions` and `gdk open`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SessionInfo {
    pub id: String,
    #[serde(default = "default_session_kind")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub binary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub status: String,
    pub dirty: bool,
    pub read_only: bool,
    #[serde(default)]
    pub debugger_attached: bool,
    #[serde(default = "default_debug_policy")]
    pub debug_policy: String,
    #[serde(default)]
    pub debug_allow_launch: bool,
    #[serde(default)]
    pub debug_allow_attach: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_label: Option<String>,
    pub worker_pid: u32,
    pub mode: String,
    pub engine_version: String,
    pub architecture: String,
    pub bitness: u8,
    pub edit_count: usize,
    pub created_at: u64,
    pub uptime_secs: u64,
}

/// Payload emitted by `gdk open --json`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SessionOpenPayload {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub binary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub status: String,
    pub dirty: bool,
    pub read_only: bool,
    #[serde(default = "default_debug_policy")]
    pub debug_policy: String,
    #[serde(default)]
    pub debug_allow_launch: bool,
    #[serde(default)]
    pub debug_allow_attach: bool,
    pub attached: bool,
    pub worker_pid: u32,
    pub mode: String,
    pub engine_version: String,
    pub architecture: String,
    pub bitness: u8,
    pub image_base: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_point: Option<String>,
    pub section_count: u64,
    pub function_count: u64,
    pub data_finding_count: u64,
    pub elapsed_ms: u64,
}

/// Payload emitted by `gdk sessions --json`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SessionsListPayload {
    pub daemon_running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_pid: Option<u32>,
    pub sessions: Vec<SessionInfo>,
}

/// Payload emitted by `gdk save --json`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SessionSavePayload {
    pub session_id: String,
    pub project_path: String,
    pub binary: String,
    pub dirty: bool,
    pub saved_renames: usize,
    pub saved_comments: usize,
    pub saved_signatures: usize,
    pub saved_local_edits: usize,
    pub saved_bookmarks: usize,
    pub saved_type_sources: usize,
}

/// Closed session summary item.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ClosedSessionItem {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub binary: String,
    pub saved: bool,
    pub discarded_edits: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_path: Option<String>,
}

/// Payload emitted by `gdk close --json`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SessionClosePayload {
    pub closed: Vec<ClosedSessionItem>,
    pub remaining_sessions: usize,
}

/// Payload emitted by `gdk daemon status|start|stop --json`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DaemonStatusPayload {
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub uptime_secs: u64,
    pub idle_timeout_secs: u64,
    pub session_count: usize,
    pub dirty_session_count: usize,
    pub state_file: String,
    #[serde(default)]
    pub stopped: bool,
}

/// Sends one newline-delimited JSON frame over `stream` and reads one JSON response frame.
pub fn tcp_rpc_roundtrip<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
    addr: &str,
    request: &Req,
    timeout: Duration,
) -> Result<Resp, CliError> {
    let mut stream = TcpStream::connect(addr).map_err(|e| {
        CliError::runtime_failure(format!(
            "failed to connect to local session endpoint {addr}: {e}"
        ))
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_nodelay(true);

    write_json_line(&mut stream, request)?;
    let mut reader = BufReader::new(stream);
    read_json_line(&mut reader)
}

/// Writes a single newline-delimited JSON frame to `writer`.
pub fn write_json_line<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), CliError> {
    let mut line = serde_json::to_string(value)
        .map_err(|e| CliError::runtime_failure(format!("failed to serialize IPC frame: {e}")))?;
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .and_then(|_| writer.flush())
        .map_err(|e| CliError::runtime_failure(format!("failed to write IPC frame: {e}")))
}

/// Reads a single newline-delimited JSON frame from `reader` with size bounds.
pub fn read_json_line<R: BufRead, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<T, CliError> {
    let mut buf = Vec::new();
    let n = read_bounded_line(reader, MAX_IPC_FRAME_BYTES, &mut buf)?;
    if n == 0 {
        return Err(CliError::runtime_failure(
            "unexpected EOF while reading IPC response",
        ));
    }
    serde_json::from_slice(&buf)
        .map_err(|e| CliError::runtime_failure(format!("invalid IPC JSON frame: {e}")))
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<usize, CliError> {
    out.clear();
    let mut total = 0usize;
    loop {
        let avail = reader
            .fill_buf()
            .map_err(|e| CliError::runtime_failure(format!("IPC read error: {e}")))?;
        if avail.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk_len = pos + 1;
            if total + chunk_len > max_bytes {
                return Err(CliError::runtime_failure("IPC frame exceeded size limit"));
            }
            out.extend_from_slice(&avail[..chunk_len]);
            reader.consume(chunk_len);
            total += chunk_len;
            return Ok(total);
        }
        let len = avail.len();
        if total + len > max_bytes {
            return Err(CliError::runtime_failure("IPC frame exceeded size limit"));
        }
        out.extend_from_slice(avail);
        reader.consume(len);
        total += len;
    }
}

/// Returns current UNIX epoch timestamp in seconds.
pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
