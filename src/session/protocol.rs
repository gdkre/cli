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

/// Version of the snapshot/event control-plane contract implemented by workers.
pub const SESSION_PROTOCOL_VERSION: u32 = 2;

/// Maximum number of ordered session events retained in a worker's replay log.
pub const MAX_SESSION_EVENTS: usize = 4096;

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
    /// Stable identity used by clients to join the same live work.
    #[serde(default)]
    pub identity: SessionIdentity,
    /// Whether new clients may attach to this worker.
    #[serde(default = "default_true_bool")]
    pub attachable: bool,
    /// Creation timestamp of the worker session.
    #[serde(default)]
    pub created_at: u64,
}

fn default_true_bool() -> bool {
    true
}

fn default_event_limit() -> usize {
    256
}

fn default_attachable() -> bool {
    true
}

/// Identity of the binary/project scope owned by a session worker.
///
/// `binary_sha256` and `binary_revision` identify the exact executable revision;
/// `project_revision` tracks the `.gdkp` revision last loaded or saved by the
/// worker. Unscoped binaries (`project_identity == None`) never match a project
/// session, even when both point at the same executable.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionIdentity {
    #[serde(default)]
    pub binary_path: String,
    #[serde(default)]
    pub binary_identity: String,
    #[serde(default)]
    pub binary_sha256: String,
    #[serde(default)]
    pub binary_revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_revision: Option<String>,
}

impl SessionIdentity {
    /// Returns true when two descriptors identify the same binary revision in
    /// the same project scope (or both are unscoped).
    #[must_use]
    pub fn matches_revision(&self, other: &Self) -> bool {
        !self.binary_identity.is_empty()
            && self.binary_identity == other.binary_identity
            && self.binary_revision == other.binary_revision
            && self.project_identity == other.project_identity
            && self.project_revision == other.project_revision
    }

    /// Material hashed into the stable primary session ID. Mutable project
    /// content revisions are deliberately excluded so saving does not rename a
    /// live session; binary identity/revision and project scope remain stable.
    #[must_use]
    pub fn stable_id_material(&self) -> String {
        format!(
            "{}\n{}\n{}\n{}",
            self.binary_identity,
            self.binary_sha256,
            self.project_identity.as_deref().unwrap_or("<unscoped>"),
            if self.project_identity.is_some() {
                "project"
            } else {
                "unscoped"
            }
        )
    }
}

/// Optional attribution supplied by a daemon/worker client.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientContext {
    /// Stable per-client identifier (used for attach leases).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Transport that originated the request (`cli`, `desktop`, `mcp`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Known authenticated/display actor. Unknown actors are represented as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
}

impl ClientContext {
    /// Returns a normalized source label, exposing `default_source` (CLI or MCP)
    /// whenever the caller did not provide a usable source.
    #[must_use]
    pub fn normalized_source(&self, default_source: &str) -> String {
        let raw = self
            .source
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_source);
        let clean: String = raw
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .take(32)
            .collect();
        if clean.is_empty() {
            default_source.to_string()
        } else {
            clean.to_ascii_lowercase()
        }
    }

    /// Returns the trimmed actor identifier when one is known.
    #[must_use]
    pub fn normalized_actor(&self) -> Option<String> {
        self.actor
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().filter(|c| !c.is_control()).take(128).collect())
    }
}

/// Effective access policy advertised in snapshots and permission events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionPermissions {
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "default_attachable")]
    pub attachable: bool,
    #[serde(default = "default_debug_policy")]
    pub debug_policy: String,
    #[serde(default)]
    pub debug_allow_launch: bool,
    #[serde(default)]
    pub debug_allow_attach: bool,
}

impl Default for SessionPermissions {
    fn default() -> Self {
        Self {
            read_only: false,
            attachable: true,
            debug_policy: default_debug_policy(),
            debug_allow_launch: false,
            debug_allow_attach: false,
        }
    }
}

/// State of a long-running job owned by a session worker.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct SessionJob {
    pub id: String,
    /// Exact execution addressed by control commands. Pause/resume keep it.
    #[serde(default)]
    pub run_id: u64,
    pub kind: String,
    #[serde(default)]
    pub title: String,
    /// `queued`, `running`, `paused`, `completed`, `failed`, or `cancelled`.
    pub state: String,
    #[serde(default)]
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_current: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_unit: Option<String>,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Stable session/job/run address shared with the Desktop worker protocol.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobCommandAddress {
    pub session_id: String,
    pub job_id: String,
    pub run_id: u64,
}

/// Idempotent control command addressed to one exact run.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobCommandRequest {
    pub command_id: String,
    pub address: JobCommandAddress,
}

/// Exact-run status query. Omit `run_id` to inspect the current run.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobQuery {
    pub session_id: String,
    pub job_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<u64>,
}

impl SessionJob {
    /// Returns whether this job may still make progress or be stopped.
    #[must_use]
    pub fn is_active(&self) -> bool {
        matches!(self.state.as_str(), "queued" | "running" | "paused")
    }
}

/// A single ordered, replayable session event.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct SessionEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    /// Event category (`attached`, `detached`, `edit`, `job`, `permissions`,
    /// `agent`, `network`, `result`, ...).
    pub kind: String,
    #[serde(default)]
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<SessionPermissions>,
    #[serde(default)]
    pub changes: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
}

/// A client currently attached to a session worker.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ClientAttachment {
    pub client_id: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    pub attached_at: u64,
    pub last_seen_at: u64,
}

/// Authoritative worker-owned state returned on attach, reconnect, or gap recovery.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SessionSnapshot {
    #[serde(default)]
    pub protocol_version: u32,
    pub session_id: String,
    #[serde(default = "default_session_kind")]
    pub kind: String,
    #[serde(default)]
    pub identity: SessionIdentity,
    pub binary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub status: String,
    pub mode: String,
    pub engine_version: String,
    pub architecture: String,
    pub bitness: u8,
    pub dirty: bool,
    pub edit_count: usize,
    #[serde(default)]
    pub permissions: SessionPermissions,
    #[serde(default)]
    pub jobs: Vec<SessionJob>,
    /// Native backend agent/swarm jobs, when an agent runtime is attached.
    #[serde(default)]
    pub agent_jobs: Vec<Value>,
    #[serde(default)]
    pub attached_clients: Vec<ClientAttachment>,
    #[serde(default)]
    pub event_seq: u64,
    #[serde(default)]
    pub earliest_event_seq: u64,
    #[serde(default)]
    pub networking_enabled: bool,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub updated_at: u64,
}

/// Ordered replay batch. When `gap_detected` is true, `snapshot` contains the
/// authoritative fresh state and clients must replace local state before
/// continuing from `next_seq`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SessionEventsPayload {
    pub session_id: String,
    pub earliest_seq: u64,
    pub latest_seq: u64,
    pub next_seq: u64,
    pub events: Vec<SessionEvent>,
    pub gap_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SessionSnapshot>,
}

/// Result of a job registry query.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SessionJobsPayload {
    pub session_id: String,
    pub jobs: Vec<SessionJob>,
    #[serde(default)]
    pub agent_jobs: Vec<Value>,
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
    /// Optional client attribution propagated to the owning worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<ClientContext>,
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
        /// Force a separate worker even when an identical live session exists.
        #[serde(default)]
        new_session: bool,
    },
    ListSessions,
    /// Return the authenticated worker endpoint for an active headless session
    /// so local tooling (such as `gdk script run`) can attach directly.
    WorkerEndpoint {
        #[serde(default)]
        session: Option<String>,
    },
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
    /// Optional attribution; omitted legacy clients are attributed to the CLI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<ClientContext>,
    /// Opt-in connection reuse for low-latency script loops. Legacy one-shot
    /// clients omit this field and keep the original one-request-per-connection behavior.
    #[serde(default, skip_serializing_if = "is_false")]
    pub keep_alive: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Payload returned by [`DaemonRequest::WorkerEndpoint`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkerEndpointPayload {
    pub session_id: String,
    pub addr: String,
    pub token: String,
}

fn default_comment_placement() -> String {
    "above".to_string()
}

/// One edit in an atomic script transaction (wire-compatible with GDK Desktop).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ScriptEdit {
    /// Rename a function or global symbol.
    #[serde(alias = "rename")]
    RenameSymbol { target: String, new_name: String },
    /// Rename a local variable in the function containing `target`.
    RenameLocal {
        target: String,
        variable: String,
        new_name: String,
    },
    /// Set (or clear with empty text) a function/address comment.
    #[serde(alias = "comment")]
    SetComment {
        target: String,
        text: String,
        #[serde(default = "default_comment_placement")]
        placement: String,
    },
    /// Set a function signature.
    SetFunctionSignature { target: String, signature: String },
    /// Set the type of a local variable.
    SetLocalType {
        target: String,
        variable: String,
        c_type: String,
    },
    /// Define one or more C structs/unions/enums/typedefs in the Types view.
    DefineTypes { source: String },
    /// Apply a C type to data at `target`.
    ApplyType { target: String, c_type: String },
    /// Add a bookmark at `target`.
    AddBookmark { target: String, label: String },
    /// Remove bookmark(s) matching a label or address.
    RemoveBookmark { target: String },
    /// Replace raw bytes at `target` (hex string such as `"90 90"` or `"9090"`).
    PatchBytes { target: String, hex_bytes: String },
    /// Assemble an instruction sequence at `target` and patch it in place.
    PatchInstruction {
        target: String,
        assembly: String,
        available_size: usize,
    },
}

impl ScriptEdit {
    /// Stable operation name used in diagnostics and transaction payloads.
    #[must_use]
    pub fn op_name(&self) -> &'static str {
        match self {
            Self::RenameSymbol { .. } => "rename_symbol",
            Self::RenameLocal { .. } => "rename_local",
            Self::SetComment { .. } => "set_comment",
            Self::SetFunctionSignature { .. } => "set_function_signature",
            Self::SetLocalType { .. } => "set_local_type",
            Self::DefineTypes { .. } => "define_types",
            Self::ApplyType { .. } => "apply_type",
            Self::AddBookmark { .. } => "add_bookmark",
            Self::RemoveBookmark { .. } => "remove_bookmark",
            Self::PatchBytes { .. } => "patch_bytes",
            Self::PatchInstruction { .. } => "patch_instruction",
        }
    }
}

/// Operations executed inside an isolated per-session worker process.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WorkerRequest {
    Ping,
    /// Return the authoritative worker-owned snapshot.
    Snapshot,
    /// Read ordered events strictly after `after_seq`; requests older than the
    /// retained log window receive a fresh snapshot and `gap_detected: true`.
    Events {
        #[serde(default)]
        after_seq: u64,
        #[serde(default = "default_event_limit")]
        limit: usize,
    },
    /// Register a client attachment lease without starting work or changing focus.
    Attach {
        #[serde(default)]
        client_id: Option<String>,
        #[serde(default)]
        source: Option<String>,
        #[serde(default)]
        actor: Option<String>,
    },
    /// Detach a client lease. Jobs and edits remain alive in the worker.
    Detach {
        #[serde(default)]
        client_id: Option<String>,
    },
    /// List worker-owned jobs, including native agent/swarm jobs.
    JobList,
    /// Submit an asynchronous worker-owned job.
    JobSubmit {
        kind: String,
        #[serde(default)]
        args: Value,
    },
    /// Stop one job without detaching clients or ending the session.
    JobStop {
        job_id: String,
    },
    /// Request a pause at the next safe checkpoint for an exact run.
    JobPause {
        command: JobCommandRequest,
    },
    /// Resume the same paused run from its checkpoint.
    JobResume {
        command: JobCommandRequest,
    },
    /// Stop an exact run; acknowledgement arrives only after worker cleanup.
    JobStopRun {
        command: JobCommandRequest,
    },
    /// Read authoritative status for one job or run.
    JobStatus {
        query: JobQuery,
    },
    /// Update live session permissions (for example when Desktop's networking
    /// or read-only policy changes) and emit a permission event.
    SetPermissions {
        permissions: SessionPermissions,
    },
    /// Native agent runtime operations hosted inside this worker.
    Agent {
        request: AgentRequest,
    },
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
    Search {
        pattern: String,
        #[serde(default)]
        mask: Option<String>,
        #[serde(default)]
        format: String,
        #[serde(default)]
        section: Option<String>,
        #[serde(default)]
        module: Option<String>,
        #[serde(default)]
        start: Option<u64>,
        #[serde(default)]
        end: Option<u64>,
        #[serde(default)]
        whole_binary: bool,
        #[serde(default)]
        max_hits: usize,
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
    /// Read patched file bytes at a virtual address or symbol target.
    ReadBytes {
        target: String,
        length: usize,
    },
    /// List user-defined types known to this session.
    Types,
    /// Apply a raw byte patch at a virtual address or symbol target.
    PatchBytes {
        target: String,
        hex_bytes: String,
    },
    /// Commit a batch of edits atomically with rollback on failure.
    Transaction {
        #[serde(default)]
        label: Option<String>,
        edits: Vec<ScriptEdit>,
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

/// Native agent operations proxied to the worker-owned `AgentRuntime`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AgentRequest {
    Preferences,
    UpdatePreferences {
        update: Value,
    },
    ListThreads,
    LaunchThread {
        #[serde(default)]
        extra_system_prompt: Option<String>,
    },
    Prompt {
        #[serde(default)]
        thread_id: Option<String>,
        prompt: String,
        #[serde(default)]
        extra_system_prompt: Option<String>,
    },
    ControlThread {
        thread_id: String,
        /// `pause`, `resume`, or `cancel`.
        operation: String,
    },
    ListJobs,
    PollEvents {
        #[serde(default)]
        after_seq: u64,
        #[serde(default = "default_agent_event_limit")]
        limit: u32,
    },
    LaunchSwarm {
        request: Value,
    },
    GetSwarm {
        swarm_id: String,
    },
    CancelSwarm {
        swarm_id: String,
    },
    ListSwarms,
    ListConflicts,
    ListSwarmPatches {
        swarm_id: String,
    },
    DecideEdits {
        swarm_id: String,
        #[serde(default)]
        job_id: Option<String>,
        decision: Value,
    },
    ResolveConflict {
        conflict_id: String,
        resolution: Value,
    },
}

fn default_agent_event_limit() -> u32 {
    128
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
    /// Stable binary/project identity used for automatic joining.
    #[serde(default)]
    pub identity: SessionIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub binary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub status: String,
    pub dirty: bool,
    pub read_only: bool,
    #[serde(default = "default_attachable")]
    pub attachable: bool,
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
    #[serde(default)]
    pub identity: SessionIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub binary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub status: String,
    pub dirty: bool,
    pub read_only: bool,
    #[serde(default = "default_attachable")]
    pub attachable: bool,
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn identity(
        path: &str,
        sha: &str,
        project: Option<&str>,
        project_rev: Option<&str>,
    ) -> SessionIdentity {
        SessionIdentity {
            binary_path: path.to_string(),
            binary_identity: path.to_ascii_lowercase(),
            binary_sha256: sha.to_string(),
            binary_revision: sha.to_string(),
            project_path: project.map(ToString::to_string),
            project_identity: project.map(|p| p.to_ascii_lowercase()),
            project_revision: project_rev.map(ToString::to_string),
        }
    }

    #[test]
    fn identity_join_requires_revision_and_project_scope() {
        let base = identity("/tmp/app.exe", "rev-a", None, None);
        assert!(base.matches_revision(&base.clone()));
        assert!(!base.matches_revision(&identity("/tmp/app.exe", "rev-b", None, None)));
        assert!(!base.matches_revision(&identity(
            "/tmp/app.exe",
            "rev-a",
            Some("/tmp/other.gdkp"),
            Some("proj-a")
        )));
        assert!(!base.matches_revision(&identity("/tmp/other/app.exe", "rev-a", None, None)));
        let scoped = identity("/tmp/app.exe", "rev-a", Some("/tmp/a.gdkp"), Some("proj-a"));
        assert!(!scoped.matches_revision(&identity(
            "/tmp/app.exe",
            "rev-a",
            Some("/tmp/a.gdkp"),
            Some("proj-b")
        )));
    }

    #[test]
    fn stable_id_material_ignores_mutable_project_revision() {
        let a = identity("/tmp/app.exe", "rev-a", Some("/tmp/a.gdkp"), Some("one"));
        let b = identity("/tmp/app.exe", "rev-a", Some("/tmp/a.gdkp"), Some("two"));
        assert_eq!(a.stable_id_material(), b.stable_id_material());
        assert_ne!(
            a.stable_id_material(),
            identity("/tmp/app.exe", "rev-a", None, None).stable_id_material()
        );
        assert_ne!(
            a.stable_id_material(),
            identity("/tmp/app.exe", "rev-b", Some("/tmp/a.gdkp"), Some("one"))
                .stable_id_material()
        );
    }

    #[test]
    fn client_source_falls_back_to_cli_or_mcp_when_actor_unknown() {
        let unknown = ClientContext::default();
        assert_eq!(unknown.normalized_source("cli"), "cli");
        assert_eq!(unknown.normalized_source("mcp"), "mcp");
        assert_eq!(unknown.normalized_actor(), None);
        let explicit = ClientContext {
            id: Some("desktop-1".to_string()),
            source: Some(" Desktop ".to_string()),
            actor: Some("  example-user ".to_string()),
        };
        assert_eq!(explicit.normalized_source("cli"), "desktop");
        assert_eq!(explicit.normalized_actor().as_deref(), Some("example-user"));
    }

    #[test]
    fn typed_job_control_wire_shape_matches_desktop_worker() {
        let request = WorkerRequest::JobPause {
            command: JobCommandRequest {
                command_id: "cmd-1".to_string(),
                address: JobCommandAddress {
                    session_id: "s-1".to_string(),
                    job_id: "job-7".to_string(),
                    run_id: 9,
                },
            },
        };
        let value = serde_json::to_value(&request).unwrap();
        assert_eq!(value["op"], "job_pause");
        assert_eq!(value["command"]["command_id"], "cmd-1");
        assert_eq!(value["command"]["address"]["job_id"], "job-7");
        assert_eq!(value["command"]["address"]["run_id"], 9);
        let decoded: WorkerRequest = serde_json::from_value(value).unwrap();
        assert!(matches!(decoded, WorkerRequest::JobPause { .. }));

        let status = WorkerRequest::JobStatus {
            query: JobQuery {
                session_id: "s-1".to_string(),
                job_id: "job-7".to_string(),
                run_id: Some(9),
            },
        };
        let value = serde_json::to_value(&status).unwrap();
        assert_eq!(value["op"], "job_status");
        assert_eq!(value["query"]["run_id"], 9);
    }

    #[test]
    fn scripting_worker_requests_match_python_sdk_wire_shape() {
        let read: WorkerRequest = serde_json::from_value(json!({
            "op": "read_bytes",
            "target": "main",
            "length": 8
        }))
        .unwrap();
        assert!(matches!(read, WorkerRequest::ReadBytes { length: 8, .. }));
        let types: WorkerRequest = serde_json::from_value(json!({"op": "types"})).unwrap();
        assert!(matches!(types, WorkerRequest::Types));
        let patch: WorkerRequest = serde_json::from_value(json!({
            "op": "patch_bytes",
            "target": "0x401000",
            "hex_bytes": "9090"
        }))
        .unwrap();
        assert!(matches!(patch, WorkerRequest::PatchBytes { .. }));

        let transaction: WorkerRequest = serde_json::from_value(json!({
            "op": "transaction",
            "label": "Example",
            "edits": [
                {"op": "rename_symbol", "target": "main", "new_name": "entry"},
                {"op": "rename_local", "target": "main", "variable": "v1", "new_name": "count"},
                {"op": "set_comment", "target": "main", "text": "entry point"},
                {"op": "set_function_signature", "target": "main", "signature": "int entry(void)"},
                {"op": "set_local_type", "target": "main", "variable": "count", "c_type": "int"},
                {"op": "define_types", "source": "struct example { int value; };"},
                {"op": "apply_type", "target": "main", "c_type": "struct example"},
                {"op": "add_bookmark", "target": "main", "label": "entry"},
                {"op": "remove_bookmark", "target": "entry"},
                {"op": "patch_bytes", "target": "main", "hex_bytes": "90"},
                {"op": "patch_instruction", "target": "main", "assembly": "nop; ret", "available_size": 8}
            ]
        }))
        .unwrap();
        let WorkerRequest::Transaction { label, edits } = transaction else {
            panic!("expected transaction request");
        };
        assert_eq!(label.as_deref(), Some("Example"));
        assert_eq!(edits.len(), 11);
        assert_eq!(edits[0].op_name(), "rename_symbol");
        assert_eq!(edits[10].op_name(), "patch_instruction");
        assert_eq!(
            edits[2],
            ScriptEdit::SetComment {
                target: "main".to_string(),
                text: "entry point".to_string(),
                placement: "above".to_string(),
            }
        );
    }

    #[test]
    fn worker_envelope_keep_alive_is_optional_and_backward_compatible() {
        let legacy: WorkerRequestEnvelope = serde_json::from_value(json!({
            "token": "example-token",
            "request": {"op": "ping"}
        }))
        .unwrap();
        assert!(!legacy.keep_alive);
        let encoded = serde_json::to_value(&legacy).unwrap();
        assert!(encoded.get("keep_alive").is_none());

        let persistent: WorkerRequestEnvelope = serde_json::from_value(json!({
            "token": "example-token",
            "request": {"op": "ping"},
            "keep_alive": true
        }))
        .unwrap();
        assert!(persistent.keep_alive);
        assert_eq!(
            serde_json::to_value(&persistent).unwrap()["keep_alive"],
            true
        );
    }
}
