//! Isolated per-session worker process hosting one live `gdk-engine` `Image`,
//! in-memory edits, plugin host, and in-process MCP tool router.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use gdk_api::{
    AgentPreferencesUpdate, AgentPromptRequest, AgentRuntime, AgentRuntimeConfig,
    ApplySymbolsOptions, Capability, CommentPlacement, Engine, Image, McpServer, McpSettings,
    PatchKind, PluginContext, PluginManager, ProposedEditDecision, SwarmConflictResolution,
    SwarmLaunchRequest, ThreadControlAction, ThreadLaunchOptions,
};
use gdk_install::DebugPermissions;
use gdk_install::settings::{
    load_disabled_plugins_from_map, load_settings_map, resolve_settings_file,
};
use serde_json::{Value, json};

use crate::RuntimeContext;
use crate::cli::{AnalysisMode, DecompileTier, SearchFormat, SymbolKindFilter, XrefDirFilter};
use crate::commands::dissect::{
    arch_label, build_decompile_payload, build_disasm_payload, build_functions_payload,
    build_info_payload, build_sections_payload, build_strings_payload, build_symbols_payload,
    build_xrefs_payload, format_va, load_active_engine, options_for_mode, parse_address_literal,
};
use crate::commands::search::{SearchRequest, build_search_payload};
use crate::output::CliError;
use crate::schema::{
    BookmarkItem, BookmarksPayload, CallToolPayload, EditResultPayload, ImportTypesPayload,
    PluginCliMetadata, SessionPluginDescriptor, ToolCliMetadata, ToolDescriptorPayload,
    ToolsListPayload,
};
use crate::session::debugger::{HeadlessDebuggerHost, bytes_to_hex, parse_hex_bytes};
use crate::session::project_io::{
    ProjectLock, SessionAnnotations, SessionBookmark, file_sha256_if_exists, is_pid_alive,
    load_gdkp_project, normalize_project_path, parse_c_types, resolve_gdkp_path, save_gdkp_project,
};
use crate::session::protocol::{
    AgentRequest, ClientAttachment, ClientContext, DebugRequest, JobCommandRequest, JobQuery,
    MAX_SESSION_EVENTS, RpcError, SESSION_PROTOCOL_VERSION, ScriptEdit, SessionEvent,
    SessionEventsPayload, SessionIdentity, SessionJob, SessionJobsPayload, SessionPermissions,
    SessionSavePayload, SessionSnapshot, WorkerOpenSummary, WorkerReadyHandshake, WorkerRequest,
    WorkerRequestEnvelope, WorkerResponse, now_unix_secs, read_json_line, write_json_line,
};

/// Startup configuration passed from the daemon to a spawned worker process.
#[derive(Clone, Debug)]
pub struct WorkerStartArgs {
    pub session_id: String,
    pub target: PathBuf,
    pub mode: AnalysisMode,
    pub threads: Option<u32>,
    pub pdb: Option<PathBuf>,
    pub read_only: bool,
    pub debug_permissions: DebugPermissions,
    pub parent_pid: Option<u32>,
}

struct WorkerState {
    session_id: String,
    identity: SessionIdentity,
    binary_path: PathBuf,
    binary_sha256: Option<String>,
    data_directory: PathBuf,
    project_path: Option<PathBuf>,
    project_doc: Option<Value>,
    project_disk_sha256: Option<String>,
    project_lock: Option<ProjectLock>,
    engine_version: String,
    mode: String,
    read_only: bool,
    attachable: bool,
    debug_permissions: DebugPermissions,
    dirty: bool,
    edit_count: usize,
    image_base: u64,
    pointer_width: u32,
    annotations: SessionAnnotations,
    image: Arc<Image>,
    mcp_server: Option<McpServer>,
    plugins: Option<PluginManager>,
    loaded_plugins: Vec<SessionPluginDescriptor>,
    tool_cli_overrides: HashMap<(String, String), ToolCliMetadata>,
    debugger: HeadlessDebuggerHost,
    created_at: u64,
    permissions_revision: u64,
    events: VecDeque<SessionEvent>,
    next_event_seq: u64,
    jobs: Vec<SessionJob>,
    job_control: HashMap<String, Arc<CliJobControl>>,
    job_requests: HashMap<String, String>,
    next_job_id: u64,
    next_run_id: u64,
    pending_job_work: VecDeque<(String, JobWork)>,
    attached_clients: Vec<ClientAttachment>,
    agent_runtime: Option<AgentRuntime>,
    agent_event_seq: u64,
    patched_bytes_cache: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CliJobPhase {
    #[default]
    Running,
    PauseRequested,
    Paused,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CliCheckpoint {
    Continue,
    Paused,
    Stopped,
}

/// Worker-side cooperative control for headless CLI jobs.
#[derive(Default)]
struct CliJobControl {
    phase: Mutex<CliJobPhase>,
    wake: Condvar,
}

impl CliJobControl {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn is_cancelled(&self) -> bool {
        self.phase
            .lock()
            .map(|phase| *phase == CliJobPhase::Cancelled)
            .unwrap_or(true)
    }

    fn request_pause(&self) {
        if let Ok(mut phase) = self.phase.lock()
            && *phase == CliJobPhase::Running
        {
            *phase = CliJobPhase::PauseRequested;
        }
    }

    fn resume(&self) {
        if let Ok(mut phase) = self.phase.lock()
            && matches!(*phase, CliJobPhase::Paused | CliJobPhase::PauseRequested)
        {
            *phase = CliJobPhase::Running;
            self.wake.notify_all();
        }
    }

    fn cancel(&self) {
        if let Ok(mut phase) = self.phase.lock() {
            *phase = CliJobPhase::Cancelled;
            self.wake.notify_all();
        }
    }

    fn checkpoint(&self) -> CliCheckpoint {
        let Ok(mut phase) = self.phase.lock() else {
            return CliCheckpoint::Stopped;
        };
        loop {
            match *phase {
                CliJobPhase::Running => return CliCheckpoint::Continue,
                CliJobPhase::PauseRequested => {
                    *phase = CliJobPhase::Paused;
                    return CliCheckpoint::Paused;
                }
                CliJobPhase::Paused => {
                    phase = self.wake.wait(phase).unwrap_or_else(|e| e.into_inner());
                }
                CliJobPhase::Cancelled => return CliCheckpoint::Stopped,
            }
        }
    }

    fn wait_while_paused(&self) -> bool {
        let Ok(mut phase) = self.phase.lock() else {
            return false;
        };
        while *phase == CliJobPhase::Paused {
            phase = self.wake.wait(phase).unwrap_or_else(|e| e.into_inner());
        }
        *phase != CliJobPhase::Cancelled
    }
}

/// Owned work that can execute outside the worker state mutex.
#[derive(Clone)]
enum JobWork {
    Decompile {
        image: Arc<Image>,
        binary_path: PathBuf,
        engine_version: String,
        va: u64,
        tier: DecompileTier,
        beautify: bool,
        raw: bool,
    },
}

/// Validated script edit with targets resolved before any state mutation.
enum PreparedScriptEdit {
    RenameSymbol {
        va: u64,
        new_name: String,
    },
    RenameLocal {
        va: u64,
        variable: String,
        new_name: String,
    },
    SetComment {
        va: u64,
        text: String,
        placement: CommentPlacement,
    },
    SetFunctionSignature {
        va: u64,
        signature: String,
    },
    SetLocalType {
        va: u64,
        variable: String,
        c_type: String,
    },
    DefineTypes {
        source_text: String,
    },
    ApplyType {
        va: u64,
        c_type: String,
    },
    AddBookmark {
        va: u64,
        label: String,
        location: String,
    },
    RemoveBookmark {
        target: String,
        resolved_va: Option<u64>,
    },
    Patch {
        va: u64,
        bytes: Vec<u8>,
        label: String,
    },
}

impl WorkerState {
    fn sync_engine_overlays(&mut self) {
        let batch = self
            .annotations
            .to_external_symbol_batch(self.image_base, self.pointer_width);
        let opts = ApplySymbolsOptions {
            binary_path: Some(self.binary_path.display().to_string()),
            ..ApplySymbolsOptions::default()
        };
        let _ = self.image.apply_external_symbols(&batch, &opts);

        for (&va, ov) in &self.annotations.function_overrides {
            let _ = self.image.set_function_overrides(va, ov);
        }

        if let Some(mcp) = &self.mcp_server {
            let mcp_ann = self
                .annotations
                .to_mcp_annotations(self.project_path.as_deref(), &self.binary_path);
            let _ = mcp.set_workspace(Some(self.image.as_ref()), &mcp_ann);
        }
        if let Some(agent) = &self.agent_runtime {
            let ann = self
                .annotations
                .to_mcp_annotations(self.project_path.as_deref(), &self.binary_path);
            let _ = agent.set_workspace(Some(self.image.as_ref()), &ann);
        }
    }

    fn permissions(&self) -> SessionPermissions {
        SessionPermissions {
            read_only: self.read_only,
            attachable: self.attachable,
            debug_policy: self.debug_permissions.policy.as_str().to_string(),
            debug_allow_launch: self.debug_permissions.allow_launch,
            debug_allow_attach: self.debug_permissions.allow_attach,
        }
    }

    fn earliest_event_seq(&self) -> u64 {
        self.events
            .front()
            .map(|event| event.seq)
            .unwrap_or(self.next_event_seq)
    }

    #[allow(clippy::too_many_arguments)]
    fn push_event(
        &mut self,
        source: &str,
        actor: Option<&str>,
        kind: &str,
        target: Option<String>,
        job_id: Option<String>,
        state: Option<String>,
        permissions: Option<SessionPermissions>,
        changes: Value,
        result: Option<Value>,
    ) -> u64 {
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        self.events.push_back(SessionEvent {
            seq,
            timestamp_ms: now_unix_ms(),
            kind: kind.to_string(),
            source: source.to_string(),
            actor: actor.map(ToString::to_string),
            target,
            job_id,
            state,
            permissions,
            changes,
            result,
        });
        while self.events.len() > MAX_SESSION_EVENTS {
            self.events.pop_front();
        }
        seq
    }

    fn agent_jobs(&self) -> Vec<Value> {
        self.agent_runtime
            .as_ref()
            .and_then(|rt| rt.list_jobs().ok())
            .unwrap_or_default()
    }

    fn build_snapshot(&self) -> SessionSnapshot {
        let now = now_unix_secs();
        SessionSnapshot {
            protocol_version: SESSION_PROTOCOL_VERSION,
            session_id: self.session_id.clone(),
            kind: "headless".to_string(),
            identity: self.identity.clone(),
            binary: self.binary_path.display().to_string(),
            project: self.project_path.as_ref().map(|p| p.display().to_string()),
            status: "ready".to_string(),
            mode: self.mode.clone(),
            engine_version: self.engine_version.clone(),
            architecture: format!(
                "{:?}",
                self.image
                    .summary()
                    .map(|s| s.architecture)
                    .unwrap_or(gdk_api::Architecture::Unknown)
            ),
            bitness: (self.pointer_width * 8) as u8,
            dirty: self.dirty,
            edit_count: self.edit_count,
            permissions: self.permissions(),
            jobs: self.jobs.clone(),
            agent_jobs: self.agent_jobs(),
            attached_clients: self.attached_clients.clone(),
            event_seq: self.next_event_seq.saturating_sub(1),
            earliest_event_seq: self.earliest_event_seq(),
            networking_enabled: crate::session::network_policy::master_enabled(),
            created_at: self.created_at,
            updated_at: now,
        }
    }

    fn sync_agent_events(&mut self) {
        let Some(runtime) = self.agent_runtime.clone() else {
            return;
        };
        while let Ok(batch) = runtime.poll_events(self.agent_event_seq, 128) {
            let count = batch.events.len();
            for envelope in batch.events {
                self.agent_event_seq = self.agent_event_seq.max(envelope.seq);
                let (kind, target, job_id, state) = match &envelope.event {
                    gdk_api::AgentEvent::ThreadStatus {
                        thread_id, status, ..
                    } => (
                        "agent.thread",
                        Some(thread_id.clone()),
                        None,
                        Some(status.clone()),
                    ),
                    gdk_api::AgentEvent::AssistantDelta { thread_id, .. } => {
                        ("agent.delta", Some(thread_id.clone()), None, None)
                    }
                    gdk_api::AgentEvent::CompletionFinished { thread_id, .. } => (
                        "agent.result",
                        Some(thread_id.clone()),
                        None,
                        Some("completed".to_string()),
                    ),
                    gdk_api::AgentEvent::ToolTrace {
                        thread_id,
                        kind,
                        tool,
                        ..
                    } => (
                        "agent.tool",
                        thread_id.clone(),
                        None,
                        Some(format!("{kind}:{tool}")),
                    ),
                    gdk_api::AgentEvent::JobUpdated { job } => (
                        "agent.job",
                        job.get("threadId")
                            .or_else(|| job.get("conversationId"))
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                        job.get("id")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                        job.get("status")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                    ),
                    gdk_api::AgentEvent::SwarmUpdated { run } => (
                        "agent.swarm",
                        run.get("id")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                        None,
                        run.get("status")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                    ),
                    gdk_api::AgentEvent::SwarmConflict { conflict } => (
                        "agent.conflict",
                        conflict
                            .get("id")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                        None,
                        Some("conflict".to_string()),
                    ),
                    gdk_api::AgentEvent::DatabaseUpdated { patch } => (
                        "agent.changes",
                        patch
                            .get("swarmId")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                        patch
                            .get("jobId")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                        Some("committed".to_string()),
                    ),
                    gdk_api::AgentEvent::Info { thread_id, .. } => {
                        ("agent.info", thread_id.clone(), None, None)
                    }
                };
                let changes = serde_json::to_value(&envelope.event).unwrap_or(Value::Null);
                self.push_event(
                    "worker", None, kind, target, job_id, state, None, changes, None,
                );
            }
            self.agent_event_seq = self.agent_event_seq.max(batch.next_seq.saturating_sub(1));
            if count < 128 {
                break;
            }
        }
    }

    fn events_payload(&self, after_seq: u64, limit: usize) -> SessionEventsPayload {
        let earliest = self.earliest_event_seq();
        let latest = self.next_event_seq.saturating_sub(1);
        let limit = limit.clamp(1, MAX_SESSION_EVENTS);
        let gap_detected = after_seq > latest || (after_seq.saturating_add(1) < earliest);
        if gap_detected {
            return SessionEventsPayload {
                session_id: self.session_id.clone(),
                earliest_seq: earliest,
                latest_seq: latest,
                next_seq: latest,
                events: Vec::new(),
                gap_detected: true,
                snapshot: Some(self.build_snapshot()),
            };
        }
        let events: Vec<SessionEvent> = self
            .events
            .iter()
            .filter(|event| event.seq > after_seq)
            .take(limit)
            .cloned()
            .collect();
        let next_seq = events.last().map(|event| event.seq).unwrap_or(after_seq);
        SessionEventsPayload {
            session_id: self.session_id.clone(),
            earliest_seq: earliest,
            latest_seq: latest,
            next_seq,
            events,
            gap_detected: false,
            snapshot: None,
        }
    }

    fn touch_client_lease(&mut self, client: Option<&ClientContext>) {
        let Some(client_id) = client.and_then(|c| c.id.as_deref()) else {
            return;
        };
        let now = now_unix_secs();
        if let Some(attachment) = self
            .attached_clients
            .iter_mut()
            .find(|item| item.client_id == client_id)
        {
            attachment.last_seen_at = now;
        }
    }

    /// Expires abandoned client leases (UI crash, killed terminal) without
    /// touching jobs, edits, or the worker itself.
    fn prune_expired_client_leases(&mut self) {
        let ttl = std::env::var("GDK_ATTACH_LEASE_SECS")
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .unwrap_or(30)
            .max(1);
        let now = now_unix_secs();
        let expired: Vec<ClientAttachment> = self
            .attached_clients
            .iter()
            .filter(|item| now.saturating_sub(item.last_seen_at) > ttl)
            .cloned()
            .collect();
        if expired.is_empty() {
            return;
        }
        self.attached_clients
            .retain(|item| now.saturating_sub(item.last_seen_at) <= ttl);
        for item in expired {
            self.push_event(
                &item.source,
                item.actor.as_deref(),
                "detached",
                Some(item.client_id.clone()),
                None,
                Some("lease_expired".to_string()),
                Some(self.permissions()),
                json!({ "client_id": item.client_id, "reason": "lease_expired" }),
                None,
            );
        }
    }

    fn submit_job(
        &mut self,
        kind: &str,
        args: Value,
        client: Option<&ClientContext>,
    ) -> Result<Value, CliError> {
        let kind = kind.trim().to_ascii_lowercase();
        if kind != "decompile" && kind != "decompile_function" {
            return Err(CliError::invalid_usage(format!(
                "unsupported background job kind '{kind}'"
            ))
            .with_remediation("Supported job kinds: `decompile`."));
        }
        let target = args
            .get("target")
            .or_else(|| args.get("address"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CliError::invalid_usage(
                    "decompile job requires a non-empty `target` address or symbol",
                )
            })?;
        let request_id = args
            .get("request_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|request_id| !request_id.is_empty());
        if let Some(request_id) = request_id
            && let Some(existing_id) = self.job_requests.get(request_id)
            && let Some(existing) = self.jobs.iter().find(|job| &job.id == existing_id)
        {
            return to_json_value(existing);
        }
        let va = self.resolve_target_va(target)?;
        let tier_raw = args
            .get("tier")
            .and_then(Value::as_str)
            .unwrap_or("pseudoc");
        let tier = parse_tier_str(tier_raw).ok_or_else(|| {
            CliError::invalid_usage(format!("unsupported decompile tier '{tier_raw}'"))
        })?;
        let beautify = args
            .get("beautify")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let raw = args.get("raw").and_then(Value::as_bool).unwrap_or(false);

        let id = format!("job-{}", self.next_job_id);
        self.next_job_id = self.next_job_id.saturating_add(1);
        let run_id = self.next_run_id;
        self.next_run_id = self.next_run_id.saturating_add(1).max(1);
        let now = now_unix_ms();
        let fallback = client.cloned().unwrap_or_default();
        let source = fallback.normalized_source("cli");
        let actor = fallback.normalized_actor();
        let job = SessionJob {
            id: id.clone(),
            run_id,
            kind: "decompile".to_string(),
            title: format!("decompile {}", format_va(va)),
            state: "queued".to_string(),
            phase: "queued".to_string(),
            target: Some(format_va(va)),
            source: Some(source.clone()),
            actor: actor.clone(),
            progress_current: Some(0),
            progress_total: Some(1),
            progress_unit: Some("functions".to_string()),
            created_at_ms: now,
            updated_at_ms: now,
            result: None,
            error: None,
        };
        self.jobs.push(job.clone());
        self.job_control.insert(id.clone(), CliJobControl::new());
        if let Some(request_id) = request_id {
            self.job_requests.insert(request_id.to_string(), id.clone());
        }
        self.pending_job_work.push_back((
            id.clone(),
            JobWork::Decompile {
                image: Arc::clone(&self.image),
                binary_path: self.binary_path.clone(),
                engine_version: self.engine_version.clone(),
                va,
                tier,
                beautify,
                raw,
            },
        ));
        self.push_event(
            &source,
            actor.as_deref(),
            "job",
            Some(format_va(va)),
            Some(id.clone()),
            Some("queued".to_string()),
            None,
            json!({ "kind": "decompile", "tier": tier_raw }),
            Some(serde_json::to_value(&job).unwrap_or(Value::Null)),
        );
        to_json_value(&job)
    }

    fn validate_job_command(&self, request: &JobCommandRequest) -> Result<(), CliError> {
        if request.command_id.trim().is_empty() {
            return Err(CliError::invalid_usage(
                "job control requires a non-empty command_id",
            ));
        }
        if request.address.session_id != self.session_id {
            return Err(CliError::invalid_usage(format!(
                "job belongs to session '{}', not '{}'",
                self.session_id, request.address.session_id
            )));
        }
        let Some(job) = self
            .jobs
            .iter()
            .find(|job| job.id == request.address.job_id)
        else {
            return Err(CliError::not_found(format!(
                "job '{}' was not found in session '{}'",
                request.address.job_id, self.session_id
            )));
        };
        if job.run_id != 0 && job.run_id != request.address.run_id {
            return Err(CliError::invalid_usage(format!(
                "job '{}' run {} is stale; current run is {}",
                job.id, request.address.run_id, job.run_id
            )));
        }
        Ok(())
    }

    fn push_job_state_event(
        &mut self,
        job: &SessionJob,
        operation: &str,
        client: Option<&ClientContext>,
    ) {
        let fallback = client.cloned().unwrap_or_default();
        let source = job
            .source
            .clone()
            .unwrap_or_else(|| fallback.normalized_source("cli"));
        let actor = job.actor.clone().or_else(|| fallback.normalized_actor());
        self.push_event(
            &source,
            actor.as_deref(),
            "job",
            job.target.clone(),
            Some(job.id.clone()),
            Some(job.state.clone()),
            None,
            json!({ "operation": operation, "run_id": job.run_id, "phase": job.phase }),
            Some(serde_json::to_value(job).unwrap_or(Value::Null)),
        );
    }

    fn pause_job(
        &mut self,
        request: JobCommandRequest,
        client: Option<&ClientContext>,
    ) -> Result<Value, CliError> {
        self.validate_job_command(&request)?;
        let control = self
            .job_control
            .get(&request.address.job_id)
            .cloned()
            .ok_or_else(|| CliError::not_found("job control is unavailable"))?;
        let job = self
            .jobs
            .iter_mut()
            .find(|job| job.id == request.address.job_id)
            .ok_or_else(|| CliError::not_found("job was not found"))?;
        match job.state.as_str() {
            "running" => {
                control.request_pause();
                job.state = "pausing".to_string();
                job.phase = "pausing".to_string();
                job.updated_at_ms = now_unix_ms();
            }
            "pausing" | "paused" => return to_json_value(job),
            state => {
                return Err(CliError::invalid_usage(format!(
                    "cannot pause job '{}' while {state}",
                    job.id
                )));
            }
        }
        let snapshot = job.clone();
        self.push_job_state_event(&snapshot, "pause", client);
        to_json_value(&snapshot)
    }

    fn resume_job(
        &mut self,
        request: JobCommandRequest,
        client: Option<&ClientContext>,
    ) -> Result<Value, CliError> {
        self.validate_job_command(&request)?;
        let control = self
            .job_control
            .get(&request.address.job_id)
            .cloned()
            .ok_or_else(|| CliError::not_found("job control is unavailable"))?;
        let job = self
            .jobs
            .iter_mut()
            .find(|job| job.id == request.address.job_id)
            .ok_or_else(|| CliError::not_found("job was not found"))?;
        match job.state.as_str() {
            "paused" => {
                control.resume();
                job.state = "resuming".to_string();
                job.phase = "resuming".to_string();
                job.updated_at_ms = now_unix_ms();
            }
            "running" | "resuming" => return to_json_value(job),
            state => {
                return Err(CliError::invalid_usage(format!(
                    "cannot resume job '{}' while {state}",
                    job.id
                )));
            }
        }
        let snapshot = job.clone();
        self.push_job_state_event(&snapshot, "resume", client);
        to_json_value(&snapshot)
    }

    fn stop_job(
        &mut self,
        request: JobCommandRequest,
        client: Option<&ClientContext>,
    ) -> Result<Value, CliError> {
        self.validate_job_command(&request)?;
        let control = self
            .job_control
            .get(&request.address.job_id)
            .cloned()
            .ok_or_else(|| CliError::not_found("job control is unavailable"))?;
        let job = self
            .jobs
            .iter_mut()
            .find(|job| job.id == request.address.job_id)
            .ok_or_else(|| CliError::not_found("job was not found"))?;
        match job.state.as_str() {
            "queued" => {
                control.cancel();
                job.state = "cancelled".to_string();
                job.phase = "stopped".to_string();
                job.updated_at_ms = now_unix_ms();
                job.result = None;
                job.error = None;
            }
            "running" | "pausing" | "paused" | "resuming" => {
                control.cancel();
                job.state = "stopping".to_string();
                job.phase = "stopping".to_string();
                job.updated_at_ms = now_unix_ms();
            }
            "stopping" | "cancelled" => return to_json_value(job),
            state => {
                return Err(CliError::invalid_usage(format!(
                    "cannot stop job '{}' while {state}",
                    job.id
                )));
            }
        }
        let snapshot = job.clone();
        self.push_job_state_event(&snapshot, "stop", client);
        to_json_value(&snapshot)
    }

    fn stop_job_legacy(
        &mut self,
        job_id: &str,
        client: Option<&ClientContext>,
    ) -> Result<Value, CliError> {
        let run_id = self
            .jobs
            .iter()
            .find(|job| job.id == job_id)
            .map(|job| job.run_id)
            .ok_or_else(|| {
                CliError::not_found(format!(
                    "job '{job_id}' was not found in session '{}'",
                    self.session_id
                ))
            })?;
        self.stop_job(
            JobCommandRequest {
                command_id: format!("legacy-stop-{job_id}-{run_id}"),
                address: crate::session::protocol::JobCommandAddress {
                    session_id: self.session_id.clone(),
                    job_id: job_id.to_string(),
                    run_id,
                },
            },
            client,
        )
    }

    fn job_status(&self, query: &JobQuery) -> Result<Value, CliError> {
        if query.session_id != self.session_id {
            return Err(CliError::invalid_usage(format!(
                "job belongs to session '{}', not '{}'",
                self.session_id, query.session_id
            )));
        }
        let job = self
            .jobs
            .iter()
            .find(|job| job.id == query.job_id)
            .ok_or_else(|| {
                CliError::not_found(format!(
                    "job '{}' was not found in session '{}'",
                    query.job_id, self.session_id
                ))
            })?;
        if let Some(run_id) = query.run_id
            && job.run_id != run_id
        {
            return Err(CliError::invalid_usage(format!(
                "job '{}' run {run_id} is stale; current run is {}",
                job.id, job.run_id
            )));
        }
        to_json_value(job)
    }

    fn handle_agent_request(
        &mut self,
        request: AgentRequest,
        client: Option<&ClientContext>,
    ) -> Result<Value, CliError> {
        let runtime = self.agent_runtime.clone().ok_or_else(|| {
            CliError::runtime_failure(format!(
                "native agent runtime is unavailable in session '{}'",
                self.session_id
            ))
        })?;
        let source = client.cloned().unwrap_or_default().normalized_source("cli");
        let actor = client.and_then(ClientContext::normalized_actor);
        match request {
            AgentRequest::Preferences => {
                to_json_value(&runtime.preferences().map_err(CliError::from_api_error)?)
            }
            AgentRequest::UpdatePreferences { update } => {
                let update: AgentPreferencesUpdate =
                    serde_json::from_value(update).map_err(|e| {
                        CliError::invalid_usage(format!("invalid agent preferences update: {e}"))
                    })?;
                let prefs = runtime
                    .update_preferences(&update)
                    .map_err(CliError::from_api_error)?;
                self.push_event(
                    &source,
                    actor.as_deref(),
                    "agent.preferences",
                    None,
                    None,
                    Some("updated".to_string()),
                    None,
                    json!({ "update": update }),
                    Some(serde_json::to_value(&prefs).unwrap_or(Value::Null)),
                );
                to_json_value(&prefs)
            }
            AgentRequest::ListThreads => {
                to_json_value(&runtime.list_threads().map_err(CliError::from_api_error)?)
            }
            AgentRequest::LaunchThread {
                extra_system_prompt,
            } => {
                let thread_id = runtime
                    .launch_thread(&ThreadLaunchOptions {
                        extra_system_prompt,
                    })
                    .map_err(CliError::from_api_error)?;
                self.push_event(
                    &source,
                    actor.as_deref(),
                    "agent.thread",
                    Some(thread_id.clone()),
                    None,
                    Some("launched".to_string()),
                    None,
                    json!({ "operation": "launch" }),
                    Some(json!({ "thread_id": thread_id })),
                );
                Ok(json!({ "thread_id": thread_id }))
            }
            AgentRequest::Prompt {
                thread_id,
                prompt,
                extra_system_prompt,
            } => {
                require_worker_network("agent_view")?;
                if prompt.trim().is_empty() {
                    return Err(CliError::invalid_usage("agent prompt cannot be empty"));
                }
                let ack = runtime
                    .send_prompt(&AgentPromptRequest {
                        thread_id,
                        prompt,
                        extra_system_prompt,
                    })
                    .map_err(CliError::from_api_error)?;
                self.push_event(
                    &source,
                    actor.as_deref(),
                    "agent.prompt",
                    Some(ack.thread_id.clone()),
                    None,
                    Some(if ack.accepted { "accepted" } else { "rejected" }.to_string()),
                    None,
                    json!({ "accepted": ack.accepted }),
                    Some(serde_json::to_value(&ack).unwrap_or(Value::Null)),
                );
                to_json_value(&ack)
            }
            AgentRequest::ControlThread {
                thread_id,
                operation,
            } => {
                let action = match operation.to_ascii_lowercase().as_str() {
                    "pause" => ThreadControlAction::Pause,
                    "resume" => {
                        require_worker_network("agent_view")?;
                        ThreadControlAction::Resume
                    }
                    "cancel" | "stop" => ThreadControlAction::Cancel,
                    other => {
                        return Err(CliError::invalid_usage(format!(
                            "unsupported thread control operation '{other}'"
                        )));
                    }
                };
                runtime
                    .control_thread(&thread_id, action)
                    .map_err(CliError::from_api_error)?;
                self.push_event(
                    &source,
                    actor.as_deref(),
                    "agent.thread",
                    Some(thread_id.clone()),
                    None,
                    Some(operation.to_ascii_lowercase()),
                    None,
                    json!({ "operation": operation }),
                    Some(json!({ "thread_id": thread_id })),
                );
                Ok(json!({ "thread_id": thread_id, "operation": operation }))
            }
            AgentRequest::ListJobs => {
                to_json_value(&runtime.list_jobs().map_err(CliError::from_api_error)?)
            }
            AgentRequest::PollEvents { after_seq, limit } => to_json_value(
                &runtime
                    .poll_events(after_seq, limit.min(1024))
                    .map_err(CliError::from_api_error)?,
            ),
            AgentRequest::LaunchSwarm { request } => {
                require_worker_network("agent_view")?;
                let launch: SwarmLaunchRequest = serde_json::from_value(request).map_err(|e| {
                    CliError::invalid_usage(format!("invalid swarm launch request: {e}"))
                })?;
                let handle = runtime
                    .launch_swarm(&launch)
                    .map_err(CliError::from_api_error)?;
                let snapshot = handle.initial_snapshot().clone();
                self.push_event(
                    &source,
                    actor.as_deref(),
                    "agent.swarm",
                    Some(handle.swarm_id().to_string()),
                    None,
                    Some("launched".to_string()),
                    None,
                    json!({ "operation": "launch" }),
                    Some(snapshot.clone()),
                );
                Ok(snapshot)
            }
            AgentRequest::GetSwarm { swarm_id } => runtime
                .get_swarm(&swarm_id)
                .map_err(CliError::from_api_error),
            AgentRequest::CancelSwarm { swarm_id } => {
                let value = runtime
                    .cancel_swarm(&swarm_id)
                    .map_err(CliError::from_api_error)?;
                self.push_event(
                    &source,
                    actor.as_deref(),
                    "agent.swarm",
                    Some(swarm_id),
                    None,
                    Some("cancelled".to_string()),
                    None,
                    json!({ "operation": "cancel" }),
                    Some(value.clone()),
                );
                Ok(value)
            }
            AgentRequest::ListSwarms => {
                to_json_value(&runtime.list_swarms().map_err(CliError::from_api_error)?)
            }
            AgentRequest::ListConflicts => {
                to_json_value(&runtime.list_conflicts().map_err(CliError::from_api_error)?)
            }
            AgentRequest::ListSwarmPatches { swarm_id } => to_json_value(
                &runtime
                    .list_swarm_patches(&swarm_id)
                    .map_err(CliError::from_api_error)?,
            ),
            AgentRequest::DecideEdits {
                swarm_id,
                job_id,
                decision,
            } => {
                let decision = parse_edit_decision(decision)?;
                let value = runtime
                    .decide_edits(&swarm_id, job_id.as_deref(), decision.clone())
                    .map_err(CliError::from_api_error)?;
                self.push_event(
                    &source,
                    actor.as_deref(),
                    "agent.changes",
                    Some(swarm_id),
                    job_id,
                    Some("decided".to_string()),
                    None,
                    json!({ "decision": decision }),
                    Some(value.clone()),
                );
                Ok(value)
            }
            AgentRequest::ResolveConflict {
                conflict_id,
                resolution,
            } => {
                let resolution: SwarmConflictResolution = serde_json::from_value(resolution)
                    .map_err(|e| {
                        CliError::invalid_usage(format!("invalid conflict resolution: {e}"))
                    })?;
                let value = runtime
                    .resolve_conflict(&conflict_id, resolution)
                    .map_err(CliError::from_api_error)?;
                self.push_event(
                    &source,
                    actor.as_deref(),
                    "agent.conflict",
                    Some(conflict_id),
                    None,
                    Some("resolved".to_string()),
                    None,
                    json!({ "resolution": resolution }),
                    Some(value.clone()),
                );
                Ok(value)
            }
        }
    }

    fn require_writable(&self, action: &str) -> Result<(), CliError> {
        if self.read_only {
            return Err(CliError::invalid_usage(format!(
                "cannot {action}: session '{}' is open in read-only mode",
                self.session_id
            ))
            .with_remediation(
                "Re-open without `--read-only` to mutate session state, or use `gdk save --out <new.gdkp>` to save a copy.",
            ));
        }
        Ok(())
    }

    fn mark_dirty(&mut self) {
        self.dirty = true;
        self.edit_count = self.edit_count.saturating_add(1);
    }

    fn va_to_file_offset(&self, va: u64) -> Option<usize> {
        let sections = self.image.sections().ok()?;
        for section in sections.iter() {
            if va < section.va {
                continue;
            }
            let delta = va - section.va;
            if delta < section.raw_size {
                let offset = section.raw_offset.checked_add(delta)?;
                return usize::try_from(offset).ok();
            }
        }
        None
    }

    fn read_va_bytes(&mut self, target: &str, length: usize) -> Result<Value, CliError> {
        if length == 0 {
            return Err(CliError::invalid_usage(
                "read length must be greater than zero",
            ));
        }
        if length > crate::session::protocol::MAX_IPC_FRAME_BYTES {
            return Err(CliError::invalid_usage(format!(
                "read length {length} exceeds the maximum IPC payload"
            )));
        }
        let va = self.resolve_target_va(target)?;
        let file_offset = self.va_to_file_offset(va).ok_or_else(|| {
            CliError::not_found(format!(
                "address {} is not mapped to a file offset in the active binary",
                format_va(va)
            ))
        })?;
        let end = file_offset
            .checked_add(length)
            .ok_or_else(|| CliError::invalid_usage("read range overflows the binary file"))?;
        if self.patched_bytes_cache.is_none() {
            let bytes = self
                .image
                .export_patched_bytes()
                .map_err(CliError::from_api_error)?;
            self.patched_bytes_cache = Some(bytes);
        }
        let bytes = self
            .patched_bytes_cache
            .as_ref()
            .and_then(|bytes| bytes.get(file_offset..end))
            .ok_or_else(|| {
                CliError::invalid_usage("read extends beyond the end of the binary file")
            })?;
        Ok(json!({
            "address": format_va(va),
            "file_offset": file_offset,
            "length": bytes.len(),
            "hex": bytes_to_hex(bytes),
        }))
    }

    fn apply_patch_bytes(&mut self, va: u64, bytes: &[u8], label: &str) -> Result<u64, CliError> {
        if bytes.is_empty() {
            return Err(CliError::invalid_usage(
                "patch must contain at least one byte",
            ));
        }
        let file_offset = self.va_to_file_offset(va).ok_or_else(|| {
            CliError::not_found(format!(
                "address {} is not mapped to a file offset",
                format_va(va)
            ))
        })?;
        let result = self
            .image
            .apply_patch(va, file_offset, bytes, label, PatchKind::RawBytes)
            .map_err(CliError::from_api_error)?;
        self.patched_bytes_cache = None;
        Ok(result.record.id)
    }

    fn types_payload(&self) -> Value {
        let mut types = Vec::new();
        for def in &self.annotations.imported_structs {
            let fields: Vec<String> = def
                .fields
                .iter()
                .map(|field| {
                    let ty = field.c_type.as_deref().unwrap_or(&field.data_type);
                    format!("{ty} {} /* +0x{:x} */;", field.name, field.offset)
                })
                .collect();
            types.push(json!({
                "id": format!("user:{}", def.name),
                "kind": "c_struct",
                "origin": "user",
                "source": format!("struct {} {{ {} }};", def.name, fields.join(" ")),
            }));
        }
        json!({
            "session_id": self.session_id,
            "types": types,
            "total": types.len(),
        })
    }

    fn prepare_script_edit(&self, edit: ScriptEdit) -> Result<PreparedScriptEdit, CliError> {
        match edit {
            ScriptEdit::RenameSymbol { target, new_name } => {
                let clean_name = validate_script_text(
                    &new_name,
                    "new name cannot be empty or contain NUL bytes",
                )?;
                Ok(PreparedScriptEdit::RenameSymbol {
                    va: self.resolve_target_va(&target)?,
                    new_name: clean_name.to_string(),
                })
            }
            ScriptEdit::RenameLocal {
                target,
                variable,
                new_name,
            } => {
                let clean_var = validate_script_text(
                    &variable,
                    "variable name cannot be empty or contain NUL bytes",
                )?;
                let clean_name = validate_script_text(
                    &new_name,
                    "new name cannot be empty or contain NUL bytes",
                )?;
                Ok(PreparedScriptEdit::RenameLocal {
                    va: self.resolve_target_va(&target)?,
                    variable: clean_var.to_string(),
                    new_name: clean_name.to_string(),
                })
            }
            ScriptEdit::SetComment {
                target,
                text,
                placement,
            } => {
                if text.contains('\0') {
                    return Err(CliError::invalid_usage("comment cannot contain NUL bytes"));
                }
                let placement = match placement.trim().to_ascii_lowercase().as_str() {
                    "above" | "" => CommentPlacement::Above,
                    "inline" => CommentPlacement::Inline,
                    "below" => CommentPlacement::Below,
                    other => {
                        return Err(CliError::invalid_usage(format!(
                            "unknown comment placement '{other}'; expected above, inline, or below"
                        )));
                    }
                };
                Ok(PreparedScriptEdit::SetComment {
                    va: self.resolve_target_va(&target)?,
                    text,
                    placement,
                })
            }
            ScriptEdit::SetFunctionSignature { target, signature } => {
                let clean_sig = validate_script_text(
                    &signature,
                    "signature cannot be empty or contain NUL bytes",
                )?;
                Ok(PreparedScriptEdit::SetFunctionSignature {
                    va: self.resolve_target_va(&target)?,
                    signature: clean_sig.to_string(),
                })
            }
            ScriptEdit::SetLocalType {
                target,
                variable,
                c_type,
            } => {
                let clean_var = validate_script_text(
                    &variable,
                    "variable name and type cannot be empty or contain NUL bytes",
                )?;
                let clean_ty = validate_script_text(
                    &c_type,
                    "variable name and type cannot be empty or contain NUL bytes",
                )?;
                Ok(PreparedScriptEdit::SetLocalType {
                    va: self.resolve_target_va(&target)?,
                    variable: clean_var.to_string(),
                    c_type: clean_ty.to_string(),
                })
            }
            ScriptEdit::DefineTypes { source } => {
                if source.trim().is_empty() {
                    return Err(CliError::invalid_usage("type definition source is empty"));
                }
                if source.contains('\0') {
                    return Err(CliError::invalid_usage(
                        "type definition source cannot contain NUL bytes",
                    ));
                }
                Ok(PreparedScriptEdit::DefineTypes {
                    source_text: source,
                })
            }
            ScriptEdit::ApplyType { target, c_type } => {
                let clean_ty =
                    validate_script_text(&c_type, "type cannot be empty or contain NUL bytes")?;
                Ok(PreparedScriptEdit::ApplyType {
                    va: self.resolve_target_va(&target)?,
                    c_type: clean_ty.to_string(),
                })
            }
            ScriptEdit::AddBookmark { target, label } => {
                let clean_label = validate_script_text(
                    &label,
                    "bookmark label cannot be empty or contain NUL bytes",
                )?;
                let va = self.resolve_target_va(&target)?;
                Ok(PreparedScriptEdit::AddBookmark {
                    va,
                    label: clean_label.to_string(),
                    location: self.effective_name_for_va(va),
                })
            }
            ScriptEdit::RemoveBookmark { target } => {
                let trimmed = validate_script_text(
                    &target,
                    "bookmark target cannot be empty or contain NUL bytes",
                )?
                .to_string();
                let resolved_va = parse_address_literal(&trimmed)
                    .or_else(|| self.resolve_target_va(&trimmed).ok());
                let exists = self.annotations.bookmarks.iter().any(|bookmark| {
                    bookmark.name.eq_ignore_ascii_case(&trimmed)
                        || resolved_va.is_some_and(|va| bookmark.address == va)
                });
                if !exists {
                    return Err(CliError::not_found(format!(
                        "no bookmark matching '{trimmed}'"
                    )));
                }
                Ok(PreparedScriptEdit::RemoveBookmark {
                    target: trimmed,
                    resolved_va,
                })
            }
            ScriptEdit::PatchBytes { target, hex_bytes } => {
                let bytes = parse_hex_bytes(&hex_bytes)?;
                self.prepare_patch_edit(&target, bytes, "script patch")
            }
            ScriptEdit::PatchInstruction {
                target,
                assembly,
                available_size,
            } => {
                let clean_asm = validate_script_text(
                    &assembly,
                    "assembly cannot be empty or contain NUL bytes",
                )?;
                if available_size == 0 {
                    return Err(CliError::invalid_usage(
                        "instruction patch available_size must be greater than zero",
                    ));
                }
                let va = self.resolve_target_va(&target)?;
                let preview = self
                    .image
                    .assemble_patch(va, available_size, clean_asm)
                    .map_err(|err| CliError::invalid_usage(err.to_string()))?;
                if preview.overflow {
                    return Err(CliError::invalid_usage(format!(
                        "assembled instruction sequence is {} bytes and does not fit in {available_size} bytes",
                        preview.encoded_size
                    )));
                }
                if let Some(error) = preview.error {
                    return Err(CliError::invalid_usage(error));
                }
                let bytes = if preview.padded_bytes.is_empty() {
                    preview.bytes
                } else {
                    preview.padded_bytes
                };
                if bytes.is_empty() {
                    return Err(CliError::invalid_usage("assembler produced no patch bytes"));
                }
                self.prepare_patch_edit(&target, bytes, "script instruction patch")
            }
        }
    }

    fn prepare_patch_edit(
        &self,
        target: &str,
        bytes: Vec<u8>,
        label: &str,
    ) -> Result<PreparedScriptEdit, CliError> {
        let va = self.resolve_target_va(target)?;
        let file_offset = self.va_to_file_offset(va).ok_or_else(|| {
            CliError::not_found(format!(
                "address {} is not mapped to a file offset in the active binary",
                format_va(va)
            ))
        })?;
        let file_len = fs::metadata(&self.binary_path)
            .map(|meta| meta.len())
            .unwrap_or(u64::MAX);
        let end = (file_offset as u64).saturating_add(bytes.len() as u64);
        if end > file_len {
            return Err(CliError::invalid_usage(
                "patch extends beyond the end of the binary file",
            ));
        }
        Ok(PreparedScriptEdit::Patch {
            va,
            bytes,
            label: label.to_string(),
        })
    }

    fn apply_prepared_edit(
        &mut self,
        edit: PreparedScriptEdit,
        created_patches: &mut Vec<u64>,
        touched_overrides: &mut Vec<u64>,
    ) -> Result<(), CliError> {
        match edit {
            PreparedScriptEdit::RenameSymbol { va, new_name } => {
                self.annotations.user_renames.insert(va, new_name);
                self.sync_engine_overlays();
            }
            PreparedScriptEdit::RenameLocal {
                va,
                variable,
                new_name,
            } => {
                self.annotations
                    .local_renames
                    .insert((va, variable), new_name);
                touched_overrides.push(va);
                let ov = self.annotations.sync_function_override(va);
                self.image
                    .set_function_overrides(va, &ov)
                    .map_err(CliError::from_api_error)?;
            }
            PreparedScriptEdit::SetComment {
                va,
                text,
                placement,
            } => {
                if text.trim().is_empty() {
                    self.annotations.comments.remove(&va);
                    self.annotations.comment_placements.remove(&va);
                } else {
                    self.annotations.comments.insert(va, text);
                    self.annotations.comment_placements.insert(va, placement);
                }
                self.sync_engine_overlays();
            }
            PreparedScriptEdit::SetFunctionSignature { va, signature } => {
                self.annotations.signatures.insert(va, signature);
                self.sync_engine_overlays();
            }
            PreparedScriptEdit::SetLocalType {
                va,
                variable,
                c_type,
            } => {
                self.annotations.local_types.insert((va, variable), c_type);
                touched_overrides.push(va);
                let ov = self.annotations.sync_function_override(va);
                self.image
                    .set_function_overrides(va, &ov)
                    .map_err(CliError::from_api_error)?;
            }
            PreparedScriptEdit::DefineTypes { source_text } => {
                let parsed = parse_c_types(&source_text, self.pointer_width);
                for def in parsed {
                    self.annotations
                        .imported_structs
                        .retain(|existing| existing.name != def.name);
                    self.annotations.imported_structs.push(def);
                }
                if !self.annotations.type_sources.contains(&source_text) {
                    self.annotations.type_sources.push(source_text);
                }
                self.sync_engine_overlays();
            }
            PreparedScriptEdit::ApplyType { va, c_type } => {
                self.annotations
                    .local_types
                    .insert((va, "data".to_string()), c_type);
                touched_overrides.push(va);
                let ov = self.annotations.sync_function_override(va);
                self.image
                    .set_function_overrides(va, &ov)
                    .map_err(CliError::from_api_error)?;
            }
            PreparedScriptEdit::AddBookmark {
                va,
                label,
                location,
            } => {
                self.annotations
                    .bookmarks
                    .retain(|b| !(b.address == va && b.name.eq_ignore_ascii_case(&label)));
                self.annotations.bookmarks.push(SessionBookmark {
                    address: va,
                    func_address: Some(va),
                    name: label,
                    location,
                    view_mode: "disasm".to_string(),
                    presentation: "listing".to_string(),
                    line_idx: None,
                });
                self.sync_engine_overlays();
            }
            PreparedScriptEdit::RemoveBookmark {
                target,
                resolved_va,
            } => {
                let before = self.annotations.bookmarks.len();
                self.annotations.bookmarks.retain(|b| {
                    let matches_label = b.name.eq_ignore_ascii_case(&target);
                    let matches_addr = resolved_va.is_some_and(|va| b.address == va);
                    !(matches_label || matches_addr)
                });
                if self.annotations.bookmarks.len() == before {
                    return Err(CliError::not_found(format!(
                        "no bookmark matching '{target}'"
                    )));
                }
                self.sync_engine_overlays();
            }
            PreparedScriptEdit::Patch { va, bytes, label } => {
                let id = self.apply_patch_bytes(va, &bytes, &label)?;
                created_patches.push(id);
            }
        }
        self.mark_dirty();
        Ok(())
    }

    fn apply_transaction(
        &mut self,
        label: Option<String>,
        edits: Vec<ScriptEdit>,
    ) -> Result<Value, CliError> {
        self.require_writable("apply script transaction")?;
        if edits.is_empty() {
            return Err(CliError::invalid_usage(
                "a script transaction must contain at least one edit",
            ));
        }
        if edits.len() > 4096 {
            return Err(CliError::invalid_usage(format!(
                "script transaction contains {} edits; maximum is 4096",
                edits.len()
            )));
        }
        let label = label
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| {
                validate_script_text(value, "transaction label cannot contain NUL bytes")
                    .map(ToString::to_string)
            })
            .transpose()?;
        let edit_total = edits.len();
        let mut prepared = Vec::with_capacity(edit_total);
        for edit in edits {
            prepared.push(self.prepare_script_edit(edit)?);
        }

        let annotations_before = self.annotations.clone();
        let dirty_before = self.dirty;
        let edit_count_before = self.edit_count;
        let mut created_patches = Vec::new();
        let mut touched_overrides = Vec::new();
        let mut failure = None;
        for edit in prepared {
            if let Err(err) =
                self.apply_prepared_edit(edit, &mut created_patches, &mut touched_overrides)
            {
                failure = Some(err);
                break;
            }
        }
        if let Some(err) = failure {
            for id in created_patches.into_iter().rev() {
                let _ = self.image.revert_patch(id);
            }
            self.annotations = annotations_before;
            self.dirty = dirty_before;
            self.edit_count = edit_count_before;
            self.patched_bytes_cache = None;
            for va in touched_overrides {
                if !self.annotations.function_overrides.contains_key(&va) {
                    let empty = gdk_api::FunctionDecompileOverrides::default();
                    let _ = self.image.set_function_overrides(va, &empty);
                }
            }
            self.sync_engine_overlays();
            return Err(err);
        }

        Ok(json!({
            "session_id": self.session_id,
            "action": "transaction",
            "applied": true,
            "label": label,
            "edits": edit_total,
            "dirty": self.dirty,
            "edit_count": self.edit_count,
        }))
    }

    fn resolve_target_va(&self, target: &str) -> Result<u64, CliError> {
        resolve_target_va_in_image(&self.image, &self.annotations, target)
    }

    fn resolve_target_list(
        &self,
        target: &str,
        limit: usize,
    ) -> Result<Vec<(u64, Option<String>)>, CliError> {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return Err(CliError::invalid_usage(
                "target address or symbol cannot be empty",
            ));
        }
        if trimmed.eq_ignore_ascii_case("all") {
            let slab = self
                .image
                .functions_slab()
                .map_err(CliError::from_api_error)?;
            let cap = if limit == 0 { usize::MAX } else { limit };
            let items: Vec<(u64, Option<String>)> = slab
                .iter()
                .filter(|f| !f.is_import() && !f.is_thunk() && f.size > 0)
                .take(cap)
                .map(|f| {
                    let name = self
                        .annotations
                        .user_renames
                        .get(&f.address)
                        .cloned()
                        .unwrap_or_else(|| f.name.to_string());
                    (f.address, Some(name))
                })
                .collect();
            if items.is_empty() {
                return Err(CliError::not_found(
                    "no non-thunk functions found in binary",
                ));
            }
            return Ok(items);
        }

        if trimmed.contains(',') {
            let mut out = Vec::new();
            for part in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let va = self.resolve_target_va(part)?;
                out.push((va, self.annotations.user_renames.get(&va).cloned()));
            }
            if out.is_empty() {
                return Err(CliError::invalid_usage(
                    "target address or symbol cannot be empty",
                ));
            }
            return Ok(out);
        }

        let va = self.resolve_target_va(trimmed)?;
        Ok(vec![(va, self.annotations.user_renames.get(&va).cloned())])
    }

    fn effective_name_for_va(&self, va: u64) -> String {
        if let Some(name) = self.annotations.user_renames.get(&va) {
            return name.clone();
        }
        if let Ok(slab) = self.image.functions_slab() {
            for f in slab.iter() {
                if f.address == va {
                    return f.name.to_string();
                }
            }
        }
        format!("sub_{va:x}")
    }

    fn handle_request(
        &mut self,
        req: WorkerRequest,
        client: Option<&ClientContext>,
    ) -> Result<Value, CliError> {
        self.prune_expired_client_leases();
        self.touch_client_lease(client);
        self.sync_agent_events();
        let intent = request_event_intent(&req);
        let source = client.cloned().unwrap_or_default().normalized_source("cli");
        let actor = client.and_then(ClientContext::normalized_actor);
        let result = self.handle_request_inner(req, client);
        if let Some(intent) = intent {
            match &result {
                Ok(data) => {
                    self.push_event(
                        &source,
                        actor.as_deref(),
                        &intent.kind,
                        intent.target,
                        intent.job_id,
                        Some("completed".to_string()),
                        None,
                        intent.changes,
                        Some(data.clone()),
                    );
                }
                Err(err) => {
                    self.push_event(
                        &source,
                        actor.as_deref(),
                        "request_failed",
                        intent.target,
                        intent.job_id,
                        Some("failed".to_string()),
                        None,
                        intent.changes,
                        Some(json!({
                            "code": err.code,
                            "message": err.message,
                            "exit_code": err.exit_code.code(),
                        })),
                    );
                }
            }
        }
        result
    }

    fn handle_request_inner(
        &mut self,
        req: WorkerRequest,
        client: Option<&ClientContext>,
    ) -> Result<Value, CliError> {
        match req {
            WorkerRequest::Ping => Ok(json!({
                "ok": true,
                "session_id": self.session_id,
                "debug_policy": self.debug_permissions.policy.as_str(),
                "debug_allow_launch": self.debug_permissions.allow_launch,
                "debug_allow_attach": self.debug_permissions.allow_attach,
            })),
            WorkerRequest::Snapshot => to_json_value(&self.build_snapshot()),
            WorkerRequest::Events { after_seq, limit } => {
                to_json_value(&self.events_payload(after_seq, limit))
            }
            WorkerRequest::Attach {
                client_id,
                source,
                actor,
            } => {
                if !self.attachable {
                    return Err(CliError::invalid_usage(format!(
                        "session '{}' has attach disabled",
                        self.session_id
                    ))
                    .with_code("attach_disabled")
                    .with_remediation(
                        "Enable the session bridge / attach permission in the owning client, or create a new session.",
                    ));
                }
                let fallback = client.cloned().unwrap_or_default();
                let client_id = client_id
                    .or_else(|| fallback.id.clone())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("client-{}", uuid::Uuid::new_v4().simple()));
                if client_id.len() > 128 || client_id.chars().any(|c| c.is_control() || c == '\0') {
                    return Err(CliError::invalid_usage(
                        "client_id must be <= 128 characters and cannot contain control or NUL characters",
                    ));
                }
                let source = source
                    .unwrap_or_else(|| fallback.normalized_source("cli"))
                    .trim()
                    .to_ascii_lowercase();
                let actor = actor.or(fallback.normalized_actor());
                let now = now_unix_secs();
                if let Some(existing) = self
                    .attached_clients
                    .iter_mut()
                    .find(|item| item.client_id == client_id)
                {
                    existing.source = source.clone();
                    existing.actor = actor.clone();
                    existing.last_seen_at = now;
                } else {
                    self.attached_clients.push(ClientAttachment {
                        client_id: client_id.clone(),
                        source: source.clone(),
                        actor: actor.clone(),
                        attached_at: now,
                        last_seen_at: now,
                    });
                }
                self.push_event(
                    &source,
                    actor.as_deref(),
                    "attached",
                    Some(client_id.clone()),
                    None,
                    Some("attached".to_string()),
                    Some(self.permissions()),
                    json!({ "client_id": client_id }),
                    None,
                );
                to_json_value(&self.build_snapshot())
            }
            WorkerRequest::Detach { client_id } => {
                let fallback = client.cloned().unwrap_or_default();
                let client_id = client_id
                    .or_else(|| fallback.id.clone())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        CliError::invalid_usage("detach requires a client_id or client context id")
                    })?;
                let removed = self
                    .attached_clients
                    .iter()
                    .find(|item| item.client_id == client_id)
                    .cloned();
                self.attached_clients
                    .retain(|item| item.client_id != client_id);
                let source = removed
                    .as_ref()
                    .map(|a| a.source.clone())
                    .unwrap_or_else(|| fallback.normalized_source("cli"));
                let actor = removed
                    .as_ref()
                    .and_then(|a| a.actor.clone())
                    .or_else(|| fallback.normalized_actor());
                self.push_event(
                    &source,
                    actor.as_deref(),
                    "detached",
                    Some(client_id.clone()),
                    None,
                    Some("detached".to_string()),
                    Some(self.permissions()),
                    json!({ "client_id": client_id, "was_attached": removed.is_some() }),
                    None,
                );
                Ok(json!({
                    "session_id": self.session_id,
                    "client_id": client_id,
                    "detached": true,
                    "was_attached": removed.is_some(),
                }))
            }
            WorkerRequest::JobList => to_json_value(&SessionJobsPayload {
                session_id: self.session_id.clone(),
                jobs: self.jobs.clone(),
                agent_jobs: self.agent_jobs(),
            }),
            WorkerRequest::JobSubmit { kind, args } => self.submit_job(&kind, args, client),
            WorkerRequest::JobStop { job_id } => self.stop_job_legacy(&job_id, client),
            WorkerRequest::JobPause { command } => self.pause_job(command, client),
            WorkerRequest::JobResume { command } => self.resume_job(command, client),
            WorkerRequest::JobStopRun { command } => self.stop_job(command, client),
            WorkerRequest::JobStatus { query } => self.job_status(&query),
            WorkerRequest::SetPermissions { permissions } => {
                let before = self.permissions();
                let policy = gdk_install::DebugAccessPolicy::parse_str(&permissions.debug_policy)
                    .ok_or_else(|| {
                    CliError::invalid_usage(format!(
                        "invalid debug policy '{}'",
                        permissions.debug_policy
                    ))
                })?;
                self.read_only = permissions.read_only;
                self.attachable = permissions.attachable;
                self.debug_permissions = DebugPermissions {
                    policy,
                    allow_launch: permissions.debug_allow_launch,
                    allow_attach: permissions.debug_allow_attach,
                };
                self.permissions_revision = self.permissions_revision.saturating_add(1);
                let after = self.permissions();
                let source = client.cloned().unwrap_or_default().normalized_source("cli");
                let actor = client.and_then(ClientContext::normalized_actor);
                self.push_event(
                    &source,
                    actor.as_deref(),
                    "permissions",
                    Some(self.session_id.clone()),
                    None,
                    Some("updated".to_string()),
                    Some(after.clone()),
                    json!({ "before": before, "after": after }),
                    None,
                );
                to_json_value(&self.build_snapshot())
            }
            WorkerRequest::Agent { request } => {
                let value = self.handle_agent_request(request, client)?;
                self.sync_agent_events();
                Ok(value)
            }
            WorkerRequest::Info => {
                let payload =
                    build_info_payload(&self.binary_path, &self.engine_version, &self.image)?;
                to_json_value(&payload)
            }
            WorkerRequest::Sections => {
                let payload = build_sections_payload(&self.binary_path, &self.image)?;
                to_json_value(&payload)
            }
            WorkerRequest::Functions {
                filter,
                offset,
                limit,
            } => {
                let payload = build_functions_payload(
                    &self.binary_path,
                    &self.image,
                    Some(&self.annotations.user_renames),
                    filter.as_deref(),
                    offset,
                    limit,
                )?;
                to_json_value(&payload)
            }
            WorkerRequest::Symbols {
                kind,
                filter,
                limit,
            } => {
                let kind_enum = match kind.to_ascii_lowercase().as_str() {
                    "import" => SymbolKindFilter::Import,
                    "export" => SymbolKindFilter::Export,
                    _ => SymbolKindFilter::All,
                };
                let payload = build_symbols_payload(
                    &self.binary_path,
                    &self.image,
                    kind_enum,
                    filter.as_deref(),
                    limit,
                )?;
                to_json_value(&payload)
            }
            WorkerRequest::Strings {
                filter,
                min_len,
                limit,
            } => {
                let payload = build_strings_payload(
                    &self.binary_path,
                    &self.image,
                    filter.as_deref(),
                    min_len,
                    limit,
                )?;
                to_json_value(&payload)
            }
            WorkerRequest::Disasm { target, count } => {
                let va = self.resolve_target_va(&target)?;
                let payload = build_disasm_payload(
                    &self.binary_path,
                    &self.engine_version,
                    &self.image,
                    va,
                    count,
                )?;
                to_json_value(&payload)
            }
            WorkerRequest::Decompile {
                command_id: _,
                target,
                tiers,
                beautify,
                raw,
                limit,
            } => {
                let parsed_tiers: Vec<DecompileTier> =
                    tiers.iter().filter_map(|s| parse_tier_str(s)).collect();
                let targets = self.resolve_target_list(&target, limit)?;
                let payload = build_decompile_payload(
                    &self.binary_path,
                    &self.engine_version,
                    &self.image,
                    &targets,
                    &parsed_tiers,
                    beautify,
                    raw,
                )?;
                to_json_value(&payload)
            }
            WorkerRequest::Xrefs {
                target,
                direction,
                limit,
            } => {
                let va = self.resolve_target_va(&target)?;
                let dir = match direction.to_ascii_lowercase().as_str() {
                    "to" => XrefDirFilter::To,
                    "from" => XrefDirFilter::From,
                    _ => XrefDirFilter::Both,
                };
                let payload = build_xrefs_payload(&self.binary_path, &self.image, va, dir, limit)?;
                to_json_value(&payload)
            }
            WorkerRequest::Search {
                pattern,
                mask,
                format,
                section,
                module,
                start,
                end,
                whole_binary,
                max_hits,
            } => {
                let format = SearchFormat::from_key(&format).ok_or_else(|| {
                    CliError::invalid_usage(format!(
                        "unknown byte pattern format `{format}` (expected auto, ida, or code)"
                    ))
                })?;
                let req = SearchRequest {
                    pattern,
                    mask,
                    format,
                    section,
                    module,
                    start,
                    end,
                    whole_binary,
                    max_hits,
                };
                let payload = build_search_payload(&self.binary_path, &self.image, &req)?;
                to_json_value(&payload)
            }
            WorkerRequest::Rename {
                target,
                new_name,
                local_var,
            } => {
                self.require_writable("rename symbol")?;
                let clean_name = new_name.trim();
                if clean_name.is_empty() || clean_name.contains('\0') {
                    return Err(CliError::invalid_usage(
                        "new name cannot be empty or contain NUL bytes",
                    ));
                }
                let va = self.resolve_target_va(&target)?;
                let detail = if let Some(var) = local_var
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    self.annotations
                        .local_renames
                        .insert((va, var.to_string()), clean_name.to_string());
                    let ov = self.annotations.sync_function_override(va);
                    let _ = self.image.set_function_overrides(va, &ov);
                    format!("renamed local '{var}' -> '{clean_name}'")
                } else {
                    self.annotations
                        .user_renames
                        .insert(va, clean_name.to_string());
                    self.sync_engine_overlays();
                    format!("renamed symbol at {} -> '{clean_name}'", format_va(va))
                };
                self.dirty = true;
                self.edit_count += 1;
                to_json_value(&EditResultPayload {
                    session_id: self.session_id.clone(),
                    action: "rename".to_string(),
                    address: format_va(va),
                    value: clean_name.to_string(),
                    detail,
                    dirty: self.dirty,
                })
            }
            WorkerRequest::Comment {
                target,
                text,
                placement,
            } => {
                self.require_writable("set comment")?;
                let va = self.resolve_target_va(&target)?;
                let place = match placement.to_ascii_lowercase().as_str() {
                    "inline" => CommentPlacement::Inline,
                    "below" => CommentPlacement::Below,
                    _ => CommentPlacement::Above,
                };
                if text.trim().is_empty() {
                    self.annotations.comments.remove(&va);
                    self.annotations.comment_placements.remove(&va);
                } else {
                    self.annotations.comments.insert(va, text.clone());
                    self.annotations.comment_placements.insert(va, place);
                }
                self.sync_engine_overlays();
                self.dirty = true;
                self.edit_count += 1;
                to_json_value(&EditResultPayload {
                    session_id: self.session_id.clone(),
                    action: "comment".to_string(),
                    address: format_va(va),
                    value: text,
                    detail: format!("set {} comment at {}", place.as_str(), format_va(va)),
                    dirty: self.dirty,
                })
            }
            WorkerRequest::Sig { target, signature } => {
                self.require_writable("set function signature")?;
                let clean_sig = signature.trim();
                if clean_sig.is_empty() || clean_sig.contains('\0') {
                    return Err(CliError::invalid_usage(
                        "signature cannot be empty or contain NUL bytes",
                    ));
                }
                let va = self.resolve_target_va(&target)?;
                self.annotations
                    .signatures
                    .insert(va, clean_sig.to_string());
                self.sync_engine_overlays();
                self.dirty = true;
                self.edit_count += 1;
                to_json_value(&EditResultPayload {
                    session_id: self.session_id.clone(),
                    action: "sig".to_string(),
                    address: format_va(va),
                    value: clean_sig.to_string(),
                    detail: format!("set signature at {}", format_va(va)),
                    dirty: self.dirty,
                })
            }
            WorkerRequest::SetType {
                target,
                var,
                c_type,
            } => {
                self.require_writable("set variable type")?;
                let clean_var = var.trim();
                let clean_ty = c_type.trim();
                if clean_var.is_empty()
                    || clean_ty.is_empty()
                    || clean_var.contains('\0')
                    || clean_ty.contains('\0')
                {
                    return Err(CliError::invalid_usage(
                        "variable name and type cannot be empty or contain NUL bytes",
                    ));
                }
                let va = self.resolve_target_va(&target)?;
                self.annotations
                    .local_types
                    .insert((va, clean_var.to_string()), clean_ty.to_string());
                let ov = self.annotations.sync_function_override(va);
                let _ = self.image.set_function_overrides(va, &ov);
                self.dirty = true;
                self.edit_count += 1;
                to_json_value(&EditResultPayload {
                    session_id: self.session_id.clone(),
                    action: "type".to_string(),
                    address: format_va(va),
                    value: format!("{clean_var}: {clean_ty}"),
                    detail: format!(
                        "set type of '{clean_var}' to '{clean_ty}' in {}",
                        format_va(va)
                    ),
                    dirty: self.dirty,
                })
            }
            WorkerRequest::BookmarkAdd { target, label } => {
                self.require_writable("add bookmark")?;
                let clean_label = label.trim();
                if clean_label.is_empty() {
                    return Err(CliError::invalid_usage("bookmark label cannot be empty"));
                }
                let va = self.resolve_target_va(&target)?;
                let location = self.effective_name_for_va(va);
                self.annotations
                    .bookmarks
                    .retain(|b| !(b.address == va && b.name.eq_ignore_ascii_case(clean_label)));
                self.annotations.bookmarks.push(SessionBookmark {
                    address: va,
                    func_address: Some(va),
                    name: clean_label.to_string(),
                    location,
                    view_mode: "disasm".to_string(),
                    presentation: "listing".to_string(),
                    line_idx: None,
                });
                self.sync_engine_overlays();
                self.dirty = true;
                self.edit_count += 1;
                let payload = BookmarksPayload {
                    session_id: self.session_id.clone(),
                    bookmarks: self
                        .annotations
                        .bookmarks
                        .iter()
                        .map(|b| BookmarkItem {
                            address: format_va(b.address),
                            label: b.name.clone(),
                            location: b.location.clone(),
                        })
                        .collect(),
                    dirty: self.dirty,
                };
                to_json_value(&payload)
            }
            WorkerRequest::BookmarkList => {
                let payload = BookmarksPayload {
                    session_id: self.session_id.clone(),
                    bookmarks: self
                        .annotations
                        .bookmarks
                        .iter()
                        .map(|b| BookmarkItem {
                            address: format_va(b.address),
                            label: b.name.clone(),
                            location: b.location.clone(),
                        })
                        .collect(),
                    dirty: self.dirty,
                };
                to_json_value(&payload)
            }
            WorkerRequest::BookmarkRemove { target } => {
                self.require_writable("remove bookmark")?;
                let trimmed = target.trim();
                let addr_match =
                    parse_address_literal(trimmed).or_else(|| self.resolve_target_va(trimmed).ok());
                let before = self.annotations.bookmarks.len();
                self.annotations.bookmarks.retain(|b| {
                    let matches_label = b.name.eq_ignore_ascii_case(trimmed);
                    let matches_addr = addr_match.is_some_and(|va| b.address == va);
                    !(matches_label || matches_addr)
                });
                let removed = before.saturating_sub(self.annotations.bookmarks.len());
                if removed == 0 {
                    return Err(CliError::not_found(format!(
                        "no bookmark matching '{trimmed}'"
                    )));
                }
                self.sync_engine_overlays();
                self.dirty = true;
                self.edit_count += 1;
                let payload = BookmarksPayload {
                    session_id: self.session_id.clone(),
                    bookmarks: self
                        .annotations
                        .bookmarks
                        .iter()
                        .map(|b| BookmarkItem {
                            address: format_va(b.address),
                            label: b.name.clone(),
                            location: b.location.clone(),
                        })
                        .collect(),
                    dirty: self.dirty,
                };
                to_json_value(&payload)
            }
            WorkerRequest::ImportTypes { source, is_file } => {
                self.require_writable("import types")?;
                let text = if is_file {
                    fs::read_to_string(&source).map_err(|e| {
                        CliError::not_found(format!("failed to read header file '{source}': {e}"))
                    })?
                } else {
                    source.clone()
                };
                if text.trim().is_empty() {
                    return Err(CliError::invalid_usage("type definition source is empty"));
                }
                let parsed = parse_c_types(&text, self.pointer_width);
                let struct_names: Vec<String> = parsed.iter().map(|s| s.name.clone()).collect();
                for def in parsed {
                    self.annotations
                        .imported_structs
                        .retain(|existing| existing.name != def.name);
                    self.annotations.imported_structs.push(def);
                }
                if !self.annotations.type_sources.contains(&text) {
                    self.annotations.type_sources.push(text);
                }
                self.sync_engine_overlays();
                self.dirty = true;
                self.edit_count += 1;
                let payload = ImportTypesPayload {
                    session_id: self.session_id.clone(),
                    imported_structs: struct_names.len(),
                    struct_names,
                    total_type_sources: self.annotations.type_sources.len(),
                    dirty: self.dirty,
                };
                to_json_value(&payload)
            }
            WorkerRequest::ReadBytes { target, length } => self.read_va_bytes(&target, length),
            WorkerRequest::Types => Ok(self.types_payload()),
            WorkerRequest::PatchBytes { target, hex_bytes } => {
                self.require_writable("patch bytes")?;
                let bytes = parse_hex_bytes(&hex_bytes)?;
                let va = self.resolve_target_va(&target)?;
                let patch_id = self.apply_patch_bytes(va, &bytes, "cli patch")?;
                self.mark_dirty();
                Ok(json!({
                    "session_id": self.session_id,
                    "action": "patch_bytes",
                    "address": format_va(va),
                    "bytes": bytes.len(),
                    "patch_id": patch_id,
                    "dirty": self.dirty,
                    "edit_count": self.edit_count,
                }))
            }
            WorkerRequest::Transaction { label, edits } => self.apply_transaction(label, edits),
            WorkerRequest::ListTools => {
                let mut tools = Vec::new();
                if let Some(mcp) = &self.mcp_server
                    && let Ok(specs) = mcp.tools()
                {
                    for spec in specs {
                        let cli = self
                            .tool_cli_overrides
                            .get(&(spec.source.clone(), spec.name.clone()))
                            .cloned();
                        tools.push(ToolDescriptorPayload {
                            name: spec.name,
                            description: spec.description,
                            category: spec.category_id,
                            source: spec.source,
                            is_write: spec.is_write,
                            input_schema: spec.input_schema,
                            cli,
                        });
                    }
                }
                let payload = ToolsListPayload {
                    session_id: self.session_id.clone(),
                    tools,
                    plugins: self.loaded_plugins.clone(),
                };
                to_json_value(&payload)
            }
            WorkerRequest::CallTool { tool, args } => {
                let trimmed = tool.trim();
                if tool_may_use_network(trimmed) {
                    require_worker_network("web_requests")?;
                }
                if trimmed.is_empty() {
                    return Err(CliError::invalid_usage("tool name cannot be empty"));
                }
                let args = match args {
                    Value::Null => json!({}),
                    v @ Value::Object(_) => v,
                    _ => {
                        return Err(CliError::invalid_usage(
                            "tool arguments must be a JSON object",
                        ));
                    }
                };

                // Support both `tool_name` and `plugin_id:tool_name` addressing.
                let (plugin_hint, tool_name) = match trimmed.split_once(':') {
                    Some((p, t)) if !p.trim().is_empty() && !t.trim().is_empty() => {
                        (Some(p.trim()), t.trim())
                    }
                    _ => (None, trimmed),
                };

                let started = Instant::now();
                let (source, is_write, result) = if let Some(plugin_id) = plugin_hint {
                    if let Some(handle) = self
                        .plugins
                        .as_mut()
                        .and_then(|mgr| mgr.get(plugin_id).ok())
                    {
                        let funcs = handle.functions();
                        let matched_fn = funcs.iter().find(|f| f.name == tool_name);
                        if !funcs.is_empty() && matched_fn.is_none() {
                            return Err(CliError::not_found(format!(
                                "tool '{tool_name}' not found on plugin '{plugin_id}'"
                            ))
                            .with_remediation(
                                "Run `gdk p --list --json` to inspect available plugin methods.",
                            ));
                        }
                        let is_w = matched_fn.is_some_and(|f| {
                            f.is_write
                                || f.capabilities.iter().any(|cap| {
                                    matches!(
                                        cap,
                                        Capability::AnalysisWrite | Capability::ProjectWrite
                                    )
                                })
                        });
                        if is_w {
                            self.require_writable(&format!("invoke write tool '{trimmed}'"))?;
                        }
                        let plugin_ctx = PluginContext {
                            binary_id: self.binary_sha256.clone(),
                            binary_name: Some(self.binary_path.display().to_string()),
                            project_id: self
                                .project_path
                                .as_ref()
                                .and_then(|p| p.file_stem())
                                .and_then(|s| s.to_str())
                                .map(ToString::to_string),
                            project_path: self
                                .project_path
                                .as_ref()
                                .map(|p| p.display().to_string()),
                            data_directory: Some(self.data_directory.display().to_string()),
                        };
                        let res = handle
                            .call_with_context(&plugin_ctx, tool_name, args)
                            .map_err(CliError::from_api_error)?;
                        (plugin_id.to_string(), is_w, res)
                    } else if let Some(mcp) = &self.mcp_server {
                        let specs = mcp.tools().map_err(CliError::from_api_error)?;
                        let Some(spec) = specs.into_iter().find(|s| {
                            s.name == tool_name && s.source.eq_ignore_ascii_case(plugin_id)
                        }) else {
                            return Err(CliError::not_found(format!(
                                "plugin tool '{trimmed}' is not loaded in this session"
                            ))
                            .with_remediation(
                                "Run `gdk p --list --json` or `gdk plugins list --json` to verify active plugins.",
                            ));
                        };
                        if spec.is_write {
                            self.require_writable(&format!("invoke write tool '{trimmed}'"))?;
                        }
                        let res = mcp
                            .call_tool(&spec.name, args)
                            .map_err(CliError::from_api_error)?;
                        (spec.source, spec.is_write, res)
                    } else {
                        return Err(CliError::runtime_failure(
                            "plugin manager is unavailable in this worker",
                        ));
                    }
                } else if let Some(mcp) = &self.mcp_server {
                    let specs = mcp.tools().map_err(CliError::from_api_error)?;
                    let Some(spec) = specs.into_iter().find(|s| s.name == tool_name) else {
                        return Err(CliError::not_found(format!(
                            "tool '{tool_name}' not found in session '{}'",
                            self.session_id
                        ))
                        .with_remediation(
                            "Run `gdk call --list --json` to inspect available core and plugin tools.",
                        ));
                    };
                    if spec.is_write {
                        self.require_writable(&format!("invoke write tool '{tool_name}'"))?;
                    }
                    let res = mcp
                        .call_tool(tool_name, args)
                        .map_err(CliError::from_api_error)?;
                    (spec.source, spec.is_write, res)
                } else {
                    return Err(CliError::runtime_failure(
                        "tool dispatch is unavailable in this engine build",
                    ));
                };

                if is_write {
                    self.dirty = true;
                    self.edit_count += 1;
                }
                let payload = CallToolPayload {
                    session_id: self.session_id.clone(),
                    tool: tool_name.to_string(),
                    source,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    result,
                };
                to_json_value(&payload)
            }
            WorkerRequest::Save { out, force } => {
                let target_path = match out.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(raw) => {
                        let p = PathBuf::from(raw);
                        let p = if p.is_dir() {
                            p.join("project.gdkp")
                        } else if p.extension().is_none() {
                            p.with_extension("gdkp")
                        } else {
                            p
                        };
                        normalize_project_path(&p)
                    }
                    None => {
                        if self.read_only {
                            return Err(CliError::invalid_usage(format!(
                                "session '{}' is read-only; pass `--out <path.gdkp>` to save a copy",
                                self.session_id
                            )));
                        }
                        self.project_path.clone().ok_or_else(|| {
                            CliError::invalid_usage(
                                "standalone binary session has no project file yet",
                            )
                            .with_remediation(
                                "Pass `--out <path.gdkp>` to save this session as a GDK project.",
                            )
                        })?
                    }
                };

                let is_same_project = self
                    .project_path
                    .as_deref()
                    .is_some_and(|existing| paths_equivalent(existing, &target_path));

                if self.read_only && is_same_project {
                    return Err(CliError::invalid_usage(format!(
                        "cannot overwrite '{}' from a read-only session",
                        target_path.display()
                    ))
                    .with_remediation("Pass a different `--out <path.gdkp>` path."));
                }

                // Always acquire the target `.gdkp.lock` when saving to a path we don't
                // already hold the lock for — including read-only `--out` exports — so two
                // sessions can never concurrently write or clobber the same `.gdkp` file.
                let new_lock = if !is_same_project || self.project_lock.is_none() {
                    Some(ProjectLock::acquire(&target_path, &self.session_id)?)
                } else {
                    None
                };

                // Detect external modifications on disk (e.g., another tool or GDK Desktop
                // saved to this `.gdkp` since we opened/last saved it) unless `--force` is passed.
                if !force {
                    let current_sha = file_sha256_if_exists(&target_path)?;
                    if is_same_project {
                        if let (Some(expected), Some(actual)) =
                            (self.project_disk_sha256.as_deref(), current_sha.as_deref())
                            && expected != actual
                        {
                            return Err(CliError::invalid_usage(format!(
                                "project '{}' was modified on disk by another process since it was opened",
                                target_path.display()
                            ))
                            .with_remediation(
                                "Save to a separate copy with `--out <copy.gdkp>`, or re-run with `--force` to overwrite.",
                            ));
                        }
                    } else if current_sha.is_some() {
                        return Err(CliError::invalid_usage(format!(
                            "target project '{}' already exists on disk",
                            target_path.display()
                        ))
                        .with_remediation(
                            "Choose a new `--out <path.gdkp>` path, or pass `--force` to overwrite the existing project.",
                        ));
                    }
                }

                let saved = save_gdkp_project(
                    &target_path,
                    &self.binary_path,
                    &self.annotations,
                    if is_same_project {
                        self.project_doc.as_ref()
                    } else {
                        None
                    },
                )?;

                if !self.read_only {
                    if let Some(lock) = new_lock {
                        self.project_lock = Some(lock);
                    }
                    self.project_path = Some(target_path.clone());
                    self.project_doc = Some(saved.doc);
                    self.project_disk_sha256 = Some(saved.disk_sha256);
                    self.dirty = false;
                }
                // If `self.read_only`, `new_lock` drops automatically here, releasing the
                // transient export lock while keeping the session read-only.

                let payload = SessionSavePayload {
                    session_id: self.session_id.clone(),
                    project_path: target_path.display().to_string(),
                    binary: self.binary_path.display().to_string(),
                    dirty: self.dirty,
                    saved_renames: self.annotations.user_renames.len(),
                    saved_comments: self.annotations.comments.len(),
                    saved_signatures: self.annotations.signatures.len(),
                    saved_local_edits: self.annotations.local_renames.len()
                        + self.annotations.local_types.len(),
                    saved_bookmarks: self.annotations.bookmarks.len(),
                    saved_type_sources: self.annotations.type_sources.len(),
                };
                to_json_value(&payload)
            }
            WorkerRequest::Debug { request } => {
                authorize_worker_debug_request(
                    &self.session_id,
                    self.read_only,
                    self.debug_permissions,
                    &request,
                )?;
                let session_id = self.session_id.clone();
                let image = &self.image;
                let annotations = &self.annotations;
                self.debugger.handle_request_with_context(
                    request,
                    &session_id,
                    |sym| resolve_target_va_in_image(image, annotations, sym),
                    |static_va| resolve_static_symbol_name(image, annotations, static_va),
                )
            }
            WorkerRequest::Shutdown => Ok(json!({ "shutdown": true })),
        }
    }
}

struct RequestEventIntent {
    kind: String,
    target: Option<String>,
    job_id: Option<String>,
    changes: Value,
}

/// Captures attribution-safe, non-replayable requests that mutate session state.
/// Read-only queries are intentionally excluded from the event log.
fn request_event_intent(request: &WorkerRequest) -> Option<RequestEventIntent> {
    let (kind, target, changes) = match request {
        WorkerRequest::Rename {
            target,
            new_name,
            local_var,
        } => (
            "edit",
            Some(target.clone()),
            json!({ "action": "rename", "new_name": new_name, "local_var": local_var }),
        ),
        WorkerRequest::Comment {
            target,
            text,
            placement,
        } => (
            "edit",
            Some(target.clone()),
            json!({ "action": "comment", "text": text, "placement": placement }),
        ),
        WorkerRequest::Sig { target, signature } => (
            "edit",
            Some(target.clone()),
            json!({ "action": "sig", "signature": signature }),
        ),
        WorkerRequest::SetType {
            target,
            var,
            c_type,
        } => (
            "edit",
            Some(target.clone()),
            json!({ "action": "type", "var": var, "c_type": c_type }),
        ),
        WorkerRequest::BookmarkAdd { target, label } => (
            "edit",
            Some(target.clone()),
            json!({ "action": "bookmark_add", "label": label }),
        ),
        WorkerRequest::BookmarkRemove { target } => (
            "edit",
            Some(target.clone()),
            json!({ "action": "bookmark_remove" }),
        ),
        WorkerRequest::ImportTypes { source, is_file } => (
            "edit",
            None,
            json!({ "action": "import_types", "is_file": is_file, "source_len": source.len() }),
        ),
        WorkerRequest::PatchBytes { target, hex_bytes } => (
            "edit",
            Some(target.clone()),
            json!({ "action": "patch_bytes", "hex_len": hex_bytes.len() }),
        ),
        WorkerRequest::Transaction { label, edits } => (
            "edit",
            label.clone(),
            json!({
                "action": "transaction",
                "label": label,
                "edits": edits.iter().map(ScriptEdit::op_name).collect::<Vec<_>>(),
            }),
        ),
        WorkerRequest::CallTool { tool, args } => (
            "tool",
            Some(tool.clone()),
            json!({ "action": "call_tool", "args": args }),
        ),
        WorkerRequest::Save { out, force } => (
            "saved",
            out.clone(),
            json!({ "action": "save", "out": out, "force": force }),
        ),
        WorkerRequest::Debug { request } if request.is_mutating() => (
            "debug",
            None,
            serde_json::to_value(request).unwrap_or(Value::Null),
        ),
        _ => return None,
    };
    Some(RequestEventIntent {
        kind: kind.to_string(),
        target,
        job_id: None,
        changes,
    })
}

fn validate_script_text<'a>(raw: &'a str, message: &str) -> Result<&'a str, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || raw.contains('\0') {
        return Err(CliError::invalid_usage(message));
    }
    Ok(trimmed)
}

fn parse_edit_decision(value: Value) -> Result<ProposedEditDecision, CliError> {
    match value {
        Value::String(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "approve" | "approved" => Ok(ProposedEditDecision::Approve),
            "reject" | "rejected" => Ok(ProposedEditDecision::Reject {
                reason: String::new(),
            }),
            other => Err(CliError::invalid_usage(format!(
                "unsupported edit decision '{other}' (expected `approve` or `reject`)"
            ))),
        },
        other => serde_json::from_value(other)
            .map_err(|e| CliError::invalid_usage(format!("invalid edit decision: {e}"))),
    }
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn require_worker_network(capability: &str) -> Result<(), CliError> {
    if crate::session::network_policy::capability_enabled(capability) {
        return Ok(());
    }
    Err(
        CliError::invalid_usage(crate::session::network_policy::blocked_message(capability))
            .with_code("network_blocked")
            .with_remediation(
                "Enable networking (and the required capability) in GDK settings. Local analysis, edits, and local IPC remain available.",
            ),
    )
}

/// Conservative classifier for core tools whose names denote outbound work.
/// Arbitrary third-party plugin code is still isolated by process boundaries;
/// known network-facing core tools are blocked before dispatch.
fn tool_may_use_network(tool: &str) -> bool {
    let lower = tool.to_ascii_lowercase();
    [
        "web_",
        "http",
        "fetch_",
        "download",
        "remote_",
        "cloud_",
        "symbol_lookup",
        "warp",
        "license",
        "update",
        "telemetry",
        "model",
        "agent_",
    ]
    .iter()
    .any(|prefix| lower.contains(prefix))
}

/// Spawns detached execution threads for queued jobs. The worker state lock is
/// never held while engine queries run, so attach/detach, snapshots, job stop,
/// and unrelated sessions stay responsive.
fn run_pending_jobs(state: &Arc<Mutex<WorkerState>>) {
    loop {
        let next = state
            .lock()
            .ok()
            .and_then(|mut guard| guard.pending_job_work.pop_front());
        let Some((job_id, work)) = next else {
            break;
        };
        let cancelled = state
            .lock()
            .ok()
            .and_then(|guard| guard.job_control.get(&job_id).cloned())
            .is_some_and(|control| control.is_cancelled());
        if cancelled {
            continue;
        }
        let state_for_job = Arc::clone(state);
        let thread_name = format!("gdk-job-{job_id}");
        let job_id_for_thread = job_id.clone();
        if let Err(err) = thread::Builder::new()
            .name(thread_name)
            .spawn(move || execute_job(state_for_job, job_id_for_thread, work))
        {
            if let Ok(mut guard) = state.lock()
                && let Some(job) = guard.jobs.iter_mut().find(|j| j.id == job_id)
            {
                job.state = "failed".to_string();
                job.phase = "failed".to_string();
                job.error = Some(format!("failed to spawn job thread: {err}"));
                job.updated_at_ms = now_unix_ms();
            }
            break;
        }
    }
}

fn execute_job(state: Arc<Mutex<WorkerState>>, job_id: String, work: JobWork) {
    let control = {
        let Ok(mut guard) = state.lock() else {
            return;
        };
        let Some(control) = guard.job_control.get(&job_id).cloned() else {
            return;
        };
        let is_cancelled = control.is_cancelled();
        if !is_cancelled && let Some(job) = guard.jobs.iter_mut().find(|job| job.id == job_id) {
            job.state = "running".to_string();
            job.phase = "lifting".to_string();
            job.updated_at_ms = now_unix_ms();
        }
        if !is_cancelled {
            let (source, actor, target) = guard
                .jobs
                .iter()
                .find(|job| job.id == job_id)
                .map(|job| {
                    (
                        job.source.clone().unwrap_or_else(|| "worker".to_string()),
                        job.actor.clone(),
                        job.target.clone(),
                    )
                })
                .unwrap_or_else(|| ("worker".to_string(), None, None));
            guard.push_event(
                &source,
                actor.as_deref(),
                "job",
                target,
                Some(job_id.clone()),
                Some("running".to_string()),
                None,
                json!({ "phase": "lifting" }),
                None,
            );
        }
        control
    };

    let outcome = if !checkpoint_cli_job(&state, &job_id, &control) {
        Err("stopped before execution".to_string())
    } else {
        let outcome = match work {
            JobWork::Decompile {
                image,
                binary_path,
                engine_version,
                va,
                tier,
                beautify,
                raw,
            } => build_decompile_payload(
                &binary_path,
                &engine_version,
                image.as_ref(),
                &[(va, None)],
                &[tier],
                beautify,
                raw,
            )
            .and_then(|payload| to_json_value(&payload))
            .map_err(|err| err.message),
        };
        // The engine call is not preemptible. Pause blocks here at the safe
        // boundary; stop discards the computed value before publishing it.
        if checkpoint_cli_job(&state, &job_id, &control) {
            outcome
        } else {
            Err("stopped before publishing".to_string())
        }
    };

    let Ok(mut guard) = state.lock() else {
        return;
    };
    let stopped = control.is_cancelled();
    let (source, actor, target, final_state, result, error) = {
        let Some(job) = guard.jobs.iter_mut().find(|job| job.id == job_id) else {
            return;
        };
        job.updated_at_ms = now_unix_ms();
        job.progress_current = Some(1);
        if stopped || job.state == "stopping" || job.state == "cancelled" {
            job.state = "cancelled".to_string();
            job.phase = "stopped".to_string();
            job.result = None;
            job.error = None;
        } else {
            match outcome {
                Ok(value) => {
                    job.state = "completed".to_string();
                    job.phase = "done".to_string();
                    job.result = Some(value);
                    job.error = None;
                }
                Err(message) => {
                    job.state = "failed".to_string();
                    job.phase = "failed".to_string();
                    job.result = None;
                    job.error = Some(message);
                }
            }
        }
        (
            job.source.clone().unwrap_or_else(|| "worker".to_string()),
            job.actor.clone(),
            job.target.clone(),
            job.state.clone(),
            job.result.clone(),
            job.error.clone(),
        )
    };
    let event_result = result
        .as_ref()
        .filter(|value| value.to_string().len() <= 64 * 1024)
        .cloned()
        .or_else(|| {
            result
                .as_ref()
                .map(|_| json!({ "job_id": job_id, "stored": true }))
        });
    guard.push_event(
        &source,
        actor.as_deref(),
        "job",
        target,
        Some(job_id),
        Some(final_state),
        None,
        json!({ "phase": if error.is_some() { "failed" } else { "done" } }),
        event_result.or_else(|| error.map(|message| json!({ "error": message }))),
    );
}

/// Worker-side safe checkpoint for headless jobs. State is changed only when
/// this execution thread reaches the boundary; stop always wins over pause.
fn checkpoint_cli_job(
    state: &Arc<Mutex<WorkerState>>,
    job_id: &str,
    control: &CliJobControl,
) -> bool {
    loop {
        match control.checkpoint() {
            CliCheckpoint::Continue => return true,
            CliCheckpoint::Stopped => return false,
            CliCheckpoint::Paused => {
                if let Ok(mut guard) = state.lock() {
                    let snapshot = guard
                        .jobs
                        .iter_mut()
                        .find(|job| job.id == job_id)
                        .map(|job| {
                            if job.state != "stopping" && job.state != "cancelled" {
                                job.state = "paused".to_string();
                                job.phase = "paused".to_string();
                                job.updated_at_ms = now_unix_ms();
                            }
                            job.clone()
                        });
                    if let Some(job) = snapshot {
                        guard.push_job_state_event(&job, "paused", None);
                    }
                }
                if !control.wait_while_paused() {
                    return false;
                }
                if let Ok(mut guard) = state.lock() {
                    let snapshot = guard
                        .jobs
                        .iter_mut()
                        .find(|job| job.id == job_id)
                        .map(|job| {
                            if job.state != "stopping" && job.state != "cancelled" {
                                job.state = "running".to_string();
                                job.phase = "lifting".to_string();
                                job.updated_at_ms = now_unix_ms();
                            }
                            job.clone()
                        });
                    if let Some(job) = snapshot {
                        guard.push_job_state_event(&job, "resumed", None);
                    }
                }
            }
        }
    }
}

fn resolve_static_symbol_name(
    image: &Image,
    annotations: &SessionAnnotations,
    static_va: u64,
) -> Option<(String, u64)> {
    if let Some(name) = annotations.user_renames.get(&static_va) {
        return Some((name.clone(), 0));
    }
    let funcs = image.functions_slab().ok()?;
    let mut best: Option<(String, u64)> = None;
    for f in funcs.iter() {
        if static_va >= f.address && f.size > 0 && static_va < f.address.saturating_add(f.size) {
            let offset = static_va - f.address;
            let name = annotations
                .user_renames
                .get(&f.address)
                .cloned()
                .unwrap_or_else(|| f.name.to_string());
            if best.as_ref().is_none_or(|(_, d)| offset < *d) {
                best = Some((name, offset));
            }
        }
    }
    best
}

/// Enforces granular debugger authorization (`off` / `inspect` / `allow` plus
/// independent `allow_launch` and `allow_attach` gates) and read-only mode inside a worker.
pub fn authorize_worker_debug_request(
    session_id: &str,
    read_only: bool,
    perms: DebugPermissions,
    req: &DebugRequest,
) -> Result<(), CliError> {
    if !perms.allows_inspect() {
        return Err(CliError::invalid_usage(format!(
            "debugger access is disabled for session '{session_id}' (`debug_policy = off`)"
        ))
        .with_code("debug_unauthorized")
        .with_remediation(
            "Re-open with `--debug-policy inspect|allow` (or `--allow-debug`), or configure `sessionBridge.debugPolicy`.",
        ));
    }
    if req.is_launch() {
        if read_only {
            return Err(CliError::invalid_usage(format!(
                "cannot launch a debug target: session '{session_id}' is open in read-only mode"
            ))
            .with_code("read_only")
            .with_remediation("Re-open without `--read-only` to launch a debug target."));
        }
        if !perms.allows_launch() {
            return Err(CliError::invalid_usage(format!(
                "launching executables under the debugger is not authorized for session '{session_id}'"
            ))
            .with_code("debug_unauthorized")
            .with_remediation(
                "Re-open with `--debug-policy allow --allow-debug-launch` (or `--allow-debug`), or enable `sessionBridge.debugAllowLaunch`.",
            ));
        }
        return Ok(());
    }
    if req.is_attach() {
        if read_only {
            return Err(CliError::invalid_usage(format!(
                "cannot attach a debugger: session '{session_id}' is open in read-only mode"
            ))
            .with_code("read_only")
            .with_remediation("Re-open without `--read-only` to attach a debugger."));
        }
        if !perms.allows_attach() {
            return Err(CliError::invalid_usage(format!(
                "attaching a debugger is not authorized for session '{session_id}'"
            ))
            .with_code("debug_unauthorized")
            .with_remediation(
                "Re-open with `--debug-policy allow --allow-debug-attach` (or `--allow-debug`), or enable `sessionBridge.debugAllowAttach`.",
            ));
        }
        return Ok(());
    }
    if req.is_mutating() {
        if read_only {
            return Err(CliError::invalid_usage(format!(
                "cannot mutate debugger target: session '{session_id}' is open in read-only mode"
            ))
            .with_code("read_only")
            .with_remediation("Re-open without `--read-only` to control the debugger."));
        }
        if !perms.allows_control() {
            return Err(CliError::invalid_usage(format!(
                "debugger execution control is not authorized for session '{session_id}' (`debug_policy = {}`)",
                perms.policy.as_str()
            ))
            .with_code("debug_unauthorized")
            .with_remediation(
                "Read-only debugger inspection is permitted; re-open with `--debug-policy allow` (or `--allow-debug`) to control execution.",
            ));
        }
    }
    Ok(())
}

fn resolve_target_va_in_image(
    image: &Image,
    annotations: &SessionAnnotations,
    target: &str,
) -> Result<u64, CliError> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(CliError::invalid_usage(
            "target address or symbol cannot be empty",
        ));
    }
    if trimmed.eq_ignore_ascii_case("entry") || trimmed.eq_ignore_ascii_case("entrypoint") {
        let summary = image.summary().map_err(CliError::from_api_error)?;
        return summary
            .entry_point
            .ok_or_else(|| CliError::not_found("binary has no entry point"));
    }
    if let Some(va) = parse_address_literal(trimmed) {
        return Ok(va);
    }

    let mut rename_exact = Vec::new();
    let mut rename_ci = Vec::new();
    for (&va, name) in &annotations.user_renames {
        if name == trimmed {
            rename_exact.push(va);
        } else if name.eq_ignore_ascii_case(trimmed) {
            rename_ci.push(va);
        }
    }
    if rename_exact.len() == 1 {
        return Ok(rename_exact[0]);
    }
    if rename_ci.len() == 1 {
        return Ok(rename_ci[0]);
    }

    let funcs = image.functions_slab().map_err(CliError::from_api_error)?;
    let mut exact = Vec::new();
    let mut ci_exact = Vec::new();
    let mut substr = Vec::new();
    let needle = trimmed.to_ascii_lowercase();
    for f in funcs.iter() {
        let effective_name = annotations
            .user_renames
            .get(&f.address)
            .map(String::as_str)
            .unwrap_or(f.name);
        if effective_name == trimmed {
            exact.push(f.address);
        } else if effective_name.eq_ignore_ascii_case(trimmed) {
            ci_exact.push(f.address);
        } else if effective_name.to_ascii_lowercase().contains(&needle) {
            substr.push((f.address, effective_name.to_string()));
        }
    }

    if exact.len() == 1 {
        return Ok(exact[0]);
    }
    if ci_exact.len() == 1 {
        return Ok(ci_exact[0]);
    }
    if exact.len() > 1 || ci_exact.len() > 1 {
        return Err(CliError::invalid_usage(format!(
            "ambiguous symbol '{trimmed}'; pass an explicit hex VA (e.g. `0x{:x}`)",
            exact.first().or(ci_exact.first()).copied().unwrap_or(0)
        )));
    }
    if substr.len() == 1 {
        return Ok(substr[0].0);
    }
    if substr.len() > 1 {
        let preview: Vec<String> = substr
            .iter()
            .take(5)
            .map(|(va, name)| format!("{name} (0x{va:x})"))
            .collect();
        return Err(CliError::invalid_usage(format!(
            "ambiguous symbol '{trimmed}' matched {} functions (e.g. {})",
            substr.len(),
            preview.join(", ")
        )));
    }

    Err(CliError::not_found(format!(
        "symbol or address '{trimmed}' not found"
    )))
}

fn parse_tier_str(raw: &str) -> Option<DecompileTier> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "c" => Some(DecompileTier::C),
        "cpp" | "c++" => Some(DecompileTier::Cpp),
        "rust" | "rs" => Some(DecompileTier::Rust),
        "hlil" => Some(DecompileTier::Hlil),
        "hlil-ssa" | "hlil_ssa" => Some(DecompileTier::HlilSsa),
        "mlil" => Some(DecompileTier::Mlil),
        "mlil-ssa" | "mlil_ssa" => Some(DecompileTier::MlilSsa),
        "llil" => Some(DecompileTier::Llil),
        "llil-ssa" | "llil_ssa" => Some(DecompileTier::LlilSsa),
        _ => None,
    }
}

fn to_json_value<T: serde::Serialize>(val: &T) -> Result<Value, CliError> {
    serde_json::to_value(val)
        .map_err(|e| CliError::runtime_failure(format!("failed to serialize worker result: {e}")))
}

fn paths_equivalent(a: &Path, b: &Path) -> bool {
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        return ca == cb;
    }
    #[cfg(windows)]
    {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

fn canonical_identity_path(path: &Path) -> String {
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

type LoadedPluginState = (
    Option<PluginManager>,
    Option<McpServer>,
    Vec<SessionPluginDescriptor>,
    HashMap<(String, String), ToolCliMetadata>,
);

fn parse_manifest_cli_metadata(
    raw: &Value,
) -> Option<(SessionPluginDescriptor, Vec<(String, ToolCliMetadata)>)> {
    let id = raw.get("id")?.as_str()?.trim();
    if id.is_empty() {
        return None;
    }
    let name = raw
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(id)
        .to_string();
    let version = raw
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let description = raw
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let category = raw
        .get("mcpCategory")
        .and_then(|c| c.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let cli = raw
        .get("cli")
        .and_then(|v| serde_json::from_value::<PluginCliMetadata>(v.clone()).ok());

    let mut tool_overrides = Vec::new();
    if let Some(tools) = raw.get("mcpTools").and_then(Value::as_array) {
        for tool in tools {
            if let Some(tname) = tool.get("name").and_then(Value::as_str)
                && let Some(tcli) = tool
                    .get("cli")
                    .and_then(|v| serde_json::from_value::<ToolCliMetadata>(v.clone()).ok())
            {
                tool_overrides.push((tname.to_string(), tcli));
            }
        }
    }

    Some((
        SessionPluginDescriptor {
            id: id.to_string(),
            name,
            version,
            description,
            category,
            cli,
        },
        tool_overrides,
    ))
}

/// Discovers and loads all enabled installed plugins under `<data_dir>/plugins/`
/// into a headless [`PluginManager`], respecting `plugins.disabled` in `settings.json`.
pub(crate) fn load_enabled_plugins(
    ctx: &RuntimeContext,
    engine: &Engine,
) -> (
    PluginManager,
    Vec<SessionPluginDescriptor>,
    HashMap<(String, String), ToolCliMetadata>,
) {
    let settings_path = resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
    let disabled: HashSet<String> = load_settings_map(&settings_path)
        .map(|m| load_disabled_plugins_from_map(&m))
        .unwrap_or_default();

    let plugins_dir = ctx.layout.plugins_dir();
    let mut plugin_mgr = engine
        .plugins()
        .with_search_dirs(vec![plugins_dir.clone()])
        .with_state_dir(ctx.layout.config_dir().join("plugin-state"));

    let mut loaded_plugins = Vec::new();
    let mut tool_cli_overrides = HashMap::new();

    if plugins_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&plugins_dir)
    {
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() || !dir.join("plugin.json").is_file() {
                continue;
            }
            let manifest_val = fs::read_to_string(dir.join("plugin.json"))
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok());
            let manifest_id = manifest_val
                .as_ref()
                .and_then(|v| v.get("id").and_then(Value::as_str).map(ToString::to_string));
            if let Some(id) = manifest_id.as_deref()
                && disabled.iter().any(|d| d.eq_ignore_ascii_case(id))
            {
                continue;
            }
            if plugin_mgr.load_dir(&dir).is_ok()
                && let Some(raw) = manifest_val.as_ref()
                && let Some((desc, overrides)) = parse_manifest_cli_metadata(raw)
            {
                let pid = desc.id.clone();
                loaded_plugins.push(desc);
                for (tname, tcli) in overrides {
                    tool_cli_overrides.insert((pid.clone(), tname), tcli);
                }
            }
        }
    }
    loaded_plugins.sort_by(|a, b| a.id.cmp(&b.id));
    (plugin_mgr, loaded_plugins, tool_cli_overrides)
}

fn init_plugins_and_mcp(
    ctx: &RuntimeContext,
    engine: &Engine,
    image: &Image,
    annotations: &SessionAnnotations,
    project_path: Option<&Path>,
    binary_path: &Path,
) -> LoadedPluginState {
    let (mut plugin_mgr, loaded_plugins, tool_cli_overrides) = load_enabled_plugins(ctx, engine);

    let mcp_server = engine.mcp_server(McpSettings::default()).ok();
    if let Some(mcp) = &mcp_server {
        let _ = mcp.attach_plugins(&mut plugin_mgr);
        let mcp_ann = annotations.to_mcp_annotations(project_path, binary_path);
        let _ = mcp.set_workspace(Some(image), &mcp_ann);
    }

    (
        Some(plugin_mgr),
        mcp_server,
        loaded_plugins,
        tool_cli_overrides,
    )
}

/// Entrypoint for `gdk daemon worker` (hidden internal subcommand spawned by the daemon).
pub fn run_worker(ctx: &RuntimeContext, args: WorkerStartArgs) -> Result<(), CliError> {
    match run_worker_inner(ctx, args) {
        Ok(()) => Ok(()),
        Err(err) => {
            // Always emit a structured handshake error on stdout so the daemon can
            // propagate the exact CliError + exit code back to the user.
            let fail = WorkerReadyHandshake {
                ready: false,
                addr: None,
                token: None,
                pid: std::process::id(),
                summary: None,
                error: Some(RpcError::from_cli_error(&err)),
            };
            if let Ok(line) = serde_json::to_string(&fail) {
                let mut stdout = std::io::stdout().lock();
                let _ = writeln!(stdout, "{line}");
                let _ = stdout.flush();
            }
            Err(err)
        }
    }
}

fn run_worker_inner(ctx: &RuntimeContext, args: WorkerStartArgs) -> Result<(), CliError> {
    crate::session::network_policy::configure_worker_policy(
        crate::session::network_policy::policy_path(ctx),
    );
    crate::session::network_policy::ensure_policy_file(ctx)?;
    let loaded_project = if let Some(gdkp_path) = resolve_gdkp_path(&args.target) {
        Some(load_gdkp_project(&gdkp_path, 8)?)
    } else {
        None
    };

    let (binary_path, project_path, project_doc, project_disk_sha256, mut annotations) =
        match loaded_project {
            Some(lp) => (
                lp.binary_path,
                Some(lp.project_path),
                Some(lp.raw_doc),
                Some(lp.disk_sha256),
                lp.annotations,
            ),
            None => (
                args.target.clone(),
                None,
                None,
                None,
                SessionAnnotations::default(),
            ),
        };

    if !binary_path.is_file() {
        return Err(CliError::not_found(format!(
            "target binary does not exist: {}",
            binary_path.display()
        )));
    }

    // Acquire exclusive project lock unless opened read-only.
    let project_lock = match (&project_path, args.read_only) {
        (Some(proj), false) => Some(ProjectLock::acquire(proj, &args.session_id)?),
        _ => None,
    };

    let (engine, active) = load_active_engine(ctx)?;
    let mut image = engine
        .open(&binary_path)
        .map_err(CliError::from_api_error)?;

    if let Some(pdb_path) = &args.pdb {
        if !pdb_path.is_file() {
            return Err(CliError::not_found(format!(
                "PDB/symbol file does not exist: {}",
                pdb_path.display()
            )));
        }
        if let Ok(mut overrides) = image.binary_overrides() {
            overrides.symbol_path = Some(pdb_path.display().to_string());
            let _ = image.set_binary_overrides(&overrides);
        }
    }

    let opts = options_for_mode(args.mode, args.threads);
    let started = Instant::now();
    image
        .analyze_with_options(opts, |_phase, _done, _total, _unit| {})
        .map_err(CliError::from_api_error)?;
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let summary = image.summary().map_err(CliError::from_api_error)?;
    let pointer_width = if summary.bitness <= 32 { 4 } else { 8 };

    // Re-parse project type_sources with the binary's exact pointer width.
    if !annotations.type_sources.is_empty() {
        annotations.imported_structs.clear();
        for src in &annotations.type_sources {
            annotations
                .imported_structs
                .extend(parse_c_types(src, pointer_width));
        }
    }

    let (plugins, mcp_server, loaded_plugins, tool_cli_overrides) = init_plugins_and_mcp(
        ctx,
        &engine,
        &image,
        &annotations,
        project_path.as_deref(),
        &binary_path,
    );

    let settings_path = resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
    let disabled_plugins: HashSet<String> = load_settings_map(&settings_path)
        .map(|m| load_disabled_plugins_from_map(&m))
        .unwrap_or_default();
    let debugger = HeadlessDebuggerHost::discover(
        &ctx.layout.plugins_dir(),
        &disabled_plugins,
        binary_path.clone(),
        summary.image_base,
    );

    let binary_sha256 = file_sha256_if_exists(&binary_path).ok().flatten();
    let created_at = now_unix_secs();
    let identity = SessionIdentity {
        binary_path: binary_path.display().to_string(),
        binary_identity: canonical_identity_path(&binary_path),
        binary_sha256: binary_sha256.clone().unwrap_or_default(),
        binary_revision: binary_sha256
            .clone()
            .unwrap_or_else(|| format!("stat:{}", binary_path.display())),
        project_identity: project_path.as_deref().map(canonical_identity_path),
        project_path: project_path.as_ref().map(|p| p.display().to_string()),
        project_revision: project_disk_sha256.clone(),
    };
    let agent_runtime = {
        let agent_dir = ctx
            .layout
            .root()
            .join("agents")
            .join("sessions")
            .join(&args.session_id);
        let _ = fs::create_dir_all(&agent_dir);
        engine
            .agent_runtime(AgentRuntimeConfig {
                data_dir: Some(agent_dir.display().to_string()),
                ..Default::default()
            })
            .ok()
    };
    if let (Some(runtime), Some(server)) = (&agent_runtime, &mcp_server) {
        let _ = runtime.attach_mcp_server(server);
    }
    let mut state = WorkerState {
        session_id: args.session_id.clone(),
        identity: identity.clone(),
        binary_path: binary_path.clone(),
        binary_sha256,
        data_directory: ctx.layout.root().to_path_buf(),
        project_path: project_path.clone(),
        project_doc,
        project_disk_sha256,
        project_lock,
        engine_version: active.version.clone(),
        mode: args.mode.as_str().to_string(),
        read_only: args.read_only,
        attachable: true,
        debug_permissions: args.debug_permissions,
        dirty: false,
        edit_count: 0,
        image_base: summary.image_base,
        pointer_width,
        annotations,
        image: Arc::new(image),
        mcp_server,
        plugins,
        loaded_plugins,
        tool_cli_overrides,
        debugger,
        created_at,
        permissions_revision: 0,
        events: VecDeque::new(),
        next_event_seq: 1,
        jobs: Vec::new(),
        job_control: HashMap::new(),
        job_requests: HashMap::new(),
        next_job_id: 1,
        next_run_id: 1,
        pending_job_work: VecDeque::new(),
        attached_clients: Vec::new(),
        agent_runtime,
        agent_event_seq: 0,
        patched_bytes_cache: None,
    };

    // Push any loaded project annotations into the live engine immediately.
    if !state.annotations.user_renames.is_empty()
        || !state.annotations.comments.is_empty()
        || !state.annotations.signatures.is_empty()
        || !state.annotations.imported_structs.is_empty()
        || !state.annotations.function_overrides.is_empty()
        || state.agent_runtime.is_some()
    {
        state.sync_engine_overlays();
    }

    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
        CliError::runtime_failure(format!("failed to bind session worker socket: {e}"))
    })?;
    listener.set_nonblocking(true).map_err(|e| {
        CliError::runtime_failure(format!("failed to configure worker socket: {e}"))
    })?;
    let addr = listener
        .local_addr()
        .map_err(|e| CliError::runtime_failure(format!("failed to inspect worker addr: {e}")))?
        .to_string();
    let token = uuid::Uuid::new_v4().to_string();

    let open_summary = WorkerOpenSummary {
        binary: binary_path.display().to_string(),
        project: project_path.as_ref().map(|p| p.display().to_string()),
        engine_version: active.version,
        engine_source: active.source,
        mode: args.mode.as_str().to_string(),
        architecture: arch_label(summary.architecture),
        bitness: summary.bitness,
        image_base: format_va(summary.image_base),
        entry_point: summary.entry_point.map(format_va),
        section_count: summary.section_count,
        function_count: summary.function_count,
        data_finding_count: summary.data_finding_count,
        elapsed_ms,
        read_only: args.read_only,
        debug_policy: args.debug_permissions.policy.as_str().to_string(),
        debug_allow_launch: args.debug_permissions.allow_launch,
        debug_allow_attach: args.debug_permissions.allow_attach,
        dirty: false,
        edit_count: 0,
        identity,
        attachable: true,
        created_at,
    };

    let ready = WorkerReadyHandshake {
        ready: true,
        addr: Some(addr),
        token: Some(token.clone()),
        pid: std::process::id(),
        summary: Some(open_summary),
        error: None,
    };
    {
        let mut stdout = std::io::stdout().lock();
        let line = serde_json::to_string(&ready).map_err(|e| {
            CliError::runtime_failure(format!("failed to serialize worker ready line: {e}"))
        })?;
        writeln!(stdout, "{line}")
            .and_then(|_| stdout.flush())
            .map_err(|e| CliError::runtime_failure(format!("failed to write ready line: {e}")))?;
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    if let Some(ppid) = args.parent_pid {
        let stop_flag = Arc::clone(&shutdown);
        thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_secs(3));
                if !is_pid_alive(ppid) {
                    stop_flag.store(true, Ordering::SeqCst);
                    break;
                }
            }
        });
    }

    let shared_state = Arc::new(Mutex::new(state));
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let st = Arc::clone(&shared_state);
                let expected_tok = token.clone();
                let stop_flag = Arc::clone(&shutdown);
                thread::spawn(move || {
                    handle_worker_conn(stream, &expected_tok, &st, &stop_flag);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => break,
        }
    }

    // Explicitly drop state so `ProjectLock::drop` cleans up `<project>.gdkp.lock`.
    drop(shared_state);
    Ok(())
}

fn handle_worker_conn(
    mut stream: TcpStream,
    expected_token: &str,
    state: &Arc<Mutex<WorkerState>>,
    shutdown: &Arc<AtomicBool>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_nodelay(true);

    let read_clone = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(read_clone);
    let mut first_frame = true;
    loop {
        let envelope: WorkerRequestEnvelope = match read_json_line(&mut reader) {
            Ok(env) => env,
            Err(err) => {
                if first_frame {
                    let _ = write_json_line(&mut stream, &WorkerResponse::err(err, false, 0, None));
                }
                return;
            }
        };
        first_frame = false;

        if envelope.token != expected_token {
            let _ = write_json_line(
                &mut stream,
                &WorkerResponse::err(
                    CliError::auth_required("invalid worker IPC token"),
                    false,
                    0,
                    None,
                ),
            );
            return;
        }

        let keep_alive = envelope.keep_alive;
        let is_shutdown = matches!(envelope.request, WorkerRequest::Shutdown);
        let resp = match state.lock() {
            Ok(mut guard) => {
                match guard.handle_request(envelope.request, envelope.client.as_ref()) {
                    Ok(data) => WorkerResponse::ok(
                        data,
                        guard.dirty,
                        guard.edit_count,
                        guard.project_path.as_ref().map(|p| p.display().to_string()),
                    )
                    .with_debugger_attached(guard.debugger.is_attached()),
                    Err(err) => WorkerResponse::err(
                        err,
                        guard.dirty,
                        guard.edit_count,
                        guard.project_path.as_ref().map(|p| p.display().to_string()),
                    )
                    .with_debugger_attached(guard.debugger.is_attached()),
                }
            }
            Err(_) => WorkerResponse::err(
                CliError::runtime_failure("worker state lock poisoned"),
                false,
                0,
                None,
            ),
        };

        let wrote = write_json_line(&mut stream, &resp).is_ok();
        if is_shutdown {
            shutdown.store(true, Ordering::SeqCst);
            return;
        }
        run_pending_jobs(state);
        if !keep_alive || !wrote {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_manifest_cli_metadata_extracts_plugin_and_tool_overrides() {
        let raw = json!({
            "id": "example.unity-dissector",
            "name": "Unity Dissector",
            "version": "1.0.0",
            "description": "Inspect Unity binaries",
            "mcpCategory": { "id": "unity", "label": "Unity" },
            "cli": {
                "slug": "unity",
                "aliases": ["il2cpp"],
                "description": "Unity CLI tools"
            },
            "mcpTools": [
                {
                    "name": "unity_il2cpp_dump",
                    "description": "Dump metadata",
                    "cli": {
                        "name": "dump",
                        "positional": ["va"],
                        "examples": ["gdk p unity dump 0x1000 --json"]
                    }
                }
            ]
        });

        let (desc, overrides) = parse_manifest_cli_metadata(&raw).expect("parses metadata");
        assert_eq!(desc.id, "example.unity-dissector");
        assert_eq!(desc.category.as_deref(), Some("unity"));
        assert_eq!(
            desc.cli.as_ref().and_then(|c| c.slug.as_deref()),
            Some("unity")
        );
        assert_eq!(overrides.len(), 1);
        assert_eq!(overrides[0].0, "unity_il2cpp_dump");
        assert_eq!(overrides[0].1.name.as_deref(), Some("dump"));
        assert_eq!(overrides[0].1.positional, vec!["va"]);
    }

    #[test]
    fn cli_job_control_acknowledges_pause_resume_and_stop_at_checkpoints() {
        let control = CliJobControl::new();
        assert_eq!(control.checkpoint(), CliCheckpoint::Continue);
        control.request_pause();
        assert_eq!(control.checkpoint(), CliCheckpoint::Paused);
        let waiter = Arc::clone(&control);
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = thread::spawn(move || {
            let _ = tx.send(waiter.wait_while_paused());
        });
        control.resume();
        assert!(rx.recv_timeout(Duration::from_secs(2)).unwrap());
        thread.join().unwrap();
        assert_eq!(control.checkpoint(), CliCheckpoint::Continue);

        control.request_pause();
        assert_eq!(control.checkpoint(), CliCheckpoint::Paused);
        let waiter = Arc::clone(&control);
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = thread::spawn(move || {
            let _ = tx.send(waiter.wait_while_paused());
        });
        control.cancel();
        assert!(!rx.recv_timeout(Duration::from_secs(2)).unwrap());
        thread.join().unwrap();
        assert_eq!(control.checkpoint(), CliCheckpoint::Stopped);
    }
}
