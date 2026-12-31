//! Backend-agnostic headless debugger host embedded inside `gdk-cli` session workers.
//!
//! Discovers installed native debugger plugins (e.g. `gdk.windbg`, GDB, LLDB) from
//! `<data_dir>/plugins/`, manages one active `DebugSession` per worker, buffers
//! asynchronous `DebugEvent`s in a ring buffer for blocking `wait` / `continue --wait`,
//! and provides bidirectional ASLR image-base rebasing (`live_to_static_va` /
//! `static_to_live_va`).

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use gdk_api::debugger::{
    AttachOptions, BreakpointInfo, BreakpointKind, BreakpointSpec, ContinueOptions, DebugError,
    DebugErrorCode, DebugEvent, DebugEventSink, DebugSession, DebuggerBackendRegistry,
    EngineMetadata, ExecutionState, ModuleInfo, RegisterCategory, RegisterWrite, SessionSnapshot,
    StackFrame, StepKind, StopReason, TargetConfig, dispatch_session_command, parse_address,
};
use serde_json::{Value, json};

use crate::commands::dissect::{format_va, parse_address_literal};
use crate::output::CliError;
use crate::schema::{
    DebugDisasmItem, DebugHitBreakpoint, DebugIpInfo, DebugRegisterSnapshotItem,
    DebugStackFrameItem, DebugStopSnapshot,
};
use crate::session::protocol::DebugRequest;

const MAX_BUFFERED_EVENTS: usize = 256;
const DEFAULT_WAIT_TIMEOUT_MS: u64 = 30_000;
/// Maximum blocking wait duration accepted for debugger `wait` / `continue --wait` (24 hours).
pub const MAX_WAIT_TIMEOUT_MS: u64 = crate::session::protocol::MAX_DEBUG_WAIT_TIMEOUT_MS;
const MAX_IPC_MEM_READ_BYTES: usize = 16 * 1024 * 1024;
const MAX_BACKTRACE_FRAMES: usize = 4096;
const DEFAULT_SNAPSHOT_STACK_FRAMES: usize = 16;
const DEFAULT_SNAPSHOT_DISASM_COUNT: usize = 10;

/// Remediation hint shown whenever no debugger backend plugin is installed.
pub const NO_ENGINE_REMEDIATION: &str = "Run: gdk plugins install gdk.windbg";

/// Converts a `gdk_api::debugger::DebugError` into a structured `CliError`.
pub fn debug_err_to_cli(err: DebugError) -> CliError {
    match err.code {
        DebugErrorCode::InvalidArgument => CliError::invalid_usage(err.message),
        DebugErrorCode::NotFound => CliError::not_found(err.message),
        DebugErrorCode::EngineUnavailable => {
            CliError::not_found(err.message).with_remediation(NO_ENGINE_REMEDIATION)
        }
        DebugErrorCode::NotAttached => CliError::invalid_usage(err.message).with_remediation(
            "Attach or launch a target first with `gdk dbg attach` or `gdk dbg launch`.",
        ),
        DebugErrorCode::Unsupported => CliError::invalid_usage(format!(
            "active debugger backend does not support this operation: {}",
            err.message
        )),
        DebugErrorCode::Timeout => {
            CliError::runtime_failure(format!("debugger timed out: {}", err.message))
        }
        _ => CliError::runtime_failure(err.message),
    }
}

/// Thread-safe ring buffer of recent `DebugEvent`s with a condition variable
/// notified whenever a stop or lifecycle transition event is emitted.
#[derive(Default)]
pub struct HeadlessEventQueue {
    events: Mutex<VecDeque<DebugEvent>>,
    stop_seq: Mutex<u64>,
    cv: Condvar,
}

impl HeadlessEventQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, event: DebugEvent) {
        let is_stop = is_stop_event(&event);
        if !is_noisy_internal_event(&event)
            && let Ok(mut q) = self.events.lock()
        {
            if q.len() >= MAX_BUFFERED_EVENTS {
                q.pop_front();
            }
            q.push_back(event);
        }
        if is_stop && let Ok(mut seq) = self.stop_seq.lock() {
            *seq = seq.wrapping_add(1);
            self.cv.notify_all();
        }
    }

    pub fn snapshot_recent(&self, max: usize) -> Vec<DebugEvent> {
        let Ok(q) = self.events.lock() else {
            return Vec::new();
        };
        let skip = q.len().saturating_sub(max);
        q.iter().skip(skip).cloned().collect()
    }

    pub fn drain_recent(&self, max: usize) -> Vec<DebugEvent> {
        let Ok(mut q) = self.events.lock() else {
            return Vec::new();
        };
        let keep = q.len().saturating_sub(max);
        for _ in 0..keep {
            q.pop_front();
        }
        q.drain(..).collect()
    }

    pub fn current_stop_seq(&self) -> u64 {
        self.stop_seq.lock().map(|g| *g).unwrap_or(0)
    }

    pub fn wait_for_stop_change(&self, since_seq: u64, timeout: Duration) -> bool {
        let Ok(guard) = self.stop_seq.lock() else {
            return false;
        };
        if *guard != since_seq {
            return true;
        }
        let Ok((guard, _)) = self.cv.wait_timeout(guard, timeout) else {
            return false;
        };
        *guard != since_seq
    }
}

fn is_noisy_internal_event(event: &DebugEvent) -> bool {
    matches!(
        event,
        DebugEvent::Custom { kind, .. }
            if matches!(
                kind.as_str(),
                "windbg.engineStateChanged" | "windbg.symbolStateChanged" | "windbg.sessionStatus"
            )
    )
}

fn is_stop_event(event: &DebugEvent) -> bool {
    match event {
        DebugEvent::BreakpointHit { .. }
        | DebugEvent::SingleStep { .. }
        | DebugEvent::Exception { .. }
        | DebugEvent::Signal { .. }
        | DebugEvent::ProcessExited { .. }
        | DebugEvent::Detached {} => true,
        DebugEvent::StateChanged { session } => !matches!(
            session.state,
            ExecutionState::Running | ExecutionState::Stepping
        ),
        _ => false,
    }
}

struct HeadlessEventSink {
    queue: Arc<HeadlessEventQueue>,
}

impl DebugEventSink for HeadlessEventSink {
    fn emit_event(&self, event: DebugEvent) {
        self.queue.push(event);
    }
}

/// Discovers installed native debugger backend plugins in `plugins_dir`, skipping disabled IDs.
pub fn discover_debugger_backends(
    plugins_dir: &Path,
    disabled: &HashSet<String>,
) -> (DebuggerBackendRegistry, Vec<EngineMetadata>, Vec<String>) {
    let mut registry = DebuggerBackendRegistry::new();
    let mut metadata = Vec::new();
    let mut errors = Vec::new();
    let mut seen_ids = HashSet::new();

    let Ok(entries) = fs::read_dir(plugins_dir) else {
        return (registry, metadata, errors);
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let manifest_path = dir.join("plugin.json");
        if !manifest_path.is_file() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&manifest_path) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        if manifest.get("debuggerEngine").is_none() {
            continue;
        }
        if manifest.get("runtime").and_then(Value::as_str) != Some("native") {
            continue;
        }
        let plugin_id = manifest
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if plugin_id.is_empty() || disabled.contains(&plugin_id) || seen_ids.contains(&plugin_id) {
            continue;
        }
        let entry_rel = manifest
            .get("entry")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if entry_rel.is_empty() {
            continue;
        }
        let Ok(root) = dir.canonicalize() else {
            continue;
        };
        let lib = [
            dir.clone(),
            dir.join("target").join("release"),
            dir.join("target").join("debug"),
        ]
        .into_iter()
        .filter_map(|d| d.join(entry_rel).canonicalize().ok())
        .find(|p| p.is_file() && p.starts_with(&root));

        let Some(lib_path) = lib else {
            errors.push(format!(
                "{plugin_id}: missing native library '{entry_rel}' in {}",
                dir.display()
            ));
            continue;
        };
        match registry.load_native_plugin(&lib_path) {
            Ok(meta) => {
                seen_ids.insert(plugin_id);
                metadata.push(meta);
            }
            Err(err) => {
                errors.push(format!("{plugin_id}: {err}"));
            }
        }
    }

    metadata.sort_by(|a, b| a.id.cmp(&b.id));
    (registry, metadata, errors)
}

/// Per-worker headless debugger host managing backend discovery, active session,
/// event queue, and ASLR image-base rebasing.
pub struct HeadlessDebuggerHost {
    registry: DebuggerBackendRegistry,
    metadata: Vec<EngineMetadata>,
    discovery_errors: Vec<String>,
    session: Option<Arc<dyn DebugSession>>,
    engine_id: Option<String>,
    minimal_mode: bool,
    events: Arc<HeadlessEventQueue>,
    binary_path: PathBuf,
    file_name: String,
    static_image_base: u64,
    live_module_base: Option<u64>,
    live_module_size: Option<u64>,
}

impl HeadlessDebuggerHost {
    /// Creates a new headless debugger host by scanning `plugins_dir` for native debugger backends.
    pub fn discover(
        plugins_dir: &Path,
        disabled: &HashSet<String>,
        binary_path: PathBuf,
        static_image_base: u64,
    ) -> Self {
        let (registry, metadata, discovery_errors) =
            discover_debugger_backends(plugins_dir, disabled);
        let file_name = binary_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        Self {
            registry,
            metadata,
            discovery_errors,
            session: None,
            engine_id: None,
            minimal_mode: false,
            events: Arc::new(HeadlessEventQueue::new()),
            binary_path,
            file_name,
            static_image_base,
            live_module_base: None,
            live_module_size: None,
        }
    }

    /// Creates a host backed by an already-populated registry (used in unit/integration tests).
    pub fn with_registry(
        registry: DebuggerBackendRegistry,
        binary_path: PathBuf,
        static_image_base: u64,
    ) -> Self {
        let metadata = registry.list();
        let file_name = binary_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        Self {
            registry,
            metadata,
            discovery_errors: Vec::new(),
            session: None,
            engine_id: None,
            minimal_mode: false,
            events: Arc::new(HeadlessEventQueue::new()),
            binary_path,
            file_name,
            static_image_base,
            live_module_base: None,
            live_module_size: None,
        }
    }

    pub fn is_attached(&self) -> bool {
        self.session.is_some()
    }

    pub fn active_engine_id(&self) -> Option<&str> {
        self.engine_id
            .as_deref()
            .or_else(|| self.registry.active_id())
    }

    pub fn live_to_static_va(&self, live_va: u64) -> u64 {
        let Some(live_base) = self.live_module_base else {
            return live_va;
        };
        if live_va < live_base {
            return live_va;
        }
        let offset = live_va - live_base;
        if let Some(size) = self.live_module_size
            && offset >= size
        {
            return live_va;
        }
        self.static_image_base.saturating_add(offset)
    }

    pub fn static_to_live_va(&self, static_va: u64) -> u64 {
        let Some(live_base) = self.live_module_base else {
            return static_va;
        };
        if static_va < self.static_image_base {
            return static_va;
        }
        let offset = static_va - self.static_image_base;
        if let Some(size) = self.live_module_size
            && offset >= size
        {
            return static_va;
        }
        live_base.saturating_add(offset)
    }

    fn refresh_module_base(&mut self) {
        let Some(sess) = &self.session else {
            self.live_module_base = None;
            self.live_module_size = None;
            return;
        };
        if let Ok(modules) = sess.list_modules()
            && let Some(m) = match_target_module(&modules, &self.binary_path, &self.file_name)
        {
            self.live_module_base = Some(m.base);
            self.live_module_size = (m.size > 0).then_some(m.size);
        }
    }

    fn require_session(&self) -> Result<&Arc<dyn DebugSession>, CliError> {
        self.session.as_ref().ok_or_else(|| {
            CliError::invalid_usage("no active debugger target in this session").with_remediation(
                "Attach or launch a target first with `gdk dbg attach <pid|name>` or `gdk dbg launch <path>`.",
            )
        })
    }

    fn select_client(
        &mut self,
        engine: Option<&str>,
    ) -> Result<
        (
            String,
            gdk_api::debugger::DebuggerClient<Arc<dyn gdk_api::debugger::DebugEngine>>,
        ),
        CliError,
    > {
        if self.metadata.is_empty() {
            return Err(
                CliError::not_found("no debugger backend plugin is installed")
                    .with_remediation(NO_ENGINE_REMEDIATION),
            );
        }
        if let Some(id) = engine.map(str::trim).filter(|s| !s.is_empty()) {
            let client = self.registry.client_for(id).map_err(|_| {
                let available: Vec<&str> = self.metadata.iter().map(|m| m.id.as_str()).collect();
                CliError::not_found(format!(
                    "debugger engine '{id}' is not installed (available: {})",
                    available.join(", ")
                ))
                .with_remediation(NO_ENGINE_REMEDIATION)
            })?;
            let _ = self.registry.set_active(id);
            return Ok((id.to_string(), client));
        }
        let client = self.registry.active_client().map_err(debug_err_to_cli)?;
        let id = client.metadata().id;
        Ok((id, client))
    }

    fn connect_target<N>(
        &mut self,
        session_id: &str,
        target: TargetConfig,
        engine: Option<&str>,
        minimal: bool,
        resolve_static_name: &N,
    ) -> Result<Value, CliError>
    where
        N: Fn(u64) -> Option<(String, u64)>,
    {
        if let Some(prev) = self.session.take() {
            let _ = prev.detach();
        }
        self.live_module_base = None;
        self.live_module_size = None;
        self.events = Arc::new(HeadlessEventQueue::new());

        let (engine_id, client) = self.select_client(engine)?;
        let sink: Arc<dyn DebugEventSink> = Arc::new(HeadlessEventSink {
            queue: Arc::clone(&self.events),
        });
        let boxed = client.connect(target, sink).map_err(debug_err_to_cli)?;
        let session: Arc<dyn DebugSession> = Arc::from(boxed);
        let snapshot = session.state().map_err(debug_err_to_cli)?;
        self.session = Some(Arc::clone(&session));
        self.engine_id = Some(engine_id);
        self.minimal_mode = minimal;
        self.refresh_module_base();
        let recent = self.events.drain_recent(32);
        self.build_stop_snapshot_json(
            session_id,
            session.as_ref(),
            &snapshot,
            false,
            false,
            recent,
            resolve_static_name,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_stop_snapshot_json<N>(
        &self,
        session_id: &str,
        sess: &dyn DebugSession,
        snapshot: &SessionSnapshot,
        all_regs: bool,
        timed_out: bool,
        recent_events: Vec<DebugEvent>,
        resolve_static_name: &N,
    ) -> Result<Value, CliError>
    where
        N: Fn(u64) -> Option<(String, u64)>,
    {
        let is_paused = snapshot.state == ExecutionState::Paused && !self.minimal_mode;
        let exec_state = execution_state_label(&snapshot.state).to_string();
        let exit_code = extract_exit_code(&snapshot.state, &snapshot.stop_reason);

        let registers = collect_snapshot_registers(sess, snapshot, is_paused, all_regs);
        let live_ip = resolve_live_ip(snapshot, &registers);
        let static_ip = live_ip.map(|ip| self.live_to_static_va(ip));
        let rebased = self
            .live_module_base
            .is_some_and(|lb| lb != self.static_image_base);

        let ip_info =
            live_ip.map(|ip| self.build_ip_info(sess, ip, is_paused, resolve_static_name));
        let ip_symbol = ip_info.as_ref().and_then(format_ip_symbol);

        let (mut stop_reason, stop_reason_detail) = normalize_stop_reason(&snapshot.stop_reason);
        let hit_breakpoint = self.detect_hit_breakpoint(
            sess,
            snapshot,
            is_paused,
            live_ip,
            ip_symbol.as_deref(),
            &mut stop_reason,
        );
        let stack = self.collect_snapshot_stack(sess, snapshot, is_paused, resolve_static_name);
        let disassembly = self.collect_snapshot_disassembly(sess, is_paused, live_ip);
        let recent_json: Vec<Value> = recent_events
            .into_iter()
            .filter_map(|ev| serde_json::to_value(ev).ok())
            .collect();

        let payload = DebugStopSnapshot {
            session_id: session_id.to_string(),
            attached: snapshot.is_attached(),
            engine_id: (!snapshot.engine_id.is_empty()).then(|| snapshot.engine_id.clone()),
            state: exec_state.clone(),
            execution_state: exec_state,
            exit_code,
            target_kind: Some(format!("{:?}", snapshot.target_kind).to_ascii_lowercase()),
            pid: snapshot.pid,
            target_name: snapshot.target_name.clone(),
            architecture: Some(format!("{:?}", snapshot.architecture)),
            pointer_size: Some(snapshot.pointer_size),
            minimal: self.minimal_mode,
            stop_reason,
            stop_reason_detail,
            hit_breakpoint,
            active_thread_id: snapshot.active_thread_id,
            ip: live_ip.map(format_va),
            static_ip: static_ip.map(format_va),
            ip_symbol,
            ip_info,
            static_image_base: Some(format_va(self.static_image_base)),
            live_module_base: self.live_module_base.map(format_va),
            rebased,
            timed_out,
            registers,
            stack,
            disassembly,
            recent_events: recent_json,
        };

        serde_json::to_value(&payload).map_err(|e| {
            CliError::runtime_failure(format!("failed to encode DebugStopSnapshot: {e}"))
        })
    }

    fn build_ip_info<N>(
        &self,
        sess: &dyn DebugSession,
        ip: u64,
        is_paused: bool,
        resolve_static_name: &N,
    ) -> DebugIpInfo
    where
        N: Fn(u64) -> Option<(String, u64)>,
    {
        let s_ip = self.live_to_static_va(ip);
        let mut module = None;
        let mut symbol = None;
        let mut symbol_offset = None;

        if is_paused && let Ok(Some(sym)) = sess.symbol_at(ip) {
            module = sym.module_name;
            symbol = Some(sym.name);
            symbol_offset = (sym.offset > 0).then(|| format_va(sym.offset));
        }
        if symbol.is_none()
            && self.is_va_in_target_module(ip)
            && let Some((name, off)) = resolve_static_name(s_ip)
        {
            if module.is_none() && !self.file_name.is_empty() {
                module = Some(self.file_name.clone());
            }
            symbol = Some(name);
            symbol_offset = (off > 0).then(|| format_va(off));
        }
        DebugIpInfo {
            address: format_va(ip),
            static_address: format_va(s_ip),
            module,
            symbol,
            symbol_offset,
            rebased: s_ip != ip,
        }
    }

    fn detect_hit_breakpoint(
        &self,
        sess: &dyn DebugSession,
        snapshot: &SessionSnapshot,
        is_paused: bool,
        live_ip: Option<u64>,
        ip_symbol: Option<&str>,
        stop_reason: &mut Option<String>,
    ) -> Option<DebugHitBreakpoint> {
        if !is_paused {
            return None;
        }
        let should_check_bp = matches!(
            snapshot.stop_reason,
            Some(StopReason::Breakpoint { .. })
                | Some(StopReason::Exception {
                    code: 0x8000_0003 | 0x8000_0004,
                    ..
                })
                | Some(StopReason::Signal { signal: 5, .. })
        );
        if !should_check_bp {
            return None;
        }
        let is_hw_exc = matches!(
            snapshot.stop_reason,
            Some(StopReason::Exception {
                code: 0x8000_0004,
                ..
            })
        );
        let bps = sess.list_breakpoints().unwrap_or_default();
        let bp_id_hint = match snapshot.stop_reason {
            Some(StopReason::Breakpoint { breakpoint_id }) => breakpoint_id,
            _ => None,
        };
        let matched = bp_id_hint
            .and_then(|id| bps.iter().find(|b| b.id == id))
            .or_else(|| {
                live_ip.and_then(|ip| {
                    bps.iter().find(|b| {
                        b.enabled
                            && b.address.is_some_and(|a| {
                                if is_hw_exc {
                                    a == ip
                                } else {
                                    a == ip || a == ip.saturating_sub(1)
                                }
                            })
                    })
                })
            })?;

        *stop_reason = Some("breakpoint".to_string());
        Some(DebugHitBreakpoint {
            id: matched.id,
            kind: format_bp_kind_label(matched.kind),
            address: matched.address.map(format_va),
            static_address: matched
                .address
                .map(|a| format_va(self.live_to_static_va(a))),
            symbol: matched
                .symbol
                .clone()
                .or_else(|| ip_symbol.map(ToString::to_string)),
            hit_count: matched.hit_count,
            condition: matched.condition.clone(),
        })
    }

    fn collect_snapshot_stack<N>(
        &self,
        sess: &dyn DebugSession,
        snapshot: &SessionSnapshot,
        is_paused: bool,
        resolve_static_name: &N,
    ) -> Vec<DebugStackFrameItem>
    where
        N: Fn(u64) -> Option<(String, u64)>,
    {
        if !is_paused {
            return Vec::new();
        }
        sess.stack_trace(snapshot.active_thread_id, DEFAULT_SNAPSHOT_STACK_FRAMES)
            .unwrap_or_default()
            .into_iter()
            .map(|frame| {
                let s_ip = self.live_to_static_va(frame.instruction_pointer);
                let mut module_name = frame.module_name;
                let mut symbol_name = frame.symbol_name;
                let mut symbol_offset = frame.symbol_offset.map(format_va);
                if symbol_name.is_none()
                    && self.is_va_in_target_module(frame.instruction_pointer)
                    && let Some((name, off)) = resolve_static_name(s_ip)
                {
                    if module_name.is_none() && !self.file_name.is_empty() {
                        module_name = Some(self.file_name.clone());
                    }
                    symbol_name = Some(name);
                    symbol_offset = (off > 0).then(|| format_va(off));
                }
                DebugStackFrameItem {
                    index: frame.index,
                    instruction_pointer: format_va(frame.instruction_pointer),
                    static_ip: format_va(s_ip),
                    return_address: frame.return_address.map(format_va),
                    frame_pointer: frame.frame_pointer.map(format_va),
                    stack_pointer: frame.stack_pointer.map(format_va),
                    module_name,
                    symbol_name,
                    symbol_offset,
                    source_file: frame.source_file,
                    source_line: frame.source_line,
                }
            })
            .collect()
    }

    fn collect_snapshot_disassembly(
        &self,
        sess: &dyn DebugSession,
        is_paused: bool,
        live_ip: Option<u64>,
    ) -> Vec<DebugDisasmItem> {
        let Some(ip) = live_ip.filter(|_| is_paused) else {
            return Vec::new();
        };
        sess.disassemble(ip, DEFAULT_SNAPSHOT_DISASM_COUNT)
            .unwrap_or_default()
            .into_iter()
            .map(|insn| DebugDisasmItem {
                address: format_va(insn.address),
                static_address: format_va(self.live_to_static_va(insn.address)),
                bytes: format_bytes_spaced(&insn.bytes),
                mnemonic: insn.mnemonic,
                operands: insn.operands,
                symbol: insn.symbol,
                is_current_ip: insn.address == ip,
            })
            .collect()
    }

    fn is_va_in_target_module(&self, live_va: u64) -> bool {
        let Some(live_base) = self.live_module_base else {
            return false;
        };
        if live_va < live_base {
            return false;
        }
        let offset = live_va - live_base;
        self.live_module_size.is_none_or(|sz| offset < sz)
    }

    fn format_bp_json(&self, bp: &BreakpointInfo) -> Value {
        let static_address = bp.address.map(|a| format_va(self.live_to_static_va(a)));
        json!({
            "id": bp.id,
            "kind": bp.kind,
            "address": bp.address.map(format_va),
            "static_address": static_address,
            "symbol": bp.symbol,
            "size": bp.size,
            "enabled": bp.enabled,
            "temporary": bp.temporary,
            "resolved": bp.resolved,
            "hit_count": bp.hit_count,
            "thread_id": bp.thread_id,
            "condition": bp.condition,
            "command": bp.command,
        })
    }

    fn format_frame_json(&self, frame: &StackFrame) -> Value {
        json!({
            "index": frame.index,
            "instruction_pointer": format_va(frame.instruction_pointer),
            "static_ip": format_va(self.live_to_static_va(frame.instruction_pointer)),
            "return_address": frame.return_address.map(format_va),
            "frame_pointer": frame.frame_pointer.map(format_va),
            "stack_pointer": frame.stack_pointer.map(format_va),
            "module_name": frame.module_name,
            "symbol_name": frame.symbol_name,
            "symbol_offset": frame.symbol_offset.map(format_va),
            "source_file": frame.source_file,
            "source_line": frame.source_line,
        })
    }

    fn wait_for_stop<N>(
        &mut self,
        session_id: &str,
        timeout_ms: u64,
        all_regs: bool,
        since_seq: Option<u64>,
        resolve_static_name: &N,
    ) -> Result<Value, CliError>
    where
        N: Fn(u64) -> Option<(String, u64)>,
    {
        let sess = Arc::clone(self.require_session()?);
        let mut last_seq = since_seq.unwrap_or_else(|| self.events.current_stop_seq());
        let initial = sess.state().map_err(debug_err_to_cli)?;
        if !matches!(
            initial.state,
            ExecutionState::Running | ExecutionState::Stepping
        ) {
            self.refresh_module_base();
            let recent = self.events.drain_recent(32);
            return self.build_stop_snapshot_json(
                session_id,
                sess.as_ref(),
                &initial,
                all_regs,
                false,
                recent,
                resolve_static_name,
            );
        }

        let clamped_ms = timeout_ms.min(MAX_WAIT_TIMEOUT_MS);
        let now = Instant::now();
        let deadline = now
            .checked_add(Duration::from_millis(clamped_ms))
            .unwrap_or_else(|| now + Duration::from_secs(3600));
        let mut wait_event_supported = true;

        loop {
            let now = Instant::now();
            if now >= deadline {
                let snap = sess.state().map_err(debug_err_to_cli)?;
                let recent = self.events.drain_recent(32);
                return self.build_stop_snapshot_json(
                    session_id,
                    sess.as_ref(),
                    &snap,
                    all_regs,
                    true,
                    recent,
                    resolve_static_name,
                );
            }
            let remaining = deadline.saturating_duration_since(now);
            let slice_ms = remaining.as_millis().min(200) as u64;

            if wait_event_supported {
                match sess.wait_event(Some(slice_ms.max(1))) {
                    Ok(Some(ev)) => {
                        self.events.push(ev);
                    }
                    Ok(None) => {}
                    Err(err) if err.code == DebugErrorCode::Unsupported => {
                        wait_event_supported = false;
                        self.events
                            .wait_for_stop_change(last_seq, Duration::from_millis(slice_ms.max(1)));
                        last_seq = self.events.current_stop_seq();
                    }
                    Err(err) if err.code == DebugErrorCode::Timeout => {}
                    Err(err) => return Err(debug_err_to_cli(err)),
                }
            } else {
                self.events
                    .wait_for_stop_change(last_seq, Duration::from_millis(slice_ms.max(1)));
                last_seq = self.events.current_stop_seq();
            }

            if let Ok(polled) = sess.poll_events(64) {
                for ev in polled {
                    self.events.push(ev);
                }
            }

            let snap = sess.state().map_err(debug_err_to_cli)?;
            if !matches!(
                snap.state,
                ExecutionState::Running | ExecutionState::Stepping
            ) {
                self.refresh_module_base();
                let recent = self.events.drain_recent(32);
                return self.build_stop_snapshot_json(
                    session_id,
                    sess.as_ref(),
                    &snap,
                    all_regs,
                    false,
                    recent,
                    resolve_static_name,
                );
            }
        }
    }

    /// Dispatches a `DebugRequest` inside this worker, using `resolve_static_symbol`
    /// to resolve static binary symbols/addresses against the loaded `gdk-engine` `Image`.
    pub fn handle_request<F>(
        &mut self,
        request: DebugRequest,
        session_id: &str,
        resolve_static_symbol: F,
    ) -> Result<Value, CliError>
    where
        F: Fn(&str) -> Result<u64, CliError>,
    {
        self.handle_request_with_context(request, session_id, resolve_static_symbol, |_| None)
    }

    /// Dispatches a `DebugRequest` with both static symbol resolution and reverse
    /// static address-to-symbol lookup for enriching composite stop snapshots.
    pub fn handle_request_with_context<F, N>(
        &mut self,
        request: DebugRequest,
        session_id: &str,
        resolve_static_symbol: F,
        resolve_static_name: N,
    ) -> Result<Value, CliError>
    where
        F: Fn(&str) -> Result<u64, CliError>,
        N: Fn(u64) -> Option<(String, u64)>,
    {
        match request {
            DebugRequest::Engines => Ok(self.format_engines_json(session_id)),
            DebugRequest::Attach {
                target,
                engine,
                minimal,
            } => {
                let pid = resolve_process_pid(&target)?;
                let options = attach_options_for_mode(minimal);
                self.connect_target(
                    session_id,
                    TargetConfig::AttachProcess { pid, options },
                    engine.as_deref(),
                    minimal,
                    &resolve_static_name,
                )
            }
            DebugRequest::Launch {
                path,
                args,
                cwd,
                break_on_entry,
                engine,
            } => self.connect_target(
                session_id,
                TargetConfig::LaunchProcess {
                    path,
                    args,
                    cwd,
                    env: BTreeMap::new(),
                    break_on_entry,
                    suspended: false,
                    extra: Default::default(),
                },
                engine.as_deref(),
                false,
                &resolve_static_name,
            ),
            DebugRequest::Connect { uri, engine } => self.connect_target(
                session_id,
                TargetConfig::Remote {
                    uri,
                    options: Default::default(),
                },
                engine.as_deref(),
                false,
                &resolve_static_name,
            ),
            DebugRequest::Dump {
                path,
                symbol_path,
                engine,
            } => self.connect_target(
                session_id,
                TargetConfig::DumpFile {
                    path,
                    symbol_path,
                    options: Default::default(),
                },
                engine.as_deref(),
                false,
                &resolve_static_name,
            ),
            DebugRequest::Detach => self.handle_detach(session_id, false),
            DebugRequest::Terminate => self.handle_detach(session_id, true),
            DebugRequest::Status { all_regs } => {
                self.handle_status(session_id, all_regs, &resolve_static_name)
            }
            DebugRequest::Continue {
                wait,
                timeout_ms,
                all_regs,
            } => {
                let sess = Arc::clone(self.require_session()?);
                let seq_before = self.events.current_stop_seq();
                let snap = sess
                    .continue_execution(ContinueOptions::default())
                    .map_err(debug_err_to_cli)?;
                if wait {
                    self.wait_for_stop(
                        session_id,
                        timeout_ms.unwrap_or(DEFAULT_WAIT_TIMEOUT_MS),
                        all_regs,
                        Some(seq_before),
                        &resolve_static_name,
                    )
                } else {
                    self.build_stop_snapshot_json(
                        session_id,
                        sess.as_ref(),
                        &snap,
                        all_regs,
                        false,
                        Vec::new(),
                        &resolve_static_name,
                    )
                }
            }
            DebugRequest::Break { all_regs } => {
                let sess = Arc::clone(self.require_session()?);
                let snap = sess.break_execution().map_err(debug_err_to_cli)?;
                self.refresh_module_base();
                let recent = self.events.drain_recent(32);
                self.build_stop_snapshot_json(
                    session_id,
                    sess.as_ref(),
                    &snap,
                    all_regs,
                    false,
                    recent,
                    &resolve_static_name,
                )
            }
            DebugRequest::Step {
                kind,
                thread_id,
                all_regs,
            } => {
                let step_kind = parse_step_kind(&kind)?;
                let sess = Arc::clone(self.require_session()?);
                let snap = sess.step(step_kind, thread_id).map_err(debug_err_to_cli)?;
                self.refresh_module_base();
                let recent = self.events.drain_recent(32);
                self.build_stop_snapshot_json(
                    session_id,
                    sess.as_ref(),
                    &snap,
                    all_regs,
                    false,
                    recent,
                    &resolve_static_name,
                )
            }
            DebugRequest::Wait {
                timeout_ms,
                all_regs,
            } => self.wait_for_stop(
                session_id,
                timeout_ms.unwrap_or(DEFAULT_WAIT_TIMEOUT_MS),
                all_regs,
                None,
                &resolve_static_name,
            ),
            DebugRequest::BpAdd {
                target,
                kind,
                size,
                condition,
                is_static,
            } => self.handle_bp_add(
                session_id,
                &target,
                &kind,
                size,
                condition,
                is_static,
                &resolve_static_symbol,
            ),
            DebugRequest::BpList => {
                let sess = Arc::clone(self.require_session()?);
                if self.live_module_base.is_none() {
                    self.refresh_module_base();
                }
                let bps = sess.list_breakpoints().map_err(debug_err_to_cli)?;
                let items: Vec<Value> = bps.iter().map(|b| self.format_bp_json(b)).collect();
                Ok(json!({
                    "session_id": session_id,
                    "breakpoints": items,
                }))
            }
            DebugRequest::BpRemove { id } => {
                let sess = Arc::clone(self.require_session()?);
                sess.remove_breakpoint(id).map_err(debug_err_to_cli)?;
                Ok(json!({
                    "session_id": session_id,
                    "removed_id": id,
                }))
            }
            DebugRequest::BpSetEnabled { id, enabled } => {
                let sess = Arc::clone(self.require_session()?);
                let bp = sess
                    .set_breakpoint_enabled(id, enabled)
                    .map_err(debug_err_to_cli)?;
                Ok(json!({
                    "session_id": session_id,
                    "breakpoint": self.format_bp_json(&bp),
                }))
            }
            DebugRequest::Regs {
                category,
                thread_id,
            } => {
                let sess = Arc::clone(self.require_session()?);
                let cats = parse_register_categories(&category);
                let regs = sess
                    .read_registers(thread_id, &cats)
                    .map_err(debug_err_to_cli)?;
                Ok(json!({
                    "session_id": session_id,
                    "category": category,
                    "thread_id": thread_id,
                    "registers": regs,
                }))
            }
            DebugRequest::RegSet {
                name,
                value,
                thread_id,
            } => {
                let sess = Arc::clone(self.require_session()?);
                let parsed = parse_address(value.trim()).map_err(CliError::invalid_usage)?;
                sess.write_register(thread_id, RegisterWrite::from_u64(name.clone(), parsed))
                    .map_err(debug_err_to_cli)?;
                Ok(json!({
                    "session_id": session_id,
                    "name": name,
                    "value": format_va(parsed),
                    "thread_id": thread_id,
                }))
            }
            DebugRequest::MemRead {
                target,
                size,
                is_static,
            } => {
                if size > MAX_IPC_MEM_READ_BYTES {
                    return Err(CliError::invalid_usage(format!(
                        "memory read size {size} exceeds maximum IPC read limit ({MAX_IPC_MEM_READ_BYTES} bytes)"
                    )));
                }
                let sess = Arc::clone(self.require_session()?);
                if self.live_module_base.is_none() {
                    self.refresh_module_base();
                }
                let live_va = self.resolve_live_address(
                    sess.as_ref(),
                    &target,
                    is_static,
                    &resolve_static_symbol,
                )?;
                if size == 0 {
                    return Ok(json!({
                        "session_id": session_id,
                        "address": format_va(live_va),
                        "static_address": format_va(self.live_to_static_va(live_va)),
                        "size": 0,
                        "partial": false,
                        "hex": "",
                        "bytes_base64": "",
                    }));
                }
                let res = sess.read_memory(live_va, size).map_err(debug_err_to_cli)?;
                let hex = bytes_to_hex(&res.bytes);
                let b64 = base64::engine::general_purpose::STANDARD.encode(&res.bytes);
                Ok(json!({
                    "session_id": session_id,
                    "address": format_va(res.address),
                    "static_address": format_va(self.live_to_static_va(res.address)),
                    "size": res.bytes.len(),
                    "partial": res.partial,
                    "hex": hex,
                    "bytes_base64": b64,
                }))
            }
            DebugRequest::MemWrite {
                target,
                hex_bytes,
                is_static,
            } => {
                let sess = Arc::clone(self.require_session()?);
                if self.live_module_base.is_none() {
                    self.refresh_module_base();
                }
                let live_va = self.resolve_live_address(
                    sess.as_ref(),
                    &target,
                    is_static,
                    &resolve_static_symbol,
                )?;
                let bytes = parse_hex_bytes(&hex_bytes)?;
                let written = sess
                    .write_memory(live_va, &bytes)
                    .map_err(debug_err_to_cli)?;
                Ok(json!({
                    "session_id": session_id,
                    "address": format_va(live_va),
                    "static_address": format_va(self.live_to_static_va(live_va)),
                    "written": written,
                }))
            }
            DebugRequest::MemRegions => {
                let sess = Arc::clone(self.require_session()?);
                let regions = sess.memory_regions().map_err(debug_err_to_cli)?;
                Ok(json!({
                    "session_id": session_id,
                    "regions": regions,
                }))
            }
            DebugRequest::Backtrace {
                max_frames,
                thread_id,
            } => {
                let sess = Arc::clone(self.require_session()?);
                if self.live_module_base.is_none() {
                    self.refresh_module_base();
                }
                let frames = sess
                    .stack_trace(thread_id, max_frames.clamp(1, MAX_BACKTRACE_FRAMES))
                    .map_err(debug_err_to_cli)?;
                let items: Vec<Value> = frames.iter().map(|f| self.format_frame_json(f)).collect();
                Ok(json!({
                    "session_id": session_id,
                    "thread_id": thread_id,
                    "frames": items,
                }))
            }
            DebugRequest::Threads => {
                let sess = Arc::clone(self.require_session()?);
                let threads = sess.list_threads().map_err(debug_err_to_cli)?;
                Ok(json!({
                    "session_id": session_id,
                    "threads": threads,
                }))
            }
            DebugRequest::SelectThread { thread_id } => {
                let sess = Arc::clone(self.require_session()?);
                let thread = sess.select_thread(thread_id).map_err(debug_err_to_cli)?;
                Ok(json!({
                    "session_id": session_id,
                    "thread": thread,
                }))
            }
            DebugRequest::Modules => {
                let sess = Arc::clone(self.require_session()?);
                let modules = sess.list_modules().map_err(debug_err_to_cli)?;
                if let Some(m) = match_target_module(&modules, &self.binary_path, &self.file_name) {
                    self.live_module_base = Some(m.base);
                    self.live_module_size = (m.size > 0).then_some(m.size);
                }
                Ok(json!({
                    "session_id": session_id,
                    "modules": modules,
                }))
            }
            DebugRequest::Eval {
                expression,
                thread_id,
            } => {
                let sess = Arc::clone(self.require_session()?);
                let res = sess
                    .evaluate_expression(&expression, thread_id)
                    .map_err(debug_err_to_cli)?;
                Ok(json!({
                    "session_id": session_id,
                    "expression": expression,
                    "display": res.display,
                    "value_u64": res.value_u64.map(format_va),
                    "type_name": res.type_name,
                }))
            }
            DebugRequest::Exec { command } => {
                let sess = Arc::clone(self.require_session()?);
                let out = sess.execute(&command).map_err(debug_err_to_cli)?;
                Ok(json!({
                    "session_id": session_id,
                    "command": command,
                    "output": out.output,
                    "exit_code": out.exit_code,
                    "structured": out.structured,
                }))
            }
            DebugRequest::RawCommand { command } => {
                let sess = Arc::clone(self.require_session()?);
                let value =
                    dispatch_session_command(sess.as_ref(), command).map_err(debug_err_to_cli)?;
                Ok(json!({
                    "session_id": session_id,
                    "result": value,
                }))
            }
        }
    }

    fn format_engines_json(&self, session_id: &str) -> Value {
        let engines: Vec<Value> = self
            .metadata
            .iter()
            .map(|m| {
                json!({
                    "id": m.id,
                    "name": m.name,
                    "version": m.version,
                    "description": m.description,
                    "author": m.author,
                    "plugin_id": m.plugin_id,
                    "active": self.active_engine_id() == Some(m.id.as_str()),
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
            "session_id": session_id,
            "active_engine": self.active_engine_id(),
            "engines": engines,
            "errors": self.discovery_errors,
            "remediation": remediation,
        })
    }

    fn handle_detach(&mut self, session_id: &str, terminate: bool) -> Result<Value, CliError> {
        let verb = if terminate { "terminate" } else { "detach" };
        let sess = self.session.take().ok_or_else(|| {
            CliError::invalid_usage(format!("no active debugger target to {verb}"))
        })?;
        if terminate {
            sess.terminate().map_err(debug_err_to_cli)?;
        } else {
            sess.detach().map_err(debug_err_to_cli)?;
        }
        self.live_module_base = None;
        self.live_module_size = None;
        Ok(json!({
            "session_id": session_id,
            "detached": true,
            "terminated": terminate,
        }))
    }

    fn handle_status<N>(
        &mut self,
        session_id: &str,
        all_regs: bool,
        resolve_static_name: &N,
    ) -> Result<Value, CliError>
    where
        N: Fn(u64) -> Option<(String, u64)>,
    {
        let Some(sess) = self.session.as_ref().map(Arc::clone) else {
            let detached = DebugStopSnapshot {
                session_id: session_id.to_string(),
                attached: false,
                engine_id: self.active_engine_id().map(ToString::to_string),
                state: "detached".to_string(),
                execution_state: "detached".to_string(),
                exit_code: None,
                target_kind: None,
                pid: None,
                target_name: None,
                architecture: None,
                pointer_size: None,
                minimal: false,
                stop_reason: None,
                stop_reason_detail: None,
                hit_breakpoint: None,
                active_thread_id: None,
                ip: None,
                static_ip: None,
                ip_symbol: None,
                ip_info: None,
                static_image_base: Some(format_va(self.static_image_base)),
                live_module_base: None,
                rebased: false,
                timed_out: false,
                registers: Vec::new(),
                stack: Vec::new(),
                disassembly: Vec::new(),
                recent_events: Vec::new(),
            };
            return serde_json::to_value(&detached).map_err(|e| {
                CliError::runtime_failure(format!("failed to encode DebugStopSnapshot: {e}"))
            });
        };
        let snap = sess.state().map_err(debug_err_to_cli)?;
        if self.live_module_base.is_none() {
            self.refresh_module_base();
        }
        let recent = self.events.snapshot_recent(32);
        self.build_stop_snapshot_json(
            session_id,
            sess.as_ref(),
            &snap,
            all_regs,
            false,
            recent,
            resolve_static_name,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_bp_add<F>(
        &mut self,
        session_id: &str,
        target: &str,
        kind: &str,
        size: u32,
        condition: Option<String>,
        is_static: bool,
        resolve_static_symbol: &F,
    ) -> Result<Value, CliError>
    where
        F: Fn(&str) -> Result<u64, CliError>,
    {
        let sess = Arc::clone(self.require_session()?);
        if self.live_module_base.is_none() {
            self.refresh_module_base();
        }
        let bp_kind = parse_breakpoint_kind(kind)?;
        let trimmed = target.trim();
        let mut spec = BreakpointSpec {
            kind: bp_kind,
            size: size.max(1),
            condition,
            ..BreakpointSpec::default()
        };

        if let Some(parsed_addr) = parse_address_literal(trimmed) {
            let live_va = if is_static {
                self.static_to_live_va(parsed_addr)
            } else if self.live_module_base.is_some()
                && parsed_addr >= self.static_image_base
                && self
                    .live_module_size
                    .is_some_and(|sz| parsed_addr - self.static_image_base < sz)
                && self.live_module_base != Some(self.static_image_base)
            {
                // Auto-rebase static image VA into live VA across ASLR.
                self.static_to_live_va(parsed_addr)
            } else {
                parsed_addr
            };
            spec.address = Some(live_va);
        } else if trimmed.contains('!') {
            // Module-qualified symbol (e.g. `ntdll!NtClose`, `app!main`): ask live debugger first.
            if let Ok(sym) = sess.resolve_symbol(trimmed) {
                spec.address = Some(sym.address);
                spec.symbol = Some(format_resolved_symbol_name(&sym));
            } else {
                spec.symbol = Some(trimmed.to_string());
            }
        } else if let Ok(static_va) = resolve_static_symbol(trimmed) {
            spec.address = Some(self.static_to_live_va(static_va));
            spec.symbol = Some(trimmed.to_string());
        } else if let Ok(sym) = sess.resolve_symbol(trimmed) {
            spec.address = Some(sym.address);
            spec.symbol = Some(format_resolved_symbol_name(&sym));
        } else if let Some(stem) = Path::new(&self.file_name)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            && let Ok(sym) = sess.resolve_symbol(&format!("{stem}!{trimmed}"))
        {
            spec.address = Some(sym.address);
            spec.symbol = Some(format_resolved_symbol_name(&sym));
        } else {
            spec.symbol = Some(trimmed.to_string());
        }

        let bp = sess.add_breakpoint(spec).map_err(debug_err_to_cli)?;
        Ok(json!({
            "session_id": session_id,
            "breakpoint": self.format_bp_json(&bp),
        }))
    }

    fn resolve_live_address<F>(
        &self,
        sess: &dyn DebugSession,
        target: &str,
        is_static: bool,
        resolve_static_symbol: &F,
    ) -> Result<u64, CliError>
    where
        F: Fn(&str) -> Result<u64, CliError>,
    {
        let trimmed = target.trim();
        if let Some(addr) = parse_address_literal(trimmed) {
            return Ok(if is_static {
                self.static_to_live_va(addr)
            } else {
                addr
            });
        }
        if trimmed.contains('!')
            && let Ok(sym) = sess.resolve_symbol(trimmed)
        {
            return Ok(sym.address);
        }
        if let Ok(static_va) = resolve_static_symbol(trimmed) {
            return Ok(self.static_to_live_va(static_va));
        }
        if let Ok(sym) = sess.resolve_symbol(trimmed) {
            return Ok(sym.address);
        }
        Err(CliError::not_found(format!(
            "unable to resolve address or symbol '{trimmed}'"
        )))
    }
}

fn extract_exit_code(state: &ExecutionState, reason: &Option<StopReason>) -> Option<i64> {
    match (state, reason) {
        (ExecutionState::Exited { exit_code }, _) => *exit_code,
        (_, Some(StopReason::ProcessExited { exit_code })) => *exit_code,
        _ => None,
    }
}

fn collect_snapshot_registers(
    sess: &dyn DebugSession,
    snapshot: &SessionSnapshot,
    is_paused: bool,
    all_regs: bool,
) -> Vec<DebugRegisterSnapshotItem> {
    if !is_paused {
        return Vec::new();
    }
    let cats = if all_regs {
        parse_register_categories("all")
    } else {
        vec![RegisterCategory::General, RegisterCategory::Flags]
    };
    sess.read_registers(snapshot.active_thread_id, &cats)
        .unwrap_or_default()
        .into_iter()
        .map(|r| DebugRegisterSnapshotItem {
            name: r.name,
            category: format!("{:?}", r.category).to_ascii_lowercase(),
            bit_width: r.bit_width,
            value: r.value_u64.map(format_va),
            display: r.display,
        })
        .collect()
}

fn resolve_live_ip(
    snapshot: &SessionSnapshot,
    registers: &[DebugRegisterSnapshotItem],
) -> Option<u64> {
    snapshot.stop_address.or_else(|| {
        registers.iter().find_map(|r| {
            if matches!(r.name.to_ascii_lowercase().as_str(), "rip" | "eip" | "pc") {
                r.value.as_deref().and_then(parse_address_literal)
            } else {
                None
            }
        })
    })
}

fn attach_options_for_mode(minimal: bool) -> AttachOptions {
    AttachOptions {
        break_on_attach: !minimal,
        non_invasive: minimal,
        detach_on_exit: true,
        ..AttachOptions::default()
    }
}

fn format_resolved_symbol_name(sym: &gdk_api::debugger::ResolvedSymbol) -> String {
    match sym.module_name.as_deref().filter(|m| !m.is_empty()) {
        Some(m) => format!("{m}!{}", sym.name),
        None => sym.name.clone(),
    }
}

fn format_ip_symbol(info: &DebugIpInfo) -> Option<String> {
    let sym = info.symbol.as_deref()?;
    let base = match info.module.as_deref().filter(|m| !m.is_empty()) {
        Some(m) => format!("{m}!{sym}"),
        None => sym.to_string(),
    };
    match info.symbol_offset.as_deref() {
        Some(off) if off != "0x0" => Some(format!("{base}+{off}")),
        _ => Some(base),
    }
}

fn format_bp_kind_label(kind: BreakpointKind) -> String {
    match kind {
        BreakpointKind::Software => "software".to_string(),
        BreakpointKind::HardwareExecute => "hardware_execute".to_string(),
        BreakpointKind::HardwareWrite => "hardware_write".to_string(),
        BreakpointKind::HardwareReadWrite => "hardware_read_write".to_string(),
        BreakpointKind::HardwareIo => "hardware_io".to_string(),
        BreakpointKind::MemoryGuard => "memory_guard".to_string(),
        _ => "software".to_string(),
    }
}

fn format_bytes_spaced(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Normalizes a `StopReason` into a concise snake_case identifier plus optional structured detail.
pub fn normalize_stop_reason(reason: &Option<StopReason>) -> (Option<String>, Option<Value>) {
    let Some(r) = reason else {
        return (None, None);
    };
    match r {
        StopReason::InitialBreak => (Some("initial_break".to_string()), None),
        StopReason::UserBreak => (Some("manual_break".to_string()), None),
        StopReason::Breakpoint { breakpoint_id } => (
            Some("breakpoint".to_string()),
            breakpoint_id.map(|id| json!({ "breakpoint_id": id })),
        ),
        StopReason::SingleStep => (Some("single_step".to_string()), None),
        StopReason::Exception {
            code,
            name,
            first_chance,
        } => {
            let lower = name.to_ascii_lowercase();
            let label = if *code == 0xc000_0005
                || lower.contains("access_violation")
                || lower.contains("access violation")
            {
                "access_violation"
            } else {
                "exception"
            };
            (
                Some(label.to_string()),
                Some(json!({
                    "code": format_va(*code),
                    "name": name,
                    "first_chance": first_chance,
                })),
            )
        }
        StopReason::Signal { signal, name } => (
            Some("signal".to_string()),
            Some(json!({
                "signal": signal,
                "name": name,
            })),
        ),
        StopReason::ModuleEvent { module_name } => (
            Some("module_event".to_string()),
            Some(json!({ "module_name": module_name })),
        ),
        StopReason::ThreadEvent { thread_id } => (
            Some("thread_event".to_string()),
            Some(json!({ "thread_id": thread_id })),
        ),
        StopReason::ProcessExited { exit_code } => (
            Some("process_exited".to_string()),
            exit_code.map(|c| json!({ "exit_code": c })),
        ),
        StopReason::Other { description } => (
            Some("other".to_string()),
            Some(json!({ "description": description })),
        ),
        _ => (Some("unknown".to_string()), None),
    }
}

/// Returns a short lowercase label for an `ExecutionState`.
pub fn execution_state_label(state: &ExecutionState) -> &'static str {
    match state {
        ExecutionState::Disconnected => "detached",
        ExecutionState::Running => "running",
        ExecutionState::Paused => "paused",
        ExecutionState::Stepping => "stepping",
        ExecutionState::Exited { .. } => "exited",
        ExecutionState::Error { .. } => "error",
        _ => "unknown",
    }
}

/// Returns a concise human-readable label for a `StopReason`.
pub fn stop_reason_label(reason: &StopReason) -> String {
    match reason {
        StopReason::InitialBreak => "initial_break".to_string(),
        StopReason::UserBreak => "manual_break".to_string(),
        StopReason::Breakpoint { breakpoint_id } => match breakpoint_id {
            Some(id) => format!("breakpoint #{id}"),
            None => "breakpoint".to_string(),
        },
        StopReason::SingleStep => "single_step".to_string(),
        StopReason::Exception { name, code, .. } => {
            if *code == 0xc000_0005 {
                format!("access_violation (0x{code:08x})")
            } else if name.is_empty() {
                format!("exception 0x{code:08x}")
            } else {
                format!("exception {name} (0x{code:08x})")
            }
        }
        StopReason::Signal { name, signal } => format!("signal {name} ({signal})"),
        StopReason::ModuleEvent { module_name } => format!("module_event ({module_name})"),
        StopReason::ThreadEvent { thread_id } => format!("thread_event ({thread_id})"),
        StopReason::ProcessExited { exit_code } => match exit_code {
            Some(code) => format!("process_exited (code {code})"),
            None => "process_exited".to_string(),
        },
        StopReason::Other { description } => description.clone(),
        _ => "unknown".to_string(),
    }
}

/// Parses a CLI register category name into `RegisterCategory` values.
pub fn parse_register_categories(category: &str) -> Vec<RegisterCategory> {
    match category.trim().to_ascii_lowercase().as_str() {
        "fp" | "float" => vec![RegisterCategory::Float],
        "vec" | "vector" | "simd" => vec![RegisterCategory::Vector],
        "debug" | "dbg" => vec![RegisterCategory::Debug],
        "sys" | "system" | "control" => vec![RegisterCategory::Control, RegisterCategory::System],
        "all" => vec![
            RegisterCategory::General,
            RegisterCategory::Flags,
            RegisterCategory::Segment,
            RegisterCategory::Float,
            RegisterCategory::Vector,
            RegisterCategory::Debug,
            RegisterCategory::Control,
            RegisterCategory::System,
        ],
        _ => vec![
            RegisterCategory::General,
            RegisterCategory::Flags,
            RegisterCategory::Segment,
        ],
    }
}

/// Parses a CLI breakpoint kind string into `BreakpointKind`.
pub fn parse_breakpoint_kind(kind: &str) -> Result<BreakpointKind, CliError> {
    match kind.trim().to_ascii_lowercase().as_str() {
        "" | "sw" | "software" => Ok(BreakpointKind::Software),
        "hw" | "hw-exec" | "hardware" | "execute" => Ok(BreakpointKind::HardwareExecute),
        "write" | "hw-write" => Ok(BreakpointKind::HardwareWrite),
        "read" | "rw" | "hw-rw" | "read-write" => Ok(BreakpointKind::HardwareReadWrite),
        "io" => Ok(BreakpointKind::HardwareIo),
        "guard" | "memory-guard" => Ok(BreakpointKind::MemoryGuard),
        other => Err(CliError::invalid_usage(format!(
            "unsupported breakpoint kind '{other}'"
        ))),
    }
}

/// Parses a CLI step direction string into `StepKind`.
pub fn parse_step_kind(kind: &str) -> Result<StepKind, CliError> {
    match kind.trim().to_ascii_lowercase().as_str() {
        "in" | "into" => Ok(StepKind::Into),
        "over" => Ok(StepKind::Over),
        "out" => Ok(StepKind::Out),
        "inst" | "instruction" => Ok(StepKind::SingleInstruction),
        other => Err(CliError::invalid_usage(format!(
            "invalid step kind '{other}' (expected `in`, `over`, or `out`)"
        ))),
    }
}

/// Parses a hex byte string (allowing optional whitespace, `0x` prefixes, or commas).
pub fn parse_hex_bytes(raw: &str) -> Result<Vec<u8>, CliError> {
    let cleaned: String = raw
        .replace("0x", "")
        .replace("0X", "")
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',' && *c != '_' && *c != '-')
        .collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(2) {
        return Err(CliError::invalid_usage(format!(
            "invalid hex byte string '{raw}' (expected an even number of hex digits)"
        )));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).unwrap_or("");
        let byte = u8::from_str_radix(s, 16)
            .map_err(|_| CliError::invalid_usage(format!("invalid hex byte '{s}' in '{raw}'")))?;
        out.push(byte);
    }
    Ok(out)
}

/// Formats bytes as lowercase hex pairs (`90 90 c3`).
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn normalize_binary_key(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let stripped = raw
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| raw.strip_prefix(r"\\?\").map(str::to_owned))
        .unwrap_or_else(|| raw.into_owned());
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(stripped.replace('/', "\\").to_ascii_lowercase())
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from(stripped)
    }
}

fn match_target_module<'a>(
    modules: &'a [ModuleInfo],
    binary_path: &Path,
    file_name: &str,
) -> Option<&'a ModuleInfo> {
    let target_key = normalize_binary_key(binary_path);
    if let Some(exact) = modules.iter().find(|m| {
        m.path
            .as_deref()
            .is_some_and(|p| normalize_binary_key(Path::new(p)) == target_key)
    }) {
        return Some(exact);
    }
    let lower_name = file_name.to_ascii_lowercase();
    let stem = Path::new(file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    modules
        .iter()
        .find(|m| {
            let m_name = m.name.to_ascii_lowercase();
            if m_name == lower_name {
                return true;
            }
            if let Some(m_path) = m.path.as_deref()
                && let Some(m_file) = Path::new(m_path).file_name().and_then(|n| n.to_str())
                && m_file.to_ascii_lowercase() == lower_name
            {
                return true;
            }
            stem.as_deref().is_some_and(|st| {
                let m_stem = Path::new(&m.name)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_ascii_lowercase());
                m_stem.as_deref() == Some(st)
            })
        })
        .or_else(|| modules.first())
}

/// Resolves a PID or running process name to a numeric OS PID.
pub fn resolve_process_pid(target: &str) -> Result<u32, CliError> {
    let raw = target.trim();
    if raw.is_empty() {
        return Err(CliError::invalid_usage(
            "target PID or process name cannot be empty",
        ));
    }
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X"))
        && let Ok(pid) = u32::from_str_radix(hex, 16)
    {
        return Ok(pid);
    }
    if let Ok(pid) = raw.parse::<u32>() {
        return Ok(pid);
    }

    let procs = enumerate_running_processes();
    let exact: Vec<(u32, String)> = procs
        .iter()
        .filter(|(_, name)| name.eq_ignore_ascii_case(raw))
        .cloned()
        .collect();
    if exact.len() == 1 {
        return Ok(exact[0].0);
    }
    if exact.len() > 1 {
        let pids: Vec<String> = exact
            .iter()
            .map(|(p, n)| format!("{n} (pid {p})"))
            .collect();
        return Err(CliError::invalid_usage(format!(
            "multiple running processes match '{raw}': {}; specify a numeric PID",
            pids.join(", ")
        )));
    }

    let needle = raw.to_ascii_lowercase();
    let partial: Vec<(u32, String)> = procs
        .iter()
        .filter(|(_, name)| name.to_ascii_lowercase().contains(&needle))
        .cloned()
        .collect();
    if partial.len() == 1 {
        return Ok(partial[0].0);
    }
    if partial.len() > 1 {
        let pids: Vec<String> = partial
            .iter()
            .take(6)
            .map(|(p, n)| format!("{n} (pid {p})"))
            .collect();
        return Err(CliError::invalid_usage(format!(
            "multiple running processes match '{raw}': {}; specify a numeric PID",
            pids.join(", ")
        )));
    }

    Err(CliError::not_found(format!(
        "no running process matching '{raw}'"
    )))
}

#[cfg(target_os = "windows")]
fn enumerate_running_processes() -> Vec<(u32, String)> {
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const INVALID_HANDLE_VALUE: isize = -1;
    const MAX_PATH: usize = 260;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; MAX_PATH],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
        fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    let mut out = Vec::new();
    // SAFETY: Win32 Toolhelp snapshot APIs with properly sized PROCESSENTRY32W.dw_size;
    // the snapshot handle is validated before iteration and closed before returning.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return out;
        }
        let mut entry = ProcessEntry32W {
            dw_size: std::mem::size_of::<ProcessEntry32W>() as u32,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0; MAX_PATH],
        };
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                if entry.th32_process_id != 0 {
                    let end = entry
                        .sz_exe_file
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(MAX_PATH);
                    let name = String::from_utf16_lossy(&entry.sz_exe_file[..end]);
                    if !name.is_empty() {
                        out.push((entry.th32_process_id, name));
                    }
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

#[cfg(target_os = "linux")]
fn enumerate_running_processes() -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(name_os) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = name_os.parse::<u32>() else {
            continue;
        };
        if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
            let name = comm.trim().to_string();
            if !name.is_empty() {
                out.push((pid, name));
            }
        }
    }
    out
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn enumerate_running_processes() -> Vec<(u32, String)> {
    Vec::new()
}

/// Resolves the on-disk executable path for a running OS process ID.
#[cfg(target_os = "windows")]
pub fn query_process_image_path(pid: u32) -> Option<PathBuf> {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> isize;
        fn QueryFullProcessImageNameW(
            h_process: isize,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    // SAFETY: Win32 OpenProcess + QueryFullProcessImageNameW with an owned UTF-16
    // buffer whose length is passed via `lpdw_size`; the process handle is closed immediately.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 {
            return None;
        }
        let mut buf = vec![0u16; 32768];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok == 0 || size == 0 {
            return None;
        }
        let path = PathBuf::from(String::from_utf16_lossy(&buf[..size as usize]));
        path.is_file().then_some(path)
    }
}

/// Resolves the on-disk executable path for a running OS process ID.
#[cfg(target_os = "linux")]
pub fn query_process_image_path(pid: u32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .filter(|p| p.is_file())
}

/// Resolves the on-disk executable path for a running OS process ID.
#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn query_process_image_path(_pid: u32) -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use gdk_api::debugger::{
        Architecture, CommandOutput, DebugEngine, DebugResult, DisassembledInstruction,
        EngineCapabilities, ExpressionResult, MemoryReadResult, RegisterValue, ResolvedSymbol,
        TargetKind, TargetPlatform, ThreadInfo, ThreadState,
    };

    struct MockEngine;
    struct MockSession {
        state: Mutex<SessionSnapshot>,
        bps: Mutex<Vec<BreakpointInfo>>,
        mem: Mutex<Vec<u8>>,
        regs: Mutex<Vec<RegisterValue>>,
        sink: Arc<dyn DebugEventSink>,
    }

    impl DebugEngine for MockEngine {
        fn metadata(&self) -> EngineMetadata {
            EngineMetadata {
                id: "mock".to_string(),
                name: "Mock Debugger".to_string(),
                version: "1.0.0".to_string(),
                description: "In-memory test debugger".to_string(),
                author: "example".to_string(),
                plugin_id: Some("example.mock-dbg".to_string()),
                platforms: vec![TargetPlatform::Any],
                architectures: vec![Architecture::X86_64],
                capabilities: EngineCapabilities {
                    launch_process: true,
                    local_process: true,
                    software_breakpoints: true,
                    read_registers: true,
                    write_registers: true,
                    read_memory: true,
                    write_memory: true,
                    stack_trace: true,
                    modules: true,
                    threads: true,
                    raw_command: true,
                    expression_eval: true,
                    ..Default::default()
                },
            }
        }

        fn connect(
            &self,
            target: TargetConfig,
            sink: Arc<dyn DebugEventSink>,
        ) -> DebugResult<Box<dyn DebugSession>> {
            let target_name = match &target {
                TargetConfig::LaunchProcess { path, .. } => Some(path.clone()),
                TargetConfig::AttachProcess { pid, .. } => Some(format!("pid:{pid}")),
                _ => None,
            };
            let snap = SessionSnapshot {
                engine_id: "mock".to_string(),
                state: ExecutionState::Paused,
                target_kind: TargetKind::LocalProcess,
                pid: Some(4242),
                target_name,
                architecture: Architecture::X86_64,
                pointer_size: 8,
                active_thread_id: Some(1),
                stop_reason: Some(StopReason::InitialBreak),
                stop_address: Some(0x7ff7_4000_1000),
                extra: Default::default(),
            };
            sink.emit_event(DebugEvent::Attached {
                session: snap.clone(),
            });
            Ok(Box::new(MockSession {
                state: Mutex::new(snap),
                bps: Mutex::new(Vec::new()),
                mem: Mutex::new(vec![0x90, 0x90, 0xc3, 0xcc]),
                regs: Mutex::new(vec![
                    RegisterValue::from_u64("rip", RegisterCategory::General, 64, 0x7ff7_4000_1000),
                    RegisterValue::from_u64("rax", RegisterCategory::General, 64, 0x1234),
                    RegisterValue::from_u64("xmm0", RegisterCategory::Vector, 128, 0xdead_beef),
                    RegisterValue::from_u64("cr0", RegisterCategory::System, 64, 0x8005_0033),
                ]),
                sink,
            }))
        }
    }

    impl DebugSession for MockSession {
        fn state(&self) -> DebugResult<SessionSnapshot> {
            Ok(self.state.lock().unwrap().clone())
        }

        fn detach(&self) -> DebugResult<()> {
            self.state.lock().unwrap().state = ExecutionState::Disconnected;
            self.sink.emit_event(DebugEvent::Detached {});
            Ok(())
        }

        fn continue_execution(&self, _options: ContinueOptions) -> DebugResult<SessionSnapshot> {
            let mut st = self.state.lock().unwrap();
            let bp = self.bps.lock().unwrap().first().cloned();
            if let Some(bp) = bp {
                st.state = ExecutionState::Paused;
                st.stop_address = bp.address;
                st.stop_reason = Some(StopReason::Breakpoint {
                    breakpoint_id: Some(bp.id),
                });
                self.sink.emit_event(DebugEvent::BreakpointHit {
                    breakpoint_id: Some(bp.id),
                    thread_id: 1,
                    address: bp.address.unwrap_or(0),
                });
            } else {
                st.state = ExecutionState::Running;
            }
            Ok(st.clone())
        }

        fn add_breakpoint(&self, spec: BreakpointSpec) -> DebugResult<BreakpointInfo> {
            let mut bps = self.bps.lock().unwrap();
            let id = (bps.len() + 1) as u64;
            let bp = BreakpointInfo {
                id,
                address: spec.address,
                symbol: spec.symbol,
                kind: spec.kind,
                size: spec.size,
                enabled: spec.enabled,
                temporary: spec.temporary,
                resolved: spec.address.is_some(),
                hit_count: 0,
                thread_id: spec.thread_id,
                condition: spec.condition,
                command: spec.command,
            };
            bps.push(bp.clone());
            Ok(bp)
        }

        fn list_breakpoints(&self) -> DebugResult<Vec<BreakpointInfo>> {
            Ok(self.bps.lock().unwrap().clone())
        }

        fn remove_breakpoint(&self, id: u64) -> DebugResult<()> {
            self.bps.lock().unwrap().retain(|b| b.id != id);
            Ok(())
        }

        fn set_breakpoint_enabled(&self, id: u64, enabled: bool) -> DebugResult<BreakpointInfo> {
            let mut bps = self.bps.lock().unwrap();
            let bp = bps
                .iter_mut()
                .find(|b| b.id == id)
                .ok_or_else(|| DebugError::new(DebugErrorCode::NotFound, "bp not found"))?;
            bp.enabled = enabled;
            Ok(bp.clone())
        }

        fn break_execution(&self) -> DebugResult<SessionSnapshot> {
            let mut st = self.state.lock().unwrap();
            st.state = ExecutionState::Paused;
            st.stop_reason = Some(StopReason::UserBreak);
            self.sink.emit_event(DebugEvent::StateChanged {
                session: st.clone(),
            });
            Ok(st.clone())
        }

        fn step(&self, _kind: StepKind, _thread_id: Option<u64>) -> DebugResult<SessionSnapshot> {
            let mut st = self.state.lock().unwrap();
            st.state = ExecutionState::Paused;
            st.stop_address = st.stop_address.map(|a| a + 1);
            st.stop_reason = Some(StopReason::SingleStep);
            self.sink.emit_event(DebugEvent::SingleStep {
                thread_id: 1,
                address: st.stop_address.unwrap_or(0),
            });
            Ok(st.clone())
        }

        fn read_registers(
            &self,
            _thread_id: Option<u64>,
            categories: &[RegisterCategory],
        ) -> DebugResult<Vec<RegisterValue>> {
            let regs = self.regs.lock().unwrap();
            if categories.is_empty() {
                return Ok(regs.clone());
            }
            Ok(regs
                .iter()
                .filter(|r| categories.contains(&r.category))
                .cloned()
                .collect())
        }

        fn write_register(
            &self,
            _thread_id: Option<u64>,
            register: RegisterWrite,
        ) -> DebugResult<()> {
            let mut regs = self.regs.lock().unwrap();
            if let Some(r) = regs
                .iter_mut()
                .find(|r| r.name.eq_ignore_ascii_case(&register.name))
            {
                let v = register.value_u64.unwrap_or(0);
                r.value_u64 = Some(v);
                r.display = format_va(v);
            }
            Ok(())
        }

        fn read_memory(&self, address: u64, size: usize) -> DebugResult<MemoryReadResult> {
            let mem = self.mem.lock().unwrap();
            let bytes = mem.iter().copied().take(size).collect();
            Ok(MemoryReadResult {
                address,
                address_space: Default::default(),
                bytes,
                partial: false,
            })
        }

        fn write_memory(&self, _address: u64, bytes: &[u8]) -> DebugResult<usize> {
            let mut mem = self.mem.lock().unwrap();
            let n = bytes.len().min(mem.len());
            mem[..n].copy_from_slice(&bytes[..n]);
            Ok(n)
        }

        fn list_modules(&self) -> DebugResult<Vec<ModuleInfo>> {
            Ok(vec![ModuleInfo {
                name: "example.exe".to_string(),
                path: Some(r"C:\targets\example.exe".to_string()),
                base: 0x7ff7_4000_0000,
                size: 0x5_0000,
                entry_point: Some(0x7ff7_4000_1000),
                timestamp: None,
                checksum: None,
                symbols_loaded: true,
                symbol_file: None,
            }])
        }

        fn list_threads(&self) -> DebugResult<Vec<ThreadInfo>> {
            Ok(vec![ThreadInfo {
                id: 1,
                engine_index: Some(0),
                name: Some("main".to_string()),
                state: ThreadState::Stopped,
                is_current: true,
                instruction_pointer: Some(0x7ff7_4000_1000),
                stack_pointer: Some(0x1000),
                frame_pointer: None,
                teb_or_tls: None,
                start_address: None,
                suspend_count: None,
            }])
        }

        fn stack_trace(
            &self,
            _thread_id: Option<u64>,
            _max_frames: usize,
        ) -> DebugResult<Vec<StackFrame>> {
            Ok(vec![StackFrame {
                index: 0,
                instruction_pointer: 0x7ff7_4000_1234,
                return_address: None,
                frame_pointer: None,
                stack_pointer: None,
                module_name: Some("example.exe".to_string()),
                symbol_name: Some("main".to_string()),
                symbol_offset: Some(0),
                source_file: None,
                source_line: None,
            }])
        }

        fn symbol_at(&self, address: u64) -> DebugResult<Option<ResolvedSymbol>> {
            if address == 0x7ff7_4000_1234 {
                Ok(Some(ResolvedSymbol {
                    name: "main".to_string(),
                    module_name: Some("example.exe".to_string()),
                    address,
                    offset: 0,
                    size: None,
                }))
            } else {
                Ok(None)
            }
        }

        fn disassemble(
            &self,
            address: u64,
            count: usize,
        ) -> DebugResult<Vec<DisassembledInstruction>> {
            let mut out = Vec::new();
            for i in 0..count.min(3) {
                let addr = address + (i as u64);
                out.push(DisassembledInstruction {
                    address: addr,
                    bytes: vec![0x90],
                    mnemonic: "nop".to_string(),
                    operands: String::new(),
                    symbol: (addr == 0x7ff7_4000_1234).then(|| "example.exe!main".to_string()),
                });
            }
            Ok(out)
        }

        fn evaluate_expression(
            &self,
            expression: &str,
            _thread_id: Option<u64>,
        ) -> DebugResult<ExpressionResult> {
            Ok(ExpressionResult {
                value_u64: Some(0x42),
                display: format!("{expression} = 0x42"),
                type_name: Some("u64".to_string()),
                raw_bytes: Vec::new(),
            })
        }

        fn execute(&self, command: &str) -> DebugResult<CommandOutput> {
            Ok(CommandOutput {
                output: format!("executed: {command}"),
                exit_code: Some(0),
                structured: None,
            })
        }
    }

    #[test]
    fn headless_debugger_host_rebases_breakpoints_and_inspects_state() {
        let mut reg = DebuggerBackendRegistry::new();
        reg.register(Arc::new(MockEngine));
        let mut host = HeadlessDebuggerHost::with_registry(
            reg,
            PathBuf::from(r"C:\targets\example.exe"),
            0x0001_4000_0000,
        );

        let resolve_sym = |s: &str| -> Result<u64, CliError> {
            if s == "main" {
                Ok(0x0001_4000_1234)
            } else {
                Err(CliError::not_found("not found"))
            }
        };

        let launched = host
            .handle_request(
                DebugRequest::Launch {
                    path: r"C:\targets\example.exe".to_string(),
                    args: vec![],
                    cwd: None,
                    break_on_entry: true,
                    engine: None,
                },
                "s-test",
                resolve_sym,
            )
            .expect("launch succeeds");
        assert_eq!(launched["attached"], true);
        assert_eq!(launched["rebased"], true);
        assert_eq!(launched["ip"], "0x7ff740001000");
        assert_eq!(launched["static_ip"], "0x140001000");

        // Symbol breakpoint is auto-rebased from static VA 0x140001234 -> live VA 0x7ff740001234.
        let bp_added = host
            .handle_request(
                DebugRequest::BpAdd {
                    target: "main".to_string(),
                    kind: "sw".to_string(),
                    size: 1,
                    condition: None,
                    is_static: false,
                },
                "s-test",
                resolve_sym,
            )
            .expect("bp add succeeds");
        assert_eq!(bp_added["breakpoint"]["address"], "0x7ff740001234");
        assert_eq!(bp_added["breakpoint"]["static_address"], "0x140001234");

        // Continue --wait hits the breakpoint and returns a full composite DebugStopSnapshot.
        let stopped = host
            .handle_request(
                DebugRequest::Continue {
                    wait: true,
                    timeout_ms: Some(1000),
                    all_regs: false,
                },
                "s-test",
                resolve_sym,
            )
            .expect("continue succeeds");
        assert_eq!(stopped["state"], "paused");
        assert_eq!(stopped["execution_state"], "paused");
        assert_eq!(stopped["stop_reason"], "breakpoint");
        assert_eq!(stopped["hit_breakpoint"]["id"], 1);
        assert_eq!(stopped["hit_breakpoint"]["kind"], "software");
        assert_eq!(stopped["hit_breakpoint"]["address"], "0x7ff740001234");
        assert_eq!(stopped["hit_breakpoint"]["static_address"], "0x140001234");
        assert_eq!(stopped["hit_breakpoint"]["symbol"], "main");
        assert_eq!(stopped["ip"], "0x7ff740001234");
        assert_eq!(stopped["static_ip"], "0x140001234");
        assert_eq!(stopped["ip_symbol"], "example.exe!main");
        assert_eq!(stopped["ip_info"]["address"], "0x7ff740001234");
        assert_eq!(stopped["ip_info"]["static_address"], "0x140001234");
        assert_eq!(stopped["ip_info"]["symbol"], "main");
        // Default registers include GP only, not vector/system.
        let gp_regs = stopped["registers"].as_array().unwrap();
        assert!(gp_regs.iter().any(|r| r["name"] == "rip"));
        assert!(!gp_regs.iter().any(|r| r["name"] == "xmm0"));
        assert_eq!(stopped["stack"][0]["symbol_name"], "main");
        assert_eq!(stopped["stack"][0]["static_ip"], "0x140001234");
        assert_eq!(stopped["disassembly"][0]["address"], "0x7ff740001234");
        assert_eq!(stopped["disassembly"][0]["is_current_ip"], true);
        assert!(!stopped["recent_events"].as_array().unwrap().is_empty());

        // `status --all-regs` includes vector & system registers.
        let status_all = host
            .handle_request(
                DebugRequest::Status { all_regs: true },
                "s-test",
                resolve_sym,
            )
            .expect("status --all-regs succeeds");
        let all_regs = status_all["registers"].as_array().unwrap();
        assert!(all_regs.iter().any(|r| r["name"] == "xmm0"));
        assert!(all_regs.iter().any(|r| r["name"] == "cr0"));

        // Step returns single_step stop snapshot with updated IP.
        let stepped = host
            .handle_request(
                DebugRequest::Step {
                    kind: "in".to_string(),
                    thread_id: None,
                    all_regs: false,
                },
                "s-test",
                resolve_sym,
            )
            .expect("step succeeds");
        assert_eq!(stepped["stop_reason"], "single_step");
        assert_eq!(stepped["ip"], "0x7ff740001235");

        // Removing the breakpoint and running `continue --wait --timeout 50ms` times out cleanly
        // without terminating or pausing the running target.
        host.handle_request(DebugRequest::BpRemove { id: 1 }, "s-test", resolve_sym)
            .expect("bp remove succeeds");
        let timed_out = host
            .handle_request(
                DebugRequest::Continue {
                    wait: true,
                    timeout_ms: Some(60),
                    all_regs: false,
                },
                "s-test",
                resolve_sym,
            )
            .expect("timeout is non-destructive");
        assert_eq!(timed_out["timed_out"], true);
        assert_eq!(timed_out["execution_state"], "running");
        assert!(timed_out["registers"].as_array().unwrap().is_empty());

        // Explicit `break` pauses target and reports `manual_break`.
        let broken = host
            .handle_request(
                DebugRequest::Break { all_regs: false },
                "s-test",
                resolve_sym,
            )
            .expect("break succeeds");
        assert_eq!(broken["execution_state"], "paused");
        assert_eq!(broken["stop_reason"], "manual_break");
        assert_eq!(broken["timed_out"], false);

        // Normalize access violation stop reason cleanly.
        let (av_reason, av_detail) = normalize_stop_reason(&Some(StopReason::Exception {
            code: 0xc000_0005,
            name: "STATUS_ACCESS_VIOLATION".to_string(),
            first_chance: true,
        }));
        assert_eq!(av_reason.as_deref(), Some("access_violation"));
        assert_eq!(av_detail.unwrap()["code"], "0xc0000005");

        // Backtrace frames include static_ip.
        let bt = host
            .handle_request(
                DebugRequest::Backtrace {
                    max_frames: 16,
                    thread_id: None,
                },
                "s-test",
                resolve_sym,
            )
            .expect("bt succeeds");
        assert_eq!(bt["frames"][0]["static_ip"], "0x140001234");

        // Memory read & write work.
        let mem = host
            .handle_request(
                DebugRequest::MemRead {
                    target: "0x140001000".to_string(),
                    size: 4,
                    is_static: true,
                },
                "s-test",
                resolve_sym,
            )
            .expect("mem read succeeds");
        assert_eq!(mem["address"], "0x7ff740001000");
        assert_eq!(mem["hex"], "9090c3cc");
    }

    #[test]
    fn missing_engine_returns_remediation_hint() {
        let mut host = HeadlessDebuggerHost::with_registry(
            DebuggerBackendRegistry::new(),
            PathBuf::from("example.exe"),
            0x0001_4000_0000,
        );
        let err = host
            .handle_request(
                DebugRequest::Launch {
                    path: "example.exe".to_string(),
                    args: vec![],
                    cwd: None,
                    break_on_entry: true,
                    engine: None,
                },
                "s-test",
                |_| Err(CliError::not_found("none")),
            )
            .unwrap_err();
        assert_eq!(err.remediation.as_deref(), Some(NO_ENGINE_REMEDIATION));
    }
}
