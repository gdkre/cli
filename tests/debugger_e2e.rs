use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use gdk_api::debugger::{
    Architecture, BreakpointInfo, BreakpointSpec, CommandOutput, ContinueOptions, DebugEngine,
    DebugError, DebugErrorCode, DebugEvent, DebugEventSink, DebugResult, DebugSession,
    DebuggerBackendRegistry, DisassembledInstruction, EngineCapabilities, EngineMetadata,
    ExecutionState, ExpressionResult, MemoryReadResult, ModuleInfo, RegisterCategory,
    RegisterValue, RegisterWrite, ResolvedSymbol, SessionSnapshot, StackFrame, StepKind,
    StopReason, TargetConfig, TargetKind, TargetPlatform, ThreadInfo, ThreadState,
};
use gdk_cli::output::CliError;
use gdk_cli::session::debugger::HeadlessDebuggerHost;
use gdk_cli::session::protocol::{DebugRequest, WorkerRequest, WorkerRequestEnvelope};
use serde_json::{Value, json};

fn gdk_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gdk"));
    cmd.env_remove("GDK_API_KEY")
        .env_remove("GDK_LEASE_TOKEN")
        .env_remove("GDK_CLOUD_TOKEN")
        .env_remove("GDK_LICENSE_FILE")
        .env_remove("GDK_BASE_URL")
        .env_remove("GDK_DATA_DIR")
        .env_remove("GDK_SETTINGS_PATH")
        .env_remove("GDK_ENGINE_VERSION")
        .env_remove("GDK_ENGINE_PATH")
        .env_remove("GDK_VELOPACK_DIR")
        .env_remove("GDK_HOME")
        .env_remove("GDK_SESSION")
        .env_remove("GDK_DAEMON_IDLE_SECS");
    cmd
}

struct AsyncMockEngine;

struct AsyncMockSession {
    state: Arc<Mutex<SessionSnapshot>>,
    bps: Arc<Mutex<Vec<BreakpointInfo>>>,
    regs: Arc<Mutex<Vec<RegisterValue>>>,
    sink: Arc<dyn DebugEventSink>,
}

impl DebugEngine for AsyncMockEngine {
    fn metadata(&self) -> EngineMetadata {
        EngineMetadata {
            id: "mock".to_string(),
            name: "Async Mock Debugger".to_string(),
            version: "1.0.0".to_string(),
            description: "Cross-platform mock debugger engine for CLI E2E tests".to_string(),
            author: "example".to_string(),
            plugin_id: Some("example.mock-dbg".to_string()),
            platforms: vec![TargetPlatform::Any],
            architectures: vec![Architecture::X86_64],
            capabilities: EngineCapabilities {
                launch_process: true,
                local_process: true,
                async_break: true,
                step_into: true,
                step_over: true,
                step_out: true,
                software_breakpoints: true,
                read_registers: true,
                write_registers: true,
                read_memory: true,
                stack_trace: true,
                modules: true,
                threads: true,
                symbols: true,
                disassemble: true,
                raw_command: true,
                expression_eval: true,
                event_stream: true,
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
            active_thread_id: Some(7),
            stop_reason: Some(StopReason::InitialBreak),
            stop_address: Some(0x7ff7_4000_1000),
            extra: Default::default(),
        };
        sink.emit_event(DebugEvent::Attached {
            session: snap.clone(),
        });
        Ok(Box::new(AsyncMockSession {
            state: Arc::new(Mutex::new(snap)),
            bps: Arc::new(Mutex::new(Vec::new())),
            regs: Arc::new(Mutex::new(vec![
                RegisterValue::from_u64("rip", RegisterCategory::General, 64, 0x7ff7_4000_1000),
                RegisterValue::from_u64(
                    "rsp",
                    RegisterCategory::General,
                    64,
                    0x0000_00ab_0000_f000,
                ),
                RegisterValue::from_u64("rax", RegisterCategory::General, 64, 0x1337),
                RegisterValue::from_u64("efl", RegisterCategory::Flags, 32, 0x246),
                RegisterValue::from_u64("xmm0", RegisterCategory::Vector, 128, 0xcafe_babe),
                RegisterValue::from_u64("cr0", RegisterCategory::System, 64, 0x8005_0033),
            ])),
            sink,
        }))
    }
}

impl DebugSession for AsyncMockSession {
    fn state(&self) -> DebugResult<SessionSnapshot> {
        Ok(self.state.lock().unwrap().clone())
    }

    fn detach(&self) -> DebugResult<()> {
        self.state.lock().unwrap().state = ExecutionState::Disconnected;
        self.sink.emit_event(DebugEvent::Detached {});
        Ok(())
    }

    fn terminate(&self) -> DebugResult<()> {
        self.detach()
    }

    fn continue_execution(&self, _options: ContinueOptions) -> DebugResult<SessionSnapshot> {
        let mut st = self.state.lock().unwrap();
        st.state = ExecutionState::Running;
        st.stop_reason = None;
        let running_snap = st.clone();
        drop(st);

        self.sink.emit_event(DebugEvent::Running {});

        // If an enabled breakpoint exists, trigger it asynchronously from a worker thread
        // so blocking `wait` / `continue --wait` exercises real event-driven waiting.
        let hit_target = self.bps.lock().unwrap().iter().find(|b| b.enabled).cloned();
        if let Some(bp) = hit_target {
            let state_bg = Arc::clone(&self.state);
            let bps_bg = Arc::clone(&self.bps);
            let regs_bg = Arc::clone(&self.regs);
            let sink_bg = Arc::clone(&self.sink);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(45));
                let addr = bp.address.unwrap_or(0x7ff7_4000_1234);
                {
                    let mut bps = bps_bg.lock().unwrap();
                    if let Some(entry) = bps.iter_mut().find(|b| b.id == bp.id) {
                        entry.hit_count += 1;
                    }
                }
                {
                    let mut regs = regs_bg.lock().unwrap();
                    if let Some(rip) = regs.iter_mut().find(|r| r.name == "rip") {
                        rip.value_u64 = Some(addr);
                        rip.display = format!("0x{addr:x}");
                    }
                }
                let updated = {
                    let mut st = state_bg.lock().unwrap();
                    st.state = ExecutionState::Paused;
                    st.stop_address = Some(addr);
                    st.stop_reason = Some(StopReason::Breakpoint {
                        breakpoint_id: Some(bp.id),
                    });
                    st.clone()
                };
                sink_bg.emit_event(DebugEvent::ModuleLoaded {
                    module: ModuleInfo {
                        name: "helper.dll".to_string(),
                        path: Some(r"C:\targets\helper.dll".to_string()),
                        base: 0x7ffa_1000_0000,
                        size: 0x1_0000,
                        entry_point: None,
                        timestamp: None,
                        checksum: None,
                        symbols_loaded: false,
                        symbol_file: None,
                    },
                });
                sink_bg.emit_event(DebugEvent::BreakpointHit {
                    breakpoint_id: Some(bp.id),
                    thread_id: 7,
                    address: addr,
                });
                sink_bg.emit_event(DebugEvent::StateChanged { session: updated });
            });
        }

        Ok(running_snap)
    }

    fn break_execution(&self) -> DebugResult<SessionSnapshot> {
        let mut st = self.state.lock().unwrap();
        st.state = ExecutionState::Paused;
        st.stop_reason = Some(StopReason::UserBreak);
        let snap = st.clone();
        self.sink.emit_event(DebugEvent::StateChanged {
            session: snap.clone(),
        });
        Ok(snap)
    }

    fn step(&self, _kind: StepKind, _thread_id: Option<u64>) -> DebugResult<SessionSnapshot> {
        let mut st = self.state.lock().unwrap();
        st.state = ExecutionState::Paused;
        let next_ip = st.stop_address.unwrap_or(0x7ff7_4000_1234) + 3;
        st.stop_address = Some(next_ip);
        st.stop_reason = Some(StopReason::SingleStep);
        if let Some(rip) = self
            .regs
            .lock()
            .unwrap()
            .iter_mut()
            .find(|r| r.name == "rip")
        {
            rip.value_u64 = Some(next_ip);
            rip.display = format!("0x{next_ip:x}");
        }
        let snap = st.clone();
        self.sink.emit_event(DebugEvent::SingleStep {
            thread_id: 7,
            address: next_ip,
        });
        Ok(snap)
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

    fn list_breakpoints(&self) -> DebugResult<Vec<BreakpointInfo>> {
        Ok(self.bps.lock().unwrap().clone())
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

    fn write_register(&self, _thread_id: Option<u64>, register: RegisterWrite) -> DebugResult<()> {
        let mut regs = self.regs.lock().unwrap();
        if let Some(r) = regs
            .iter_mut()
            .find(|r| r.name.eq_ignore_ascii_case(&register.name))
        {
            let v = register.value_u64.unwrap_or(0);
            r.value_u64 = Some(v);
            r.display = format!("0x{v:x}");
        }
        Ok(())
    }

    fn read_memory(&self, address: u64, size: usize) -> DebugResult<MemoryReadResult> {
        let bytes = vec![0x90u8; size.min(64)];
        Ok(MemoryReadResult {
            address,
            address_space: Default::default(),
            bytes,
            partial: false,
        })
    }

    fn list_modules(&self) -> DebugResult<Vec<ModuleInfo>> {
        Ok(vec![ModuleInfo {
            name: "example.exe".to_string(),
            path: Some("/tmp/example.exe".to_string()),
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
            id: 7,
            engine_index: Some(0),
            name: Some("main".to_string()),
            state: ThreadState::Stopped,
            is_current: true,
            instruction_pointer: self.state.lock().unwrap().stop_address,
            stack_pointer: Some(0x0000_00ab_0000_f000),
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
        let ip = self
            .state
            .lock()
            .unwrap()
            .stop_address
            .unwrap_or(0x7ff7_4000_1234);
        Ok(vec![
            StackFrame {
                index: 0,
                instruction_pointer: ip,
                return_address: Some(0x7ff7_4000_1050),
                frame_pointer: None,
                stack_pointer: Some(0x0000_00ab_0000_f000),
                module_name: Some("example.exe".to_string()),
                symbol_name: Some("main".to_string()),
                symbol_offset: Some(ip.saturating_sub(0x7ff7_4000_1234)),
                source_file: Some("main.c".to_string()),
                source_line: Some(42),
            },
            StackFrame {
                index: 1,
                instruction_pointer: 0x7ff7_4000_1050,
                return_address: None,
                frame_pointer: None,
                stack_pointer: Some(0x0000_00ab_0000_f040),
                module_name: Some("example.exe".to_string()),
                symbol_name: Some("entry".to_string()),
                symbol_offset: Some(0x50),
                source_file: None,
                source_line: None,
            },
        ])
    }

    fn symbol_at(&self, address: u64) -> DebugResult<Option<ResolvedSymbol>> {
        if (0x7ff7_4000_1234..0x7ff7_4000_1300).contains(&address) {
            Ok(Some(ResolvedSymbol {
                name: "main".to_string(),
                module_name: Some("example.exe".to_string()),
                address: 0x7ff7_4000_1234,
                offset: address - 0x7ff7_4000_1234,
                size: Some(0xcc),
            }))
        } else if address == 0x7ff7_4000_1000 {
            Ok(Some(ResolvedSymbol {
                name: "entry".to_string(),
                module_name: Some("example.exe".to_string()),
                address: 0x7ff7_4000_1000,
                offset: 0,
                size: Some(0x80),
            }))
        } else {
            Ok(None)
        }
    }

    fn disassemble(&self, address: u64, count: usize) -> DebugResult<Vec<DisassembledInstruction>> {
        let mut out = Vec::new();
        let templates = [
            (vec![0x48, 0x89, 0xe5], "mov", "rbp, rsp"),
            (vec![0x48, 0x83, 0xec, 0x20], "sub", "rsp, 0x20"),
            (vec![0x31, 0xc0], "xor", "eax, eax"),
            (vec![0xc3], "ret", ""),
        ];
        let mut cursor = address;
        for (bytes, mnem, ops) in templates.iter().take(count.min(4)) {
            let len = bytes.len() as u64;
            out.push(DisassembledInstruction {
                address: cursor,
                bytes: bytes.clone(),
                mnemonic: (*mnem).to_string(),
                operands: (*ops).to_string(),
                symbol: (cursor == 0x7ff7_4000_1234).then(|| "example.exe!main".to_string()),
            });
            cursor += len;
        }
        Ok(out)
    }

    fn evaluate_expression(
        &self,
        expression: &str,
        _thread_id: Option<u64>,
    ) -> DebugResult<ExpressionResult> {
        Ok(ExpressionResult {
            value_u64: Some(0x133f),
            display: format!("{expression} = 0x133f"),
            type_name: Some("u64".to_string()),
            raw_bytes: Vec::new(),
        })
    }

    fn execute(&self, command: &str) -> DebugResult<CommandOutput> {
        Ok(CommandOutput {
            output: format!("mock output for `{command}`"),
            exit_code: Some(0),
            structured: None,
        })
    }
}

struct MockDebuggerBridge {
    stop: Arc<AtomicBool>,
    read_only: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    daemon_dir: PathBuf,
    pid: u32,
}

impl MockDebuggerBridge {
    fn start(daemon_dir: &Path) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let token = "tok-dbg-e2e-123".to_string();
        let pid = std::process::id();
        let session_id = format!("desktop-{pid}");

        let desc = gdk_install::DesktopSessionDescriptor {
            id: session_id.clone(),
            name: Some("dbg-e2e".to_string()),
            pid,
            addr,
            token: token.clone(),
            window_label: "GDK - example.exe".to_string(),
            binary: "/tmp/example.exe".to_string(),
            binary_sha256: String::new(),
            binary_revision: String::new(),
            project: None,
            project_revision: None,
            engine_version: "0.2.1".to_string(),
            architecture: "X64".to_string(),
            bitness: 64,
            read_only: false,
            attachable: true,
            dirty: false,
            edit_count: 0,
            debugger_attached: false,
            debug_permissions: gdk_install::DebugPermissions::full(),
            started_at: 1_700_000_000,
            updated_at: 1_700_000_001,
        };
        gdk_install::write_desktop_session(daemon_dir, &desc).unwrap();

        let mut reg = DebuggerBackendRegistry::new();
        reg.register(Arc::new(AsyncMockEngine));
        let host = Arc::new(Mutex::new(HeadlessDebuggerHost::with_registry(
            reg,
            PathBuf::from("/tmp/example.exe"),
            0x0001_4000_0000,
        )));

        let stop = Arc::new(AtomicBool::new(false));
        let read_only = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let ro_bg = Arc::clone(&read_only);
        let sid_bg = session_id.clone();

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let read_s = stream.try_clone().unwrap();
                        let mut reader = BufReader::new(read_s);
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let env: WorkerRequestEnvelope = serde_json::from_str(&line).unwrap();
                        let resp = if env.token != token {
                            json!({
                                "ok": false,
                                "error": {
                                    "exit_code": 3,
                                    "code": "auth_required",
                                    "message": "invalid token"
                                }
                            })
                        } else {
                            let is_ro = ro_bg.load(Ordering::Acquire);
                            match env.request {
                                WorkerRequest::Ping => {
                                    let attached = host.lock().unwrap().is_attached();
                                    json!({
                                        "ok": true,
                                        "debugger_attached": attached,
                                        "data": {
                                            "ok": true,
                                            "kind": "desktop",
                                            "session_id": sid_bg,
                                            "pid": pid,
                                            "name": "dbg-e2e",
                                            "window_label": "GDK - example.exe",
                                            "binary": "/tmp/example.exe",
                                            "engine_version": "0.2.1",
                                            "architecture": "X64",
                                            "bitness": 64,
                                            "read_only": is_ro,
                                            "dirty": false,
                                            "edit_count": 0,
                                            "debugger_attached": attached,
                                            "started_at": 1_700_000_000u64,
                                        }
                                    })
                                }
                                WorkerRequest::Debug { request } => {
                                    let is_mut = !matches!(
                                        request,
                                        DebugRequest::Engines
                                            | DebugRequest::Status { .. }
                                            | DebugRequest::BpList
                                            | DebugRequest::Regs { .. }
                                            | DebugRequest::MemRead { .. }
                                            | DebugRequest::MemRegions
                                            | DebugRequest::Backtrace { .. }
                                            | DebugRequest::Threads
                                            | DebugRequest::Modules
                                            | DebugRequest::Eval { .. }
                                    );
                                    if is_ro && is_mut {
                                        json!({
                                            "ok": false,
                                            "error": {
                                                "exit_code": 2,
                                                "code": "read_only",
                                                "message": "session is read-only",
                                                "remediation": "Disable read-only mode to control the debugger."
                                            }
                                        })
                                    } else {
                                        let mut guard = host.lock().unwrap();
                                        match guard.handle_request_with_context(
                                            request,
                                            &sid_bg,
                                            |sym| match sym {
                                                "main" => Ok(0x0001_4000_1234),
                                                "entry" => Ok(0x0001_4000_1000),
                                                _ => Err(CliError::not_found(format!(
                                                    "symbol '{sym}' not found"
                                                ))),
                                            },
                                            |static_va| match static_va {
                                                0x0001_4000_1234 => Some(("main".to_string(), 0)),
                                                0x0001_4000_1000 => Some(("entry".to_string(), 0)),
                                                _ => None,
                                            },
                                        ) {
                                            Ok(data) => json!({
                                                "ok": true,
                                                "debugger_attached": guard.is_attached(),
                                                "data": data,
                                            }),
                                            Err(err) => json!({
                                                "ok": false,
                                                "debugger_attached": guard.is_attached(),
                                                "error": {
                                                    "exit_code": err.exit_code.code(),
                                                    "code": err.code,
                                                    "message": err.message,
                                                    "remediation": err.remediation,
                                                }
                                            }),
                                        }
                                    }
                                }
                                other => json!({
                                    "ok": false,
                                    "error": {
                                        "exit_code": 5,
                                        "code": "runtime_failure",
                                        "message": format!("unexpected request: {other:?}")
                                    }
                                }),
                            }
                        };
                        let mut out = serde_json::to_string(&resp).unwrap();
                        out.push('\n');
                        let _ = stream.write_all(out.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            stop,
            read_only,
            handle: Some(handle),
            daemon_dir: daemon_dir.to_path_buf(),
            pid,
        }
    }

    fn set_read_only(&self, ro: bool) {
        self.read_only.store(ro, Ordering::Release);
    }
}

impl Drop for MockDebuggerBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        gdk_install::remove_desktop_session(&self.daemon_dir, self.pid);
    }
}

fn run_json(data_dir: &str, args: &[&str]) -> (i32, Value) {
    let mut full = vec!["--json", "--data-dir", data_dir];
    full.extend_from_slice(args);
    let out = gdk_bin().args(&full).output().unwrap();
    assert!(
        out.stderr.is_empty(),
        "expected empty stderr in --json mode for {:?}, got: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    let code = out.status.code().unwrap_or(-1);
    let val: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON for {:?}: {e}\nstdout={}",
            args,
            String::from_utf8_lossy(&out.stdout)
        )
    });
    (code, val)
}

#[test]
fn dbg_composite_stop_snapshot_blocking_wait_timeout_and_readonly_e2e() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();
    let daemon_dir = data.path().join("daemon");
    let bridge = MockDebuggerBridge::start(&daemon_dir);

    // 1. Validate `DebugStopSnapshot` schemas for stop-returning commands.
    for cmd_key in [
        "dbg.status",
        "dbg.wait",
        "dbg.continue",
        "dbg.step",
        "dbg.break",
    ] {
        let (code, v) = run_json(d, &["schema", cmd_key]);
        assert_eq!(code, 0, "schema {cmd_key} failed");
        let schema_str = serde_json::to_string(&v["data"]["schema"]).unwrap();
        for field in [
            "execution_state",
            "stop_reason",
            "hit_breakpoint",
            "active_thread_id",
            "ip_info",
            "registers",
            "stack",
            "disassembly",
            "recent_events",
            "timed_out",
        ] {
            assert!(
                schema_str.contains(field),
                "schema for {cmd_key} missing field '{field}'"
            );
        }
    }

    // 2. Discover debugger engine via `gdk dbg engines --json`.
    let (code, engines) = run_json(d, &["dbg", "engines"]);
    assert_eq!(code, 0);
    assert_eq!(engines["data"]["engines"][0]["id"], "mock");

    // 3. Launch target and inspect initial break composite snapshot.
    let (code, launched) = run_json(
        d,
        &["dbg", "launch", "/tmp/example.exe", "--break-on-entry"],
    );
    assert_eq!(code, 0);
    assert_eq!(launched["data"]["execution_state"], "paused");
    assert_eq!(launched["data"]["stop_reason"], "initial_break");
    assert_eq!(launched["data"]["ip"], "0x7ff740001000");
    assert_eq!(launched["data"]["static_ip"], "0x140001000");
    assert_eq!(launched["data"]["rebased"], true);
    assert_eq!(launched["data"]["ip_symbol"], "example.exe!entry");

    // 4. Add breakpoint by symbol (`main`) -> auto-rebased across ASLR.
    let (code, bp) = run_json(d, &["dbg", "bp", "add", "main"]);
    assert_eq!(code, 0);
    assert_eq!(bp["data"]["breakpoint"]["id"], 1);
    assert_eq!(bp["data"]["breakpoint"]["address"], "0x7ff740001234");
    assert_eq!(bp["data"]["breakpoint"]["static_address"], "0x140001234");

    // 5. `gdk dbg continue --wait --timeout 5s --json` blocks for async breakpoint hit
    //    and returns the full composite DebugStopSnapshot in a single JSON response.
    let (code, stopped) = run_json(d, &["dbg", "continue", "--wait", "--timeout", "5s"]);
    assert_eq!(code, 0);
    let snap = &stopped["data"];
    assert_eq!(snap["execution_state"], "paused");
    assert_eq!(snap["stop_reason"], "breakpoint");
    assert_eq!(snap["timed_out"], false);
    assert_eq!(snap["active_thread_id"], 7);
    assert_eq!(snap["hit_breakpoint"]["id"], 1);
    assert_eq!(snap["hit_breakpoint"]["kind"], "software");
    assert_eq!(snap["hit_breakpoint"]["address"], "0x7ff740001234");
    assert_eq!(snap["hit_breakpoint"]["static_address"], "0x140001234");
    assert_eq!(snap["hit_breakpoint"]["symbol"], "main");
    assert_eq!(snap["ip"], "0x7ff740001234");
    assert_eq!(snap["static_ip"], "0x140001234");
    assert_eq!(snap["ip_symbol"], "example.exe!main");
    assert_eq!(snap["ip_info"]["address"], "0x7ff740001234");
    assert_eq!(snap["ip_info"]["static_address"], "0x140001234");
    assert_eq!(snap["ip_info"]["module"], "example.exe");
    assert_eq!(snap["ip_info"]["symbol"], "main");

    // Default registers are GP/flags only (no xmm0/cr0).
    let regs = snap["registers"].as_array().unwrap();
    assert!(regs.iter().any(|r| r["name"] == "rip"));
    assert!(regs.iter().any(|r| r["name"] == "rax"));
    assert!(!regs.iter().any(|r| r["name"] == "xmm0"));
    assert!(!regs.iter().any(|r| r["name"] == "cr0"));

    // Stack & disassembly & buffered module/breakpoint events are all included.
    let stack = snap["stack"].as_array().unwrap();
    assert_eq!(stack.len(), 2);
    assert_eq!(stack[0]["symbol_name"], "main");
    assert_eq!(stack[0]["static_ip"], "0x140001234");
    assert_eq!(stack[1]["symbol_name"], "entry");
    let disasm = snap["disassembly"].as_array().unwrap();
    assert_eq!(disasm.len(), 4);
    assert_eq!(disasm[0]["is_current_ip"], true);
    assert_eq!(disasm[0]["mnemonic"], "mov");
    let events = snap["recent_events"].as_array().unwrap();
    assert!(
        events.iter().any(|e| e["type"] == "moduleLoaded"),
        "expected buffered moduleLoaded event in recent_events: {events:?}"
    );

    // 6. `gdk dbg status --all-regs --json` includes vector and system registers.
    let (code, all_status) = run_json(d, &["dbg", "status", "--all-regs"]);
    assert_eq!(code, 0);
    let all_regs = all_status["data"]["registers"].as_array().unwrap();
    assert!(all_regs.iter().any(|r| r["name"] == "xmm0"));
    assert!(all_regs.iter().any(|r| r["name"] == "cr0"));

    // 7. Human-readable `gdk dbg status` renders IP, hit breakpoint, registers, stack, and disasm.
    let text_out = gdk_bin()
        .args(["--data-dir", d, "dbg", "status"])
        .output()
        .unwrap();
    assert_eq!(text_out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&text_out.stdout);
    for needle in [
        "Debugger [mock]: paused (breakpoint)",
        "IP: 0x7ff740001234",
        "Hit breakpoint #1",
        "Registers:",
        "Stack:",
        "Disassembly:",
        "=> 0x7ff740001234",
    ] {
        assert!(text.contains(needle), "expected '{needle}' in:\n{text}");
    }

    // 8. `gdk dbg step over --json` returns single_step snapshot.
    let (code, stepped) = run_json(d, &["dbg", "step", "over"]);
    assert_eq!(code, 0);
    assert_eq!(stepped["data"]["stop_reason"], "single_step");
    assert_eq!(stepped["data"]["ip"], "0x7ff740001237");

    // 9. Remove breakpoint and verify clean non-destructive timeout on `continue --wait` and `wait`.
    let (code, _) = run_json(d, &["dbg", "bp", "remove", "1"]);
    assert_eq!(code, 0);

    let (code, timed_out) = run_json(d, &["dbg", "continue", "--wait", "--timeout", "120ms"]);
    assert_eq!(code, 0, "timeout must return clean non-destructive exit 0");
    assert_eq!(timed_out["ok"], true);
    assert_eq!(timed_out["data"]["timed_out"], true);
    assert_eq!(timed_out["data"]["execution_state"], "running");
    assert!(
        timed_out["data"]["registers"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let (code, wait_to) = run_json(d, &["dbg", "wait", "--timeout", "80ms"]);
    assert_eq!(code, 0);
    assert_eq!(wait_to["data"]["timed_out"], true);
    assert_eq!(wait_to["data"]["execution_state"], "running");

    // 10. `gdk dbg break --json` pauses the running target with `manual_break`.
    let (code, broken) = run_json(d, &["dbg", "break"]);
    assert_eq!(code, 0);
    assert_eq!(broken["data"]["execution_state"], "paused");
    assert_eq!(broken["data"]["stop_reason"], "manual_break");
    assert_eq!(broken["data"]["timed_out"], false);
    assert!(!broken["data"]["registers"].as_array().unwrap().is_empty());

    // 11. Read-only mode blocks mutating debugger commands while permitting inspection.
    bridge.set_read_only(true);
    let (code, _) = run_json(d, &["dbg", "status"]);
    assert_eq!(code, 0);
    let (code, _) = run_json(d, &["dbg", "bt"]);
    assert_eq!(code, 0);
    let (code, ro_err) = run_json(d, &["dbg", "bp", "add", "main"]);
    assert_eq!(code, 2);
    assert_eq!(ro_err["error"]["code"], "read_only");
    let (code, _) = run_json(d, &["dbg", "break"]);
    assert_eq!(code, 2);

    // 12. Re-enable writes, detach cleanly, and verify detached snapshot.
    bridge.set_read_only(false);
    let (code, det) = run_json(d, &["dbg", "detach"]);
    assert_eq!(code, 0);
    assert_eq!(det["data"]["detached"], true);

    let (code, detached_status) = run_json(d, &["dbg", "status"]);
    assert_eq!(code, 0);
    assert_eq!(detached_status["data"]["attached"], false);
    assert_eq!(detached_status["data"]["execution_state"], "detached");
}

#[test]
fn session_attach_inspects_live_state_without_global_mutation_and_guards_config() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();
    let daemon_dir = data.path().join("daemon");
    let _bridge = MockDebuggerBridge::start(&daemon_dir);

    // 1. Launch target so Desktop has a live paused debugger snapshot.
    let (code, _) = run_json(
        d,
        &["dbg", "launch", "/tmp/example.exe", "--break-on-entry"],
    );
    assert_eq!(code, 0);

    // 2. `gdk session attach desktop --json` (and `gdk session status desktop --json`)
    //    returns workspace metadata, debug permissions, live debugger snapshot, and shell export.
    for sub in ["attach", "status"] {
        let (code, attached) = run_json(d, &["session", sub, "desktop"]);
        assert_eq!(code, 0, "session {sub} failed: {attached}");
        assert_eq!(attached["command"], "session.attach");
        assert_eq!(attached["data"]["session"]["kind"], "desktop");
        assert_eq!(attached["data"]["session"]["binary"], "/tmp/example.exe");
        assert_eq!(attached["data"]["session"]["debug_policy"], "allow");
        assert_eq!(attached["data"]["session"]["debug_allow_launch"], true);
        assert_eq!(attached["data"]["session"]["debug_allow_attach"], true);
        assert_eq!(attached["data"]["debugger"]["execution_state"], "paused");
        assert_eq!(attached["data"]["debugger"]["ip"], "0x7ff740001000");
        assert_eq!(attached["data"]["env_var"], "GDK_SESSION");
        assert!(
            attached["data"]["env_export"]
                .as_str()
                .unwrap()
                .contains("GDK_SESSION")
        );
    }

    // 3. `--env` emits ONLY the shell-local export line and writes NO global attach file.
    for (shell, expected_prefix) in [
        ("powershell", "$env:GDK_SESSION = \"desktop-"),
        ("bash", "export GDK_SESSION='desktop-"),
        ("fish", "set -gx GDK_SESSION 'desktop-"),
    ] {
        let out = gdk_bin()
            .args([
                "--data-dir",
                d,
                "session",
                "attach",
                "desktop",
                "--env",
                "--shell",
                shell,
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(
            txt.trim().starts_with(expected_prefix),
            "unexpected --env output for {shell}: {txt}"
        );
    }
    // Verify no persisted global attach pointer was written to daemon_dir.
    let daemon_entries: Vec<String> = std::fs::read_dir(&daemon_dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    assert!(
        !daemon_entries.iter().any(|n| n.contains("attached")),
        "hybrid stateless attach must not persist a global attach file: {daemon_entries:?}"
    );

    // 4. Anti-self-authorization guardrail: `--non-interactive` refuses modifying `sessionBridge.*` security keys.
    for key in [
        "sessionBridge.readOnly",
        "sessionBridge.debugPolicy",
        "sessionBridge.debugAllowLaunch",
        "sessionBridge.debugAllowAttach",
    ] {
        let (code, err) = run_json(d, &["--non-interactive", "config", "set", key, "true"]);
        assert_eq!(
            code, 2,
            "expected exit 2 blocking non-interactive set of {key}"
        );
        assert_eq!(err["ok"], false);
        assert!(err["error"]["remediation"].as_str().is_some());
    }

    // Interactive `gdk config set` validates `sessionBridge.debugPolicy` and defaults cleanly.
    let (code, def) = run_json(d, &["config", "get", "sessionBridge.debugPolicy"]);
    assert_eq!(code, 0);
    assert_eq!(def["data"]["value"], "inspect");
    assert_eq!(def["data"]["is_default"], true);

    let (code, bad_val) = run_json(d, &["config", "set", "sessionBridge.debugPolicy", "bogus"]);
    assert_eq!(code, 2);
    assert_eq!(bad_val["error"]["code"], "invalid_usage");

    let (code, ok_set) = run_json(d, &["config", "set", "sessionBridge.debugPolicy", "off"]);
    assert_eq!(code, 0);
    assert_eq!(ok_set["data"]["value"], "off");
}

#[cfg(target_os = "windows")]
#[test]
fn windbg_windows_smoke_test_when_installed() {
    // Runs automatically when `GDK_WINDBG_SMOKE=1` is set and both an active engine
    // and `gdk.windbg` plugin exist in the configured data directory.
    if std::env::var("GDK_WINDBG_SMOKE").as_deref() != Ok("1") {
        return;
    }
    let data_dir = std::env::var("GDK_WINDBG_TEST_DATA_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            gdk_install::DataLayout::resolve(None)
                .root()
                .display()
                .to_string()
        });

    let target = Path::new(r"C:\Windows\System32\hostname.exe");
    if !target.is_file() {
        return;
    }

    let (code, engines) = run_json(&data_dir, &["dbg", "engines"]);
    assert_eq!(code, 0);
    let has_windbg = engines["data"]["engines"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|e| e["id"] == "windbg"));
    assert!(
        has_windbg,
        "GDK_WINDBG_SMOKE=1 requires gdk.windbg installed in {data_dir}"
    );

    let (code, launched) = run_json(
        &data_dir,
        &[
            "dbg",
            "launch",
            target.to_str().unwrap(),
            "--break-on-entry",
            "--engine",
            "windbg",
        ],
    );
    assert_eq!(code, 0, "windbg launch failed: {launched}");
    let session_id = launched["data"]["session_id"]
        .as_str()
        .expect("session_id present")
        .to_string();
    assert_eq!(launched["data"]["attached"], true);
    assert_eq!(launched["data"]["execution_state"], "paused");
    assert!(!launched["data"]["registers"].as_array().unwrap().is_empty());
    assert!(
        !launched["data"]["disassembly"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let (code, stepped) = run_json(&data_dir, &["--session", &session_id, "dbg", "step", "in"]);
    assert_eq!(code, 0, "windbg step failed: {stepped}");
    assert_eq!(stepped["data"]["execution_state"], "paused");

    let (code, _) = run_json(&data_dir, &["--session", &session_id, "dbg", "terminate"]);
    assert_eq!(code, 0);
    let _ = run_json(&data_dir, &["close", "--session", &session_id, "--discard"]);
}
