//! Deterministic fuzz, property, adversarial, and multi-threaded stress tests
//! covering `gdk dbg` parsers, ASLR rebasing, `HeadlessEventQueue`,
//! `HeadlessDebuggerHost`, composite `DebugStopSnapshot` schema invariants,
//! and concurrent CLI IPC execution.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use gdk_api::debugger::{
    Architecture, BreakpointInfo, BreakpointSpec, CommandOutput, ContinueOptions, DebugEngine,
    DebugError, DebugErrorCode, DebugEvent, DebugEventSink, DebugResult, DebugSession,
    DebuggerBackendRegistry, DisassembledInstruction, EngineCapabilities, EngineMetadata,
    ExecutionState, ExpressionResult, MemoryReadResult, ModuleInfo, RegisterCategory,
    RegisterValue, RegisterWrite, ResolvedSymbol, SessionSnapshot, StackFrame, StepKind,
    StopReason, TargetConfig, TargetKind, TargetPlatform, ThreadInfo, ThreadState,
};
use gdk_cli::commands::debug::parse_duration_ms;
use gdk_cli::output::CliError;
use gdk_cli::schema::DebugStopSnapshot;
use gdk_cli::session::debugger::{
    HeadlessDebuggerHost, HeadlessEventQueue, MAX_WAIT_TIMEOUT_MS, bytes_to_hex,
    execution_state_label, normalize_stop_reason, parse_breakpoint_kind, parse_hex_bytes,
    parse_register_categories, parse_step_kind, stop_reason_label,
};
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

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.gen_range(items.len())]
    }

    fn fuzz_string(&mut self, max_len: usize) -> String {
        const TOKENS: &[&str] = &[
            "0",
            "1",
            "9",
            "a",
            "f",
            "x",
            "0x",
            "0X",
            "ms",
            "s",
            "m",
            "h",
            "-",
            "+",
            " ",
            "\t",
            "\n",
            "\0",
            ",",
            "_",
            "sw",
            "hw",
            "rw",
            "in",
            "over",
            "out",
            "all",
            "gp",
            "é",
            "🚀",
            "99999999999999999999",
            "ffffffffffffffff",
        ];
        let count = self.gen_range(max_len + 1);
        let mut out = String::new();
        for _ in 0..count {
            out.push_str(self.pick(TOKENS));
        }
        out
    }
}

#[test]
fn fuzz_debugger_parsers_and_rebasing_never_panic_on_adversarial_inputs() {
    // Explicit boundary checks for `parse_duration_ms`.
    assert_eq!(parse_duration_ms("0ms").unwrap(), 0);
    assert_eq!(parse_duration_ms("0s").unwrap(), 0);
    assert_eq!(parse_duration_ms("24h").unwrap(), MAX_WAIT_TIMEOUT_MS);
    assert!(parse_duration_ms("25h").is_err());
    assert!(parse_duration_ms("86400001ms").is_err());
    assert!(parse_duration_ms("18446744073709551615s").is_err());
    assert!(parse_duration_ms("-5s").is_err());
    assert!(parse_duration_ms("   ").is_err());

    // Explicit edge checks for `parse_hex_bytes` (including multi-byte UTF-8).
    assert_eq!(parse_hex_bytes("90 90 c3").unwrap(), vec![0x90, 0x90, 0xc3]);
    assert_eq!(
        parse_hex_bytes("0x48,0x89_0xE5-0xC3").unwrap(),
        vec![0x48, 0x89, 0xe5, 0xc3]
    );
    for bad_hex in ["", "   ", "9", "zz", "éé", "aé", "aéa", "0x", "0x1", "\0\0"] {
        assert!(
            parse_hex_bytes(bad_hex).is_err(),
            "expected error for bad hex '{bad_hex:?}'"
        );
    }

    // Randomized fuzzing of all debugger string parsers.
    let mut rng = Rng::new(0xdeb0_6632_cafe_1111);
    for _ in 0..2_000 {
        let s = rng.fuzz_string(12);
        if let Ok(ms) = parse_duration_ms(&s) {
            assert!(ms <= MAX_WAIT_TIMEOUT_MS);
        }
        if let Ok(bytes) = parse_hex_bytes(&s) {
            assert!(!bytes.is_empty());
            let roundtrip = parse_hex_bytes(&bytes_to_hex(&bytes)).unwrap();
            assert_eq!(roundtrip, bytes);
        }
        let _ = parse_breakpoint_kind(&s);
        let _ = parse_step_kind(&s);
        let cats = parse_register_categories(&s);
        assert!(!cats.is_empty());
    }

    // Stop reason & execution state normalization across all variants.
    let reasons = [
        None,
        Some(StopReason::InitialBreak),
        Some(StopReason::UserBreak),
        Some(StopReason::Breakpoint {
            breakpoint_id: None,
        }),
        Some(StopReason::Breakpoint {
            breakpoint_id: Some(42),
        }),
        Some(StopReason::SingleStep),
        Some(StopReason::Exception {
            code: 0xc000_0005,
            name: String::new(),
            first_chance: true,
        }),
        Some(StopReason::Exception {
            code: 0x1234,
            name: "ACCESS_VIOLATION".to_string(),
            first_chance: false,
        }),
        Some(StopReason::Exception {
            code: 0x8000_0003,
            name: "Breakpoint".to_string(),
            first_chance: true,
        }),
        Some(StopReason::Signal {
            signal: 5,
            name: "SIGTRAP".to_string(),
        }),
        Some(StopReason::ModuleEvent {
            module_name: "example.dll".to_string(),
        }),
        Some(StopReason::ThreadEvent { thread_id: 99 }),
        Some(StopReason::ProcessExited {
            exit_code: Some(i64::MIN),
        }),
        Some(StopReason::ProcessExited { exit_code: None }),
        Some(StopReason::Other {
            description: "custom stop".to_string(),
        }),
    ];
    for r in &reasons {
        let (label, _) = normalize_stop_reason(r);
        assert_eq!(label.is_some(), r.is_some());
        if let Some(reason) = r {
            assert!(!stop_reason_label(reason).is_empty());
        }
    }
    assert_eq!(
        normalize_stop_reason(&Some(StopReason::Exception {
            code: 0xc000_0005,
            name: String::new(),
            first_chance: true,
        }))
        .0
        .as_deref(),
        Some("access_violation")
    );
    for st in [
        ExecutionState::Disconnected,
        ExecutionState::Running,
        ExecutionState::Paused,
        ExecutionState::Stepping,
        ExecutionState::Exited { exit_code: Some(0) },
        ExecutionState::Error {
            message: "err".to_string(),
        },
    ] {
        assert!(!execution_state_label(&st).is_empty());
    }

    // ASLR rebasing overflow & roundtrip fuzzing.
    let reg = DebuggerBackendRegistry::new();
    let host = HeadlessDebuggerHost::with_registry(reg, PathBuf::from("example.exe"), u64::MAX - 8);
    for addr in [0u64, 1, 0x1000, u64::MAX - 16, u64::MAX] {
        assert_eq!(host.live_to_static_va(addr), addr);
        assert_eq!(host.static_to_live_va(addr), addr);
    }
}

#[test]
fn stress_headless_event_queue_concurrent_flood_is_bounded_and_deadlock_free() {
    let queue = Arc::new(HeadlessEventQueue::new());
    let done = Arc::new(AtomicBool::new(false));
    let wakeups = Arc::new(AtomicUsize::new(0));

    let mut consumers = Vec::new();
    for _ in 0..6 {
        let q = Arc::clone(&queue);
        let d = Arc::clone(&done);
        let w = Arc::clone(&wakeups);
        consumers.push(thread::spawn(move || {
            let mut seq = q.current_stop_seq();
            while !d.load(Ordering::Acquire) {
                if q.wait_for_stop_change(seq, Duration::from_millis(15)) {
                    w.fetch_add(1, Ordering::Relaxed);
                    seq = q.current_stop_seq();
                }
                let snap = q.snapshot_recent(512);
                assert!(snap.len() <= 256, "event queue exceeded ring buffer cap");
            }
        }));
    }

    let mut producers = Vec::new();
    for tid in 0..8usize {
        let q = Arc::clone(&queue);
        producers.push(thread::spawn(move || {
            for i in 0..2_000usize {
                match (tid + i) % 5 {
                    0 => q.push(DebugEvent::Custom {
                        kind: "windbg.engineStateChanged".to_string(),
                        payload: json!({ "noisy": i }),
                    }),
                    1 => q.push(DebugEvent::ModuleLoaded {
                        module: ModuleInfo {
                            name: format!("mod_{tid}_{i}.dll"),
                            path: None,
                            base: 0x1000_0000 + (i as u64),
                            size: 0x1000,
                            entry_point: None,
                            timestamp: None,
                            checksum: None,
                            symbols_loaded: false,
                            symbol_file: None,
                        },
                    }),
                    2 => q.push(DebugEvent::SingleStep {
                        thread_id: tid as u64,
                        address: 0x401000 + (i as u64),
                    }),
                    3 => q.push(DebugEvent::BreakpointHit {
                        breakpoint_id: Some(1),
                        thread_id: tid as u64,
                        address: 0x401234,
                    }),
                    _ => q.push(DebugEvent::Running {}),
                }
            }
        }));
    }

    for p in producers {
        p.join().unwrap();
    }
    done.store(true, Ordering::Release);
    // Final stop event guarantees any sleeping consumer wakes immediately.
    queue.push(DebugEvent::Detached {});
    for c in consumers {
        c.join().unwrap();
    }

    assert!(wakeups.load(Ordering::Relaxed) > 0);
    let drained = queue.drain_recent(512);
    assert!(drained.len() <= 256);
    assert!(
        !drained.iter().any(|ev| matches!(
            ev,
            DebugEvent::Custom { kind, .. } if kind == "windbg.engineStateChanged"
        )),
        "noisy internal custom events must be filtered from ring buffer"
    );
}

struct FlakyFuzzEngine {
    fail_reads: Arc<AtomicBool>,
    omit_stop_addr: Arc<AtomicBool>,
}

struct FlakyFuzzSession {
    state: Arc<Mutex<SessionSnapshot>>,
    bps: Arc<Mutex<Vec<BreakpointInfo>>>,
    regs: Arc<Mutex<Vec<RegisterValue>>>,
    fail_reads: Arc<AtomicBool>,
    omit_stop_addr: Arc<AtomicBool>,
    sink: Arc<dyn DebugEventSink>,
    step_counter: AtomicU64,
}

impl DebugEngine for FlakyFuzzEngine {
    fn metadata(&self) -> EngineMetadata {
        EngineMetadata {
            id: "fuzz-mock".to_string(),
            name: "Flaky Fuzz Debugger".to_string(),
            version: "1.0.0".to_string(),
            description: "Adversarial mock backend for fuzzing".to_string(),
            author: "example".to_string(),
            plugin_id: Some("example.fuzz-dbg".to_string()),
            platforms: vec![TargetPlatform::Any],
            architectures: vec![Architecture::X86_64],
            capabilities: EngineCapabilities::default(),
        }
    }

    fn connect(
        &self,
        _target: TargetConfig,
        sink: Arc<dyn DebugEventSink>,
    ) -> DebugResult<Box<dyn DebugSession>> {
        let stop_addr = if self.omit_stop_addr.load(Ordering::Acquire) {
            None
        } else {
            Some(0x7ff7_4000_1000)
        };
        let snap = SessionSnapshot {
            engine_id: "fuzz-mock".to_string(),
            state: ExecutionState::Paused,
            target_kind: TargetKind::LocalProcess,
            pid: Some(7777),
            target_name: Some("example.exe".to_string()),
            architecture: Architecture::X86_64,
            pointer_size: 8,
            active_thread_id: Some(11),
            stop_reason: Some(StopReason::InitialBreak),
            stop_address: stop_addr,
            extra: Default::default(),
        };
        sink.emit_event(DebugEvent::Attached {
            session: snap.clone(),
        });
        Ok(Box::new(FlakyFuzzSession {
            state: Arc::new(Mutex::new(snap)),
            bps: Arc::new(Mutex::new(Vec::new())),
            regs: Arc::new(Mutex::new(vec![
                RegisterValue::from_u64("rip", RegisterCategory::General, 64, 0x7ff7_4000_1000),
                RegisterValue::from_u64("rax", RegisterCategory::General, 64, 0x42),
                RegisterValue::from_u64("xmm0", RegisterCategory::Vector, 128, 0x9999),
            ])),
            fail_reads: Arc::clone(&self.fail_reads),
            omit_stop_addr: Arc::clone(&self.omit_stop_addr),
            sink,
            step_counter: AtomicU64::new(0),
        }))
    }
}

impl DebugSession for FlakyFuzzSession {
    fn state(&self) -> DebugResult<SessionSnapshot> {
        Ok(self.state.lock().unwrap().clone())
    }

    fn detach(&self) -> DebugResult<()> {
        self.state.lock().unwrap().state = ExecutionState::Disconnected;
        self.sink.emit_event(DebugEvent::Detached {});
        Ok(())
    }

    fn terminate(&self) -> DebugResult<()> {
        let mut st = self.state.lock().unwrap();
        st.state = ExecutionState::Exited { exit_code: Some(9) };
        st.stop_reason = Some(StopReason::ProcessExited { exit_code: Some(9) });
        self.sink.emit_event(DebugEvent::ProcessExited {
            pid: Some(7777),
            exit_code: Some(9),
        });
        Ok(())
    }

    fn continue_execution(&self, _options: ContinueOptions) -> DebugResult<SessionSnapshot> {
        let mut st = self.state.lock().unwrap();
        let bp = self.bps.lock().unwrap().iter().find(|b| b.enabled).cloned();
        if let Some(bp) = bp {
            let addr = bp.address.unwrap_or(0x7ff7_4000_1234);
            st.state = ExecutionState::Paused;
            st.stop_address = if self.omit_stop_addr.load(Ordering::Acquire) {
                None
            } else {
                Some(addr)
            };
            if let Some(rip) = self
                .regs
                .lock()
                .unwrap()
                .iter_mut()
                .find(|r| r.name == "rip")
            {
                rip.value_u64 = Some(addr);
                rip.display = format!("0x{addr:x}");
            }
            // Alternate between SIGTRAP, HW 0x80000004, and explicit Breakpoint stop reasons.
            let n = self.step_counter.fetch_add(1, Ordering::Relaxed);
            st.stop_reason = match n % 3 {
                0 => Some(StopReason::Signal {
                    signal: 5,
                    name: "SIGTRAP".to_string(),
                }),
                1 => Some(StopReason::Exception {
                    code: 0x8000_0004,
                    name: "SINGLE_STEP".to_string(),
                    first_chance: true,
                }),
                _ => Some(StopReason::Breakpoint {
                    breakpoint_id: Some(bp.id),
                }),
            };
            self.sink.emit_event(DebugEvent::BreakpointHit {
                breakpoint_id: Some(bp.id),
                thread_id: 11,
                address: addr,
            });
        } else {
            st.state = ExecutionState::Running;
            st.stop_reason = None;
            self.sink.emit_event(DebugEvent::Running {});
        }
        Ok(st.clone())
    }

    fn break_execution(&self) -> DebugResult<SessionSnapshot> {
        let mut st = self.state.lock().unwrap();
        st.state = ExecutionState::Paused;
        st.stop_reason = Some(StopReason::UserBreak);
        Ok(st.clone())
    }

    fn step(&self, _kind: StepKind, _thread_id: Option<u64>) -> DebugResult<SessionSnapshot> {
        let mut st = self.state.lock().unwrap();
        st.state = ExecutionState::Paused;
        let next = st.stop_address.unwrap_or(0x7ff7_4000_1000).wrapping_add(2);
        st.stop_address = if self.omit_stop_addr.load(Ordering::Acquire) {
            None
        } else {
            Some(next)
        };
        st.stop_reason = Some(StopReason::SingleStep);
        if let Some(rip) = self
            .regs
            .lock()
            .unwrap()
            .iter_mut()
            .find(|r| r.name == "rip")
        {
            rip.value_u64 = Some(next);
            rip.display = format!("0x{next:x}");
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
            enabled: true,
            temporary: false,
            resolved: spec.address.is_some(),
            hit_count: 0,
            thread_id: None,
            condition: spec.condition,
            command: None,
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
        if self.fail_reads.load(Ordering::Acquire) {
            return Err(DebugError::internal("injected list_breakpoints failure"));
        }
        Ok(self.bps.lock().unwrap().clone())
    }

    fn read_registers(
        &self,
        _thread_id: Option<u64>,
        categories: &[RegisterCategory],
    ) -> DebugResult<Vec<RegisterValue>> {
        if self.fail_reads.load(Ordering::Acquire) {
            return Err(DebugError::internal("injected read_registers failure"));
        }
        let regs = self.regs.lock().unwrap();
        Ok(regs
            .iter()
            .filter(|r| categories.is_empty() || categories.contains(&r.category))
            .cloned()
            .collect())
    }

    fn write_register(&self, _thread_id: Option<u64>, _reg: RegisterWrite) -> DebugResult<()> {
        Ok(())
    }

    fn read_memory(&self, address: u64, size: usize) -> DebugResult<MemoryReadResult> {
        Ok(MemoryReadResult {
            address,
            address_space: Default::default(),
            bytes: vec![0x90; size.min(128)],
            partial: false,
        })
    }

    fn write_memory(&self, _address: u64, bytes: &[u8]) -> DebugResult<usize> {
        Ok(bytes.len())
    }

    fn list_modules(&self) -> DebugResult<Vec<ModuleInfo>> {
        Ok(vec![ModuleInfo {
            name: "example.exe".to_string(),
            path: Some("/tmp/example.exe".to_string()),
            base: 0x7ff7_4000_0000,
            size: 0x4_0000,
            entry_point: Some(0x7ff7_4000_1000),
            timestamp: None,
            checksum: None,
            symbols_loaded: false,
            symbol_file: None,
        }])
    }

    fn list_threads(&self) -> DebugResult<Vec<ThreadInfo>> {
        Ok(vec![ThreadInfo {
            id: 11,
            engine_index: Some(0),
            name: Some("worker".to_string()),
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
        max_frames: usize,
    ) -> DebugResult<Vec<StackFrame>> {
        if self.fail_reads.load(Ordering::Acquire) {
            return Err(DebugError::internal("injected stack_trace failure"));
        }
        assert!((1..=4096).contains(&max_frames));
        Ok(vec![StackFrame {
            index: 0,
            instruction_pointer: 0x7ff7_4000_1234,
            return_address: None,
            frame_pointer: None,
            stack_pointer: None,
            module_name: None,
            symbol_name: None,
            symbol_offset: None,
            source_file: None,
            source_line: None,
        }])
    }

    fn symbol_at(&self, _address: u64) -> DebugResult<Option<ResolvedSymbol>> {
        if self.fail_reads.load(Ordering::Acquire) {
            return Err(DebugError::internal("injected symbol_at failure"));
        }
        Ok(None)
    }

    fn disassemble(&self, address: u64, count: usize) -> DebugResult<Vec<DisassembledInstruction>> {
        if self.fail_reads.load(Ordering::Acquire) {
            return Err(DebugError::internal("injected disassemble failure"));
        }
        Ok((0..count.min(3))
            .map(|i| DisassembledInstruction {
                address: address + i as u64,
                bytes: vec![0x90],
                mnemonic: "nop".to_string(),
                operands: String::new(),
                symbol: None,
            })
            .collect())
    }

    fn evaluate_expression(
        &self,
        expression: &str,
        _thread_id: Option<u64>,
    ) -> DebugResult<ExpressionResult> {
        Ok(ExpressionResult {
            value_u64: Some(1),
            display: expression.to_string(),
            type_name: None,
            raw_bytes: Vec::new(),
        })
    }

    fn execute(&self, command: &str) -> DebugResult<CommandOutput> {
        Ok(CommandOutput {
            output: command.to_string(),
            exit_code: Some(0),
            structured: None,
        })
    }
}

#[test]
fn fuzz_headless_debugger_host_randomized_requests_and_flaky_backends() {
    let fail_reads = Arc::new(AtomicBool::new(false));
    let omit_stop_addr = Arc::new(AtomicBool::new(true));

    let mut reg = DebuggerBackendRegistry::new();
    reg.register(Arc::new(FlakyFuzzEngine {
        fail_reads: Arc::clone(&fail_reads),
        omit_stop_addr: Arc::clone(&omit_stop_addr),
    }));
    let mut host = HeadlessDebuggerHost::with_registry(
        reg,
        PathBuf::from("/tmp/example.exe"),
        0x0001_4000_0000,
    );

    let resolve_sym = |sym: &str| match sym {
        "main" => Ok(0x0001_4000_1234),
        "entry" => Ok(0x0001_4000_1000),
        _ => Err(CliError::not_found(format!("unknown symbol {sym}"))),
    };
    let resolve_name = |va: u64| match va {
        0x0001_4000_1234 => Some(("main".to_string(), 0)),
        0x0001_4000_1000 => Some(("entry".to_string(), 0)),
        _ => None,
    };

    // 1. Detached status validates cleanly as `DebugStopSnapshot`.
    let detached_val = host
        .handle_request_with_context(
            DebugRequest::Status { all_regs: false },
            "s-fuzz",
            resolve_sym,
            resolve_name,
        )
        .unwrap();
    let detached: DebugStopSnapshot = serde_json::from_value(detached_val).unwrap();
    assert!(!detached.attached);
    assert_eq!(detached.execution_state, "detached");

    // 2. Launch with omitted `stop_address` -> falls back to `rip` register + static symbol!
    let launched_val = host
        .handle_request_with_context(
            DebugRequest::Launch {
                path: "/tmp/example.exe".to_string(),
                args: vec![],
                cwd: None,
                break_on_entry: true,
                engine: None,
            },
            "s-fuzz",
            resolve_sym,
            resolve_name,
        )
        .unwrap();
    let launched: DebugStopSnapshot = serde_json::from_value(launched_val).unwrap();
    assert_eq!(launched.ip.as_deref(), Some("0x7ff740001000"));
    assert_eq!(launched.static_ip.as_deref(), Some("0x140001000"));
    assert_eq!(launched.ip_symbol.as_deref(), Some("example.exe!entry"));

    // 3. Add breakpoint & verify SIGTRAP + HW 0x80000004 + Breakpoint all resolve `hit_breakpoint`.
    host.handle_request_with_context(
        DebugRequest::BpAdd {
            target: "main".to_string(),
            kind: "sw".to_string(),
            size: 1,
            condition: None,
            is_static: false,
        },
        "s-fuzz",
        resolve_sym,
        resolve_name,
    )
    .unwrap();

    for _ in 0..3 {
        let stop_val = host
            .handle_request_with_context(
                DebugRequest::Continue {
                    wait: true,
                    // Extreme timeout_ms must clamp cleanly without Instant overflow panic!
                    timeout_ms: Some(u64::MAX),
                    all_regs: false,
                },
                "s-fuzz",
                resolve_sym,
                resolve_name,
            )
            .unwrap();
        let snap: DebugStopSnapshot = serde_json::from_value(stop_val).unwrap();
        assert_eq!(snap.stop_reason.as_deref(), Some("breakpoint"));
        assert_eq!(snap.hit_breakpoint.as_ref().map(|b| b.id), Some(1));
        assert_eq!(snap.ip.as_deref(), Some("0x7ff740001234"));
    }

    // 4. Adversarial memory & backtrace bounds.
    let zero_read = host
        .handle_request_with_context(
            DebugRequest::MemRead {
                target: "0x7ff740001000".to_string(),
                size: 0,
                is_static: false,
            },
            "s-fuzz",
            resolve_sym,
            resolve_name,
        )
        .unwrap();
    assert_eq!(zero_read["size"], 0);

    let huge_read = host.handle_request_with_context(
        DebugRequest::MemRead {
            target: "0x7ff740001000".to_string(),
            size: usize::MAX,
            is_static: false,
        },
        "s-fuzz",
        resolve_sym,
        resolve_name,
    );
    assert!(huge_read.is_err());

    let bt_clamped = host
        .handle_request_with_context(
            DebugRequest::Backtrace {
                max_frames: usize::MAX,
                thread_id: None,
            },
            "s-fuzz",
            resolve_sym,
            resolve_name,
        )
        .unwrap();
    assert_eq!(bt_clamped["frames"].as_array().unwrap().len(), 1);

    let bt_zero = host
        .handle_request_with_context(
            DebugRequest::Backtrace {
                max_frames: 0,
                thread_id: None,
            },
            "s-fuzz",
            resolve_sym,
            resolve_name,
        )
        .unwrap();
    assert_eq!(bt_zero["frames"].as_array().unwrap().len(), 1);

    // 5. Flaky backend: injected read failures degrade gracefully inside `DebugStopSnapshot`.
    fail_reads.store(true, Ordering::Release);
    let flaky_val = host
        .handle_request_with_context(
            DebugRequest::Status { all_regs: true },
            "s-fuzz",
            resolve_sym,
            resolve_name,
        )
        .unwrap();
    let flaky_snap: DebugStopSnapshot = serde_json::from_value(flaky_val).unwrap();
    assert_eq!(flaky_snap.execution_state, "paused");
    assert!(flaky_snap.registers.is_empty());
    assert!(flaky_snap.stack.is_empty());
    assert!(flaky_snap.disassembly.is_empty());

    // 6. 300 randomized request sequences toggling flaky failures and `omit_stop_addr`.
    let mut rng = Rng::new(0xface_b00c_9999_1234);
    for iter in 0..300usize {
        fail_reads.store(iter % 7 == 0, Ordering::Release);
        omit_stop_addr.store(iter % 2 == 0, Ordering::Release);
        let req = match rng.gen_range(14) {
            0 => DebugRequest::Status {
                all_regs: iter % 2 == 0,
            },
            1 => DebugRequest::Wait {
                timeout_ms: Some(if iter % 5 == 0 { 0 } else { 5 }),
                all_regs: iter % 3 == 0,
            },
            2 => DebugRequest::Continue {
                wait: iter % 2 == 0,
                timeout_ms: Some(5),
                all_regs: false,
            },
            3 => DebugRequest::Break {
                all_regs: iter % 2 == 1,
            },
            4 => DebugRequest::Step {
                kind: (*rng.pick(&["in", "over", "out", "invalid_step"])).to_string(),
                thread_id: None,
                all_regs: false,
            },
            5 => DebugRequest::BpAdd {
                target: (*rng.pick(&["main", "entry", "0x140001000", "nonexistent", ""]))
                    .to_string(),
                kind: (*rng.pick(&["sw", "hw", "write", "rw", "bogus"])).to_string(),
                size: *rng.pick(&[0, 1, 4, 8]),
                condition: None,
                is_static: iter % 2 == 0,
            },
            6 => DebugRequest::BpList,
            7 => DebugRequest::BpRemove {
                id: (rng.next_u64() % 5) + 1,
            },
            8 => DebugRequest::MemRead {
                target: (*rng.pick(&["main", "0x7ff740001000", "bad_sym"])).to_string(),
                size: *rng.pick(&[0, 16, 64, 32 * 1024 * 1024]),
                is_static: iter % 2 == 0,
            },
            9 => DebugRequest::MemWrite {
                target: "0x7ff740001000".to_string(),
                hex_bytes: rng.fuzz_string(8),
                is_static: false,
            },
            10 => DebugRequest::Regs {
                category: rng.fuzz_string(4),
                thread_id: None,
            },
            11 => DebugRequest::RegSet {
                name: "rax".to_string(),
                value: rng.fuzz_string(6),
                thread_id: None,
            },
            12 => DebugRequest::Eval {
                expression: rng.fuzz_string(10),
                thread_id: None,
            },
            _ => DebugRequest::Exec {
                command: rng.fuzz_string(10),
            },
        };
        let is_snapshot_req = matches!(
            req,
            DebugRequest::Status { .. }
                | DebugRequest::Wait { .. }
                | DebugRequest::Continue { .. }
                | DebugRequest::Break { .. }
                | DebugRequest::Step { .. }
        );
        if let Ok(val) = host.handle_request_with_context(req, "s-fuzz", resolve_sym, resolve_name)
            && is_snapshot_req
        {
            let parsed: DebugStopSnapshot = serde_json::from_value(val)
                .expect("every stop-returning request must match DebugStopSnapshot schema");
            assert_eq!(parsed.session_id, "s-fuzz");
        }
    }
}

/// Multi-threaded mock session bridge supporting concurrent `gdk dbg` requests
/// so we can stress-test the CLI end-to-end under parallel agent load.
struct StressDebuggerBridge {
    stop: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
    handle: Option<thread::JoinHandle<()>>,
    daemon_dir: PathBuf,
    pid: u32,
}

impl StressDebuggerBridge {
    fn start(daemon_dir: &Path) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let token = "tok-dbg-stress-777".to_string();
        let pid = std::process::id();
        let session_id = format!("desktop-{pid}");

        let desc = gdk_install::DesktopSessionDescriptor {
            id: session_id.clone(),
            name: Some("dbg-stress".to_string()),
            pid,
            addr,
            token: token.clone(),
            window_label: "GDK - stress.exe".to_string(),
            binary: "/tmp/stress.exe".to_string(),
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
            debugger_attached: true,
            debug_permissions: gdk_install::DebugPermissions::full(),
            started_at: 1_700_000_000,
            updated_at: 1_700_000_001,
        };
        gdk_install::write_desktop_session(daemon_dir, &desc).unwrap();

        let mut reg = DebuggerBackendRegistry::new();
        reg.register(Arc::new(FlakyFuzzEngine {
            fail_reads: Arc::new(AtomicBool::new(false)),
            omit_stop_addr: Arc::new(AtomicBool::new(false)),
        }));
        let mut host = HeadlessDebuggerHost::with_registry(
            reg,
            PathBuf::from("/tmp/example.exe"),
            0x0001_4000_0000,
        );
        host.handle_request(
            DebugRequest::Launch {
                path: "/tmp/example.exe".to_string(),
                args: vec![],
                cwd: None,
                break_on_entry: true,
                engine: None,
            },
            &session_id,
            |_| Err(CliError::not_found("none")),
        )
        .unwrap();

        let host = Arc::new(Mutex::new(host));
        let stop = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let calls_bg = Arc::clone(&calls);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let tok = token.clone();
                        let sid = session_id.clone();
                        let h = Arc::clone(&host);
                        let c = Arc::clone(&calls_bg);
                        thread::spawn(move || {
                            handle_stress_dbg_conn(stream, &tok, &sid, pid, &h, &c);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            stop,
            calls,
            handle: Some(handle),
            daemon_dir: daemon_dir.to_path_buf(),
            pid,
        }
    }
}

impl Drop for StressDebuggerBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        gdk_install::remove_desktop_session(&self.daemon_dir, self.pid);
    }
}

fn handle_stress_dbg_conn(
    mut stream: std::net::TcpStream,
    expected_token: &str,
    sid: &str,
    pid: u32,
    host: &Arc<Mutex<HeadlessDebuggerHost>>,
    calls: &AtomicUsize,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let Ok(read_s) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_s);
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let Ok(env) = serde_json::from_str::<WorkerRequestEnvelope>(&line) else {
        return;
    };
    if env.token != expected_token {
        return;
    }
    let resp = match env.request {
        WorkerRequest::Ping => json!({
            "ok": true,
            "debugger_attached": true,
            "data": {
                "ok": true,
                "kind": "desktop",
                "session_id": sid,
                "pid": pid,
                "name": "dbg-stress",
                "window_label": "GDK - stress.exe",
                "binary": "/tmp/stress.exe",
                "engine_version": "0.2.1",
                "architecture": "X64",
                "bitness": 64,
                "read_only": false,
                "dirty": false,
                "edit_count": 0,
                "debugger_attached": true,
                "started_at": 1_700_000_000u64,
            }
        }),
        WorkerRequest::Debug { request } => {
            calls.fetch_add(1, Ordering::Relaxed);
            let mut guard = host.lock().unwrap();
            match guard.handle_request_with_context(
                request,
                sid,
                |sym| match sym {
                    "main" => Ok(0x0001_4000_1234),
                    "entry" => Ok(0x0001_4000_1000),
                    _ => Err(CliError::not_found(format!("symbol '{sym}' not found"))),
                },
                |va| match va {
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
        _ => json!({
            "ok": false,
            "error": {
                "exit_code": 2,
                "code": "invalid_usage",
                "message": "unexpected op"
            }
        }),
    };
    let mut out = serde_json::to_string(&resp).unwrap();
    out.push('\n');
    let _ = stream.write_all(out.as_bytes());
    let _ = stream.flush();
}

#[test]
fn stress_cli_dbg_concurrent_barrage_and_adversarial_arguments() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();
    let daemon_dir = data.path().join("daemon");
    let bridge = StressDebuggerBridge::start(&daemon_dir);

    // 1. Adversarial CLI inputs must fail cleanly with deterministic exit code 2 and valid JSON.
    for bad_args in [
        vec!["dbg", "wait", "--timeout", "25h"],
        vec!["dbg", "wait", "--timeout", "9999999999999999s"],
        vec!["dbg", "wait", "--timeout", "not-a-duration"],
        vec!["dbg", "continue", "--wait", "--timeout", ""],
        vec!["dbg", "mem", "read", "0x7ff740001000", "999999999"],
        vec!["dbg", "mem", "write", "0x7ff740001000", "zz"],
        vec!["dbg", "reg-set", "rax", "not_a_number"],
    ] {
        let mut argv = vec!["--json", "--data-dir", d];
        argv.extend_from_slice(&bad_args);
        let out = gdk_bin().args(&argv).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {:?}, got {:?}: stdout={}",
            bad_args,
            out.status.code(),
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(out.stderr.is_empty());
        let j: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(j["ok"], false);
        assert_eq!(j["error"]["code"], "invalid_usage");
    }

    // 2. 10-thread concurrent CLI barrage (60 parallel `gdk dbg` commands).
    let started = Instant::now();
    let mut handles = Vec::new();
    for tid in 0..10usize {
        let dir_str = d.to_string();
        handles.push(thread::spawn(move || {
            let cmds: &[&[&str]] = &[
                &["dbg", "status"],
                &["dbg", "status", "--all-regs"],
                &["dbg", "bp", "list"],
                &["dbg", "regs", "--category", "all"],
                &["dbg", "bt", "--max-frames", "16"],
                &["dbg", "threads"],
                &["dbg", "modules"],
                &["dbg", "mem", "read", "0x7ff740001000", "16"],
                &["dbg", "eval", "rax+1"],
                &["dbg", "exec", "lm"],
            ];
            for iter in 0..6usize {
                let sub = cmds[(tid + iter) % cmds.len()];
                let mut argv = vec!["--json", "--data-dir", &dir_str];
                argv.extend_from_slice(sub);
                let out = gdk_bin().args(&argv).output().unwrap();
                assert_eq!(
                    out.status.code(),
                    Some(0),
                    "concurrent {:?} failed: stdout={} stderr={}",
                    sub,
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                assert!(out.stderr.is_empty());
                let j: Value = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(j["ok"], true);
                if sub[1] == "status" {
                    let snap: DebugStopSnapshot = serde_json::from_value(j["data"].clone())
                        .expect("status payload must conform to DebugStopSnapshot");
                    assert_eq!(snap.execution_state, "paused");
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert!(
        bridge.calls.load(Ordering::Relaxed) >= 60,
        "expected all 60 concurrent debugger calls to complete (elapsed {:?})",
        started.elapsed()
    );
}

#[test]
fn fuzz_debug_authorization_matrix_has_zero_bypasses() {
    use gdk_cli::session::worker::authorize_worker_debug_request;
    use gdk_install::{DebugAccessPolicy, DebugPermissions};

    let requests: Vec<(&str, DebugRequest)> = vec![
        ("engines", DebugRequest::Engines),
        ("status", DebugRequest::Status { all_regs: false }),
        (
            "wait",
            DebugRequest::Wait {
                timeout_ms: Some(100),
                all_regs: false,
            },
        ),
        ("bp_list", DebugRequest::BpList),
        (
            "regs",
            DebugRequest::Regs {
                category: "gp".to_string(),
                thread_id: None,
            },
        ),
        (
            "mem_read",
            DebugRequest::MemRead {
                target: "0x1000".to_string(),
                size: 16,
                is_static: false,
            },
        ),
        ("mem_regions", DebugRequest::MemRegions),
        (
            "bt",
            DebugRequest::Backtrace {
                max_frames: 16,
                thread_id: None,
            },
        ),
        ("threads", DebugRequest::Threads),
        ("modules", DebugRequest::Modules),
        (
            "eval",
            DebugRequest::Eval {
                expression: "rax".to_string(),
                thread_id: None,
            },
        ),
        (
            "launch",
            DebugRequest::Launch {
                path: "/tmp/example.exe".to_string(),
                args: vec![],
                cwd: None,
                break_on_entry: true,
                engine: None,
            },
        ),
        (
            "attach",
            DebugRequest::Attach {
                target: "1234".to_string(),
                engine: None,
                minimal: false,
            },
        ),
        (
            "connect",
            DebugRequest::Connect {
                uri: "tcp:port=5005,server=127.0.0.1".to_string(),
                engine: None,
            },
        ),
        (
            "dump",
            DebugRequest::Dump {
                path: "/tmp/crash.dmp".to_string(),
                symbol_path: None,
                engine: None,
            },
        ),
        (
            "continue",
            DebugRequest::Continue {
                wait: false,
                timeout_ms: None,
                all_regs: false,
            },
        ),
        ("break", DebugRequest::Break { all_regs: false }),
        (
            "step",
            DebugRequest::Step {
                kind: "over".to_string(),
                thread_id: None,
                all_regs: false,
            },
        ),
        (
            "bp_add",
            DebugRequest::BpAdd {
                target: "main".to_string(),
                kind: "sw".to_string(),
                size: 1,
                condition: None,
                is_static: false,
            },
        ),
        (
            "mem_write",
            DebugRequest::MemWrite {
                target: "0x1000".to_string(),
                hex_bytes: "90".to_string(),
                is_static: false,
            },
        ),
        (
            "exec",
            DebugRequest::Exec {
                command: "lm".to_string(),
            },
        ),
        ("detach", DebugRequest::Detach),
        ("terminate", DebugRequest::Terminate),
    ];

    for read_only in [false, true] {
        for policy in [
            DebugAccessPolicy::Off,
            DebugAccessPolicy::Inspect,
            DebugAccessPolicy::Allow,
        ] {
            for allow_launch in [false, true] {
                for allow_attach in [false, true] {
                    let perms = DebugPermissions {
                        policy,
                        allow_launch,
                        allow_attach,
                    };
                    for (label, req) in &requests {
                        let res = authorize_worker_debug_request("s-matrix", read_only, perms, req);
                        let expected_ok = match policy {
                            DebugAccessPolicy::Off => false,
                            DebugAccessPolicy::Inspect => !req.is_mutating(),
                            DebugAccessPolicy::Allow => {
                                if req.is_launch() {
                                    !read_only && allow_launch
                                } else if req.is_attach() {
                                    !read_only && allow_attach
                                } else if req.is_mutating() {
                                    !read_only
                                } else {
                                    true
                                }
                            }
                        };
                        assert_eq!(
                            res.is_ok(),
                            expected_ok,
                            "mismatch for req={label}, ro={read_only}, perms={perms:?}: {res:?}"
                        );
                        if let Err(err) = res {
                            assert!(
                                matches!(err.code.as_str(), "debug_unauthorized" | "read_only"),
                                "unexpected error code {} for req={label}",
                                err.code
                            );
                            assert!(err.remediation.is_some());
                        }
                    }
                }
            }
        }
    }
}
