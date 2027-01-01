//! Stress, fuzz, adversarial, and concurrency tests for first-class plugin CLI
//! subcommands (`gdk p` / `gdk run`), dynamic schema resolution, plugin management
//! manifests, and daemon MCP read-only enforcement.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::thread;
use std::time::Duration;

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
}

/// Multi-threaded mock session bridge exposing colliding plugin slugs, colliding
/// camelCase/snake_case parameter names, nullable types, `--no-*` booleans,
/// `args` array parameters, hidden tools, and write-gated tools.
struct StressPluginBridge {
    stop: Arc<AtomicBool>,
    calls_handled: Arc<AtomicUsize>,
    handle: Option<thread::JoinHandle<()>>,
    daemon_dir: PathBuf,
    pid: u32,
}

impl StressPluginBridge {
    fn start(daemon_dir: &Path) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let token = "tok-plugin-stress-999".to_string();
        let pid = std::process::id();
        let session_id = format!("desktop-{pid}");

        let desc = gdk_install::DesktopSessionDescriptor {
            id: session_id.clone(),
            name: Some("plugin-stress".to_string()),
            pid,
            addr,
            token: token.clone(),
            window_label: "GDK - stress.bin".to_string(),
            binary: "/tmp/stress.bin".to_string(),
            binary_sha256: String::new(),
            binary_revision: String::new(),
            project: Some("/tmp/stress.gdkp".to_string()),
            project_revision: None,
            engine_version: "0.2.1".to_string(),
            architecture: "X64".to_string(),
            bitness: 64,
            read_only: false,
            attachable: true,
            dirty: false,
            edit_count: 0,
            debugger_attached: false,
            debug_permissions: gdk_install::DebugPermissions::default(),
            started_at: 1_700_000_000,
            updated_at: 1_700_000_001,
        };
        gdk_install::write_desktop_session(daemon_dir, &desc).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let calls_handled = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let calls_bg = Arc::clone(&calls_handled);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let tok = token.clone();
                        let sid = session_id.clone();
                        let cnt = Arc::clone(&calls_bg);
                        thread::spawn(move || handle_mock_conn(stream, &tok, &sid, &cnt));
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
            calls_handled,
            handle: Some(handle),
            daemon_dir: daemon_dir.to_path_buf(),
            pid,
        }
    }
}

impl Drop for StressPluginBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        gdk_install::remove_desktop_session(&self.daemon_dir, self.pid);
    }
}

fn handle_mock_conn(
    mut stream: std::net::TcpStream,
    expected_token: &str,
    sid: &str,
    calls: &AtomicUsize,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let Ok(read_s) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_s);
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let Ok(env) = serde_json::from_str::<Value>(&line) else {
        return;
    };
    if env["token"].as_str() != Some(expected_token) {
        return;
    }
    let req = &env["request"];
    let op = req["op"].as_str().unwrap_or("");
    let resp = match op {
        "ping" => json!({
            "ok": true,
            "dirty": false,
            "edit_count": 0,
            "data": {
                "ok": true,
                "kind": "desktop",
                "session_id": sid,
                "pid": std::process::id(),
                "name": "plugin-stress",
                "window_label": "GDK - stress.bin",
                "binary": "/tmp/stress.bin",
                "project": "/tmp/stress.gdkp",
                "engine_version": "0.2.1",
                "architecture": "X64",
                "bitness": 64,
                "read_only": false,
                "dirty": false,
                "edit_count": 0,
                "debugger_attached": false,
                "started_at": 1_700_000_000u64,
            }
        }),
        "list_tools" => json!({
            "ok": true,
            "dirty": false,
            "edit_count": 0,
            "data": {
                "session_id": sid,
                "plugins": [
                    {
                        "id": "example.inspector-a",
                        "name": "Inspector A",
                        "version": "1.0.0",
                        "description": "Primary stress test plugin",
                        "category": "inspect",
                        "cli": {
                            "slug": "inspector",
                            "aliases": ["insp"]
                        }
                    },
                    {
                        "id": "example.inspector-b",
                        "name": "Inspector B",
                        "version": "2.0.0",
                        "description": "Second plugin with colliding alias",
                        "cli": {
                            "slug": "inspector-b",
                            "aliases": ["insp"]
                        }
                    }
                ],
                "tools": [
                    {
                        "name": "inspect_find_class",
                        "description": "Find class with colliding flags and nullable fields",
                        "category": "inspect",
                        "source": "example.inspector-a",
                        "is_write": false,
                        "input_schema": {
                            "type": "object",
                            "properties": {
                                "className": { "type": "string", "minLength": 1, "maxLength": 64 },
                                "class_name": { "type": "string" },
                                "no_cache": { "type": "boolean" },
                                "cache": { "type": "boolean", "default": true },
                                "opt_flag": { "type": ["boolean", "null"] },
                                "opt_tags": { "type": ["array", "null"], "items": { "type": "string" } },
                                "offset": { "type": "integer" },
                                "limit": { "type": "integer", "minimum": 1, "maximum": 100 },
                                "args": { "type": "array", "items": { "type": "string" } }
                            },
                            "additionalProperties": false
                        },
                        "cli": {
                            "name": "find-class",
                            "aliases": ["fc"],
                            "positional": ["className"]
                        }
                    },
                    {
                        "name": "inspect_secret_hidden",
                        "description": "Should never project to CLI",
                        "category": "inspect",
                        "source": "example.inspector-a",
                        "is_write": false,
                        "input_schema": { "type": "object", "properties": {} },
                        "cli": { "hidden": true }
                    },
                    {
                        "name": "inspect_echo",
                        "description": "Echo payload under concurrency",
                        "category": "inspect",
                        "source": "example.inspector-b",
                        "is_write": false,
                        "input_schema": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "integer", "minimum": 0 },
                                "label": { "type": "string" }
                            },
                            "required": ["id"],
                            "additionalProperties": false
                        },
                        "cli": {
                            "name": "echo",
                            "positional": ["id"]
                        }
                    }
                ]
            }
        }),
        "call_tool" => {
            calls.fetch_add(1, Ordering::Relaxed);
            let tool = req["tool"].as_str().unwrap_or("");
            let args = req["args"].clone();
            let (src, tname) = match tool.split_once(':') {
                Some((p, t)) => (p.to_string(), t.to_string()),
                None => ("example.inspector-a".to_string(), tool.to_string()),
            };
            json!({
                "ok": true,
                "dirty": false,
                "edit_count": 0,
                "data": {
                    "session_id": sid,
                    "tool": tname,
                    "source": src,
                    "elapsed_ms": 1,
                    "result": {
                        "tool": tname,
                        "args": args
                    }
                }
            })
        }
        _ => json!({
            "ok": false,
            "error": {
                "exit_code": 2,
                "code": "invalid_usage",
                "message": format!("unsupported op {op}")
            }
        }),
    };
    let mut out = serde_json::to_string(&resp).unwrap();
    out.push('\n');
    let _ = stream.write_all(out.as_bytes());
    let _ = stream.flush();
}

#[test]
fn stress_plugin_cli_edge_cases_help_schema_and_concurrency() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();
    let daemon_dir = data.path().join("daemon");
    let bridge = StressPluginBridge::start(&daemon_dir);

    // 1. Colliding flag names (`className` & `class_name`) do not duplicate in `--help`.
    let help = gdk_bin()
        .args(["--data-dir", d, "p", "inspector", "find-class", "--help"])
        .output()
        .unwrap();
    assert_eq!(help.status.code(), Some(0));
    let help_txt = String::from_utf8_lossy(&help.stdout);
    assert_eq!(
        help_txt.matches("--class-name ").count(),
        1,
        "expected deduplicated --class-name in help:\n{help_txt}"
    );
    assert!(
        help_txt.contains("--class_name "),
        "expected colliding sibling --class_name in help:\n{help_txt}"
    );
    assert_eq!(
        help_txt.matches("--args ").count(),
        1,
        "expected no duplicate --args in help:\n{help_txt}"
    );

    // 2. Real `--no-cache`, nullable bool/array, hex i64::MIN, and `args` array param work end-to-end.
    let edge = gdk_bin()
        .args([
            "p",
            "inspector",
            "find-class",
            "--class-name",
            "Player",
            "--no-cache",
            "--opt-flag=null",
            "--opt-tags",
            "null",
            "--offset",
            "-0x8000000000000000",
            "--args",
            "a1",
            "--args",
            "a2",
            "--data-dir",
            d,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        edge.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&edge.stdout),
        String::from_utf8_lossy(&edge.stderr)
    );
    let ej: Value = serde_json::from_slice(&edge.stdout).unwrap();
    let recv = &ej["data"]["result"]["args"];
    assert_eq!(recv["className"], "Player");
    assert_eq!(recv["no_cache"], true);
    assert!(recv.get("cache").is_none());
    assert_eq!(recv["opt_flag"], Value::Null);
    assert_eq!(recv["opt_tags"], Value::Null);
    assert_eq!(recv["offset"], json!(i64::MIN));
    assert_eq!(recv["args"], json!(["a1", "a2"]));

    // 3. `gdk p help --help`, `gdk p inspector help`, and `gdk p inspector help find-class` work cleanly.
    for argv in [
        vec!["--data-dir", d, "p", "help", "--help"],
        vec!["--data-dir", d, "p", "inspector", "help"],
        vec!["--data-dir", d, "p", "inspector", "help", "find-class"],
    ] {
        let out = gdk_bin().args(&argv).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "help cmd {:?} failed", argv);
        assert!(!out.stdout.is_empty());
    }

    // 4. Dotted plugin ID resolves cleanly via `gdk schema p.<dotted-id>.<method>`.
    let dotted = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "schema",
            "p.example.inspector-a.find-class",
        ])
        .output()
        .unwrap();
    assert_eq!(
        dotted.status.code(),
        Some(0),
        "dotted schema lookup failed: {}",
        String::from_utf8_lossy(&dotted.stdout)
    );
    let dj: Value = serde_json::from_slice(&dotted.stdout).unwrap();
    assert_eq!(dj["data"]["target_command"], "p.inspector.find-class");
    assert_eq!(
        dj["data"]["schema"]["x-gdk-plugin"]["id"],
        "example.inspector-a"
    );

    // 5. Ambiguous plugin alias (`insp`) returns exit code 2 (`invalid_usage`).
    let ambig = gdk_bin()
        .args(["p", "insp", "echo", "--id", "1", "--data-dir", d, "--json"])
        .output()
        .unwrap();
    assert_eq!(ambig.status.code(), Some(2));
    let aj: Value = serde_json::from_slice(&ambig.stdout).unwrap();
    assert_eq!(aj["error"]["code"], "invalid_usage");

    // 6. Hidden tool is not projected into `gdk p --list` or `gdk p inspector`.
    let hidden = gdk_bin()
        .args([
            "p",
            "inspector",
            "inspect_secret_hidden",
            "--data-dir",
            d,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(hidden.status.code(), Some(4));

    // 7. Global flag `--session --json` fails cleanly with exit code 2 instead of silently eating `--json`.
    let bad_hoist = gdk_bin()
        .args([
            "p",
            "inspector",
            "find-class",
            "--session",
            "--json",
            "--data-dir",
            d,
        ])
        .output()
        .unwrap();
    assert_eq!(bad_hoist.status.code(), Some(2));

    // 8. 12-thread concurrent stress barrage: 60 parallel `gdk p` / `gdk run` / `gdk commands` calls.
    let mut handles = Vec::new();
    for tid in 0..12usize {
        let dir_str = d.to_string();
        handles.push(thread::spawn(move || {
            for iter in 0..5usize {
                let id_val = (tid * 100 + iter).to_string();
                let label = format!("t{tid}-i{iter}");
                let sub = if (tid + iter).is_multiple_of(2) {
                    "p"
                } else {
                    "run"
                };
                let out = gdk_bin()
                    .args([
                        sub,
                        "inspector-b",
                        "echo",
                        &id_val,
                        "--label",
                        &label,
                        "--data-dir",
                        &dir_str,
                        "--json",
                    ])
                    .output()
                    .unwrap();
                assert_eq!(
                    out.status.code(),
                    Some(0),
                    "concurrent {sub} failed: stdout={} stderr={}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                assert!(out.stderr.is_empty());
                let j: Value = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(j["ok"], true);
                assert_eq!(j["data"]["result"]["args"]["id"], json!(tid * 100 + iter));
                assert_eq!(j["data"]["result"]["args"]["label"], label);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert!(
        bridge.calls_handled.load(Ordering::Relaxed) >= 60,
        "expected all 60 concurrent plugin calls to complete"
    );
}

#[test]
fn fuzz_plugins_verify_list_info_and_toggle_handle_adversarial_manifests() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();
    let plugins_dir = data.path().join("plugins");
    fs::create_dir_all(&plugins_dir).unwrap();

    // Seed diverse valid + adversarial plugin directories.
    let good = plugins_dir.join("example.tools-demo");
    fs::create_dir_all(&good).unwrap();
    fs::write(
        good.join("plugin.json"),
        serde_json::to_vec_pretty(&json!({
            "apiVersion": 1,
            "id": "example.tools-demo",
            "name": "Tools Demo",
            "version": "1.0.0",
            "runtime": "declarative",
            "capabilities": ["analysis_read"],
            "mcpTools": [
                { "name": "demo_read", "description": "Read data", "isWrite": false },
                { "name": "demo_write", "description": "Write data", "capabilities": ["project_write"] },
                { "name": "", "description": "Ignored empty name" },
                12345
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    // Adversarial plugin manifests must never panic `plugins list`, `plugins info`, or `plugins verify`.
    let bad_manifests: &[(&str, &[u8])] = &[
        ("example.empty", b""),
        ("example.null-root", b"null"),
        ("example.array-root", b"[1, 2, 3]"),
        ("example.num-root", b"42"),
        ("example.bad-utf8", &[0xff, 0xfe, 0x00, 0x80]),
        (
            "example.traversal-entry",
            br#"{"apiVersion":1,"id":"example.traversal-entry","name":"Bad","version":"1.0.0","runtime":"native","entry":"../../evil.dll"}"#,
        ),
        (
            "example.bad-wasm",
            br#"{"apiVersion":1,"id":"example.bad-wasm","name":"BadWasm","version":"1.0.0","runtime":"wasm","entry":"bad.wasm"}"#,
        ),
        (
            "example.bad-caps",
            br#"{"apiVersion":1,"id":"example.bad-caps","name":"BadCaps","version":"1.0.0","runtime":"declarative","capabilities":"not-array"}"#,
        ),
        (
            "example.bad-version",
            br#"{"apiVersion":1,"id":"example.bad-version","name":"BadVer","version":"not a semver!!","runtime":"declarative"}"#,
        ),
    ];

    for (name, bytes) in bad_manifests {
        let pdir = plugins_dir.join(name);
        fs::create_dir_all(&pdir).unwrap();
        fs::write(pdir.join("plugin.json"), bytes).unwrap();
        if *name == "example.bad-wasm" {
            fs::write(pdir.join("bad.wasm"), b"NOT_WASM").unwrap();
        }
        let verify = gdk_bin()
            .args([
                "--json",
                "--data-dir",
                d,
                "plugins",
                "verify",
                pdir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            verify.status.code(),
            Some(2),
            "expected exit 2 for bad manifest {name}, got {:?}: {}",
            verify.status.code(),
            String::from_utf8_lossy(&verify.stdout)
        );
        let vj: Value = serde_json::from_slice(&verify.stdout).unwrap();
        assert_eq!(vj["ok"], false);
    }

    // `plugins list --json` and `plugins info` succeed cleanly and report declared tools.
    let list = gdk_bin()
        .args(["--json", "--data-dir", d, "plugins", "list"])
        .output()
        .unwrap();
    assert_eq!(list.status.code(), Some(0));

    let info = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "plugins",
            "info",
            "example.tools-demo",
        ])
        .output()
        .unwrap();
    assert_eq!(info.status.code(), Some(0));
    let ij: Value = serde_json::from_slice(&info.stdout).unwrap();
    let tools = ij["data"]["installed"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0]["name"], "demo_read");
    assert_eq!(tools[0]["is_write"], false);
    assert_eq!(tools[1]["name"], "demo_write");
    assert_eq!(tools[1]["is_write"], true);

    let info_human = gdk_bin()
        .args(["--data-dir", d, "plugins", "info", "example.tools-demo"])
        .output()
        .unwrap();
    assert_eq!(info_human.status.code(), Some(0));
    let txt = String::from_utf8_lossy(&info_human.stdout);
    assert!(txt.contains("demo_read [read]"));
    assert!(txt.contains("demo_write [write]"));

    // Randomized invalid plugin IDs to `enable`/`disable`/`remove` must return deterministic exit 2.
    let mut rng = Rng::new(0x9988_7766_5544_3322);
    let bad_ids = [
        "../escape",
        "a/b",
        "a\\b",
        "bad id with spaces",
        ".hidden",
        "trailing.",
        "foo..bar",
        "C:evil",
    ];
    for _ in 0..14 {
        let bad = rng.pick(&bad_ids);
        let out = gdk_bin()
            .args(["--json", "--data-dir", d, "plugins", "disable", bad])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for id '{bad}'");
    }
}

#[test]
fn fuzz_daemon_mcp_readonly_blocks_malformed_args_and_unknown_tools() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();

    let start = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "daemon",
            "start",
            "--idle-timeout",
            "60",
        ])
        .output()
        .unwrap();
    assert_eq!(start.status.code(), Some(0));

    let mut stdio = gdk_bin()
        .args(["--data-dir", d, "mcp", "stdio", "--daemon", "--read-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = stdio.stdin.as_mut().unwrap();
        // Non-object `arguments` must return a structured MCP tool error without crashing.
        for (id, bad_args) in [
            (1, json!("not-an-object")),
            (2, json!([1, 2, 3])),
            (3, json!(42)),
            (4, json!(true)),
        ] {
            writeln!(
                stdin,
                "{}",
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": "list_sessions", "arguments": bad_args }
                })
            )
            .unwrap();
        }
        // Write tool and unknown plugin tool in read-only mode must both return `isError: true`.
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "rename_symbol", "arguments": {"target": "0x1000", "name": "x"} }
            })
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": { "name": "example_write_plugin_tool", "arguments": {} }
            })
        )
        .unwrap();
        // Valid read-only tool still works afterwards.
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": { "name": "list_sessions", "arguments": null }
            })
        )
        .unwrap();
    }

    let out = stdio.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let responses: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(responses.len(), 7);
    for resp in &responses[0..4] {
        assert_eq!(resp["result"]["isError"], true);
        assert!(
            resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("JSON object")
        );
    }
    assert_eq!(responses[4]["result"]["isError"], true);
    assert_eq!(responses[5]["result"]["isError"], true);
    assert_eq!(responses[6]["result"]["isError"], false);

    let stop = gdk_bin()
        .args(["--json", "--data-dir", d, "daemon", "stop"])
        .output()
        .unwrap();
    assert_eq!(stop.status.code(), Some(0));
}
