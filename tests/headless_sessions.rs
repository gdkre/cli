use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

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

#[test]
fn guide_core_topics_and_dynamic_plugin_guides_work_without_hardcoded_plugins() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();

    // Overview works in both human and JSON modes.
    let overview = gdk_bin()
        .args(["--json", "--data-dir", d, "guide"])
        .output()
        .unwrap();
    assert_eq!(overview.status.code(), Some(0));
    assert!(overview.stderr.is_empty());
    let ov_json: Value = serde_json::from_slice(&overview.stdout).unwrap();
    assert_eq!(ov_json["ok"], true);
    assert_eq!(ov_json["command"], "guide");
    assert_eq!(ov_json["data"]["topic"], "overview");

    // Seed two installed plugins: one with manifest `"guide"` + enabled, one with
    // conventional `guide.md` + disabled, and one attempting path traversal.
    let plugins_dir = data.path().join("plugins");
    let p1 = plugins_dir.join("example.analyzer");
    fs::create_dir_all(p1.join("docs")).unwrap();
    fs::write(
        p1.join("plugin.json"),
        r#"{
            "apiVersion": 1,
            "id": "example.analyzer",
            "name": "Example Analyzer",
            "version": "1.0.0",
            "runtime": "declarative",
            "description": "Custom analysis guide",
            "guide": { "topic": "example-topic", "path": "docs/guide.md", "summary": "Example plugin workflow" }
        }"#,
    )
    .unwrap();
    fs::write(
        p1.join("docs").join("guide.md"),
        "# Example Plugin Guide\nRun `gdk call example_tool --json`.\n",
    )
    .unwrap();

    let p2 = plugins_dir.join("example.disabled");
    fs::create_dir_all(&p2).unwrap();
    fs::write(
        p2.join("plugin.json"),
        r#"{"apiVersion":1,"id":"example.disabled","name":"Disabled","version":"1.0.0","runtime":"declarative"}"#,
    )
    .unwrap();
    fs::write(p2.join("guide.md"), "# Should be hidden when disabled\n").unwrap();

    let p3 = plugins_dir.join("example.traversal");
    fs::create_dir_all(&p3).unwrap();
    fs::write(
        p3.join("plugin.json"),
        r#"{"apiVersion":1,"id":"example.traversal","name":"Bad","version":"1.0.0","runtime":"declarative","guide":"../escape.md"}"#,
    )
    .unwrap();
    fs::write(plugins_dir.join("escape.md"), "# Should never be read\n").unwrap();

    fs::create_dir_all(data.path().join("config")).unwrap();
    fs::write(
        data.path().join("config").join("settings.json"),
        r#"{"disabled_plugins":["example.disabled"]}"#,
    )
    .unwrap();

    // `gdk guide list --json` returns all 7 core topics plus the enabled plugin guide only.
    let list_out = gdk_bin()
        .args(["--json", "--data-dir", d, "guide", "list"])
        .output()
        .unwrap();
    assert_eq!(list_out.status.code(), Some(0));
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json["command"], "guide.list");
    let guides = list_json["data"]["guides"].as_array().unwrap();
    for core_topic in [
        "sessions", "analyze", "edit", "types", "diff", "scripts", "mcp",
    ] {
        assert!(
            guides
                .iter()
                .any(|g| g["topic"] == core_topic && g["source"] == "core"),
            "missing core guide topic '{core_topic}'"
        );
    }
    assert!(
        guides
            .iter()
            .any(|g| g["topic"] == "example-topic" && g["source"] == "example.analyzer"),
        "missing dynamically discovered plugin guide"
    );
    assert!(
        !guides.iter().any(|g| g["source"] == "example.disabled"),
        "disabled plugin guide must not be listed"
    );
    assert!(
        !guides.iter().any(|g| g["source"] == "example.traversal"),
        "path-traversal plugin guide must be rejected"
    );

    // Fetch plugin guide by both declared topic and plugin ID.
    for selector in ["example-topic", "example.analyzer"] {
        let g = gdk_bin()
            .args(["--json", "--data-dir", d, "guide", selector])
            .output()
            .unwrap();
        assert_eq!(g.status.code(), Some(0));
        let gj: Value = serde_json::from_slice(&g.stdout).unwrap();
        assert!(
            gj["data"]["content"]
                .as_str()
                .unwrap()
                .contains("gdk call example_tool")
        );
    }

    // Fetch every core topic cleanly.
    for topic in [
        "sessions", "analyze", "edit", "types", "diff", "scripts", "mcp",
    ] {
        let g = gdk_bin()
            .args(["--data-dir", d, "guide", topic])
            .output()
            .unwrap();
        assert_eq!(g.status.code(), Some(0));
        assert!(!g.stdout.is_empty());
    }

    // Unknown topic exits with code 4 (not_found).
    let unknown = gdk_bin()
        .args(["--json", "--data-dir", d, "guide", "nonexistent-topic"])
        .output()
        .unwrap();
    assert_eq!(unknown.status.code(), Some(4));
}

#[test]
fn skill_install_writes_minimal_bootstrap_pointer_and_schemas_validate() {
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();

    let inst = gdk_bin()
        .env("GDK_HOME", home.path())
        .args([
            "--json",
            "--data-dir",
            d,
            "skill",
            "install",
            "claude",
            "--scope",
            "user",
        ])
        .output()
        .unwrap();
    assert_eq!(inst.status.code(), Some(0));

    let skill_path = home
        .path()
        .join(".claude")
        .join("skills")
        .join("gdk")
        .join("SKILL.md");
    let content = fs::read_to_string(&skill_path).unwrap();
    assert!(
        content.lines().count() <= 15,
        "SKILL.md should be an ultra-thin bootstrap pointer, got {} lines:\n{content}",
        content.lines().count()
    );
    for needle in [
        "--json --yes",
        "gdk guide",
        "gdk guide list",
        "gdk open",
        "gdk sessions",
        "gdk save",
        "gdk close",
        "--session",
        "GDK_SESSION",
    ] {
        assert!(
            content.contains(needle),
            "expected thin SKILL.md to contain '{needle}':\n{content}"
        );
    }

    // Verify new schemas and catalog entries.
    for key in [
        "guide",
        "guide.list",
        "open",
        "sessions",
        "session.list",
        "save",
        "close",
        "daemon.status",
        "daemon.start",
        "daemon.stop",
        "rename",
        "comment",
        "sig",
        "type",
        "bookmark.add",
        "bookmark.list",
        "bookmark.remove",
        "import-types",
        "call",
    ] {
        let out = gdk_bin().args(["schema", key]).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "schema {key} failed");
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(v.get("$schema").is_some(), "missing $schema for {key}");
    }

    let catalog_out = gdk_bin().args(["commands", "--json"]).output().unwrap();
    assert_eq!(catalog_out.status.code(), Some(0));
    let catalog: Value = serde_json::from_slice(&catalog_out.stdout).unwrap();
    assert!(
        catalog["data"]["global_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["long"] == "--session")
    );
    // Internal hidden daemon subcommands must not leak into public catalog.
    let daemon_cmd = catalog["data"]["commands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "daemon")
        .expect("daemon command in catalog");
    let daemon_subs = daemon_cmd["subcommands"].as_array().unwrap();
    assert!(!daemon_subs.iter().any(|s| s["name"] == "serve"));
    assert!(!daemon_subs.iter().any(|s| s["name"] == "worker"));
}

#[test]
fn daemon_lifecycle_status_stop_mcp_stdio_bridge_and_idle_auto_exit() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();

    // Before start, `sessions` and `daemon status` report stopped without auto-starting.
    let sess0 = gdk_bin()
        .args(["--json", "--data-dir", d, "sessions"])
        .output()
        .unwrap();
    assert_eq!(sess0.status.code(), Some(0));
    let sj0: Value = serde_json::from_slice(&sess0.stdout).unwrap();
    assert_eq!(sj0["data"]["daemon_running"], false);
    assert!(sj0["data"]["sessions"].as_array().unwrap().is_empty());

    let st0 = gdk_bin()
        .args(["--json", "--data-dir", d, "daemon", "status"])
        .output()
        .unwrap();
    assert_eq!(st0.status.code(), Some(0));
    let st0_j: Value = serde_json::from_slice(&st0.stdout).unwrap();
    assert_eq!(st0_j["data"]["running"], false);

    // Explicitly start daemon with long idle timeout, inspect status, bridge MCP stdio, then stop.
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
    assert_eq!(
        start.status.code(),
        Some(0),
        "daemon start failed: stdout={} stderr={}",
        String::from_utf8_lossy(&start.stdout),
        String::from_utf8_lossy(&start.stderr)
    );
    let start_j: Value = serde_json::from_slice(&start.stdout).unwrap();
    assert_eq!(start_j["data"]["running"], true);
    assert!(start_j["data"]["pid"].as_u64().unwrap_or(0) > 0);

    // `gdk mcp stdio --daemon --read-only` talks directly to the running daemon.
    let mut mcp_child = gdk_bin()
        .args(["--data-dir", d, "mcp", "stdio", "--daemon", "--read-only"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = mcp_child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_sessions","arguments":{}}})
        )
        .unwrap();
    }
    let mcp_out = mcp_child.wait_with_output().unwrap();
    assert_eq!(mcp_out.status.code(), Some(0));
    let mcp_lines: Vec<Value> = String::from_utf8_lossy(&mcp_out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(mcp_lines.len(), 2);
    let tools = mcp_lines[0]["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "list_sessions"));
    assert!(
        !tools.iter().any(|t| t["name"] == "rename_symbol"),
        "read-only daemon MCP must filter write tools"
    );
    assert_eq!(mcp_lines[1]["result"]["isError"], false);

    // Explicit `gdk daemon stop` stops it cleanly.
    let stop = gdk_bin()
        .args(["--json", "--data-dir", d, "daemon", "stop"])
        .output()
        .unwrap();
    assert_eq!(stop.status.code(), Some(0));
    let stop_j: Value = serde_json::from_slice(&stop.stdout).unwrap();
    assert_eq!(stop_j["data"]["stopped"], true);

    // Wait briefly for daemon process to exit and remove state.json.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let st = gdk_bin()
            .args(["--json", "--data-dir", d, "daemon", "status"])
            .output()
            .unwrap();
        let st_j: Value = serde_json::from_slice(&st.stdout).unwrap();
        if st_j["data"]["running"] == false {
            break;
        }
        assert!(Instant::now() < deadline, "daemon did not stop in time");
        thread::sleep(Duration::from_millis(50));
    }

    // Idle auto-exit test: start daemon with 1-second idle timeout and 0 sessions.
    let idle_start = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "daemon",
            "start",
            "--idle-timeout",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(idle_start.status.code(), Some(0));

    let idle_deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let st = gdk_bin()
            .args(["--json", "--data-dir", d, "daemon", "status"])
            .output()
            .unwrap();
        let st_j: Value = serde_json::from_slice(&st.stdout).unwrap();
        if st_j["data"]["running"] == false {
            break;
        }
        assert!(
            Instant::now() < idle_deadline,
            "daemon failed to auto-exit after idle timeout with 0 sessions"
        );
        thread::sleep(Duration::from_millis(150));
    }
}

/// Starts a lightweight mock Desktop loopback IPC server speaking the unified
/// `WorkerRequestEnvelope` / `WorkerResponse` JSON wire protocol and advertises
/// `<data_dir>/daemon/desktop-<pid>.json`.
struct MockDesktopBridge {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    read_only: std::sync::Arc<std::sync::atomic::AtomicBool>,
    renamed: std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, String>>>,
    handle: Option<thread::JoinHandle<()>>,
    daemon_dir: std::path::PathBuf,
    pid: u32,
}

impl MockDesktopBridge {
    fn start(daemon_dir: &std::path::Path, binary: &str, read_only: bool) -> Self {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let token = "tok-desktop-example-123".to_string();
        let pid = std::process::id();
        let session_id = format!("desktop-{pid}");

        let desc = gdk_install::DesktopSessionDescriptor {
            id: session_id.clone(),
            name: Some("example-desktop".to_string()),
            pid,
            addr: addr.clone(),
            token: token.clone(),
            window_label: "GDK - example.bin".to_string(),
            binary: binary.to_string(),
            project: Some("/tmp/example.gdkp".to_string()),
            engine_version: "0.2.1".to_string(),
            architecture: "X64".to_string(),
            bitness: 64,
            read_only,
            dirty: false,
            edit_count: 0,
            debugger_attached: true,
            started_at: 1_700_000_000,
            updated_at: 1_700_000_001,
        };
        gdk_install::write_desktop_session(daemon_dir, &desc).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let ro = Arc::new(AtomicBool::new(read_only));
        let renamed = Arc::new(Mutex::new(std::collections::BTreeMap::<String, String>::new()));

        let stop_bg = Arc::clone(&stop);
        let ro_bg = Arc::clone(&ro);
        let renamed_bg = Arc::clone(&renamed);
        let bin_str = binary.to_string();
        let sid_bg = session_id.clone();

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let read_s = stream.try_clone().unwrap();
                        let mut reader = BufReader::new(read_s);
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let env: Value = serde_json::from_str(&line).unwrap();
                        let resp = if env["token"].as_str() != Some(token.as_str()) {
                            json!({
                                "ok": false,
                                "error": {
                                    "exit_code": 3,
                                    "code": "auth_required",
                                    "message": "invalid Desktop session IPC token"
                                }
                            })
                        } else {
                            let req = &env["request"];
                            let op = req["op"].as_str().unwrap_or("");
                            let is_ro = ro_bg.load(Ordering::Acquire);
                            let ren_map = renamed_bg.lock().unwrap().clone();
                            let edit_count = ren_map.len();
                            match op {
                                "ping" => json!({
                                    "ok": true,
                                    "dirty": edit_count > 0,
                                    "edit_count": edit_count,
                                    "project": "/tmp/example.gdkp",
                                    "data": {
                                        "ok": true,
                                        "kind": "desktop",
                                        "session_id": sid_bg,
                                        "pid": pid,
                                        "name": "example-desktop",
                                        "window_label": "GDK - example.bin",
                                        "binary": bin_str,
                                        "project": "/tmp/example.gdkp",
                                        "engine_version": "0.2.1",
                                        "architecture": "X64",
                                        "bitness": 64,
                                        "read_only": is_ro,
                                        "dirty": edit_count > 0,
                                        "edit_count": edit_count,
                                        "debugger_attached": true,
                                        "started_at": 1_700_000_000u64,
                                    }
                                }),
                                "functions" => {
                                    let fn_name = ren_map
                                        .get("0x140001000")
                                        .cloned()
                                        .unwrap_or_else(|| "main".to_string());
                                    json!({
                                        "ok": true,
                                        "dirty": edit_count > 0,
                                        "edit_count": edit_count,
                                        "data": {
                                            "binary": bin_str,
                                            "total": 1,
                                            "offset": 0,
                                            "limit": 200,
                                            "functions": [{
                                                "address": "0x140001000",
                                                "size": 64,
                                                "name": fn_name,
                                                "is_entry_point": true,
                                                "is_thunk": false,
                                                "is_import": false,
                                                "is_export": false
                                            }]
                                        }
                                    })
                                }
                                "decompile" => json!({
                                    "ok": true,
                                    "dirty": edit_count > 0,
                                    "edit_count": edit_count,
                                    "data": {
                                        "binary": bin_str,
                                        "engine_version": "0.2.1",
                                        "address": "0x140001000",
                                        "tier": "c",
                                        "raw": false,
                                        "signature": "int main(void)",
                                        "lines": ["int main(void) {", "    return 0;", "}"],
                                        "source_va": [null, "0x140001000", null],
                                        "results": []
                                    }
                                }),
                                "rename" => {
                                    if is_ro {
                                        json!({
                                            "ok": false,
                                            "error": {
                                                "exit_code": 2,
                                                "code": "read_only",
                                                "message": "Desktop session is in read-only mode; cannot rename symbol",
                                                "remediation": "Disable read-only mode in Desktop Settings."
                                            }
                                        })
                                    } else {
                                        let target = req["target"].as_str().unwrap_or("").to_string();
                                        let new_name =
                                            req["new_name"].as_str().unwrap_or("").to_string();
                                        renamed_bg
                                            .lock()
                                            .unwrap()
                                            .insert(target.clone(), new_name.clone());
                                        json!({
                                            "ok": true,
                                            "dirty": true,
                                            "edit_count": edit_count + 1,
                                            "data": {
                                                "session_id": sid_bg,
                                                "action": "rename",
                                                "address": target,
                                                "value": new_name,
                                                "detail": format!("renamed symbol -> '{new_name}'"),
                                                "dirty": true
                                            }
                                        })
                                    }
                                }
                                "comment" => {
                                    if is_ro {
                                        json!({
                                            "ok": false,
                                            "error": {
                                                "exit_code": 2,
                                                "code": "read_only",
                                                "message": "Desktop session is in read-only mode; cannot set comment",
                                                "remediation": "Disable read-only mode in Desktop Settings."
                                            }
                                        })
                                    } else {
                                        json!({
                                            "ok": true,
                                            "dirty": true,
                                            "edit_count": edit_count + 1,
                                            "data": {
                                                "session_id": sid_bg,
                                                "action": "comment",
                                                "address": req["target"],
                                                "value": req["text"],
                                                "detail": "set comment",
                                                "dirty": true
                                            }
                                        })
                                    }
                                }
                                _ => json!({
                                    "ok": false,
                                    "error": {
                                        "exit_code": 1,
                                        "code": "runtime_failure",
                                        "message": format!("unsupported mock op {op}")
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
            read_only: ro,
            renamed,
            handle: Some(handle),
            daemon_dir: daemon_dir.to_path_buf(),
            pid,
        }
    }

    fn set_read_only(&self, ro: bool) {
        self.read_only
            .store(ro, std::sync::atomic::Ordering::Release);
    }
}

impl Drop for MockDesktopBridge {
    fn drop(&mut self) {
        self.stop
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        gdk_install::remove_desktop_session(&self.daemon_dir, self.pid);
    }
}

#[test]
fn desktop_session_discovery_auto_targeting_mutations_and_readonly_work_without_daemon() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();
    let daemon_dir = data.path().join("daemon");

    // Seed a stale desktop descriptor with a dead PID to verify automatic pruning.
    let stale_desc = gdk_install::DesktopSessionDescriptor {
        id: "desktop-999999991".to_string(),
        name: Some("stale".to_string()),
        pid: 999_999_991,
        addr: "127.0.0.1:1".to_string(),
        token: "stale-tok".to_string(),
        window_label: "GDK - stale".to_string(),
        binary: "/tmp/stale.bin".to_string(),
        project: None,
        engine_version: "0.2.1".to_string(),
        architecture: "X64".to_string(),
        bitness: 64,
        read_only: false,
        dirty: false,
        edit_count: 0,
        debugger_attached: false,
        started_at: 1,
        updated_at: 1,
    };
    let stale_path = gdk_install::write_desktop_session(&daemon_dir, &stale_desc).unwrap();
    assert!(stale_path.is_file());

    let mock = MockDesktopBridge::start(&daemon_dir, "/tmp/example.bin", false);

    // 1. With no headless daemon running, `gdk sessions --json` lists the Desktop session
    //    with `kind: "desktop"`, `debugger_attached: true`, and prunes the stale descriptor.
    let sess_out = gdk_bin()
        .args(["--json", "--data-dir", d, "sessions"])
        .output()
        .unwrap();
    assert_eq!(sess_out.status.code(), Some(0));
    assert!(!stale_path.exists(), "stale desktop descriptor must be pruned");
    let sess_j: Value = serde_json::from_slice(&sess_out.stdout).unwrap();
    assert_eq!(sess_j["data"]["daemon_running"], false);
    let sessions = sess_j["data"]["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["kind"], "desktop");
    assert_eq!(sessions[0]["debugger_attached"], true);
    assert_eq!(sessions[0]["binary"], "/tmp/example.bin");
    assert_eq!(sessions[0]["project"], "/tmp/example.gdkp");

    // 2. `gdk functions --json` and `gdk decompile main --json` auto-target the sole
    //    Desktop session without specifying `--session`.
    let fn_out = gdk_bin()
        .args(["--json", "--data-dir", d, "functions"])
        .output()
        .unwrap();
    assert_eq!(fn_out.status.code(), Some(0));
    let fn_j: Value = serde_json::from_slice(&fn_out.stdout).unwrap();
    assert_eq!(fn_j["data"]["functions"][0]["name"], "main");

    let dec_out = gdk_bin()
        .args(["--json", "--data-dir", d, "decompile", "main"])
        .output()
        .unwrap();
    assert_eq!(dec_out.status.code(), Some(0));
    let dec_j: Value = serde_json::from_slice(&dec_out.stdout).unwrap();
    assert_eq!(dec_j["data"]["signature"], "int main(void)");

    // 3. `gdk rename 0x140001000 init_config` mutates Desktop state live and is visible
    //    on subsequent `gdk functions --json` and `gdk sessions --json` (dirty: true).
    let ren_out = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "rename",
            "0x140001000",
            "init_config",
        ])
        .output()
        .unwrap();
    assert_eq!(ren_out.status.code(), Some(0));
    let ren_j: Value = serde_json::from_slice(&ren_out.stdout).unwrap();
    assert_eq!(ren_j["data"]["value"], "init_config");
    assert_eq!(
        mock.renamed
            .lock()
            .unwrap()
            .get("0x140001000")
            .map(String::as_str),
        Some("init_config")
    );

    // Also test explicit `--session desktop` and `GDK_SESSION=example-desktop`.
    let fn_after = gdk_bin()
        .args(["--json", "--data-dir", d, "--session", "desktop", "functions"])
        .output()
        .unwrap();
    assert_eq!(fn_after.status.code(), Some(0));
    let fn_after_j: Value = serde_json::from_slice(&fn_after.stdout).unwrap();
    assert_eq!(fn_after_j["data"]["functions"][0]["name"], "init_config");

    let sess_dirty = gdk_bin()
        .env("GDK_SESSION", "example-desktop")
        .args(["--json", "--data-dir", d, "sessions"])
        .output()
        .unwrap();
    assert_eq!(sess_dirty.status.code(), Some(0));
    let sess_dirty_j: Value = serde_json::from_slice(&sess_dirty.stdout).unwrap();
    assert_eq!(sess_dirty_j["data"]["sessions"][0]["dirty"], true);

    // 4. Toggling Desktop read-only rejects mutations with actionable error while reads succeed.
    mock.set_read_only(true);
    let ro_ren = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "rename",
            "0x140001000",
            "blocked_name",
        ])
        .output()
        .unwrap();
    assert_eq!(ro_ren.status.code(), Some(2));
    let ro_ren_j: Value = serde_json::from_slice(&ro_ren.stdout).unwrap();
    assert_eq!(ro_ren_j["ok"], false);
    assert_eq!(ro_ren_j["error"]["code"], "read_only");
    assert!(ro_ren_j["error"]["remediation"].as_str().is_some());

    let ro_comment = gdk_bin()
        .args(["--json", "--data-dir", d, "comment", "0x140001000", "note"])
        .output()
        .unwrap();
    assert_eq!(ro_comment.status.code(), Some(2));

    let ro_read = gdk_bin()
        .args(["--json", "--data-dir", d, "functions"])
        .output()
        .unwrap();
    assert_eq!(ro_read.status.code(), Some(0));

    // 5. `gdk close --session desktop` refuses cleanly rather than failing mysteriously.
    let close_desktop = gdk_bin()
        .args(["--json", "--data-dir", d, "--session", "desktop", "close"])
        .output()
        .unwrap();
    assert_eq!(close_desktop.status.code(), Some(2));
}
