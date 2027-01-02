use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const TOKEN: &str = "example-token";

fn gdk_bin(data_dir: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gdk"));
    for key in [
        "GDK_API_KEY",
        "GDK_LEASE_TOKEN",
        "GDK_CLOUD_TOKEN",
        "GDK_LICENSE_FILE",
        "GDK_BASE_URL",
        "GDK_DATA_DIR",
        "GDK_SETTINGS_PATH",
        "GDK_ENGINE_VERSION",
        "GDK_ENGINE_PATH",
        "GDK_VELOPACK_DIR",
        "GDK_HOME",
        "GDK_SESSION",
        "GDK_DAEMON_IDLE_SECS",
        "GDK_IPC_ADDR",
        "GDK_IPC_TOKEN",
        "GDK_PYTHON",
    ] {
        command.env_remove(key);
    }
    command.args(["--data-dir", data_dir]);
    command
}

fn run_json(command: &mut Command) -> (Option<i32>, Value) {
    let output: Output = command.output().expect("run gdk");
    let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid JSON output ({error}): stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.code(), value)
}

#[test]
fn script_new_load_list_and_validation_roundtrip() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().to_str().unwrap();

    let (code, created) = run_json(gdk_bin(data).args([
        "--json",
        "script",
        "new",
        "decrypt",
        "--template",
        "decrypt",
        "--global",
    ]));
    assert_eq!(code, Some(0));
    assert_eq!(created["command"], "script.new");
    let path = created["data"]["path"].as_str().unwrap();
    assert!(created["data"]["created"].as_bool().unwrap());
    let source = fs::read_to_string(path).unwrap();
    assert!(source.contains("@gdk.script(\"decrypt\""));
    assert!(source.contains("def main(session: gdk.Session)"));

    let (code, listed) = run_json(gdk_bin(data).args(["--json", "script", "list"]));
    assert_eq!(code, Some(0));
    let scripts = listed["data"]["scripts"].as_array().unwrap();
    assert!(scripts.iter().any(|item| item["name"] == "decrypt"
        && item["source"] == "global"
        && item["signature"] == "(session)"));
    for template in ["decrypt", "xrefs", "rename", "struct", "blank"] {
        assert!(
            scripts
                .iter()
                .any(|item| item["name"] == template && item["source"] == "built-in"),
            "missing built-in template {template}"
        );
    }

    let (code, loaded) = run_json(gdk_bin(data).args([
        "--json",
        "script",
        "load",
        path,
        "--as",
        "decrypt-copy",
        "--global",
    ]));
    assert_eq!(code, Some(0));
    assert_eq!(loaded["data"]["name"], "decrypt-copy");
    assert_eq!(loaded["data"]["entrypoint"], "main");
    assert_eq!(loaded["data"]["parameters"], json!(["session"]));
    assert_eq!(loaded["data"]["syntax_valid"], true);
    assert_eq!(loaded["data"]["metadata_valid"], true);

    let bad = temp.path().join("bad.py");
    fs::write(&bad, "def broken(:\n").unwrap();
    let (code, failed) = run_json(gdk_bin(data).args([
        "--json",
        "script",
        "load",
        bad.to_str().unwrap(),
        "--global",
    ]));
    assert_eq!(code, Some(2));
    assert_eq!(failed["ok"], false);
    assert_eq!(failed["error"]["code"], "invalid_usage");
    assert!(
        failed["error"]["message"]
            .as_str()
            .unwrap()
            .contains("invalid Python script")
    );

    let (code, duplicate) = run_json(gdk_bin(data).args([
        "--json",
        "script",
        "new",
        "decrypt",
        "--template",
        "blank",
        "--global",
    ]));
    assert_eq!(code, Some(2));
    assert!(
        duplicate["error"]["message"]
            .as_str()
            .unwrap()
            .contains("already exists")
    );
}

struct MockDesktop {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockDesktop {
    fn start(daemon_dir: &std::path::Path) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let edit_count = Arc::new(AtomicUsize::new(0));
        let edit_thread = Arc::clone(&edit_count);
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let frame: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                        let request = &frame["request"];
                        let op = request["op"].as_str().unwrap_or("");
                        let edits = edit_thread.load(Ordering::SeqCst);
                        let response = if frame["token"] != TOKEN {
                            json!({
                                "ok": false,
                                "error": {"code": "auth_required", "message": "Bad token"}
                            })
                        } else {
                            match op {
                                "ping" => json!({
                                    "ok": true,
                                    "dirty": edits > 0,
                                    "edit_count": edits,
                                    "data": {
                                        "ok": true,
                                        "kind": "desktop",
                                        "session_id": "desktop-example",
                                        "name": "example",
                                        "binary": "example.exe",
                                        "project": null,
                                        "engine_version": "0.2.1",
                                        "architecture": "X64",
                                        "bitness": 64,
                                        "read_only": false,
                                        "attachable": true,
                                        "dirty": edits > 0,
                                        "edit_count": edits,
                                        "debugger_attached": false,
                                        "debug_policy": "off",
                                        "debug_allow_launch": false,
                                        "debug_allow_attach": false
                                    }
                                }),
                                "snapshot" => json!({
                                    "ok": true,
                                    "dirty": edits > 0,
                                    "edit_count": edits,
                                    "data": {
                                        "protocol_version": 2,
                                        "session_id": "desktop-example",
                                        "kind": "desktop",
                                        "identity": {},
                                        "binary": "example.exe",
                                        "status": "ready",
                                        "mode": "balanced",
                                        "engine_version": "0.2.1",
                                        "architecture": "X64",
                                        "bitness": 64,
                                        "dirty": edits > 0,
                                        "edit_count": edits,
                                        "permissions": {
                                            "read_only": false,
                                            "attachable": true,
                                            "debug_policy": "off",
                                            "debug_allow_launch": false,
                                            "debug_allow_attach": false
                                        },
                                        "jobs": [],
                                        "agent_jobs": [],
                                        "attached_clients": [],
                                        "event_seq": 0,
                                        "earliest_event_seq": 0,
                                        "networking_enabled": false,
                                        "created_at": 1,
                                        "updated_at": 1
                                    }
                                }),
                                "transaction" => {
                                    let count = request["edits"].as_array().map_or(0, Vec::len);
                                    edit_thread.fetch_add(count, Ordering::SeqCst);
                                    json!({
                                        "ok": true,
                                        "dirty": true,
                                        "edit_count": edits + count,
                                        "data": {
                                            "session_id": "desktop-example",
                                            "action": "transaction",
                                            "applied": true,
                                            "dirty": true
                                        }
                                    })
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
                        let mut bytes = serde_json::to_vec(&response).unwrap();
                        bytes.push(b'\n');
                        let _ = stream.write_all(&bytes);
                        let _ = stream.flush();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        let pid = std::process::id();
        let descriptor = json!({
            "id": format!("desktop-{pid}"),
            "name": "example",
            "pid": pid,
            "addr": addr,
            "token": TOKEN,
            "window_label": "GDK - example",
            "binary": "example.exe",
            "binary_sha256": "",
            "binary_revision": "",
            "project": null,
            "project_revision": null,
            "engine_version": "0.2.1",
            "architecture": "X64",
            "bitness": 64,
            "read_only": false,
            "attachable": true,
            "dirty": false,
            "edit_count": 0,
            "debugger_attached": false,
            "debug_permissions": {"policy": "off", "allow_launch": false, "allow_attach": false},
            "started_at": 1,
            "updated_at": 1
        });
        fs::create_dir_all(daemon_dir).unwrap();
        fs::write(
            daemon_dir.join(format!("desktop-{pid}.json")),
            serde_json::to_vec(&descriptor).unwrap(),
        )
        .unwrap();
        Self {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockDesktop {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[test]
fn script_eval_captures_env_stdout_result_exit_and_timeout() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().to_str().unwrap();
    let _mock = MockDesktop::start(&temp.path().join("daemon"));

    let code = "import os\n\
        print('hello')\n\
        print(os.environ['GDK_SESSION_KIND'])\n\
        print(os.environ['GDK_SCRIPT_ARGS_JSON'])\n\
        print(chr(30)+'GDK_EVENT'+chr(31)+'{\"kind\":\"result\",\"payload\":{\"answer\":42}}')";
    let (status, payload) =
        run_json(gdk_bin(data).args(["--json", "script", "eval", code, "--arg", "key=value"]));
    assert_eq!(status, Some(0), "{payload}");
    let payload_data = &payload["data"];
    assert_eq!(payload_data["ok"], true);
    assert_eq!(payload_data["exit_code"], 0);
    assert_eq!(payload_data["session_kind"], "desktop");
    assert_eq!(payload_data["result"], json!({"answer": 42}));
    assert_eq!(payload_data["edits_applied"], 0);
    let stdout = payload_data["stdout"].as_str().unwrap();
    assert!(stdout.contains("hello"));
    assert!(stdout.contains("desktop"));
    assert!(stdout.contains("\"key\":\"value\""));
    assert!(!stdout.contains("GDK_EVENT"));

    let (status, payload) = run_json(gdk_bin(data).args([
        "--json",
        "script",
        "eval",
        "import sys; print('bye'); sys.exit(7)",
    ]));
    assert_eq!(status, Some(7));
    assert_eq!(payload["data"]["ok"], false);
    assert_eq!(payload["data"]["exit_code"], 7);
    assert_eq!(payload["data"]["stdout"].as_str().unwrap().trim(), "bye");

    let started = Instant::now();
    let (status, payload) = run_json(gdk_bin(data).args([
        "--json",
        "script",
        "eval",
        "import time; time.sleep(30)",
        "--timeout",
        "1",
    ]));
    let elapsed = started.elapsed();
    assert_eq!(status, Some(124), "{payload}");
    assert_eq!(payload["data"]["ok"], false);
    assert_eq!(payload["data"]["exit_code"], 124);
    assert!(
        elapsed < Duration::from_secs(5),
        "timeout took too long: {elapsed:?}"
    );
}
