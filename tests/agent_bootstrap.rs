use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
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
        .env_remove("GDK_VELOPACK_DIR")
        .env_remove("GDK_HOME");
    cmd
}

struct MockResp {
    status: u16,
    body: Vec<u8>,
}

struct MockServer {
    origin: String,
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn start(routes: HashMap<String, MockResp>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://{addr}");
        let port = addr.port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0u8; 8192];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let (status, body) = match routes.get(path) {
                            Some(r) => (r.status, r.body.as_slice()),
                            None => (404, br#"{"error":"not found"}"#.as_slice()),
                        };
                        let header = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(body);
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
            origin,
            port,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn doctor_on_fresh_machine_emits_remediations_and_exits_cleanly() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();

    let out = gdk_bin()
        .args(["--json", "--data-dir", d, "doctor"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());

    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["command"], "doctor");
    assert_eq!(payload["data"]["healthy"], false);

    let checks = payload["data"]["checks"].as_array().unwrap();
    let engine_check = checks.iter().find(|c| c["id"] == "engine").unwrap();
    assert_eq!(engine_check["status"], "error");
    assert_eq!(engine_check["remediation"], "gdk engine install latest");

    let auth_check = checks.iter().find(|c| c["id"] == "auth").unwrap();
    assert_eq!(auth_check["status"], "error");
    assert_eq!(auth_check["remediation"], "gdk auth login");

    // `--fix` initializes missing canonical directories cleanly.
    let fix_out = gdk_bin()
        .args(["--json", "--data-dir", d, "doctor", "--fix"])
        .output()
        .unwrap();
    assert_eq!(fix_out.status.code(), Some(0));
    assert!(data.path().join("engines").is_dir());
    assert!(data.path().join("plugins").is_dir());
    assert!(data.path().join("config").is_dir());
}

#[test]
fn auth_and_config_flows_work_without_leaking_secrets() {
    let mut routes = HashMap::new();
    routes.insert(
        "/api/desktop/licenses".to_string(),
        MockResp {
            status: 200,
            body: serde_json::to_vec(&json!({
                "active_license_id": "lic-1",
                "active_lease_id": "lease-1",
                "licenses": [
                    {
                        "id": "lic-1",
                        "kind": "personal",
                        "edition": "Pro",
                        "status": "active",
                        "label": "Example Personal",
                        "user_has_active_lease": true
                    },
                    {
                        "id": "lic-2",
                        "kind": "team_floating",
                        "edition": "Team",
                        "status": "active",
                        "team_name": "Example Corp",
                        "seat_limit": 5,
                        "seats_in_use": 2
                    }
                ]
            }))
            .unwrap(),
        },
    );
    routes.insert(
        "/api/desktop/lease/switch".to_string(),
        MockResp {
            status: 200,
            body: serde_json::to_vec(&json!({
                "lease_token": "super-secret-switched-token-999",
                "lease_id": "lease-2",
                "license_id": "lic-2",
                "license_kind": "team_floating",
                "offline_until": "2027-01-01T00:00:00Z",
                "license_file": { "id": "lic-2", "signature": "example" }
            }))
            .unwrap(),
        },
    );
    routes.insert(
        "/api/desktop/lease/release".to_string(),
        MockResp {
            status: 200,
            body: br#"{"ok":true}"#.to_vec(),
        },
    );
    let server = MockServer::start(routes);

    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();
    let secret = "super-secret-api-key-12345";

    let login = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "--origin",
            &server.origin,
            "auth",
            "login",
            "--api-key",
            secret,
        ])
        .output()
        .unwrap();
    assert_eq!(login.status.code(), Some(0));
    let login_str = String::from_utf8_lossy(&login.stdout);
    assert!(
        !login_str.contains(secret),
        "auth login must never leak raw secret"
    );

    let status = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "--origin",
            &server.origin,
            "auth",
            "status",
        ])
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(0));
    let status_str = String::from_utf8_lossy(&status.stdout);
    assert!(
        !status_str.contains(secret),
        "auth status must never leak raw secret"
    );
    let sj: Value = serde_json::from_str(&status_str).unwrap();
    assert_eq!(sj["data"]["authenticated"], true);
    assert_eq!(sj["data"]["license_id"], "lic-1");

    let leases = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "--origin",
            &server.origin,
            "auth",
            "leases",
        ])
        .output()
        .unwrap();
    assert_eq!(leases.status.code(), Some(0));
    let lj: Value = serde_json::from_slice(&leases.stdout).unwrap();
    assert_eq!(lj["data"]["licenses"].as_array().unwrap().len(), 2);

    let sw = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "--origin",
            &server.origin,
            "auth",
            "switch",
            "lic-2",
        ])
        .output()
        .unwrap();
    assert_eq!(sw.status.code(), Some(0));
    let sw_str = String::from_utf8_lossy(&sw.stdout);
    assert!(!sw_str.contains("super-secret-switched-token-999"));
    assert!(
        data.path()
            .join("licenses")
            .join("web.gdk-license")
            .is_file()
    );

    let logout = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "--origin",
            &server.origin,
            "auth",
            "logout",
        ])
        .output()
        .unwrap();
    assert_eq!(logout.status.code(), Some(0));
    let loj: Value = serde_json::from_slice(&logout.stdout).unwrap();
    assert_eq!(loj["data"]["released_remote"], true);

    // Config set/get/list/unset + secret redaction.
    let def_port = gdk_bin()
        .args(["--json", "--data-dir", d, "config", "get", "mcp.port"])
        .output()
        .unwrap();
    assert_eq!(def_port.status.code(), Some(0));
    let dpj: Value = serde_json::from_slice(&def_port.stdout).unwrap();
    assert_eq!(dpj["data"]["value"], 47325);
    assert_eq!(dpj["data"]["is_default"], true);

    let set_ro = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "config",
            "set",
            "mcp.readOnly",
            "true",
        ])
        .output()
        .unwrap();
    assert_eq!(set_ro.status.code(), Some(0));

    let set_secret = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "config",
            "set",
            "example.api_key",
            "do-not-leak",
        ])
        .output()
        .unwrap();
    assert_eq!(set_secret.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&set_secret.stdout).contains("do-not-leak"));

    let list = gdk_bin()
        .args(["--json", "--data-dir", d, "config", "list"])
        .output()
        .unwrap();
    assert_eq!(list.status.code(), Some(0));
    let list_str = String::from_utf8_lossy(&list.stdout);
    assert!(
        !list_str.contains("do-not-leak"),
        "config list must redact secrets"
    );
    assert!(list_str.contains("[REDACTED]"));

    let unset = gdk_bin()
        .args(["--json", "--data-dir", d, "config", "unset", "mcp.readOnly"])
        .output()
        .unwrap();
    assert_eq!(unset.status.code(), Some(0));
    let uj: Value = serde_json::from_slice(&unset.stdout).unwrap();
    assert_eq!(uj["data"]["removed"], true);
}

#[test]
fn mcp_install_diagnose_stdio_and_skill_install_are_idempotent_with_backups_and_dry_run() {
    let home = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();

    // Seed an existing Claude config with another MCP server to verify merge + backup.
    let claude_cfg = home.path().join(".claude.json");
    fs::write(
        &claude_cfg,
        r#"{"mcpServers":{"other":{"command":"example-server"}}}"#,
    )
    .unwrap();

    // 1. `--dry-run` does not modify file or create backup.
    let dry = gdk_bin()
        .env("GDK_HOME", home.path())
        .args([
            "--json",
            "--data-dir",
            d,
            "mcp",
            "install",
            "claude",
            "--scope",
            "user",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_eq!(dry.status.code(), Some(0));
    let dj: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dj["data"]["dry_run"], true);
    assert_eq!(dj["data"]["changed"], true);
    assert!(!home.path().join(".claude.json.bak").exists());

    // 2. Real install creates backup and merges `gdk` alongside `other`.
    let inst = gdk_bin()
        .env("GDK_HOME", home.path())
        .args([
            "--json",
            "--data-dir",
            d,
            "mcp",
            "install",
            "claude",
            "--scope",
            "user",
        ])
        .output()
        .unwrap();
    assert_eq!(inst.status.code(), Some(0));
    let ij: Value = serde_json::from_slice(&inst.stdout).unwrap();
    assert_eq!(ij["data"]["changed"], true);
    assert!(home.path().join(".claude.json.bak").is_file());
    let merged: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
    assert!(merged["mcpServers"]["other"].is_object());
    assert_eq!(merged["mcpServers"]["gdk"]["command"], "gdk");

    // 3. Second install is idempotent (`changed: false`).
    let again = gdk_bin()
        .env("GDK_HOME", home.path())
        .args([
            "--json",
            "--data-dir",
            d,
            "mcp",
            "install",
            "claude",
            "--scope",
            "user",
        ])
        .output()
        .unwrap();
    assert_eq!(again.status.code(), Some(0));
    let aj: Value = serde_json::from_slice(&again.stdout).unwrap();
    assert_eq!(aj["data"]["changed"], false);

    // 4. Codex TOML install is also idempotent.
    let codex1 = gdk_bin()
        .env("GDK_HOME", home.path())
        .args([
            "--json",
            "--data-dir",
            d,
            "mcp",
            "install",
            "codex",
            "--scope",
            "user",
        ])
        .output()
        .unwrap();
    assert_eq!(codex1.status.code(), Some(0));
    let codex2 = gdk_bin()
        .env("GDK_HOME", home.path())
        .args([
            "--json",
            "--data-dir",
            d,
            "mcp",
            "install",
            "codex",
            "--scope",
            "user",
        ])
        .output()
        .unwrap();
    assert_eq!(codex2.status.code(), Some(0));
    let c2j: Value = serde_json::from_slice(&codex2.stdout).unwrap();
    assert_eq!(c2j["data"]["changed"], false);

    // 5. `gdk mcp diagnose` against a mock MCP JSON-RPC HTTP server.
    let mut mcp_routes = HashMap::new();
    mcp_routes.insert(
        "/mcp".to_string(),
        MockResp {
            status: 200,
            body: serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": { "name": "gdk-mock" },
                    "tools": [{ "name": "list_functions" }, { "name": "decompile_function" }]
                }
            }))
            .unwrap(),
        },
    );
    let mcp_srv = MockServer::start(mcp_routes);
    let diag = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "mcp",
            "diagnose",
            "--host",
            "127.0.0.1",
            "--port",
            &mcp_srv.port.to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(diag.status.code(), Some(0));
    let diag_j: Value = serde_json::from_slice(&diag.stdout).unwrap();
    assert_eq!(diag_j["data"]["reachable"], true);
    assert_eq!(diag_j["data"]["tool_count"], 2);

    // 6. `gdk mcp stdio` JSON-RPC initialize handshake.
    let mut child = gdk_bin()
        .args([
            "--data-dir",
            d,
            "mcp",
            "stdio",
            "--host",
            "127.0.0.1",
            "--port",
            "1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":7,"method":"initialize","params":{}})
        )
        .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let resp: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(resp["id"], 7);
    assert_eq!(resp["result"]["serverInfo"]["name"], "gdk-cli");

    // 7. `gdk skill install` dry-run, install, backup, and idempotency.
    let skill_dry = gdk_bin()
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
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_eq!(skill_dry.status.code(), Some(0));
    let sdj: Value = serde_json::from_slice(&skill_dry.stdout).unwrap();
    assert_eq!(sdj["data"]["dry_run"], true);
    assert!(
        !home
            .path()
            .join(".claude")
            .join("skills")
            .join("gdk")
            .join("SKILL.md")
            .exists()
    );

    let skill_inst = gdk_bin()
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
    assert_eq!(skill_inst.status.code(), Some(0));
    let skill_path = home
        .path()
        .join(".claude")
        .join("skills")
        .join("gdk")
        .join("SKILL.md");
    assert!(skill_path.is_file());

    let skill_again = gdk_bin()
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
    let saj: Value = serde_json::from_slice(&skill_again.stdout).unwrap();
    assert_eq!(saj["data"]["installed"][0]["changed"], false);

    // Overwriting a modified SKILL.md creates a `.bak` backup.
    fs::write(&skill_path, "# custom old skill\n").unwrap();
    let skill_overwrite = gdk_bin()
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
    let soj: Value = serde_json::from_slice(&skill_overwrite.stdout).unwrap();
    assert_eq!(soj["data"]["installed"][0]["changed"], true);
    assert!(
        soj["data"]["installed"][0]["backup_path"]
            .as_str()
            .is_some()
    );
}
