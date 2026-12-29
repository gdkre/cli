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
