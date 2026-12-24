use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::Duration;

use gdk_install::{current_target_id_lossy, sha256_hex};
use serde_json::{Value, json};

fn gdk_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gdk"));
    cmd.env_remove("GDK_API_KEY")
        .env_remove("GDK_LEASE_TOKEN")
        .env_remove("GDK_CLOUD_TOKEN")
        .env_remove("GDK_BASE_URL")
        .env_remove("GDK_DATA_DIR")
        .env_remove("GDK_SETTINGS_PATH")
        .env_remove("GDK_VELOPACK_DIR");
    cmd
}

fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut buf);
        let options = zip::write::SimpleFileOptions::default();
        for (name, data) in entries {
            writer.start_file(*name, options).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    buf.into_inner()
}

struct MockResp {
    status: u16,
    ct: &'static str,
    body: Vec<u8>,
}

struct MockServer {
    origin: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn start(build: impl FnOnce(&str) -> HashMap<String, MockResp>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://{addr}");
        let routes = build(&origin);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let (status, ct, body) = match routes.get(path) {
                            Some(r) => (r.status, r.ct, r.body.as_slice()),
                            None => (
                                404,
                                "application/json",
                                br#"{"error":"not found"}"#.as_slice(),
                            ),
                        };
                        let header = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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
fn marketplace_search_install_verify_checksums_update_and_remove() {
    let platform = current_target_id_lossy();

    let manifest_010 = serde_json::to_vec_pretty(&json!({
        "apiVersion": 1,
        "id": "gdk.windbg",
        "name": "WinDbg",
        "version": "0.1.0",
        "runtime": "wasm",
        "entry": "backend.wasm",
        "publisher": "GDK",
        "description": "WinDbg debugger integration",
        "capabilities": ["analysis_read", "runtime_attach"]
    }))
    .unwrap();
    let wasm_010: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let zip_010 = build_zip(&[("plugin.json", &manifest_010), ("backend.wasm", wasm_010)]);
    let sha_010 = sha256_hex(&zip_010);
    let msha_010 = sha256_hex(&manifest_010);
    let esha_010 = sha256_hex(wasm_010);

    let manifest_020 = serde_json::to_vec_pretty(&json!({
        "apiVersion": 1,
        "id": "gdk.windbg",
        "name": "WinDbg",
        "version": "0.2.0",
        "runtime": "wasm",
        "entry": "backend.wasm",
        "publisher": "GDK",
        "description": "WinDbg debugger integration",
        "capabilities": ["analysis_read", "runtime_attach"]
    }))
    .unwrap();
    let wasm_020: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x00];
    let zip_020 = build_zip(&[("plugin.json", &manifest_020), ("backend.wasm", wasm_020)]);
    let sha_020 = sha256_hex(&zip_020);
    let msha_020 = sha256_hex(&manifest_020);
    let esha_020 = sha256_hex(wasm_020);

    let server = MockServer::start(|origin| {
        let mut r = HashMap::new();
        r.insert(
            format!("/api/plugins/catalog?platform={platform}"),
            MockResp {
                status: 200,
                ct: "application/json",
                body: serde_json::to_vec(&json!({
                    "schema_version": 1,
                    "plugins": [{
                        "id": "gdk.windbg",
                        "slug": "windbg",
                        "name": "WinDbg",
                        "version": "0.2.0",
                        "runtime": "wasm",
                        "publisher": "GDK",
                        "description": "WinDbg debugger integration",
                        "changelog": "Added kernel breakpoints",
                        "artifacts": {
                            "wasm": {
                                "platform": "wasm",
                                "filename": "gdk-windbg-0.2.0.zip",
                                "size": zip_020.len(),
                                "sha256": sha_020,
                                "entry": "backend.wasm",
                                "manifest_sha256": msha_020,
                                "entry_sha256": esha_020
                            }
                        }
                    }]
                }))
                .unwrap(),
            },
        );
        r.insert(
            format!(
                "/api/plugins/download?id=gdk.windbg&platform={platform}&format=json&version=0.1.0"
            ),
            MockResp {
                status: 200,
                ct: "application/json",
                body: serde_json::to_vec(&json!({
                    "id": "gdk.windbg",
                    "version": "0.1.0",
                    "platform": "wasm",
                    "filename": "gdk-windbg-0.1.0.zip",
                    "size": zip_010.len(),
                    "sha256": sha_010,
                    "entry": "backend.wasm",
                    "manifest_sha256": msha_010,
                    "entry_sha256": esha_010,
                    "url": format!("{origin}/files/windbg-0.1.0.zip")
                }))
                .unwrap(),
            },
        );
        r.insert(
            format!(
                "/api/plugins/download?id=gdk.windbg&platform={platform}&format=json&version=0.2.0"
            ),
            MockResp {
                status: 200,
                ct: "application/json",
                body: serde_json::to_vec(&json!({
                    "id": "gdk.windbg",
                    "version": "0.2.0",
                    "platform": "wasm",
                    "filename": "gdk-windbg-0.2.0.zip",
                    "size": zip_020.len(),
                    "sha256": sha_020,
                    "entry": "backend.wasm",
                    "manifest_sha256": msha_020,
                    "entry_sha256": esha_020,
                    "url": format!("{origin}/files/windbg-0.2.0.zip")
                }))
                .unwrap(),
            },
        );
        r.insert(
            format!("/api/plugins/download?id=gdk.windbg&platform={platform}&format=json"),
            MockResp {
                status: 200,
                ct: "application/json",
                body: serde_json::to_vec(&json!({
                    "id": "gdk.windbg",
                    "version": "0.2.0",
                    "platform": "wasm",
                    "filename": "gdk-windbg-0.2.0.zip",
                    "size": zip_020.len(),
                    "sha256": sha_020,
                    "entry": "backend.wasm",
                    "manifest_sha256": msha_020,
                    "entry_sha256": esha_020,
                    "url": format!("{origin}/files/windbg-0.2.0.zip")
                }))
                .unwrap(),
            },
        );
        r.insert(
            format!("/api/plugins/download?id=example.bad-manifest&platform={platform}&format=json"),
            MockResp {
                status: 200,
                ct: "application/json",
                body: serde_json::to_vec(&json!({
                    "id": "gdk.windbg",
                    "version": "0.1.0",
                    "platform": "wasm",
                    "filename": "gdk-windbg-0.1.0.zip",
                    "size": zip_010.len(),
                    "sha256": sha_010,
                    "entry": "backend.wasm",
                    "manifest_sha256": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    "entry_sha256": esha_010,
                    "url": format!("{origin}/files/windbg-0.1.0.zip")
                }))
                .unwrap(),
            },
        );
        r.insert(
            "/files/windbg-0.1.0.zip".to_string(),
            MockResp {
                status: 200,
                ct: "application/zip",
                body: zip_010,
            },
        );
        r.insert(
            "/files/windbg-0.2.0.zip".to_string(),
            MockResp {
                status: 200,
                ct: "application/zip",
                body: zip_020,
            },
        );
        r
    });

    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();

    // 1. Search & Info
    let search = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "--origin",
            &server.origin,
            "plugins",
            "search",
            "windbg",
            "--runtime",
            "wasm",
        ])
        .output()
        .unwrap();
    assert_eq!(search.status.code(), Some(0));
    let sj: Value = serde_json::from_slice(&search.stdout).unwrap();
    assert_eq!(sj["data"]["results"][0]["id"], "gdk.windbg");

    // 2. Capability allowlist rejects disallowed capability
    let denied = gdk_bin()
        .args([
            "--json",
            "--quiet",
            "--data-dir",
            d,
            "--origin",
            &server.origin,
            "plugins",
            "install",
            "gdk.windbg@0.1.0",
            "--allow-capabilities",
            "analysis_read",
        ])
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(2));
    assert!(!data.path().join("plugins").join("gdk.windbg").exists());

    // 3. Tampered manifest_sha256 aborts cleanly
    let bad_sha = gdk_bin()
        .args([
            "--json",
            "--quiet",
            "--data-dir",
            d,
            "--origin",
            &server.origin,
            "plugins",
            "install",
            "example.bad-manifest",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_sha.status.code(), Some(5));

    // 4. Install v0.1.0 cleanly
    let inst = gdk_bin()
        .args([
            "--json",
            "--quiet",
            "--data-dir",
            d,
            "--origin",
            &server.origin,
            "plugins",
            "install",
            "gdk.windbg@0.1.0",
            "--allow-capabilities",
            "analysis_read,runtime_attach",
        ])
        .output()
        .unwrap();
    assert_eq!(
        inst.status.code(),
        Some(0),
        "stdout: {}",
        String::from_utf8_lossy(&inst.stdout)
    );
    let ij: Value = serde_json::from_slice(&inst.stdout).unwrap();
    assert_eq!(ij["data"]["id"], "gdk.windbg");
    assert_eq!(ij["data"]["version"], "0.1.0");
    assert!(
        data.path()
            .join("plugins")
            .join("gdk.windbg")
            .join("plugin.json")
            .is_file()
    );

    // 5. Update to v0.2.0 archives v0.1.0 into removed-plugins/
    let upd = gdk_bin()
        .args([
            "--json",
            "--quiet",
            "--data-dir",
            d,
            "--origin",
            &server.origin,
            "plugins",
            "update",
            "--all",
        ])
        .output()
        .unwrap();
    assert_eq!(upd.status.code(), Some(0));
    let uj: Value = serde_json::from_slice(&upd.stdout).unwrap();
    assert_eq!(uj["data"]["updates"][0]["status"], "updated");
    assert_eq!(uj["data"]["updates"][0]["new_version"], "0.2.0");
    assert!(
        fs::read_dir(data.path().join("removed-plugins"))
            .unwrap()
            .count()
            >= 1
    );

    // 6. Disable & Enable toggle shared settings.json (`plugins.disabled`)
    let dis = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "plugins",
            "disable",
            "gdk.windbg",
        ])
        .output()
        .unwrap();
    assert_eq!(dis.status.code(), Some(0));
    let settings_raw =
        fs::read_to_string(data.path().join("config").join("settings.json")).unwrap();
    assert!(settings_raw.contains("plugins.disabled"));

    let en = gdk_bin()
        .args(["--json", "--data-dir", d, "plugins", "enable", "gdk.windbg"])
        .output()
        .unwrap();
    assert_eq!(en.status.code(), Some(0));

    // 7. Remove archives to removed-plugins/ by default
    let rm = gdk_bin()
        .args(["--json", "--data-dir", d, "plugins", "remove", "gdk.windbg"])
        .output()
        .unwrap();
    assert_eq!(rm.status.code(), Some(0));
    let rmj: Value = serde_json::from_slice(&rm.stdout).unwrap();
    assert_eq!(rmj["data"]["purged"], false);
    assert!(
        rmj["data"]["archived_path"]
            .as_str()
            .unwrap()
            .contains("removed-plugins")
    );
    assert!(!data.path().join("plugins").join("gdk.windbg").exists());
}

#[test]
fn scaffold_verify_and_local_install_work_for_rust_wasm_and_luau() {
    let work = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();

    for (tpl, id) in [
        ("rust", "example.native-plug"),
        ("wasm", "example.wasm-plug"),
        ("luau", "example.luau-plug"),
    ] {
        let dir = work.path().join(id);
        let scaf = gdk_bin()
            .args([
                "--json",
                "--data-dir",
                d,
                "plugins",
                "scaffold",
                id,
                "--template",
                tpl,
                "--dir",
                dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            scaf.status.code(),
            Some(0),
            "scaffold {tpl} failed: {}",
            String::from_utf8_lossy(&scaf.stdout)
        );

        let ver = gdk_bin()
            .args([
                "--json",
                "--data-dir",
                d,
                "plugins",
                "verify",
                dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            ver.status.code(),
            Some(0),
            "verify {tpl} failed: {}",
            String::from_utf8_lossy(&ver.stdout)
        );
        let vj: Value = serde_json::from_slice(&ver.stdout).unwrap();
        assert_eq!(vj["data"]["valid"], true);
        assert_eq!(vj["data"]["id"], id);
    }

    // Install local Luau plugin directly from folder, then purge it.
    let luau_dir = work.path().join("example.luau-plug");
    let local_inst = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "plugins",
            "install",
            luau_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(local_inst.status.code(), Some(0));
    assert!(
        data.path()
            .join("plugins")
            .join("example.luau-plug")
            .join("plugin.luau")
            .is_file()
    );

    let purge = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "plugins",
            "remove",
            "example.luau-plug",
            "--purge",
        ])
        .output()
        .unwrap();
    assert_eq!(purge.status.code(), Some(0));
    let pj: Value = serde_json::from_slice(&purge.stdout).unwrap();
    assert_eq!(pj["data"]["purged"], true);
    assert!(
        !data
            .path()
            .join("plugins")
            .join("example.luau-plug")
            .exists()
    );

    // Invalid plugin verification in `--json` mode must emit a single valid JSON error envelope.
    let broken_dir = work.path().join("broken-plug");
    fs::create_dir_all(&broken_dir).unwrap();
    fs::write(broken_dir.join("plugin.json"), r#"{"id":"broken"}"#).unwrap();
    let bad_ver = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "plugins",
            "verify",
            broken_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_ver.status.code(), Some(2));
    assert!(bad_ver.stderr.is_empty());
    let bvj: Value = serde_json::from_slice(&bad_ver.stdout)
        .expect("plugins verify --json failure must emit exactly one valid JSON document");
    assert_eq!(bvj["ok"], false);
    assert_eq!(bvj["command"], "plugins.verify");
    assert_eq!(bvj["error"]["details"]["valid"], false);
}
