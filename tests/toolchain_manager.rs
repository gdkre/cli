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

use gdk_install::{
    backend_library_filename, current_target_id, desktop_binary_filename, sha256_hex,
};
use serde_json::{Value, json};

fn gdk_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gdk"));
    cmd.env_remove("GDK_API_KEY")
        .env_remove("GDK_LEASE_TOKEN")
        .env_remove("GDK_CLOUD_TOKEN")
        .env_remove("GDK_BASE_URL")
        .env_remove("GDK_DATA_DIR")
        .env_remove("GDK_ENGINE_VERSION")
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

struct MockResponse {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

struct MockServer {
    origin: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn start(build_routes: impl FnOnce(&str) -> HashMap<String, MockResponse>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://{addr}");
        let routes = build_routes(&origin);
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
                            Some(r) => (r.status, r.content_type, r.body.as_slice()),
                            None => (
                                404,
                                "application/json",
                                br#"{"error":"not found"}"#.as_slice(),
                            ),
                        };
                        let reason = match status {
                            200 => "OK",
                            401 => "Unauthorized",
                            404 => "Not Found",
                            _ => "Error",
                        };
                        let header = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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
fn velopack_install_pairs_automatically_for_desktop_and_engine() {
    let data = tempfile::tempdir().unwrap();
    let vp_root = tempfile::tempdir().unwrap();
    let vp_current = vp_root.path().join("current");
    fs::create_dir_all(&vp_current).unwrap();
    fs::write(vp_current.join(desktop_binary_filename()), b"desktop-bin").unwrap();
    fs::write(vp_current.join(backend_library_filename()), b"engine-lib").unwrap();
    fs::write(
        vp_current.join("sq.version"),
        r#"<?xml version="1.0" encoding="utf-8"?><package><metadata><id>GDK</id><version>0.2.0</version><channel>win-x64</channel></metadata></package>"#,
    )
    .unwrap();

    // `gdk version --json` detects Velopack desktop + bundled engine automatically.
    let ver_out = gdk_bin()
        .env("GDK_VELOPACK_DIR", vp_root.path())
        .args([
            "--json",
            "--data-dir",
            data.path().to_str().unwrap(),
            "version",
        ])
        .output()
        .unwrap();
    assert_eq!(ver_out.status.code(), Some(0));
    let ver: Value = serde_json::from_slice(&ver_out.stdout).unwrap();
    assert_eq!(ver["data"]["cli_name"], "gdk-cli");
    assert_eq!(ver["data"]["active_desktop"], "0.2.0");
    assert_eq!(ver["data"]["active_desktop_detail"]["source"], "velopack");
    assert_eq!(ver["data"]["active_engine"], "0.2.0");
    assert_eq!(ver["data"]["active_engine_detail"]["source"], "velopack");

    // Human version output must say `gdk-cli v...` and show Velopack pairing.
    let human_ver = gdk_bin()
        .env("GDK_VELOPACK_DIR", vp_root.path())
        .args(["--data-dir", data.path().to_str().unwrap(), "version"])
        .output()
        .unwrap();
    assert_eq!(human_ver.status.code(), Some(0));
    let text = String::from_utf8_lossy(&human_ver.stdout);
    assert!(text.starts_with("gdk-cli v"), "got: {text}");
    assert!(text.contains("0.2.0 (velopack:"), "got: {text}");

    // Add a managed desktop 0.2.1 and switch between managed and Velopack.
    let managed = data.path().join("desktops").join("0.2.1");
    fs::create_dir_all(&managed).unwrap();
    fs::write(managed.join(desktop_binary_filename()), b"managed-bin").unwrap();

    let use_managed = gdk_bin()
        .env("GDK_VELOPACK_DIR", vp_root.path())
        .args([
            "--json",
            "--data-dir",
            data.path().to_str().unwrap(),
            "desktop",
            "use",
            "0.2.1",
        ])
        .output()
        .unwrap();
    assert_eq!(use_managed.status.code(), Some(0));
    let use_json: Value = serde_json::from_slice(&use_managed.stdout).unwrap();
    assert_eq!(use_json["data"]["source"], "managed");

    let use_vp = gdk_bin()
        .env("GDK_VELOPACK_DIR", vp_root.path())
        .args([
            "--json",
            "--data-dir",
            data.path().to_str().unwrap(),
            "desktop",
            "use",
            "velopack",
        ])
        .output()
        .unwrap();
    assert_eq!(use_vp.status.code(), Some(0));
    let vp_json: Value = serde_json::from_slice(&use_vp.stdout).unwrap();
    assert_eq!(vp_json["data"]["source"], "velopack");
    assert_eq!(vp_json["data"]["version"], "0.2.0");
}

#[test]
fn engine_install_switch_override_corrupt_abort_prune_and_uninstall() {
    let target = current_target_id().unwrap();
    let abi = gdk_api::ffi::ABI_VERSION;
    let lib = backend_library_filename();

    let zip_020 = build_zip(&[(lib, b"engine-0.2.0-bytes")]);
    let sha_020 = sha256_hex(&zip_020);

    let zip_021 = build_zip(&[(lib, b"engine-0.2.1-bytes")]);
    let sha_021 = sha256_hex(&zip_021);

    let server = MockServer::start(|origin| {
        let mut routes = HashMap::new();
        routes.insert(
            format!("/api/engine/manifest?abi={abi}&target={target}"),
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: serde_json::to_vec(&json!({
                    "latest": "0.2.1",
                    "releases": [
                        {
                            "version": "0.2.1",
                            "abi_version": abi,
                            "published_at": "2026-12-23T00:00:00Z",
                            "artifacts": {
                                target: { "filename": "engine-0.2.1.zip", "sha256": sha_021, "size": zip_021.len() }
                            }
                        },
                        {
                            "version": "0.2.0",
                            "abi_version": abi,
                            "published_at": "2026-12-20T00:00:00Z",
                            "artifacts": {
                                target: { "filename": "engine-0.2.0.zip", "sha256": sha_020, "size": zip_020.len() }
                            }
                        }
                    ]
                }))
                .unwrap(),
            },
        );
        routes.insert(
            format!("/api/engine/download?version=0.2.0&target={target}&abi={abi}&format=json"),
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: serde_json::to_vec(&json!({
                    "version": "0.2.0",
                    "abi_version": abi,
                    "target": target,
                    "filename": "engine-0.2.0.zip",
                    "sha256": sha_020,
                    "size": zip_020.len(),
                    "url": format!("{origin}/files/engine-0.2.0.zip")
                }))
                .unwrap(),
            },
        );
        routes.insert(
            format!("/api/engine/download?version=0.2.1&target={target}&abi={abi}&format=json"),
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: serde_json::to_vec(&json!({
                    "version": "0.2.1",
                    "abi_version": abi,
                    "target": target,
                    "filename": "engine-0.2.1.zip",
                    "sha256": sha_021,
                    "size": zip_021.len(),
                    "url": format!("{origin}/files/engine-0.2.1.zip")
                }))
                .unwrap(),
            },
        );
        routes.insert(
            format!("/api/engine/download?version=0.2.9-bad&target={target}&abi={abi}&format=json"),
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: serde_json::to_vec(&json!({
                    "version": "0.2.9-bad",
                    "abi_version": abi,
                    "target": target,
                    "filename": "engine-bad.zip",
                    "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
                    "size": zip_021.len(),
                    "url": format!("{origin}/files/engine-0.2.1.zip")
                }))
                .unwrap(),
            },
        );
        routes.insert(
            "/files/engine-0.2.0.zip".to_string(),
            MockResponse {
                status: 200,
                content_type: "application/zip",
                body: zip_020,
            },
        );
        routes.insert(
            "/files/engine-0.2.1.zip".to_string(),
            MockResponse {
                status: 200,
                content_type: "application/zip",
                body: zip_021,
            },
        );
        routes
    });
    let origin = server.origin.clone();

    let data = tempfile::tempdir().unwrap();
    let data_arg = data.path().to_str().unwrap();

    // Missing auth token yields deterministic exit code 3.
    let unauth = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            data_arg,
            "--origin",
            &origin,
            "engine",
            "list",
            "--remote",
        ])
        .output()
        .unwrap();
    assert_eq!(unauth.status.code(), Some(3));

    // Install 0.2.0 and 0.2.1.
    for ver in ["0.2.0", "0.2.1"] {
        let out = gdk_bin()
            .env("GDK_API_KEY", "example-token")
            .args([
                "--json",
                "--quiet",
                "--data-dir",
                data_arg,
                "--origin",
                &origin,
                "engine",
                "install",
                ver,
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let j: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(j["ok"], true);
        assert_eq!(j["data"]["version"], ver);
        assert_eq!(j["data"]["active"], true);
    }

    // Switch active engine to 0.2.0.
    let use_out = gdk_bin()
        .args(["--json", "--data-dir", data_arg, "engine", "use", "0.2.0"])
        .output()
        .unwrap();
    assert_eq!(use_out.status.code(), Some(0));
    let use_json: Value = serde_json::from_slice(&use_out.stdout).unwrap();
    assert_eq!(use_json["data"]["version"], "0.2.0");

    // Per-command `--engine-version 0.2.1` override works without altering active.json.
    let override_out = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            data_arg,
            "--engine-version",
            "0.2.1",
            "engine",
            "list",
        ])
        .output()
        .unwrap();
    assert_eq!(override_out.status.code(), Some(0));
    let override_json: Value = serde_json::from_slice(&override_out.stdout).unwrap();
    assert_eq!(override_json["data"]["active_version"], "0.2.1");

    // Corrupted SHA-256 aborts cleanly without touching active 0.2.0 or leaving staging dirs.
    let corrupt = gdk_bin()
        .env("GDK_API_KEY", "example-token")
        .args([
            "--json",
            "--quiet",
            "--data-dir",
            data_arg,
            "--origin",
            &origin,
            "engine",
            "install",
            "0.2.9-bad",
        ])
        .output()
        .unwrap();
    assert_eq!(corrupt.status.code(), Some(5));
    let corrupt_json: Value = serde_json::from_slice(&corrupt.stdout).unwrap();
    assert_eq!(corrupt_json["ok"], false);
    assert!(
        corrupt_json["error"]["message"]
            .as_str()
            .unwrap()
            .contains("SHA-256")
    );
    assert_eq!(
        gdk_install::read_active_version(&data.path().join("engines")).as_deref(),
        Some("0.2.0")
    );
    assert!(!data.path().join("engines").join("0.2.9-bad").exists());

    // `gdk engine list --remote --json` shows both remote releases as installed.
    let remote = gdk_bin()
        .env("GDK_API_KEY", "example-token")
        .args([
            "--json",
            "--data-dir",
            data_arg,
            "--origin",
            &origin,
            "engine",
            "list",
            "--remote",
        ])
        .output()
        .unwrap();
    assert_eq!(remote.status.code(), Some(0));
    let remote_json: Value = serde_json::from_slice(&remote.stdout).unwrap();
    assert_eq!(remote_json["data"]["remote_latest"], "0.2.1");
    assert_eq!(remote_json["data"]["remote"].as_array().unwrap().len(), 2);

    // Prune removes inactive 0.2.1 and keeps active 0.2.0.
    let prune = gdk_bin()
        .args(["--json", "--data-dir", data_arg, "engine", "prune"])
        .output()
        .unwrap();
    assert_eq!(prune.status.code(), Some(0));
    let prune_json: Value = serde_json::from_slice(&prune.stdout).unwrap();
    assert_eq!(prune_json["data"]["removed"].as_array().unwrap().len(), 1);
    assert_eq!(prune_json["data"]["removed"][0]["version"], "0.2.1");
    assert_eq!(prune_json["data"]["kept_active"], "0.2.0");

    // `gdk update --engine` detects 0.2.1 > 0.2.0 and upgrades cleanly.
    let upd = gdk_bin()
        .env("GDK_API_KEY", "example-token")
        .args([
            "--json",
            "--quiet",
            "--data-dir",
            data_arg,
            "--origin",
            &origin,
            "update",
            "--engine",
        ])
        .output()
        .unwrap();
    assert_eq!(upd.status.code(), Some(0));
    let upd_json: Value = serde_json::from_slice(&upd.stdout).unwrap();
    assert_eq!(upd_json["data"]["results"][0]["status"], "updated");
    assert_eq!(upd_json["data"]["results"][0]["new_version"], "0.2.1");

    // Uninstall active 0.2.1 falls back active pointer cleanly to 0.2.0.
    let uninst = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            data_arg,
            "engine",
            "uninstall",
            "0.2.1",
        ])
        .output()
        .unwrap();
    assert_eq!(uninst.status.code(), Some(0));
    let uninst_json: Value = serde_json::from_slice(&uninst.stdout).unwrap();
    assert_eq!(uninst_json["data"]["new_active_version"], "0.2.0");
    drop(server);
}

#[test]
fn desktop_portable_install_switch_uninstall_and_self_update_check() {
    let target = current_target_id().unwrap();
    let bin = desktop_binary_filename();

    let zip_020 = build_zip(&[(bin, b"desktop-0.2.0")]);
    let sha_020 = sha256_hex(&zip_020);
    let zip_021 = build_zip(&[(bin, b"desktop-0.2.1")]);
    let sha_021 = sha256_hex(&zip_021);

    let server = MockServer::start(|origin| {
        let mut routes = HashMap::new();
        routes.insert(
            format!("/api/desktop/download?version=0.2.0&target={target}&format=json"),
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: serde_json::to_vec(&json!({
                    "version": "0.2.0",
                    "target": target,
                    "filename": "gdk-desktop-0.2.0.zip",
                    "sha256": sha_020,
                    "url": format!("{origin}/files/desktop-0.2.0.zip")
                }))
                .unwrap(),
            },
        );
        routes.insert(
            format!("/api/desktop/download?version=0.2.1&target={target}&format=json"),
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: serde_json::to_vec(&json!({
                    "version": "0.2.1",
                    "target": target,
                    "filename": "gdk-desktop-0.2.1.zip",
                    "sha256": sha_021,
                    "url": format!("{origin}/files/desktop-0.2.1.zip")
                }))
                .unwrap(),
            },
        );
        routes.insert(
            format!("/api/cli/download?version=latest&target={target}&format=json"),
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: serde_json::to_vec(&json!({
                    "version": "9.9.9",
                    "target": target,
                    "filename": "gdk-cli-9.9.9.zip",
                    "sha256": "deadbeef",
                    "url": format!("{origin}/files/cli.zip")
                }))
                .unwrap(),
            },
        );
        routes.insert(
            "/files/desktop-0.2.0.zip".to_string(),
            MockResponse {
                status: 200,
                content_type: "application/zip",
                body: zip_020,
            },
        );
        routes.insert(
            "/files/desktop-0.2.1.zip".to_string(),
            MockResponse {
                status: 200,
                content_type: "application/zip",
                body: zip_021,
            },
        );
        routes
    });
    let origin = server.origin.clone();
    let data = tempfile::tempdir().unwrap();
    let data_arg = data.path().to_str().unwrap();

    // Seed a user project to verify `--purge-data` preserves `projects/`.
    let project_file = data.path().join("projects").join("keep.gdkp");
    fs::create_dir_all(project_file.parent().unwrap()).unwrap();
    fs::write(&project_file, b"important-project").unwrap();

    for ver in ["0.2.0", "0.2.1"] {
        let out = gdk_bin()
            .env("GDK_API_KEY", "example-token")
            .args([
                "--json",
                "--quiet",
                "--data-dir",
                data_arg,
                "--origin",
                &origin,
                "desktop",
                "install",
                ver,
                "--portable",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        let j: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(j["data"]["version"], ver);
        assert_eq!(j["data"]["mode"], "portable");
    }

    // Switch back to 0.2.0, then uninstall 0.2.0 -> should fall back to 0.2.1.
    let sw = gdk_bin()
        .args(["--json", "--data-dir", data_arg, "desktop", "use", "0.2.0"])
        .output()
        .unwrap();
    assert_eq!(sw.status.code(), Some(0));

    let rm = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            data_arg,
            "desktop",
            "uninstall",
            "0.2.0",
        ])
        .output()
        .unwrap();
    assert_eq!(rm.status.code(), Some(0));
    let rm_json: Value = serde_json::from_slice(&rm.stdout).unwrap();
    assert_eq!(rm_json["data"]["new_active_version"], "0.2.1");

    // `gdk self update --check --json` detects 9.9.9 available without replacing binary.
    let self_chk = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            data_arg,
            "--origin",
            &origin,
            "self",
            "update",
            "--check",
        ])
        .output()
        .unwrap();
    assert_eq!(self_chk.status.code(), Some(0));
    let chk_json: Value = serde_json::from_slice(&self_chk.stdout).unwrap();
    assert_eq!(chk_json["data"]["update_available"], true);
    assert_eq!(chk_json["data"]["updated"], false);
    assert_eq!(chk_json["data"]["latest_version"], "9.9.9");

    // Omitting `--yes` on `--purge-data` / `--wipe` in `--json` mode yields exit code 2.
    let purge_no_yes = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            data_arg,
            "desktop",
            "uninstall",
            "--all",
            "--purge-data",
        ])
        .output()
        .unwrap();
    assert_eq!(purge_no_yes.status.code(), Some(2));
    assert!(data.path().join("desktops").exists());

    // Uninstall all with `--purge-data --yes` preserves `projects/keep.gdkp`.
    let purge = gdk_bin()
        .args([
            "--json",
            "--yes",
            "--data-dir",
            data_arg,
            "desktop",
            "uninstall",
            "--all",
            "--purge-data",
        ])
        .output()
        .unwrap();
    assert_eq!(purge.status.code(), Some(0));
    assert!(
        project_file.is_file(),
        "projects/ must be preserved on --purge-data"
    );
    assert!(!data.path().join("desktops").exists());
    drop(server);
}

#[test]
fn engine_uninstall_default_dry_run_wipe_and_include_projects() {
    let data = tempfile::tempdir().unwrap();
    let data_arg = data.path().to_str().unwrap();
    let lib = backend_library_filename();

    for ver in ["0.2.0", "0.2.1"] {
        let dir = data.path().join("engines").join(ver);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(lib), b"engine").unwrap();
    }
    gdk_install::set_active_engine(&data.path().join("engines"), "0.2.1").unwrap();

    for rel in [
        "config/web_lease_token",
        "licenses/test.gdk-license",
        "signatures/custom.sig",
        "projects/keep.gdkp",
    ] {
        let p = data.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"fixture").unwrap();
    }

    // Omitting version removes the active managed engine (0.2.1) and keeps all user data.
    let active_rm = gdk_bin()
        .args(["--json", "--data-dir", data_arg, "engine", "uninstall"])
        .output()
        .unwrap();
    assert_eq!(active_rm.status.code(), Some(0));
    let active_json: Value = serde_json::from_slice(&active_rm.stdout).unwrap();
    assert_eq!(active_json["data"]["version"], "0.2.1");
    assert_eq!(active_json["data"]["new_active_version"], "0.2.0");
    assert_eq!(active_json["data"]["wiped"], false);
    assert!(data.path().join("config/web_lease_token").is_file());
    assert!(data.path().join("signatures/custom.sig").is_file());

    // `--wipe --dry-run` previews without deleting anything.
    let dry = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            data_arg,
            "engine",
            "uninstall",
            "--wipe",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_eq!(dry.status.code(), Some(0));
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["data"]["dry_run"], true);
    assert_eq!(dry_json["data"]["wiped"], true);
    assert!(data.path().join("config/web_lease_token").is_file());

    // `--wipe` in `--json` mode without `--yes` returns exit code 2.
    let no_yes = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            data_arg,
            "engine",
            "uninstall",
            "--wipe",
        ])
        .output()
        .unwrap();
    assert_eq!(no_yes.status.code(), Some(2));

    // `--wipe --yes` removes managed state & engines while preserving `projects/keep.gdkp`.
    let wipe = gdk_bin()
        .args([
            "--json",
            "--yes",
            "--data-dir",
            data_arg,
            "engine",
            "uninstall",
            "--wipe",
        ])
        .output()
        .unwrap();
    assert_eq!(wipe.status.code(), Some(0));
    assert!(!data.path().join("config").exists());
    assert!(!data.path().join("licenses").exists());
    assert!(!data.path().join("signatures").exists());
    assert!(!data.path().join("engines").exists());
    assert!(data.path().join("projects/keep.gdkp").is_file());

    // `--wipe --include-projects --yes` deletes `projects/` too.
    let factory = gdk_bin()
        .args([
            "--json",
            "--yes",
            "--data-dir",
            data_arg,
            "engine",
            "uninstall",
            "--wipe",
            "--include-projects",
        ])
        .output()
        .unwrap();
    assert_eq!(factory.status.code(), Some(0));
    assert!(!data.path().join("projects").exists());
}

#[test]
fn unified_uninstall_keep_cli_cleans_integrations_and_preserves_data_by_default() {
    let data = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let vp_root = tempfile::tempdir().unwrap();
    let data_arg = data.path().to_str().unwrap();

    // Seed a Velopack bundle without Update.exe (exercising cross-platform bundle cleanup).
    let vp_current = vp_root.path().join("current");
    fs::create_dir_all(&vp_current).unwrap();
    fs::write(vp_current.join(desktop_binary_filename()), b"vp-bin").unwrap();
    fs::write(
        vp_current.join("sq.version"),
        "<package><metadata><version>0.2.0</version></metadata></package>",
    )
    .unwrap();

    // Seed managed engine, managed desktop, user data, and projects.
    let eng_dir = data.path().join("engines").join("0.2.0");
    fs::create_dir_all(&eng_dir).unwrap();
    fs::write(eng_dir.join(backend_library_filename()), b"eng").unwrap();
    let desk_dir = data.path().join("desktops").join("0.2.1");
    fs::create_dir_all(&desk_dir).unwrap();
    fs::write(desk_dir.join(desktop_binary_filename()), b"desk").unwrap();
    fs::create_dir_all(data.path().join("config")).unwrap();
    fs::write(data.path().join("config/web_lease_token"), b"tok").unwrap();
    fs::create_dir_all(data.path().join("projects")).unwrap();
    fs::write(data.path().join("projects/keep.gdkp"), b"proj").unwrap();

    // Seed Claude MCP entry & skill under GDK_HOME.
    let claude_json = home.path().join(".claude.json");
    fs::write(
        &claude_json,
        r#"{"mcpServers":{"gdk":{"command":"gdk","args":["mcp","stdio"]},"other":{"command":"x"}}}"#,
    )
    .unwrap();
    let skill_md = home
        .path()
        .join(".claude")
        .join("skills")
        .join("gdk")
        .join("SKILL.md");
    fs::create_dir_all(skill_md.parent().unwrap()).unwrap();
    fs::write(&skill_md, "# skill").unwrap();

    // Dry-run previews without modifying disk.
    let dry = gdk_bin()
        .env("GDK_HOME", home.path())
        .env("GDK_VELOPACK_DIR", vp_root.path())
        .args([
            "--json",
            "--data-dir",
            data_arg,
            "uninstall",
            "--keep-cli",
            "--clean-integrations",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_eq!(dry.status.code(), Some(0));
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["data"]["dry_run"], true);
    assert!(vp_current.is_dir());
    assert!(skill_md.is_file());

    // Default `gdk uninstall --keep-cli --clean-integrations --yes` removes components + integrations
    // while keeping user config & projects intact.
    let run = gdk_bin()
        .env("GDK_HOME", home.path())
        .env("GDK_VELOPACK_DIR", vp_root.path())
        .args([
            "--json",
            "--yes",
            "--data-dir",
            data_arg,
            "uninstall",
            "--keep-cli",
            "--clean-integrations",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let run_json: Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(run_json["data"]["wiped"], false);
    assert_eq!(run_json["data"]["removed_engines"][0], "0.2.0");
    assert_eq!(
        run_json["data"]["removed_desktops"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(!vp_root.path().exists());
    assert!(!eng_dir.exists());
    assert!(!desk_dir.exists());
    assert!(!skill_md.exists());
    let updated_claude: Value =
        serde_json::from_str(&fs::read_to_string(&claude_json).unwrap()).unwrap();
    assert!(updated_claude["mcpServers"].get("gdk").is_none());
    assert!(updated_claude["mcpServers"].get("other").is_some());
    assert!(data.path().join("config/web_lease_token").is_file());
    assert!(data.path().join("projects/keep.gdkp").is_file());

    // Explicit `--wipe` removes managed data while preserving projects/.
    let wipe = gdk_bin()
        .env("GDK_HOME", home.path())
        .args([
            "--json",
            "--yes",
            "--data-dir",
            data_arg,
            "uninstall",
            "--keep-cli",
            "--wipe",
        ])
        .output()
        .unwrap();
    assert_eq!(wipe.status.code(), Some(0));
    assert!(!data.path().join("config").exists());
    assert!(data.path().join("projects/keep.gdkp").is_file());
}

#[test]
fn desktop_install_portable_uses_dual_manifest_mode_query_and_writes_install_state() {
    let target = current_target_id().unwrap();
    let bin = desktop_binary_filename();
    let zip_bytes = build_zip(&[(bin, b"desktop-portable-0.3.0")]);
    let sha = sha256_hex(&zip_bytes);

    let server = MockServer::start(|origin| {
        let mut routes = HashMap::new();
        routes.insert(
            format!(
                "/api/desktop/download?version=0.3.0&target={target}&mode=portable&format=json"
            ),
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: serde_json::to_vec(&json!({
                    "version": "0.3.0",
                    "target": target,
                    "mode": "portable",
                    "filename": format!("GDK-{target}-Portable.zip"),
                    "sha256": sha,
                    "url": format!("{origin}/files/portable.zip")
                }))
                .unwrap(),
            },
        );
        routes.insert(
            "/files/portable.zip".to_string(),
            MockResponse {
                status: 200,
                content_type: "application/zip",
                body: zip_bytes,
            },
        );
        routes
    });

    let data = tempfile::tempdir().unwrap();
    let out = gdk_bin()
        .env("GDK_API_KEY", "example-token")
        .args([
            "--json",
            "--quiet",
            "--data-dir",
            data.path().to_str().unwrap(),
            "--origin",
            &server.origin,
            "desktop",
            "install",
            "0.3.0",
            "--portable",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let j: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["data"]["mode"], "portable");
    assert_eq!(j["data"]["version"], "0.3.0");

    let state = gdk_install::read_install_state(&gdk_install::DataLayout::new(data.path()))
        .expect("install-state.json should be written");
    assert_eq!(state.desktop_managed.len(), 1);
    assert_eq!(state.desktop_managed[0].version, "0.3.0");
    drop(server);
}

#[test]
fn locked_process_preflight_blocks_uninstall_and_force_terminates_cleanly() {
    use std::process::Stdio;

    let data = tempfile::tempdir().unwrap();
    let data_arg = data.path().to_str().unwrap();

    // Seed a managed engine and a managed desktop copy of the CLI binary to simulate a running GDK process.
    let eng_dir = data.path().join("engines").join("0.2.0");
    fs::create_dir_all(&eng_dir).unwrap();
    fs::write(eng_dir.join(backend_library_filename()), b"engine-bytes").unwrap();
    gdk_install::set_active_engine(&data.path().join("engines"), "0.2.0").unwrap();

    let desk_dir = data.path().join("desktops").join("0.2.0");
    fs::create_dir_all(&desk_dir).unwrap();
    let fake_desktop_exe = desk_dir.join(desktop_binary_filename());
    fs::copy(env!("CARGO_BIN_EXE_gdk"), &fake_desktop_exe).unwrap();

    // Spawn the binary under `<data_dir>/desktops/0.2.0/` waiting quietly on piped stdin (`mcp stdio`).
    // Retry briefly on Linux `ETXTBSY` (`ExecutableFileBusy`), which can occur when another
    // parallel test forks a child process while `fs::copy` still holds the writable file descriptor.
    let mut child = {
        let mut attempt = 0u32;
        loop {
            match Command::new(&fake_desktop_exe)
                .args(["--data-dir", data_arg, "mcp", "stdio"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(child) => break child,
                Err(err)
                    if err.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 30 =>
                {
                    attempt += 1;
                    thread::sleep(Duration::from_millis(25));
                }
                Err(err) => panic!("failed to spawn simulated running desktop process: {err:?}"),
            }
        }
    };

    // Allow process table to observe the spawned child and verify it stays alive.
    thread::sleep(Duration::from_millis(150));
    assert!(
        child
            .try_wait()
            .expect("failed to poll simulated desktop child")
            .is_none(),
        "simulated desktop child exited before preflight check"
    );

    // Without `--force`, uninstall must fail safely with exit code 5 and leave engine dir untouched.
    let blocked = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            data_arg,
            "engine",
            "uninstall",
            "0.2.0",
        ])
        .output()
        .unwrap();
    assert_eq!(
        blocked.status.code(),
        Some(5),
        "expected lock preflight refusal, got stdout={} stderr={}",
        String::from_utf8_lossy(&blocked.stdout),
        String::from_utf8_lossy(&blocked.stderr)
    );
    let blocked_json: Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert!(
        blocked_json["error"]["remediation"]
            .as_str()
            .unwrap_or("")
            .contains("--force"),
        "expected --force remediation in {blocked_json}"
    );
    assert!(
        eng_dir.join(backend_library_filename()).is_file(),
        "engine directory must remain intact after preflight refusal"
    );

    // With `--force`, uninstall terminates the locking process and succeeds cleanly.
    let forced = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            data_arg,
            "engine",
            "uninstall",
            "0.2.0",
            "--force",
        ])
        .output()
        .unwrap();
    let _ = child.wait();
    assert_eq!(
        forced.status.code(),
        Some(0),
        "expected forced uninstall to succeed, stderr={}",
        String::from_utf8_lossy(&forced.stderr)
    );
    assert!(!eng_dir.exists());
}

#[test]
fn factory_wipe_fresh_reinstall_and_doctor_fix_round_trip() {
    let target = current_target_id().unwrap();
    let abi = gdk_api::ffi::ABI_VERSION;
    let lib = backend_library_filename();
    let bin = desktop_binary_filename();

    let eng_zip = build_zip(&[(lib, b"fresh-engine-0.4.0")]);
    let eng_sha = sha256_hex(&eng_zip);
    let desk_zip = build_zip(&[(bin, b"fresh-desktop-0.4.0")]);
    let desk_sha = sha256_hex(&desk_zip);

    let server = MockServer::start(|origin| {
        let mut routes = HashMap::new();
        routes.insert(
            format!("/api/engine/download?version=0.4.0&target={target}&abi={abi}&format=json"),
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: serde_json::to_vec(&json!({
                    "version": "0.4.0",
                    "abi_version": abi,
                    "target": target,
                    "filename": "engine-0.4.0.zip",
                    "sha256": eng_sha,
                    "url": format!("{origin}/files/eng.zip")
                }))
                .unwrap(),
            },
        );
        routes.insert(
            format!(
                "/api/desktop/download?version=0.4.0&target={target}&mode=portable&format=json"
            ),
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: serde_json::to_vec(&json!({
                    "version": "0.4.0",
                    "target": target,
                    "mode": "portable",
                    "filename": "desktop-0.4.0.zip",
                    "sha256": desk_sha,
                    "url": format!("{origin}/files/desk.zip")
                }))
                .unwrap(),
            },
        );
        routes.insert(
            "/files/eng.zip".to_string(),
            MockResponse {
                status: 200,
                content_type: "application/zip",
                body: eng_zip,
            },
        );
        routes.insert(
            "/files/desk.zip".to_string(),
            MockResponse {
                status: 200,
                content_type: "application/zip",
                body: desk_zip,
            },
        );
        routes
    });

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("negative").join("gdk");
    let data_arg = root.to_str().unwrap();

    // Seed dirty state: orphans, dangling velopack pointer, and a project.
    for rel in [
        "config/web_lease_token",
        "engines/.staging-orphan/partial.tmp",
        "desktops/.setup-orphan/setup.exe",
        "bin/gdk.exe.old",
        "projects/old.gdkp",
    ] {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"dirty").unwrap();
    }
    gdk_install::write_active_version(&root.join("desktops"), "velopack").unwrap();

    // Doctor reports orphaned artifacts and disk usage before `--fix`.
    let pre_doc = gdk_bin()
        .args(["--json", "--data-dir", data_arg, "doctor"])
        .output()
        .unwrap();
    assert_eq!(pre_doc.status.code(), Some(0));
    let pre_json: Value = serde_json::from_slice(&pre_doc.stdout).unwrap();
    assert!(
        pre_json["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == "artifacts" && c["status"] == "warn")
    );
    assert!(
        !pre_json["data"]["disk_usage"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Factory wipe deletes everything including `projects/` and the root dir itself.
    let wipe = gdk_bin()
        .args([
            "--json",
            "--yes",
            "--data-dir",
            data_arg,
            "uninstall",
            "--keep-cli",
            "--wipe",
            "--include-projects",
        ])
        .output()
        .unwrap();
    assert_eq!(wipe.status.code(), Some(0));
    assert!(!root.exists(), "factory wipe should leave zero GDK dirs");

    // Fresh reinstall: auth + engine + desktop -> `gdk doctor --fix --json` reports healthy.
    let login = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            data_arg,
            "auth",
            "login",
            "--api-key",
            "example-fresh-token",
            "--offline",
        ])
        .output()
        .unwrap();
    assert_eq!(login.status.code(), Some(0));

    let eng = gdk_bin()
        .args([
            "--json",
            "--quiet",
            "--data-dir",
            data_arg,
            "--origin",
            &server.origin,
            "engine",
            "install",
            "0.4.0",
        ])
        .output()
        .unwrap();
    assert_eq!(eng.status.code(), Some(0));

    let desk = gdk_bin()
        .args([
            "--json",
            "--quiet",
            "--data-dir",
            data_arg,
            "--origin",
            &server.origin,
            "desktop",
            "install",
            "0.4.0",
            "--portable",
        ])
        .output()
        .unwrap();
    assert_eq!(desk.status.code(), Some(0));

    // Seed a leftover `.staging-after` to confirm `doctor --fix` sweeps it cleanly.
    fs::create_dir_all(root.join("engines").join(".staging-after")).unwrap();
    let doc = gdk_bin()
        .args(["--json", "--data-dir", data_arg, "doctor", "--fix"])
        .output()
        .unwrap();
    assert_eq!(doc.status.code(), Some(0));
    let doc_json: Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(doc_json["data"]["healthy"], true);
    assert!(!root.join("engines").join(".staging-after").exists());
    drop(server);
}

#[test]
fn self_update_handles_github_404_when_no_releases_published_yet() {
    let gh = MockServer::start(|_| {
        let mut routes = HashMap::new();
        routes.insert(
            "/releases/latest".to_string(),
            MockResponse {
                status: 404,
                content_type: "application/json",
                body: br#"{"message":"Not Found","status":"404"}"#.to_vec(),
            },
        );
        routes.insert(
            "/releases?per_page=10".to_string(),
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: b"[]".to_vec(),
            },
        );
        routes
    });

    let data = tempfile::tempdir().unwrap();
    let data_arg = data.path().to_str().unwrap();
    let gh_base = format!("{}/releases", gh.origin);

    let out = gdk_bin()
        .env("GDK_CLI_RELEASES_API", &gh_base)
        .args(["--json", "--data-dir", data_arg, "update", "--self"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["data"]["results"][0]["component"], "self");
    assert_eq!(json["data"]["results"][0]["status"], "up_to_date");
    drop(gh);
}

#[test]
fn velopack_desktop_under_desktops_dir_records_true_version_and_repairs_legacy_pointer() {
    let data = tempfile::tempdir().unwrap();
    let data_arg = data.path().to_str().unwrap();
    let desktops_dir = data.path().join("desktops");
    let vp_ver_dir = desktops_dir.join("0.2.0");
    let current = vp_ver_dir.join("current");
    fs::create_dir_all(&current).unwrap();
    fs::write(current.join(desktop_binary_filename()), b"desktop-bin").unwrap();
    fs::write(
        current.join("sq.version"),
        "<package><metadata><version>0.2.0</version></metadata></package>",
    )
    .unwrap();
    // Seed legacy `{"version":"velopack"}` pointer to verify migration.
    fs::write(
        desktops_dir.join("active.json"),
        r#"{"version":"velopack"}"#,
    )
    .unwrap();

    let doc = gdk_bin()
        .args(["--json", "--data-dir", data_arg, "doctor", "--fix"])
        .output()
        .unwrap();
    assert_eq!(doc.status.code(), Some(0));

    let active_raw = fs::read_to_string(desktops_dir.join("active.json")).unwrap();
    assert!(
        active_raw.contains(r#""0.2.0""#) && !active_raw.contains("velopack"),
        "expected true version in desktops/active.json, got: {active_raw}"
    );

    let list = gdk_bin()
        .args(["--json", "--data-dir", data_arg, "desktop", "list"])
        .output()
        .unwrap();
    assert_eq!(list.status.code(), Some(0));
    let list_json: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_json["data"]["active_version"], "0.2.0");
    assert_eq!(list_json["data"]["installed"].as_array().unwrap().len(), 1);
}

#[test]
fn self_update_check_detects_rolling_latest_commit_on_same_version() {
    let target = current_target_id().unwrap();
    let current_ver = env!("CARGO_PKG_VERSION");
    let archive_name = format!("gdk-cli-{current_ver}-{target}.zip");
    let fake_sha = "1111111111111111111111111111111111111111111111111111111111111111";

    let gh = MockServer::start(|origin| {
        let mut routes = HashMap::new();
        routes.insert(
            "/releases/latest".to_string(),
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: serde_json::to_vec(&json!({
                    "tag_name": "latest",
                    "target_commitish": "deadbeefcafe",
                    "assets": [
                        {
                            "name": "manifest.json",
                            "browser_download_url": format!("{origin}/assets/manifest.json")
                        },
                        {
                            "name": archive_name,
                            "size": 128,
                            "browser_download_url": format!("{origin}/assets/{archive_name}")
                        }
                    ]
                }))
                .unwrap(),
            },
        );
        routes.insert(
            "/assets/manifest.json".to_string(),
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: serde_json::to_vec(&json!({
                    "schema_version": 1,
                    "latest": current_ver,
                    "version": current_ver,
                    "commit": "deadbeefcafe",
                    "artifacts": {
                        target: {
                            "filename": archive_name,
                            "sha256": fake_sha,
                            "size": 128
                        }
                    }
                }))
                .unwrap(),
            },
        );
        routes
    });

    let data = tempfile::tempdir().unwrap();
    let data_arg = data.path().to_str().unwrap();
    let gh_base = format!("{}/releases", gh.origin);

    let out = gdk_bin()
        .env("GDK_CLI_RELEASES_API", &gh_base)
        .args([
            "--json",
            "--data-dir",
            data_arg,
            "self",
            "update",
            "--check",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["data"]["latest_version"], current_ver);
    assert_eq!(payload["data"]["latest_commit"], "deadbeefcafe");
    assert_eq!(payload["data"]["update_available"], true);
    assert_eq!(payload["data"]["sha256"], fake_sha);
    drop(gh);
}

#[test]
fn desktop_install_warns_when_active_engine_below_min_engine_version() {
    let target = current_target_id().unwrap();
    let bin = desktop_binary_filename();
    let zip_bytes = build_zip(&[(bin, b"desktop-0.2.2")]);
    let sha = sha256_hex(&zip_bytes);

    let server = MockServer::start(|origin| {
        let mut routes = HashMap::new();
        routes.insert(
            format!(
                "/api/desktop/download?version=0.2.2&target={target}&mode=portable&format=json"
            ),
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: serde_json::to_vec(&json!({
                    "version": "0.2.2",
                    "abi_version": 2,
                    "api_version": "0.2.2",
                    "min_engine_version": "0.2.1",
                    "recommended_engine_version": "0.2.2",
                    "target": target,
                    "mode": "portable",
                    "filename": "gdk-desktop-0.2.2.zip",
                    "sha256": sha,
                    "url": format!("{origin}/files/desktop-0.2.2.zip")
                }))
                .unwrap(),
            },
        );
        routes.insert(
            "/files/desktop-0.2.2.zip".to_string(),
            MockResponse {
                status: 200,
                content_type: "application/zip",
                body: zip_bytes,
            },
        );
        routes
    });

    let data = tempfile::tempdir().unwrap();
    let data_arg = data.path().to_str().unwrap();
    // Seed an older active engine v0.2.0 that is below min_engine_version 0.2.1.
    let eng_dir = data.path().join("engines").join("0.2.0");
    fs::create_dir_all(&eng_dir).unwrap();
    fs::write(eng_dir.join(backend_library_filename()), b"stub").unwrap();
    fs::write(
        data.path().join("engines").join("active.json"),
        r#"{"version":"0.2.0"}"#,
    )
    .unwrap();

    let out = gdk_bin()
        .env("GDK_API_KEY", "test-token")
        .args([
            "--json",
            "--data-dir",
            data_arg,
            "--origin",
            &server.origin,
            "desktop",
            "install",
            "0.2.2",
            "--portable",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["data"]["api_version"], "0.2.2");
    assert_eq!(payload["data"]["min_engine_version"], "0.2.1");
    assert_eq!(payload["data"]["recommended_engine_version"], "0.2.2");
    let warning = payload["data"]["engine_compatibility_warning"]
        .as_str()
        .expect("expected engine_compatibility_warning");
    assert!(warning.contains("0.2.1"), "unexpected warning: {warning}");
    assert!(
        warning.contains("gdk engine install 0.2.2"),
        "unexpected remediation: {warning}"
    );
    drop(server);
}

#[test]
fn unified_uninstall_wipe_removes_velopack_desktop_under_desktops_dir_without_double_removal() {
    let data = tempfile::tempdir().unwrap();
    let data_arg = data.path().to_str().unwrap();

    // Seed a Velopack desktop installation inside `<data_dir>/desktops/0.2.1`
    // (the layout created by `gdk update` / `gdk desktop install`).
    let vp_dir = data.path().join("desktops").join("0.2.1");
    let current = vp_dir.join("current");
    fs::create_dir_all(&current).unwrap();
    fs::write(current.join(desktop_binary_filename()), b"desktop-bin").unwrap();
    fs::write(
        current.join("sq.version"),
        "<package><metadata><version>0.2.1</version></metadata></package>",
    )
    .unwrap();
    gdk_install::write_active_version(&data.path().join("desktops"), "0.2.1").unwrap();

    fs::create_dir_all(data.path().join("config")).unwrap();
    fs::write(data.path().join("config/web_lease_token"), b"tok").unwrap();
    fs::create_dir_all(data.path().join("projects")).unwrap();
    fs::write(data.path().join("projects/keep.gdkp"), b"proj").unwrap();

    let out = gdk_bin()
        .args([
            "--json",
            "--yes",
            "--data-dir",
            data_arg,
            "uninstall",
            "--keep-cli",
            "--wipe",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        payload["data"]["removed_desktops"],
        json!(["0.2.1 (velopack)"])
    );
    assert!(!data.path().join("desktops").exists());
    assert!(!data.path().join("config").exists());
    assert!(data.path().join("projects/keep.gdkp").is_file());
}

#[cfg(target_os = "windows")]
#[test]
fn unified_uninstall_wipe_runs_velopack_update_exe_under_desktops_dir_before_deleting() {
    let data = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let data_arg = data.path().to_str().unwrap();

    let vp_dir = data.path().join("desktops").join("0.2.1");
    let current = vp_dir.join("current");
    fs::create_dir_all(&current).unwrap();
    fs::write(current.join(desktop_binary_filename()), b"desktop-bin").unwrap();
    fs::write(
        current.join("sq.version"),
        "<package><metadata><version>0.2.1</version></metadata></package>",
    )
    .unwrap();
    gdk_install::write_active_version(&data.path().join("desktops"), "0.2.1").unwrap();

    let marker = scratch.path().join("updater-ran.txt");
    let mock_src = scratch.path().join("mock_update.rs");
    let mock_exe = vp_dir.join("Update.exe");
    fs::write(
        &mock_src,
        r#"
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let wipe_env = env::var("GDK_UNINSTALL_WIPE").unwrap_or_default();
    let marker = PathBuf::from(env::var("MOCK_UPDATER_MARKER").unwrap());
    fs::write(&marker, format!("args={}|wipe={}", args.join(" "), wipe_env)).unwrap();
    let exe = env::current_exe().unwrap();
    let root = exe.parent().unwrap();
    let _ = fs::remove_dir_all(root.join("current"));
    let _ = Command::new("cmd.exe")
        .args(["/C", "ping -n 2 127.0.0.1 > nul & del /F /Q %MOCK_SELF_EXE%"])
        .env("MOCK_SELF_EXE", &exe)
        .spawn();
}
"#,
    )
    .unwrap();
    let rustc = Command::new("rustc")
        .arg(&mock_src)
        .arg("-o")
        .arg(&mock_exe)
        .output()
        .expect("rustc must be available to build mock Update.exe");
    assert!(
        rustc.status.success(),
        "rustc failed: {}",
        String::from_utf8_lossy(&rustc.stderr)
    );

    fs::create_dir_all(data.path().join("config")).unwrap();
    fs::write(data.path().join("config/web_lease_token"), b"tok").unwrap();

    let out = gdk_bin()
        .env("MOCK_UPDATER_MARKER", &marker)
        .args([
            "--json",
            "--yes",
            "--data-dir",
            data_arg,
            "uninstall",
            "--keep-cli",
            "--wipe",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let recorded = fs::read_to_string(&marker).expect("Update.exe should have run before deletion");
    assert!(recorded.contains("--uninstall"), "recorded: {recorded}");
    assert!(
        recorded.contains("wipe=0"),
        "CLI should own wipe rather than delegating to Velopack hook: {recorded}"
    );
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        payload["data"]["removed_desktops"],
        json!(["0.2.1 (velopack)"])
    );
    assert!(!data.path().join("desktops").exists());
    assert!(!data.path().join("config").exists());
}
