use std::fs;
use std::process::Command;

use serde_json::Value;

fn gdk_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gdk"));
    cmd.env_remove("GDK_API_KEY")
        .env_remove("GDK_LEASE_TOKEN")
        .env_remove("GDK_CLOUD_TOKEN")
        .env_remove("GDK_BASE_URL")
        .env_remove("GDK_DATA_DIR")
        .env_remove("GDK_ENGINE_VERSION")
        .env_remove("GDK_ENGINE_PATH")
        .env_remove("GDK_VELOPACK_DIR");
    cmd
}

#[test]
fn dissect_commands_require_installed_engine_with_actionable_remediation() {
    let data = tempfile::tempdir().unwrap();
    let dummy_bin = data.path().join("example.exe");
    fs::write(&dummy_bin, b"MZ\x90\x00").unwrap();
    let d = data.path().to_str().unwrap();

    // Missing engine returns exit code 4 with `gdk engine install latest` remediation.
    let no_eng = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "analyze",
            dummy_bin.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(no_eng.status.code(), Some(4));
    let nj: Value = serde_json::from_slice(&no_eng.stdout).unwrap();
    assert_eq!(nj["ok"], false);
    assert_eq!(nj["error"]["code"], "not_found");
    assert!(
        nj["error"]["remediation"]
            .as_str()
            .unwrap()
            .contains("gdk engine install latest")
    );

    // Pinned missing engine version suggests installing that specific version.
    let pin = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "--engine-version",
            "0.9.9",
            "decompile",
            dummy_bin.to_str().unwrap(),
            "0x140001000",
        ])
        .output()
        .unwrap();
    assert_eq!(pin.status.code(), Some(4));
    let pj: Value = serde_json::from_slice(&pin.stdout).unwrap();
    assert!(
        pj["error"]["remediation"]
            .as_str()
            .unwrap()
            .contains("gdk engine install 0.9.9")
    );

    // Missing binary fails fast with exit code 4.
    let missing_bin = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "info",
            data.path().join("does-not-exist.exe").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(missing_bin.status.code(), Some(4));
}

#[test]
fn dissect_and_project_schemas_are_valid_json_schemas() {
    for cmd in [
        "analyze",
        "info",
        "sections",
        "functions",
        "symbols",
        "strings",
        "disasm",
        "decompile",
        "lift",
        "xrefs",
        "diff",
        "versions.list",
        "versions.commit",
        "versions.diff",
        "versions.recover",
        "project.list",
        "project.info",
    ] {
        let out = gdk_bin().args(["schema", cmd]).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "schema {cmd} failed");
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(v.get("$schema").is_some(), "missing $schema for {cmd}");
    }
}

#[test]
fn project_list_and_info_discover_local_gdkp_projects() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();

    let proj_dir = data.path().join("projects").join("example-proj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(
        proj_dir.join("project.gdkp"),
        r#"{"name":"Example Analysis","version":1}"#,
    )
    .unwrap();

    let list = gdk_bin()
        .args(["--json", "--data-dir", d, "project", "list"])
        .output()
        .unwrap();
    assert_eq!(list.status.code(), Some(0));
    let lj: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(lj["data"]["projects"].as_array().unwrap().len(), 1);
    assert_eq!(lj["data"]["projects"][0]["name"], "Example Analysis");

    let info = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "project",
            "info",
            "Example Analysis",
        ])
        .output()
        .unwrap();
    assert_eq!(info.status.code(), Some(0));
    let ij: Value = serde_json::from_slice(&info.stdout).unwrap();
    assert_eq!(ij["data"]["project"]["name"], "Example Analysis");
}

#[test]
fn engine_path_override_resolves_file_and_dir_and_errors_when_missing() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();
    let custom_dir = data.path().join("custom-engine");
    fs::create_dir_all(&custom_dir).unwrap();
    let lib_file = custom_dir.join(gdk_install::backend_library_filename());
    fs::write(&lib_file, b"stub").unwrap();

    // Direct library file override shows up in `gdk version --json`.
    let by_file = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "--engine-path",
            lib_file.to_str().unwrap(),
            "version",
        ])
        .output()
        .unwrap();
    assert_eq!(by_file.status.code(), Some(0));
    let fv: Value = serde_json::from_slice(&by_file.stdout).unwrap();
    assert_eq!(fv["data"]["active_engine"], "local");
    assert_eq!(fv["data"]["active_engine_detail"]["source"], "override");
    assert_eq!(
        fv["data"]["active_engine_detail"]["path"],
        lib_file.display().to_string()
    );

    // Directory override resolves the platform library filename inside it via GDK_ENGINE_PATH.
    let by_dir = gdk_bin()
        .env("GDK_ENGINE_PATH", custom_dir.as_os_str())
        .args(["--json", "--data-dir", d, "version"])
        .output()
        .unwrap();
    assert_eq!(by_dir.status.code(), Some(0));
    let dv: Value = serde_json::from_slice(&by_dir.stdout).unwrap();
    assert_eq!(dv["data"]["active_engine_detail"]["source"], "override");
    assert_eq!(
        dv["data"]["active_engine_detail"]["path"],
        lib_file.display().to_string()
    );

    // Nonexistent override fails fast with not_found (exit code 4) on dissect commands.
    let dummy_bin = data.path().join("example.exe");
    fs::write(&dummy_bin, b"MZ\x90\x00").unwrap();
    let missing = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "--engine-path",
            data.path().join("missing-backend.dll").to_str().unwrap(),
            "lift",
            dummy_bin.to_str().unwrap(),
            "0x140001000",
            "--raw",
        ])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(4));
    let mv: Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(mv["ok"], false);
    assert_eq!(mv["error"]["code"], "not_found");
    assert!(
        mv["error"]["remediation"]
            .as_str()
            .unwrap()
            .contains("--engine-path")
    );
}
