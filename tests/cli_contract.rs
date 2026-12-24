use std::fs;
use std::process::Command;

use gdk_install::{backend_library_filename, set_active_engine};
use serde_json::Value;

fn gdk_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_gdk"))
}

#[test]
fn commands_json_emits_valid_catalog_and_clean_stderr() {
    let output = gdk_bin()
        .args(["commands", "--json"])
        .output()
        .expect("failed to execute gdk");

    assert_eq!(output.status.code(), Some(0));
    assert!(
        output.stderr.is_empty(),
        "expected empty stderr in --json mode, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: Value = serde_json::from_slice(&output.stdout).expect("stdout must be valid JSON");
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["command"], "commands");
    assert_eq!(payload["data"]["name"], "gdk-cli");
    assert_eq!(payload["data"]["binary"], "gdk");

    let human = gdk_bin()
        .args(["commands"])
        .output()
        .expect("failed to execute gdk commands");
    assert_eq!(human.status.code(), Some(0));
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(
        human_stdout.starts_with("gdk-cli v"),
        "expected 'gdk-cli v...' header, got: {human_stdout}"
    );

    let global_flags = payload["data"]["global_flags"]
        .as_array()
        .expect("global_flags array");
    for expected in [
        "--json",
        "--quiet",
        "--non-interactive",
        "--data-dir",
        "--engine-version",
        "--origin",
    ] {
        assert!(
            global_flags.iter().any(|f| f["long"] == expected),
            "missing global flag {expected}"
        );
    }

    let exit_codes = payload["data"]["exit_codes"]
        .as_array()
        .expect("exit_codes array");
    for code in [0, 2, 3, 4, 5] {
        assert!(
            exit_codes.iter().any(|c| c["code"] == code),
            "missing exit code {code}"
        );
    }
}

#[test]
fn schema_plugins_install_outputs_valid_json_schema() {
    let raw = gdk_bin()
        .args(["schema", "plugins.install"])
        .output()
        .expect("failed to execute gdk");
    assert_eq!(raw.status.code(), Some(0));
    assert!(raw.stderr.is_empty());

    let schema: Value = serde_json::from_slice(&raw.stdout).expect("raw schema must be valid JSON");
    assert!(schema.get("$schema").is_some());
    assert!(schema["properties"].get("ok").is_some());
    assert!(schema["properties"].get("data").is_some());

    let wrapped = gdk_bin()
        .args(["schema", "plugins.install", "--json"])
        .output()
        .expect("failed to execute gdk");
    assert_eq!(wrapped.status.code(), Some(0));
    assert!(wrapped.stderr.is_empty());

    let env: Value =
        serde_json::from_slice(&wrapped.stdout).expect("wrapped schema must be valid JSON");
    assert_eq!(env["ok"], true);
    assert_eq!(env["command"], "schema");
    assert_eq!(env["data"]["target_command"], "plugins.install");
    assert!(env["data"]["schema"].get("$schema").is_some());
}

#[test]
fn deterministic_exit_codes_for_invalid_usage_and_not_found() {
    let bad_args = gdk_bin()
        .args(["--definitely-not-a-flag", "--json"])
        .output()
        .expect("failed to execute gdk");
    assert_eq!(bad_args.status.code(), Some(2));
    assert!(bad_args.stderr.is_empty());
    let bad_json: Value = serde_json::from_slice(&bad_args.stdout).unwrap();
    assert_eq!(bad_json["ok"], false);
    assert_eq!(bad_json["error"]["exit_code"], 2);
    assert_eq!(bad_json["error"]["code"], "invalid_usage");

    let missing_schema = gdk_bin()
        .args(["schema", "does.not.exist", "--json"])
        .output()
        .expect("failed to execute gdk");
    assert_eq!(missing_schema.status.code(), Some(4));
    assert!(missing_schema.stderr.is_empty());
    let missing_json: Value = serde_json::from_slice(&missing_schema.stdout).unwrap();
    assert_eq!(missing_json["ok"], false);
    assert_eq!(missing_json["error"]["exit_code"], 4);
    assert_eq!(missing_json["error"]["code"], "not_found");
}

#[test]
fn engine_and_plugins_list_use_shared_data_layout_and_global_overrides() {
    let tmp = tempfile::tempdir().unwrap();
    let engines_dir = tmp.path().join("engines");
    let v1 = engines_dir.join("0.2.0");
    let v2 = engines_dir.join("0.2.1");
    fs::create_dir_all(&v1).unwrap();
    fs::create_dir_all(&v2).unwrap();
    fs::write(v1.join(backend_library_filename()), b"stub").unwrap();
    fs::write(v2.join(backend_library_filename()), b"stub").unwrap();
    set_active_engine(&engines_dir, "0.2.0").unwrap();

    let output = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "--engine-version",
            "0.2.1",
            "engine",
            "list",
        ])
        .output()
        .expect("failed to execute gdk");
    assert_eq!(output.status.code(), Some(0));
    let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["command"], "engine.list");
    assert_eq!(payload["data"]["active_version"], "0.2.1");
    let installed = payload["data"]["installed"].as_array().unwrap();
    assert_eq!(installed.len(), 2);
    assert_eq!(installed[0]["version"], "0.2.1");
    assert_eq!(installed[0]["active"], true);

    // Seed a local plugin and disabled_plugins setting.
    let plugin_dir = tmp.path().join("plugins").join("example.demo");
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::write(
        plugin_dir.join("plugin.json"),
        r#"{"id":"example.demo","name":"Example Demo","version":"1.0.0"}"#,
    )
    .unwrap();
    let config_dir = tmp.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("settings.json"),
        r#"{"disabled_plugins":["example.demo"]}"#,
    )
    .unwrap();

    let plugins_out = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "plugins",
            "list",
        ])
        .output()
        .expect("failed to execute gdk");
    assert_eq!(plugins_out.status.code(), Some(0));
    let plugins_json: Value = serde_json::from_slice(&plugins_out.stdout).unwrap();
    assert_eq!(plugins_json["ok"], true);
    assert_eq!(plugins_json["data"]["installed"][0]["id"], "example.demo");
    assert_eq!(plugins_json["data"]["installed"][0]["enabled"], false);
}

#[test]
fn completions_generates_shell_scripts_for_all_supported_shells() {
    let cases = [
        ("powershell", "Register-ArgumentCompleter"),
        ("bash", "_gdk()"),
        ("zsh", "#compdef gdk"),
        ("fish", "complete -c gdk"),
    ];

    for (shell, marker) in cases {
        let output = gdk_bin()
            .args(["completions", shell])
            .output()
            .expect("failed to execute gdk");
        assert_eq!(
            output.status.code(),
            Some(0),
            "completions failed for {shell}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "expected empty stderr for completions {shell}"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains(marker),
            "expected {shell} completion script to contain '{marker}'"
        );
        for subcmd in [
            "engine",
            "desktop",
            "plugins",
            "doctor",
            "mcp",
            "skill",
            "decompile",
        ] {
            assert!(
                stdout.contains(subcmd),
                "expected {shell} completion script to include subcommand '{subcmd}'"
            );
        }
    }
}
