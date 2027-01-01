//! Deterministic fuzz, property, adversarial, and concurrency tests covering
//! all headless session, parser, persistence, lockfile, IPC, guide, and MCP bridge paths.

use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use gdk_cli::cli::split_binary_and_target;
use gdk_cli::session::project_io::{
    ProjectLock, SessionAnnotations, SessionBookmark, load_gdkp_project, parse_c_signature_parts,
    parse_c_types, save_gdkp_project,
};
use gdk_cli::session::protocol::{
    DaemonRequestEnvelope, DaemonResponse, DaemonStateFile, WorkerReadyHandshake,
    WorkerRequestEnvelope, WorkerResponse, read_json_line, write_json_line,
};
use serde_json::{Value, json};

/// Simple deterministic xorshift64 PRNG so fuzz tests are fast and 100% reproducible.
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
        const ALPHABET: &[&str] = &[
            "a",
            "z",
            "0",
            "9",
            "_",
            " ",
            "\t",
            "\n",
            "\r",
            ";",
            "{",
            "}",
            "[",
            "]",
            "(",
            ")",
            "*",
            ",",
            "/",
            "/*",
            "*/",
            "//",
            "\"",
            "'",
            "\\",
            "\0",
            "struct",
            "typedef",
            "int",
            "uint64_t",
            "void*",
            "char",
            "__fastcall",
            "0x",
            "0xffffffffffffffff",
            "é",
            "€",
            "🚀",
            "中",
            "\u{feff}",
        ];
        let count = self.gen_range(max_len + 1);
        let mut out = String::new();
        for _ in 0..count {
            out.push_str(self.pick(ALPHABET));
        }
        out
    }
}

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
fn fuzz_parse_c_types_and_signatures_never_panic_on_adversarial_or_utf8_inputs() {
    let edge_cases = [
        "",
        "   ",
        "\0\0\0",
        "/* unclosed comment",
        "// trailing line comment",
        "struct",
        "struct {}",
        "struct {};",
        "typedef struct { int a; };",
        "struct Foo { int a; ",
        "struct Foo { /* © € 🚀 */ uint32_t x; char é_field[16]; };",
        "étypedef struct café { uint8_t a; uint64_t b; } café_t;",
        "my_struct NotAStruct { int x; };",
        "struct Forward; struct Real { uint32_t ok; };",
        "struct HugeArr { char a[9999999999999999999999]; char b[0xffffffff]; char c[0]; char d[-5]; };",
        "struct Nested { struct { int inner; } sub; void***** ptr; };",
        "typedef struct { int ; ; ; ***; [10]; é; } Broken;",
        "struct MultiByteBeforeSemi { int x; }; é🚀",
        "struct\tTabName\n{\n\tconst volatile unsigned long long *ptr;\n\tuint16_t arr[0x10];\n};",
    ];

    for case in edge_cases {
        for ptr_width in [0u32, 1, 4, 8, 64, u32::MAX] {
            let defs = parse_c_types(case, ptr_width);
            for def in &defs {
                assert!(!def.name.is_empty());
                assert!(def.size >= 1);
                let mut prev_offset = 0u32;
                for f in &def.fields {
                    assert!(f.offset >= prev_offset);
                    prev_offset = f.offset;
                }
            }
        }
        let _ = parse_c_signature_parts(case);
    }

    // Verify `my_struct` did NOT match as a real `struct` keyword.
    assert!(parse_c_types("my_struct NotAStruct { int x; };", 8).is_empty());
    // Verify forward declaration skipped cleanly to real struct.
    let fwd = parse_c_types("struct Forward; struct Real { uint32_t ok; };", 8);
    assert_eq!(fwd.len(), 1);
    assert_eq!(fwd[0].name, "Real");

    // 2,500 deterministic randomized fuzz inputs across both parsers.
    let mut rng = Rng::new(0x5eed_cafe_1234_5678);
    for _ in 0..2_500 {
        let input = rng.fuzz_string(40);
        let ptr_w = *rng.pick(&[0u32, 4, 8, 16]);
        let defs = parse_c_types(&input, ptr_w);
        for def in &defs {
            assert!(def.size >= 1);
        }
        let _ = parse_c_signature_parts(&input);
    }
}

#[test]
fn fuzz_gdkp_project_io_and_concurrent_project_locks() {
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("example.exe");
    fs::write(&bin, b"MZ\x90\x00").unwrap();

    // Adversarial & malformed .gdkp files must return Err cleanly without panicking.
    let bad_docs: &[&[u8]] = &[
        b"",
        b"not json at all",
        b"null",
        b"[]",
        b"42",
        b"\"string\"",
        b"{}",
        b"\xef\xbb\xbf{}",
        b"{\"name\":\"\",\"binaries\":\"not-an-array\"}",
        b"{\"name\":\"ok\",\"binary_path\":\"example.exe\",\"user_renames\":{\"not_a_u64\":\"x\",\"-1\":\"y\",\"9999999999999999999999999\":\"z\"}}",
        b"{\"binary_path\":\"example.exe\",\"local_renames\":[123,[\"bad\"],[1,2,3]],\"local_types\":[\"bad\"],\"bookmarks\":[{\"bad\":true}],\"type_sources\":[123,\"struct A { \xc3\xa9 };\"]}",
    ];
    for (idx, raw) in bad_docs.iter().enumerate() {
        let p = dir.path().join(format!("fuzz_{idx}.gdkp"));
        fs::write(&p, raw).unwrap();
        let _ = load_gdkp_project(&p, 8);
    }

    // Randomized roundtrip save/load fuzzing.
    let mut rng = Rng::new(0xdead_beef_9876_5432);
    for round in 0..50 {
        let proj = dir.path().join(format!("round_{round}.gdkp"));
        let mut ann = SessionAnnotations::default();
        for _ in 0..10 {
            let va = rng.next_u64();
            ann.user_renames.insert(va, rng.fuzz_string(8));
            ann.comments.insert(va, rng.fuzz_string(12));
            ann.signatures.insert(va, rng.fuzz_string(12));
            ann.local_renames
                .insert((va, rng.fuzz_string(4)), rng.fuzz_string(4));
            ann.local_types
                .insert((va, rng.fuzz_string(4)), rng.fuzz_string(4));
            ann.sync_function_override(va);
            ann.bookmarks.push(SessionBookmark {
                address: va,
                func_address: Some(va),
                name: rng.fuzz_string(6),
                location: rng.fuzz_string(6),
                view_mode: "disasm".into(),
                presentation: "listing".into(),
                line_idx: None,
            });
        }
        ann.type_sources.push(rng.fuzz_string(24));

        let existing = json!({ "extra_key": format!("keep-{round}") });
        let saved = save_gdkp_project(&proj, &bin, &ann, Some(&existing)).unwrap();
        assert_eq!(saved.doc["extra_key"], format!("keep-{round}"));
        let loaded = load_gdkp_project(&proj, 8).unwrap();
        assert_eq!(loaded.disk_sha256, saved.disk_sha256);
        assert_eq!(
            loaded.annotations.user_renames.len(),
            ann.user_renames.len()
        );
        assert_eq!(loaded.annotations.comments.len(), ann.comments.len());
        assert_eq!(loaded.annotations.signatures.len(), ann.signatures.len());
        assert_eq!(loaded.annotations.bookmarks.len(), ann.bookmarks.len());
    }

    // 16-thread concurrent lock contention: exactly 1 writer may hold the lock at a time.
    let lock_target = dir.path().join("contended.gdkp");
    fs::write(&lock_target, "{}").unwrap();
    let active_holders = Arc::new(AtomicUsize::new(0));
    let max_concurrent = Arc::new(AtomicUsize::new(0));
    let successes = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for tid in 0..16 {
        let target = lock_target.clone();
        let active = Arc::clone(&active_holders);
        let max_c = Arc::clone(&max_concurrent);
        let ok_cnt = Arc::clone(&successes);
        handles.push(thread::spawn(move || {
            for iter in 0..15 {
                let sid = format!("s-t{tid}-i{iter}");
                if let Ok(_guard) = ProjectLock::acquire(&target, &sid) {
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_c.fetch_max(cur, Ordering::SeqCst);
                    ok_cnt.fetch_add(1, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(2));
                    active.fetch_sub(1, Ordering::SeqCst);
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert!(successes.load(Ordering::SeqCst) > 0);
    assert_eq!(
        max_concurrent.load(Ordering::SeqCst),
        1,
        "more than one concurrent writer held the project lock!"
    );
    assert!(
        !ProjectLock::lock_path_for(&lock_target).exists(),
        "lock file leaked after all guards dropped"
    );

    // Verify different path spellings (`sub/../contended.gdkp` vs `contended.gdkp`) share the same lock.
    let sub = dir.path().join("sub");
    fs::create_dir_all(&sub).unwrap();
    let alt_spelling = sub.join("..").join("contended.gdkp");
    let _g1 = ProjectLock::acquire(&lock_target, "s-canon-1").unwrap();
    assert!(
        ProjectLock::acquire(&alt_spelling, "s-canon-2").is_err(),
        "alternate path spelling must collide on the exact same canonical project lock"
    );
}

#[test]
fn fuzz_ipc_framing_and_protocol_deserialization() {
    let mut rng = Rng::new(0x1122_3344_5566_7788);
    for _ in 0..1_000 {
        let len = rng.gen_range(256);
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            bytes.push((rng.next_u64() & 0xff) as u8);
        }
        let mut reader = BufReader::new(bytes.as_slice());
        let _: Result<DaemonRequestEnvelope, _> = read_json_line(&mut reader);
        let mut reader2 = BufReader::new(bytes.as_slice());
        let _: Result<WorkerRequestEnvelope, _> = read_json_line(&mut reader2);
        let mut reader3 = BufReader::new(bytes.as_slice());
        let _: Result<WorkerReadyHandshake, _> = read_json_line(&mut reader3);
        let mut reader4 = BufReader::new(bytes.as_slice());
        let _: Result<DaemonResponse, _> = read_json_line(&mut reader4);
        let mut reader5 = BufReader::new(bytes.as_slice());
        let _: Result<WorkerResponse, _> = read_json_line(&mut reader5);
    }

    // Round-trip valid write_json_line -> read_json_line with Unicode and control chars.
    for _ in 0..100 {
        let payload = json!({
            "k": rng.fuzz_string(20),
            "n": rng.next_u64(),
        });
        let mut buf = Vec::new();
        write_json_line(&mut buf, &payload).unwrap();
        let mut reader = BufReader::new(buf.as_slice());
        let decoded: Value = read_json_line(&mut reader).unwrap();
        assert_eq!(decoded, payload);
    }

    // Verify split_binary_and_target on fuzzed args.
    for _ in 0..200 {
        let a = rng.fuzz_string(12);
        let b = rng.fuzz_string(12);
        let (bin1, tgt1) = split_binary_and_target(&a, None);
        assert!(bin1.is_none());
        assert_eq!(tgt1, a);
        let (bin2, tgt2) = split_binary_and_target(&a, Some(&b));
        assert!(bin2.is_some());
        assert_eq!(tgt2, b);
    }
}

#[test]
fn fuzz_plugin_guide_discovery_handles_corrupt_and_traversal_manifests() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();
    let plugins_dir = data.path().join("plugins");
    fs::create_dir_all(&plugins_dir).unwrap();
    fs::write(data.path().join("secret.md"), "TOP_SECRET_DO_NOT_EXPOSE").unwrap();

    // Seed diverse adversarial plugin directories.
    let bad_plugins: &[(&str, &str)] = &[
        ("example.corrupt-json", "{ not valid json"),
        ("example.null-json", "null"),
        ("example.array-json", "[1,2,3]"),
        (
            "example.abs-unix",
            r#"{"apiVersion":1,"id":"example.abs-unix","name":"A","version":"1.0.0","guide":"/etc/passwd"}"#,
        ),
        (
            "example.abs-win",
            r#"{"apiVersion":1,"id":"example.abs-win","name":"B","version":"1.0.0","guide":"C:\\Windows\\win.ini"}"#,
        ),
        (
            "example.dotdot",
            r#"{"apiVersion":1,"id":"example.dotdot","name":"C","version":"1.0.0","guide":"../../secret.md"}"#,
        ),
        (
            "example.nested-dotdot",
            r#"{"apiVersion":1,"id":"example.nested-dotdot","name":"D","version":"1.0.0","guide":{"topic":"sneaky","path":"sub/../../../secret.md"}}"#,
        ),
        (
            "example.missing-file",
            r#"{"apiVersion":1,"id":"example.missing-file","name":"E","version":"1.0.0","guide":"does-not-exist.md"}"#,
        ),
        (
            "example.non-string-guide",
            r#"{"apiVersion":1,"id":"example.non-string-guide","name":"F","version":"1.0.0","guide":12345,"guides":["bad",{"path":42}]}"#,
        ),
    ];

    for (name, manifest) in bad_plugins {
        let pdir = plugins_dir.join(name);
        fs::create_dir_all(&pdir).unwrap();
        fs::write(pdir.join("plugin.json"), manifest).unwrap();
    }

    // Plugin with non-UTF-8 binary guide.md.
    let bin_guide_dir = plugins_dir.join("example.binary-guide");
    fs::create_dir_all(&bin_guide_dir).unwrap();
    fs::write(
        bin_guide_dir.join("plugin.json"),
        r#"{"apiVersion":1,"id":"example.binary-guide","name":"Bin","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(bin_guide_dir.join("guide.md"), [0xffu8, 0xfe, 0x00, 0x80]).unwrap();

    // `gdk guide list --json` must succeed cleanly and expose zero secret/traversal paths.
    let list = gdk_bin()
        .args(["--json", "--data-dir", d, "guide", "list"])
        .output()
        .unwrap();
    assert_eq!(list.status.code(), Some(0));
    let list_str = String::from_utf8_lossy(&list.stdout);
    assert!(!list_str.contains("secret.md"));
    assert!(!list_str.contains("sneaky"));
    assert!(!list_str.contains("passwd"));
    assert!(!list_str.contains("win.ini"));

    // Reading the non-UTF-8 binary guide must return deterministic exit code 5 (not panic).
    let bad_utf8 = gdk_bin()
        .args(["--json", "--data-dir", d, "guide", "example.binary-guide"])
        .output()
        .unwrap();
    assert_eq!(bad_utf8.status.code(), Some(5));
    let ej: Value = serde_json::from_slice(&bad_utf8.stdout).unwrap();
    assert_eq!(ej["ok"], false);
}

#[test]
fn fuzz_live_daemon_tcp_mcp_http_and_stdio_survive_adversarial_barrage() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();

    // 1. Start daemon with generous idle timeout.
    let start = gdk_bin()
        .args([
            "--json",
            "--data-dir",
            d,
            "daemon",
            "start",
            "--idle-timeout",
            "120",
        ])
        .output()
        .unwrap();
    assert_eq!(start.status.code(), Some(0));

    let state_raw = fs::read_to_string(data.path().join("daemon").join("state.json")).unwrap();
    let state: DaemonStateFile = serde_json::from_str(&state_raw).unwrap();

    // 2. Hammer the daemon TCP port concurrently across 16 threads with garbage,
    //    bad tokens, invalid ops, malformed JSON, and truncated frames.
    let daemon_addr = Arc::new(state.addr.clone());
    let daemon_token = Arc::new(state.token.clone());
    let mut handles = Vec::new();
    for tid in 0..16u64 {
        let addr = Arc::clone(&daemon_addr);
        let tok = Arc::clone(&daemon_token);
        handles.push(thread::spawn(move || {
            let mut rng = Rng::new(0xabcd_0000 + tid);
            let payloads: Vec<Vec<u8>> = vec![
                b"".to_vec(),
                b"\n".to_vec(),
                b"not json\n".to_vec(),
                b"\xff\xfe\xfd\x00\n".to_vec(),
                b"{\"token\":\"wrong\",\"request\":{\"op\":\"ping\"}}\n".to_vec(),
                format!("{{\"token\":\"{tok}\",\"request\":{{\"op\":\"nonexistent\"}}}}\n")
                    .into_bytes(),
                format!(
                    "{{\"token\":\"{tok}\",\"request\":{{\"op\":\"open\",\"target\":\"\",\"name\":\"bad\\u0000name\",\"mode\":\"balanced\"}}}}\n"
                )
                .into_bytes(),
                format!(
                    "{{\"token\":\"{tok}\",\"request\":{{\"op\":\"mcp_rpc\",\"rpc\":null}}}}\n"
                )
                .into_bytes(),
                format!(
                    "{{\"token\":\"{tok}\",\"request\":{{\"op\":\"mcp_rpc\",\"rpc\":{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"decompile_function\",\"arguments\":{{\"address\":18446744073709551615}}}}}}}}}}\n"
                )
                .into_bytes(),
            ];
            for p in payloads {
                if let Ok(mut s) = TcpStream::connect(addr.as_str()) {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = s.write_all(&p);
                    let _ = s.flush();
                    let _ = s.shutdown(std::net::Shutdown::Write);
                    let mut resp = Vec::new();
                    let _ = s.read_to_end(&mut resp);
                }
            }
            for _ in 0..5 {
                if let Ok(mut s) = TcpStream::connect(addr.as_str()) {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
                    let mut junk = rng.fuzz_string(30).into_bytes();
                    junk.push(b'\n');
                    let _ = s.write_all(&junk);
                    let _ = s.shutdown(std::net::Shutdown::Write);
                    let mut resp = Vec::new();
                    let _ = s.read_to_end(&mut resp);
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // 3. Spin up `gdk mcp serve --daemon` on a free loopback port and fuzz its HTTP parser!
    let probe_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mcp_port = probe_listener.local_addr().unwrap().port();
    drop(probe_listener);

    let mut mcp_srv = gdk_bin()
        .args([
            "--data-dir",
            d,
            "mcp",
            "serve",
            "--daemon",
            "--host",
            "127.0.0.1",
            "--port",
            &mcp_port.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Wait for HTTP MCP bridge to listen.
    let mcp_addr = format!("127.0.0.1:{mcp_port}");
    let wait_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < wait_deadline {
        if TcpStream::connect(&mcp_addr).is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    // Send adversarial HTTP payloads (including Content-Length: usize::MAX!).
    let huge_headers = format!(
        "POST /mcp HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
        "A".repeat(70_000)
    );
    let http_attacks: Vec<&[u8]> = vec![
        b"",
        b"GARBAGE WITHOUT CRLF",
        b"POST /mcp HTTP/1.1\r\nContent-Length: 18446744073709551615\r\n\r\n{}",
        b"POST /mcp HTTP/1.1\r\nContent-Length: 999999999999\r\n\r\n{}",
        b"POST /mcp HTTP/1.1\r\nContent-Length: -5\r\n\r\n{}",
        b"POST /mcp HTTP/1.1\r\nContent-Length: notanumber\r\n\r\n{invalid}",
        b"POST /mcp HTTP/1.1\r\nContent-Length: 100\r\n\r\nshort",
        huge_headers.as_bytes(),
    ];
    for attack in http_attacks {
        if let Ok(mut s) = TcpStream::connect(&mcp_addr) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = s.write_all(attack);
            let _ = s.flush();
            let _ = s.shutdown(std::net::Shutdown::Write);
            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp);
        }
    }

    // Verify HTTP MCP bridge is STILL alive and serves a valid JSON-RPC ping!
    let valid_body = r#"{"jsonrpc":"2.0","id":42,"method":"ping","params":{}}"#;
    let valid_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {mcp_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{valid_body}",
        valid_body.len()
    );
    let mut s = TcpStream::connect(&mcp_addr).expect("MCP HTTP bridge died under fuzzing!");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(valid_req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut resp_bytes = Vec::new();
    let _ = s.read_to_end(&mut resp_bytes);
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_str.contains("200 OK") && resp_str.contains("\"id\":42"),
        "expected valid MCP HTTP response after fuzzing, got: {resp_str}"
    );

    let _ = mcp_srv.kill();
    let _ = mcp_srv.wait();

    // 4. Fuzz `gdk mcp stdio --daemon` with mixed malformed + valid lines.
    let mut stdio = gdk_bin()
        .args(["--data-dir", d, "mcp", "stdio", "--daemon"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = stdio.stdin.as_mut().unwrap();
        let _ = writeln!(stdin);
        let _ = writeln!(stdin, "not valid json");
        let _ = writeln!(stdin, "{{}}");
        let _ = writeln!(stdin, "null");
        let _ = writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        );
        let _ = writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":9,"method":"unknown/method","params":{}})
        );
        let _ = writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"rename_symbol","arguments":{}}})
        );
        let _ = writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":11,"method":"ping","params":{}})
        );
    }
    let stdio_out = stdio.wait_with_output().unwrap();
    assert_eq!(stdio_out.status.code(), Some(0));
    let lines: Vec<Value> = String::from_utf8_lossy(&stdio_out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("every stdio output line must be valid JSON"))
        .collect();
    assert!(
        lines
            .iter()
            .any(|v| v["id"] == 11 && v["result"].is_object())
    );

    // 5. Verify daemon survived the entire adversarial barrage intact!
    let status = gdk_bin()
        .args(["--json", "--data-dir", d, "daemon", "status"])
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(0));
    let sj: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(sj["data"]["running"], true);

    // Clean stop.
    let stop = gdk_bin()
        .args(["--json", "--data-dir", d, "daemon", "stop"])
        .output()
        .unwrap();
    assert_eq!(stop.status.code(), Some(0));
}
