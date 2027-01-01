//! `gdk mcp` server, stdio JSON-RPC bridge, diagnostics, and idempotent host
//! auto-installation (`serve`, `stdio`, `diagnose`, `install`).

use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use gdk_api::{Engine, McpSettings};
use gdk_install::settings::{load_settings_map, resolve_settings_file};
use serde_json::{Map, Value, json};

use crate::RuntimeContext;
use crate::cli::{InstallScope, McpCommand, McpHost, McpTransport};
use crate::commands::{doctor, engine};
use crate::http::build_client;
use crate::output::CliError;
use crate::schema::{McpDiagnosePayload, McpInstallPayload};
use crate::session::client::DaemonClient;
use crate::session::protocol::DaemonRequest;

pub fn dispatch(ctx: &RuntimeContext, action: McpCommand) -> Result<(), CliError> {
    match action {
        McpCommand::Serve {
            host,
            port,
            read_only,
            daemon,
        } => cmd_serve(ctx, host.as_deref(), port, read_only, daemon),
        McpCommand::Stdio {
            host,
            port,
            daemon,
            read_only,
        } => cmd_stdio(ctx, host.as_deref(), port, daemon, read_only),
        McpCommand::Diagnose { host, port } => cmd_diagnose(ctx, host.as_deref(), port),
        McpCommand::Install {
            host,
            scope,
            transport,
            dry_run,
            config_path,
        } => cmd_install(ctx, host, scope, transport, dry_run, config_path.as_deref()),
    }
}

fn load_effective_mcp_settings(
    ctx: &RuntimeContext,
    host_override: Option<&str>,
    port_override: Option<u16>,
    read_only_override: Option<bool>,
) -> McpSettings {
    let settings_path = resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
    let map = load_settings_map(&settings_path).unwrap_or_default();
    let mut settings = McpSettings::default();
    if let Some(h) = map
        .get("mcp.host")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        settings.host = h.to_string();
    }
    if let Some(p) = map
        .get("mcp.port")
        .and_then(|v| v.as_u64())
        .and_then(|n| u16::try_from(n).ok())
    {
        settings.port = p;
    }
    if let Some(ro) = map.get("mcp.readOnly").and_then(|v| v.as_bool()) {
        settings.read_only = ro;
    }
    if let Some(h) = host_override {
        settings.host = h.trim().to_string();
    }
    if let Some(p) = port_override {
        settings.port = p;
    }
    if let Some(ro) = read_only_override {
        settings.read_only = ro;
    }
    settings
}

fn cmd_serve(
    ctx: &RuntimeContext,
    host: Option<&str>,
    port: Option<u16>,
    read_only: bool,
    daemon: bool,
) -> Result<(), CliError> {
    let settings = load_effective_mcp_settings(ctx, host, port, read_only.then_some(true));
    if daemon {
        return cmd_serve_daemon_bridge(ctx, settings);
    }

    let active = engine::resolve_active_engine(ctx).ok_or_else(|| {
        CliError::not_found("no gdk-engine installation found")
            .with_remediation("Run `gdk engine install latest` first.")
    })?;
    let engine = Engine::load_from(Path::new(&active.path)).map_err(CliError::from_api_error)?;
    let _ = engine.initialize();
    let endpoint = settings.endpoint();
    let effective_read_only = settings.read_only;
    let (mut plugin_mgr, loaded_plugins, _) =
        crate::session::worker::load_enabled_plugins(ctx, &engine);
    let server = engine
        .mcp_server(settings)
        .map_err(CliError::from_api_error)?;
    let _ = server.attach_plugins(&mut plugin_mgr);
    server.start().map_err(CliError::from_api_error)?;

    ctx.output.log_info(&format!(
        "GDK MCP server listening on {endpoint} (engine v{} [{}], {} plugin(s) loaded). Press Ctrl+C to stop.",
        active.version,
        active.source,
        loaded_plugins.len()
    ));
    if ctx.output.json {
        ctx.output.emit_json(
            "mcp.serve",
            &json!({
                "running": true,
                "endpoint": endpoint,
                "engine_version": active.version,
                "read_only": effective_read_only,
                "daemon_bridged": false,
                "plugins_loaded": loaded_plugins.len(),
            }),
        )?;
    }

    let running = Arc::new(AtomicBool::new(true));
    let running_flag = Arc::clone(&running);
    let _ = ctrlc::set_handler(move || {
        running_flag.store(false, Ordering::SeqCst);
    });

    while running.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
    }

    ctx.output.log_info("Stopping GDK MCP server...");
    let _ = server.stop();
    drop(plugin_mgr);
    Ok(())
}

fn cmd_serve_daemon_bridge(ctx: &RuntimeContext, settings: McpSettings) -> Result<(), CliError> {
    let _conn = DaemonClient::ensure_running(ctx, None)?;
    let bind_addr = format!("{}:{}", settings.host, settings.port);
    let listener = TcpListener::bind(&bind_addr).map_err(|e| {
        CliError::runtime_failure(format!(
            "failed to bind MCP HTTP bridge on {bind_addr}: {e}"
        ))
    })?;
    listener
        .set_nonblocking(true)
        .map_err(|e| CliError::runtime_failure(format!("failed to configure listener: {e}")))?;

    let local = listener
        .local_addr()
        .map_err(|e| CliError::runtime_failure(format!("failed to read bound MCP address: {e}")))?;
    let endpoint = format!("http://{}:{}/mcp", settings.host, local.port());

    ctx.output.log_info(&format!(
        "GDK MCP server (daemon-bridged) listening on {endpoint}. Press Ctrl+C to stop."
    ));
    if ctx.output.json {
        ctx.output.emit_json(
            "mcp.serve",
            &json!({
                "running": true,
                "endpoint": endpoint,
                "read_only": settings.read_only,
                "daemon_bridged": true,
            }),
        )?;
    }

    let running = Arc::new(AtomicBool::new(true));
    let running_flag = Arc::clone(&running);
    let _ = ctrlc::set_handler(move || {
        running_flag.store(false, Ordering::SeqCst);
    });

    let ctx_arc = Arc::new(ctx.clone());
    let read_only = settings.read_only;
    while running.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let ctx_c = Arc::clone(&ctx_arc);
                std::thread::spawn(move || {
                    handle_mcp_http_conn(stream, &ctx_c, read_only);
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }

    ctx.output
        .log_info("Stopping daemon-bridged GDK MCP server...");
    Ok(())
}

const MAX_MCP_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_MCP_HTTP_HEADER_BYTES: usize = 64 * 1024;

fn handle_mcp_http_conn(mut stream: TcpStream, ctx: &RuntimeContext, read_only: bool) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    let mut too_large = false;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let headers = String::from_utf8_lossy(&raw[..pos]);
                        for line in headers.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                match v.trim().parse::<usize>() {
                                    Ok(len) if len <= MAX_MCP_HTTP_BODY_BYTES => {
                                        content_len = len;
                                    }
                                    Ok(_) => {
                                        too_large = true;
                                    }
                                    Err(_) => {
                                        content_len = 0;
                                    }
                                }
                            }
                        }
                    } else if raw.len() > MAX_MCP_HTTP_HEADER_BYTES {
                        too_large = true;
                        break;
                    }
                }
                if too_large {
                    break;
                }
                if let Some(end) = header_end
                    && raw.len() >= end.saturating_add(content_len)
                {
                    break;
                }
                if raw.len() > MAX_MCP_HTTP_BODY_BYTES.saturating_add(MAX_MCP_HTTP_HEADER_BYTES) {
                    too_large = true;
                    break;
                }
            }
            Err(_) => break,
        }
    }

    if too_large {
        let err_body = json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": { "code": -32600, "message": "request payload exceeds maximum allowed size" }
        });
        write_http_json(&mut stream, 413, &err_body);
        return;
    }

    let Some(body_start) = header_end else {
        return;
    };
    let body_end = raw.len().min(body_start.saturating_add(content_len));
    let body = &raw[body_start..body_end];
    let req_val: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            let err_body = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("parse error: {e}") }
            });
            write_http_json(&mut stream, 400, &err_body);
            return;
        }
    };

    let resp_val = match DaemonClient::ensure_running(ctx, None).and_then(|conn| {
        conn.request_raw(
            DaemonRequest::McpRpc {
                session: ctx.session.clone(),
                read_only,
                rpc: req_val,
            },
            Duration::from_secs(300),
        )
    }) {
        Ok(v) => v,
        Err(err) => json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": { "code": -32000, "message": err.message }
        }),
    };
    write_http_json(&mut stream, 200, &resp_val);
}

fn write_http_json(stream: &mut TcpStream, status: u16, body: &Value) {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        413 => "Payload Too Large",
        _ => "Bad Request",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(&bytes);
    let _ = stream.flush();
}

fn cmd_stdio(
    ctx: &RuntimeContext,
    host: Option<&str>,
    port: Option<u16>,
    daemon: bool,
    read_only: bool,
) -> Result<(), CliError> {
    let settings = load_effective_mcp_settings(ctx, host, port, read_only.then_some(true));
    let endpoint = settings.endpoint();
    let effective_read_only = settings.read_only;
    let client = build_client(30)?;

    if daemon {
        let _ = DaemonClient::ensure_running(ctx, None)?;
    }

    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {err}") }
                });
                let _ = writeln!(stdout, "{resp}");
                let _ = stdout.flush();
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        // JSON-RPC notifications (no `id`) require no response.
        if id.is_none() && method.starts_with("notifications/") {
            continue;
        }

        // Explicit `--daemon` bridges directly into the local session daemon.
        if daemon {
            let resp = match DaemonClient::ensure_running(ctx, None).and_then(|conn| {
                conn.request_raw(
                    DaemonRequest::McpRpc {
                        session: ctx.session.clone(),
                        read_only: effective_read_only,
                        rpc: req,
                    },
                    Duration::from_secs(300),
                )
            }) {
                Ok(v) => v,
                Err(err) => json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "error": { "code": -32000, "message": err.message }
                }),
            };
            let _ = writeln!(stdout, "{resp}");
            let _ = stdout.flush();
            continue;
        }

        // Forward to running HTTP MCP server when reachable.
        if let Ok(http_resp) = client
            .post(&endpoint)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .body(trimmed.to_string())
            .send()
            && http_resp.status().is_success()
            && let Ok(body) = http_resp.text()
            && !body.trim().is_empty()
        {
            let _ = writeln!(stdout, "{}", body.trim());
            let _ = stdout.flush();
            continue;
        }

        // Auto-bridge to an already-running local session daemon when available.
        if let Some(conn) = DaemonClient::try_connect(ctx)
            && let Ok(resp) = conn.request_raw(
                DaemonRequest::McpRpc {
                    session: ctx.session.clone(),
                    read_only: effective_read_only,
                    rpc: req,
                },
                Duration::from_secs(300),
            )
        {
            let _ = writeln!(stdout, "{resp}");
            let _ = stdout.flush();
            continue;
        }

        // Built-in minimal JSON-RPC fallback when no HTTP server or daemon is currently running.
        let req_id = id.unwrap_or(Value::Null);
        let response = match method.as_str() {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "gdk-cli",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {}
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": { "tools": [] }
            }),
            _ => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32001,
                    "message": format!("GDK MCP HTTP server is not running at {endpoint}; run `gdk mcp serve`, `gdk mcp stdio --daemon`, or open a session with `gdk open`.")
                }
            }),
        };
        let _ = writeln!(stdout, "{response}");
        let _ = stdout.flush();
    }

    Ok(())
}

fn cmd_diagnose(
    ctx: &RuntimeContext,
    host: Option<&str>,
    port: Option<u16>,
) -> Result<(), CliError> {
    let (default_host, default_port) = doctor::resolve_mcp_host_port(ctx);
    let h = host.unwrap_or(&default_host);
    let p = port.unwrap_or(default_port);
    let endpoint = format!("http://{h}:{p}/mcp");

    let client = build_client(3)?;
    let start = Instant::now();
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "gdk-cli", "version": env!("CARGO_PKG_VERSION") }
        }
    });

    let mut payload = McpDiagnosePayload {
        endpoint: endpoint.clone(),
        reachable: false,
        latency_ms: None,
        protocol_version: None,
        server_name: None,
        tool_count: None,
        remediation: Some("Start GDK Desktop or run `gdk mcp serve`.".to_string()),
    };

    if let Ok(resp) = client
        .post(&endpoint)
        .header("Accept", "application/json")
        .json(&init_body)
        .send()
        && resp.status().is_success()
    {
        payload.reachable = true;
        payload.latency_ms = Some(start.elapsed().as_millis() as u64);
        payload.remediation = None;
        if let Ok(val) = resp.json::<Value>() {
            payload.protocol_version = val["result"]["protocolVersion"]
                .as_str()
                .map(ToString::to_string);
            payload.server_name = val["result"]["serverInfo"]["name"]
                .as_str()
                .map(ToString::to_string);
        }

        let tools_body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        });
        if let Ok(t_resp) = client
            .post(&endpoint)
            .header("Accept", "application/json")
            .json(&tools_body)
            .send()
            && t_resp.status().is_success()
            && let Ok(t_val) = t_resp.json::<Value>()
        {
            payload.tool_count = t_val["result"]["tools"].as_array().map(Vec::len);
        }
    }

    if ctx.output.json {
        return ctx.output.emit_json("mcp.diagnose", &payload);
    }

    if payload.reachable {
        ctx.output.emit_text(&format!(
            "GDK MCP reachable at {} ({} ms, tools: {})",
            payload.endpoint,
            payload.latency_ms.unwrap_or(0),
            payload
                .tool_count
                .map(|c| c.to_string())
                .unwrap_or_else(|| "unknown".to_string())
        ))
    } else {
        ctx.output.emit_text(&format!(
            "GDK MCP unreachable at {}\nfix: {}",
            payload.endpoint,
            payload.remediation.as_deref().unwrap_or("gdk mcp serve")
        ))
    }
}

pub fn resolve_user_home() -> Result<PathBuf, CliError> {
    if let Some(override_home) = std::env::var_os("GDK_HOME")
        && !override_home.is_empty()
    {
        return Ok(PathBuf::from(override_home));
    }
    #[cfg(target_os = "windows")]
    if let Some(profile) = std::env::var_os("USERPROFILE")
        && !profile.is_empty()
    {
        return Ok(PathBuf::from(profile));
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home));
    }
    Err(CliError::runtime_failure(
        "could not determine user home directory",
    ))
}

fn resolve_host_config_path(host: McpHost, scope: InstallScope) -> Result<PathBuf, CliError> {
    let base = match scope {
        InstallScope::User => resolve_user_home()?,
        InstallScope::Project => std::env::current_dir().map_err(|e| {
            CliError::runtime_failure(format!("could not read current directory: {e}"))
        })?,
    };
    let path = match (host, scope) {
        (McpHost::Claude, InstallScope::User) => base.join(".claude.json"),
        (McpHost::Claude, InstallScope::Project) => base.join(".mcp.json"),
        (McpHost::Cursor, _) => base.join(".cursor").join("mcp.json"),
        (McpHost::Codex, _) => base.join(".codex").join("config.toml"),
        (McpHost::Antigravity, _) => base
            .join(".gemini")
            .join("antigravity")
            .join("mcp_config.json"),
        (McpHost::Windsurf, InstallScope::User) => base
            .join(".codeium")
            .join("windsurf")
            .join("mcp_config.json"),
        (McpHost::Windsurf, InstallScope::Project) => {
            base.join(".windsurf").join("mcp_config.json")
        }
    };
    Ok(path)
}

pub fn create_backup_file(path: &Path) -> Result<PathBuf, CliError> {
    let mut backup = PathBuf::from(format!("{}.bak", path.display()));
    if backup.exists() {
        backup = PathBuf::from(format!("{}.{}.bak", path.display(), uuid::Uuid::new_v4()));
    }
    fs::copy(path, &backup).map_err(|e| {
        CliError::runtime_failure(format!("failed to create backup {}: {e}", backup.display()))
    })?;
    Ok(backup)
}

fn upsert_codex_toml(existing: &str, transport: McpTransport, endpoint: &str) -> String {
    let block = match transport {
        McpTransport::Stdio => {
            "[mcp_servers.gdk]\ncommand = \"gdk\"\nargs = [\"mcp\", \"stdio\"]\n".to_string()
        }
        McpTransport::Http => format!("[mcp_servers.gdk]\nurl = \"{endpoint}\"\n"),
    };

    let mut out = String::new();
    let mut skipping = false;
    let mut replaced = false;

    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == "[mcp_servers.gdk]" {
            if !replaced {
                out.push_str(&block);
                replaced = true;
            }
            skipping = true;
            continue;
        }
        if skipping && trimmed.starts_with('[') && trimmed.ends_with(']') {
            skipping = false;
        }
        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }

    if !replaced {
        if !out.is_empty() && !out.ends_with("\n\n") {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
        }
        out.push_str(&block);
    }

    out
}

fn cmd_install(
    ctx: &RuntimeContext,
    host: McpHost,
    scope: InstallScope,
    transport: McpTransport,
    dry_run: bool,
    config_path_override: Option<&Path>,
) -> Result<(), CliError> {
    let config_path = match config_path_override {
        Some(p) => p.to_path_buf(),
        None => resolve_host_config_path(host, scope)?,
    };
    let (mcp_host, mcp_port) = doctor::resolve_mcp_host_port(ctx);
    let endpoint = format!("http://{mcp_host}:{mcp_port}/mcp");

    let existing_raw = match fs::read_to_string(&config_path) {
        Ok(s) => Some(s),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(CliError::runtime_failure(format!(
                "failed to read {}: {err}",
                config_path.display()
            )));
        }
    };

    let (next_content, changed) = if matches!(host, McpHost::Codex) {
        let prev = existing_raw.as_deref().unwrap_or("");
        let updated = upsert_codex_toml(prev, transport, &endpoint);
        let changed = prev.trim() != updated.trim();
        (updated, changed)
    } else {
        let mut root: Value = match &existing_raw {
            Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw).map_err(|e| {
                CliError::runtime_failure(format!(
                    "existing config {} contains invalid JSON: {e}",
                    config_path.display()
                ))
            })?,
            _ => Value::Object(Map::new()),
        };
        let obj = root.as_object_mut().ok_or_else(|| {
            CliError::runtime_failure(format!(
                "{} must contain a top-level JSON object",
                config_path.display()
            ))
        })?;
        let servers = obj
            .entry("mcpServers".to_string())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or_else(|| {
                CliError::runtime_failure(format!(
                    "`mcpServers` in {} must be a JSON object",
                    config_path.display()
                ))
            })?;

        let desired_entry = match (host, transport) {
            (_, McpTransport::Stdio) => json!({
                "command": "gdk",
                "args": ["mcp", "stdio"]
            }),
            (McpHost::Antigravity | McpHost::Windsurf, McpTransport::Http) => json!({
                "serverUrl": endpoint
            }),
            (_, McpTransport::Http) => json!({
                "url": endpoint
            }),
        };

        let changed = servers.get("gdk") != Some(&desired_entry);
        servers.insert("gdk".to_string(), desired_entry);
        let pretty = serde_json::to_string_pretty(&root)
            .map_err(|e| CliError::runtime_failure(format!("failed to serialize JSON: {e}")))?;
        (format!("{pretty}\n"), changed)
    };

    let mut backup_path = None;
    if changed && !dry_run {
        if let Some(parent) = config_path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                CliError::runtime_failure(format!("failed to create {}: {e}", parent.display()))
            })?;
        }
        if existing_raw.is_some() {
            backup_path = Some(create_backup_file(&config_path)?.display().to_string());
        }
        fs::write(&config_path, &next_content).map_err(|e| {
            CliError::runtime_failure(format!("failed to write {}: {e}", config_path.display()))
        })?;
    }

    let payload = McpInstallPayload {
        host: host.as_str().to_string(),
        scope: scope.as_str().to_string(),
        transport: transport.as_str().to_string(),
        config_path: config_path.display().to_string(),
        backup_path,
        changed,
        dry_run,
        preview: dry_run.then_some(next_content),
    };

    if ctx.output.json {
        return ctx.output.emit_json("mcp.install", &payload);
    }

    if dry_run {
        ctx.output.emit_text(&format!(
            "[dry-run] Would {} GDK MCP config for {} at {}",
            if changed { "update" } else { "keep unchanged" },
            payload.host,
            payload.config_path
        ))
    } else if changed {
        let bak_note = payload
            .backup_path
            .as_deref()
            .map(|b| format!(" (backup: {b})"))
            .unwrap_or_default();
        ctx.output.emit_text(&format!(
            "Installed GDK MCP server for {} at {}{bak_note}",
            payload.host, payload.config_path
        ))
    } else {
        ctx.output.emit_text(&format!(
            "GDK MCP server is already configured for {} at {} (no changes needed).",
            payload.host, payload.config_path
        ))
    }
}
