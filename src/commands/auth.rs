//! `gdk auth` authentication and license lease management (`login`, `status`,
//! `leases`, `switch`, `logout`).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use gdk_install::settings::{
    WebLeaseMetadata, clear_web_lease_credentials, load_web_lease_metadata,
    save_web_lease_metadata, save_web_lease_token,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use crate::RuntimeContext;
use crate::cli::AuthCommand;
use crate::http::{build_client, map_http_error, require_auth_token, resolve_auth_token};
use crate::output::CliError;
use crate::schema::{
    AuthLeaseItem, AuthLeasesPayload, AuthLoginPayload, AuthLogoutPayload, AuthStatusPayload,
    AuthSwitchPayload,
};

const CALLBACK_PATH: &str = "/license/callback";
const BROWSER_LOGIN_TIMEOUT: Duration = Duration::from_secs(300);

pub fn dispatch(ctx: &RuntimeContext, action: AuthCommand) -> Result<(), CliError> {
    match action {
        AuthCommand::Login {
            api_key,
            license_file,
            browser,
            offline,
        } => cmd_login(
            ctx,
            api_key.as_deref(),
            license_file.as_deref(),
            browser,
            offline,
        ),
        AuthCommand::Status => cmd_status(ctx),
        AuthCommand::Leases => cmd_leases(ctx),
        AuthCommand::Switch { license_id } => cmd_switch(ctx, &license_id),
        AuthCommand::Logout => cmd_logout(ctx),
    }
}

#[derive(Debug, Deserialize)]
struct DesktopAiQuota {
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    used: Option<u32>,
    #[serde(default)]
    reset_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DesktopExchangeResponse {
    #[serde(default)]
    license_file: Option<serde_json::Value>,
    #[serde(default)]
    license_bytes_b64: Option<String>,
    #[serde(default)]
    lease_token: Option<String>,
    #[serde(default)]
    lease_id: Option<String>,
    #[serde(default)]
    license_id: Option<String>,
    #[serde(default)]
    license_kind: Option<String>,
    #[serde(default)]
    team_id: Option<String>,
    #[serde(default)]
    offline_until: Option<String>,
    #[serde(default)]
    ai_quota: Option<DesktopAiQuota>,
}

impl DesktopExchangeResponse {
    fn to_meta(&self) -> WebLeaseMetadata {
        WebLeaseMetadata {
            lease_id: self.lease_id.clone(),
            license_id: self.license_id.clone(),
            license_kind: self.license_kind.clone(),
            team_id: self.team_id.clone(),
            team_name: None,
            label: None,
            offline_until: self.offline_until.clone(),
            seat_limit: None,
            seats_in_use: None,
            ai_quota_limit: self.ai_quota.as_ref().and_then(|q| q.limit),
            ai_quota_used: self.ai_quota.as_ref().and_then(|q| q.used),
            ai_quota_reset_at: self.ai_quota.as_ref().and_then(|q| q.reset_at.clone()),
        }
    }

    fn license_bytes(&self) -> Result<Option<Vec<u8>>, CliError> {
        if let Some(b64) = &self.license_bytes_b64 {
            let decoded = STANDARD.decode(b64.trim()).map_err(|_| {
                CliError::runtime_failure("invalid base64 license payload from server")
            })?;
            Ok(Some(decoded))
        } else if let Some(file) = &self.license_file {
            let bytes = serde_json::to_vec_pretty(file).map_err(|_| {
                CliError::runtime_failure("invalid JSON license payload from server")
            })?;
            Ok(Some(bytes))
        } else {
            Ok(None)
        }
    }
}

#[derive(Debug, Deserialize)]
struct DesktopLicensesResponse {
    #[serde(default)]
    active_license_id: Option<String>,
    #[serde(default)]
    active_lease_id: Option<String>,
    #[serde(default)]
    licenses: Vec<RemoteLicenseEntry>,
}

#[derive(Debug, Deserialize)]
struct RemoteLicenseEntry {
    id: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    edition: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    team_id: Option<String>,
    #[serde(default)]
    team_name: Option<String>,
    #[serde(default)]
    seat_limit: Option<u32>,
    #[serde(default)]
    seats_in_use: Option<u32>,
    #[serde(default)]
    user_has_active_lease: bool,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    ai_quota_limit: Option<u32>,
    #[serde(default)]
    ai_quota_used: Option<u32>,
    #[serde(default)]
    ai_quota_reset_at: Option<String>,
}

/// Detects the active auth credential source without ever returning secret material.
pub fn detect_auth_status(ctx: &RuntimeContext) -> AuthStatusPayload {
    let mut source = None;
    for env_key in ["GDK_API_KEY", "GDK_LEASE_TOKEN", "GDK_CLOUD_TOKEN"] {
        if std::env::var(env_key)
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
        {
            source = Some(format!("env:{env_key}"));
            break;
        }
    }
    if source.is_none()
        && fs::read_to_string(ctx.layout.web_lease_token_path())
            .ok()
            .is_some_and(|s| !s.trim().is_empty())
    {
        source = Some("config:web_lease_token".to_string());
    }

    let mut license_files = Vec::new();
    if let Ok(env_lic) = std::env::var("GDK_LICENSE_FILE") {
        let trimmed = env_lic.trim();
        if !trimmed.is_empty() && Path::new(trimmed).is_file() {
            license_files.push(trimmed.to_string());
            if source.is_none() {
                source = Some("env:GDK_LICENSE_FILE".to_string());
            }
        }
    }
    if let Ok(entries) = fs::read_dir(ctx.layout.licenses_dir()) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("gdk-license"))
            {
                license_files.push(p.display().to_string());
            }
        }
    }
    license_files.sort();
    if source.is_none() && !license_files.is_empty() {
        source = Some("licenses_dir".to_string());
    }

    let meta = load_web_lease_metadata(&ctx.layout);
    let authenticated = source.is_some();

    AuthStatusPayload {
        authenticated,
        source,
        origin: ctx.origin.clone(),
        lease_id: meta.as_ref().and_then(|m| m.lease_id.clone()),
        license_id: meta.as_ref().and_then(|m| m.license_id.clone()),
        license_kind: meta.as_ref().and_then(|m| m.license_kind.clone()),
        team_name: meta.as_ref().and_then(|m| m.team_name.clone()),
        label: meta.as_ref().and_then(|m| m.label.clone()),
        offline_until: meta.as_ref().and_then(|m| m.offline_until.clone()),
        seat_limit: meta.as_ref().and_then(|m| m.seat_limit),
        seats_in_use: meta.as_ref().and_then(|m| m.seats_in_use),
        ai_quota_limit: meta.as_ref().and_then(|m| m.ai_quota_limit),
        ai_quota_used: meta.as_ref().and_then(|m| m.ai_quota_used),
        license_files,
    }
}

fn fetch_and_cache_licenses(
    ctx: &RuntimeContext,
    token: &str,
) -> Result<DesktopLicensesResponse, CliError> {
    let url = format!("{}/api/desktop/licenses", ctx.origin);
    let resp = build_client(30)?
        .get(&url)
        .bearer_auth(token)
        .send()
        .map_err(|e| CliError::runtime_failure(format!("failed to query licenses: {e}")))?;

    if !resp.status().is_success() {
        return Err(map_http_error(resp, "fetch desktop licenses"));
    }

    let list: DesktopLicensesResponse = resp
        .json()
        .map_err(|e| CliError::runtime_failure(format!("invalid desktop licenses JSON: {e}")))?;

    if let Some(active_id) = list.active_license_id.as_deref()
        && let Some(active) = list.licenses.iter().find(|l| l.id == active_id)
    {
        let mut meta = load_web_lease_metadata(&ctx.layout).unwrap_or_default();
        meta.lease_id = list.active_lease_id.clone().or(meta.lease_id);
        meta.license_id = Some(active.id.clone());
        if !active.kind.is_empty() {
            meta.license_kind = Some(active.kind.clone());
        }
        meta.team_id = active.team_id.clone().or(meta.team_id);
        meta.team_name = active.team_name.clone().or(meta.team_name);
        meta.label = active.label.clone().or(meta.label);
        meta.seat_limit = active.seat_limit;
        meta.seats_in_use = active.seats_in_use;
        meta.ai_quota_limit = active.ai_quota_limit.or(meta.ai_quota_limit);
        meta.ai_quota_used = active.ai_quota_used.or(meta.ai_quota_used);
        meta.ai_quota_reset_at = active.ai_quota_reset_at.clone().or(meta.ai_quota_reset_at);
        let _ = save_web_lease_metadata(&ctx.layout, &meta);
    }

    Ok(list)
}

fn store_license_bytes(ctx: &RuntimeContext, name: &str, bytes: &[u8]) -> Result<String, CliError> {
    let licenses_dir = ctx.layout.licenses_dir();
    fs::create_dir_all(&licenses_dir).map_err(|e| {
        CliError::runtime_failure(format!("failed to create {}: {e}", licenses_dir.display()))
    })?;
    let dest = licenses_dir.join(name);
    fs::write(&dest, bytes).map_err(|e| {
        CliError::runtime_failure(format!("failed to write {}: {e}", dest.display()))
    })?;
    Ok(dest.display().to_string())
}

fn cmd_login(
    ctx: &RuntimeContext,
    api_key: Option<&str>,
    license_file: Option<&Path>,
    browser: bool,
    offline: bool,
) -> Result<(), CliError> {
    // 1. License file import.
    let resolved_license_file = license_file.map(Path::to_path_buf).or_else(|| {
        if api_key.is_none() && !browser {
            std::env::var("GDK_LICENSE_FILE")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from)
        } else {
            None
        }
    });

    if let Some(lic_path) = resolved_license_file {
        if !lic_path.is_file() {
            return Err(CliError::not_found(format!(
                "license file does not exist: {}",
                lic_path.display()
            )));
        }
        let bytes = fs::read(&lic_path).map_err(|e| {
            CliError::runtime_failure(format!("failed to read {}: {e}", lic_path.display()))
        })?;
        if bytes.is_empty() {
            return Err(CliError::invalid_usage("license file is empty"));
        }
        let file_name = lic_path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| n.ends_with(".gdk-license"))
            .unwrap_or("imported.gdk-license");
        let saved = store_license_bytes(ctx, file_name, &bytes)?;
        let payload = AuthLoginPayload {
            method: "license_file".to_string(),
            origin: ctx.origin.clone(),
            license_id: None,
            license_kind: Some("offline_file".to_string()),
            offline_until: None,
            stored_path: saved,
        };
        if ctx.output.json {
            return ctx.output.emit_json("auth.login", &payload);
        }
        return ctx.output.emit_text(&format!(
            "Imported GDK license file to {}",
            payload.stored_path
        ));
    }

    // 2. API key / lease token login.
    let resolved_key = api_key
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if !browser {
                std::env::var("GDK_API_KEY")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            } else {
                None
            }
        });

    if let Some(key) = resolved_key {
        let mut license_id = None;
        let mut license_kind = None;
        if !offline {
            let list = fetch_and_cache_licenses(ctx, &key)?;
            license_id = list.active_license_id.clone();
            if let Some(id) = &license_id {
                license_kind = list
                    .licenses
                    .iter()
                    .find(|l| &l.id == id)
                    .map(|l| l.kind.clone());
            }
        }
        save_web_lease_token(&ctx.layout, &key).map_err(CliError::runtime_failure)?;
        let meta = load_web_lease_metadata(&ctx.layout);
        let payload = AuthLoginPayload {
            method: "api_key".to_string(),
            origin: ctx.origin.clone(),
            license_id: license_id.or_else(|| meta.as_ref().and_then(|m| m.license_id.clone())),
            license_kind: license_kind
                .or_else(|| meta.as_ref().and_then(|m| m.license_kind.clone())),
            offline_until: meta.as_ref().and_then(|m| m.offline_until.clone()),
            stored_path: ctx.layout.web_lease_token_path().display().to_string(),
        };
        if ctx.output.json {
            return ctx.output.emit_json("auth.login", &payload);
        }
        return ctx.output.emit_text(&format!(
            "Authenticated against {} (credentials saved to {})",
            payload.origin, payload.stored_path
        ));
    }

    // 3. Browser PKCE OAuth exchange (`/desktop/connect` -> `/api/desktop/exchange`).
    if ctx.output.non_interactive {
        return Err(CliError::invalid_usage(
            "cannot launch interactive browser login in `--non-interactive` mode",
        )
        .with_remediation(
            "Pass `--api-key <key>`, `--license-file <path>`, or set `GDK_API_KEY` / `GDK_LICENSE_FILE`.",
        ));
    }

    let payload = perform_browser_pkce_login(ctx)?;
    if ctx.output.json {
        return ctx.output.emit_json("auth.login", &payload);
    }
    ctx.output.emit_text(&format!(
        "Authenticated via browser against {} (saved to {})",
        payload.origin, payload.stored_path
    ))
}

fn open_browser(url: &str) {
    let Ok(parsed) = Url::parse(url) else {
        return;
    };
    if !matches!(parsed.scheme(), "https" | "http") {
        return;
    }
    #[cfg(target_os = "windows")]
    {
        // Use rundll32 url.dll instead of `cmd /C start` so `&` query parameters
        // are passed verbatim without shell metacharacter parsing.
        let _ = Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", parsed.as_str()])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(parsed.as_str()).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(parsed.as_str()).spawn();
    }
}

fn perform_browser_pkce_login(ctx: &RuntimeContext) -> Result<AuthLoginPayload, CliError> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
        CliError::runtime_failure(format!("could not bind loopback callback listener: {e}"))
    })?;
    let port = listener
        .local_addr()
        .map_err(|e| CliError::runtime_failure(format!("could not read callback port: {e}")))?
        .port();
    listener
        .set_nonblocking(true)
        .map_err(|e| CliError::runtime_failure(format!("failed configuring listener: {e}")))?;

    let redirect_uri = format!("http://127.0.0.1:{port}{CALLBACK_PATH}");
    let mut verifier_bytes = [0u8; 32];
    verifier_bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    verifier_bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    let code_verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    let state = URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes());

    let mut connect_url = Url::parse(&ctx.origin)
        .and_then(|base| base.join("/desktop/connect"))
        .map_err(|_| CliError::invalid_usage(format!("invalid origin URL '{}'", ctx.origin)))?;
    connect_url
        .query_pairs_mut()
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("state", &state)
        .append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256");

    ctx.output
        .log_info(&format!("Opening browser for sign-in: {connect_url}"));
    open_browser(connect_url.as_str());

    let deadline = Instant::now() + BROWSER_LOGIN_TIMEOUT;
    let code = loop {
        if Instant::now() >= deadline {
            return Err(CliError::runtime_failure(
                "browser sign-in timed out waiting for callback",
            ));
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut reader = BufReader::new(&stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).is_err() {
                    continue;
                }
                let target = req_line.split_whitespace().nth(1).unwrap_or("/");
                let parsed = Url::parse(&format!("http://127.0.0.1{target}")).ok();
                let mut got_code = None;
                let mut got_state = None;
                let mut got_err = None;
                if let Some(u) = parsed
                    && u.path() == CALLBACK_PATH
                {
                    for (k, v) in u.query_pairs() {
                        match k.as_ref() {
                            "code" => got_code = Some(v.into_owned()),
                            "state" => got_state = Some(v.into_owned()),
                            "error" => got_err = Some(v.into_owned()),
                            _ => {}
                        }
                    }
                }
                if let Some(err_msg) = got_err {
                    let body = "<html><body><h2>Sign-in canceled</h2><p>You can close this tab.</p></body></html>";
                    let _ = write!(
                        stream,
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    return Err(CliError::auth_required(format!(
                        "web sign-in error: {err_msg}"
                    )));
                }
                if got_state.as_deref() == Some(state.as_str())
                    && let Some(c) = got_code
                {
                    let body = "<html><body><h2>GDK CLI authenticated</h2><p>You can close this tab and return to your terminal.</p></body></html>";
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    break c;
                }
                let not_found = "Not Found";
                let _ = write!(
                    stream,
                    "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{not_found}",
                    not_found.len()
                );
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => {
                return Err(CliError::runtime_failure(format!(
                    "loopback callback error: {err}"
                )));
            }
        }
    };

    let endpoint = format!("{}/api/desktop/exchange", ctx.origin);
    let resp = build_client(30)?
        .post(&endpoint)
        .json(&serde_json::json!({
            "code": code,
            "code_verifier": code_verifier,
            "redirect_uri": redirect_uri,
        }))
        .send()
        .map_err(|e| CliError::runtime_failure(format!("token exchange failed: {e}")))?;

    if !resp.status().is_success() {
        return Err(map_http_error(resp, "exchange browser auth code"));
    }

    let grant: DesktopExchangeResponse = resp
        .json()
        .map_err(|e| CliError::runtime_failure(format!("invalid exchange response JSON: {e}")))?;

    let meta = grant.to_meta();
    save_web_lease_metadata(&ctx.layout, &meta).map_err(CliError::runtime_failure)?;
    if let Some(tok) = grant
        .lease_token
        .as_deref()
        .filter(|t| !t.trim().is_empty())
    {
        save_web_lease_token(&ctx.layout, tok).map_err(CliError::runtime_failure)?;
    }
    if let Some(bytes) = grant.license_bytes()? {
        let _ = store_license_bytes(ctx, "web.gdk-license", &bytes)?;
    }

    Ok(AuthLoginPayload {
        method: "browser".to_string(),
        origin: ctx.origin.clone(),
        license_id: meta.license_id,
        license_kind: meta.license_kind,
        offline_until: meta.offline_until,
        stored_path: ctx.layout.web_lease_token_path().display().to_string(),
    })
}

fn cmd_status(ctx: &RuntimeContext) -> Result<(), CliError> {
    let payload = detect_auth_status(ctx);
    if ctx.output.json {
        return ctx.output.emit_json("auth.status", &payload);
    }
    let mut lines = vec![
        format!("authenticated: {}", payload.authenticated),
        format!("origin: {}", payload.origin),
        format!("source: {}", payload.source.as_deref().unwrap_or("none")),
    ];
    if let Some(kind) = &payload.license_kind {
        lines.push(format!("license kind: {kind}"));
    }
    if let Some(id) = &payload.license_id {
        lines.push(format!("license id: {id}"));
    }
    if let Some(team) = &payload.team_name {
        lines.push(format!("team: {team}"));
    }
    if let Some(until) = &payload.offline_until {
        lines.push(format!("offline until: {until}"));
    }
    if let (Some(used), Some(limit)) = (payload.seats_in_use, payload.seat_limit) {
        lines.push(format!("seats: {used}/{limit}"));
    }
    if !payload.license_files.is_empty() {
        lines.push(format!("license files: {}", payload.license_files.len()));
    }
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_leases(ctx: &RuntimeContext) -> Result<(), CliError> {
    let token = require_auth_token(&ctx.layout)?;
    let list = fetch_and_cache_licenses(ctx, &token)?;
    let payload = AuthLeasesPayload {
        origin: ctx.origin.clone(),
        active_license_id: list.active_license_id,
        active_lease_id: list.active_lease_id,
        licenses: list
            .licenses
            .into_iter()
            .map(|l| AuthLeaseItem {
                id: l.id,
                kind: l.kind,
                edition: l.edition,
                status: l.status,
                label: l.label,
                team_name: l.team_name,
                seat_limit: l.seat_limit,
                seats_in_use: l.seats_in_use,
                user_has_active_lease: l.user_has_active_lease,
                expires_at: l.expires_at,
            })
            .collect(),
    };

    if ctx.output.json {
        return ctx.output.emit_json("auth.leases", &payload);
    }
    if payload.licenses.is_empty() {
        return ctx.output.emit_text("No licenses found for this account.");
    }
    let lines: Vec<String> = payload
        .licenses
        .iter()
        .map(|l| {
            let marker = if payload.active_license_id.as_deref() == Some(l.id.as_str()) {
                "*"
            } else {
                " "
            };
            let title = l
                .team_name
                .as_deref()
                .or(l.label.as_deref())
                .unwrap_or(&l.edition);
            format!("{marker} {} [{} / {}] {}", l.id, l.kind, l.status, title)
        })
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_switch(ctx: &RuntimeContext, license_id: &str) -> Result<(), CliError> {
    let trimmed = license_id.trim();
    if trimmed.is_empty() {
        return Err(CliError::invalid_usage("license_id cannot be empty"));
    }
    let token = require_auth_token(&ctx.layout)?;
    let url = format!("{}/api/desktop/lease/switch", ctx.origin);
    let resp = build_client(30)?
        .post(&url)
        .bearer_auth(&token)
        .json(&serde_json::json!({ "license_id": trimmed }))
        .send()
        .map_err(|e| CliError::runtime_failure(format!("failed to switch license: {e}")))?;

    if !resp.status().is_success() {
        return Err(map_http_error(resp, "switch license lease"));
    }

    let grant: DesktopExchangeResponse = resp
        .json()
        .map_err(|e| CliError::runtime_failure(format!("invalid license switch JSON: {e}")))?;
    let meta = grant.to_meta();
    save_web_lease_metadata(&ctx.layout, &meta).map_err(CliError::runtime_failure)?;
    if let Some(new_tok) = grant
        .lease_token
        .as_deref()
        .filter(|t| !t.trim().is_empty())
    {
        save_web_lease_token(&ctx.layout, new_tok).map_err(CliError::runtime_failure)?;
    }
    if let Some(bytes) = grant.license_bytes()? {
        let _ = store_license_bytes(ctx, "web.gdk-license", &bytes)?;
    }

    let payload = AuthSwitchPayload {
        license_id: meta.license_id.unwrap_or_else(|| trimmed.to_string()),
        lease_id: meta.lease_id,
        license_kind: meta.license_kind,
        offline_until: meta.offline_until,
    };
    if ctx.output.json {
        return ctx.output.emit_json("auth.switch", &payload);
    }
    ctx.output.emit_text(&format!(
        "Switched active lease to license {}",
        payload.license_id
    ))
}

fn cmd_logout(ctx: &RuntimeContext) -> Result<(), CliError> {
    let mut released_remote = false;
    if let Some(token) = resolve_auth_token(&ctx.layout)
        && let Ok(client) = build_client(5)
        && let Ok(resp) = client
            .post(format!("{}/api/desktop/lease/release", ctx.origin))
            .bearer_auth(token)
            .send()
        && resp.status().is_success()
    {
        released_remote = true;
    }

    clear_web_lease_credentials(&ctx.layout).map_err(CliError::runtime_failure)?;

    let payload = AuthLogoutPayload {
        cleared_local: true,
        released_remote,
    };
    if ctx.output.json {
        return ctx.output.emit_json("auth.logout", &payload);
    }
    ctx.output
        .emit_text("Signed out and cleared local GDK lease credentials.")
}
