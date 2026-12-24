//! Shared HTTP client, auth token resolution, and HTTP-to-CliError mapping.

use std::fs;
use std::time::Duration;

use gdk_install::DataLayout;
use reqwest::StatusCode;
use reqwest::blocking::{Client, Response};

use crate::output::CliError;

/// Builds a configured blocking `reqwest` client using rustls.
pub fn build_client(timeout_secs: u64) -> Result<Client, CliError> {
    Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(concat!("gdk-cli/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| CliError::runtime_failure(format!("failed to initialize HTTP client: {e}")))
}

/// Resolves the active authentication token from environment variables or
/// `<data_dir>/config/web_lease_token`.
pub fn resolve_auth_token(layout: &DataLayout) -> Option<String> {
    for env_key in ["GDK_API_KEY", "GDK_LEASE_TOKEN", "GDK_CLOUD_TOKEN"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    fs::read_to_string(layout.web_lease_token_path())
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Resolves an auth token or returns a deterministic exit-code-3 [`CliError`].
pub fn require_auth_token(layout: &DataLayout) -> Result<String, CliError> {
    resolve_auth_token(layout).ok_or_else(|| {
        CliError::auth_required(
            "not signed in to gdk.re (set GDK_API_KEY / GDK_LEASE_TOKEN or sign in with GDK)",
        )
    })
}

/// Percent-encodes a query parameter value safely.
pub fn encode_query_value(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// Converts a non-success HTTP response into a deterministic [`CliError`].
pub fn map_http_error(resp: Response, context: &str) -> CliError {
    let status = resp.status();
    let body = resp.text().unwrap_or_default();
    let detail = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(|e| e.as_str())
                .map(ToString::to_string)
        })
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            let trimmed = body.trim();
            if trimmed.is_empty() {
                status
                    .canonical_reason()
                    .unwrap_or("request failed")
                    .to_string()
            } else {
                trimmed.to_string()
            }
        });
    let message = format!("{context} failed (HTTP {}): {detail}", status.as_u16());
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => CliError::auth_required(message),
        StatusCode::NOT_FOUND => CliError::not_found(message),
        StatusCode::BAD_REQUEST => CliError::invalid_usage(message),
        _ => CliError::runtime_failure(message),
    }
}
