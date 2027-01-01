//! File-backed networking policy shared with every local session worker.
//!
//! Desktop publishes `<data_dir>/daemon/network-policy.json` whenever its
//! Networking switch or capability toggles change. Workers re-read this file
//! for every gated outbound operation, so detaching or crashing the UI never
//! falls back to a permissive in-process default. Missing or malformed policy
//! fails closed.

use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::RuntimeContext;
use crate::output::CliError;

/// Environment variable pointing workers at the published policy file.
pub const POLICY_FILE_ENV: &str = "GDK_NETWORK_POLICY_FILE";

static WORKER_POLICY_PATH: OnceLock<PathBuf> = OnceLock::new();

/// Pins the policy file for a worker process even when spawned directly.
pub fn configure_worker_policy(path: PathBuf) {
    let _ = WORKER_POLICY_PATH.set(path);
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkPolicy {
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub web_requests: bool,
    #[serde(default)]
    pub agent_view: bool,
    #[serde(default)]
    pub plugin_updates: bool,
    #[serde(default)]
    pub cloud_projects: bool,
    #[serde(default)]
    pub remote_lookups: bool,
    #[serde(default)]
    pub use_system_proxy: bool,
    #[serde(default)]
    pub proxy_url: String,
    #[serde(default)]
    pub updated_at_ms: u64,
}

/// Canonical policy path inside the data directory's daemon folder.
#[must_use]
pub fn policy_path(ctx: &RuntimeContext) -> PathBuf {
    ctx.layout.daemon_dir().join("network-policy.json")
}

/// Creates an initial policy from CLI settings only when no policy has been
/// published yet. An existing Desktop policy is never overwritten.
pub fn ensure_policy_file(ctx: &RuntimeContext) -> Result<(), CliError> {
    let path = policy_path(ctx);
    if let Ok(raw) = fs::read_to_string(&path)
        && serde_json::from_str::<NetworkPolicy>(&raw).is_ok()
    {
        return Ok(());
    }
    let settings_path =
        gdk_install::settings::resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
    let map = gdk_install::settings::load_settings_map(&settings_path).unwrap_or_default();
    let flag = |key: &str, default: bool| map.get(key).and_then(Value::as_bool).unwrap_or(default);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let policy = NetworkPolicy {
        revision: now.max(1),
        enabled: flag("network.enabled", true) && !env_offline(),
        web_requests: flag("network.webRequests", true),
        agent_view: flag("network.agentView", true),
        plugin_updates: flag("network.pluginUpdates", true),
        cloud_projects: flag("network.cloudProjects", true),
        remote_lookups: flag("network.remoteLookups", false),
        use_system_proxy: flag("network.useSystemProxy", true),
        proxy_url: map
            .get("network.proxyUrl")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        updated_at_ms: now,
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            CliError::runtime_failure(format!(
                "failed to create network policy directory '{}': {e}",
                parent.display()
            ))
        })?;
    }
    let tmp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4().simple()));
    let bytes = serde_json::to_vec_pretty(&policy)
        .map_err(|e| CliError::runtime_failure(format!("invalid network policy: {e}")))?;
    fs::write(&tmp, bytes)
        .and_then(|()| fs::rename(&tmp, &path))
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            CliError::runtime_failure(format!(
                "failed to publish network policy '{}': {e}",
                path.display()
            ))
        })
}

/// Reads the current policy from the worker's configured path. Returns `None`
/// when unavailable so every caller fails closed.
#[must_use]
pub fn current_policy() -> Option<NetworkPolicy> {
    let path = std::env::var(POLICY_FILE_ENV)
        .ok()
        .map(|p| PathBuf::from(p.trim()))
        .or_else(|| WORKER_POLICY_PATH.get().cloned())?;
    let raw = fs::read_to_string(path).ok()?;
    let policy: NetworkPolicy = serde_json::from_str(&raw).ok()?;
    (policy.revision > 0).then_some(policy)
}

/// Master switch as observed by a detached worker.
#[must_use]
pub fn master_enabled() -> bool {
    !env_offline() && current_policy().is_some_and(|policy| policy.enabled)
}

/// Capability check for worker-originated outbound work (`agent_view`,
/// `remote_lookups`, `web_requests`, `plugin_updates`, `cloud_projects`).
#[must_use]
pub fn capability_enabled(capability: &str) -> bool {
    if env_offline() {
        return false;
    }
    let Some(policy) = current_policy() else {
        return false;
    };
    if !policy.enabled {
        return false;
    }
    match capability {
        "web_requests" => policy.web_requests,
        "agent_view" => policy.agent_view,
        "plugin_updates" => policy.plugin_updates,
        "cloud_projects" => policy.cloud_projects,
        "remote_lookups" => policy.remote_lookups,
        _ => false,
    }
}

/// Human-readable fail-closed diagnostic for worker RPCs.
pub fn blocked_message(capability: &str) -> String {
    if env_offline() {
        return format!("networking is offline (GDK_OFFLINE is set); blocked worker {capability}");
    }
    if current_policy().is_none() {
        return format!(
            "networking policy is unavailable; blocked worker {capability} (failing closed)"
        );
    }
    format!("networking is disabled by the published policy; blocked worker {capability}")
}

fn env_offline() -> bool {
    std::env::var("GDK_OFFLINE").ok().is_some_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}
