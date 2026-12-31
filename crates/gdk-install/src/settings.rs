//! Shared flat dot-scoped `settings.json` and `web_lease_meta.json` helpers
//! compatible with GDK Desktop's unified settings format.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::paths::DataLayout;
use crate::session_registry::{DebugAccessPolicy, DebugPermissions};

/// Metadata stored alongside `<data_dir>/config/web_lease_token`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebLeaseMetadata {
    #[serde(default)]
    pub lease_id: Option<String>,
    #[serde(default)]
    pub license_id: Option<String>,
    #[serde(default)]
    pub license_kind: Option<String>,
    #[serde(default)]
    pub team_id: Option<String>,
    #[serde(default)]
    pub team_name: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub seat_limit: Option<u32>,
    #[serde(default)]
    pub seats_in_use: Option<u32>,
    #[serde(default)]
    pub ai_quota_limit: Option<u32>,
    #[serde(default)]
    pub ai_quota_used: Option<u32>,
    #[serde(default)]
    pub ai_quota_reset_at: Option<String>,
}

/// Resolves the canonical `settings.json` path (honoring `GDK_SETTINGS_PATH`
/// when not using an isolated `--data-dir`).
pub fn resolve_settings_file(layout: &DataLayout, isolated_data_dir: bool) -> PathBuf {
    if !isolated_data_dir
        && let Some(override_path) = std::env::var_os("GDK_SETTINGS_PATH")
        && !override_path.is_empty()
    {
        return PathBuf::from(override_path);
    }
    layout.settings_file()
}

/// Loads `<settings_file>` as a sorted flat dot-scoped key-value map.
pub fn load_settings_map(path: &Path) -> Result<BTreeMap<String, Value>, String> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => return Err(format!("failed to read {}: {err}", path.display())),
    };
    if raw.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let value: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
    let obj = value
        .as_object()
        .ok_or_else(|| format!("{} must contain a JSON object", path.display()))?;
    Ok(obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
}

/// Atomically writes a sorted flat dot-scoped key-value map to `<settings_file>`.
pub fn save_settings_map(path: &Path, entries: &BTreeMap<String, Value>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let mut obj = Map::new();
    for (k, v) in entries {
        obj.insert(k.clone(), v.clone());
    }
    let json = serde_json::to_string_pretty(&Value::Object(obj))
        .map_err(|e| format!("failed to serialize settings: {e}"))?;
    let tmp = path.with_extension(format!("json.{}.tmp", uuid::Uuid::new_v4()));
    fs::write(&tmp, &json).map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
        fs::write(path, &json).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    }
    Ok(())
}

/// Reads the set of disabled plugin IDs from `settings.json` (`plugins.disabled`,
/// with fallback to legacy `disabled_plugins`).
pub fn load_disabled_plugins_from_map(map: &BTreeMap<String, Value>) -> HashSet<String> {
    let arr = map
        .get("plugins.disabled")
        .or_else(|| map.get("disabled_plugins"))
        .and_then(|v| v.as_array());
    match arr {
        Some(items) => items
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        None => HashSet::new(),
    }
}

/// Reads the default CLI/IPC debugger authorization permissions from `settings.json`
/// (`sessionBridge.debugPolicy`, `sessionBridge.debugAllowLaunch`, `sessionBridge.debugAllowAttach`).
pub fn load_session_bridge_debug_permissions(map: &BTreeMap<String, Value>) -> DebugPermissions {
    let policy = map
        .get("sessionBridge.debugPolicy")
        .and_then(Value::as_str)
        .and_then(DebugAccessPolicy::parse_str)
        .unwrap_or_default();
    let allow_launch = map
        .get("sessionBridge.debugAllowLaunch")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let allow_attach = map
        .get("sessionBridge.debugAllowAttach")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    DebugPermissions {
        policy,
        allow_launch,
        allow_attach,
    }
}

/// Persists the set of disabled plugin IDs into `settings.json` under `plugins.disabled`.
pub fn set_disabled_plugins_in_map(map: &mut BTreeMap<String, Value>, disabled: &HashSet<String>) {
    map.remove("disabled_plugins");
    if disabled.is_empty() {
        map.remove("plugins.disabled");
        return;
    }
    let mut sorted: Vec<String> = disabled
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    sorted.sort();
    sorted.dedup();
    map.insert(
        "plugins.disabled".to_string(),
        Value::Array(sorted.into_iter().map(Value::String).collect()),
    );
}

fn write_file_atomically(path: &Path, bytes: &[u8], restricted: bool) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let tmp = path.with_file_name(format!(
        ".{}.{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        uuid::Uuid::new_v4()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if restricted {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let _ = restricted;
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("failed to create {}: {e}", tmp.display()))?;
    if let Err(err) = file.write_all(bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write {}: {err}", tmp.display()));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, path) {
        // On Windows, `rename` can fail if the target exists and is momentarily locked;
        // remove existing destination and retry before falling back.
        let _ = fs::remove_file(path);
        if fs::rename(&tmp, path).is_err() {
            let _ = fs::remove_file(&tmp);
            return Err(format!("failed to replace {}: {err}", path.display()));
        }
    }
    Ok(())
}

/// Saves `web_lease_meta.json` atomically into `<data_dir>/config/`.
pub fn save_web_lease_metadata(layout: &DataLayout, meta: &WebLeaseMetadata) -> Result<(), String> {
    let path = layout.web_lease_metadata_path();
    let json = serde_json::to_string_pretty(meta)
        .map_err(|e| format!("failed to serialize lease metadata: {e}"))?;
    write_file_atomically(&path, json.as_bytes(), false)
}

/// Loads `web_lease_meta.json` from `<data_dir>/config/`.
pub fn load_web_lease_metadata(layout: &DataLayout) -> Option<WebLeaseMetadata> {
    let raw = fs::read_to_string(layout.web_lease_metadata_path()).ok()?;
    serde_json::from_str::<WebLeaseMetadata>(&raw).ok()
}

/// Atomically saves the web lease token into `<data_dir>/config/web_lease_token`
/// with restricted (`0o600`) file permissions on Unix.
pub fn save_web_lease_token(layout: &DataLayout, token: &str) -> Result<(), String> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err("token cannot be empty".to_string());
    }
    let path = layout.web_lease_token_path();
    write_file_atomically(&path, trimmed.as_bytes(), true)
}

/// Clears `web_lease_token` and `web_lease_meta.json`.
pub fn clear_web_lease_credentials(layout: &DataLayout) -> Result<(), String> {
    for path in [
        layout.web_lease_token_path(),
        layout.web_lease_metadata_path(),
    ] {
        if path.exists() {
            fs::remove_file(&path)
                .map_err(|e| format!("failed to remove {}: {e}", path.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_map_round_trips_and_manages_disabled_plugins() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config").join("settings.json");
        let mut map = load_settings_map(&path).unwrap();
        assert!(map.is_empty());

        map.insert("mcp.port".into(), Value::from(47325));
        let mut disabled = HashSet::new();
        disabled.insert("example.demo".to_string());
        set_disabled_plugins_in_map(&mut map, &disabled);
        save_settings_map(&path, &map).unwrap();

        let reloaded = load_settings_map(&path).unwrap();
        assert_eq!(
            reloaded.get("mcp.port").and_then(|v| v.as_u64()),
            Some(47325)
        );
        assert!(load_disabled_plugins_from_map(&reloaded).contains("example.demo"));
    }
}
