//! `gdk config` unified dot-scoped settings manager (`list`, `get`, `set`, `unset`),
//! reading and writing the exact same `<data_dir>/config/settings.json` file used by GDK Desktop.

use gdk_install::settings::{load_settings_map, resolve_settings_file, save_settings_map};
use serde_json::{Value, json};

use crate::RuntimeContext;
use crate::cli::ConfigCommand;
use crate::output::CliError;
use crate::schema::{
    ConfigEntry, ConfigGetPayload, ConfigListPayload, ConfigSetPayload, ConfigUnsetPayload,
};

const SENSITIVE_SUBSTRINGS: &[&str] = &[
    "token",
    "secret",
    "password",
    "api_key",
    "apikey",
    "auth_header",
    "authorization",
    "credential",
];

pub fn dispatch(ctx: &RuntimeContext, action: ConfigCommand) -> Result<(), CliError> {
    match action {
        ConfigCommand::List { prefix } => cmd_list(ctx, prefix.as_deref()),
        ConfigCommand::Get { key } => cmd_get(ctx, &key),
        ConfigCommand::Set { key, value } => cmd_set(ctx, &key, &value),
        ConfigCommand::Unset { key } => cmd_unset(ctx, &key),
    }
}

fn validate_dot_key(key: &str) -> Result<&str, CliError> {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || !trimmed.contains('.')
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CliError::invalid_usage(format!(
            "invalid dot-scoped config key '{key}' (expected e.g. `mcp.port` or `network.enabled`)"
        )));
    }
    Ok(trimmed)
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_SUBSTRINGS.iter().any(|tok| lower.contains(tok))
}

fn redact_value(key: &str, value: &Value) -> Value {
    if is_sensitive_key(key) {
        return Value::String("[REDACTED]".to_string());
    }
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), redact_value(k, v));
            }
            Value::Object(out)
        }
        Value::Array(items) => {
            Value::Array(items.iter().map(|item| redact_value("", item)).collect())
        }
        other => other.clone(),
    }
}

/// Returns built-in defaults for canonical dot-scoped settings so `gdk config get`
/// works cleanly even before an override is written to `settings.json`.
pub fn default_setting_value(key: &str) -> Option<Value> {
    match key {
        "network.enabled" => Some(json!(true)),
        "network.webRequests" => Some(json!(true)),
        "network.agentView" => Some(json!(true)),
        "network.pluginUpdates" => Some(json!(true)),
        "network.cloudProjects" => Some(json!(true)),
        "network.remoteLookups" => Some(json!(false)),
        "network.logRequests" => Some(json!(false)),
        "network.useSystemProxy" => Some(json!(true)),
        "network.proxyUrl" => Some(json!("")),
        "symbols.autoLoadOnOpen" => Some(json!(false)),
        "symbols.useNtSymbolPath" => Some(json!(true)),
        "symbols.timeoutSecs" => Some(json!(15)),
        "symbols.verifyPdbGuid" => Some(json!(true)),
        "signatures.autoRunExact" => Some(json!(true)),
        "signatures.autoRunFuzzy" => Some(json!(false)),
        "signatures.autoRunYara" => Some(json!(false)),
        "crashReporting.sendToServer" => Some(json!(false)),
        "general.autoSaveSettings" => Some(json!(true)),
        "plugins.allowLocal" => Some(json!(false)),
        "plugins.disabled" => Some(json!([])),
        "mcp.autoStart" => Some(json!(true)),
        "mcp.host" => Some(json!(gdk_api::mcp::DEFAULT_MCP_HOST)),
        "mcp.port" => Some(json!(gdk_api::mcp::DEFAULT_MCP_PORT)),
        "mcp.readOnly" => Some(json!(false)),
        "mcp.disabledCategories" => Some(json!([])),
        "mcp.disabledTools" => Some(json!([])),
        "sessionBridge.enabled" => Some(json!(true)),
        "sessionBridge.readOnly" => Some(json!(false)),
        "sessionBridge.debugPolicy" => Some(json!("inspect")),
        "sessionBridge.debugAllowLaunch" => Some(json!(false)),
        "sessionBridge.debugAllowAttach" => Some(json!(false)),
        _ => None,
    }
}

fn parse_config_value(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed == "true" {
        return Value::Bool(true);
    }
    if trimmed == "false" {
        return Value::Bool(false);
    }
    if trimmed == "null" {
        return Value::Null;
    }
    if let Ok(i) = trimmed.parse::<i64>() {
        return Value::from(i);
    }
    if let Ok(f) = trimmed.parse::<f64>()
        && trimmed.contains('.')
    {
        return Value::from(f);
    }
    let looks_json = (trimmed.starts_with('[') && trimmed.ends_with(']'))
        || (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('"') && trimmed.ends_with('"'));
    if looks_json && let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
        return parsed;
    }
    Value::String(raw.to_string())
}

fn cmd_list(ctx: &RuntimeContext, prefix: Option<&str>) -> Result<(), CliError> {
    let path = resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
    let map = load_settings_map(&path).map_err(CliError::runtime_failure)?;
    let filter = prefix.map(|p| p.trim().to_ascii_lowercase());

    let entries: Vec<ConfigEntry> = map
        .iter()
        .filter(|(k, _)| {
            filter
                .as_deref()
                .is_none_or(|p| p.is_empty() || k.to_ascii_lowercase().starts_with(p))
        })
        .map(|(k, v)| ConfigEntry {
            key: k.clone(),
            value: redact_value(k, v),
        })
        .collect();

    let payload = ConfigListPayload {
        settings_file: path.display().to_string(),
        entries,
    };
    if ctx.output.json {
        return ctx.output.emit_json("config.list", &payload);
    }
    if payload.entries.is_empty() {
        return ctx.output.emit_text(&format!(
            "No overrides set in {} (using built-in defaults).",
            payload.settings_file
        ));
    }
    let lines: Vec<String> = payload
        .entries
        .iter()
        .map(|e| format!("{} = {}", e.key, e.value))
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_get(ctx: &RuntimeContext, key: &str) -> Result<(), CliError> {
    let clean = validate_dot_key(key)?;
    let path = resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
    let map = load_settings_map(&path).map_err(CliError::runtime_failure)?;

    let (value, is_default) = if let Some(val) = map.get(clean) {
        (redact_value(clean, val), false)
    } else if let Some(def) = default_setting_value(clean) {
        (def, true)
    } else {
        return Err(CliError::not_found(format!(
            "config key '{clean}' is not set"
        )));
    };

    let payload = ConfigGetPayload {
        key: clean.to_string(),
        value,
        is_default,
        settings_file: path.display().to_string(),
    };
    if ctx.output.json {
        return ctx.output.emit_json("config.get", &payload);
    }
    let suffix = if payload.is_default { " (default)" } else { "" };
    ctx.output
        .emit_text(&format!("{} = {}{suffix}", payload.key, payload.value))
}

fn is_protected_session_bridge_key(key: &str) -> bool {
    matches!(
        key,
        "sessionBridge.readOnly"
            | "sessionBridge.debugPolicy"
            | "sessionBridge.debugAllowLaunch"
            | "sessionBridge.debugAllowAttach"
    )
}

fn cmd_set(ctx: &RuntimeContext, key: &str, raw_value: &str) -> Result<(), CliError> {
    let clean = validate_dot_key(key)?;
    if ctx.output.non_interactive && is_protected_session_bridge_key(clean) {
        return Err(CliError::invalid_usage(format!(
            "refusing to modify security setting '{clean}' in non-interactive mode"
        ))
        .with_remediation(
            "Configure `sessionBridge.*` authorization in GDK Desktop (Settings -> MCP Server -> Local Session Bridge) or run `gdk config set` interactively without `--non-interactive`.",
        ));
    }
    let path = resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
    let mut map = load_settings_map(&path).map_err(CliError::runtime_failure)?;
    let mut parsed = parse_config_value(raw_value);
    if clean == "sessionBridge.debugPolicy" {
        let Some(policy) = parsed
            .as_str()
            .and_then(gdk_install::DebugAccessPolicy::parse_str)
        else {
            return Err(CliError::invalid_usage(format!(
                "invalid value '{raw_value}' for `sessionBridge.debugPolicy` (expected `off`, `inspect`, or `allow`)"
            )));
        };
        parsed = Value::String(policy.as_str().to_string());
    }
    map.insert(clean.to_string(), parsed.clone());
    save_settings_map(&path, &map).map_err(CliError::runtime_failure)?;

    let payload = ConfigSetPayload {
        key: clean.to_string(),
        value: redact_value(clean, &parsed),
        settings_file: path.display().to_string(),
    };
    if ctx.output.json {
        return ctx.output.emit_json("config.set", &payload);
    }
    ctx.output
        .emit_text(&format!("Set {} = {}", payload.key, payload.value))
}

fn cmd_unset(ctx: &RuntimeContext, key: &str) -> Result<(), CliError> {
    let clean = validate_dot_key(key)?;
    if ctx.output.non_interactive && is_protected_session_bridge_key(clean) {
        return Err(CliError::invalid_usage(format!(
            "refusing to unset security setting '{clean}' in non-interactive mode"
        ))
        .with_remediation(
            "Configure `sessionBridge.*` authorization in GDK Desktop (Settings -> MCP Server -> Local Session Bridge) or run `gdk config unset` interactively without `--non-interactive`.",
        ));
    }
    let path = resolve_settings_file(&ctx.layout, ctx.isolated_data_dir);
    let mut map = load_settings_map(&path).map_err(CliError::runtime_failure)?;
    let removed = map.remove(clean).is_some();
    if removed {
        save_settings_map(&path, &map).map_err(CliError::runtime_failure)?;
    }

    let payload = ConfigUnsetPayload {
        key: clean.to_string(),
        removed,
        settings_file: path.display().to_string(),
    };
    if ctx.output.json {
        return ctx.output.emit_json("config.unset", &payload);
    }
    if payload.removed {
        ctx.output.emit_text(&format!("Unset {}", payload.key))
    } else {
        ctx.output
            .emit_text(&format!("Key '{}' was not set.", payload.key))
    }
}
