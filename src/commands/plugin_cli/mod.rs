//! First-class plugin CLI namespace (`gdk p <plugin> <method> [--<arg> <value> ...]`,
//! alias `gdk run`) backed by the active headless or live Desktop session.
//!
//! Automatically projects every loaded plugin's declared tools (`mcp_tools`) into
//! typed kebab-case subcommands, schema-derived flags, dynamic `--help`, JSON Schema
//! argument validation, and machine-readable `gdk commands --json` discovery.

mod args;
mod help;
mod projection;

use std::path::PathBuf;

use serde_json::{Value, json};

pub(crate) use projection::ProjectedPlugin;

use crate::RuntimeContext;
use crate::cli::GlobalArgs;
use crate::output::CliError;
use crate::schema::{
    CallToolPayload, PluginCliCallPayload, PluginCliListPayload, PluginCliSummary, ToolsListPayload,
};
use crate::session::client::{forward_to_session, forward_to_session_required};
use crate::session::protocol::WorkerRequest;
use crate::style::{self, ColorWhen};

/// Hoists trailing global CLI flags (e.g. `--json`, `--session desktop`, `--data-dir <path>`)
/// from the raw `gdk p ...` argument vector into `GlobalArgs` so global flags work identically
/// before or after `gdk p <plugin> <method>`.
///
/// # Errors
/// Returns [`CliError`] with `InvalidUsage` if a value-taking global flag is missing its
/// argument or `--color` receives an invalid choice.
pub(crate) fn hoist_global_flags(
    global: &mut GlobalArgs,
    args: &mut Vec<String>,
) -> Result<(), CliError> {
    let mut kept = Vec::with_capacity(args.len());
    let mut idx = 0usize;
    let mut after_double_dash = false;

    while idx < args.len() {
        let token = &args[idx];
        if after_double_dash {
            kept.push(token.clone());
            idx += 1;
            continue;
        }
        if token == "--" {
            after_double_dash = true;
            kept.push(token.clone());
            idx += 1;
            continue;
        }
        // Preserve `--args <val>` verbatim so raw JSON or values matching global flags are never stolen.
        if token == "--args" {
            kept.push(token.clone());
            if let Some(val) = args.get(idx + 1) {
                kept.push(val.clone());
                idx += 2;
            } else {
                idx += 1;
            }
            continue;
        }

        if apply_bool_global_flag(global, token) {
            idx += 1;
            continue;
        }
        if let Some(consumed) = try_apply_value_global_flag(global, args, idx)? {
            idx += consumed;
            continue;
        }

        kept.push(token.clone());
        idx += 1;
    }

    *args = kept;
    Ok(())
}

fn apply_bool_global_flag(global: &mut GlobalArgs, token: &str) -> bool {
    match token {
        "--json" => global.json = true,
        "--quiet" | "-q" => global.quiet = true,
        "--non-interactive" | "--yes" | "-y" => global.non_interactive = true,
        _ => return false,
    }
    true
}

fn try_apply_value_global_flag(
    global: &mut GlobalArgs,
    args: &[String],
    idx: usize,
) -> Result<Option<usize>, CliError> {
    const VALUE_FLAGS: &[&str] = &[
        "--session",
        "--data-dir",
        "--engine-version",
        "--engine-path",
        "--origin",
        "--color",
    ];

    let token = &args[idx];
    for &flag in VALUE_FLAGS {
        let (val, consumed) = if token == flag {
            let Some(next) = args.get(idx + 1) else {
                return Err(CliError::invalid_usage(format!(
                    "flag `{flag}` requires a value"
                )));
            };
            if is_known_global_flag_token(next) {
                return Err(CliError::invalid_usage(format!(
                    "flag `{flag}` requires a value (got global flag `{next}`)"
                )));
            }
            (next.as_str(), 2)
        } else if let Some(rest) = token.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
            (rest, 1)
        } else {
            continue;
        };

        match flag {
            "--session" => global.session = Some(val.to_string()),
            "--data-dir" => global.data_dir = Some(PathBuf::from(val)),
            "--engine-version" => global.engine_version = Some(val.to_string()),
            "--engine-path" => global.engine_path = Some(PathBuf::from(val)),
            "--origin" => global.origin = Some(val.to_string()),
            "--color" => global.color = parse_color_when(val)?,
            _ => unreachable!("VALUE_FLAGS only lists handled flags"),
        }
        return Ok(Some(consumed));
    }

    Ok(None)
}

fn is_known_global_flag_token(token: &str) -> bool {
    matches!(
        token,
        "--json"
            | "--quiet"
            | "-q"
            | "--non-interactive"
            | "--yes"
            | "-y"
            | "--help"
            | "-h"
            | "--"
            | "--session"
            | "--data-dir"
            | "--engine-version"
            | "--engine-path"
            | "--origin"
            | "--color"
    ) || token.starts_with("--session=")
        || token.starts_with("--data-dir=")
        || token.starts_with("--engine-version=")
        || token.starts_with("--engine-path=")
        || token.starts_with("--origin=")
        || token.starts_with("--color=")
}

fn parse_color_when(raw: &str) -> Result<ColorWhen, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(ColorWhen::Auto),
        "always" => Ok(ColorWhen::Always),
        "never" => Ok(ColorWhen::Never),
        other => Err(CliError::invalid_usage(format!(
            "invalid `--color` value '{other}' (expected auto, always, or never)"
        ))),
    }
}

/// Non-intrusive lookup of active session plugins for `gdk commands --json` and `gdk schema`.
/// Never starts the daemon and never fails when zero or multiple ambiguous sessions exist.
#[must_use]
pub(crate) fn try_fetch_projected_plugins(
    ctx: &RuntimeContext,
) -> Option<(String, Vec<ProjectedPlugin>)> {
    let payload: ToolsListPayload = forward_to_session(ctx, None, false, WorkerRequest::ListTools)
        .ok()
        .flatten()?;
    let plugins = projection::project_plugins(&payload);
    Some((payload.session_id, plugins))
}

/// Entrypoint for `gdk p` / `gdk run`.
///
/// # Errors
/// Returns [`CliError`] if no unambiguous session is available, the plugin or method cannot
/// be resolved, argument validation fails, or the underlying tool invocation returns an error.
pub fn cmd_plugin_cli(ctx: &RuntimeContext, args: &[String]) -> Result<(), CliError> {
    if args.is_empty() || matches!(args, [flag] if flag == "--list" || flag == "-l") {
        return cmd_list_plugins(ctx);
    }

    if args[0] == "--help" || args[0] == "-h" {
        return help::render_root_help(ctx);
    }
    if args[0] == "help" {
        return match &args[1..] {
            [] => help::render_root_help(ctx),
            [flag] if flag == "--help" || flag == "-h" => help::render_root_help(ctx),
            [plugin_sel] => help::cmd_plugin_help(ctx, plugin_sel),
            [plugin_sel, flag, ..] if flag == "--help" || flag == "-h" => {
                help::cmd_plugin_help(ctx, plugin_sel)
            }
            [plugin_sel, method_sel, ..] => help::cmd_method_help(ctx, plugin_sel, method_sel),
        };
    }

    let plugin_sel = &args[0];
    if plugin_sel.starts_with('-') {
        return Err(
            CliError::invalid_usage(format!("unknown option '{plugin_sel}' for `gdk p`"))
                .with_remediation(
                    "Run `gdk p --help` or `gdk p --list` to inspect active plugins.",
                ),
        );
    }

    let rest = &args[1..];
    if rest.is_empty()
        || matches!(rest, [flag] if flag == "--help" || flag == "-h" || flag == "--list" || flag == "-l")
    {
        return help::cmd_plugin_help(ctx, plugin_sel);
    }

    let method_sel = &rest[0];
    if method_sel.starts_with('-') {
        return Err(CliError::invalid_usage(format!(
            "unknown option '{method_sel}' for `gdk p {plugin_sel}`"
        ))
        .with_remediation(format!("Run `gdk p {plugin_sel} --help` to list methods.")));
    }

    let method_args = &rest[1..];
    if method_sel == "help" {
        let (_session_id, plugins) = fetch_session_plugins(ctx)?;
        let plugin = projection::resolve_plugin(&plugins, plugin_sel)?;
        if plugin.find_method("help").is_err() {
            return match method_args {
                [] => help::cmd_plugin_help(ctx, plugin_sel),
                [flag, ..] if flag == "--help" || flag == "-h" => {
                    help::cmd_plugin_help(ctx, plugin_sel)
                }
                [target_method, ..] => help::cmd_method_help(ctx, plugin_sel, target_method),
            };
        }
    }
    if has_help_flag(method_args) {
        return help::cmd_method_help(ctx, plugin_sel, method_sel);
    }

    cmd_invoke_method(ctx, plugin_sel, method_sel, method_args)
}

fn has_help_flag(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if arg == "--help" || arg == "-h" {
            return true;
        }
    }
    false
}

fn fetch_session_plugins(ctx: &RuntimeContext) -> Result<(String, Vec<ProjectedPlugin>), CliError> {
    let payload: ToolsListPayload = forward_to_session_required(ctx, WorkerRequest::ListTools)?;
    let plugins = projection::project_plugins(&payload);
    Ok((payload.session_id, plugins))
}

fn cmd_list_plugins(ctx: &RuntimeContext) -> Result<(), CliError> {
    let (session_id, plugins) = fetch_session_plugins(ctx)?;
    let payload = PluginCliListPayload {
        session_id: session_id.clone(),
        plugins: plugins.iter().map(ProjectedPlugin::to_summary).collect(),
    };
    if ctx.output.json {
        return ctx.output.emit_json("p", &payload);
    }

    if payload.plugins.is_empty() {
        return ctx.output.emit_text(&format!(
            "No active plugins exposing CLI methods in session '{session_id}'.\nRun `gdk plugins list` to manage installed plugins, or `gdk call --list` for built-in tools."
        ));
    }

    let mut lines = Vec::with_capacity(payload.plugins.len() + 3);
    lines.push(style::paint(
        style::HEADER,
        format!(
            "Active plugins in session {session_id} ({}):",
            payload.plugins.len()
        ),
    ));
    for p in &payload.plugins {
        let shown_aliases: Vec<&str> = p
            .aliases
            .iter()
            .filter(|a| *a != &p.id)
            .map(String::as_str)
            .collect();
        let alias_note = if shown_aliases.is_empty() {
            String::new()
        } else {
            format!(" [aliases: {}]", shown_aliases.join(", "))
        };
        let desc = if p.description.is_empty() {
            p.name.as_str()
        } else {
            p.description.as_str()
        };
        lines.push(format!(
            "  {} ({}, {} method{}){alias_note}  {desc}",
            style::paint(style::LITERAL, format!("{:<18}", p.slug)),
            p.id,
            p.method_count,
            if p.method_count == 1 { "" } else { "s" },
        ));
    }
    lines.push(String::new());
    lines.push(
        "Run `gdk p <plugin> --help` to list methods, or `gdk p <plugin> <method> --help` for flags."
            .to_string(),
    );
    ctx.output.emit_text(&lines.join("\n"))
}

fn cmd_invoke_method(
    ctx: &RuntimeContext,
    plugin_sel: &str,
    method_sel: &str,
    raw_args: &[String],
) -> Result<(), CliError> {
    let (_session_id, plugins) = fetch_session_plugins(ctx)?;
    let plugin = projection::resolve_plugin(&plugins, plugin_sel)?;
    let method = plugin.find_method(method_sel)?;

    let validated_args = args::parse_and_validate_method_args(plugin, method, raw_args)?;
    let qualified_tool = format!("{}:{}", plugin.id, method.tool_name);
    let call_payload: CallToolPayload = forward_to_session_required(
        ctx,
        WorkerRequest::CallTool {
            tool: qualified_tool,
            args: Value::Object(validated_args),
        },
    )?;

    let payload = PluginCliCallPayload {
        session_id: call_payload.session_id,
        plugin_id: plugin.id.clone(),
        plugin_slug: plugin.slug.clone(),
        method: method.name.clone(),
        tool: call_payload.tool,
        source: call_payload.source,
        elapsed_ms: call_payload.elapsed_ms,
        result: call_payload.result,
    };

    if ctx.output.json {
        return ctx.output.emit_json("p", &payload);
    }

    match &payload.result {
        Value::String(s) => ctx.output.emit_text(s),
        other => {
            let pretty = serde_json::to_string_pretty(other).unwrap_or_else(|_| other.to_string());
            ctx.output.emit_text(&pretty)
        }
    }
}

/// Builds a dynamic JSON Schema payload for `gdk schema p.<plugin>.<method>` or `gdk schema p.<plugin>`.
/// Supports plugin slugs, aliases, and dotted plugin IDs (e.g. `p.example.unity-dissector.dump`).
#[must_use]
pub(crate) fn resolve_dynamic_plugin_schema(
    ctx: &RuntimeContext,
    normalized_key: &str,
) -> Option<(String, Value, Option<Value>)> {
    let rest = normalized_key
        .strip_prefix("p.")
        .or_else(|| normalized_key.strip_prefix("run."))?;
    let (_session_id, plugins) = try_fetch_projected_plugins(ctx)?;
    resolve_dynamic_plugin_schema_from_plugins(&plugins, rest)
}

pub(super) fn resolve_dynamic_plugin_schema_from_plugins(
    plugins: &[ProjectedPlugin],
    rest: &str,
) -> Option<(String, Value, Option<Value>)> {
    if let Ok(plugin) = projection::resolve_plugin(plugins, rest) {
        let schema = serde_json::to_value(schemars::schema_for!(
            crate::output::SuccessEnvelope<PluginCliSummary>
        ))
        .ok()?;
        return Some((format!("p.{}", plugin.slug), schema, None));
    }

    // Try splitting at the last dot first (handles dotted plugin IDs like `example.unity-dissector.dump`),
    // then fall back to splitting at the first dot (handles dotted method names).
    let resolved_pair = rest
        .rsplit_once('.')
        .and_then(|(p, m)| {
            let plugin = projection::resolve_plugin(plugins, p).ok()?;
            let method = plugin.find_method(m).ok()?;
            Some((plugin, method))
        })
        .or_else(|| {
            rest.split_once('.').and_then(|(p, m)| {
                let plugin = projection::resolve_plugin(plugins, p).ok()?;
                let method = plugin.find_method(m).ok()?;
                Some((plugin, method))
            })
        });

    let (plugin, method) = resolved_pair?;
    let mut schema = crate::schema::resolve_schema("p").ok()?.1;
    if let Some(obj) = schema.as_object_mut() {
        obj.insert(
            "x-gdk-input-schema".to_string(),
            method.input_schema.clone(),
        );
        obj.insert(
            "x-gdk-plugin".to_string(),
            json!({
                "id": plugin.id,
                "slug": plugin.slug,
                "method": method.name,
                "tool": method.tool_name,
                "isWrite": method.is_write,
                "positional": method.positional,
            }),
        );
    }
    Some((
        format!("p.{}.{}", plugin.slug, method.name),
        schema,
        Some(method.input_schema.clone()),
    ))
}

#[cfg(test)]
mod tests {
    use super::args::parse_and_validate_method_args;
    use super::help::format_method_help;
    use super::projection::{project_plugins, resolve_plugin, to_kebab_case};
    use super::*;
    use crate::schema::{
        PluginCliMetadata, SessionPluginDescriptor, ToolCliMetadata, ToolDescriptorPayload,
    };

    fn sample_payload() -> ToolsListPayload {
        ToolsListPayload {
            session_id: "sess-1".to_string(),
            plugins: vec![
                SessionPluginDescriptor {
                    id: "example.unity-dissector".to_string(),
                    name: "Unity Dissector".to_string(),
                    version: Some("1.0.0".to_string()),
                    description: "Inspect IL2CPP & Mono metadata".to_string(),
                    category: Some("unity".to_string()),
                    cli: Some(PluginCliMetadata {
                        slug: Some("unity".to_string()),
                        aliases: vec!["il2cpp".to_string()],
                        description: Some("Unity IL2CPP and Mono inspection".to_string()),
                    }),
                },
                SessionPluginDescriptor {
                    id: "example.auto-analyzer".to_string(),
                    name: "Auto Analyzer".to_string(),
                    version: Some("0.1.0".to_string()),
                    description: "Zero-config plugin without cli overrides".to_string(),
                    category: None,
                    cli: None,
                },
            ],
            tools: vec![
                ToolDescriptorPayload {
                    name: "list_functions".to_string(),
                    description: "Core tool".to_string(),
                    category: "binary".to_string(),
                    source: "core".to_string(),
                    is_write: false,
                    input_schema: json!({"type": "object", "properties": {}}),
                    cli: None,
                },
                ToolDescriptorPayload {
                    name: "unity_il2cpp_dump".to_string(),
                    description: "Dump IL2CPP metadata at VA".to_string(),
                    category: "unity".to_string(),
                    source: "example.unity-dissector".to_string(),
                    is_write: false,
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "va": { "type": "integer", "description": "Virtual address" },
                            "limit": { "type": "integer", "default": 50, "minimum": 1, "maximum": 500 },
                            "recursive": { "type": "boolean", "default": false },
                            "tag": { "type": "array", "items": { "type": "string" } },
                            "format": { "type": "string", "enum": ["json", "cs"] }
                        },
                        "required": ["va"],
                        "additionalProperties": false
                    }),
                    cli: Some(ToolCliMetadata {
                        name: Some("dump".to_string()),
                        aliases: vec!["il2cpp-dump".to_string()],
                        positional: vec!["va".to_string()],
                        examples: vec![
                            "gdk p unity dump 0x140001000 --limit 20 --json".to_string(),
                        ],
                        hidden: false,
                    }),
                },
                ToolDescriptorPayload {
                    name: "auto_scan_strings".to_string(),
                    description: "Scan binary strings".to_string(),
                    category: "plugins".to_string(),
                    source: "example.auto-analyzer".to_string(),
                    is_write: true,
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "minLength": { "type": "integer", "default": 4 },
                            "caseSensitive": { "type": "boolean" }
                        }
                    }),
                    cli: None,
                },
            ],
        }
    }

    #[test]
    fn kebab_case_handles_snake_camel_and_acronyms() {
        assert_eq!(to_kebab_case("unity_il2cpp_dump"), "unity-il2cpp-dump");
        assert_eq!(to_kebab_case("binaryId"), "binary-id");
        assert_eq!(to_kebab_case("getPEHeaders"), "get-pe-headers");
        assert_eq!(
            to_kebab_case("example.unity-dissector"),
            "example-unity-dissector"
        );
    }

    #[test]
    fn projects_explicit_overrides_and_auto_kebab_plugins_without_core_tools() {
        let plugins = project_plugins(&sample_payload());
        assert_eq!(plugins.len(), 2);

        let unity = resolve_plugin(&plugins, "unity").unwrap();
        assert_eq!(unity.id, "example.unity-dissector");
        assert_eq!(unity.slug, "unity");
        assert!(resolve_plugin(&plugins, "il2cpp").is_ok());
        assert!(resolve_plugin(&plugins, "example.unity-dissector").is_ok());
        assert_eq!(unity.methods.len(), 1);
        assert_eq!(unity.methods[0].name, "dump");
        assert!(unity.find_method("unity_il2cpp_dump").is_ok());
        assert!(unity.find_method("il2cpp-dump").is_ok());

        let auto = resolve_plugin(&plugins, "auto-analyzer").unwrap();
        assert_eq!(auto.slug, "auto-analyzer");
        assert!(resolve_plugin(&plugins, "auto").is_ok());
        assert_eq!(auto.methods[0].name, "auto-scan-strings");
        assert!(auto.methods[0].is_write);
        assert!(auto.methods[0].find_param_by_flag("min-length").is_some());
        assert!(
            auto.methods[0]
                .find_param_by_flag("case-sensitive")
                .is_some()
        );
    }

    #[test]
    fn parses_typed_flags_hex_booleans_repeatable_arrays_and_args_escape_hatch() {
        let plugins = project_plugins(&sample_payload());
        let unity = resolve_plugin(&plugins, "unity").unwrap();
        let dump = unity.find_method("dump").unwrap();

        let raw: Vec<String> = vec![
            "--va",
            "0x140001000",
            "--limit",
            "50",
            "--recursive",
            "--tag",
            "a",
            "--tag",
            "b",
            "--format",
            "cs",
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect();
        let parsed = parse_and_validate_method_args(unity, dump, &raw).unwrap();
        assert_eq!(parsed["va"], json!(0x140001000u64));
        assert_eq!(parsed["limit"], json!(50));
        assert_eq!(parsed["recursive"], json!(true));
        assert_eq!(parsed["tag"], json!(["a", "b"]));
        assert_eq!(parsed["format"], json!("cs"));

        // Positional arg + `--args` base + `--no-recursive` override.
        let raw2: Vec<String> = vec![
            "0x1000",
            "--args",
            r#"{"limit": 25, "recursive": true}"#,
            "--no-recursive",
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect();
        let parsed2 = parse_and_validate_method_args(unity, dump, &raw2).unwrap();
        assert_eq!(parsed2["va"], json!(0x1000u64));
        assert_eq!(parsed2["limit"], json!(25));
        assert_eq!(parsed2["recursive"], json!(false));

        // Validation catches missing required, enum mismatch, and out-of-range integer.
        assert!(parse_and_validate_method_args(unity, dump, &[]).is_err());
        let bad_enum = vec![
            "--va".into(),
            "0x1000".into(),
            "--format".into(),
            "xml".into(),
        ];
        assert!(parse_and_validate_method_args(unity, dump, &bad_enum).is_err());
        let bad_range = vec![
            "--va".into(),
            "0x1000".into(),
            "--limit".into(),
            "9999".into(),
        ];
        assert!(parse_and_validate_method_args(unity, dump, &bad_range).is_err());
    }

    #[test]
    fn renders_method_help_with_types_defaults_required_and_examples() {
        let plugins = project_plugins(&sample_payload());
        let unity = resolve_plugin(&plugins, "unity").unwrap();
        let dump = unity.find_method("dump").unwrap();
        let help = format_method_help(unity, dump);
        assert!(help.contains("--va <INT>"));
        assert!(help.contains("required"));
        assert!(help.contains("default: 50"));
        assert!(help.contains("repeatable"));
        assert!(help.contains("possible values: json, cs"));
        assert!(help.contains("--args <JSON>"));
        assert!(help.contains("gdk p unity dump 0x140001000 --limit 20 --json"));
    }

    #[test]
    fn disambiguates_colliding_flags_slugs_methods_and_dotted_schemas() {
        let payload = ToolsListPayload {
            session_id: "sess-collide".to_string(),
            plugins: vec![
                SessionPluginDescriptor {
                    id: "alpha.dup".to_string(),
                    name: "Alpha Dup".to_string(),
                    version: Some("1.0.0".to_string()),
                    description: "First".to_string(),
                    category: None,
                    cli: None,
                },
                SessionPluginDescriptor {
                    id: "beta.dup".to_string(),
                    name: "Beta Dup".to_string(),
                    version: Some("1.0.0".to_string()),
                    description: "Second".to_string(),
                    category: None,
                    cli: None,
                },
                SessionPluginDescriptor {
                    id: "other.alpha-dup".to_string(),
                    name: "Third Collider".to_string(),
                    version: Some("1.0.0".to_string()),
                    description: "Collides with alpha-dup".to_string(),
                    category: None,
                    cli: None,
                },
            ],
            tools: vec![
                ToolDescriptorPayload {
                    name: "find_class".to_string(),
                    description: "Has colliding camelCase and snake_case properties".to_string(),
                    category: "plugins".to_string(),
                    source: "alpha.dup".to_string(),
                    is_write: false,
                    input_schema: json!({
                        "type": "object",
                        "properties": {
                            "className": { "type": "string" },
                            "class_name": { "type": "string" },
                            "no_cache": { "type": "boolean" },
                            "cache": { "type": "boolean" },
                            "opt_bool": { "type": ["boolean", "null"] },
                            "opt_tags": { "type": ["array", "null"], "items": { "type": "string" } },
                            "args": { "type": "array", "items": { "type": "string" } },
                            "offset": { "type": "integer" }
                        },
                        "additionalProperties": false
                    }),
                    cli: None,
                },
                ToolDescriptorPayload {
                    name: "beta_ping".to_string(),
                    description: "Beta ping".to_string(),
                    category: "plugins".to_string(),
                    source: "beta.dup".to_string(),
                    is_write: false,
                    input_schema: json!({"type": "object", "properties": {}}),
                    cli: None,
                },
                ToolDescriptorPayload {
                    name: "third_ping".to_string(),
                    description: "Third ping".to_string(),
                    category: "plugins".to_string(),
                    source: "other.alpha-dup".to_string(),
                    is_write: false,
                    input_schema: json!({"type": "object", "properties": {}}),
                    cli: None,
                },
            ],
        };

        let plugins = project_plugins(&payload);
        assert_eq!(plugins.len(), 3);
        let slugs: std::collections::HashSet<&str> =
            plugins.iter().map(|p| p.slug.as_str()).collect();
        assert_eq!(
            slugs.len(),
            3,
            "all projected slugs must be unique: {slugs:?}"
        );

        let alpha = resolve_plugin(&plugins, "alpha.dup").unwrap();
        let find_class = alpha.find_method("find-class").unwrap();

        // Flag names must be deduplicated (`--class-name` and `--class_name`, never two `--class-name`).
        let help = format_method_help(alpha, find_class);
        assert_eq!(
            help.matches("--class-name ").count(),
            1,
            "duplicate flag in help:\n{help}"
        );
        assert!(
            help.contains("--class_name "),
            "expected raw sibling flag in help:\n{help}"
        );
        assert_eq!(
            help.matches("--args ").count(),
            1,
            "duplicate --args in help:\n{help}"
        );

        // `--no-cache` binds to the real `no_cache` boolean instead of negating `cache`.
        let parsed = parse_and_validate_method_args(
            alpha,
            find_class,
            &[
                "--no-cache".into(),
                "--opt-bool=null".into(),
                "--opt-tags".into(),
                "null".into(),
                "--args".into(),
                "first-arg".into(),
                "--args".into(),
                "second-arg".into(),
                "--offset".into(),
                "-0x8000000000000000".into(),
            ],
        )
        .unwrap();
        assert_eq!(parsed["no_cache"], json!(true));
        assert!(parsed.get("cache").is_none());
        assert_eq!(parsed["opt_bool"], Value::Null);
        assert_eq!(parsed["opt_tags"], Value::Null);
        assert_eq!(parsed["args"], json!(["first-arg", "second-arg"]));
        assert_eq!(parsed["offset"], json!(i64::MIN));

        // Dotted plugin IDs resolve dynamically in `gdk schema p.<dotted-id>.<method>`.
        let (key, schema, input) =
            resolve_dynamic_plugin_schema_from_plugins(&plugins, "alpha.dup.find-class")
                .expect("dotted plugin ID schema must resolve");
        assert!(key.ends_with(".find-class"));
        assert_eq!(schema["x-gdk-plugin"]["id"], "alpha.dup");
        assert!(input.is_some());

        let (plugin_only_key, _, plugin_only_input) =
            resolve_dynamic_plugin_schema_from_plugins(&plugins, "alpha.dup")
                .expect("dotted plugin-only schema must resolve");
        assert!(plugin_only_key.starts_with("p."));
        assert!(plugin_only_input.is_none());
    }

    #[test]
    fn hoist_global_flags_preserves_args_payload_and_rejects_flag_as_value() {
        let mut global = GlobalArgs {
            json: false,
            quiet: false,
            non_interactive: false,
            color: ColorWhen::Auto,
            data_dir: None,
            engine_version: None,
            engine_path: None,
            origin: None,
            session: None,
        };
        let mut args: Vec<String> = vec![
            "unity", "dump", "--args", "--json", "--json", "--", "--quiet",
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect();
        hoist_global_flags(&mut global, &mut args).unwrap();
        assert!(global.json);
        assert!(!global.quiet);
        assert_eq!(
            args,
            vec!["unity", "dump", "--args", "--json", "--", "--quiet"]
        );

        // `--session --json` must fail instead of setting session = "--json".
        let mut bad_args = vec![
            "unity".to_string(),
            "dump".to_string(),
            "--session".to_string(),
            "--json".to_string(),
        ];
        assert!(hoist_global_flags(&mut global, &mut bad_args).is_err());
    }

    #[test]
    fn fuzz_plugin_projection_args_help_and_hoist_never_panic() {
        struct Rng(u64);
        impl Rng {
            fn next(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                self.0 = x;
                x
            }
            fn range(&mut self, max: usize) -> usize {
                if max == 0 {
                    0
                } else {
                    (self.next() as usize) % max
                }
            }
            fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
                &items[self.range(items.len())]
            }
            fn fuzz_token(&mut self, max_parts: usize) -> String {
                const PARTS: &[&str] = &[
                    "",
                    "a",
                    "Z",
                    "0",
                    "9",
                    "_",
                    "-",
                    "--",
                    ".",
                    ":",
                    "/",
                    "=",
                    " ",
                    "\t",
                    "\n",
                    "no-",
                    "args",
                    "json",
                    "quiet",
                    "-q",
                    "help",
                    "-h",
                    "0x",
                    "-0x8000000000000000",
                    "0xffffffffffffffff",
                    "true",
                    "false",
                    "null",
                    "NaN",
                    "inf",
                    "-0.0",
                    "{}",
                    "[]",
                    "[1,2]",
                    r#"{"va":1}"#,
                    "é",
                    "🚀",
                    "\0",
                    "className",
                    "class_name",
                ];
                let n = self.range(max_parts + 1);
                let mut s = String::new();
                for _ in 0..n {
                    s.push_str(self.pick(PARTS));
                }
                s
            }
        }

        // Deeply nested anyOf/oneOf schema (128 levels deep) must not stack overflow.
        let mut deep_schema = json!({"type": "integer"});
        for _ in 0..128 {
            deep_schema = json!({"anyOf": [deep_schema, {"type": "null"}]});
        }
        let deep_payload = ToolsListPayload {
            session_id: "sess-deep".to_string(),
            plugins: vec![SessionPluginDescriptor {
                id: "---".to_string(),
                name: String::new(),
                version: None,
                description: String::new(),
                category: None,
                cli: None,
            }],
            tools: vec![ToolDescriptorPayload {
                name: "___".to_string(),
                description: String::new(),
                category: "plugins".to_string(),
                source: "---".to_string(),
                is_write: false,
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "deep": deep_schema,
                        "___": { "type": "number", "minimum": -0.0, "maximum": 0.0 },
                        "spaced": { "type": "string", "enum": ["hello world", ""] }
                    },
                    "required": ["spaced", "ghost_missing_prop"]
                }),
                cli: None,
            }],
        };
        let deep_plugins = project_plugins(&deep_payload);
        assert_eq!(deep_plugins.len(), 1);
        assert!(!deep_plugins[0].slug.is_empty());
        assert!(!deep_plugins[0].methods[0].name.is_empty());
        let deep_help = format_method_help(&deep_plugins[0], &deep_plugins[0].methods[0]);
        assert!(
            !deep_help.contains("-0"),
            "normalized -0.0 in help:\n{deep_help}"
        );

        let base_plugins = project_plugins(&sample_payload());
        let unity = resolve_plugin(&base_plugins, "unity").unwrap();
        let dump = unity.find_method("dump").unwrap();

        // 3,000 randomized fuzz rounds across to_kebab_case, hoist_global_flags, arg parser,
        // plugin/method resolution, and dynamic schema resolution.
        let mut rng = Rng(0x776f_cafe_1337_beef);
        for _ in 0..3_000 {
            let s = rng.fuzz_token(6);
            let _ = to_kebab_case(&s);
            let _ = resolve_plugin(&base_plugins, &s);
            let _ = unity.find_method(&s);
            let _ = resolve_dynamic_plugin_schema_from_plugins(&base_plugins, &s);

            let argc = rng.range(8);
            let mut argv: Vec<String> = (0..argc).map(|_| rng.fuzz_token(4)).collect();
            let mut g = GlobalArgs {
                json: false,
                quiet: false,
                non_interactive: false,
                color: ColorWhen::Auto,
                data_dir: None,
                engine_version: None,
                engine_path: None,
                origin: None,
                session: None,
            };
            let _ = hoist_global_flags(&mut g, &mut argv);
            let _ = parse_and_validate_method_args(unity, dump, &argv);
        }
    }
}
