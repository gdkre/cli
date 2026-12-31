//! Cargo-styled dynamic `--help` rendering and example synthesis for `gdk p`.

use std::fmt::Write as _;

use serde_json::Value;

use super::projection::{JsonType, ProjectedMethod, ProjectedParam, ProjectedPlugin};
use super::{fetch_session_plugins, try_fetch_projected_plugins};
use crate::RuntimeContext;
use crate::output::CliError;
use crate::schema::PluginCliListPayload;
use crate::style;

pub(super) fn render_root_help(ctx: &RuntimeContext) -> Result<(), CliError> {
    if ctx.output.json {
        let payload = match try_fetch_projected_plugins(ctx) {
            Some((session_id, plugins)) => PluginCliListPayload {
                session_id,
                plugins: plugins.iter().map(ProjectedPlugin::to_summary).collect(),
            },
            None => PluginCliListPayload {
                session_id: String::new(),
                plugins: Vec::new(),
            },
        };
        return ctx.output.emit_json("p", &payload);
    }

    let mut lines = vec![
        "Invoke active session plugin tools as typed CLI subcommands (alias: `gdk run`)."
            .to_string(),
        String::new(),
        format!(
            "{} gdk p [PLUGIN] [METHOD] [ARGS...] [--<flag> <value> ...]",
            style::paint(style::HEADER, "Usage:")
        ),
        String::new(),
        style::paint(style::HEADER, "Options:"),
        format!(
            "  {:<26} List active plugins and their CLI slugs in the current session",
            style::paint(style::LITERAL, "-l, --list")
        ),
        format!(
            "  {:<26} JSON object payload merged with typed CLI flags",
            style::paint(style::LITERAL, "--args <JSON>")
        ),
        format!(
            "  {:<26} Print help for `gdk p`, a plugin, or a method",
            style::paint(style::LITERAL, "-h, --help")
        ),
        String::new(),
        style::paint(style::HEADER, "Examples:"),
        "  gdk p --list --json".to_string(),
        "  gdk p <plugin> --help".to_string(),
        "  gdk p <plugin> <method> --help".to_string(),
        "  gdk p <plugin> <method> --va 0x140001000 --limit 50 --json".to_string(),
    ];

    if let Some((session_id, plugins)) = try_fetch_projected_plugins(ctx)
        && !plugins.is_empty()
    {
        lines.push(String::new());
        lines.push(style::paint(
            style::HEADER,
            format!("Active Plugins ({session_id}):"),
        ));
        for p in &plugins {
            let desc = if p.description.is_empty() {
                p.name.as_str()
            } else {
                p.description.as_str()
            };
            lines.push(format!(
                "  {} {desc}",
                style::paint(style::LITERAL, format!("{:<18}", p.slug)),
            ));
        }
    }

    ctx.output.emit_text(&lines.join("\n"))
}

pub(super) fn cmd_plugin_help(ctx: &RuntimeContext, plugin_sel: &str) -> Result<(), CliError> {
    let (_session_id, plugins) = fetch_session_plugins(ctx)?;
    let plugin = super::projection::resolve_plugin(&plugins, plugin_sel)?;

    if ctx.output.json {
        return ctx.output.emit_json("p", &plugin.to_summary());
    }

    let ver = plugin
        .version
        .as_deref()
        .map(|v| format!(" v{v}"))
        .unwrap_or_default();
    let mut lines = vec![format!(
        "{}{ver} ({})",
        style::paint(style::HEADER, &plugin.name),
        plugin.id
    )];
    if !plugin.description.is_empty() {
        lines.push(plugin.description.clone());
    }
    if !plugin.aliases.is_empty() {
        lines.push(format!("Aliases: {}", plugin.aliases.join(", ")));
    }
    lines.push(String::new());
    lines.push(format!(
        "{} gdk p {} <METHOD> [OPTIONS]",
        style::paint(style::HEADER, "Usage:"),
        plugin.slug
    ));
    lines.push(String::new());
    lines.push(style::paint(style::HEADER, "Methods:"));

    let width = plugin
        .methods
        .iter()
        .map(|m| m.name.len())
        .max()
        .unwrap_or(12)
        .clamp(12, 32);

    for m in &plugin.methods {
        let badge = if m.is_write {
            style::paint(style::ERROR, "[write]")
        } else {
            style::paint(style::VALID, "[read] ")
        };
        lines.push(format!(
            "  {} {} {}",
            style::paint(style::LITERAL, format!("{:<width$}", m.name)),
            badge,
            m.description
        ));
    }
    lines.push(String::new());
    lines.push(format!(
        "Run `gdk p {} <method> --help` for typed flags, defaults, and examples.",
        plugin.slug
    ));

    ctx.output.emit_text(&lines.join("\n"))
}

pub(super) fn cmd_method_help(
    ctx: &RuntimeContext,
    plugin_sel: &str,
    method_sel: &str,
) -> Result<(), CliError> {
    let (_session_id, plugins) = fetch_session_plugins(ctx)?;
    let plugin = super::projection::resolve_plugin(&plugins, plugin_sel)?;
    let method = plugin.find_method(method_sel)?;

    if ctx.output.json {
        return ctx.output.emit_json("p", &method.to_summary());
    }

    ctx.output.emit_text(&format_method_help(plugin, method))
}

/// Renders dynamically synthesized, Cargo-styled help for a plugin method from its JSON Schema.
#[must_use]
pub(crate) fn format_method_help(plugin: &ProjectedPlugin, method: &ProjectedMethod) -> String {
    let badge = if method.is_write {
        style::paint(style::ERROR, "[write]")
    } else {
        style::paint(style::VALID, "[read]")
    };

    let mut usage = format!("gdk p {} {}", plugin.slug, method.name);
    for pos_key in &method.positional {
        if let Some(p) = method.find_param_by_key(pos_key) {
            let label = p.flag_name.to_ascii_uppercase();
            if p.required {
                let _ = write!(usage, " <{label}>");
            } else {
                let _ = write!(usage, " [{label}]");
            }
        }
    }
    usage.push_str(" [OPTIONS]");

    let mut lines = vec![format!(
        "{} {} {}",
        style::paint(style::HEADER, format!("{} {}", plugin.slug, method.name)),
        badge,
        style::paint(
            style::MUTED,
            format!("(tool: {}:{})", plugin.id, method.tool_name)
        )
    )];
    if !method.description.is_empty() {
        lines.push(method.description.clone());
    }
    if !method.aliases.is_empty() {
        lines.push(format!("Aliases: {}", method.aliases.join(", ")));
    }
    lines.push(String::new());
    lines.push(format!("{} {usage}", style::paint(style::HEADER, "Usage:")));

    if !method.positional.is_empty() {
        lines.push(String::new());
        lines.push(style::paint(style::HEADER, "Arguments:"));
        for pos_key in &method.positional {
            if let Some(p) = method.find_param_by_key(pos_key) {
                let name = format!("<{}>", p.flag_name.to_ascii_uppercase());
                let meta = format_param_annotations(p);
                let desc = p.description.as_deref().unwrap_or("");
                lines.push(format!(
                    "  {} {desc}{meta}",
                    style::paint(style::LITERAL, format!("{name:<22}"))
                ));
            }
        }
    }

    lines.push(String::new());
    lines.push(style::paint(style::HEADER, "Options:"));
    for p in &method.params {
        let placeholder = p.value_placeholder();
        let flag_spec = if placeholder.is_empty() {
            format!("--{}", p.flag_name)
        } else {
            format!("--{} {placeholder}", p.flag_name)
        };
        let meta = format_param_annotations(p);
        let desc = p.description.as_deref().unwrap_or("");
        lines.push(format!(
            "  {} {desc}{meta}",
            style::paint(style::LITERAL, format!("{flag_spec:<28}"))
        ));
    }

    let has_args_param = method.params.iter().any(|p| p.flag_name == "args");
    for (flag, desc) in [
        (
            "--args <JSON>",
            "Raw JSON object merged as base tool arguments",
        ),
        ("--json", "Emit structured JSON output envelope"),
        (
            "--session <ID|NAME|desktop>",
            "Target a specific headless or Desktop session",
        ),
        ("-h, --help", "Print this help message"),
    ] {
        if has_args_param && flag.starts_with("--args") {
            continue;
        }
        lines.push(format!(
            "  {} {desc}",
            style::paint(style::LITERAL, format!("{flag:<28}"))
        ));
    }

    let examples = if method.examples.is_empty() {
        vec![synthesize_example(&plugin.slug, method)]
    } else {
        method.examples.clone()
    };
    if !examples.is_empty() {
        lines.push(String::new());
        lines.push(style::paint(style::HEADER, "Examples:"));
        for ex in examples {
            lines.push(format!("  {ex}"));
        }
    }

    lines.join("\n")
}

fn format_param_annotations(p: &ProjectedParam) -> String {
    let mut tags = Vec::new();
    if p.required {
        tags.push("required".to_string());
    }
    if p.is_array() {
        tags.push("repeatable".to_string());
    }
    if let Some(def) = &p.default {
        tags.push(format!("default: {}", format_compact_value(def)));
    }
    if !p.enum_values.is_empty() {
        let vals: Vec<String> = p.enum_values.iter().map(format_compact_value).collect();
        tags.push(format!("possible values: {}", vals.join(", ")));
    }
    if let Some(min) = p.minimum {
        tags.push(format!("min: {}", format_number_f64(min)));
    }
    if let Some(max) = p.maximum {
        tags.push(format!("max: {}", format_number_f64(max)));
    }
    if tags.is_empty() {
        return String::new();
    }
    let sep = if p.description.as_deref().is_some_and(|d| !d.is_empty()) {
        " "
    } else {
        ""
    };
    format!("{sep}[{}]", tags.join("; "))
}

pub(super) fn format_compact_value(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub(super) fn format_number_f64(n: f64) -> String {
    if n == 0.0 {
        return "0".to_string();
    }
    // Format exact integral JSON Schema bounds without trailing `.0` and without lossy casts.
    if n.is_finite() && n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{n:.0}")
    } else {
        n.to_string()
    }
}

pub(super) fn synthesize_example(plugin_slug: &str, method: &ProjectedMethod) -> String {
    let mut parts = vec![
        "gdk".to_string(),
        "p".to_string(),
        plugin_slug.to_string(),
        method.name.clone(),
    ];
    for p in method.params.iter().filter(|p| p.required) {
        let sample = quote_example_token(&sample_value_for_param(p));
        if p.positional_index.is_some() {
            parts.push(sample);
        } else if p.is_boolean_flag() {
            parts.push(format!("--{}", p.flag_name));
        } else {
            parts.push(format!("--{}", p.flag_name));
            parts.push(sample);
        }
    }
    parts.push("--json".to_string());
    parts.join(" ")
}

fn quote_example_token(token: &str) -> String {
    if token.is_empty() {
        return "\"\"".to_string();
    }
    if token.starts_with('\'') && token.ends_with('\'') {
        return token.to_string();
    }
    if token.chars().any(char::is_whitespace) {
        return format!("\"{}\"", token.replace('"', "\\\""));
    }
    token.to_string()
}

fn sample_value_for_param(p: &ProjectedParam) -> String {
    if let Some(first) = p.enum_values.first() {
        return format_compact_value(first);
    }
    if let Some(def) = &p.default {
        return format_compact_value(def);
    }
    if matches!(p.flag_name.as_str(), "va" | "address" | "addr" | "offset") {
        return "0x140001000".to_string();
    }
    if p.types.contains(&JsonType::Integer) {
        return "10".to_string();
    }
    if p.types.contains(&JsonType::Number) {
        return "1.0".to_string();
    }
    if p.types.contains(&JsonType::Object) {
        return "'{}'".to_string();
    }
    format!("<{}>", p.flag_name)
}
