//! Schema-driven CLI flag parsing, type coercion, positional argument binding,
//! and JSON Schema validation for `gdk p <plugin> <method>`.

use std::collections::HashMap;

use serde_json::{Map, Number, Value};

use super::help::{format_compact_value, format_number_f64};
use super::projection::{
    JsonType, ProjectedMethod, ProjectedParam, ProjectedPlugin, to_kebab_case,
};
use crate::output::CliError;

struct ParsedInputs {
    base_args: Map<String, Value>,
    flag_overrides: Map<String, Value>,
    array_accum: HashMap<String, Vec<Value>>,
    positionals: Vec<String>,
}

/// Parses typed CLI flags, positional arguments, repeatable array flags, and `--args '{...}'`
/// into a validated JSON object conforming to `method.input_schema`.
///
/// # Errors
/// Returns [`CliError`] with `InvalidUsage` if any flag is unknown, malformed, missing when
/// required, or violates the tool's JSON Schema constraints.
pub(crate) fn parse_and_validate_method_args(
    plugin: &ProjectedPlugin,
    method: &ProjectedMethod,
    raw_args: &[String],
) -> Result<Map<String, Value>, CliError> {
    let help_hint = format!(
        "Run `gdk p {} {} --help` to inspect valid flags.",
        plugin.slug, method.name
    );

    let mut inputs = tokenize_method_args(plugin, method, raw_args, &help_hint)?;
    bind_positional_args(plugin, method, &mut inputs, &help_hint)?;

    let mut final_args = inputs.base_args;
    for (k, v) in inputs.flag_overrides {
        final_args.insert(k, v);
    }
    for (k, items) in inputs.array_accum {
        final_args.insert(k, Value::Array(items));
    }

    validate_args_against_schema(plugin, method, &final_args)?;
    Ok(final_args)
}

fn tokenize_method_args(
    plugin: &ProjectedPlugin,
    method: &ProjectedMethod,
    raw_args: &[String],
    help_hint: &str,
) -> Result<ParsedInputs, CliError> {
    let mut inputs = ParsedInputs {
        base_args: Map::new(),
        flag_overrides: Map::new(),
        array_accum: HashMap::new(),
        positionals: Vec::new(),
    };

    let mut idx = 0usize;
    let mut after_double_dash = false;
    while idx < raw_args.len() {
        let token = &raw_args[idx];
        if after_double_dash {
            inputs.positionals.push(token.clone());
            idx += 1;
            continue;
        }
        if token == "--" {
            after_double_dash = true;
            idx += 1;
            continue;
        }
        if token == "--args" {
            let raw_json = raw_args.get(idx + 1).ok_or_else(|| {
                CliError::invalid_usage("`--args` requires a JSON object argument")
                    .with_remediation(help_hint.to_string())
            })?;
            if let Some(param) = method.find_param_by_key("args")
                && !raw_json.trim().starts_with('{')
            {
                idx = parse_long_flag(
                    plugin,
                    method,
                    raw_args,
                    idx,
                    "args",
                    &mut inputs,
                    help_hint,
                )?;
                let _ = param;
                continue;
            }
            merge_raw_json_args(&mut inputs.base_args, raw_json)?;
            idx += 2;
            continue;
        }
        if let Some(raw_json) = token.strip_prefix("--args=") {
            if method.find_param_by_key("args").is_some() && !raw_json.trim().starts_with('{') {
                idx = parse_long_flag(
                    plugin,
                    method,
                    raw_args,
                    idx,
                    token.trim_start_matches("--"),
                    &mut inputs,
                    help_hint,
                )?;
                continue;
            }
            merge_raw_json_args(&mut inputs.base_args, raw_json)?;
            idx += 1;
            continue;
        }
        if let Some(flag_body) = token.strip_prefix("--") {
            idx = parse_long_flag(
                plugin,
                method,
                raw_args,
                idx,
                flag_body,
                &mut inputs,
                help_hint,
            )?;
            continue;
        }
        if token.starts_with('-') && token.len() > 1 {
            // Allow negative numeric positional arguments (e.g. `-5`) when positionals exist.
            let looks_numeric = token[1..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit());
            if !looks_numeric {
                return Err(CliError::invalid_usage(format!(
                    "unknown short option '{token}' for `gdk p {} {}`",
                    plugin.slug, method.name
                ))
                .with_remediation(help_hint.to_string()));
            }
        }

        inputs.positionals.push(token.clone());
        idx += 1;
    }

    Ok(inputs)
}

fn parse_long_flag(
    plugin: &ProjectedPlugin,
    method: &ProjectedMethod,
    raw_args: &[String],
    idx: usize,
    flag_body: &str,
    inputs: &mut ParsedInputs,
    help_hint: &str,
) -> Result<usize, CliError> {
    let (flag_name, inline_val) = match flag_body.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (flag_body, None),
    };

    // Match exact/schema parameter first so a real `--no-*` boolean flag is never shadowed
    // by `--no-<bool-flag>` negation syntax.
    let param = match method.find_param_by_flag(flag_name) {
        Some(p) => p,
        None => {
            if inline_val.is_none()
                && let Some(stripped) = flag_name.strip_prefix("no-")
                && let Some(neg_param) = method.find_param_by_flag(stripped)
                && neg_param.is_boolean_flag()
            {
                inputs
                    .flag_overrides
                    .insert(neg_param.raw_key.clone(), Value::Bool(false));
                return Ok(idx + 1);
            }
            let extra_note = if method.additional_properties {
                " (use `--args '{...}'` for untyped extra fields)"
            } else {
                ""
            };
            return Err(CliError::invalid_usage(format!(
                "unknown flag `--{flag_name}` for `gdk p {} {}`{extra_note}",
                plugin.slug, method.name
            ))
            .with_remediation(help_hint.to_string()));
        }
    };

    if param.is_boolean_flag() {
        let parsed_val = match inline_val {
            Some(v)
                if param.types.contains(&JsonType::Null)
                    && v.trim().eq_ignore_ascii_case("null") =>
            {
                Value::Null
            }
            Some(v) => Value::Bool(parse_bool_str(v, &param.flag_name)?),
            None => Value::Bool(true),
        };
        inputs
            .flag_overrides
            .insert(param.raw_key.clone(), parsed_val);
        return Ok(idx + 1);
    }

    let (raw_val, next_idx) = if let Some(v) = inline_val {
        (v.to_string(), idx + 1)
    } else {
        let Some(next) = raw_args.get(idx + 1) else {
            return Err(CliError::invalid_usage(format!(
                "flag `--{}` requires a value",
                param.flag_name
            ))
            .with_remediation(help_hint.to_string()));
        };
        (next.clone(), idx + 2)
    };

    if param.is_array() {
        if param.types.contains(&JsonType::Null) && raw_val.trim().eq_ignore_ascii_case("null") {
            inputs.array_accum.remove(&param.raw_key);
            inputs
                .flag_overrides
                .insert(param.raw_key.clone(), Value::Null);
        } else {
            let items = coerce_array_flag_value(param, &raw_val)?;
            inputs.flag_overrides.remove(&param.raw_key);
            inputs
                .array_accum
                .entry(param.raw_key.clone())
                .or_default()
                .extend(items);
        }
    } else {
        let coerced = coerce_scalar_value(&raw_val, &param.types, &param.flag_name)?;
        inputs.flag_overrides.insert(param.raw_key.clone(), coerced);
    }
    Ok(next_idx)
}

fn bind_positional_args(
    plugin: &ProjectedPlugin,
    method: &ProjectedMethod,
    inputs: &mut ParsedInputs,
    help_hint: &str,
) -> Result<(), CliError> {
    if inputs.positionals.is_empty() {
        return Ok(());
    }
    if method.positional.is_empty() {
        return Err(CliError::invalid_usage(format!(
            "unexpected positional argument '{}' for `gdk p {} {}` (pass named `--<flag> <value>` options)",
            inputs.positionals[0], plugin.slug, method.name
        ))
        .with_remediation(help_hint.to_string()));
    }
    if inputs.positionals.len() > method.positional.len() {
        return Err(CliError::invalid_usage(format!(
            "too many positional arguments for `gdk p {} {}` (expected at most {}, got {})",
            plugin.slug,
            method.name,
            method.positional.len(),
            inputs.positionals.len()
        ))
        .with_remediation(help_hint.to_string()));
    }

    for (pos_idx, raw_val) in inputs.positionals.drain(..).enumerate() {
        let key = &method.positional[pos_idx];
        if inputs.flag_overrides.contains_key(key) || inputs.array_accum.contains_key(key) {
            return Err(CliError::invalid_usage(format!(
                "argument '--{}' was provided both positionally and as a flag",
                to_kebab_case(key)
            ))
            .with_remediation(help_hint.to_string()));
        }
        if let Some(param) = method.find_param_by_key(key) {
            if param.is_array() {
                let items = coerce_array_flag_value(param, &raw_val)?;
                inputs
                    .array_accum
                    .entry(param.raw_key.clone())
                    .or_default()
                    .extend(items);
            } else {
                let coerced = coerce_scalar_value(&raw_val, &param.types, &param.flag_name)?;
                inputs.flag_overrides.insert(param.raw_key.clone(), coerced);
            }
        } else {
            inputs
                .flag_overrides
                .insert(key.clone(), coerce_untyped_value(&raw_val));
        }
    }
    Ok(())
}

fn merge_raw_json_args(target: &mut Map<String, Value>, raw: &str) -> Result<(), CliError> {
    let parsed: Value = serde_json::from_str(raw)
        .map_err(|e| CliError::invalid_usage(format!("invalid JSON in `--args`: {e}")))?;
    let Some(obj) = parsed.as_object() else {
        return Err(CliError::invalid_usage("`--args` must be a JSON object"));
    };
    for (k, v) in obj {
        target.insert(k.clone(), v.clone());
    }
    Ok(())
}

fn parse_bool_str(raw: &str, flag_name: &str) -> Result<bool, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(CliError::invalid_usage(format!(
            "invalid boolean value '{other}' for `--{flag_name}` (expected true or false)"
        ))),
    }
}

fn parse_integer_literal(raw: &str) -> Option<Number> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .or_else(|| trimmed.strip_prefix("+0x"))
        .or_else(|| trimmed.strip_prefix("+0X"))
    {
        return u64::from_str_radix(hex, 16).ok().map(Number::from);
    }
    if let Some(neg_hex) = trimmed
        .strip_prefix("-0x")
        .or_else(|| trimmed.strip_prefix("-0X"))
    {
        let mag = u64::from_str_radix(neg_hex, 16).ok()?;
        if mag == (i64::MAX as u64) + 1 {
            return Some(Number::from(i64::MIN));
        }
        return i64::try_from(mag)
            .ok()
            .and_then(i64::checked_neg)
            .map(Number::from);
    }
    if let Ok(n) = trimmed.parse::<i64>() {
        return Some(Number::from(n));
    }
    trimmed.parse::<u64>().ok().map(Number::from)
}

fn parse_number_literal(raw: &str) -> Option<Number> {
    if let Some(int_num) = parse_integer_literal(raw) {
        return Some(int_num);
    }
    let f = raw.trim().parse::<f64>().ok()?;
    Number::from_f64(f)
}

fn coerce_array_flag_value(param: &ProjectedParam, raw: &str) -> Result<Vec<Value>, CliError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[')
        && trimmed.ends_with(']')
        && let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(trimmed)
    {
        return Ok(arr);
    }
    let item = coerce_scalar_value(raw, &param.item_types, &param.flag_name)?;
    Ok(vec![item])
}

fn coerce_scalar_value(
    raw: &str,
    allowed_types: &[JsonType],
    flag_name: &str,
) -> Result<Value, CliError> {
    let non_null: Vec<JsonType> = allowed_types
        .iter()
        .copied()
        .filter(|t| !matches!(t, JsonType::Null))
        .collect();

    if non_null.is_empty() {
        return Ok(coerce_untyped_value(raw));
    }
    if allowed_types.contains(&JsonType::Null) && raw.trim().eq_ignore_ascii_case("null") {
        return Ok(Value::Null);
    }
    if let [single] = non_null.as_slice() {
        return coerce_single_type(raw, *single, flag_name);
    }
    coerce_union_type(raw, &non_null, flag_name)
}

fn coerce_single_type(raw: &str, target: JsonType, flag_name: &str) -> Result<Value, CliError> {
    match target {
        JsonType::String => Ok(Value::String(raw.to_string())),
        JsonType::Integer => parse_integer_literal(raw)
            .map(Value::Number)
            .ok_or_else(|| {
                CliError::invalid_usage(format!(
                    "invalid integer value '{raw}' for `--{flag_name}` (accepts decimal or 0x... hex)"
                ))
            }),
        JsonType::Number => parse_number_literal(raw)
            .map(Value::Number)
            .ok_or_else(|| {
                CliError::invalid_usage(format!(
                    "invalid numeric value '{raw}' for `--{flag_name}`"
                ))
            }),
        JsonType::Boolean => parse_bool_str(raw, flag_name).map(Value::Bool),
        JsonType::Object => {
            let parsed: Value = serde_json::from_str(raw).map_err(|e| {
                CliError::invalid_usage(format!("invalid JSON object for `--{flag_name}`: {e}"))
            })?;
            if !parsed.is_object() {
                return Err(CliError::invalid_usage(format!(
                    "`--{flag_name}` must be a JSON object"
                )));
            }
            Ok(parsed)
        }
        JsonType::Array => {
            let parsed: Value = serde_json::from_str(raw).map_err(|e| {
                CliError::invalid_usage(format!("invalid JSON array for `--{flag_name}`: {e}"))
            })?;
            if !parsed.is_array() {
                return Err(CliError::invalid_usage(format!(
                    "`--{flag_name}` must be a JSON array"
                )));
            }
            Ok(parsed)
        }
        JsonType::Null => Ok(Value::Null),
    }
}

fn coerce_union_type(raw: &str, non_null: &[JsonType], flag_name: &str) -> Result<Value, CliError> {
    let trimmed = raw.trim();
    if non_null.contains(&JsonType::Object)
        && trimmed.starts_with('{')
        && let Ok(v @ Value::Object(_)) = serde_json::from_str::<Value>(trimmed)
    {
        return Ok(v);
    }
    if non_null.contains(&JsonType::Array)
        && trimmed.starts_with('[')
        && let Ok(v @ Value::Array(_)) = serde_json::from_str::<Value>(trimmed)
    {
        return Ok(v);
    }
    if non_null.contains(&JsonType::Boolean)
        && matches!(trimmed.to_ascii_lowercase().as_str(), "true" | "false")
    {
        return Ok(Value::Bool(trimmed.eq_ignore_ascii_case("true")));
    }
    // Preserve 0x... hex addresses as strings when string is allowed in a union.
    if non_null.contains(&JsonType::String)
        && (trimmed.starts_with("0x") || trimmed.starts_with("0X"))
    {
        return Ok(Value::String(raw.to_string()));
    }
    if non_null.contains(&JsonType::Integer)
        && let Some(n) = parse_integer_literal(raw)
    {
        return Ok(Value::Number(n));
    }
    if non_null.contains(&JsonType::Number)
        && let Some(n) = parse_number_literal(raw)
    {
        return Ok(Value::Number(n));
    }
    if non_null.contains(&JsonType::String) {
        return Ok(Value::String(raw.to_string()));
    }

    let expected: Vec<&str> = non_null.iter().map(|t| t.label()).collect();
    Err(CliError::invalid_usage(format!(
        "invalid value '{raw}' for `--{flag_name}` (expected {})",
        expected.join(" or ")
    )))
}

fn coerce_untyped_value(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
        return Value::String(raw.to_string());
    }
    if trimmed.eq_ignore_ascii_case("true") {
        return Value::Bool(true);
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return Value::Bool(false);
    }
    if ((trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']')))
        && let Ok(v) = serde_json::from_str::<Value>(trimmed)
    {
        return v;
    }
    if let Ok(n) = trimmed.parse::<i64>() {
        return Value::Number(Number::from(n));
    }
    if let Ok(n) = trimmed.parse::<u64>() {
        return Value::Number(Number::from(n));
    }
    Value::String(raw.to_string())
}

fn validate_args_against_schema(
    plugin: &ProjectedPlugin,
    method: &ProjectedMethod,
    args: &Map<String, Value>,
) -> Result<(), CliError> {
    let help_hint = format!(
        "Run `gdk p {} {} --help` to inspect required arguments and types.",
        plugin.slug, method.name
    );

    let missing: Vec<String> = method
        .params
        .iter()
        .filter(|p| p.required && !args.contains_key(&p.raw_key))
        .map(|p| format!("--{}", p.flag_name))
        .collect();
    if !missing.is_empty() {
        return Err(CliError::invalid_usage(format!(
            "missing required argument(s) for `gdk p {} {}`: {}",
            plugin.slug,
            method.name,
            missing.join(", ")
        ))
        .with_remediation(help_hint));
    }

    // Catch required keys that appear in `required` even if omitted from `properties`.
    if let Some(req_arr) = method
        .input_schema
        .get("required")
        .and_then(Value::as_array)
    {
        for req in req_arr.iter().filter_map(Value::as_str) {
            if !args.contains_key(req) {
                return Err(CliError::invalid_usage(format!(
                    "missing required argument '--{}' for `gdk p {} {}`",
                    to_kebab_case(req),
                    plugin.slug,
                    method.name
                ))
                .with_remediation(help_hint));
            }
        }
    }

    if !method.additional_properties {
        for key in args.keys() {
            if method.find_param_by_key(key).is_none() {
                return Err(CliError::invalid_usage(format!(
                    "unexpected argument '{key}' for `gdk p {} {}` (additionalProperties is false)",
                    plugin.slug, method.name
                ))
                .with_remediation(help_hint));
            }
        }
    }

    for (key, value) in args {
        if let Some(param) = method.find_param_by_key(key) {
            validate_param_value(param, value, &help_hint)?;
        }
    }
    Ok(())
}

fn validate_param_value(
    param: &ProjectedParam,
    value: &Value,
    help_hint: &str,
) -> Result<(), CliError> {
    if !param.types.is_empty() && !param.types.iter().any(|t| t.matches_value(value)) {
        let expected: Vec<&str> = param.types.iter().map(|t| t.label()).collect();
        return Err(CliError::invalid_usage(format!(
            "invalid type for `--{}`: expected {}, got {}",
            param.flag_name,
            expected.join(" or "),
            json_value_kind(value)
        ))
        .with_remediation(help_hint.to_string()));
    }

    if !param.enum_values.is_empty() && !param.enum_values.iter().any(|v| v == value) {
        let choices: Vec<String> = param.enum_values.iter().map(format_compact_value).collect();
        return Err(CliError::invalid_usage(format!(
            "invalid value {} for `--{}` (expected one of: {})",
            format_compact_value(value),
            param.flag_name,
            choices.join(", ")
        ))
        .with_remediation(help_hint.to_string()));
    }

    if let Some(num) = value.as_f64() {
        validate_numeric_bounds(param, num, value, help_hint)?;
    }
    if let Some(s) = value.as_str() {
        validate_string_bounds(param, s, help_hint)?;
    }
    if let Some(arr) = value.as_array() {
        validate_array_value(param, arr, help_hint)?;
    }
    Ok(())
}

fn validate_numeric_bounds(
    param: &ProjectedParam,
    num: f64,
    value: &Value,
    help_hint: &str,
) -> Result<(), CliError> {
    if let Some(min) = param.minimum
        && num < min
    {
        return Err(CliError::invalid_usage(format!(
            "`--{}` must be >= {} (got {value})",
            param.flag_name,
            format_number_f64(min)
        ))
        .with_remediation(help_hint.to_string()));
    }
    if let Some(max) = param.maximum
        && num > max
    {
        return Err(CliError::invalid_usage(format!(
            "`--{}` must be <= {} (got {value})",
            param.flag_name,
            format_number_f64(max)
        ))
        .with_remediation(help_hint.to_string()));
    }
    if let Some(emin) = param.exclusive_minimum
        && num <= emin
    {
        return Err(CliError::invalid_usage(format!(
            "`--{}` must be > {} (got {value})",
            param.flag_name,
            format_number_f64(emin)
        ))
        .with_remediation(help_hint.to_string()));
    }
    if let Some(emax) = param.exclusive_maximum
        && num >= emax
    {
        return Err(CliError::invalid_usage(format!(
            "`--{}` must be < {} (got {value})",
            param.flag_name,
            format_number_f64(emax)
        ))
        .with_remediation(help_hint.to_string()));
    }
    Ok(())
}

fn validate_string_bounds(
    param: &ProjectedParam,
    text: &str,
    help_hint: &str,
) -> Result<(), CliError> {
    let len = text.chars().count();
    if let Some(min) = param.min_length
        && len < min
    {
        return Err(CliError::invalid_usage(format!(
            "`--{}` length must be >= {min} (got {len})",
            param.flag_name
        ))
        .with_remediation(help_hint.to_string()));
    }
    if let Some(max) = param.max_length
        && len > max
    {
        return Err(CliError::invalid_usage(format!(
            "`--{}` length must be <= {max} (got {len})",
            param.flag_name
        ))
        .with_remediation(help_hint.to_string()));
    }
    Ok(())
}

fn validate_array_value(
    param: &ProjectedParam,
    arr: &[Value],
    help_hint: &str,
) -> Result<(), CliError> {
    if let Some(min) = param.min_items
        && arr.len() < min
    {
        return Err(CliError::invalid_usage(format!(
            "`--{}` requires at least {min} item(s) (got {})",
            param.flag_name,
            arr.len()
        ))
        .with_remediation(help_hint.to_string()));
    }
    if let Some(max) = param.max_items
        && arr.len() > max
    {
        return Err(CliError::invalid_usage(format!(
            "`--{}` accepts at most {max} item(s) (got {})",
            param.flag_name,
            arr.len()
        ))
        .with_remediation(help_hint.to_string()));
    }
    if !param.item_types.is_empty() {
        for (i, elem) in arr.iter().enumerate() {
            if !param.item_types.iter().any(|t| t.matches_value(elem)) {
                let expected: Vec<&str> = param.item_types.iter().map(|t| t.label()).collect();
                return Err(CliError::invalid_usage(format!(
                    "invalid item at `--{}[{i}]`: expected {}, got {}",
                    param.flag_name,
                    expected.join(" or "),
                    json_value_kind(elem)
                ))
                .with_remediation(help_hint.to_string()));
            }
        }
    }
    if let Some(item_enum) = param
        .item_schema
        .as_ref()
        .and_then(|s| s.get("enum"))
        .and_then(Value::as_array)
    {
        for (i, elem) in arr.iter().enumerate() {
            if !item_enum.iter().any(|allowed| allowed == elem) {
                let choices: Vec<String> = item_enum.iter().map(format_compact_value).collect();
                return Err(CliError::invalid_usage(format!(
                    "invalid value {} at `--{}[{i}]` (expected one of: {})",
                    format_compact_value(elem),
                    param.flag_name,
                    choices.join(", ")
                ))
                .with_remediation(help_hint.to_string()));
            }
        }
    }
    Ok(())
}

fn json_value_kind(val: &Value) -> &'static str {
    match val {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}
