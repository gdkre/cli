//! Projection of session plugin tools and optional manifest `cli` overrides into
//! typed CLI namespaces, kebab-case methods, and schema-derived parameter descriptors.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::Value;

use super::help::synthesize_example;
use crate::commands::{ArgDescriptor, CommandDescriptor, PluginCommandCatalogEntry};
use crate::output::CliError;
use crate::schema::{
    PluginCliMethodSummary, PluginCliSummary, SessionPluginDescriptor, ToolDescriptorPayload,
    ToolsListPayload,
};

const BUILTIN_TOOL_SOURCES: &[&str] = &["core", "swarm", "builtin", "system"];
const GENERIC_PLUGIN_CATEGORIES: &[&str] = &[
    "plugins", "plugin", "binary", "database", "swarm", "core", "general", "other",
];

/// Supported JSON Schema primitive types used for CLI flag coercion and validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum JsonType {
    String,
    Integer,
    Number,
    Boolean,
    Array,
    Object,
    Null,
}

impl JsonType {
    fn from_schema_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "string" => Some(Self::String),
            "integer" => Some(Self::Integer),
            "number" => Some(Self::Number),
            "boolean" => Some(Self::Boolean),
            "array" => Some(Self::Array),
            "object" => Some(Self::Object),
            "null" => Some(Self::Null),
            _ => None,
        }
    }

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::String => "STRING",
            Self::Integer => "INT",
            Self::Number => "NUM",
            Self::Boolean => "BOOL",
            Self::Array => "VALUE",
            Self::Object => "JSON",
            Self::Null => "NULL",
        }
    }

    pub(super) fn matches_value(self, value: &Value) -> bool {
        match self {
            Self::String => value.is_string(),
            Self::Integer => value.is_i64() || value.is_u64(),
            Self::Number => value.is_number(),
            Self::Boolean => value.is_boolean(),
            Self::Array => value.is_array(),
            Self::Object => value.is_object(),
            Self::Null => value.is_null(),
        }
    }
}

/// One schema-projected CLI parameter belonging to a plugin method.
#[derive(Clone, Debug)]
pub(crate) struct ProjectedParam {
    pub(super) raw_key: String,
    pub(super) flag_name: String,
    pub(super) types: Vec<JsonType>,
    pub(super) item_types: Vec<JsonType>,
    pub(super) item_schema: Option<Value>,
    pub(super) required: bool,
    pub(super) default: Option<Value>,
    pub(super) description: Option<String>,
    pub(super) enum_values: Vec<Value>,
    pub(super) minimum: Option<f64>,
    pub(super) maximum: Option<f64>,
    pub(super) exclusive_minimum: Option<f64>,
    pub(super) exclusive_maximum: Option<f64>,
    pub(super) min_length: Option<usize>,
    pub(super) max_length: Option<usize>,
    pub(super) min_items: Option<usize>,
    pub(super) max_items: Option<usize>,
    pub(super) positional_index: Option<usize>,
}

impl ProjectedParam {
    #[must_use]
    pub(super) fn is_boolean_flag(&self) -> bool {
        !self.types.is_empty()
            && self
                .types
                .iter()
                .all(|t| matches!(t, JsonType::Boolean | JsonType::Null))
            && self.types.contains(&JsonType::Boolean)
    }

    #[must_use]
    pub(super) fn is_array(&self) -> bool {
        self.types.contains(&JsonType::Array)
    }

    #[must_use]
    pub(super) fn value_placeholder(&self) -> String {
        if self.is_boolean_flag() {
            return String::new();
        }
        if self.is_array() {
            if let Some(first) = self
                .item_types
                .iter()
                .find(|t| !matches!(t, JsonType::Null))
            {
                return format!("<{}>", first.label());
            }
            return "<VALUE>".to_string();
        }
        let non_null: Vec<JsonType> = self
            .types
            .iter()
            .copied()
            .filter(|t| !matches!(t, JsonType::Null))
            .collect();
        match non_null.as_slice() {
            [] => "<VALUE>".to_string(),
            [only] => format!("<{}>", only.label()),
            many => {
                let joined: Vec<&str> = many.iter().map(|t| t.label()).collect();
                format!("<{}>", joined.join("|"))
            }
        }
    }
}

/// One projected CLI method mapped from a plugin's MCP tool definition.
#[derive(Clone, Debug)]
pub(crate) struct ProjectedMethod {
    pub(super) name: String,
    pub(super) aliases: Vec<String>,
    pub(super) tool_name: String,
    pub(super) description: String,
    pub(super) is_write: bool,
    pub(super) input_schema: Value,
    pub(super) params: Vec<ProjectedParam>,
    pub(super) positional: Vec<String>,
    pub(super) examples: Vec<String>,
    pub(super) additional_properties: bool,
}

impl ProjectedMethod {
    #[must_use]
    pub(super) fn to_summary(&self) -> PluginCliMethodSummary {
        PluginCliMethodSummary {
            name: self.name.clone(),
            tool_name: self.tool_name.clone(),
            aliases: self.aliases.clone(),
            description: self.description.clone(),
            is_write: self.is_write,
            positional: self.positional.clone(),
            examples: self.examples.clone(),
            input_schema: self.input_schema.clone(),
        }
    }

    fn matches_selector(&self, selector: &str) -> bool {
        self.name.eq_ignore_ascii_case(selector)
            || self.tool_name.eq_ignore_ascii_case(selector)
            || self
                .aliases
                .iter()
                .any(|a| a.eq_ignore_ascii_case(selector))
    }

    #[must_use]
    pub(super) fn find_param_by_flag(&self, flag: &str) -> Option<&ProjectedParam> {
        let norm = to_kebab_case(flag);
        self.params
            .iter()
            .find(|p| p.flag_name == flag || p.raw_key == flag)
            .or_else(|| {
                self.params.iter().find(|p| {
                    p.flag_name.eq_ignore_ascii_case(&norm) || p.raw_key.eq_ignore_ascii_case(flag)
                })
            })
    }

    #[must_use]
    pub(super) fn find_param_by_key(&self, key: &str) -> Option<&ProjectedParam> {
        self.params.iter().find(|p| p.raw_key == key)
    }

    #[must_use]
    pub(crate) fn to_command_descriptor(&self, plugin_slug: &str) -> CommandDescriptor {
        let args = self
            .positional
            .iter()
            .filter_map(|key| self.find_param_by_key(key))
            .map(|p| ArgDescriptor {
                name: p.flag_name.clone(),
                long: None,
                short: None,
                required: p.required,
                takes_value: true,
                env: None,
                global: false,
                description: p.description.clone(),
            })
            .collect();

        let mut flags: Vec<ArgDescriptor> = self
            .params
            .iter()
            .map(|p| ArgDescriptor {
                name: p.raw_key.clone(),
                long: Some(format!("--{}", p.flag_name)),
                short: None,
                required: p.required,
                takes_value: !p.is_boolean_flag(),
                env: None,
                global: false,
                description: p.description.clone(),
            })
            .collect();
        flags.push(ArgDescriptor {
            name: "args".to_string(),
            long: Some("--args".to_string()),
            short: None,
            required: false,
            takes_value: true,
            env: None,
            global: false,
            description: Some("JSON object payload merged with CLI flags".to_string()),
        });

        let examples = if self.examples.is_empty() {
            vec![synthesize_example(plugin_slug, self)]
        } else {
            self.examples.clone()
        };

        CommandDescriptor {
            id: format!("p.{plugin_slug}.{}", self.name),
            name: self.name.clone(),
            description: Some(self.description.clone()),
            schema_available: true,
            args,
            flags,
            examples,
            subcommands: Vec::new(),
        }
    }
}

/// One active plugin projected into a `gdk p <slug>` namespace.
#[derive(Clone, Debug)]
pub(crate) struct ProjectedPlugin {
    pub(super) id: String,
    pub(super) slug: String,
    pub(super) aliases: Vec<String>,
    pub(super) name: String,
    pub(super) version: Option<String>,
    pub(super) description: String,
    pub(super) methods: Vec<ProjectedMethod>,
}

impl ProjectedPlugin {
    #[must_use]
    pub(super) fn to_summary(&self) -> PluginCliSummary {
        PluginCliSummary {
            id: self.id.clone(),
            slug: self.slug.clone(),
            aliases: self.aliases.clone(),
            name: self.name.clone(),
            version: self.version.clone(),
            description: self.description.clone(),
            method_count: self.methods.len(),
            methods: self
                .methods
                .iter()
                .map(ProjectedMethod::to_summary)
                .collect(),
        }
    }

    /// Resolves a method by primary name, raw MCP tool name, or alias.
    ///
    /// # Errors
    /// Returns [`CliError`] with `InvalidUsage` if an alias is ambiguous, or `NotFound`
    /// if no method on this plugin matches `selector`.
    pub(super) fn find_method(&self, selector: &str) -> Result<&ProjectedMethod, CliError> {
        let trimmed = selector.trim();
        let exact: Vec<&ProjectedMethod> = self
            .methods
            .iter()
            .filter(|m| {
                m.name.eq_ignore_ascii_case(trimmed) || m.tool_name.eq_ignore_ascii_case(trimmed)
            })
            .collect();
        if exact.len() == 1 {
            return Ok(exact[0]);
        }

        let alias_matches: Vec<&ProjectedMethod> = self
            .methods
            .iter()
            .filter(|m| m.matches_selector(trimmed))
            .collect();
        match alias_matches.as_slice() {
            [only] => Ok(*only),
            [_, ..] => {
                let names: Vec<&str> = alias_matches.iter().map(|m| m.name.as_str()).collect();
                Err(CliError::invalid_usage(format!(
                    "ambiguous method '{trimmed}' on plugin '{}'; matches: {}",
                    self.slug,
                    names.join(", ")
                ))
                .with_remediation(format!("Run `gdk p {} --help` to list methods.", self.slug)))
            }
            [] => {
                let available: Vec<&str> = self.methods.iter().map(|m| m.name.as_str()).collect();
                let hint = if available.is_empty() {
                    format!("Plugin '{}' exposes no CLI methods.", self.slug)
                } else {
                    format!(
                        "Available methods: {}. Run `gdk p {} --help` for details.",
                        available.join(", "),
                        self.slug
                    )
                };
                Err(CliError::not_found(format!(
                    "method '{trimmed}' not found on plugin '{}' ({})",
                    self.slug, self.id
                ))
                .with_remediation(hint))
            }
        }
    }

    #[must_use]
    pub(crate) fn to_command_descriptor(&self) -> CommandDescriptor {
        CommandDescriptor {
            id: format!("p.{}", self.slug),
            name: self.slug.clone(),
            description: (!self.description.is_empty()).then(|| self.description.clone()),
            schema_available: true,
            args: Vec::new(),
            flags: Vec::new(),
            examples: vec![format!("gdk p {} --help", self.slug)],
            subcommands: self
                .methods
                .iter()
                .map(|m| m.to_command_descriptor(&self.slug))
                .collect(),
        }
    }

    #[must_use]
    pub(crate) fn to_catalog_entries(&self) -> Vec<PluginCommandCatalogEntry> {
        self.methods
            .iter()
            .map(|m| PluginCommandCatalogEntry {
                id: format!("p.{}.{}", self.slug, m.name),
                plugin_id: self.id.clone(),
                plugin_slug: self.slug.clone(),
                plugin_aliases: self.aliases.clone(),
                method: m.name.clone(),
                method_aliases: m.aliases.clone(),
                tool_name: m.tool_name.clone(),
                description: m.description.clone(),
                is_write: m.is_write,
                positional: m.positional.clone(),
                examples: if m.examples.is_empty() {
                    vec![synthesize_example(&self.slug, m)]
                } else {
                    m.examples.clone()
                },
                input_schema: m.input_schema.clone(),
            })
            .collect()
    }
}

struct RawPlugin {
    id: String,
    primary_slug: String,
    auto_slug: String,
    explicit_aliases: Vec<String>,
    derived_aliases: Vec<String>,
    name: String,
    version: Option<String>,
    description: String,
    tools: Vec<ToolDescriptorPayload>,
}

/// Converts `snake_case`, `camelCase`, `PascalCase`, or dotted identifiers to lowercase `kebab-case`.
#[must_use]
pub(crate) fn to_kebab_case(raw: &str) -> String {
    let chars: Vec<char> = raw.trim().chars().collect();
    let mut out = String::with_capacity(chars.len() + 4);
    let mut prev_was_dash = true;

    for (i, &ch) in chars.iter().enumerate() {
        if matches!(ch, '_' | '-' | '.' | '/' | ' ' | ':') {
            if !prev_was_dash {
                out.push('-');
                prev_was_dash = true;
            }
            continue;
        }
        if ch.is_ascii_uppercase() {
            let prev = i.checked_sub(1).map(|idx| chars[idx]);
            let next = chars.get(i + 1).copied();
            let boundary = match prev {
                Some(p) if p.is_ascii_lowercase() || p.is_ascii_digit() => true,
                Some(p) if p.is_ascii_uppercase() => next.is_some_and(|n| n.is_ascii_lowercase()),
                _ => false,
            };
            if boundary && !prev_was_dash {
                out.push('-');
            }
        }
        out.push(ch.to_ascii_lowercase());
        prev_was_dash = false;
    }

    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn is_builtin_source(source: &str) -> bool {
    let s = source.trim();
    s.is_empty()
        || BUILTIN_TOOL_SOURCES
            .iter()
            .any(|b| b.eq_ignore_ascii_case(s))
}

fn strip_plugin_namespace(plugin_id: &str) -> String {
    let stripped = plugin_id
        .split_once('.')
        .map(|(_, rest)| rest)
        .filter(|rest| !rest.trim().is_empty())
        .unwrap_or(plugin_id);
    to_kebab_case(stripped)
}

fn strip_common_plugin_suffix(slug: &str) -> Option<String> {
    for suffix in ["-dissector", "-plugin", "-analyzer", "-extension"] {
        if let Some(stem) = slug.strip_suffix(suffix)
            && !stem.is_empty()
        {
            return Some(stem.to_string());
        }
    }
    None
}

/// Projects raw session tools and optional plugin manifest metadata into first-class
/// CLI plugin namespaces and typed methods.
#[must_use]
pub(crate) fn project_plugins(payload: &ToolsListPayload) -> Vec<ProjectedPlugin> {
    let meta_by_id: HashMap<&str, &SessionPluginDescriptor> =
        payload.plugins.iter().map(|p| (p.id.as_str(), p)).collect();

    let mut grouped: BTreeMap<String, Vec<&ToolDescriptorPayload>> = BTreeMap::new();
    for tool in &payload.tools {
        if !is_builtin_source(&tool.source) {
            grouped.entry(tool.source.clone()).or_default().push(tool);
        }
    }

    let mut raws: Vec<RawPlugin> = grouped
        .into_iter()
        .filter_map(|(plugin_id, tools)| {
            let meta = meta_by_id.get(plugin_id.as_str()).copied();
            collect_raw_plugin(plugin_id, tools, meta)
        })
        .collect();

    disambiguate_primary_slugs(&mut raws);

    let taken_primary: HashSet<String> = raws.iter().map(|r| r.primary_slug.clone()).collect();
    let derived_alias_counts = count_derived_aliases(&raws);

    let mut projected: Vec<ProjectedPlugin> = raws
        .into_iter()
        .map(|r| finalize_projected_plugin(r, &taken_primary, &derived_alias_counts))
        .collect();
    projected.sort_by(|a, b| a.slug.cmp(&b.slug).then(a.id.cmp(&b.id)));
    projected
}

fn collect_raw_plugin(
    plugin_id: String,
    tools: Vec<&ToolDescriptorPayload>,
    meta: Option<&SessionPluginDescriptor>,
) -> Option<RawPlugin> {
    let visible_tools: Vec<ToolDescriptorPayload> = tools
        .into_iter()
        .filter(|t| !t.cli.as_ref().is_some_and(|c| c.hidden))
        .cloned()
        .collect();
    if visible_tools.is_empty() {
        return None;
    }

    let auto_slug = strip_plugin_namespace(&plugin_id);
    let explicit_slug = meta
        .and_then(|m| m.cli.as_ref())
        .and_then(|c| c.slug.as_deref())
        .map(to_kebab_case)
        .filter(|s| !s.is_empty());
    let primary_slug = explicit_slug.unwrap_or_else(|| auto_slug.clone());

    let explicit_aliases = meta
        .and_then(|m| m.cli.as_ref())
        .map(|cli| {
            cli.aliases
                .iter()
                .map(|a| to_kebab_case(a))
                .filter(|norm| !norm.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut derived_aliases = Vec::new();
    if auto_slug != primary_slug && !auto_slug.is_empty() {
        derived_aliases.push(auto_slug.clone());
    }
    if let Some(stem) = strip_common_plugin_suffix(&auto_slug)
        && stem != primary_slug
    {
        derived_aliases.push(stem);
    }
    let category = meta
        .and_then(|m| m.category.as_deref())
        .or_else(|| visible_tools.first().map(|t| t.category.as_str()))
        .map(to_kebab_case)
        .filter(|c| {
            !c.is_empty()
                && !GENERIC_PLUGIN_CATEGORIES
                    .iter()
                    .any(|g| g.eq_ignore_ascii_case(c))
        });
    if let Some(cat) = category
        && cat != primary_slug
    {
        derived_aliases.push(cat);
    }

    let name = meta
        .map(|m| m.name.clone())
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| plugin_id.clone());
    let version = meta.and_then(|m| m.version.clone());
    let description = meta
        .and_then(|m| m.cli.as_ref())
        .and_then(|c| c.description.clone())
        .filter(|d| !d.trim().is_empty())
        .or_else(|| {
            meta.map(|m| m.description.clone())
                .filter(|d| !d.trim().is_empty())
        })
        .unwrap_or_default();

    Some(RawPlugin {
        id: plugin_id,
        primary_slug,
        auto_slug,
        explicit_aliases,
        derived_aliases,
        name,
        version,
        description,
        tools: visible_tools,
    })
}

fn disambiguate_primary_slugs(raws: &mut [RawPlugin]) {
    for r in raws.iter_mut() {
        if r.primary_slug.is_empty() {
            let fallback = to_kebab_case(&r.id);
            r.primary_slug = if fallback.is_empty() {
                r.id.trim().to_string()
            } else {
                fallback
            };
        }
    }

    let mut slug_counts: HashMap<String, usize> = HashMap::new();
    for r in raws.iter() {
        *slug_counts
            .entry(r.primary_slug.to_ascii_lowercase())
            .or_insert(0) += 1;
    }
    for r in raws.iter_mut() {
        if slug_counts
            .get(&r.primary_slug.to_ascii_lowercase())
            .copied()
            .unwrap_or(0)
            > 1
        {
            let kebab_id = to_kebab_case(&r.id);
            r.primary_slug = if kebab_id.is_empty() {
                r.id.trim().to_string()
            } else {
                kebab_id
            };
        }
    }

    // Second pass: if a disambiguated kebab ID still collides with another plugin's slug,
    // fall back to the exact plugin ID so every plugin remains uniquely addressable.
    let mut second_counts: HashMap<String, usize> = HashMap::new();
    for r in raws.iter() {
        *second_counts
            .entry(r.primary_slug.to_ascii_lowercase())
            .or_insert(0) += 1;
    }
    for r in raws.iter_mut() {
        if second_counts
            .get(&r.primary_slug.to_ascii_lowercase())
            .copied()
            .unwrap_or(0)
            > 1
        {
            r.primary_slug = r.id.trim().to_string();
        }
    }
}

fn count_derived_aliases(raws: &[RawPlugin]) -> HashMap<String, usize> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for r in raws {
        let mut unique_for_plugin = HashSet::new();
        for alias in &r.derived_aliases {
            if unique_for_plugin.insert(alias.clone()) {
                *counts.entry(alias.clone()).or_insert(0) += 1;
            }
        }
    }
    counts
}

fn finalize_projected_plugin(
    raw: RawPlugin,
    taken_primary: &HashSet<String>,
    derived_alias_counts: &HashMap<String, usize>,
) -> ProjectedPlugin {
    let mut aliases = Vec::new();
    let mut seen = HashSet::new();
    seen.insert(raw.primary_slug.to_ascii_lowercase());

    for alias in &raw.explicit_aliases {
        let lc = alias.to_ascii_lowercase();
        if !taken_primary.contains(&lc) && seen.insert(lc) {
            aliases.push(alias.clone());
        }
    }
    for alias in &raw.derived_aliases {
        let lc = alias.to_ascii_lowercase();
        if !taken_primary.contains(&lc)
            && derived_alias_counts.get(alias).copied().unwrap_or(0) == 1
            && seen.insert(lc)
        {
            aliases.push(alias.clone());
        }
    }
    if seen.insert(raw.id.to_ascii_lowercase()) {
        aliases.push(raw.id.clone());
    }

    // Prefix candidates for unambiguous shorthand method aliases (e.g. `unity-il2cpp-dump` -> `il2cpp-dump`).
    let mut prefix_candidates: Vec<String> = vec![raw.primary_slug.clone(), raw.auto_slug.clone()];
    prefix_candidates.extend(raw.explicit_aliases.iter().cloned());
    prefix_candidates.extend(
        raw.derived_aliases
            .iter()
            .filter(|a| derived_alias_counts.get(*a).copied().unwrap_or(0) == 1)
            .cloned(),
    );
    prefix_candidates.sort();
    prefix_candidates.dedup();

    let methods = project_methods(&raw.tools, &prefix_candidates);
    ProjectedPlugin {
        id: raw.id,
        slug: raw.primary_slug,
        aliases,
        name: raw.name,
        version: raw.version,
        description: raw.description,
        methods,
    }
}

fn project_methods(
    tools: &[ToolDescriptorPayload],
    plugin_prefixes: &[String],
) -> Vec<ProjectedMethod> {
    let mut primary_names: Vec<String> = tools
        .iter()
        .map(|t| {
            t.cli
                .as_ref()
                .and_then(|c| c.name.as_deref())
                .map(to_kebab_case)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    let kebab = to_kebab_case(&t.name);
                    if kebab.is_empty() {
                        t.name.trim().to_string()
                    } else {
                        kebab
                    }
                })
        })
        .collect();

    let mut counts: HashMap<String, usize> = HashMap::new();
    for name in &primary_names {
        *counts.entry(name.to_ascii_lowercase()).or_insert(0) += 1;
    }
    for (idx, name) in primary_names.iter_mut().enumerate() {
        if counts.get(&name.to_ascii_lowercase()).copied().unwrap_or(0) > 1 {
            let kebab = to_kebab_case(&tools[idx].name);
            *name = if kebab.is_empty() {
                tools[idx].name.trim().to_string()
            } else {
                kebab
            };
        }
    }
    // Second pass: if kebab-cased tool names still collide (e.g. `foo_bar` vs `foo-bar`),
    // preserve the exact raw tool name for colliding entries.
    let mut second_counts: HashMap<String, usize> = HashMap::new();
    for name in &primary_names {
        *second_counts.entry(name.to_ascii_lowercase()).or_insert(0) += 1;
    }
    for (idx, name) in primary_names.iter_mut().enumerate() {
        if second_counts
            .get(&name.to_ascii_lowercase())
            .copied()
            .unwrap_or(0)
            > 1
        {
            *name = tools[idx].name.trim().to_string();
        }
    }
    let taken_primary: HashSet<String> = primary_names.iter().cloned().collect();

    let mut stripped_counts: HashMap<String, usize> = HashMap::new();
    let mut stripped_per_tool: Vec<Vec<String>> = Vec::with_capacity(tools.len());
    for (idx, tool) in tools.iter().enumerate() {
        let base = to_kebab_case(&tool.name);
        let mut cands = Vec::new();
        for pfx in plugin_prefixes {
            let prefix_dash = format!("{pfx}-");
            if let Some(rest) = base.strip_prefix(&prefix_dash)
                && !rest.is_empty()
                && rest != primary_names[idx]
                && !taken_primary.contains(rest)
                && !cands.iter().any(|c| c == rest)
            {
                cands.push(rest.to_string());
            }
        }
        for c in &cands {
            *stripped_counts.entry(c.clone()).or_insert(0) += 1;
        }
        stripped_per_tool.push(cands);
    }

    let mut methods = Vec::with_capacity(tools.len());
    for (idx, tool) in tools.iter().enumerate() {
        let primary = primary_names[idx].clone();
        let mut aliases = Vec::new();
        let mut seen = HashSet::new();
        seen.insert(primary.to_ascii_lowercase());

        if let Some(cli) = &tool.cli {
            for a in &cli.aliases {
                let norm = to_kebab_case(a);
                if !norm.is_empty() && seen.insert(norm.to_ascii_lowercase()) {
                    aliases.push(norm);
                }
            }
        }
        for c in &stripped_per_tool[idx] {
            if stripped_counts.get(c).copied().unwrap_or(0) == 1
                && seen.insert(c.to_ascii_lowercase())
            {
                aliases.push(c.clone());
            }
        }
        if seen.insert(tool.name.to_ascii_lowercase()) {
            aliases.push(tool.name.clone());
        }

        let positional = tool
            .cli
            .as_ref()
            .map(|c| c.positional.clone())
            .unwrap_or_default();
        let examples = tool
            .cli
            .as_ref()
            .map(|c| c.examples.clone())
            .unwrap_or_default();
        let (params, additional_properties) =
            extract_schema_params(&tool.input_schema, &positional);

        methods.push(ProjectedMethod {
            name: primary,
            aliases,
            tool_name: tool.name.clone(),
            description: tool.description.clone(),
            is_write: tool.is_write,
            input_schema: tool.input_schema.clone(),
            params,
            positional,
            examples,
            additional_properties,
        });
    }

    methods.sort_by(|a, b| a.name.cmp(&b.name));
    methods
}

const MAX_SCHEMA_TYPE_DEPTH: usize = 16;

fn extract_types_from_schema(schema: &Value) -> Vec<JsonType> {
    extract_types_from_schema_depth(schema, 0)
}

fn extract_types_from_schema_depth(schema: &Value, depth: usize) -> Vec<JsonType> {
    if depth >= MAX_SCHEMA_TYPE_DEPTH {
        return Vec::new();
    }
    let mut out = Vec::new();
    match schema.get("type") {
        Some(Value::String(s)) => {
            if let Some(t) = JsonType::from_schema_name(s) {
                out.push(t);
            }
        }
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str()
                    && let Some(t) = JsonType::from_schema_name(s)
                    && !out.contains(&t)
                {
                    out.push(t);
                }
            }
        }
        _ => {}
    }
    if out.is_empty() {
        for union_key in ["anyOf", "oneOf"] {
            if let Some(variants) = schema.get(union_key).and_then(Value::as_array) {
                for variant in variants {
                    for t in extract_types_from_schema_depth(variant, depth + 1) {
                        if !out.contains(&t) {
                            out.push(t);
                        }
                    }
                }
            }
        }
    }
    out
}

fn extract_schema_usize(schema: &Value, key: &str) -> Option<usize> {
    schema
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
}

fn extract_schema_params(schema: &Value, positional: &[String]) -> (Vec<ProjectedParam>, bool) {
    let required_set: HashSet<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let additional_properties = schema
        .get("additionalProperties")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let mut params = Vec::new();
    if let Some(props) = schema.get("properties").and_then(Value::as_object) {
        for (key, prop_schema) in props {
            let types = extract_types_from_schema(prop_schema);
            let item_schema = prop_schema.get("items").cloned();
            let item_types = item_schema
                .as_ref()
                .map(extract_types_from_schema)
                .unwrap_or_default();
            let enum_values = prop_schema
                .get("enum")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let positional_index = positional.iter().position(|p| p == key);

            let candidate = to_kebab_case(key);
            let flag_name = if candidate.is_empty() {
                key.clone()
            } else {
                candidate
            };

            params.push(ProjectedParam {
                raw_key: key.clone(),
                flag_name,
                types,
                item_types,
                item_schema,
                required: required_set.contains(key.as_str()),
                default: prop_schema.get("default").cloned(),
                description: prop_schema
                    .get("description")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                enum_values,
                minimum: prop_schema.get("minimum").and_then(Value::as_f64),
                maximum: prop_schema.get("maximum").and_then(Value::as_f64),
                exclusive_minimum: prop_schema.get("exclusiveMinimum").and_then(Value::as_f64),
                exclusive_maximum: prop_schema.get("exclusiveMaximum").and_then(Value::as_f64),
                min_length: extract_schema_usize(prop_schema, "minLength"),
                max_length: extract_schema_usize(prop_schema, "maxLength"),
                min_items: extract_schema_usize(prop_schema, "minItems"),
                max_items: extract_schema_usize(prop_schema, "maxItems"),
                positional_index,
            });
        }
    }

    // Disambiguate colliding kebab-case flag names (e.g. `className` and `class_name`
    // in the same schema): keep the canonical kebab flag for the primary property and
    // preserve the raw key for colliding siblings so `--help` and catalog never duplicate flags.
    let mut flag_groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, p) in params.iter().enumerate() {
        flag_groups
            .entry(p.flag_name.to_ascii_lowercase())
            .or_default()
            .push(idx);
    }
    for indices in flag_groups.values() {
        if indices.len() <= 1 {
            continue;
        }
        let winner = indices
            .iter()
            .copied()
            .min_by(|&a, &b| {
                let pa = &params[a];
                let pb = &params[b];
                let a_exact = pa.raw_key == pa.flag_name;
                let b_exact = pb.raw_key == pb.flag_name;
                b_exact
                    .cmp(&a_exact)
                    .then_with(|| pb.required.cmp(&pa.required))
                    .then_with(|| pa.raw_key.cmp(&pb.raw_key))
            })
            .unwrap_or(indices[0]);
        for &idx in indices {
            if idx != winner {
                params[idx].flag_name = params[idx].raw_key.clone();
            }
        }
    }

    // Order required parameters first (respecting positional order), then optional alphabetically.
    params.sort_by(|a, b| {
        b.required
            .cmp(&a.required)
            .then_with(|| {
                a.positional_index
                    .unwrap_or(usize::MAX)
                    .cmp(&b.positional_index.unwrap_or(usize::MAX))
            })
            .then_with(|| a.flag_name.cmp(&b.flag_name))
            .then_with(|| a.raw_key.cmp(&b.raw_key))
    });

    (params, additional_properties)
}

/// Resolves a plugin selector (`slug`, `id`, or `alias`) against projected active plugins.
///
/// # Errors
/// Returns [`CliError`] with `InvalidUsage` if an alias matches multiple plugins, or
/// `NotFound` if no active plugin matches `selector`.
pub(crate) fn resolve_plugin<'a>(
    plugins: &'a [ProjectedPlugin],
    selector: &str,
) -> Result<&'a ProjectedPlugin, CliError> {
    let trimmed = selector.trim();
    let exact: Vec<&ProjectedPlugin> = plugins
        .iter()
        .filter(|p| p.slug.eq_ignore_ascii_case(trimmed) || p.id.eq_ignore_ascii_case(trimmed))
        .collect();
    if exact.len() == 1 {
        return Ok(exact[0]);
    }
    if exact.len() > 1 {
        let id_matches: Vec<&ProjectedPlugin> = exact
            .iter()
            .copied()
            .filter(|p| p.id.eq_ignore_ascii_case(trimmed))
            .collect();
        if id_matches.len() == 1 {
            return Ok(id_matches[0]);
        }
        let ids: Vec<String> = exact
            .iter()
            .map(|p| format!("{} ({})", p.slug, p.id))
            .collect();
        return Err(CliError::invalid_usage(format!(
            "ambiguous plugin selector '{trimmed}'; matches: {}",
            ids.join(", ")
        ))
        .with_remediation("Pass the full plugin ID shown by `gdk p --list`."));
    }

    let alias_matches: Vec<&ProjectedPlugin> = plugins
        .iter()
        .filter(|p| p.aliases.iter().any(|a| a.eq_ignore_ascii_case(trimmed)))
        .collect();
    match alias_matches.as_slice() {
        [only] => Ok(*only),
        [_, ..] => {
            let ids: Vec<String> = alias_matches
                .iter()
                .map(|p| format!("{} ({})", p.slug, p.id))
                .collect();
            Err(CliError::invalid_usage(format!(
                "ambiguous plugin selector '{trimmed}'; matches: {}",
                ids.join(", ")
            ))
            .with_remediation("Pass the full plugin slug or plugin ID shown by `gdk p --list`."))
        }
        [] => {
            let hint = if plugins.is_empty() {
                "No plugins with CLI methods are loaded in the active session. Run `gdk plugins list --json` to check installed plugins.".to_string()
            } else {
                let slugs: Vec<&str> = plugins.iter().map(|p| p.slug.as_str()).collect();
                format!(
                    "Active plugins: {}. Run `gdk p --list` to inspect available plugins.",
                    slugs.join(", ")
                )
            };
            Err(CliError::not_found(format!(
                "plugin '{trimmed}' is not loaded in the active session"
            ))
            .with_remediation(hint))
        }
    }
}
