//! Command modules and live `clap` introspection catalog for `gdk commands --json`.

pub mod auth;
pub mod config;
pub mod debug;
pub mod desktop;
pub mod dissect;
pub mod doctor;
pub mod engine;
pub mod guide;
pub mod mcp;
pub mod plugin_cli;
pub mod plugins;
pub mod project;
pub mod script;
pub mod search;
pub mod self_cmd;
pub mod session_cmd;
pub mod skill;
pub mod uninstall;
pub mod update;
pub mod versions;

use gdk_install::current_target_id_lossy;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::RuntimeContext;
use crate::cli::cli_command;
use crate::output::{CliError, CliExitCode, ExitCodeSpec};
use crate::schema::{SUPPORTED_SCHEMAS, SchemaPayload, VersionPayload, has_schema, resolve_schema};
use crate::style::{self, ColorWhen};

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ArgDescriptor {
    pub name: String,
    pub long: Option<String>,
    pub short: Option<String>,
    pub required: bool,
    pub takes_value: bool,
    pub env: Option<String>,
    pub global: bool,
    pub description: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CommandDescriptor {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub schema_available: bool,
    pub args: Vec<ArgDescriptor>,
    pub flags: Vec<ArgDescriptor>,
    pub examples: Vec<String>,
    pub subcommands: Vec<CommandDescriptor>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct PluginCommandCatalogEntry {
    pub id: String,
    pub plugin_id: String,
    pub plugin_slug: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugin_aliases: Vec<String>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub method_aliases: Vec<String>,
    pub tool_name: String,
    pub description: String,
    pub is_write: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub positional: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<String>,
    pub input_schema: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct CommandsCatalog {
    pub name: String,
    pub binary: String,
    pub version: String,
    pub api_abi_version: u32,
    pub global_flags: Vec<ArgDescriptor>,
    pub exit_codes: Vec<ExitCodeSpec>,
    pub available_schemas: Vec<String>,
    pub commands: Vec<CommandDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_session: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugin_commands: Vec<PluginCommandCatalogEntry>,
}

/// Builds the full machine-readable command catalog from the live `clap` tree.
pub fn build_catalog() -> CommandsCatalog {
    let root = cli_command(ColorWhen::Never);
    let global_flags = root
        .get_arguments()
        .filter(|arg| arg.is_global_set() && !arg.is_positional())
        .map(describe_arg)
        .collect();

    let commands = root
        .get_subcommands()
        .filter(|sub| sub.get_name() != "help" && !sub.is_hide_set())
        .map(|sub| describe_command(sub, None))
        .collect();

    CommandsCatalog {
        name: "gdk-cli".to_string(),
        binary: root.get_name().to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        api_abi_version: gdk_api::ffi::ABI_VERSION,
        global_flags,
        exit_codes: CliExitCode::all_specs(),
        available_schemas: SUPPORTED_SCHEMAS.iter().map(|s| (*s).to_string()).collect(),
        commands,
        active_session: None,
        plugin_commands: Vec::new(),
    }
}

/// Builds the command catalog enriched with active-session plugin subcommands and
/// argument schemas whenever an unambiguous session is reachable.
#[must_use]
pub fn build_catalog_with_session(ctx: &RuntimeContext) -> CommandsCatalog {
    let mut catalog = build_catalog();
    let Some((session_id, plugins)) = plugin_cli::try_fetch_projected_plugins(ctx) else {
        return catalog;
    };
    catalog.active_session = Some(session_id);
    if plugins.is_empty() {
        return catalog;
    }

    let plugin_subcommands: Vec<CommandDescriptor> = plugins
        .iter()
        .map(plugin_cli::ProjectedPlugin::to_command_descriptor)
        .collect();
    for p in &plugins {
        for entry in p.to_catalog_entries() {
            if !catalog.available_schemas.contains(&entry.id) {
                catalog.available_schemas.push(entry.id.clone());
            }
            catalog.plugin_commands.push(entry);
        }
    }
    if let Some(p_cmd) = catalog.commands.iter_mut().find(|c| c.id == "p") {
        p_cmd.subcommands = plugin_subcommands;
    }
    catalog
}

fn describe_arg(arg: &clap::Arg) -> ArgDescriptor {
    ArgDescriptor {
        name: arg.get_id().as_str().to_string(),
        long: arg.get_long().map(|l| format!("--{l}")),
        short: arg.get_short().map(|s| format!("-{s}")),
        required: arg.is_required_set(),
        takes_value: arg.get_action().takes_values(),
        env: arg
            .get_env()
            .and_then(|v| v.to_str())
            .map(ToString::to_string),
        global: arg.is_global_set(),
        description: arg.get_help().map(ToString::to_string),
    }
}

fn describe_command(cmd: &clap::Command, parent_id: Option<&str>) -> CommandDescriptor {
    let name = cmd.get_name().to_string();
    let id = match parent_id {
        Some(prefix) => format!("{prefix}.{name}"),
        None => name.clone(),
    };

    let mut args = Vec::new();
    let mut flags = Vec::new();
    for arg in cmd.get_arguments() {
        let arg_id = arg.get_id().as_str();
        if arg_id == "help" || arg_id == "version" || arg.is_global_set() {
            continue;
        }
        let desc = describe_arg(arg);
        if arg.is_positional() {
            args.push(desc);
        } else {
            flags.push(desc);
        }
    }

    let subcommands = cmd
        .get_subcommands()
        .filter(|sub| sub.get_name() != "help" && !sub.is_hide_set())
        .map(|sub| describe_command(sub, Some(&id)))
        .collect();

    CommandDescriptor {
        examples: examples_for(&id),
        schema_available: has_schema(&id),
        id,
        name,
        description: cmd.get_about().map(ToString::to_string),
        args,
        flags,
        subcommands,
    }
}

fn examples_for(id: &str) -> Vec<String> {
    match id {
        "commands" => vec!["gdk commands --json".to_string()],
        "guide" => vec![
            "gdk guide".to_string(),
            "gdk guide list --json".to_string(),
            "gdk guide sessions".to_string(),
        ],
        "open" => vec![
            "gdk open example.exe --name app --json".to_string(),
            "gdk open ./project.gdkp --read-only --json".to_string(),
        ],
        "sessions" | "session.list" => vec!["gdk sessions --json".to_string()],
        "session.attach" | "session.status" => vec![
            "gdk session attach desktop --json".to_string(),
            "gdk session attach desktop --env".to_string(),
        ],
        "save" => vec![
            "gdk save --session app --out ./app.gdkp --json".to_string(),
            "gdk save --session app --json".to_string(),
        ],
        "close" => vec![
            "gdk close --session app --save --json".to_string(),
            "gdk close --all --discard --json".to_string(),
        ],
        "daemon.status" => vec!["gdk daemon status --json".to_string()],
        "daemon.start" => vec!["gdk daemon start --json".to_string()],
        "daemon.stop" => vec!["gdk daemon stop --json".to_string()],
        "rename" => vec![
            "gdk rename 0x140001000 init_app --session app --json".to_string(),
            "gdk rename init_app ctx --local arg1 --session app --json".to_string(),
        ],
        "comment" => vec!["gdk comment 0x140001000 \"main entry\" --session app --json".to_string()],
        "sig" => vec![
            "gdk sig 0x140001000 \"int __fastcall init_app(void *ctx)\" --session app --json"
                .to_string(),
        ],
        "type" => vec!["gdk type 0x140001000 arg1 \"ExampleHeader*\" --session app --json".to_string()],
        "bookmark.add" => vec!["gdk bookmark add 0x140001000 entry_mark --session app --json".to_string()],
        "bookmark.list" => vec!["gdk bookmark list --session app --json".to_string()],
        "bookmark.remove" => vec!["gdk bookmark remove entry_mark --session app --json".to_string()],
        "import-types" => vec![
            "gdk import-types ./headers/example.h --session app --json".to_string(),
            "gdk import-types \"struct Header { uint32_t magic; };\" --session app --json".to_string(),
        ],
        "script.run" => vec![
            "gdk script run decrypt.py --session app --arg key=0x42 --json".to_string(),
            "gdk script run xrefs --binary ./example.exe --json".to_string(),
        ],
        "script.eval" => vec![
            "gdk script eval \"import gdk; gdk.emit_result(len(gdk.connect().functions))\" --session app --json".to_string(),
            "echo 'print(1 + 1)' | gdk script eval - --json".to_string(),
        ],
        "script.load" => vec![
            "gdk script load ./decrypt.py --global --json".to_string(),
            "gdk script load ./xrefs.py --as call-graph --project --json".to_string(),
        ],
        "script.list" => vec![
            "gdk script list --json".to_string(),
            "gdk script list --session desktop --json".to_string(),
        ],
        "script.new" => vec![
            "gdk script new decrypt --template decrypt --global --json".to_string(),
            "gdk script new annotate --template struct --project --json".to_string(),
        ],
        "p" => vec![
            "gdk p --list --json".to_string(),
            "gdk p <plugin> --help".to_string(),
            "gdk p <plugin> <method> --help".to_string(),
            "gdk p <plugin> <method> --va 0x140001000 --json".to_string(),
        ],
        "call" => vec![
            "gdk call --list --session app --json".to_string(),
            "gdk call get_workspace_annotations --session app --json".to_string(),
        ],
        "dbg.engines" => vec!["gdk dbg engines --json".to_string()],
        "dbg.attach" => vec![
            "gdk dbg attach 1234 --json".to_string(),
            "gdk dbg attach example.exe --minimal --json".to_string(),
        ],
        "dbg.launch" => vec![
            "gdk dbg launch ./example.exe --break-on-entry --json".to_string(),
        ],
        "dbg.connect" => vec!["gdk dbg connect tcp:port=5005,server=127.0.0.1 --json".to_string()],
        "dbg.dump" => vec!["gdk dbg dump ./crash.dmp --json".to_string()],
        "dbg.detach" => vec!["gdk dbg detach --json".to_string()],
        "dbg.terminate" => vec!["gdk dbg terminate --json".to_string()],
        "dbg.bp.add" => vec![
            "gdk dbg bp add main --json".to_string(),
            "gdk dbg bp add 0x140001000 --static --json".to_string(),
            "gdk dbg bp add 0x140004000 --write --size 4 --json".to_string(),
        ],
        "dbg.bp.list" => vec!["gdk dbg bp list --json".to_string()],
        "dbg.bp.remove" => vec!["gdk dbg bp remove 1 --json".to_string()],
        "dbg.bp.enable" => vec!["gdk dbg bp enable 1 --json".to_string()],
        "dbg.bp.disable" => vec!["gdk dbg bp disable 1 --json".to_string()],
        "dbg.continue" => vec![
            "gdk dbg continue --wait --timeout 30s --json".to_string(),
        ],
        "dbg.break" => vec!["gdk dbg break --json".to_string()],
        "dbg.step" => vec![
            "gdk dbg step over --json".to_string(),
            "gdk dbg step in --json".to_string(),
        ],
        "dbg.wait" => vec!["gdk dbg wait --timeout 30s --json".to_string()],
        "dbg.status" => vec!["gdk dbg status --json".to_string()],
        "dbg.regs" => vec!["gdk dbg regs --category gp --json".to_string()],
        "dbg.reg-set" => vec!["gdk dbg reg-set rax 0x1 --json".to_string()],
        "dbg.mem.read" => vec!["gdk dbg mem read 0x140001000 64 --static --json".to_string()],
        "dbg.mem.write" => vec!["gdk dbg mem write 0x140001000 9090 --static --json".to_string()],
        "dbg.mem.regions" => vec!["gdk dbg mem regions --json".to_string()],
        "dbg.bt" => vec!["gdk dbg bt --max-frames 32 --json".to_string()],
        "dbg.threads" => vec!["gdk dbg threads --json".to_string()],
        "dbg.thread" => vec!["gdk dbg thread 1 --json".to_string()],
        "dbg.modules" => vec!["gdk dbg modules --json".to_string()],
        "dbg.eval" => vec!["gdk dbg eval \"@rax + 8\" --json".to_string()],
        "dbg.exec" => vec!["gdk dbg exec \"lm\" --json".to_string()],
        "schema" => vec![
            "gdk schema plugins.install".to_string(),
            "gdk schema doctor --json".to_string(),
        ],
        "completions" => vec![
            "gdk completions bash".to_string(),
            "gdk completions powershell".to_string(),
        ],
        "version" => vec!["gdk version --json".to_string()],
        "engine.list" => vec![
            "gdk engine list --json".to_string(),
            "gdk engine list --remote".to_string(),
        ],
        "engine.install" => vec![
            "gdk engine install latest".to_string(),
            "gdk engine install 0.2.1 --no-activate".to_string(),
        ],
        "engine.use" => vec![
            "gdk engine use 0.2.1".to_string(),
            "gdk engine use velopack".to_string(),
        ],
        "engine.uninstall" => vec![
            "gdk engine uninstall 0.2.0".to_string(),
            "gdk engine uninstall --all --wipe --yes".to_string(),
        ],
        "engine.prune" => vec!["gdk engine prune --keep 1".to_string()],
        "desktop.list" => vec![
            "gdk desktop list --json".to_string(),
            "gdk desktop list --remote".to_string(),
        ],
        "desktop.install" => vec![
            "gdk desktop install latest".to_string(),
            "gdk desktop install 0.2.1 --portable".to_string(),
        ],
        "desktop.use" => vec![
            "gdk desktop use 0.2.1".to_string(),
            "gdk desktop use velopack".to_string(),
        ],
        "desktop.uninstall" => vec![
            "gdk desktop uninstall 0.2.0".to_string(),
            "gdk desktop uninstall velopack".to_string(),
            "gdk desktop uninstall --all --wipe --yes".to_string(),
        ],
        "desktop.launch" => vec![
            "gdk desktop launch".to_string(),
            "gdk desktop launch example.exe --version 0.2.1".to_string(),
        ],
        "plugins.search" => vec!["gdk plugins search windbg --json".to_string()],
        "plugins.list" => vec![
            "gdk plugins list --json".to_string(),
            "gdk plugins list --available".to_string(),
        ],
        "plugins.info" => vec!["gdk plugins info gdk.windbg --json".to_string()],
        "plugins.install" => vec![
            "gdk plugins install gdk.windbg --json".to_string(),
            "gdk plugins install ./example-plugin".to_string(),
        ],
        "plugins.update" => vec!["gdk plugins update --all --json".to_string()],
        "plugins.remove" => vec!["gdk plugins remove gdk.windbg".to_string()],
        "plugins.enable" => vec!["gdk plugins enable gdk.windbg".to_string()],
        "plugins.disable" => vec!["gdk plugins disable gdk.windbg".to_string()],
        "plugins.scaffold" => vec!["gdk plugins scaffold example.demo --template wasm".to_string()],
        "plugins.verify" => vec!["gdk plugins verify ./example.demo --json".to_string()],
        "auth.login" => vec![
            "gdk auth login --api-key $GDK_API_KEY".to_string(),
            "gdk auth login --license-file ./example.gdk-license".to_string(),
        ],
        "auth.status" => vec!["gdk auth status --json".to_string()],
        "auth.leases" => vec!["gdk auth leases --json".to_string()],
        "auth.switch" => vec!["gdk auth switch <license-id>".to_string()],
        "auth.logout" => vec!["gdk auth logout".to_string()],
        "config.list" => vec!["gdk config list --json".to_string()],
        "config.get" => vec!["gdk config get mcp.port --json".to_string()],
        "config.set" => vec!["gdk config set mcp.readOnly true --json".to_string()],
        "config.unset" => vec!["gdk config unset mcp.readOnly".to_string()],
        "doctor" => vec![
            "gdk doctor --json".to_string(),
            "gdk doctor --fix".to_string(),
        ],
        "mcp.serve" => vec!["gdk mcp serve --port 47325".to_string()],
        "mcp.stdio" => vec!["gdk mcp stdio".to_string()],
        "mcp.diagnose" => vec!["gdk mcp diagnose --json".to_string()],
        "mcp.install" => vec![
            "gdk mcp install claude --scope project --dry-run".to_string(),
            "gdk mcp install antigravity --scope user".to_string(),
        ],
        "skill.install" => vec![
            "gdk skill install claude --scope project --dry-run".to_string(),
            "gdk skill install all --scope user".to_string(),
        ],
        "update" => vec![
            "gdk update".to_string(),
            "gdk update --engine --desktop --plugins".to_string(),
        ],
        "self.update" => vec![
            "gdk self update".to_string(),
            "gdk self update --check --json".to_string(),
        ],
        "self.uninstall" => vec![
            "gdk self uninstall --yes".to_string(),
            "gdk self uninstall --wipe --yes".to_string(),
        ],
        "uninstall" => vec![
            "gdk uninstall --yes".to_string(),
            "gdk uninstall --wipe --clean-integrations --yes".to_string(),
            "gdk uninstall --wipe --dry-run --json".to_string(),
        ],
        "analyze" => vec!["gdk analyze example.exe --mode fast --json".to_string()],
        "info" => vec!["gdk info example.exe --json".to_string()],
        "sections" => vec!["gdk sections example.exe --json".to_string()],
        "functions" => vec!["gdk functions example.exe --filter main --json".to_string()],
        "symbols" => vec!["gdk symbols example.exe --kind import --json".to_string()],
        "strings" => vec!["gdk strings example.exe --filter http --json".to_string()],
        "disasm" => vec!["gdk disasm example.exe entry --count 32 --json".to_string()],
        "decompile" => vec![
            "gdk decompile example.exe entry --tier c --json".to_string(),
            "gdk decompile example.exe entry --tier llil --raw --json".to_string(),
        ],
        "lift" => vec![
            "gdk lift example.exe entry --tier llil --json".to_string(),
            "gdk lift example.exe all --tier llil --tier llil-ssa --raw --limit 50 --json"
                .to_string(),
        ],
        "xrefs" => vec!["gdk xrefs example.exe 0x140001000 --direction to --json".to_string()],
        "search" => vec![
            "gdk search \"48 89 5C 24 ?? 57\" example.exe --json".to_string(),
            "gdk search \"{ 0x48, 0x89, 0x5C, ??, 0x57 }\" example.exe --section .text --json"
                .to_string(),
            "gdk search \"48 89 5C ?? 57\" example.exe --start 0x140001000 --end 0x140002000 --mask \"FF FF FF 00 FF\" --json"
                .to_string(),
            "gdk search \"48 89 5C ?? 57\" --module example.exe --max-hits 50 --json"
                .to_string(),
        ],
        "diff" => vec![
            "gdk diff example-v1.exe example-v2.exe --status modified --show-matches".to_string(),
            "gdk diff example-v1.exe example-v2.exe --mode balanced --min-confidence 0.85 --json"
                .to_string(),
        ],
        "versions.list" => vec!["gdk versions list example --json".to_string()],
        "versions.commit" => vec![
            "gdk versions commit example ./example-v1.exe --tag v1.0.0 --json".to_string(),
        ],
        "versions.diff" => vec![
            "gdk versions diff example --from v1 --to HEAD --json".to_string(),
        ],
        "versions.recover" => vec![
            "gdk versions recover ./example-v2.exe --project example --preset balanced --apply --json"
                .to_string(),
        ],
        "project.list" => vec!["gdk project list --json".to_string()],
        "project.info" => vec!["gdk project info example --json".to_string()],
        _ => Vec::new(),
    }
}

pub fn cmd_commands(ctx: &RuntimeContext) -> Result<(), CliError> {
    let catalog = build_catalog_with_session(ctx);
    if ctx.output.json {
        return ctx.output.emit_json("commands", &catalog);
    }
    let mut lines = vec![style::paint(
        style::HEADER,
        format!("{} v{}", catalog.name, catalog.version),
    )];
    for cmd in &catalog.commands {
        let about = cmd.description.as_deref().unwrap_or("");
        let name = style::paint(style::LITERAL, format!("{:<18}", cmd.id));
        lines.push(format!("  {name} {about}"));
        for sub in &cmd.subcommands {
            let sub_about = sub.description.as_deref().unwrap_or("");
            let sub_name = style::paint(style::LITERAL, format!("{:<16}", sub.id));
            lines.push(format!("    {sub_name} {sub_about}"));
            for leaf in &sub.subcommands {
                let leaf_about = leaf.description.as_deref().unwrap_or("");
                let leaf_name = style::paint(style::LITERAL, format!("{:<14}", leaf.id));
                lines.push(format!("      {leaf_name} {leaf_about}"));
            }
        }
    }
    ctx.output.emit_text(&lines.join("\n"))
}

pub fn cmd_schema(ctx: &RuntimeContext, target_command: &str) -> Result<(), CliError> {
    let (normalized, schema, input_schema) = match resolve_schema(target_command) {
        Ok((key, schema)) => (key, schema, None),
        Err(static_err) => {
            let key = crate::schema::normalize_command_key(target_command);
            if let Some((dyn_key, dyn_schema, dyn_input)) =
                plugin_cli::resolve_dynamic_plugin_schema(ctx, &key)
            {
                (dyn_key, dyn_schema, dyn_input)
            } else {
                return Err(static_err);
            }
        }
    };
    if ctx.output.json {
        let payload = SchemaPayload {
            target_command: normalized,
            schema,
            input_schema,
        };
        ctx.output.emit_json("schema", &payload)
    } else {
        ctx.output.emit_raw_json(&schema)
    }
}

pub fn current_cli_commit() -> Option<String> {
    option_env!("GDK_CLI_COMMIT")
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "unknown")
        .map(ToString::to_string)
}

pub fn cmd_version(ctx: &RuntimeContext) -> Result<(), CliError> {
    let active_engine_detail = engine::resolve_active_engine(ctx);
    let active_desktop_detail = desktop::resolve_active_desktop(ctx);
    let cli_commit = current_cli_commit();

    let payload = VersionPayload {
        cli_name: "gdk-cli".to_string(),
        cli_version: env!("CARGO_PKG_VERSION").to_string(),
        cli_commit: cli_commit.clone(),
        api_abi_version: gdk_api::ffi::ABI_VERSION,
        target: current_target_id_lossy(),
        data_dir: ctx.layout.root().display().to_string(),
        origin: ctx.origin.clone(),
        active_engine: active_engine_detail.as_ref().map(|d| d.version.clone()),
        active_engine_detail,
        active_desktop: active_desktop_detail.as_ref().map(|d| d.version.clone()),
        active_desktop_detail,
    };
    if ctx.output.json {
        return ctx.output.emit_json("version", &payload);
    }

    let engine_line = match &payload.active_engine_detail {
        Some(d) => format!("{} ({}: {})", d.version, d.source, d.path),
        None => style::paint(style::MUTED, "none"),
    };
    let desktop_line = match &payload.active_desktop_detail {
        Some(d) => format!("{} ({}: {})", d.version, d.source, d.path),
        None => style::paint(style::MUTED, "none"),
    };
    let commit_suffix = payload
        .cli_commit
        .as_deref()
        .map(|c| format!(" ({c})"))
        .unwrap_or_default();

    let header = style::paint(
        style::HEADER,
        format!(
            "{} v{}{commit_suffix}",
            payload.cli_name, payload.cli_version
        ),
    );
    let text = format!(
        "{header} (abi {}, target {})\n{} {}\n{} {}\n{} {}\n{} {}",
        payload.api_abi_version,
        payload.target,
        style::paint(style::LITERAL, "data-dir:"),
        payload.data_dir,
        style::paint(style::LITERAL, "origin:"),
        payload.origin,
        style::paint(style::LITERAL, "active engine:"),
        engine_line,
        style::paint(style::LITERAL, "active desktop:"),
        desktop_line,
    );
    ctx.output.emit_text(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_includes_global_flags_exit_codes_and_schemas() {
        let catalog = build_catalog();
        assert_eq!(catalog.name, "gdk-cli");
        assert_eq!(catalog.binary, "gdk");
        assert!(
            catalog
                .global_flags
                .iter()
                .any(|f| f.long.as_deref() == Some("--json"))
        );
        assert!(
            catalog
                .global_flags
                .iter()
                .any(|f| f.long.as_deref() == Some("--quiet"))
        );
        assert!(
            catalog
                .global_flags
                .iter()
                .any(|f| f.long.as_deref() == Some("--non-interactive"))
        );
        assert!(
            catalog
                .global_flags
                .iter()
                .any(|f| f.long.as_deref() == Some("--data-dir"))
        );
        assert!(
            catalog
                .global_flags
                .iter()
                .any(|f| f.long.as_deref() == Some("--engine-version"))
        );
        assert!(
            catalog
                .global_flags
                .iter()
                .any(|f| f.long.as_deref() == Some("--engine-path"))
        );
        assert!(
            catalog
                .global_flags
                .iter()
                .any(|f| f.long.as_deref() == Some("--origin"))
        );
        for key in [
            "plugins.install",
            "plugins.scaffold",
            "plugins.verify",
            "auth.status",
            "config.set",
            "doctor",
            "mcp.install",
            "skill.install",
        ] {
            assert!(
                catalog.available_schemas.iter().any(|s| s == key),
                "missing schema {key}"
            );
        }
        assert_eq!(catalog.exit_codes.len(), 5);
    }
}
