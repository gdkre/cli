//! Command-line interface definitions and global flags.

use std::path::PathBuf;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

use crate::style::ColorWhen;

/// Maximum column width used for wrapping CLI help text (matches Cargo's layout).
pub const HELP_MAX_TERM_WIDTH: usize = 100;

/// Standalone, agent-forward CLI and toolchain manager for GDK.
#[derive(Parser, Debug)]
#[command(
    name = "gdk",
    version = concat!("gdk-cli ", env!("CARGO_PKG_VERSION")),
    about = "Standalone, agent-forward CLI and toolchain manager for GDK",
    styles = crate::style::clap_styles(),
    max_term_width = HELP_MAX_TERM_WIDTH,
    next_line_help = false
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalArgs,

    #[command(subcommand)]
    pub command: Commands,
}

/// Builds the configured `clap::Command` with GDK terminal styling, Cargo-like help
/// layout, and consistent two-column option wrapping across all subcommands.
pub fn cli_command(color: ColorWhen) -> clap::Command {
    let clap_color = color.to_clap_color();
    let root_template = format!(
        "{{before-help}}{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n{}\n{{options}}\n\n{}\n{{subcommands}}{{after-help}}",
        crate::style::paint(crate::style::HEADER, "Options:"),
        crate::style::paint(crate::style::HEADER, "Commands:"),
    );

    let mut cmd = Cli::command()
        .styles(crate::style::clap_styles())
        .color(clap_color)
        .max_term_width(HELP_MAX_TERM_WIDTH)
        .next_line_help(false)
        .help_template(root_template)
        .after_help(crate::style::root_after_help());

    // Build first so `global = true` args propagate their `"Global Options"`
    // heading down to every subcommand, then flatten the root's own copy back
    // into the single top-level `Options:` block (matching Cargo).
    cmd.build();
    cmd = cmd.mut_args(|arg| {
        if arg.is_global_set() {
            arg.help_heading(None)
        } else {
            arg
        }
    });

    configure_subcommands(cmd, clap_color)
}

fn configure_subcommands(mut cmd: clap::Command, color: clap::ColorChoice) -> clap::Command {
    cmd = cmd
        .styles(crate::style::clap_styles())
        .color(color)
        .max_term_width(HELP_MAX_TERM_WIDTH)
        .next_line_help(false);

    cmd.mut_subcommands(|sub| configure_subcommands(sub, color))
}

/// Global flags available across every `gdk` subcommand.
#[derive(Args, Clone, Debug)]
#[command(next_help_heading = "Global Options")]
pub struct GlobalArgs {
    /// Emit structured JSON payloads on stdout.
    #[arg(long, global = true)]
    pub json: bool,

    /// Suppress non-essential human output on stderr.
    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// Never block waiting for interactive prompts.
    #[arg(
        short = 'y',
        long = "non-interactive",
        visible_alias = "yes",
        global = true
    )]
    pub non_interactive: bool,

    /// Coloring.
    #[arg(
        long,
        value_name = "WHEN",
        value_enum,
        default_value_t = ColorWhen::Auto,
        hide_default_value = true,
        env = "GDK_COLOR",
        global = true
    )]
    pub color: ColorWhen,

    /// Override the GDK data directory.
    #[arg(long, value_name = "PATH", env = "GDK_DATA_DIR", global = true)]
    pub data_dir: Option<PathBuf>,

    /// Override the active gdk-engine version.
    #[arg(
        long = "engine-version",
        value_name = "VERSION",
        env = "GDK_ENGINE_VERSION",
        global = true
    )]
    pub engine_version: Option<String>,

    /// Override the `gdk-engine` shared library file or directory path.
    #[arg(
        long = "engine-path",
        value_name = "PATH",
        env = "GDK_ENGINE_PATH",
        global = true
    )]
    pub engine_path: Option<PathBuf>,

    /// Override the GDK API origin URL.
    #[arg(long, value_name = "URL", env = "GDK_BASE_URL", global = true)]
    pub origin: Option<String>,

    /// Target an active headless or live Desktop session (`desktop`, ID, or alias name).
    #[arg(
        long,
        value_name = "ID|NAME|desktop",
        env = "GDK_SESSION",
        global = true
    )]
    pub session: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Emit the machine-readable command tree, flags, descriptions, and examples.
    Commands,

    /// Show concise on-demand CLI workflows and dynamically discovered plugin guides.
    Guide {
        /// Topic name (e.g. `sessions`, `analyze`, `edit`, `types`, `diff`, `scripts`, `mcp`, plugin ID, or `list`).
        topic: Option<String>,
    },

    /// Open a binary or `.gdkp` project in a warm isolated headless session.
    Open {
        /// Path to a native binary or `.gdkp` project file/directory.
        target: PathBuf,

        /// Optional unique session alias name.
        #[arg(long, value_name = "ALIAS")]
        name: Option<String>,

        /// Analysis depth (`fast`, `balanced`, `deep`).
        #[arg(long, value_enum, default_value_t = AnalysisMode::Balanced)]
        mode: AnalysisMode,

        /// Optional worker thread count override.
        #[arg(long, value_name = "N")]
        threads: Option<u32>,

        /// Optional local PDB / symbol file path.
        #[arg(long, value_name = "PATH")]
        pdb: Option<PathBuf>,

        /// Open the session in read-only mode (blocks edits and bypasses `.gdkp` writer locks).
        #[arg(long)]
        read_only: bool,

        /// Per-session debugger authorization policy (`off`, `inspect`, or `allow`).
        #[arg(long = "debug-policy", value_enum)]
        debug_policy: Option<DebugPolicyArg>,

        /// Authorize full autonomous debugging for this session (equivalent to `--debug-policy allow --allow-debug-launch --allow-debug-attach`).
        #[arg(long = "allow-debug")]
        allow_debug: bool,

        /// Permit `gdk dbg launch` inside this session (requires `--debug-policy allow` or `--allow-debug`).
        #[arg(long = "allow-debug-launch")]
        allow_debug_launch: bool,

        /// Permit `gdk dbg attach|connect|dump` inside this session (requires `--debug-policy allow` or `--allow-debug`).
        #[arg(long = "allow-debug-attach")]
        allow_debug_attach: bool,

        /// Create a new isolated session even when an identical binary/project session is already open.
        #[arg(long = "new")]
        new_session: bool,
    },

    /// List active headless daemon sessions and live GDK Desktop sessions.
    Sessions,

    /// Inspect or attach to running headless and Desktop sessions (`list`, `attach`).
    Session {
        #[command(subcommand)]
        action: SessionCommand,
    },

    /// Persist in-memory edits from a headless or Desktop session to a `.gdkp` project.
    Save {
        /// Target `.gdkp` path (required for standalone binaries not yet backed by a project).
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,

        /// Overwrite an existing or externally modified `.gdkp` file on disk.
        #[arg(long)]
        force: bool,
    },

    /// Close one or all headless sessions (protects unsaved edits unless `--save` or `--discard`).
    Close {
        /// Close all open headless sessions.
        #[arg(long)]
        all: bool,

        /// Save pending edits before closing.
        #[arg(long, conflicts_with = "discard")]
        save: bool,

        /// Discard pending edits without saving.
        #[arg(long, conflicts_with = "save")]
        discard: bool,

        /// Optional `.gdkp` output path when closing a standalone session with `--save`.
        #[arg(long, value_name = "PATH", requires = "save")]
        out: Option<PathBuf>,
    },

    /// Inspect or control the local headless session daemon (`status`, `start`, `stop`).
    Daemon {
        #[command(subcommand)]
        action: DaemonCommand,
    },

    /// Rename a function, symbol, or local variable inside a warm headless session.
    Rename {
        /// Hex virtual address (`0x...`), `entry`, or existing symbol name.
        target: String,

        /// New symbol or variable name.
        new_name: String,

        /// Rename a local variable/parameter inside `<target>` instead of the function itself.
        #[arg(long = "local", visible_alias = "var", value_name = "VAR")]
        local: Option<String>,
    },

    /// Set an address-anchored comment inside a warm headless session.
    Comment {
        /// Hex virtual address (`0x...`), `entry`, or symbol name.
        addr: String,

        /// Comment text (pass empty string to clear).
        text: String,

        /// Comment placement (`above`, `inline`, `below`).
        #[arg(long, value_enum, default_value_t = CommentPlacementArg::Above)]
        placement: CommentPlacementArg,
    },

    /// Set a C function signature inside a warm headless session.
    Sig {
        /// Hex virtual address (`0x...`), `entry`, or function name.
        target: String,

        /// C function signature (e.g. `int __fastcall init(void *ctx)`).
        signature: String,
    },

    /// Set a local variable or parameter type inside a warm headless session.
    Type {
        /// Hex virtual address (`0x...`), `entry`, or function name.
        target: String,

        /// Local variable or parameter name.
        var: String,

        /// C type expression (e.g. `ExampleHeader*`).
        #[arg(value_name = "TYPE")]
        c_type: String,
    },

    /// Manage bookmarks (`add`, `list`, `remove`) inside a warm headless session.
    Bookmark {
        #[command(subcommand)]
        action: BookmarkCommand,
    },

    /// Import C struct/typedef declarations from a header file or inline C string into a session.
    #[command(name = "import-types")]
    ImportTypes {
        /// Path to a C header file or inline C declaration string.
        header_or_file: String,
    },

    /// Run, evaluate, load, list, and scaffold Python scripts against live or standalone sessions.
    Script {
        #[command(subcommand)]
        action: ScriptCommand,
    },

    /// Invoke a plugin's tools as typed CLI subcommands inside an active session (alias: `gdk run`).
    #[command(
        name = "p",
        visible_alias = "run",
        disable_help_flag = true,
        allow_hyphen_values = true,
        trailing_var_arg = true
    )]
    Plugin {
        /// Plugin slug/ID, method name, and schema-derived flags (`--list`, `--help`, `--<arg> <val>`, `--args '{...}'`).
        #[arg(
            value_name = "ARGS",
            num_args = 0..,
            allow_hyphen_values = true,
            trailing_var_arg = true
        )]
        args: Vec<String>,
    },

    /// Invoke a plugin-provided or engine tool headlessly inside a warm session.
    Call {
        /// Tool name (or `<plugin-id>:<tool>`). Omit or pass `--list` to list available tools.
        tool: Option<String>,

        /// Optional `key=value` pairs or inline JSON object payload.
        #[arg(value_name = "ARG")]
        kv_args: Vec<String>,

        /// JSON object payload passed as tool arguments.
        #[arg(long = "args", value_name = "JSON")]
        args_json: Option<String>,

        /// List all core and plugin tools available in the target session.
        #[arg(long)]
        list: bool,
    },

    /// Backend-agnostic debugger for live GDK Desktop and headless sessions.
    #[command(name = "dbg", visible_alias = "debug")]
    Dbg {
        #[command(subcommand)]
        action: DbgCommand,
    },

    /// Emit the JSON Schema for a command's `--json` output envelope.
    Schema {
        /// Dot-separated command name (e.g. `plugins.install`, `engine.list`, `commands`).
        command: String,
    },

    /// Generate shell completion scripts for `gdk`.
    Completions {
        /// Target shell (`bash`, `zsh`, `fish`, `powershell`, `elvish`).
        shell: Shell,
    },

    /// Show CLI, active toolchain, and platform metadata.
    Version,

    /// Manage `gdk-engine` versions.
    Engine {
        #[command(subcommand)]
        action: EngineCommand,
    },

    /// Manage `gdk-desktop` versions.
    Desktop {
        #[command(subcommand)]
        action: DesktopCommand,
    },

    /// Install, manage, scaffold, and verify GDK plugins.
    Plugins {
        #[command(subcommand)]
        action: PluginsCommand,
    },

    /// Authenticate and manage GDK licenses and leases.
    Auth {
        #[command(subcommand)]
        action: AuthCommand,
    },

    /// Manage unified dot-scoped settings.
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },

    /// Diagnose CLI, auth, engine, desktop, plugins, scripting, and MCP health.
    Doctor {
        /// Automatically repair safe local issues (such as missing canonical directories or dangling pointers).
        #[arg(long)]
        fix: bool,
    },

    /// Operate or configure the GDK MCP server.
    Mcp {
        #[command(subcommand)]
        action: McpCommand,
    },

    /// Install the official GDK agent skill (`SKILL.md`).
    Skill {
        #[command(subcommand)]
        action: SkillCommand,
    },

    /// Check and update installed GDK components in one command.
    Update {
        /// Update `gdk-engine`.
        #[arg(long)]
        engine: bool,

        /// Update `gdk-desktop`.
        #[arg(long)]
        desktop: bool,

        /// Update installed plugins.
        #[arg(long)]
        plugins: bool,

        /// Update the `gdk-cli` binary itself.
        #[arg(long = "self")]
        self_cli: bool,
    },

    /// Manage the `gdk-cli` binary itself.
    #[command(name = "self")]
    SelfCmd {
        #[command(subcommand)]
        action: SelfCommand,
    },

    /// Uninstall GDK Desktop, managed engines, and optionally the CLI and GDK data.
    Uninstall {
        /// Keep the `gdk` CLI binary and PATH entry installed.
        #[arg(long)]
        keep_cli: bool,

        /// Wipe all GDK-managed data directories (preserves `projects/` unless `--include-projects` is passed).
        #[arg(long, visible_alias = "purge-data")]
        wipe: bool,

        /// Also delete `<data_dir>/projects` during a `--wipe` factory reset.
        #[arg(long, requires = "wipe")]
        include_projects: bool,

        /// Also remove GDK MCP server and agent skill registrations from coding-agent configs.
        #[arg(long)]
        clean_integrations: bool,

        /// Preview everything that would be removed without mutating disk or PATH.
        #[arg(long)]
        dry_run: bool,

        /// Gracefully terminate running GDK processes holding file locks before uninstalling.
        #[arg(long)]
        force: bool,
    },

    /// Analyze a native binary using the active `gdk-engine`.
    Analyze {
        /// Path to the binary file to analyze.
        binary: PathBuf,

        /// Analysis depth (`fast`, `balanced`, `deep`).
        #[arg(long, value_enum, default_value_t = AnalysisMode::Balanced)]
        mode: AnalysisMode,

        /// Optional worker thread count override.
        #[arg(long, value_name = "N")]
        threads: Option<u32>,

        /// Optional local PDB / symbol file path.
        #[arg(long, value_name = "PATH")]
        pdb: Option<PathBuf>,
    },

    /// Display fast header and metadata summary for a binary or warm session.
    Info {
        /// Optional path to the binary file (omit to query the targeted/active session).
        binary: Option<PathBuf>,
    },

    /// List mapped sections of a binary or warm session.
    Sections {
        /// Optional path to the binary file (omit to query the targeted/active session).
        binary: Option<PathBuf>,
    },

    /// List discovered functions in a binary or warm session.
    Functions {
        /// Optional path to the binary file (omit to query the targeted/active session).
        binary: Option<PathBuf>,

        /// Optional case-insensitive name substring filter.
        #[arg(long, value_name = "TEXT")]
        filter: Option<String>,

        /// Pagination offset.
        #[arg(long, value_name = "N", default_value_t = 0)]
        offset: usize,

        /// Maximum number of functions to return.
        #[arg(long, value_name = "N", default_value_t = 100)]
        limit: usize,
    },

    /// List recovered imports and exports in a binary or warm session.
    Symbols {
        /// Optional path to the binary file (omit to query the targeted/active session).
        binary: Option<PathBuf>,

        /// Filter by symbol kind (`all`, `import`, `export`).
        #[arg(long, value_enum, default_value_t = SymbolKindFilter::All)]
        kind: SymbolKindFilter,

        /// Optional case-insensitive substring filter.
        #[arg(long, value_name = "TEXT")]
        filter: Option<String>,

        /// Maximum number of symbols to return.
        #[arg(long, value_name = "N", default_value_t = 200)]
        limit: usize,
    },

    /// List recovered strings in a binary or warm session.
    Strings {
        /// Optional path to the binary file (omit to query the targeted/active session).
        binary: Option<PathBuf>,

        /// Optional case-insensitive substring filter.
        #[arg(long, value_name = "TEXT")]
        filter: Option<String>,

        /// Minimum string length.
        #[arg(long, value_name = "N", default_value_t = 4)]
        min_len: usize,

        /// Maximum number of strings to return.
        #[arg(long, value_name = "N", default_value_t = 200)]
        limit: usize,
    },

    /// Disassemble a function or address range in a binary or warm session.
    Disasm {
        /// Target address/symbol (session mode) or binary path (when `<target>` is also passed).
        #[arg(value_name = "BINARY_OR_TARGET")]
        first: String,

        /// Hex virtual address (`0x...`), `entry`, or function name (when `<binary>` is first).
        #[arg(value_name = "TARGET")]
        second: Option<String>,

        /// Optional maximum instruction count.
        #[arg(long, value_name = "N")]
        count: Option<usize>,
    },

    /// Lift or decompile a function to Pseudo-C/C++/Rust or IL tiers.
    Decompile(Box<DecompileArgs>),

    /// Lift one or more functions to Low IL (`llil` or `llil-ssa`) with machine diagnostics.
    Lift(Box<LiftArgs>),

    /// Query cross-references to and/or from a virtual address or symbol.
    Xrefs {
        /// Target address/symbol (session mode) or binary path (when `<target>` is also passed).
        #[arg(value_name = "BINARY_OR_TARGET")]
        first: String,

        /// Hex virtual address (`0x...`), `entry`, or function name (when `<binary>` is first).
        #[arg(value_name = "TARGET")]
        second: Option<String>,

        /// Xref direction (`both`, `to`, `from`).
        #[arg(long, value_enum, default_value_t = XrefDirFilter::Both)]
        direction: XrefDirFilter,

        /// Maximum xrefs to return.
        #[arg(long, value_name = "N", default_value_t = 200)]
        limit: u32,
    },

    /// Search for a byte signature in a binary or warm session.
    ///
    /// Patterns can be written in IDA style (`48 89 5C 24 ?? 57`, packed hex, nibble masks
    /// like `?0` / `4?`) or code style (`{ 0x48, 0x89, ?? }`, `[0x48u8, 0x89]`,
    /// `"\x48\x89\x??"`). Scope the scan to a section, a module, or a virtual-address range,
    /// or search the whole binary.
    Search(Box<SearchArgs>),

    /// Diff two binaries by function structure, CFG, call graph, and semantic similarity.
    Diff {
        /// Primary (baseline) binary path.
        primary: PathBuf,

        /// Secondary (target) binary path.
        secondary: PathBuf,

        /// Analysis depth for both binaries.
        #[arg(long, value_enum, default_value_t = AnalysisMode::Fast)]
        mode: AnalysisMode,

        /// Optional worker thread count override.
        #[arg(long, value_name = "N")]
        threads: Option<u32>,

        /// Optional diff status filter.
        #[arg(long, value_enum)]
        status: Option<DiffStatusFilter>,

        /// Optional case-insensitive substring filter on function name, hex address, or algorithm.
        #[arg(long, value_name = "TEXT")]
        filter: Option<String>,

        /// Minimum match confidence in `[0.0, 1.0]`.
        #[arg(long, value_name = "SCORE")]
        min_confidence: Option<f32>,

        /// Disable normalized Low-IL semantic hashing for faster diffing.
        #[arg(long)]
        no_il: bool,

        /// Pagination offset into filtered matches.
        #[arg(long, value_name = "N", default_value_t = 0)]
        offset: usize,

        /// Maximum matched function entries to return.
        #[arg(long, value_name = "N", default_value_t = 100)]
        limit: usize,

        /// Print per-function match rows in human-readable text output.
        #[arg(long)]
        show_matches: bool,
    },

    /// Manage multi-version binary snapshots and symbol recovery.
    Versions {
        #[command(subcommand)]
        action: VersionsCommand,
    },

    /// Inspect local GDK projects.
    Project {
        #[command(subcommand)]
        action: ProjectCommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum ScriptCommand {
    /// Execute a Python script by path, library name, or built-in template name.
    Run(ScriptRunArgs),
    /// Evaluate inline Python code (or `-` / stdin) without creating a temp file.
    Eval(ScriptEvalArgs),
    /// Validate a Python script and register it in the global or active project library.
    Load(ScriptLoadArgs),
    /// List project, global, and built-in scripts with metadata and signatures.
    List,
    /// Scaffold a new typed Python script from a starter template.
    New(ScriptNewArgs),
}

#[derive(Args, Clone, Debug)]
pub struct ScriptRunArgs {
    /// Script path, library name, or built-in template name.
    pub script: String,

    /// Open this binary in a temporary standalone headless session.
    #[arg(long, value_name = "PATH", conflicts_with = "project")]
    pub binary: Option<PathBuf>,

    /// Open this `.gdkp` project in a temporary standalone headless session.
    #[arg(long, value_name = "PATH", conflicts_with = "binary")]
    pub project: Option<PathBuf>,

    /// Python interpreter to run (defaults to `GDK_PYTHON`, then `python3` / `python`).
    #[arg(long, value_name = "EXE", env = "GDK_PYTHON")]
    pub python: Option<String>,

    /// Run through `uv run` and honor PEP 723 inline script dependencies.
    #[arg(long)]
    pub uv: bool,

    /// JSON argument injected via `GDK_SCRIPT_ARGS_JSON` (repeatable `key=value`).
    #[arg(long = "arg", value_name = "KEY=VALUE")]
    pub kv_args: Vec<String>,

    /// Kill the script process tree after this many seconds.
    #[arg(long, value_name = "SECS")]
    pub timeout: Option<u64>,

    /// Arguments passed through to the script after `--`.
    #[arg(last = true, value_name = "SCRIPT_ARG", allow_hyphen_values = true)]
    pub script_args: Vec<String>,
}

#[derive(Args, Clone, Debug)]
pub struct ScriptEvalArgs {
    /// Python source code, or `-` to read from stdin.
    #[arg(default_value = "-", allow_hyphen_values = true)]
    pub code: String,

    /// Open this binary in a temporary standalone headless session.
    #[arg(long, value_name = "PATH", conflicts_with = "project")]
    pub binary: Option<PathBuf>,

    /// Open this `.gdkp` project in a temporary standalone headless session.
    #[arg(long, value_name = "PATH", conflicts_with = "binary")]
    pub project: Option<PathBuf>,

    /// Python interpreter to run (defaults to `GDK_PYTHON`, then `python3` / `python`).
    #[arg(long, value_name = "EXE", env = "GDK_PYTHON")]
    pub python: Option<String>,

    /// Run through `uv run`.
    #[arg(long)]
    pub uv: bool,

    /// JSON argument injected via `GDK_SCRIPT_ARGS_JSON` (repeatable `key=value`).
    #[arg(long = "arg", value_name = "KEY=VALUE")]
    pub kv_args: Vec<String>,

    /// Kill the script process tree after this many seconds.
    #[arg(long, value_name = "SECS")]
    pub timeout: Option<u64>,
}

#[derive(Args, Clone, Debug)]
pub struct ScriptLoadArgs {
    /// Path to the Python script to validate and register.
    pub file: PathBuf,

    /// Registered script name (defaults to `@gdk.script` name or the file stem).
    #[arg(long = "as", value_name = "NAME")]
    pub name: Option<String>,

    /// Register in `<data_dir>/scripts/`.
    #[arg(long, conflicts_with = "project")]
    pub global: bool,

    /// Register in the active project's `<project>/scripts/` directory.
    #[arg(long, conflicts_with = "global")]
    pub project: bool,
}

#[derive(Args, Clone, Debug)]
pub struct ScriptNewArgs {
    /// Script name (also used for the `.py` filename).
    pub name: String,

    /// Starter template to scaffold.
    #[arg(long, value_enum, default_value_t = ScriptTemplate::Blank)]
    pub template: ScriptTemplate,

    /// Create in `<data_dir>/scripts/`.
    #[arg(long, conflicts_with = "project")]
    pub global: bool,

    /// Create in the active project's `<project>/scripts/` directory.
    #[arg(long, conflicts_with = "global")]
    pub project: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ScriptTemplate {
    Decrypt,
    Xrefs,
    Rename,
    Struct,
    Blank,
}

impl ScriptTemplate {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Decrypt => "decrypt",
            Self::Xrefs => "xrefs",
            Self::Rename => "rename",
            Self::Struct => "struct",
            Self::Blank => "blank",
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum EngineCommand {
    /// List locally installed `gdk-engine` versions (and optionally remote releases).
    List {
        /// Also query remote releases from the configured origin.
        #[arg(long)]
        remote: bool,
    },

    /// Download, verify, and install a `gdk-engine` version.
    Install {
        /// Version to install (defaults to `latest`).
        #[arg(default_value = "latest")]
        version: String,

        /// Activate the installed version in `engines/active.json` (enabled by default).
        #[arg(long, value_name = "BOOL", default_value_t = true, action = clap::ArgAction::Set)]
        activate: bool,

        /// Install without changing the active engine version.
        #[arg(long, conflicts_with = "activate")]
        no_activate: bool,
    },

    /// Switch the active `gdk-engine` version (accepts a managed version or `velopack`).
    Use {
        /// Installed version identifier (or `velopack` for the desktop-bundled engine).
        version: String,
    },

    /// Uninstall one or all managed `gdk-engine` versions (keeps GDK data by default).
    Uninstall {
        /// Managed version identifier to remove. Omit with `--all`/`--wipe` or to uninstall the active managed engine.
        #[arg(conflicts_with = "all")]
        version: Option<String>,

        /// Remove all managed `gdk-engine` versions.
        #[arg(long)]
        all: bool,

        /// Wipe all GDK-managed data directories (preserves `projects/` unless `--include-projects` is passed).
        #[arg(long, visible_alias = "purge-data")]
        wipe: bool,

        /// Also delete `<data_dir>/projects` during a `--wipe` factory reset.
        #[arg(long, requires = "wipe")]
        include_projects: bool,

        /// Preview removals without mutating disk or PATH.
        #[arg(long)]
        dry_run: bool,

        /// Gracefully terminate running GDK processes holding file locks before uninstalling.
        #[arg(long)]
        force: bool,
    },

    /// Remove unused non-active managed `gdk-engine` versions.
    Prune {
        /// Keep up to N newest inactive managed engine versions.
        #[arg(long, value_name = "N", default_value_t = 0)]
        keep: usize,
    },
}

#[derive(Subcommand, Debug)]
pub enum DesktopCommand {
    /// List locally installed `gdk-desktop` versions (including Velopack) and optionally remote releases.
    List {
        /// Also query remote releases from the configured origin.
        #[arg(long)]
        remote: bool,
    },

    /// Download, verify, and install a `gdk-desktop` version.
    Install {
        /// Version to install (defaults to `latest`).
        #[arg(default_value = "latest")]
        version: String,

        /// Install side-by-side in `<data_dir>/desktops/<version>/`.
        #[arg(long, conflicts_with = "setup")]
        portable: bool,

        /// Run the native OS / Velopack setup installer when provided.
        #[arg(long, conflicts_with = "portable")]
        setup: bool,

        /// Install without changing the active desktop version.
        #[arg(long)]
        no_activate: bool,
    },

    /// Switch the active `gdk-desktop` version (accepts a managed version or `velopack`).
    Use {
        /// Installed version identifier (or `velopack`).
        version: String,
    },

    /// Uninstall one or all `gdk-desktop` versions (keeps GDK data by default).
    Uninstall {
        /// Version to remove (or `velopack`). Omit when passing `--all` or `--wipe`.
        #[arg(conflicts_with = "all")]
        version: Option<String>,

        /// Remove all managed desktop installations (and uninstall Velopack if present).
        #[arg(long)]
        all: bool,

        /// Wipe all GDK-managed data directories (preserves `projects/` unless `--include-projects` is passed).
        #[arg(long, visible_alias = "purge-data")]
        wipe: bool,

        /// Also delete `<data_dir>/projects` during a `--wipe` factory reset.
        #[arg(long, requires = "wipe")]
        include_projects: bool,

        /// Preview removals without mutating disk or PATH.
        #[arg(long)]
        dry_run: bool,

        /// Gracefully terminate running GDK processes holding file locks before uninstalling.
        #[arg(long)]
        force: bool,
    },

    /// Launch the active (or pinned) `gdk-desktop` executable.
    Launch {
        /// Optional binary or `.gdkp` project path to open.
        target: Option<PathBuf>,

        /// Launch a specific installed desktop version (or `velopack`).
        #[arg(long, value_name = "VERSION")]
        version: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum PluginTemplate {
    Rust,
    Wasm,
    Luau,
}

#[derive(Subcommand, Debug)]
pub enum PluginsCommand {
    /// Search official marketplace plugins.
    Search {
        /// Optional search query matching plugin ID, name, publisher, or description.
        query: Option<String>,

        /// Filter by runtime (`native`, `wasm`, `luau`, `declarative`).
        #[arg(long)]
        runtime: Option<String>,
    },

    /// List installed and/or available marketplace plugins.
    List {
        /// Show locally installed plugins.
        #[arg(long)]
        installed: bool,

        /// Include available plugins from the marketplace catalog.
        #[arg(long)]
        available: bool,
    },

    /// Show detailed metadata for an installed or marketplace plugin.
    Info {
        /// Plugin identifier (e.g. `gdk.windbg`).
        id: String,
    },

    /// Install a plugin by marketplace ID (`id[@version]`), local directory/archive path, or URL.
    Install {
        /// Plugin ID (`id[@version]`), local path, or archive URL.
        spec: String,

        /// Optional allowlist of permitted capabilities (comma-separated or repeated).
        #[arg(long = "allow-capabilities", value_name = "CAP")]
        allow_capabilities: Vec<String>,
    },

    /// Update one or all installed plugins from the marketplace.
    Update {
        /// Plugin ID to update. Omit when passing `--all`.
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        id: Option<String>,

        /// Update all installed marketplace plugins.
        #[arg(long)]
        all: bool,
    },

    /// Archive an installed plugin into `removed-plugins/` (or permanently delete with `--purge`).
    Remove {
        /// Installed plugin identifier.
        id: String,

        /// Permanently delete instead of archiving to `removed-plugins/`.
        #[arg(long)]
        purge: bool,
    },

    /// Enable an installed plugin in shared settings.
    Enable {
        /// Installed plugin identifier.
        id: String,
    },

    /// Disable an installed plugin in shared settings.
    Disable {
        /// Installed plugin identifier.
        id: String,
    },

    /// Scaffold a starter plugin project (`rust`, `wasm`, or `luau`).
    Scaffold {
        /// Plugin identifier (e.g. `example.my-plugin`).
        id: String,

        /// Starter template (`rust`, `wasm`, `luau`).
        #[arg(long, value_enum, default_value_t = PluginTemplate::Rust)]
        template: PluginTemplate,

        /// Target output directory (defaults to `./<id>`).
        #[arg(long, value_name = "PATH")]
        dir: Option<PathBuf>,
    },

    /// Validate a plugin directory or `plugin.json` manifest before install/publish.
    Verify {
        /// Path to a plugin directory or `plugin.json`.
        path: PathBuf,

        /// Require built native entry artifacts to exist on disk.
        #[arg(long)]
        strict: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum AuthCommand {
    /// Authenticate via API key, offline license file, or interactive browser PKCE exchange.
    Login {
        /// Authenticate with an API key or lease token (never echoed).
        #[arg(long, value_name = "KEY", conflicts_with_all = ["license_file", "browser"])]
        api_key: Option<String>,

        /// Import an offline `.gdk-license` file.
        #[arg(long, value_name = "PATH", conflicts_with_all = ["api_key", "browser"])]
        license_file: Option<PathBuf>,

        /// Force interactive browser OAuth PKCE sign-in.
        #[arg(long, conflicts_with_all = ["api_key", "license_file"])]
        browser: bool,

        /// Store `--api-key` locally without contacting the server immediately.
        #[arg(long)]
        offline: bool,
    },

    /// Show active authentication source, license metadata, and seat lease status.
    Status,

    /// List licenses and active leases available to the authenticated account.
    Leases,

    /// Switch the active server lease to another available license.
    Switch {
        /// Target license ID.
        license_id: String,
    },

    /// Release the active server lease (best-effort) and clear local credentials.
    Logout,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCommand {
    /// List configured dot-scoped overrides from `settings.json`.
    List {
        /// Filter keys by dot-scope prefix (e.g. `mcp.` or `network.`).
        #[arg(long)]
        prefix: Option<String>,
    },

    /// Read a dot-scoped setting value (falls back to built-in default when known).
    Get {
        /// Dot-scoped key (e.g. `mcp.port`, `network.enabled`).
        key: String,
    },

    /// Set a dot-scoped setting value in `settings.json`.
    Set {
        /// Dot-scoped key (e.g. `mcp.readOnly`).
        key: String,

        /// Value (parsed as JSON boolean/number/array/object or string).
        value: String,
    },

    /// Remove a dot-scoped override from `settings.json`.
    Unset {
        /// Dot-scoped key to unset.
        key: String,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum McpHost {
    Claude,
    Cursor,
    Codex,
    Antigravity,
    Windsurf,
}

impl McpHost {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::Windsurf => "windsurf",
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum InstallScope {
    User,
    Project,
}

impl InstallScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Project => "project",
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum McpTransport {
    Stdio,
    Http,
}

impl McpTransport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            Self::Http => "http",
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum McpCommand {
    /// Start the GDK Streamable HTTP MCP server backed by the active `gdk-engine`.
    Serve {
        /// Bind host override (defaults to `mcp.host` or `127.0.0.1`).
        #[arg(long)]
        host: Option<String>,

        /// Bind port override (defaults to `mcp.port` or `47325`).
        #[arg(long)]
        port: Option<u16>,

        /// Block mutating MCP tool calls.
        #[arg(long)]
        read_only: bool,

        /// Bridge MCP requests directly into the local headless session daemon's live sessions.
        #[arg(long)]
        daemon: bool,
    },

    /// Run a JSON-RPC 2.0 stdio bridge for MCP clients.
    Stdio {
        /// Upstream GDK MCP HTTP host override.
        #[arg(long)]
        host: Option<String>,

        /// Upstream GDK MCP HTTP port override.
        #[arg(long)]
        port: Option<u16>,

        /// Bridge directly into the local headless session daemon's live sessions.
        #[arg(long)]
        daemon: bool,

        /// Block mutating MCP tool calls when bridged to the daemon.
        #[arg(long)]
        read_only: bool,
    },

    /// Probe the GDK MCP HTTP endpoint and report latency and available tool count.
    Diagnose {
        /// Host override.
        #[arg(long)]
        host: Option<String>,

        /// Port override.
        #[arg(long)]
        port: Option<u16>,
    },

    /// Idempotently register the GDK MCP server in a coding agent host's configuration.
    Install {
        /// Target agent host (`claude`, `cursor`, `codex`, `antigravity`, `windsurf`).
        #[arg(value_enum)]
        host: McpHost,

        /// Config scope (`user` or `project`).
        #[arg(long, value_enum, default_value_t = InstallScope::User)]
        scope: InstallScope,

        /// MCP transport to configure (`stdio` or `http`).
        #[arg(long, value_enum, default_value_t = McpTransport::Stdio)]
        transport: McpTransport,

        /// Preview changes without writing files or creating backups.
        #[arg(long)]
        dry_run: bool,

        /// Explicit override path for the host configuration file.
        #[arg(long, value_name = "PATH")]
        config_path: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum SkillTarget {
    Claude,
    Cursor,
    Codex,
    Antigravity,
    All,
}

impl SkillTarget {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::All => "all",
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum SkillCommand {
    /// Install the official GDK agent skill (`SKILL.md`) for one or all coding agents.
    Install {
        /// Target agent (`claude`, `cursor`, `codex`, `antigravity`, or `all`).
        #[arg(value_enum, default_value_t = SkillTarget::All)]
        target: SkillTarget,

        /// Installation scope (`user` or `project`).
        #[arg(long, value_enum, default_value_t = InstallScope::User)]
        scope: InstallScope,

        /// Preview target paths without writing files or creating backups.
        #[arg(long)]
        dry_run: bool,

        /// Explicit target directory (writes `<dir>/gdk/SKILL.md` or `<dir>` if ending in `SKILL.md`).
        #[arg(long, value_name = "PATH")]
        dir: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
pub enum SelfCommand {
    /// Update the `gdk-cli` binary with SHA-256 verification and atomic swap.
    Update {
        /// Specific `gdk-cli` version to install (defaults to `latest`).
        #[arg(long, default_value = "latest")]
        version: String,

        /// Only check if a newer version is available without replacing the binary.
        #[arg(long)]
        check: bool,
    },

    /// Uninstall the `gdk-cli` binary and clean up PATH registrations (keeps GDK data by default).
    Uninstall {
        /// Wipe all GDK-managed data directories (preserves `projects/` unless `--include-projects` is passed).
        #[arg(long, visible_alias = "purge-data")]
        wipe: bool,

        /// Also delete `<data_dir>/projects` during a `--wipe` factory reset.
        #[arg(long, requires = "wipe")]
        include_projects: bool,

        /// Preview removals without mutating disk or PATH.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum AnalysisMode {
    Fast,
    Balanced,
    Deep,
}

impl AnalysisMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Balanced => "balanced",
            Self::Deep => "deep",
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum SymbolKindFilter {
    All,
    Import,
    Export,
}

#[derive(Args, Clone, Debug)]
pub struct DecompileArgs {
    /// Target address/symbol (session mode) or binary path (when `<target>` is also passed).
    #[arg(value_name = "BINARY_OR_TARGET")]
    pub first: String,

    /// Hex virtual address (`0x...`), `entry`, function name, comma-separated targets, or `all`.
    #[arg(value_name = "TARGET")]
    pub second: Option<String>,

    /// Output tier (`c`, `cpp`, `rust`, `hlil`, `hlil-ssa`, `mlil`, `mlil-ssa`, `llil`, `llil-ssa`). May be repeated.
    #[arg(
        long = "tier",
        value_enum,
        default_values_t = [DecompileTier::C]
    )]
    pub tiers: Vec<DecompileTier>,

    /// Apply structural beautification passes.
    #[arg(long, value_name = "BOOL", default_value_t = true, action = clap::ArgAction::Set)]
    pub beautify: bool,

    /// Emit raw atomic IL micro-ops without presentation-level folding (for LLIL / LLIL-SSA).
    #[arg(long)]
    pub raw: bool,

    /// Maximum functions to decompile when `target` is `all`.
    #[arg(long, value_name = "N", default_value_t = 100)]
    pub limit: usize,

    /// Analysis depth (`fast`, `balanced`, `deep`).
    #[arg(long, value_enum, default_value_t = AnalysisMode::Balanced)]
    pub mode: AnalysisMode,
}

#[derive(Args, Clone, Debug)]
pub struct LiftArgs {
    /// Target address/symbol (session mode) or binary path (when `<target>` is also passed).
    #[arg(value_name = "BINARY_OR_TARGET")]
    pub first: String,

    /// Hex virtual address (`0x...`), `entry`, function name, comma-separated targets, or `all`.
    #[arg(value_name = "TARGET")]
    pub second: Option<String>,

    /// Low IL tier (`llil`, `llil-ssa`). May be repeated.
    #[arg(
        long = "tier",
        value_enum,
        default_values_t = [LiftTier::Llil]
    )]
    pub tiers: Vec<LiftTier>,

    /// Emit raw atomic IL micro-ops without presentation-level folding.
    #[arg(long)]
    pub raw: bool,

    /// Maximum functions to lift when `target` is `all`.
    #[arg(long, value_name = "N", default_value_t = 100)]
    pub limit: usize,

    /// Analysis depth (`fast`, `balanced`, `deep`).
    #[arg(long, value_enum, default_value_t = AnalysisMode::Balanced)]
    pub mode: AnalysisMode,
}

#[derive(Args, Clone, Debug)]
pub struct SearchArgs {
    /// Byte signature: IDA style (`48 89 5C ?? 57`) or code style (`{ 0x48, 0x89, ?? }`, `"\x48\x89\x??"`).
    #[arg(value_name = "PATTERN")]
    pub pattern: String,

    /// Optional path to the binary file (omit to query the targeted/active session).
    #[arg(value_name = "BINARY")]
    pub binary: Option<PathBuf>,

    /// Explicit mask, one byte per pattern byte (`FF` exact, `0F` low nibble, `F0` high nibble, `00` wildcard).
    #[arg(long, value_name = "MASK")]
    pub mask: Option<String>,

    /// How the pattern is interpreted (`auto`, `ida`, `code`).
    #[arg(long, value_enum, default_value_t = SearchFormat::Auto)]
    pub format: SearchFormat,

    /// Restrict the search to a named section, with or without a leading `.`.
    #[arg(
        long,
        value_name = "NAME",
        conflicts_with_all = ["module", "start", "end", "whole_binary"]
    )]
    pub section: Option<String>,

    /// Restrict the search to a module: the image file name for the whole binary, or a section name.
    #[arg(
        long,
        value_name = "NAME",
        conflicts_with_all = ["section", "start", "end", "whole_binary"]
    )]
    pub module: Option<String>,

    /// Inclusive start virtual address of the range to scan (e.g. `0x140001000`).
    #[arg(
        long,
        value_name = "ADDR",
        conflicts_with_all = ["module", "section", "whole_binary"]
    )]
    pub start: Option<String>,

    /// Exclusive end virtual address of the range to scan (e.g. `0x140002000`).
    #[arg(
        long,
        value_name = "ADDR",
        conflicts_with_all = ["module", "section", "whole_binary"]
    )]
    pub end: Option<String>,

    /// Explicitly scan the whole binary (the default when no scope flag is given).
    #[arg(long, conflicts_with_all = ["module", "section", "start", "end"])]
    pub whole_binary: bool,

    /// Maximum number of hits to return.
    #[arg(
        long,
        value_name = "N",
        default_value_t = crate::commands::search::DEFAULT_MAX_HITS,
        visible_alias = "limit"
    )]
    pub max_hits: usize,
}

/// Resolves `(binary, target)` from `(first, second)` positional args.
pub fn split_binary_and_target(first: &str, second: Option<&str>) -> (Option<PathBuf>, String) {
    match second {
        Some(target) => (Some(PathBuf::from(first)), target.to_string()),
        None => (None, first.to_string()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum DebugPolicyArg {
    Off,
    Inspect,
    Allow,
}

impl DebugPolicyArg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Inspect => "inspect",
            Self::Allow => "allow",
        }
    }

    pub const fn to_policy(self) -> gdk_install::DebugAccessPolicy {
        match self {
            Self::Off => gdk_install::DebugAccessPolicy::Off,
            Self::Inspect => gdk_install::DebugAccessPolicy::Inspect,
            Self::Allow => gdk_install::DebugAccessPolicy::Allow,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum AttachShell {
    #[default]
    Auto,
    Sh,
    Bash,
    Zsh,
    Fish,
    Powershell,
}

#[derive(Subcommand, Debug)]
pub enum SessionCommand {
    /// List active headless and Desktop sessions (alias for `gdk sessions`).
    List,

    /// Connect to a running headless or Desktop session, inspect its live workspace and debugger state, and optionally emit a shell-local `GDK_SESSION` export.
    #[command(visible_aliases = ["status", "inspect"])]
    Attach {
        /// Session selector (`desktop`, session ID, or alias). Defaults to `--session`, `GDK_SESSION`, or the sole active session.
        target: Option<String>,

        /// Print only the shell-local `GDK_SESSION` export statement (for `eval` / `Invoke-Expression`).
        #[arg(long)]
        env: bool,

        /// Shell syntax used for `--env` export formatting (`auto`, `sh`, `bash`, `zsh`, `fish`, `powershell`).
        #[arg(long, value_enum, default_value_t = AttachShell::Auto)]
        shell: AttachShell,

        /// Include vector, float, debug, and system registers in the live debugger snapshot when attached.
        #[arg(long)]
        all_regs: bool,
    },

    /// Fetch the authoritative worker-owned snapshot for a headless or Desktop session.
    Snapshot {
        /// Session selector (`desktop`, session ID, or alias). Defaults to `--session`, `GDK_SESSION`, or the sole active session.
        target: Option<String>,
    },

    /// Replay ordered events after a cursor; gaps return a fresh snapshot automatically.
    Events {
        /// Session selector (`desktop`, session ID, or alias).
        target: Option<String>,

        /// Last event sequence already applied by this client.
        #[arg(long, default_value_t = 0)]
        after: u64,

        /// Maximum events to return in this batch.
        #[arg(long, default_value_t = 256)]
        limit: usize,
    },

    /// List worker-owned jobs, including native agent and swarm jobs.
    Jobs {
        /// Session selector (`desktop`, session ID, or alias).
        target: Option<String>,
    },

    /// Submit an asynchronous worker-owned job (for example `decompile`).
    JobSubmit {
        /// Job kind (`decompile`).
        kind: String,

        /// Target address or symbol for the job.
        target: String,

        /// Optional decompiler tier (`c`, `cpp`, `rust`, `hlil`, `mlil`, `llil`).
        #[arg(long)]
        tier: Option<String>,

        /// Idempotency key; retrying the same value returns the original job.
        #[arg(long = "request-id")]
        request_id: Option<String>,

        /// Session selector (`desktop`, session ID, or alias).
        #[arg(long = "target-session", value_name = "ID|NAME|desktop")]
        session_target: Option<String>,
    },

    /// Stop one worker-owned job without detaching or ending the session.
    JobStop {
        /// Job identifier returned by `job-submit` or listed by `jobs`.
        job_id: String,

        /// Exact run identifier; omitted selects the current run.
        #[arg(long = "run")]
        run_id: Option<u64>,

        /// Session selector (`desktop`, session ID, or alias).
        #[arg(long = "target-session", value_name = "ID|NAME|desktop")]
        session_target: Option<String>,
    },

    /// Request a pause at the next safe checkpoint without ending the run.
    JobPause {
        /// Job identifier returned by `job-submit` or listed by `jobs`.
        job_id: String,

        /// Exact run identifier; omitted selects the current run.
        #[arg(long = "run")]
        run_id: Option<u64>,

        /// Session selector (`desktop`, session ID, or alias).
        #[arg(long = "target-session", value_name = "ID|NAME|desktop")]
        session_target: Option<String>,
    },

    /// Resume the same paused run from its last safe checkpoint.
    JobResume {
        /// Job identifier returned by `job-submit` or listed by `jobs`.
        job_id: String,

        /// Exact run identifier; omitted selects the current run.
        #[arg(long = "run")]
        run_id: Option<u64>,

        /// Session selector (`desktop`, session ID, or alias).
        #[arg(long = "target-session", value_name = "ID|NAME|desktop")]
        session_target: Option<String>,
    },

    /// Read authoritative state, phase, and progress for one worker-owned job.
    JobStatus {
        /// Job identifier returned by `job-submit` or listed by `jobs`.
        job_id: String,

        /// Exact run identifier; omitted inspects the current run.
        #[arg(long = "run")]
        run_id: Option<u64>,

        /// Session selector (`desktop`, session ID, or alias).
        #[arg(long = "target-session", value_name = "ID|NAME|desktop")]
        session_target: Option<String>,
    },

    /// Detach this client lease while leaving worker jobs, edits, and the session alive.
    Detach {
        /// Session selector (`desktop`, session ID, or alias).
        target: Option<String>,

        /// Explicit attachment lease ID (defaults to `GDK_CLIENT_ID` or `cli-<pid>`).
        #[arg(long = "client-id")]
        client_id: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum DaemonCommand {
    /// Show whether the local headless session daemon is running, its PID, and open session counts.
    Status,

    /// Explicitly start the background headless session daemon if not already running.
    Start {
        /// Idle auto-exit timeout in seconds once 0 sessions remain (default: 300).
        #[arg(long = "idle-timeout", value_name = "SECS")]
        idle_timeout: Option<u64>,
    },

    /// Gracefully stop the local session daemon and its workers.
    Stop {
        /// Force stop even when sessions have unsaved edits.
        #[arg(long)]
        force: bool,
    },

    /// Internal foreground daemon event loop (auto-spawned by `gdk`).
    #[command(hide = true)]
    Serve {
        #[arg(long = "idle-timeout")]
        idle_timeout: Option<u64>,
    },

    /// Internal isolated session worker process (spawned by the daemon).
    #[command(hide = true)]
    Worker {
        #[arg(long = "session-id")]
        session_id: String,

        #[arg(long)]
        target: PathBuf,

        #[arg(long, value_enum, default_value_t = AnalysisMode::Balanced)]
        mode: AnalysisMode,

        #[arg(long)]
        threads: Option<u32>,

        #[arg(long)]
        pdb: Option<PathBuf>,

        #[arg(long)]
        read_only: bool,

        #[arg(long = "debug-policy", default_value = "inspect")]
        debug_policy: String,

        #[arg(long = "allow-debug-launch")]
        allow_debug_launch: bool,

        #[arg(long = "allow-debug-attach")]
        allow_debug_attach: bool,

        #[arg(long = "parent-pid")]
        parent_pid: Option<u32>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CommentPlacementArg {
    Above,
    Inline,
    Below,
}

impl CommentPlacementArg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Above => "above",
            Self::Inline => "inline",
            Self::Below => "below",
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum BookmarkCommand {
    /// Add a bookmark at `<target>` with `<label>`.
    Add {
        /// Hex virtual address (`0x...`), `entry`, or symbol name.
        target: String,

        /// Bookmark label.
        label: String,
    },

    /// List bookmarks in the targeted headless session.
    List,

    /// Remove bookmarks matching `<target>` (address or label).
    Remove {
        /// Bookmark label or virtual address.
        target: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum DecompileTier {
    C,
    Cpp,
    Rust,
    Hlil,
    #[value(name = "hlil-ssa")]
    HlilSsa,
    Mlil,
    #[value(name = "mlil-ssa")]
    MlilSsa,
    Llil,
    #[value(name = "llil-ssa")]
    LlilSsa,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum LiftTier {
    Llil,
    #[value(name = "llil-ssa")]
    LlilSsa,
}

impl LiftTier {
    pub const fn to_decompile_tier(self) -> DecompileTier {
        match self {
            Self::Llil => DecompileTier::Llil,
            Self::LlilSsa => DecompileTier::LlilSsa,
        }
    }
}

impl DecompileTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Rust => "rust",
            Self::Hlil => "hlil",
            Self::HlilSsa => "hlil-ssa",
            Self::Mlil => "mlil",
            Self::MlilSsa => "mlil-ssa",
            Self::Llil => "llil",
            Self::LlilSsa => "llil-ssa",
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum XrefDirFilter {
    Both,
    To,
    From,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum SearchFormat {
    /// Detect IDA or code style from the pattern itself.
    #[default]
    Auto,
    /// IDA style: space-separated or packed hex bytes and wildcards (`48 89 5C ?? 57`).
    Ida,
    /// Code style: `{ 0x48, 0x89, ?? }`, `[0x48, 0x89]`, or `"\x48\x89\x??"`.
    Code,
}

impl SearchFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ida => "ida",
            Self::Code => "code",
        }
    }

    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        match key.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Some(Self::Auto),
            "ida" => Some(Self::Ida),
            "code" => Some(Self::Code),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum DiffStatusFilter {
    Identical,
    Modified,
    Added,
    Removed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum RecoveryPresetArg {
    FastPatch,
    Balanced,
    DeepObfuscated,
    Conservative,
}

impl RecoveryPresetArg {
    pub const fn as_key(self) -> &'static str {
        match self {
            Self::FastPatch => "fast_patch",
            Self::Balanced => "balanced",
            Self::DeepObfuscated => "deep_obfuscated",
            Self::Conservative => "conservative",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum RecoveryScopeArg {
    AnnotatedOnly,
    FullBinary,
}

impl RecoveryScopeArg {
    pub const fn as_key(self) -> &'static str {
        match self {
            Self::AnnotatedOnly => "annotated_only",
            Self::FullBinary => "full_binary",
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum VersionsCommand {
    /// List tracked binary lineages and version snapshots in a project.
    List {
        /// Project name or `.gdkp` file/directory path.
        project: String,

        /// Optional binary lineage ID filter.
        #[arg(long, value_name = "ID")]
        lineage: Option<String>,
    },

    /// Commit an immutable binary version snapshot with `.warp`/`.sig`/`.gdkf` signature packs.
    Commit {
        /// Project name or `.gdkp` file/directory path.
        project: String,

        /// Path to the binary to snapshot.
        binary: PathBuf,

        /// Optional logical binary lineage ID (defaults to sanitized filename).
        #[arg(long, value_name = "ID")]
        lineage: Option<String>,

        /// Optional human-readable build or release tag.
        #[arg(long)]
        tag: Option<String>,

        /// Optional commit notes.
        #[arg(long)]
        notes: Option<String>,

        /// Skip automatic `.warp`/`.sig`/`.gdkf` recovery signature pack generation.
        #[arg(long)]
        no_signatures: bool,
    },

    /// Diff annotations and metadata between two committed binary snapshots.
    Diff {
        /// Project name or `.gdkp` file/directory path.
        project: String,

        /// Baseline version ref (e.g. `v1`, `HEAD~1`, tag, or version ID prefix).
        #[arg(long, value_name = "REF")]
        from: String,

        /// Target version ref (e.g. `v2`, `HEAD`, tag, or version ID prefix).
        #[arg(long, value_name = "REF")]
        to: String,

        /// Optional binary lineage ID.
        #[arg(long, value_name = "ID")]
        lineage: Option<String>,
    },

    /// Recover and optionally apply annotations from a baseline snapshot or binary onto a newer build.
    Recover {
        /// Target (newer) binary path.
        target: PathBuf,

        /// Optional baseline binary path for full-analysis matching.
        #[arg(long, value_name = "PATH")]
        baseline: Option<PathBuf>,

        /// Optional project name or `.gdkp` path containing committed version snapshots.
        #[arg(long)]
        project: Option<String>,

        /// Optional binary lineage ID in the project version store.
        #[arg(long, value_name = "ID")]
        lineage: Option<String>,

        /// Baseline snapshot ref (`HEAD`, `v1`, tag, or commit ID prefix).
        #[arg(long, value_name = "REF", default_value = "HEAD")]
        from: String,

        /// Recovery pipeline preset.
        #[arg(long, value_enum, default_value_t = RecoveryPresetArg::Balanced)]
        preset: RecoveryPresetArg,

        /// Matching scope.
        #[arg(long, value_enum)]
        scope: Option<RecoveryScopeArg>,

        /// Disable automatic plugin semantic anchor hooks during recovery.
        #[arg(long)]
        no_plugin_anchors: bool,

        /// Apply auto-accepted function names and annotations onto the target project/binary.
        #[arg(long)]
        apply: bool,

        /// Maximum match entries to return.
        #[arg(long, value_name = "N", default_value_t = 200)]
        limit: usize,
    },
}

#[derive(Subcommand, Debug)]
pub enum ProjectCommand {
    /// List local GDK projects stored under `<data_dir>/projects/`.
    List,

    /// Show metadata for a local GDK project by name or `.gdkp` path.
    Info {
        /// Project name or `.gdkp` file/directory path.
        target: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum DbgCommand {
    /// List installed debugger backend engines and capabilities.
    Engines,

    /// Attach to a running process by PID or executable name.
    Attach {
        /// Target PID (decimal or `0x...`) or process name.
        target: String,

        /// Specific debugger engine ID (e.g. `windbg`, `gdb`, `lldb`).
        #[arg(long, value_name = "ENGINE")]
        engine: Option<String>,

        /// Non-invasive attach (live memory/modules inspection without suspending threads).
        #[arg(long)]
        minimal: bool,
    },

    /// Launch an executable under the debugger.
    Launch {
        /// Path to the executable to launch.
        path: PathBuf,

        /// Arguments passed to the target executable (repeatable: `--args a --args b`).
        #[arg(long = "args", value_name = "ARG", allow_hyphen_values = true)]
        args: Vec<String>,

        /// Working directory for the launched process.
        #[arg(long, value_name = "DIR")]
        cwd: Option<PathBuf>,

        /// Break on initial process entry/loader breakpoint.
        #[arg(long)]
        break_on_entry: bool,

        /// Specific debugger engine ID (e.g. `windbg`, `gdb`, `lldb`).
        #[arg(long, value_name = "ENGINE")]
        engine: Option<String>,
    },

    /// Connect to a remote debugging server URI.
    Connect {
        /// Remote debugger URI (e.g. `tcp:port=5005,server=127.0.0.1`).
        uri: String,

        /// Specific debugger engine ID.
        #[arg(long, value_name = "ENGINE")]
        engine: Option<String>,
    },

    /// Open a crash dump or core file for post-mortem debugging.
    Dump {
        /// Path to the crash dump or core file.
        path: PathBuf,

        /// Optional symbol search path.
        #[arg(long, value_name = "PATH")]
        symbol_path: Option<String>,

        /// Specific debugger engine ID.
        #[arg(long, value_name = "ENGINE")]
        engine: Option<String>,
    },

    /// Detach cleanly from the active debug target.
    Detach,

    /// Terminate the active debug target process.
    Terminate,

    /// Manage breakpoints and hardware watchpoints (`add`, `list`, `remove`, `enable`, `disable`).
    Bp {
        #[command(subcommand)]
        action: DbgBpCommand,
    },

    /// Resume execution of a paused debug target.
    #[command(visible_aliases = ["c", "cont"])]
    Continue {
        /// Block until the target stops again (breakpoint, exception, or exit).
        #[arg(long)]
        wait: bool,

        /// Maximum wait duration when `--wait` is set (e.g. `30s`, `500ms`, `2m`).
        #[arg(long, value_name = "DUR")]
        timeout: Option<String>,

        /// Include vector, float, debug, and system registers in the stop snapshot.
        #[arg(long)]
        all_regs: bool,
    },

    /// Asynchronously pause/break a running debug target.
    #[command(visible_alias = "pause")]
    Break {
        /// Include vector, float, debug, and system registers in the stop snapshot.
        #[arg(long)]
        all_regs: bool,
    },

    /// Step execution (`in`, `over`, `out`).
    Step {
        /// Step direction (`in`, `over`, `out`).
        #[arg(value_enum)]
        kind: DbgStepKind,

        /// Optional thread ID to step.
        #[arg(long, value_name = "ID")]
        thread: Option<u64>,

        /// Include vector, float, debug, and system registers in the stop snapshot.
        #[arg(long)]
        all_regs: bool,
    },

    /// Wait for the next stop event from a running target.
    Wait {
        /// Maximum wait duration (e.g. `30s`, `500ms`, `2m`; default `30s`).
        #[arg(long, value_name = "DUR")]
        timeout: Option<String>,

        /// Include vector, float, debug, and system registers in the stop snapshot.
        #[arg(long)]
        all_regs: bool,
    },

    /// Show current debugger status, execution state, active thread, IP, registers, stack, and disassembly.
    Status {
        /// Include vector, float, debug, and system registers in the stop snapshot.
        #[arg(long)]
        all_regs: bool,
    },

    /// Read CPU registers for the active or specified thread.
    Regs {
        /// Register category (`gp`, `fp`, `vec`, `debug`, `sys`, `all`).
        #[arg(long, value_enum, default_value_t = DbgRegCategory::Gp)]
        category: DbgRegCategory,

        /// Optional thread ID.
        #[arg(long, value_name = "ID")]
        thread: Option<u64>,
    },

    /// Write a value to a CPU register.
    #[command(name = "reg-set")]
    RegSet {
        /// Register name (e.g. `rax`, `rip`).
        name: String,

        /// New value (hex `0x...` or decimal).
        value: String,

        /// Optional thread ID.
        #[arg(long, value_name = "ID")]
        thread: Option<u64>,
    },

    /// Read, write, or list target virtual memory (`read`, `write`, `regions`).
    Mem {
        #[command(subcommand)]
        action: DbgMemCommand,
    },

    /// Unwind stack frames (backtrace) for the active or specified thread.
    #[command(visible_alias = "backtrace")]
    Bt {
        /// Maximum number of stack frames to unwind.
        #[arg(long, value_name = "N", default_value_t = 64)]
        max_frames: usize,

        /// Optional thread ID.
        #[arg(long, value_name = "ID")]
        thread: Option<u64>,
    },

    /// List threads in the debug target.
    Threads,

    /// Select the active thread context by ID.
    Thread {
        /// Target thread ID.
        id: u64,
    },

    /// List loaded modules in the debug target.
    Modules,

    /// Evaluate a backend-native debugger expression.
    Eval {
        /// Expression to evaluate.
        expression: String,

        /// Optional thread ID context.
        #[arg(long, value_name = "ID")]
        thread: Option<u64>,
    },

    /// Execute a native debugger console command (e.g. `lm`, `!peb`).
    Exec {
        /// Native debugger command text.
        command: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum DbgBpCommand {
    /// Add a software breakpoint, hardware breakpoint, or watchpoint.
    Add {
        /// Target live VA, static VA, or symbol name (`0x...`, `entry`, `main`, `mod!sym`).
        target: String,

        /// Hardware execute breakpoint.
        #[arg(long, conflicts_with_all = ["read", "write", "rw"])]
        hw: bool,

        /// Hardware read/access watchpoint.
        #[arg(long, conflicts_with_all = ["hw", "write", "rw"])]
        read: bool,

        /// Hardware write watchpoint.
        #[arg(long, conflicts_with_all = ["hw", "read", "rw"])]
        write: bool,

        /// Hardware read/write watchpoint.
        #[arg(long, conflicts_with_all = ["hw", "read", "write"])]
        rw: bool,

        /// Watchpoint size in bytes (1, 2, 4, or 8).
        #[arg(long, value_name = "N", default_value_t = 1)]
        size: u32,

        /// Optional breakpoint condition expression.
        #[arg(long = "cond", value_name = "EXPR")]
        cond: Option<String>,

        /// Treat `<target>` as a static image VA and rebase across ASLR to live VA.
        #[arg(long = "static")]
        is_static: bool,
    },

    /// List all installed breakpoints and watchpoints.
    List,

    /// Remove a breakpoint by ID.
    Remove {
        /// Breakpoint ID.
        id: u64,
    },

    /// Enable an installed breakpoint by ID.
    Enable {
        /// Breakpoint ID.
        id: u64,
    },

    /// Disable an installed breakpoint by ID.
    Disable {
        /// Breakpoint ID.
        id: u64,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum DbgStepKind {
    #[value(name = "in", alias = "into")]
    In,
    Over,
    Out,
}

impl DbgStepKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Over => "over",
            Self::Out => "out",
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum DbgRegCategory {
    Gp,
    Fp,
    Vec,
    Debug,
    Sys,
    All,
}

impl DbgRegCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gp => "gp",
            Self::Fp => "fp",
            Self::Vec => "vec",
            Self::Debug => "debug",
            Self::Sys => "sys",
            Self::All => "all",
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum DbgMemFormat {
    Hex,
    Raw,
    Ascii,
}

impl DbgMemFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hex => "hex",
            Self::Raw => "raw",
            Self::Ascii => "ascii",
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum DbgMemCommand {
    /// Read target virtual memory.
    Read {
        /// Target address or symbol (`0x...`, `entry`, symbol name).
        addr: String,

        /// Number of bytes to read.
        size: usize,

        /// Output display format (`hex`, `raw`, `ascii`).
        #[arg(long, value_enum, default_value_t = DbgMemFormat::Hex)]
        format: DbgMemFormat,

        /// Treat `<addr>` as a static image VA and rebase across ASLR to live VA.
        #[arg(long = "static")]
        is_static: bool,
    },

    /// Write hex bytes into target virtual memory.
    Write {
        /// Target address or symbol.
        addr: String,

        /// Hex byte string (e.g. `9090` or `"90 90"`).
        hex: String,

        /// Treat `<addr>` as a static image VA and rebase across ASLR to live VA.
        #[arg(long = "static")]
        is_static: bool,
    },

    /// List virtual memory regions and page protections.
    Regions,
}

impl Commands {
    /// Returns the canonical dot-separated identifier for the active subcommand.
    pub fn canonical_id(&self) -> &'static str {
        match self {
            Self::Commands => "commands",
            Self::Guide { topic } => {
                if topic
                    .as_deref()
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("list"))
                {
                    "guide.list"
                } else {
                    "guide"
                }
            }
            Self::Open { .. } => "open",
            Self::Sessions => "sessions",
            Self::Session { action } => match action {
                SessionCommand::List => "sessions",
                SessionCommand::Attach { .. } => "session.attach",
                SessionCommand::Snapshot { .. } => "session.snapshot",
                SessionCommand::Events { .. } => "session.events",
                SessionCommand::Jobs { .. } => "session.jobs",
                SessionCommand::JobSubmit { .. } => "session.job-submit",
                SessionCommand::JobStop { .. } => "session.job-stop",
                SessionCommand::JobPause { .. } => "session.job-pause",
                SessionCommand::JobResume { .. } => "session.job-resume",
                SessionCommand::JobStatus { .. } => "session.job-status",
                SessionCommand::Detach { .. } => "session.detach",
            },
            Self::Save { .. } => "save",
            Self::Close { .. } => "close",
            Self::Daemon { action } => match action {
                DaemonCommand::Status => "daemon.status",
                DaemonCommand::Start { .. } => "daemon.start",
                DaemonCommand::Stop { .. } => "daemon.stop",
                DaemonCommand::Serve { .. } => "daemon.serve",
                DaemonCommand::Worker { .. } => "daemon.worker",
            },
            Self::Rename { .. } => "rename",
            Self::Comment { .. } => "comment",
            Self::Sig { .. } => "sig",
            Self::Type { .. } => "type",
            Self::Bookmark { action } => match action {
                BookmarkCommand::Add { .. } => "bookmark.add",
                BookmarkCommand::List => "bookmark.list",
                BookmarkCommand::Remove { .. } => "bookmark.remove",
            },
            Self::ImportTypes { .. } => "import-types",
            Self::Script { action } => match action {
                ScriptCommand::Run(_) => "script.run",
                ScriptCommand::Eval(_) => "script.eval",
                ScriptCommand::Load(_) => "script.load",
                ScriptCommand::List => "script.list",
                ScriptCommand::New(_) => "script.new",
            },
            Self::Plugin { .. } => "p",
            Self::Call { .. } => "call",
            Self::Dbg { action } => match action {
                DbgCommand::Engines => "dbg.engines",
                DbgCommand::Attach { .. } => "dbg.attach",
                DbgCommand::Launch { .. } => "dbg.launch",
                DbgCommand::Connect { .. } => "dbg.connect",
                DbgCommand::Dump { .. } => "dbg.dump",
                DbgCommand::Detach => "dbg.detach",
                DbgCommand::Terminate => "dbg.terminate",
                DbgCommand::Bp { action } => match action {
                    DbgBpCommand::Add { .. } => "dbg.bp.add",
                    DbgBpCommand::List => "dbg.bp.list",
                    DbgBpCommand::Remove { .. } => "dbg.bp.remove",
                    DbgBpCommand::Enable { .. } => "dbg.bp.enable",
                    DbgBpCommand::Disable { .. } => "dbg.bp.disable",
                },
                DbgCommand::Continue { .. } => "dbg.continue",
                DbgCommand::Break { .. } => "dbg.break",
                DbgCommand::Step { .. } => "dbg.step",
                DbgCommand::Wait { .. } => "dbg.wait",
                DbgCommand::Status { .. } => "dbg.status",
                DbgCommand::Regs { .. } => "dbg.regs",
                DbgCommand::RegSet { .. } => "dbg.reg-set",
                DbgCommand::Mem { action } => match action {
                    DbgMemCommand::Read { .. } => "dbg.mem.read",
                    DbgMemCommand::Write { .. } => "dbg.mem.write",
                    DbgMemCommand::Regions => "dbg.mem.regions",
                },
                DbgCommand::Bt { .. } => "dbg.bt",
                DbgCommand::Threads => "dbg.threads",
                DbgCommand::Thread { .. } => "dbg.thread",
                DbgCommand::Modules => "dbg.modules",
                DbgCommand::Eval { .. } => "dbg.eval",
                DbgCommand::Exec { .. } => "dbg.exec",
            },
            Self::Schema { .. } => "schema",
            Self::Completions { .. } => "completions",
            Self::Version => "version",
            Self::Engine { action } => match action {
                EngineCommand::List { .. } => "engine.list",
                EngineCommand::Install { .. } => "engine.install",
                EngineCommand::Use { .. } => "engine.use",
                EngineCommand::Uninstall { .. } => "engine.uninstall",
                EngineCommand::Prune { .. } => "engine.prune",
            },
            Self::Desktop { action } => match action {
                DesktopCommand::List { .. } => "desktop.list",
                DesktopCommand::Install { .. } => "desktop.install",
                DesktopCommand::Use { .. } => "desktop.use",
                DesktopCommand::Uninstall { .. } => "desktop.uninstall",
                DesktopCommand::Launch { .. } => "desktop.launch",
            },
            Self::Plugins { action } => match action {
                PluginsCommand::Search { .. } => "plugins.search",
                PluginsCommand::List { .. } => "plugins.list",
                PluginsCommand::Info { .. } => "plugins.info",
                PluginsCommand::Install { .. } => "plugins.install",
                PluginsCommand::Update { .. } => "plugins.update",
                PluginsCommand::Remove { .. } => "plugins.remove",
                PluginsCommand::Enable { .. } => "plugins.enable",
                PluginsCommand::Disable { .. } => "plugins.disable",
                PluginsCommand::Scaffold { .. } => "plugins.scaffold",
                PluginsCommand::Verify { .. } => "plugins.verify",
            },
            Self::Auth { action } => match action {
                AuthCommand::Login { .. } => "auth.login",
                AuthCommand::Status => "auth.status",
                AuthCommand::Leases => "auth.leases",
                AuthCommand::Switch { .. } => "auth.switch",
                AuthCommand::Logout => "auth.logout",
            },
            Self::Config { action } => match action {
                ConfigCommand::List { .. } => "config.list",
                ConfigCommand::Get { .. } => "config.get",
                ConfigCommand::Set { .. } => "config.set",
                ConfigCommand::Unset { .. } => "config.unset",
            },
            Self::Doctor { .. } => "doctor",
            Self::Mcp { action } => match action {
                McpCommand::Serve { .. } => "mcp.serve",
                McpCommand::Stdio { .. } => "mcp.stdio",
                McpCommand::Diagnose { .. } => "mcp.diagnose",
                McpCommand::Install { .. } => "mcp.install",
            },
            Self::Skill { action } => match action {
                SkillCommand::Install { .. } => "skill.install",
            },
            Self::Update { .. } => "update",
            Self::SelfCmd { action } => match action {
                SelfCommand::Update { .. } => "self.update",
                SelfCommand::Uninstall { .. } => "self.uninstall",
            },
            Self::Uninstall { .. } => "uninstall",
            Self::Analyze { .. } => "analyze",
            Self::Info { .. } => "info",
            Self::Sections { .. } => "sections",
            Self::Functions { .. } => "functions",
            Self::Symbols { .. } => "symbols",
            Self::Strings { .. } => "strings",
            Self::Disasm { .. } => "disasm",
            Self::Decompile(_) => "decompile",
            Self::Lift(_) => "lift",
            Self::Xrefs { .. } => "xrefs",
            Self::Search(_) => "search",
            Self::Diff { .. } => "diff",
            Self::Versions { action } => match action {
                VersionsCommand::List { .. } => "versions.list",
                VersionsCommand::Commit { .. } => "versions.commit",
                VersionsCommand::Diff { .. } => "versions.diff",
                VersionsCommand::Recover { .. } => "versions.recover",
            },
            Self::Project { action } => match action {
                ProjectCommand::List => "project.list",
                ProjectCommand::Info { .. } => "project.info",
            },
        }
    }
}
