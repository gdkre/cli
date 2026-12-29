//! Core library for `gdk-cli`.

pub mod cli;
pub mod commands;
pub mod http;
pub mod output;
pub mod schema;
pub mod style;

use std::io;
use std::path::PathBuf;

use clap_complete::generate;
use gdk_install::{DataLayout, VelopackInstall, detect_velopack_install_in_layout};

use crate::cli::{Cli, Commands, GlobalArgs, cli_command};
use crate::output::{CliError, CliExitCode, OutputContext};
use crate::style::ColorWhen;

pub const DEFAULT_ORIGIN: &str = "https://gdk.re";

/// Resolved runtime context derived from global CLI flags and environment variables.
#[derive(Clone, Debug)]
pub struct RuntimeContext {
    pub layout: DataLayout,
    pub isolated_data_dir: bool,
    pub velopack: Option<VelopackInstall>,
    pub engine_override: Option<String>,
    pub engine_path_override: Option<PathBuf>,
    pub origin: String,
    pub output: OutputContext,
}

impl RuntimeContext {
    pub fn from_global(global: &GlobalArgs) -> Self {
        let isolated_data_dir = global
            .data_dir
            .as_deref()
            .is_some_and(|p| !p.as_os_str().is_empty());
        let layout = DataLayout::resolve(global.data_dir.as_deref());
        let velopack = detect_velopack_install_in_layout(&layout, isolated_data_dir);
        let origin = global
            .origin
            .as_deref()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| DEFAULT_ORIGIN.to_string());
        let engine_override = global
            .engine_version
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToString::to_string);
        let engine_path_override = global
            .engine_path
            .as_deref()
            .filter(|p| !p.as_os_str().is_empty())
            .map(PathBuf::from);
        Self {
            layout,
            isolated_data_dir,
            velopack,
            engine_override,
            engine_path_override,
            origin,
            output: OutputContext {
                json: global.json,
                quiet: global.quiet,
                non_interactive: global.non_interactive,
                color: if global.json {
                    ColorWhen::Never
                } else {
                    global.color
                },
            },
        }
    }
}

/// Executes a parsed `Cli` invocation and returns the deterministic exit code.
pub fn run(cli: Cli) -> CliExitCode {
    let ctx = RuntimeContext::from_global(&cli.global);
    let command_id = cli.command.canonical_id();
    match dispatch(&ctx, cli.command) {
        Ok(()) => CliExitCode::Success,
        Err(err) => {
            ctx.output.emit_error(command_id, &err);
            err.exit_code
        }
    }
}

fn dispatch(ctx: &RuntimeContext, command: Commands) -> Result<(), CliError> {
    match command {
        Commands::Commands => commands::cmd_commands(ctx),
        Commands::Schema { command } => commands::cmd_schema(ctx, &command),
        Commands::Completions { shell } => {
            let mut cmd = cli_command(ColorWhen::Never);
            let bin_name = cmd.get_name().to_string();
            generate(shell, &mut cmd, bin_name, &mut io::stdout());
            Ok(())
        }
        Commands::Version => commands::cmd_version(ctx),
        Commands::Engine { action } => commands::engine::dispatch(ctx, action),
        Commands::Desktop { action } => commands::desktop::dispatch(ctx, action),
        Commands::Plugins { action } => commands::plugins::dispatch(ctx, action),
        Commands::Auth { action } => commands::auth::dispatch(ctx, action),
        Commands::Config { action } => commands::config::dispatch(ctx, action),
        Commands::Doctor { fix } => commands::doctor::dispatch(ctx, fix),
        Commands::Mcp { action } => commands::mcp::dispatch(ctx, action),
        Commands::Skill { action } => commands::skill::dispatch(ctx, action),
        Commands::Update {
            engine,
            desktop,
            plugins,
            self_cli,
        } => commands::update::dispatch(ctx, engine, desktop, plugins, self_cli),
        Commands::SelfCmd { action } => commands::self_cmd::dispatch(ctx, action),
        Commands::Uninstall {
            keep_cli,
            wipe,
            include_projects,
            clean_integrations,
            dry_run,
            force,
        } => commands::uninstall::cmd_uninstall(
            ctx,
            keep_cli,
            wipe,
            include_projects,
            clean_integrations,
            dry_run,
            force,
        ),
        Commands::Analyze {
            binary,
            mode,
            threads,
            pdb,
        } => commands::dissect::cmd_analyze(ctx, &binary, mode, threads, pdb.as_deref()),
        Commands::Info { binary } => commands::dissect::cmd_info(ctx, &binary),
        Commands::Sections { binary } => commands::dissect::cmd_sections(ctx, &binary),
        Commands::Functions {
            binary,
            filter,
            offset,
            limit,
        } => commands::dissect::cmd_functions(ctx, &binary, filter.as_deref(), offset, limit),
        Commands::Symbols {
            binary,
            kind,
            filter,
            limit,
        } => commands::dissect::cmd_symbols(ctx, &binary, kind, filter.as_deref(), limit),
        Commands::Strings {
            binary,
            filter,
            min_len,
            limit,
        } => commands::dissect::cmd_strings(ctx, &binary, filter.as_deref(), min_len, limit),
        Commands::Disasm {
            binary,
            target,
            count,
        } => commands::dissect::cmd_disasm(ctx, &binary, &target, count),
        Commands::Decompile(args) => commands::dissect::cmd_decompile(
            ctx,
            &args.binary,
            &args.target,
            &args.tiers,
            args.beautify,
            args.raw,
            args.limit,
            args.mode,
        ),
        Commands::Lift(args) => {
            let mapped: Vec<_> = args
                .tiers
                .into_iter()
                .map(|t| t.to_decompile_tier())
                .collect();
            commands::dissect::cmd_lift(
                ctx,
                &args.binary,
                &args.target,
                &mapped,
                args.raw,
                args.limit,
                args.mode,
            )
        }
        Commands::Xrefs {
            binary,
            target,
            direction,
            limit,
        } => commands::dissect::cmd_xrefs(ctx, &binary, &target, direction, limit),
        Commands::Diff {
            primary,
            secondary,
            mode,
            threads,
            status,
            filter,
            min_confidence,
            no_il,
            offset,
            limit,
            show_matches,
        } => commands::dissect::cmd_diff(
            ctx,
            commands::dissect::DiffCommandArgs {
                primary: &primary,
                secondary: &secondary,
                mode,
                threads,
                status_filter: status,
                filter: filter.as_deref(),
                min_confidence,
                enable_il_hashing: !no_il,
                offset,
                limit,
                show_matches,
            },
        ),
        Commands::Versions { action } => commands::versions::dispatch(ctx, action),
        Commands::Project { action } => commands::project::dispatch(ctx, action),
    }
}
