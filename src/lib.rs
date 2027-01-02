//! Core library for `gdk-cli`.

pub mod cli;
pub mod commands;
pub mod http;
pub mod output;
pub mod schema;
pub mod session;
pub mod style;

use std::io;
use std::path::PathBuf;

use clap_complete::generate;
use gdk_install::{DataLayout, VelopackInstall, detect_velopack_install_in_layout};

use crate::cli::{Cli, Commands, GlobalArgs, cli_command, split_binary_and_target};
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
    pub session: Option<String>,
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
        let session = global
            .session
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        Self {
            layout,
            isolated_data_dir,
            velopack,
            engine_override,
            engine_path_override,
            origin,
            session,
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
pub fn run(mut cli: Cli) -> CliExitCode {
    if let Commands::Plugin { ref mut args } = cli.command
        && let Err(err) = commands::plugin_cli::hoist_global_flags(&mut cli.global, args)
    {
        if args
            .iter()
            .take_while(|a| a.as_str() != "--")
            .any(|a| a == "--json")
        {
            cli.global.json = true;
        }
        let ctx = RuntimeContext::from_global(&cli.global);
        ctx.output.emit_error("p", &err);
        return err.exit_code;
    }

    let ctx = RuntimeContext::from_global(&cli.global);
    anstream::ColorChoice::write_global(ctx.output.color.to_anstream_choice());
    let command_id = cli.command.canonical_id();
    match dispatch(&ctx, cli.command) {
        Ok(()) => CliExitCode::Success,
        Err(err) => {
            ctx.output.emit_error(command_id, &err);
            err.exit_code
        }
    }
}

/// Executes a parsed `Cli` invocation and returns the exact process exit code.
///
/// Script commands may forward a child process exit code verbatim instead of
/// collapsing it into the standard CLI exit-code enum.
pub fn run_process(mut cli: Cli) -> i32 {
    if let Commands::Plugin { ref mut args } = cli.command
        && let Err(err) = commands::plugin_cli::hoist_global_flags(&mut cli.global, args)
    {
        if args
            .iter()
            .take_while(|a| a.as_str() != "--")
            .any(|a| a == "--json")
        {
            cli.global.json = true;
        }
        let ctx = RuntimeContext::from_global(&cli.global);
        ctx.output.emit_error("p", &err);
        return err.exit_code.code();
    }

    let ctx = RuntimeContext::from_global(&cli.global);
    anstream::ColorChoice::write_global(ctx.output.color.to_anstream_choice());
    let command_id = cli.command.canonical_id();
    match dispatch(&ctx, cli.command) {
        Ok(()) => 0,
        Err(err) if err.code == "script_exit" => err
            .details
            .as_ref()
            .and_then(|details| details.get("exit_code"))
            .and_then(serde_json::Value::as_i64)
            .map_or_else(|| err.exit_code.code(), |code| code as i32),
        Err(err) => {
            ctx.output.emit_error(command_id, &err);
            err.exit_code.code()
        }
    }
}

fn dispatch(ctx: &RuntimeContext, command: Commands) -> Result<(), CliError> {
    match command {
        Commands::Commands => commands::cmd_commands(ctx),
        Commands::Guide { topic } => commands::guide::cmd_guide(ctx, topic.as_deref()),
        Commands::Open {
            target,
            name,
            mode,
            threads,
            pdb,
            read_only,
            debug_policy,
            allow_debug,
            allow_debug_launch,
            allow_debug_attach,
            new_session,
        } => commands::session_cmd::cmd_open(
            ctx,
            commands::session_cmd::OpenSessionOptions {
                target: &target,
                name: name.as_deref(),
                mode,
                threads,
                pdb: pdb.as_deref(),
                read_only,
                debug_policy,
                allow_debug,
                allow_debug_launch,
                allow_debug_attach,
                new_session,
            },
        ),
        Commands::Sessions => commands::session_cmd::cmd_sessions(ctx),
        Commands::Session { action } => commands::session_cmd::dispatch_session(ctx, action),
        Commands::Save { out, force } => {
            commands::session_cmd::cmd_save(ctx, out.as_deref(), force)
        }
        Commands::Close {
            all,
            save,
            discard,
            out,
        } => commands::session_cmd::cmd_close(ctx, all, save, discard, out.as_deref()),
        Commands::Daemon { action } => commands::session_cmd::dispatch_daemon(ctx, action),
        Commands::Rename {
            target,
            new_name,
            local,
        } => commands::session_cmd::cmd_rename(ctx, &target, &new_name, local.as_deref()),
        Commands::Comment {
            addr,
            text,
            placement,
        } => commands::session_cmd::cmd_comment(ctx, &addr, &text, placement),
        Commands::Sig { target, signature } => {
            commands::session_cmd::cmd_sig(ctx, &target, &signature)
        }
        Commands::Type {
            target,
            var,
            c_type,
        } => commands::session_cmd::cmd_type(ctx, &target, &var, &c_type),
        Commands::Bookmark { action } => commands::session_cmd::dispatch_bookmark(ctx, action),
        Commands::ImportTypes { header_or_file } => {
            commands::session_cmd::cmd_import_types(ctx, &header_or_file)
        }
        Commands::Script { action } => commands::script::dispatch(ctx, action),
        Commands::Plugin { args } => commands::plugin_cli::cmd_plugin_cli(ctx, &args),
        Commands::Call {
            tool,
            kv_args,
            args_json,
            list,
        } => commands::session_cmd::cmd_call(
            ctx,
            tool.as_deref(),
            args_json.as_deref(),
            &kv_args,
            list,
        ),
        Commands::Dbg { action } => commands::debug::dispatch(ctx, action),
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
        Commands::Info { binary } => commands::dissect::cmd_info(ctx, binary.as_deref()),
        Commands::Sections { binary } => commands::dissect::cmd_sections(ctx, binary.as_deref()),
        Commands::Functions {
            binary,
            filter,
            offset,
            limit,
        } => commands::dissect::cmd_functions(
            ctx,
            binary.as_deref(),
            filter.as_deref(),
            offset,
            limit,
        ),
        Commands::Symbols {
            binary,
            kind,
            filter,
            limit,
        } => commands::dissect::cmd_symbols(ctx, binary.as_deref(), kind, filter.as_deref(), limit),
        Commands::Strings {
            binary,
            filter,
            min_len,
            limit,
        } => commands::dissect::cmd_strings(
            ctx,
            binary.as_deref(),
            filter.as_deref(),
            min_len,
            limit,
        ),
        Commands::Disasm {
            first,
            second,
            count,
        } => {
            let (binary, target) = split_binary_and_target(&first, second.as_deref());
            commands::dissect::cmd_disasm(ctx, binary.as_deref(), &target, count)
        }
        Commands::Decompile(args) => {
            let (binary, target) = split_binary_and_target(&args.first, args.second.as_deref());
            commands::dissect::cmd_decompile(
                ctx,
                binary.as_deref(),
                &target,
                &args.tiers,
                args.beautify,
                args.raw,
                args.limit,
                args.mode,
            )
        }
        Commands::Lift(args) => {
            let (binary, target) = split_binary_and_target(&args.first, args.second.as_deref());
            let mapped: Vec<_> = args
                .tiers
                .into_iter()
                .map(|t| t.to_decompile_tier())
                .collect();
            commands::dissect::cmd_lift(
                ctx,
                binary.as_deref(),
                &target,
                &mapped,
                args.raw,
                args.limit,
                args.mode,
            )
        }
        Commands::Xrefs {
            first,
            second,
            direction,
            limit,
        } => {
            let (binary, target) = split_binary_and_target(&first, second.as_deref());
            commands::dissect::cmd_xrefs(ctx, binary.as_deref(), &target, direction, limit)
        }
        Commands::Search(args) => commands::search::cmd_search(ctx, &args),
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
