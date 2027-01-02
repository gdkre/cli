use std::process::ExitCode;

use clap::FromArgMatches;
use clap::error::ErrorKind;

use gdk_cli::cli::{Cli, cli_command};
use gdk_cli::output::{CliError, CliExitCode, OutputContext};
use gdk_cli::style::ColorWhen;

fn main() -> ExitCode {
    if let Ok(exe) = std::env::current_exe() {
        gdk_install::cleanup_old_executable(&exe);
    }

    let raw_args: Vec<String> = std::env::args().collect();
    let wants_json = raw_args.iter().any(|arg| arg == "--json");
    let wants_quiet = raw_args.iter().any(|arg| arg == "--quiet" || arg == "-q");
    let color = ColorWhen::resolve_early(&raw_args);
    anstream::ColorChoice::write_global(color.to_anstream_choice());

    let parsed = cli_command(color)
        .try_get_matches()
        .and_then(|matches| Cli::from_arg_matches(&matches));

    match parsed {
        Ok(cli) => ExitCode::from(gdk_cli::run_process(cli) as u8),
        Err(err) => {
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                let _ = err.print();
                return ExitCode::from(CliExitCode::Success.code() as u8);
            }
            if wants_json {
                let output = OutputContext {
                    json: true,
                    quiet: wants_quiet,
                    non_interactive: true,
                    color: ColorWhen::Never,
                };
                let cli_err = CliError::invalid_usage(err.to_string().trim().to_string())
                    .with_remediation(
                        "Run `gdk commands --json` to inspect valid commands and flags.",
                    );
                output.emit_error("cli", &cli_err);
            } else {
                let _ = err.print();
            }
            ExitCode::from(CliExitCode::InvalidUsage.code() as u8)
        }
    }
}
