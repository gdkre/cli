use std::process::ExitCode;

use clap::Parser;
use clap::error::ErrorKind;

use gdk_cli::cli::Cli;
use gdk_cli::output::{CliError, CliExitCode, OutputContext};

fn main() -> ExitCode {
    if let Ok(exe) = std::env::current_exe() {
        gdk_install::cleanup_old_executable(&exe);
    }

    let raw_args: Vec<String> = std::env::args().collect();
    let wants_json = raw_args.iter().any(|arg| arg == "--json");
    let wants_quiet = raw_args.iter().any(|arg| arg == "--quiet" || arg == "-q");

    match Cli::try_parse() {
        Ok(cli) => ExitCode::from(gdk_cli::run(cli).code() as u8),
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
