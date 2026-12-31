//! Strict stdout/stderr output discipline and deterministic machine-readable exit codes.

use std::io::{self, Write};

use anstream::AutoStream;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::style::{self, ColorWhen};

/// Deterministic process exit codes for `gdk-cli`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[repr(i32)]
pub enum CliExitCode {
    /// Command completed successfully.
    Success = 0,
    /// Invalid CLI arguments, flags, or usage.
    InvalidUsage = 2,
    /// Authentication or valid license required.
    AuthRequired = 3,
    /// Requested resource, version, symbol, schema, or plugin was not found.
    NotFound = 4,
    /// Engine, runtime, I/O, or analysis failure.
    RuntimeFailure = 5,
}

impl CliExitCode {
    pub const fn code(self) -> i32 {
        self as i32
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::InvalidUsage => "invalid_usage",
            Self::AuthRequired => "auth_required",
            Self::NotFound => "not_found",
            Self::RuntimeFailure => "runtime_failure",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Success => "Command succeeded",
            Self::InvalidUsage => "Invalid CLI arguments or usage",
            Self::AuthRequired => "Authentication or valid license required",
            Self::NotFound => "Requested resource, version, symbol, or plugin not found",
            Self::RuntimeFailure => "Engine, runtime, or analysis failure",
        }
    }

    pub fn all_specs() -> Vec<ExitCodeSpec> {
        [
            Self::Success,
            Self::InvalidUsage,
            Self::AuthRequired,
            Self::NotFound,
            Self::RuntimeFailure,
        ]
        .into_iter()
        .map(|c| ExitCodeSpec {
            code: c.code(),
            name: c.label().to_string(),
            description: c.description().to_string(),
        })
        .collect()
    }
}

/// Machine-readable description of a CLI exit code.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ExitCodeSpec {
    pub code: i32,
    pub name: String,
    pub description: String,
}

/// Structured error returned by command handlers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliError {
    pub exit_code: CliExitCode,
    pub code: String,
    pub message: String,
    pub remediation: Option<String>,
    pub details: Option<serde_json::Value>,
}

impl CliError {
    pub fn invalid_usage(message: impl Into<String>) -> Self {
        Self {
            exit_code: CliExitCode::InvalidUsage,
            code: "invalid_usage".to_string(),
            message: message.into(),
            remediation: None,
            details: None,
        }
    }

    pub fn auth_required(message: impl Into<String>) -> Self {
        Self {
            exit_code: CliExitCode::AuthRequired,
            code: "auth_required".to_string(),
            message: message.into(),
            remediation: Some("Run `gdk auth login` or set `GDK_API_KEY`.".to_string()),
            details: None,
        }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            exit_code: CliExitCode::NotFound,
            code: "not_found".to_string(),
            message: message.into(),
            remediation: None,
            details: None,
        }
    }

    pub fn runtime_failure(message: impl Into<String>) -> Self {
        Self {
            exit_code: CliExitCode::RuntimeFailure,
            code: "runtime_failure".to_string(),
            message: message.into(),
            remediation: None,
            details: None,
        }
    }

    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = code.into();
        self
    }

    pub fn with_remediation(mut self, remediation: impl Into<String>) -> Self {
        self.remediation = Some(remediation.into());
        self
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn from_api_error(err: gdk_api::Error) -> Self {
        match err {
            gdk_api::Error::LicenseRequired | gdk_api::Error::PermissionDenied => {
                Self::auth_required(err.to_string())
            }
            gdk_api::Error::InvalidRequest => Self::invalid_usage(err.to_string()),
            gdk_api::Error::FunctionUnavailable | gdk_api::Error::BinaryUnavailable => {
                Self::not_found(err.to_string())
            }
            _ => Self::runtime_failure(err.to_string()),
        }
    }
}

/// Standard `--json` success envelope emitted on `stdout`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SuccessEnvelope<T> {
    pub ok: bool,
    pub command: String,
    pub data: T,
}

impl<T> SuccessEnvelope<T> {
    pub fn new(command: impl Into<String>, data: T) -> Self {
        Self {
            ok: true,
            command: command.into(),
            data,
        }
    }
}

/// Structured error body inside [`ErrorEnvelope`].
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ErrorPayload {
    pub code: String,
    pub exit_code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

/// Standard `--json` error envelope emitted on `stdout`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ErrorEnvelope {
    pub ok: bool,
    pub command: String,
    pub error: ErrorPayload,
}

impl ErrorEnvelope {
    pub fn from_error(command: impl Into<String>, err: &CliError) -> Self {
        Self {
            ok: false,
            command: command.into(),
            error: ErrorPayload {
                code: err.code.clone(),
                exit_code: err.exit_code.code(),
                message: err.message.clone(),
                remediation: err.remediation.clone(),
                details: err.details.clone(),
            },
        }
    }
}

/// Output writer enforcing strict `stdout` / `stderr` separation.
#[derive(Clone, Copy, Debug)]
pub struct OutputContext {
    pub json: bool,
    pub quiet: bool,
    pub non_interactive: bool,
    pub color: ColorWhen,
}

impl OutputContext {
    fn color_choice(&self) -> anstream::ColorChoice {
        if self.json {
            anstream::ColorChoice::Never
        } else {
            self.color.to_anstream_choice()
        }
    }

    /// Emits a structured JSON success envelope to `stdout`.
    pub fn emit_json<T: Serialize>(&self, command: &str, data: &T) -> Result<(), CliError> {
        let envelope = SuccessEnvelope::new(command, data);
        let serialized = serde_json::to_string_pretty(&envelope)
            .map_err(|e| CliError::runtime_failure(format!("failed to serialize output: {e}")))?;
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{serialized}")
            .map_err(|e| CliError::runtime_failure(format!("failed to write stdout: {e}")))
    }

    /// Emits a raw JSON value directly to `stdout` (used by `gdk schema` without `--json`).
    pub fn emit_raw_json(&self, value: &serde_json::Value) -> Result<(), CliError> {
        let serialized = serde_json::to_string_pretty(value)
            .map_err(|e| CliError::runtime_failure(format!("failed to serialize JSON: {e}")))?;
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{serialized}")
            .map_err(|e| CliError::runtime_failure(format!("failed to write stdout: {e}")))
    }

    /// Writes human-readable text to `stdout` (only call when `!self.json`).
    ///
    /// ANSI styles in `text` are automatically preserved or stripped by `anstream`
    /// based on `--color`, `NO_COLOR`, `CLICOLOR_FORCE`, and terminal capabilities.
    pub fn emit_text(&self, text: &str) -> Result<(), CliError> {
        let mut stdout = AutoStream::new(io::stdout().lock(), self.color_choice());
        writeln!(stdout, "{text}")
            .map_err(|e| CliError::runtime_failure(format!("failed to write stdout: {e}")))
    }

    /// Writes an informational message strictly to `stderr` (suppressed by `--quiet`).
    pub fn log_info(&self, message: &str) {
        if !self.quiet {
            let mut stderr = AutoStream::new(io::stderr().lock(), self.color_choice());
            let _ = writeln!(stderr, "{message}");
        }
    }

    /// Writes a warning strictly to `stderr` (suppressed by `--quiet`).
    pub fn log_warn(&self, message: &str) {
        if !self.quiet {
            let mut stderr = AutoStream::new(io::stderr().lock(), self.color_choice());
            let prefix = style::paint(style::WARNING, "warning:");
            let _ = writeln!(stderr, "{prefix} {message}");
        }
    }

    /// Emits an error either as a JSON envelope on `stdout` (`--json`) or human text on `stderr`.
    pub fn emit_error(&self, command: &str, err: &CliError) {
        if self.json {
            let envelope = ErrorEnvelope::from_error(command, err);
            if let Ok(serialized) = serde_json::to_string_pretty(&envelope) {
                let _ = writeln!(io::stdout().lock(), "{serialized}");
                return;
            }
        }
        let mut stderr = AutoStream::new(io::stderr().lock(), self.color_choice());
        let label = style::paint(style::ERROR, "error");
        let code = style::paint(style::MUTED, format!("[{}]", err.code));
        let _ = writeln!(stderr, "{label} {code}: {}", err.message);
        if let Some(remediation) = &err.remediation {
            let hint = style::paint(style::HINT, "hint:");
            let _ = writeln!(stderr, "{hint} {remediation}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_api_errors_to_deterministic_exit_codes() {
        assert_eq!(
            CliError::from_api_error(gdk_api::Error::LicenseRequired).exit_code,
            CliExitCode::AuthRequired
        );
        assert_eq!(
            CliError::from_api_error(gdk_api::Error::InvalidRequest).exit_code,
            CliExitCode::InvalidUsage
        );
        assert_eq!(
            CliError::from_api_error(gdk_api::Error::FunctionUnavailable).exit_code,
            CliExitCode::NotFound
        );
        assert_eq!(
            CliError::from_api_error(gdk_api::Error::BackendUnavailable).exit_code,
            CliExitCode::RuntimeFailure
        );
    }
}
