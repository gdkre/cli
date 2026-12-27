//! Portable 16-color ANSI terminal styling modeled after the GDK default palette.
//!
//! Uses standard ANSI SGR colors (`anstyle::AnsiColor`) rather than 24-bit RGB
//! sequences or platform-specific virtual console manipulation so output stays
//! legible across Windows `cmd.exe`, Windows Terminal, PowerShell, macOS
//! Terminal, Linux terminals, SSH sessions, and pipes.

use std::fmt;

use anstyle::{AnsiColor, Effects, Style};
use clap::ValueEnum;
use clap::builder::styling::Styles;

/// Controls when ANSI color styling is emitted on terminal streams.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum ColorWhen {
    // Keep variants without `///` doc comments so `clap` prints concise inline
    // `[possible values: auto, always, never]` matching Cargo instead of
    // switching all `--help` screens into multi-line long-help mode.
    #[default]
    Auto,
    Always,
    Never,
}

impl ColorWhen {
    /// Parses a `--color` / `GDK_COLOR` value case-insensitively.
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "always" => Some(Self::Always),
            "never" => Some(Self::Never),
            _ => None,
        }
    }

    /// Resolves color preference from raw argv and environment before full `clap` parsing.
    ///
    /// `--json` always forces [`ColorWhen::Never`] so machine-readable stdout stays pure JSON.
    pub fn resolve_early(raw_args: &[String]) -> Self {
        if raw_args.iter().any(|arg| arg == "--json") {
            return Self::Never;
        }

        let mut resolved: Option<Self> = None;
        let mut iter = raw_args.iter().skip(1);
        while let Some(arg) = iter.next() {
            if arg == "--" {
                break;
            }
            if let Some(value) = arg.strip_prefix("--color=") {
                if let Some(parsed) = Self::parse_str(value) {
                    resolved = Some(parsed);
                }
            } else if arg == "--color"
                && let Some(value) = iter.next()
                && let Some(parsed) = Self::parse_str(value)
            {
                resolved = Some(parsed);
            }
        }

        if let Some(choice) = resolved {
            return choice;
        }

        if let Ok(env_val) = std::env::var("GDK_COLOR")
            && let Some(parsed) = Self::parse_str(&env_val)
        {
            return parsed;
        }

        Self::Auto
    }

    /// Converts to `clap::ColorChoice`.
    pub const fn to_clap_color(self) -> clap::ColorChoice {
        match self {
            Self::Auto => clap::ColorChoice::Auto,
            Self::Always => clap::ColorChoice::Always,
            Self::Never => clap::ColorChoice::Never,
        }
    }

    /// Converts to `anstream::ColorChoice`.
    pub const fn to_anstream_choice(self) -> anstream::ColorChoice {
        match self {
            Self::Auto => anstream::ColorChoice::Auto,
            Self::Always => anstream::ColorChoice::Always,
            Self::Never => anstream::ColorChoice::Never,
        }
    }
}

/// Primary accent (GDK sky blue) for section headers, `Usage:`, and titles.
pub const HEADER: Style = AnsiColor::BrightBlue.on_default().effects(Effects::BOLD);

/// Cool cyan accent for command names, flags, and literal tokens.
pub const LITERAL: Style = AnsiColor::Cyan.on_default().effects(Effects::BOLD);

/// Warm amber accent for argument placeholders (`<PATH>`, `<WHEN>`, `[OPTIONS]`).
pub const PLACEHOLDER: Style = AnsiColor::Yellow.on_default();

/// Sage green accent for valid values, active items, and healthy statuses.
pub const VALID: Style = AnsiColor::Green.on_default().effects(Effects::BOLD);

/// Warm amber bold accent for warnings and degraded statuses.
pub const WARNING: Style = AnsiColor::Yellow.on_default().effects(Effects::BOLD);

/// Coral red bold accent for errors and failed checks.
pub const ERROR: Style = AnsiColor::Red.on_default().effects(Effects::BOLD);

/// Focus blue bold accent for hints and remediation commands.
pub const HINT: Style = AnsiColor::BrightBlue.on_default().effects(Effects::BOLD);

/// Subtle dimmed style for secondary metadata and labels.
pub const MUTED: Style = Style::new().effects(Effects::DIMMED);

/// Returns the `clap` help and diagnostic style sheet using the GDK 16-color palette.
pub fn clap_styles() -> Styles {
    Styles::styled()
        .header(HEADER)
        .usage(HEADER)
        .literal(LITERAL)
        .placeholder(PLACEHOLDER)
        .valid(VALID)
        .invalid(ERROR)
        .error(ERROR)
        .context(HINT)
        .context_value(PLACEHOLDER)
}

/// Formats `value` wrapped in `style` with a reset suffix.
///
/// Write the resulting string through `anstream` (or [`crate::output::OutputContext`])
/// so ANSI codes are automatically stripped when color output is disabled.
pub fn paint(style: Style, value: impl fmt::Display) -> String {
    format!("{style}{value}{style:#}")
}

/// Formats the styled root help footer matching Cargo's concise help hint.
pub fn root_after_help() -> String {
    format!(
        "See '{} {}' for more information on a specific command.",
        paint(LITERAL, "gdk help"),
        paint(PLACEHOLDER, "<command>"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_early_respects_flags_and_json_override() {
        let args = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert_eq!(
            ColorWhen::resolve_early(&args(&["gdk", "--color", "always", "--help"])),
            ColorWhen::Always
        );
        assert_eq!(
            ColorWhen::resolve_early(&args(&["gdk", "--color=never", "doctor"])),
            ColorWhen::Never
        );
        assert_eq!(
            ColorWhen::resolve_early(&args(&["gdk", "--color", "always", "--json", "doctor"])),
            ColorWhen::Never
        );
        assert_eq!(
            ColorWhen::resolve_early(&args(&["gdk", "--color", "always", "--color=never"])),
            ColorWhen::Never
        );
    }

    #[test]
    fn clap_styles_use_only_standard_ansi_colors() {
        let styles = clap_styles();
        for style in [
            styles.get_header(),
            styles.get_usage(),
            styles.get_literal(),
            styles.get_placeholder(),
            styles.get_valid(),
            styles.get_invalid(),
            styles.get_error(),
            styles.get_context(),
            styles.get_context_value(),
        ] {
            if let Some(fg) = style.get_fg_color() {
                assert!(
                    matches!(fg, anstyle::Color::Ansi(_)),
                    "expected portable 16-color ANSI fg, got {fg:?}"
                );
            }
        }
    }
}
