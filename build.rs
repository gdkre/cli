//! Embeds the build commit SHA into `gdk-cli` for commit-level self-updates.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=GDK_CLI_COMMIT");
    println!("cargo:rerun-if-changed=.git/HEAD");

    let commit = std::env::var("GDK_CLI_COMMIT")
        .ok()
        .map(|s| normalize_sha(&s))
        .filter(|s| !s.is_empty())
        .or_else(resolve_git_head_short)
        .unwrap_or_else(|| "unknown".to_string());

    println!("cargo:rustc-env=GDK_CLI_COMMIT={commit}");

    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg=/STACK:8388608");
    }
}

fn normalize_sha(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 12 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        trimmed[..12].to_ascii_lowercase()
    } else if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        trimmed.to_ascii_lowercase()
    } else {
        String::new()
    }
}

fn resolve_git_head_short() -> Option<String> {
    let output = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let sha = String::from_utf8(output.stdout).ok()?;
    let clean = normalize_sha(&sha);
    (!clean.is_empty()).then_some(clean)
}
