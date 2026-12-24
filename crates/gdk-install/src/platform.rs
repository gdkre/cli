//! Platform target identifiers and binary/library naming conventions.

/// Returns the canonical GDK target identifier for the current OS and CPU arch.
pub fn current_target_id() -> Result<&'static str, String> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    match (os, arch) {
        ("windows", "x86_64") => Ok("win-x64"),
        ("windows", "aarch64") => Ok("win-arm64"),
        ("macos", "x86_64") => Ok("macos-x64"),
        ("macos", "aarch64") => Ok("macos-arm64"),
        ("linux", "x86_64") => Ok("linux-x64"),
        ("linux", "aarch64") => Ok("linux-arm64"),
        _ => Err(format!("unsupported platform target: {os}-{arch}")),
    }
}

/// Returns the normalized `{os}-{arch}` target string, falling back to raw OS/arch
/// identifiers on uncommon targets (used by plugin catalog queries).
pub fn current_target_id_lossy() -> String {
    if let Ok(known) = current_target_id() {
        return known.to_string();
    }
    let os = match std::env::consts::OS {
        "windows" => "win",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}-{arch}")
}

/// Platform filename for the `gdk-engine` backend shared library.
pub const fn backend_library_filename() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "gdk_backend.dll"
    }
    #[cfg(target_os = "macos")]
    {
        "libgdk_backend.dylib"
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        "libgdk_backend.so"
    }
}

/// Platform filename for the `gdk-desktop` executable.
pub const fn desktop_binary_filename() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "gdk.exe"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "gdk"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_target_id_is_recognized() {
        let target = current_target_id().expect("host target should be supported");
        assert!(
            matches!(
                target,
                "win-x64" | "win-arm64" | "macos-x64" | "macos-arm64" | "linux-x64" | "linux-arm64"
            ),
            "unexpected target: {target}"
        );
        assert_eq!(current_target_id_lossy(), target);
    }
}
