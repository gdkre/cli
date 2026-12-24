//! Detection and metadata parsing for Velopack-installed GDK Desktop bundles
//! (including any `gdk-engine` backend library bundled alongside the desktop app).

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::paths::validate_version;
use crate::platform::{backend_library_filename, desktop_binary_filename};

/// Metadata describing an existing Velopack installation of GDK Desktop.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VelopackInstall {
    pub version: String,
    pub channel: Option<String>,
    pub root_dir: PathBuf,
    pub app_dir: PathBuf,
    pub executable: PathBuf,
    pub launcher: Option<PathBuf>,
    pub updater: Option<PathBuf>,
    pub bundled_engine: Option<PathBuf>,
}

/// Extracts `<tag>value</tag>` from a Velopack `sq.version` nuspec XML file.
fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    let value = rest[..end].trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// Parses the `<version>` element from a Velopack `sq.version` XML file.
pub fn parse_nuspec_version(xml: &str) -> Option<String> {
    let raw = extract_xml_tag(xml, "version")?;
    validate_version(&raw).ok().map(ToString::to_string)
}

/// Parses the `<channel>` element from a Velopack `sq.version` XML file.
pub fn parse_nuspec_channel(xml: &str) -> Option<String> {
    extract_xml_tag(xml, "channel")
}

/// Parses `CFBundleShortVersionString` from a macOS `Info.plist`.
pub fn parse_plist_version(plist: &str) -> Option<String> {
    let key = "<key>CFBundleShortVersionString</key>";
    let start = plist.find(key)? + key.len();
    let rest = &plist[start..];
    let raw = extract_xml_tag(rest, "string")?;
    validate_version(&raw).ok().map(ToString::to_string)
}

fn find_updater_near(root: &Path, app_dir: &Path) -> Option<PathBuf> {
    let names: &[&str] = if cfg!(target_os = "windows") {
        &["Update.exe"]
    } else if cfg!(target_os = "macos") {
        &["UpdateMac"]
    } else {
        &["UpdateNix"]
    };
    for dir in [root, app_dir] {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn find_bundled_engine(app_dir: &Path) -> Option<PathBuf> {
    let lib = backend_library_filename();
    for dir in [app_dir.to_path_buf(), app_dir.join("../Frameworks")] {
        let candidate = dir.join(lib);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Inspects a candidate Velopack installation root (e.g. `%LOCALAPPDATA%\GDK`
/// on Windows, `/Applications/GDK.app` on macOS, or `~/.local/share/GDK` on Linux).
pub fn inspect_velopack_dir(root: &Path) -> Option<VelopackInstall> {
    if !root.is_dir() {
        return None;
    }

    let bin_name = desktop_binary_filename();

    // Layout 1: Standard Velopack directory (`<root>/current/gdk[.exe]`).
    let current_dir = root.join("current");
    if current_dir.join(bin_name).is_file() {
        let nuspec = fs::read_to_string(current_dir.join("sq.version")).ok();
        let version = nuspec
            .as_deref()
            .and_then(parse_nuspec_version)
            .unwrap_or_else(|| "velopack".to_string());
        let channel = nuspec.as_deref().and_then(parse_nuspec_channel);
        let launcher = {
            let stub = root.join(if cfg!(target_os = "windows") {
                "GDK.exe"
            } else {
                "GDK"
            });
            stub.is_file().then_some(stub)
        };
        return Some(VelopackInstall {
            version,
            channel,
            root_dir: root.to_path_buf(),
            executable: current_dir.join(bin_name),
            updater: find_updater_near(root, &current_dir),
            bundled_engine: find_bundled_engine(&current_dir),
            app_dir: current_dir,
            launcher,
        });
    }

    // Layout 2: macOS `.app` bundle (`GDK.app/Contents/MacOS/gdk`).
    let macos_dir = root.join("Contents").join("MacOS");
    if macos_dir.join(bin_name).is_file() {
        let sq = fs::read_to_string(root.join("Contents").join("sq.version"))
            .or_else(|_| fs::read_to_string(macos_dir.join("sq.version")))
            .ok();
        let plist = fs::read_to_string(root.join("Contents").join("Info.plist")).ok();
        let version = sq
            .as_deref()
            .and_then(parse_nuspec_version)
            .or_else(|| plist.as_deref().and_then(parse_plist_version))
            .unwrap_or_else(|| "velopack".to_string());
        let channel = sq.as_deref().and_then(parse_nuspec_channel);
        return Some(VelopackInstall {
            version,
            channel,
            root_dir: root.to_path_buf(),
            executable: macos_dir.join(bin_name),
            updater: find_updater_near(root, &macos_dir),
            bundled_engine: find_bundled_engine(&macos_dir),
            app_dir: macos_dir,
            launcher: None,
        });
    }

    // Layout 3: Flat Velopack directory (`<root>/gdk[.exe]` + `sq.version`).
    if root.join(bin_name).is_file() && root.join("sq.version").is_file() {
        let nuspec = fs::read_to_string(root.join("sq.version")).ok();
        let version = nuspec
            .as_deref()
            .and_then(parse_nuspec_version)
            .unwrap_or_else(|| "velopack".to_string());
        let channel = nuspec.as_deref().and_then(parse_nuspec_channel);
        return Some(VelopackInstall {
            version,
            channel,
            root_dir: root.to_path_buf(),
            executable: root.join(bin_name),
            updater: find_updater_near(root, root),
            bundled_engine: find_bundled_engine(root),
            app_dir: root.to_path_buf(),
            launcher: None,
        });
    }

    None
}

/// Returns candidate OS-standard Velopack installation roots.
pub fn default_velopack_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
            && !local_app_data.is_empty()
        {
            let base = PathBuf::from(local_app_data);
            roots.push(base.join("GDK"));
            roots.push(base.join("negative").join("GDK"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        roots.push(PathBuf::from("/Applications/GDK.app"));
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            roots.push(PathBuf::from(home).join("Applications").join("GDK.app"));
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            roots.push(PathBuf::from(xdg).join("GDK"));
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            let h = PathBuf::from(home);
            roots.push(h.join(".local").join("share").join("GDK"));
            roots.push(h.join("Applications").join("GDK"));
        }
        roots.push(PathBuf::from("/opt/GDK"));
    }
    roots
}

/// Detects an existing Velopack installation of GDK Desktop.
///
/// Respects `GDK_VELOPACK_DIR` (set to a directory to override, or `"none"`/`"off"`/`"0"`
/// to disable detection). When `isolated_data_dir` is `true` and `GDK_VELOPACK_DIR` is
/// unset, OS-global Velopack scanning is skipped so custom `--data-dir` invocations stay
/// hermetic.
pub fn detect_velopack_install(isolated_data_dir: bool) -> Option<VelopackInstall> {
    if let Some(raw) = std::env::var_os("GDK_VELOPACK_DIR") {
        let s = raw.to_string_lossy();
        let trimmed = s.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed == "0"
        {
            return None;
        }
        return inspect_velopack_dir(Path::new(trimmed));
    }

    if isolated_data_dir {
        return None;
    }

    for root in default_velopack_roots() {
        if let Some(install) = inspect_velopack_dir(&root) {
            return Some(install);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nuspec_version_and_channel() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<package><metadata>
<id>GDK</id>
<version>0.2.0</version>
<channel>win-x64</channel>
</metadata></package>"#;
        assert_eq!(parse_nuspec_version(xml).as_deref(), Some("0.2.0"));
        assert_eq!(parse_nuspec_channel(xml).as_deref(), Some("win-x64"));
    }

    #[test]
    fn inspects_standard_velopack_layout_with_bundled_engine() {
        let tmp = tempfile::tempdir().unwrap();
        let current = tmp.path().join("current");
        fs::create_dir_all(&current).unwrap();
        fs::write(current.join(desktop_binary_filename()), b"desktop").unwrap();
        fs::write(current.join(backend_library_filename()), b"engine").unwrap();
        fs::write(
            current.join("sq.version"),
            "<package><metadata><version>0.2.0</version><channel>win-x64</channel></metadata></package>",
        )
        .unwrap();
        #[cfg(target_os = "windows")]
        fs::write(tmp.path().join("Update.exe"), b"updater").unwrap();

        let found = inspect_velopack_dir(tmp.path()).expect("should detect Velopack install");
        assert_eq!(found.version, "0.2.0");
        assert_eq!(found.channel.as_deref(), Some("win-x64"));
        assert_eq!(found.executable, current.join(desktop_binary_filename()));
        assert_eq!(
            found.bundled_engine,
            Some(current.join(backend_library_filename()))
        );
        #[cfg(target_os = "windows")]
        assert_eq!(found.updater, Some(tmp.path().join("Update.exe")));
    }
}
