//! Release manifest models and active-version state for `gdk-engine`,
//! `gdk-desktop`, and Marketplace plugins.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::paths::validate_version;
use crate::platform::{backend_library_filename, current_target_id_lossy, desktop_binary_filename};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineArtifactMeta {
    pub filename: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineReleaseMeta {
    pub version: String,
    #[serde(default)]
    pub abi_version: u32,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub changelog: String,
    #[serde(default)]
    pub artifacts: BTreeMap<String, EngineArtifactMeta>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineManifest {
    #[serde(default)]
    pub latest: Option<String>,
    #[serde(default)]
    pub releases: Vec<EngineReleaseMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineDownloadDescriptor {
    pub version: String,
    #[serde(default)]
    pub abi_version: Option<u32>,
    #[serde(default)]
    pub target: Option<String>,
    pub filename: String,
    pub sha256: String,
    #[serde(default)]
    pub size: Option<u64>,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UninstallOutcome {
    pub version: String,
    pub removed_path: PathBuf,
    pub new_active_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledEngineSummary {
    pub version: String,
    pub path: PathBuf,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledDesktopSummary {
    pub version: String,
    pub path: PathBuf,
    pub active: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginArtifact {
    pub platform: String,
    pub filename: String,
    pub size: u64,
    pub sha256: String,
    #[serde(default)]
    pub entry: Option<String>,
    #[serde(default)]
    pub manifest_sha256: Option<String>,
    #[serde(default)]
    pub entry_sha256: Option<String>,
    #[serde(default)]
    pub download_url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginRelease {
    pub id: String,
    #[serde(default)]
    pub slug: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub runtime: String,
    #[serde(default)]
    pub publisher: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub changelog: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub artifacts: BTreeMap<String, PluginArtifact>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginDownloadDescriptor {
    pub id: String,
    pub version: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    pub filename: String,
    pub sha256: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub entry: Option<String>,
    #[serde(default)]
    pub manifest_sha256: Option<String>,
    #[serde(default)]
    pub entry_sha256: Option<String>,
    pub url: String,
}

impl PluginRelease {
    /// Selects the artifact matching `target` (falling back to `"wasm"`).
    pub fn artifact_for(&self, target: &str) -> Option<(&String, &PluginArtifact)> {
        self.artifacts
            .iter()
            .find(|(k, a)| {
                k.eq_ignore_ascii_case(target) || a.platform.eq_ignore_ascii_case(target)
            })
            .or_else(|| {
                self.artifacts.iter().find(|(k, a)| {
                    k.eq_ignore_ascii_case("wasm") || a.platform.eq_ignore_ascii_case("wasm")
                })
            })
    }

    /// Selects the artifact matching the current host platform (or `"wasm"`).
    pub fn artifact(&self) -> Option<(&String, &PluginArtifact)> {
        let target = current_target_id_lossy();
        self.artifact_for(&target)
    }

    /// Returns `true` if this release has an artifact compatible with the host.
    pub fn available(&self) -> bool {
        self.artifact().is_some()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginCatalog {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub plugins: Vec<PluginRelease>,
}

/// Parses an `active.json` (`{"version":"..."}`) or plain-text `active.txt` payload.
pub fn parse_active_version(contents: &str) -> Option<String> {
    let trimmed = contents.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        let value: serde_json::Value = serde_json::from_str(trimmed).ok()?;
        let version = value.get("version")?.as_str()?;
        return validate_version(version).ok().map(ToString::to_string);
    }
    validate_version(trimmed).ok().map(ToString::to_string)
}

/// Reads the active version from `<dir>/active.json` (with fallback to `active.txt`).
pub fn read_active_version(dir: &Path) -> Option<String> {
    for name in ["active.json", "active.txt"] {
        let path = dir.join(name);
        if let Ok(contents) = fs::read_to_string(&path)
            && let Some(ver) = parse_active_version(&contents)
        {
            return Some(ver);
        }
    }
    None
}

/// Removes `<dir>/active.json` and `<dir>/active.txt` if present.
pub fn clear_active_version(dir: &Path) -> Result<(), String> {
    for name in ["active.json", "active.txt"] {
        let path = dir.join(name);
        if path.exists() {
            fs::remove_file(&path)
                .map_err(|e| format!("failed to remove {}: {e}", path.display()))?;
        }
    }
    Ok(())
}

/// Atomically writes `<dir>/active.json` with `{"version":"<version>"}`.
pub fn write_active_version(dir: &Path, version: &str) -> Result<PathBuf, String> {
    let clean = validate_version(version)?;
    fs::create_dir_all(dir).map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
    let active_file = dir.join("active.json");
    let payload = serde_json::json!({ "version": clean }).to_string();
    let tmp = dir.join(format!(".active-{}.tmp", uuid::Uuid::new_v4()));
    fs::write(&tmp, &payload).map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    if fs::rename(&tmp, &active_file).is_err() {
        let _ = fs::remove_file(&tmp);
        fs::write(&active_file, &payload)
            .map_err(|e| format!("failed to write {}: {e}", active_file.display()))?;
    }
    Ok(active_file)
}

/// Compares two SemVer-like version strings numerically (so `0.10.0` > `0.9.0`,
/// and `1.0.0` > `1.0.0-rc.1`), falling back to lexicographic ordering for
/// non-numeric segments.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    fn split_ver(v: &str) -> (&str, Option<&str>) {
        let trimmed = v.trim().trim_start_matches('v');
        let no_build = trimmed.split('+').next().unwrap_or(trimmed);
        match no_build.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (no_build, None),
        }
    }

    fn cmp_ident(x: &str, y: &str) -> Ordering {
        match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(nx), Ok(ny)) => nx.cmp(&ny),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => x.cmp(y),
        }
    }

    let (core_a, pre_a) = split_ver(a);
    let (core_b, pre_b) = split_ver(b);

    let parts_a: Vec<&str> = core_a.split('.').collect();
    let parts_b: Vec<&str> = core_b.split('.').collect();
    let max_len = parts_a.len().max(parts_b.len());
    for i in 0..max_len {
        let pa = parts_a.get(i).copied().unwrap_or("0");
        let pb = parts_b.get(i).copied().unwrap_or("0");
        let ord = cmp_ident(pa, pb);
        if ord != Ordering::Equal {
            return ord;
        }
    }

    match (pre_a, pre_b) {
        (None, None) => a.cmp(b),
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(pa), Some(pb)) => {
            for (ia, ib) in pa.split('.').zip(pb.split('.')) {
                let ord = cmp_ident(ia, ib);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            pa.split('.').count().cmp(&pb.split('.').count())
        }
    }
}

/// Lists all installed `gdk-engine` versions under `engines_dir`, sorted newest-first.
pub fn list_installed_engines(
    engines_dir: &Path,
    active_override: Option<&str>,
) -> Vec<InstalledEngineSummary> {
    let active = active_override
        .map(ToString::to_string)
        .or_else(|| read_active_version(engines_dir));
    let lib_name = backend_library_filename();

    let Ok(entries) = fs::read_dir(engines_dir) else {
        return Vec::new();
    };

    let mut installed = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() || !path.join(lib_name).is_file() {
            continue;
        }
        let Some(version) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if version.starts_with('.') {
            continue;
        }
        installed.push(InstalledEngineSummary {
            version: version.to_string(),
            active: active.as_deref() == Some(version),
            path,
        });
    }
    installed.sort_by(|a, b| compare_versions(&b.version, &a.version));
    installed
}

/// Marks an installed `gdk-engine` version active in `<engines_dir>/active.json`.
pub fn set_active_engine(engines_dir: &Path, version: &str) -> Result<PathBuf, String> {
    let clean = validate_version(version)?;
    let version_dir = engines_dir.join(clean);
    let lib_path = version_dir.join(backend_library_filename());
    if !lib_path.is_file() {
        return Err(format!(
            "gdk-engine v{clean} is not installed (missing {})",
            lib_path.display()
        ));
    }
    write_active_version(engines_dir, clean)?;
    Ok(version_dir)
}

/// Lists all installed `gdk-desktop` versions under `desktops_dir`, sorted newest-first.
pub fn list_installed_desktops(
    desktops_dir: &Path,
    active_override: Option<&str>,
) -> Vec<InstalledDesktopSummary> {
    let active = active_override
        .map(ToString::to_string)
        .or_else(|| read_active_version(desktops_dir));
    let bin_name = desktop_binary_filename();

    let Ok(entries) = fs::read_dir(desktops_dir) else {
        return Vec::new();
    };

    let mut installed = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() || !path.join(bin_name).is_file() {
            continue;
        }
        let Some(version) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if version.starts_with('.') {
            continue;
        }
        installed.push(InstalledDesktopSummary {
            version: version.to_string(),
            active: active.as_deref() == Some(version),
            path,
        });
    }
    installed.sort_by(|a, b| compare_versions(&b.version, &a.version));
    installed
}

/// Marks an installed `gdk-desktop` version active in `<desktops_dir>/active.json`.
pub fn set_active_desktop(desktops_dir: &Path, version: &str) -> Result<PathBuf, String> {
    let clean = validate_version(version)?;
    let version_dir = desktops_dir.join(clean);
    let bin_path = version_dir.join(desktop_binary_filename());
    if !bin_path.is_file() {
        return Err(format!(
            "gdk-desktop v{clean} is not installed (missing {})",
            bin_path.display()
        ));
    }
    write_active_version(desktops_dir, clean)?;
    Ok(version_dir)
}

/// Removes an installed managed `gdk-engine` version and repairs `active.json`
/// if the removed version was active.
pub fn uninstall_managed_engine(
    engines_dir: &Path,
    version: &str,
) -> Result<UninstallOutcome, String> {
    let clean = validate_version(version)?;
    let version_dir = engines_dir.join(clean);
    if !version_dir.is_dir() {
        return Err(format!("gdk-engine v{clean} is not installed"));
    }
    let was_active = read_active_version(engines_dir).as_deref() == Some(clean);
    fs::remove_dir_all(&version_dir)
        .map_err(|e| format!("failed to remove {}: {e}", version_dir.display()))?;

    let new_active_version = if was_active {
        let remaining = list_installed_engines(engines_dir, None);
        if let Some(next) = remaining.first() {
            write_active_version(engines_dir, &next.version)?;
            Some(next.version.clone())
        } else {
            clear_active_version(engines_dir)?;
            None
        }
    } else {
        read_active_version(engines_dir)
    };

    Ok(UninstallOutcome {
        version: clean.to_string(),
        removed_path: version_dir,
        new_active_version,
    })
}

/// Removes unused non-active managed `gdk-engine` versions, keeping the active
/// version plus up to `keep_inactive` newest inactive versions.
pub fn prune_managed_engines(
    engines_dir: &Path,
    active_override: Option<&str>,
    keep_inactive: usize,
) -> Result<Vec<InstalledEngineSummary>, String> {
    let installed = list_installed_engines(engines_dir, active_override);
    let mut removed = Vec::new();
    let mut inactive_seen = 0usize;
    for item in installed {
        if item.active {
            continue;
        }
        if inactive_seen < keep_inactive {
            inactive_seen += 1;
            continue;
        }
        fs::remove_dir_all(&item.path)
            .map_err(|e| format!("failed to remove {}: {e}", item.path.display()))?;
        removed.push(item);
    }
    Ok(removed)
}

/// Removes an installed managed `gdk-desktop` version and repairs `active.json`
/// if the removed version was active.
pub fn uninstall_managed_desktop(
    desktops_dir: &Path,
    version: &str,
) -> Result<UninstallOutcome, String> {
    let clean = validate_version(version)?;
    let version_dir = desktops_dir.join(clean);
    if !version_dir.is_dir() {
        return Err(format!("gdk-desktop v{clean} is not installed"));
    }
    let was_active = read_active_version(desktops_dir).as_deref() == Some(clean);
    fs::remove_dir_all(&version_dir)
        .map_err(|e| format!("failed to remove {}: {e}", version_dir.display()))?;

    let new_active_version = if was_active {
        let remaining = list_installed_desktops(desktops_dir, None);
        if let Some(next) = remaining.first() {
            write_active_version(desktops_dir, &next.version)?;
            Some(next.version.clone())
        } else {
            clear_active_version(desktops_dir)?;
            None
        }
    } else {
        read_active_version(desktops_dir)
    };

    Ok(UninstallOutcome {
        version: clean.to_string(),
        removed_path: version_dir,
        new_active_version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_version_round_trips_and_lists_installed_engines() {
        let tmp = tempfile::tempdir().unwrap();
        let engines_dir = tmp.path().join("engines");
        let v1 = engines_dir.join("0.2.0");
        let v2 = engines_dir.join("0.2.1");
        fs::create_dir_all(&v1).unwrap();
        fs::create_dir_all(&v2).unwrap();
        fs::write(v1.join(backend_library_filename()), b"stub").unwrap();
        fs::write(v2.join(backend_library_filename()), b"stub").unwrap();

        set_active_engine(&engines_dir, "0.2.1").unwrap();
        assert_eq!(read_active_version(&engines_dir).as_deref(), Some("0.2.1"));

        let list = list_installed_engines(&engines_dir, None);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].version, "0.2.1");
        assert!(list[0].active);
        assert_eq!(list[1].version, "0.2.0");
        assert!(!list[1].active);

        assert!(set_active_engine(&engines_dir, "9.9.9").is_err());
    }

    #[test]
    fn plugin_release_selects_wasm_fallback_but_rejects_wrong_platform() {
        let mut release: PluginRelease = serde_json::from_str(
            r#"{"id":"example.demo","name":"Demo","version":"1.0.0","artifacts":{"other":{"platform":"other","size":42,"filename":"a.zip","sha256":"abc"}}}"#,
        )
        .unwrap();
        assert!(!release.available());
        release.artifacts.get_mut("other").unwrap().platform = "wasm".into();
        assert!(release.available());
    }

    #[test]
    fn compare_versions_sorts_semver_numerically() {
        assert_eq!(compare_versions("0.10.0", "0.9.0"), Ordering::Greater);
        assert_eq!(compare_versions("0.2.10", "0.2.2"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0", "1.0.0-rc.1"), Ordering::Greater);
        assert_eq!(
            compare_versions("1.0.0-rc.10", "1.0.0-rc.2"),
            Ordering::Greater
        );
    }
}
