//! Release manifest models and active-version state for `gdk-engine`,
//! `gdk-desktop`, and Marketplace plugins.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::archive::{StagingDir, extract_archive_safely, verify_sha256};
use crate::paths::{DataLayout, validate_version};
use crate::platform::{backend_library_filename, current_target_id_lossy, desktop_binary_filename};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineArtifactMeta {
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    /// Optional native setup installer variant (e.g. `Setup.exe`, `.pkg`) for
    /// dual-artifact desktop manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup: Option<Box<EngineArtifactMeta>>,
    /// Optional portable archive variant (e.g. `Portable.zip`, `.AppImage`,
    /// `.tar.gz`) for dual-artifact desktop manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portable: Option<Box<EngineArtifactMeta>>,
}

impl EngineArtifactMeta {
    /// Returns `true` when `filename` looks like a native setup installer.
    pub fn is_setup_filename(filename: &str) -> bool {
        let lower = filename.to_ascii_lowercase();
        lower.ends_with(".exe") || lower.ends_with(".pkg") || lower.ends_with(".msi")
    }

    /// Returns `true` when `filename` looks like a portable archive or AppImage.
    pub fn is_portable_filename(filename: &str) -> bool {
        let lower = filename.to_ascii_lowercase();
        lower.ends_with(".zip")
            || lower.ends_with(".tar.gz")
            || lower.ends_with(".tgz")
            || lower.ends_with(".appimage")
    }

    /// Selects the requested desktop artifact mode (`"setup"` or `"portable"`),
    /// remaining backwards-compatible with single-artifact manifests.
    pub fn resolve_variant(&self, mode: Option<&str>) -> Option<&EngineArtifactMeta> {
        match mode.map(str::trim).filter(|m| !m.is_empty()) {
            Some(m) if m.eq_ignore_ascii_case("setup") => self
                .setup
                .as_deref()
                .or_else(|| Self::is_setup_filename(&self.filename).then_some(self)),
            Some(m) if m.eq_ignore_ascii_case("portable") => self
                .portable
                .as_deref()
                .or_else(|| Self::is_portable_filename(&self.filename).then_some(self)),
            _ => Some(self),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineReleaseMeta {
    pub version: String,
    #[serde(default)]
    pub abi_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_engine_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_engine_version: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_engine_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_engine_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    pub filename: String,
    pub sha256: String,
    #[serde(default)]
    pub size: Option<u64>,
    pub url: String,
}

/// Result of checking runtime compatibility between a desktop version and an
/// engine version under the shared `MAJOR.MINOR` train + `min_engine_version`
/// policy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionCompatibility {
    pub compatible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_engine: Option<String>,
}

/// Extracts the `(major, minor)` compatibility train from a SemVer string
/// (e.g. `"0.2.1"` or `"v0.2.1-rc.1"` -> `Some((0, 2))`).
pub fn version_train(version: &str) -> Option<(u64, u64)> {
    let trimmed = version.trim().trim_start_matches('v');
    let no_build = trimmed.split('+').next().unwrap_or(trimmed);
    let core = no_build.split('-').next().unwrap_or(no_build);
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    Some((major, minor))
}

/// Checks whether `engine_version` satisfies `desktop_version`'s shared
/// `MAJOR.MINOR` compatibility train and optional `min_engine_version` floor.
pub fn check_version_compatibility(
    desktop_version: &str,
    engine_version: &str,
    min_engine_version: Option<&str>,
    recommended_engine_version: Option<&str>,
) -> VersionCompatibility {
    let clean_desk = desktop_version.trim().trim_start_matches('v');
    let clean_eng = engine_version.trim().trim_start_matches('v');
    let clean_min = min_engine_version
        .map(|v| v.trim().trim_start_matches('v'))
        .filter(|v| !v.is_empty());
    let clean_rec = recommended_engine_version
        .map(|v| v.trim().trim_start_matches('v'))
        .filter(|v| !v.is_empty());

    if let Some(min_ver) = clean_min
        && compare_versions(clean_eng, min_ver) == Ordering::Less
    {
        let suggested = clean_rec.unwrap_or(min_ver).to_string();
        return VersionCompatibility {
            compatible: false,
            reason: Some(format!(
                "gdk-desktop v{clean_desk} requires gdk-engine >= v{min_ver}, but active gdk-engine is v{clean_eng}"
            )),
            suggested_engine: Some(suggested),
        };
    }

    if let (Some((dmaj, dmin)), Some((emaj, emin))) =
        (version_train(clean_desk), version_train(clean_eng))
        && (dmaj, dmin) != (emaj, emin)
    {
        let suggested = clean_rec.unwrap_or(clean_desk).to_string();
        return VersionCompatibility {
            compatible: false,
            reason: Some(format!(
                "gdk-desktop v{clean_desk} ({dmaj}.{dmin}.x train) does not match active gdk-engine v{clean_eng} ({emaj}.{emin}.x train)"
            )),
            suggested_engine: Some(suggested),
        };
    }

    VersionCompatibility {
        compatible: true,
        reason: None,
        suggested_engine: None,
    }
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

/// Resolves the `gdk-desktop` executable inside a versioned `<desktops_dir>/<version>` directory,
/// supporting both portable (`<ver>/gdk[.exe]`), Velopack (`<ver>/current/gdk[.exe]`),
/// and macOS app bundle (`<ver>/GDK.app/Contents/MacOS/gdk`) layouts.
pub fn resolve_desktop_executable(version_dir: &Path) -> Option<PathBuf> {
    let bin_name = desktop_binary_filename();
    [
        version_dir.join(bin_name),
        version_dir.join("current").join(bin_name),
        version_dir
            .join("GDK.app")
            .join("Contents")
            .join("MacOS")
            .join(bin_name),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

/// Lists all installed `gdk-desktop` versions under `desktops_dir`, sorted newest-first.
pub fn list_installed_desktops(
    desktops_dir: &Path,
    active_override: Option<&str>,
) -> Vec<InstalledDesktopSummary> {
    let active = active_override
        .map(ToString::to_string)
        .or_else(|| read_active_version(desktops_dir));

    let Ok(entries) = fs::read_dir(desktops_dir) else {
        return Vec::new();
    };

    let mut installed = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() || resolve_desktop_executable(&path).is_none() {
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
    if resolve_desktop_executable(&version_dir).is_none() {
        return Err(format!(
            "gdk-desktop v{clean} is not installed (missing {} under {})",
            desktop_binary_filename(),
            version_dir.display()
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

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActivePointerRepairReport {
    pub engine_repaired: bool,
    pub engine_active_after: Option<String>,
    pub desktop_repaired: bool,
    pub desktop_active_after: Option<String>,
}

/// Validates that an [`EngineDownloadDescriptor`] is ABI-compatible with
/// `expected_abi` and returns the effective ABI version.
pub fn validate_engine_abi(
    desc: &EngineDownloadDescriptor,
    expected_abi: u32,
) -> Result<u32, String> {
    if let Some(abi) = desc.abi_version
        && abi != expected_abi
    {
        return Err(format!(
            "gdk-engine v{} uses ABI v{abi}, but ABI v{expected_abi} is required",
            desc.version
        ));
    }
    Ok(desc.abi_version.unwrap_or(expected_abi))
}

/// Validates ABI compatibility and SHA-256 checksum, extracts the engine
/// archive into a staging directory, verifies that the platform backend shared
/// library is present, and atomically commits it into `<engines_dir>/<version>`.
pub fn install_engine_archive(
    engines_dir: &Path,
    desc: &EngineDownloadDescriptor,
    archive_bytes: &[u8],
    expected_abi: u32,
    activate: bool,
) -> Result<InstalledEngineSummary, String> {
    let clean_version = validate_version(&desc.version)?;
    validate_engine_abi(desc, expected_abi)?;
    verify_sha256(archive_bytes, &desc.sha256, &desc.filename)?;

    let stage = StagingDir::create_in(engines_dir, ".staging")?;
    extract_archive_safely(&desc.filename, archive_bytes, stage.path())?;

    let lib_name = backend_library_filename();
    if !stage.path().join(lib_name).is_file() {
        return Err(format!(
            "downloaded engine archive did not contain {lib_name}"
        ));
    }

    let dest_dir = engines_dir.join(clean_version);
    stage.commit_replace(&dest_dir)?;

    let active = if activate {
        set_active_engine(engines_dir, clean_version)?;
        true
    } else {
        read_active_version(engines_dir).as_deref() == Some(clean_version)
    };

    Ok(InstalledEngineSummary {
        version: clean_version.to_string(),
        path: dest_dir,
        active,
    })
}

/// Repairs `engines/active.json` and `desktops/active.json` whenever either
/// points to `"velopack"`, falling back to the newest installed managed version
/// or clearing the pointer if no managed versions remain.
pub fn repair_velopack_active_pointers(
    layout: &DataLayout,
) -> Result<ActivePointerRepairReport, String> {
    let mut report = ActivePointerRepairReport::default();

    let engines_dir = layout.engines_dir();
    let current_engine = read_active_version(&engines_dir);
    if current_engine
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("velopack"))
    {
        report.engine_repaired = true;
        let remaining = list_installed_engines(&engines_dir, None);
        if let Some(newest) = remaining.first() {
            write_active_version(&engines_dir, &newest.version)?;
            report.engine_active_after = Some(newest.version.clone());
        } else {
            clear_active_version(&engines_dir)?;
            report.engine_active_after = None;
        }
    } else {
        report.engine_active_after = current_engine;
    }

    let desktops_dir = layout.desktops_dir();
    let current_desktop = read_active_version(&desktops_dir);
    if current_desktop
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("velopack"))
    {
        report.desktop_repaired = true;
        let remaining = list_installed_desktops(&desktops_dir, None);
        if let Some(newest) = remaining.first() {
            write_active_version(&desktops_dir, &newest.version)?;
            report.desktop_active_after = Some(newest.version.clone());
        } else {
            clear_active_version(&desktops_dir)?;
            report.desktop_active_after = None;
        }
    } else {
        report.desktop_active_after = current_desktop;
    }

    Ok(report)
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

    fn make_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buf);
            let options = zip::write::SimpleFileOptions::default();
            for (name, data) in entries {
                zip.start_file(*name, options).unwrap();
                zip.write_all(data).unwrap();
            }
            zip.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn install_engine_archive_validates_abi_sha256_and_backend_library() {
        let tmp = tempfile::tempdir().unwrap();
        let engines_dir = tmp.path().join("engines");
        let valid_zip = make_zip_bytes(&[(backend_library_filename(), b"backend-binary")]);
        let valid_sha = crate::archive::sha256_hex(&valid_zip);

        let wrong_abi = EngineDownloadDescriptor {
            version: "0.3.0".into(),
            abi_version: Some(99),
            api_version: None,
            min_engine_version: None,
            recommended_engine_version: None,
            commit: None,
            target: None,
            mode: None,
            filename: "gdk-engine-0.3.0.zip".into(),
            sha256: valid_sha.clone(),
            size: None,
            url: "https://example.com/engine.zip".into(),
        };
        assert!(
            install_engine_archive(&engines_dir, &wrong_abi, &valid_zip, 2, true)
                .unwrap_err()
                .contains("ABI")
        );

        let missing_lib_zip = make_zip_bytes(&[("README.txt", b"oops")]);
        let missing_lib_desc = EngineDownloadDescriptor {
            version: "0.3.0".into(),
            abi_version: Some(2),
            api_version: None,
            min_engine_version: None,
            recommended_engine_version: None,
            commit: None,
            target: None,
            mode: None,
            filename: "gdk-engine-0.3.0.zip".into(),
            sha256: crate::archive::sha256_hex(&missing_lib_zip),
            size: None,
            url: "https://example.com/engine.zip".into(),
        };
        assert!(
            install_engine_archive(&engines_dir, &missing_lib_desc, &missing_lib_zip, 2, true)
                .unwrap_err()
                .contains(backend_library_filename())
        );

        let good_desc = EngineDownloadDescriptor {
            version: "0.3.0".into(),
            abi_version: Some(2),
            api_version: Some("0.3.0".into()),
            min_engine_version: None,
            recommended_engine_version: None,
            commit: None,
            target: None,
            mode: None,
            filename: "gdk-engine-0.3.0.zip".into(),
            sha256: valid_sha,
            size: None,
            url: "https://example.com/engine.zip".into(),
        };
        let installed =
            install_engine_archive(&engines_dir, &good_desc, &valid_zip, 2, true).unwrap();
        assert_eq!(installed.version, "0.3.0");
        assert!(installed.active);
        assert!(installed.path.join(backend_library_filename()).is_file());
        assert_eq!(read_active_version(&engines_dir).as_deref(), Some("0.3.0"));
    }

    #[test]
    fn repair_velopack_active_pointers_falls_back_to_newest_or_clears() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(tmp.path());

        // Seed two managed engines and zero managed desktops, both active pointers set to "velopack".
        for ver in ["0.2.0", "0.10.0"] {
            let dir = layout.engines_dir().join(ver);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(backend_library_filename()), b"stub").unwrap();
        }
        write_active_version(&layout.engines_dir(), "velopack").unwrap();
        write_active_version(&layout.desktops_dir(), "velopack").unwrap();

        let report = repair_velopack_active_pointers(&layout).unwrap();
        assert!(report.engine_repaired);
        assert_eq!(report.engine_active_after.as_deref(), Some("0.10.0"));
        assert!(report.desktop_repaired);
        assert_eq!(report.desktop_active_after, None);
        assert_eq!(
            read_active_version(&layout.engines_dir()).as_deref(),
            Some("0.10.0")
        );
        assert_eq!(read_active_version(&layout.desktops_dir()), None);

        // Re-running leaves non-velopack pointers untouched.
        let second = repair_velopack_active_pointers(&layout).unwrap();
        assert!(!second.engine_repaired);
        assert!(!second.desktop_repaired);
        assert_eq!(second.engine_active_after.as_deref(), Some("0.10.0"));
    }

    #[test]
    fn dual_desktop_artifact_meta_resolves_setup_and_portable_variants() {
        let dual: EngineArtifactMeta = serde_json::from_str(
            r#"{
                "filename": "GDK-win-x64-Setup.exe",
                "sha256": "aaa",
                "size": 100,
                "setup": { "filename": "GDK-win-x64-Setup.exe", "sha256": "aaa", "size": 100 },
                "portable": { "filename": "GDK-win-x64-Portable.zip", "sha256": "bbb", "size": 90 }
            }"#,
        )
        .unwrap();
        assert_eq!(
            dual.resolve_variant(None).unwrap().filename,
            "GDK-win-x64-Setup.exe"
        );
        assert_eq!(
            dual.resolve_variant(Some("setup")).unwrap().filename,
            "GDK-win-x64-Setup.exe"
        );
        assert_eq!(
            dual.resolve_variant(Some("portable")).unwrap().filename,
            "GDK-win-x64-Portable.zip"
        );

        // Legacy single-artifact manifest stays compatible.
        let legacy: EngineArtifactMeta = serde_json::from_str(
            r#"{"filename":"GDK-win-x64-Setup.exe","sha256":"aaa","size":100}"#,
        )
        .unwrap();
        assert_eq!(
            legacy.resolve_variant(Some("setup")).unwrap().filename,
            "GDK-win-x64-Setup.exe"
        );
        assert!(legacy.resolve_variant(Some("portable")).is_none());
    }

    #[test]
    fn version_train_and_compatibility_check_enforce_minor_train_and_min_floor() {
        assert_eq!(version_train("0.2.1"), Some((0, 2)));
        assert_eq!(version_train("v0.2.3-rc.1+abc"), Some((0, 2)));
        assert_eq!(version_train("1.10.0"), Some((1, 10)));
        assert_eq!(version_train("velopack"), None);

        // Same train and >= min_engine_version -> compatible.
        let ok = check_version_compatibility("0.2.1", "0.2.2", Some("0.2.0"), Some("0.2.1"));
        assert!(ok.compatible);
        assert!(ok.reason.is_none());

        // Engine older than min_engine_version -> incompatible with suggested version.
        let too_old = check_version_compatibility("0.2.2", "0.2.0", Some("0.2.1"), Some("0.2.2"));
        assert!(!too_old.compatible);
        assert!(too_old.reason.as_deref().unwrap().contains(">= v0.2.1"));
        assert_eq!(too_old.suggested_engine.as_deref(), Some("0.2.2"));

        // Different MAJOR.MINOR train -> incompatible.
        let wrong_train = check_version_compatibility("0.3.0", "0.2.5", None, None);
        assert!(!wrong_train.compatible);
        assert!(wrong_train.reason.as_deref().unwrap().contains("0.3.x"));
        assert_eq!(wrong_train.suggested_engine.as_deref(), Some("0.3.0"));
    }

    #[test]
    fn engine_release_meta_compatibility_fields_round_trip_and_default_cleanly() {
        let legacy: EngineReleaseMeta = serde_json::from_str(
            r#"{"version":"0.2.0","abi_version":2,"published_at":"","changelog":"","artifacts":{}}"#,
        )
        .unwrap();
        assert_eq!(legacy.api_version, None);
        assert_eq!(legacy.min_engine_version, None);
        assert_eq!(legacy.recommended_engine_version, None);

        let modern: EngineReleaseMeta = serde_json::from_str(
            r#"{
                "version":"0.2.1",
                "abi_version":2,
                "api_version":"0.2.1",
                "min_engine_version":"0.2.0",
                "recommended_engine_version":"0.2.1",
                "published_at":"2026-12-27T00:00:00Z",
                "changelog":"",
                "artifacts":{}
            }"#,
        )
        .unwrap();
        assert_eq!(modern.api_version.as_deref(), Some("0.2.1"));
        assert_eq!(modern.min_engine_version.as_deref(), Some("0.2.0"));
        assert_eq!(modern.recommended_engine_version.as_deref(), Some("0.2.1"));
    }
}
