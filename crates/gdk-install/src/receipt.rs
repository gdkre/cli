//! Shared install receipt (`<data_dir>/install-state.json`) kept in sync by
//! both `gdk-cli` and GDK Desktop installer hooks (`--veloapp-install`,
//! `--veloapp-updated`, `--veloapp-uninstall`).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::manifest::{list_installed_desktops, list_installed_engines};
use crate::paths::DataLayout;
use crate::velopack::detect_velopack_install_in_layout;

fn default_receipt_schema() -> u32 {
    1
}

/// Receipt entry for a single installed GDK component.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComponentReceipt {
    pub version: String,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_unix: Option<u64>,
}

/// Lightweight shared install receipt stored at `<data_dir>/install-state.json`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstallState {
    #[serde(default = "default_receipt_schema")]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli: Option<ComponentReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desktop_velopack: Option<ComponentReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub desktop_managed: Vec<ComponentReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub engines: Vec<ComponentReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_unix: Option<u64>,
}

impl Default for InstallState {
    fn default() -> Self {
        Self {
            schema_version: default_receipt_schema(),
            install_dir: None,
            cli: None,
            desktop_velopack: None,
            desktop_managed: Vec::new(),
            engines: Vec::new(),
            updated_at_unix: None,
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Reads `<data_dir>/install-state.json` if present and valid.
pub fn read_install_state(layout: &DataLayout) -> Option<InstallState> {
    let raw = fs::read_to_string(layout.install_state_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Atomically writes `<data_dir>/install-state.json`.
pub fn write_install_state(layout: &DataLayout, state: &InstallState) -> Result<PathBuf, String> {
    fs::create_dir_all(layout.root())
        .map_err(|e| format!("failed to create {}: {e}", layout.root().display()))?;
    let path = layout.install_state_path();
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| format!("failed to serialize install state: {e}"))?;
    let tmp = layout
        .root()
        .join(format!(".install-state-{}.tmp", uuid::Uuid::new_v4()));
    fs::write(&tmp, &json).map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    if fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&tmp);
        fs::write(&path, &json).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    }
    Ok(path)
}

/// Scans managed engines, managed desktops, and Velopack desktop installations,
/// merges them with any existing CLI receipt (or the provided `cli_receipt`),
/// and writes `<data_dir>/install-state.json`.
pub fn sync_install_state(
    layout: &DataLayout,
    isolated_data_dir: bool,
    cli_receipt: Option<ComponentReceipt>,
) -> Result<InstallState, String> {
    let existing = read_install_state(layout).unwrap_or_default();
    let now = unix_now();

    let desktop_velopack =
        detect_velopack_install_in_layout(layout, isolated_data_dir).map(|vp| ComponentReceipt {
            version: vp.version,
            path: vp.executable,
            source: Some("velopack".to_string()),
            updated_at_unix: Some(now),
        });

    let desktop_managed = list_installed_desktops(&layout.desktops_dir(), None)
        .into_iter()
        .map(|d| ComponentReceipt {
            version: d.version,
            path: d.path,
            source: Some("managed".to_string()),
            updated_at_unix: Some(now),
        })
        .collect();

    let engines = list_installed_engines(&layout.engines_dir(), None)
        .into_iter()
        .map(|e| ComponentReceipt {
            version: e.version,
            path: e.path,
            source: Some("managed".to_string()),
            updated_at_unix: Some(now),
        })
        .collect();

    let state = InstallState {
        schema_version: default_receipt_schema(),
        install_dir: Some(layout.root().to_path_buf()),
        cli: cli_receipt.or(existing.cli),
        desktop_velopack,
        desktop_managed,
        engines,
        updated_at_unix: Some(now),
    };

    write_install_state(layout, &state)?;
    Ok(state)
}

/// Records or updates the Velopack desktop entry in `<data_dir>/install-state.json`
/// (invoked by `--veloapp-install` and `--veloapp-updated` lifecycle hooks).
pub fn record_velopack_install_state(
    layout: &DataLayout,
    version: &str,
    executable: &Path,
) -> Result<InstallState, String> {
    let mut state = read_install_state(layout).unwrap_or_default();
    let now = unix_now();
    state.install_dir = Some(layout.root().to_path_buf());
    state.desktop_velopack = Some(ComponentReceipt {
        version: version.trim().to_string(),
        path: executable.to_path_buf(),
        source: Some("velopack".to_string()),
        updated_at_unix: Some(now),
    });
    state.updated_at_unix = Some(now);
    write_install_state(layout, &state)?;
    Ok(state)
}

/// Clears the Velopack desktop entry from `<data_dir>/install-state.json`
/// without disturbing CLI or managed component receipts.
pub fn clear_velopack_install_state(layout: &DataLayout) -> Result<(), String> {
    let Some(mut state) = read_install_state(layout) else {
        return Ok(());
    };
    if state.desktop_velopack.is_some() {
        state.desktop_velopack = None;
        state.updated_at_unix = Some(unix_now());
        write_install_state(layout, &state)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{backend_library_filename, desktop_binary_filename};

    #[test]
    fn install_state_sync_and_velopack_record_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(tmp.path());

        let eng_dir = layout.engines_dir().join("0.2.5");
        fs::create_dir_all(&eng_dir).unwrap();
        fs::write(eng_dir.join(backend_library_filename()), b"eng").unwrap();

        let desk_dir = layout.desktops_dir().join("0.2.5");
        fs::create_dir_all(&desk_dir).unwrap();
        fs::write(desk_dir.join(desktop_binary_filename()), b"desk").unwrap();

        let cli = ComponentReceipt {
            version: "0.1.0".to_string(),
            path: tmp.path().join("bin").join(desktop_binary_filename()),
            source: Some("cli".to_string()),
            updated_at_unix: Some(123),
        };
        let synced = sync_install_state(&layout, true, Some(cli.clone())).unwrap();
        assert_eq!(synced.cli, Some(cli.clone()));
        assert_eq!(synced.engines.len(), 1);
        assert_eq!(synced.desktop_managed.len(), 1);
        assert_eq!(synced.desktop_velopack, None);

        let recorded =
            record_velopack_install_state(&layout, "0.3.0", Path::new("/opt/GDK/current/gdk"))
                .unwrap();
        assert_eq!(
            recorded
                .desktop_velopack
                .as_ref()
                .map(|r| r.version.as_str()),
            Some("0.3.0")
        );
        assert_eq!(recorded.cli, Some(cli));

        clear_velopack_install_state(&layout).unwrap();
        let reloaded = read_install_state(&layout).unwrap();
        assert_eq!(reloaded.desktop_velopack, None);
        assert!(reloaded.cli.is_some());
    }
}
