//! Canonical GDK persistent storage layout (`engines/`, `desktops/`, `plugins/`,
//! `removed-plugins/`, `config/`, `logs/`, `cache/`, `projects/`, `licenses/`, `symbols/`).

use std::fs;
use std::path::{Path, PathBuf};

/// Returns `true` when `GDK_DATA_DIR` is set and non-empty.
pub fn is_env_overridden() -> bool {
    std::env::var_os("GDK_DATA_DIR").is_some_and(|v| !v.is_empty())
}

/// Resolves the canonical GDK data root directory from `GDK_DATA_DIR` or
/// OS-standard application data locations, without requiring a loaded engine.
pub fn default_data_dir() -> PathBuf {
    if let Some(override_dir) = std::env::var_os("GDK_DATA_DIR")
        && !override_dir.is_empty()
    {
        return PathBuf::from(override_dir);
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
            && !local_app_data.is_empty()
        {
            return PathBuf::from(local_app_data).join("negative").join("gdk");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("negative")
                .join("gdk");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("negative").join("gdk");
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("negative")
                .join("gdk");
        }
    }
    std::env::temp_dir().join("negative").join("gdk")
}

/// Validates a toolchain version string (`gdk-engine` or `gdk-desktop`) so it
/// cannot traverse outside its parent directory.
pub fn validate_version(raw: &str) -> Result<&str, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return Err(format!("invalid version '{raw}'"));
    }
    Ok(trimmed)
}

/// Validates a plugin identifier (e.g. `example.plugin`) so it maps safely to a
/// direct child directory under `<data_dir>/plugins/`.
pub fn validate_plugin_id(id: &str) -> Result<&str, String> {
    if id.is_empty()
        || id.starts_with('.')
        || !id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
    {
        return Err(format!("invalid plugin id '{id}'"));
    }
    Ok(id)
}

/// Canonical directory layout rooted at a GDK data directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataLayout {
    root: PathBuf,
}

impl DataLayout {
    /// Creates a layout rooted at an explicit directory.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Creates a layout rooted at [`default_data_dir`].
    pub fn from_default() -> Self {
        Self::new(default_data_dir())
    }

    /// Creates a layout from an explicit CLI/caller override if provided,
    /// falling back to [`default_data_dir`].
    pub fn resolve(override_dir: Option<&Path>) -> Self {
        match override_dir {
            Some(dir) if !dir.as_os_str().is_empty() => Self::new(dir),
            _ => Self::from_default(),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn engines_dir(&self) -> PathBuf {
        self.root.join("engines")
    }

    pub fn engine_active_file(&self) -> PathBuf {
        self.engines_dir().join("active.json")
    }

    pub fn engine_version_dir(&self, version: &str) -> Result<PathBuf, String> {
        let clean = validate_version(version)?;
        Ok(self.engines_dir().join(clean))
    }

    pub fn desktops_dir(&self) -> PathBuf {
        self.root.join("desktops")
    }

    pub fn desktop_active_file(&self) -> PathBuf {
        self.desktops_dir().join("active.json")
    }

    pub fn desktop_version_dir(&self, version: &str) -> Result<PathBuf, String> {
        let clean = validate_version(version)?;
        Ok(self.desktops_dir().join(clean))
    }

    pub fn plugins_dir(&self) -> PathBuf {
        self.root.join("plugins")
    }

    pub fn plugin_dir(&self, id: &str) -> Result<PathBuf, String> {
        let clean = validate_plugin_id(id)?;
        Ok(self.plugins_dir().join(clean))
    }

    pub fn removed_plugins_dir(&self) -> PathBuf {
        self.root.join("removed-plugins")
    }

    pub fn config_dir(&self) -> PathBuf {
        self.root.join("config")
    }

    pub fn settings_file(&self) -> PathBuf {
        self.config_dir().join("settings.json")
    }

    pub fn web_lease_token_path(&self) -> PathBuf {
        self.config_dir().join("web_lease_token")
    }

    pub fn web_lease_metadata_path(&self) -> PathBuf {
        self.config_dir().join("web_lease_meta.json")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    pub fn cache_dir(&self) -> PathBuf {
        self.root.join("cache")
    }

    pub fn projects_dir(&self) -> PathBuf {
        self.root.join("projects")
    }

    pub fn licenses_dir(&self) -> PathBuf {
        self.root.join("licenses")
    }

    pub fn symbols_dir(&self) -> PathBuf {
        self.root.join("symbols")
    }

    /// Creates the canonical top-level subdirectories if they do not exist.
    pub fn ensure_base_dirs(&self) -> Result<(), String> {
        for dir in [
            self.engines_dir(),
            self.desktops_dir(),
            self.plugins_dir(),
            self.removed_plugins_dir(),
            self.config_dir(),
            self.logs_dir(),
        ] {
            fs::create_dir_all(&dir)
                .map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_versions_and_plugin_ids() {
        assert_eq!(validate_version("0.2.1").unwrap(), "0.2.1");
        assert_eq!(validate_version(" 0.2.1-rc.1 ").unwrap(), "0.2.1-rc.1");
        for bad in ["", "   ", ".", "..", "../0.2.1", "a/b", r"a\b"] {
            assert!(validate_version(bad).is_err(), "expected err for {bad:?}");
        }

        assert_eq!(
            validate_plugin_id("example.plugin-1_a").unwrap(),
            "example.plugin-1_a"
        );
        for bad in ["", ".", "..", ".hidden", "../test", "bad/name", "C:abc"] {
            assert!(validate_plugin_id(bad).is_err(), "expected err for {bad:?}");
        }
    }

    #[test]
    fn data_layout_resolves_canonical_subdirs() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(tmp.path());
        layout.ensure_base_dirs().unwrap();
        assert!(layout.engines_dir().is_dir());
        assert!(layout.desktops_dir().is_dir());
        assert!(layout.plugins_dir().is_dir());
        assert!(layout.removed_plugins_dir().is_dir());
        assert!(layout.config_dir().is_dir());
        assert!(layout.logs_dir().is_dir());
        assert_eq!(
            layout.plugin_dir("example.demo").unwrap(),
            tmp.path().join("plugins").join("example.demo")
        );
    }
}
