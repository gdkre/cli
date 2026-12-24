//! Shared toolchain installation, manifest, archive, and canonical storage
//! primitives used by both `gdk-cli` and the GDK desktop application.
//!
//! This crate intentionally carries zero UI or closed-source dependencies so
//! open-source tooling and desktop builds share one single source of truth.

pub mod archive;
pub mod manifest;
pub mod paths;
pub mod platform;
pub mod settings;
pub mod velopack;

pub use archive::{
    StagingDir, archive_plugin_dir, atomic_swap_executable, cleanup_old_executable,
    extract_archive_safely, extract_tar_gz_safely, extract_zip_safely, remove_managed_app_state,
    sha256_hex, validate_relative_archive_path, verify_sha256,
};
pub use manifest::{
    EngineArtifactMeta, EngineDownloadDescriptor, EngineManifest, EngineReleaseMeta,
    InstalledDesktopSummary, InstalledEngineSummary, PluginArtifact, PluginCatalog,
    PluginDownloadDescriptor, PluginRelease, UninstallOutcome, clear_active_version,
    compare_versions, list_installed_desktops, list_installed_engines, parse_active_version,
    prune_managed_engines, read_active_version, set_active_desktop, set_active_engine,
    uninstall_managed_desktop, uninstall_managed_engine, write_active_version,
};
pub use paths::{
    DataLayout, default_data_dir, is_env_overridden, validate_plugin_id, validate_version,
};
pub use platform::{
    backend_library_filename, current_target_id, current_target_id_lossy, desktop_binary_filename,
};
pub use velopack::{
    VelopackInstall, default_velopack_roots, detect_velopack_install, inspect_velopack_dir,
};
