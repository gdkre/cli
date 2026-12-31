//! Shared toolchain installation, manifest, archive, and canonical storage
//! primitives used by both `gdk-cli` and the GDK desktop application.
//!
//! This crate intentionally carries zero UI or closed-source dependencies so
//! open-source tooling and desktop builds share one single source of truth.

pub mod archive;
pub mod manifest;
pub mod paths;
pub mod platform;
pub mod process;
pub mod receipt;
pub mod session_registry;
pub mod settings;
pub mod velopack;

pub use archive::{
    DEFAULT_WIPE_MARKER_MAX_AGE, DirDiskUsage, PathCleanupResult, StagingDir, WipeOptions,
    WipeReport, archive_plugin_dir, atomic_swap_executable, clean_gdk_path_entries,
    clean_unix_rc_files, cleanup_old_executable, consume_uninstall_wipe_marker,
    extract_archive_safely, extract_tar_gz_safely, extract_zip_safely, measure_data_dir_usage,
    remove_managed_app_state, remove_windows_path_entries, sha256_hex, strip_gdk_path_blocks,
    sweep_orphaned_artifacts, validate_relative_archive_path, verify_sha256, wipe_gdk_data,
    write_uninstall_wipe_marker,
};
pub use manifest::{
    ActivePointerRepairReport, EngineArtifactMeta, EngineDownloadDescriptor, EngineManifest,
    EngineReleaseMeta, InstalledDesktopSummary, InstalledEngineSummary, PluginArtifact,
    PluginCatalog, PluginDownloadDescriptor, PluginRelease, UninstallOutcome, VersionCompatibility,
    check_version_compatibility, clear_active_version, compare_versions, install_engine_archive,
    list_installed_desktops, list_installed_engines, parse_active_version, prune_managed_engines,
    read_active_version, repair_velopack_active_pointers, resolve_desktop_executable,
    set_active_desktop, set_active_engine, uninstall_managed_desktop, uninstall_managed_engine,
    validate_engine_abi, version_train, write_active_version,
};
pub use paths::{
    DataLayout, INSTALL_STATE_FILE, LEGACY_ROOT_FILES, MANAGED_STATE_DIRS,
    UNINSTALL_WIPE_MARKER_FILE, default_data_dir, default_linux_config_dir, is_env_overridden,
    resolve_linux_config_dir, validate_plugin_id, validate_version,
};
pub use platform::{
    backend_library_filename, current_target_id, current_target_id_lossy, desktop_binary_filename,
};
pub use process::{
    RunningGdkProcess, classify_candidate_process, detect_running_gdk_processes,
    terminate_gdk_processes,
};
pub use receipt::{
    ComponentReceipt, InstallState, clear_velopack_install_state, read_install_state,
    record_velopack_install_state, sync_install_state, write_install_state,
};
pub use session_registry::{
    DESKTOP_SESSION_PREFIX, DebugAccessPolicy, DebugPermissions, DesktopSessionDescriptor,
    desktop_session_file_path, is_pid_alive, remove_desktop_session,
    scan_and_prune_desktop_sessions, write_desktop_session,
};
pub use velopack::{
    VelopackInstall, collect_linux_desktop_integration_paths, default_velopack_roots,
    detect_velopack_install, detect_velopack_install_in_layout, inspect_velopack_dir,
    uninstall_velopack_bundle, wait_for_velopack_install, wait_for_velopack_install_in_dir,
    wait_for_velopack_removal,
};
