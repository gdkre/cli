//! SHA-256 verification, safe archive extraction (zip & tar.gz), atomic staging,
//! safe plugin archival, structured data wipe, and OS `PATH` cleanup.

use std::collections::HashSet;
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::paths::{
    DataLayout, INSTALL_STATE_FILE, LEGACY_ROOT_FILES, MANAGED_STATE_DIRS,
    UNINSTALL_WIPE_MARKER_FILE, default_data_dir, is_env_overridden,
};

/// Default maximum age for a short-lived `.uninstall-wipe` handoff marker (10 minutes).
pub const DEFAULT_WIPE_MARKER_MAX_AGE: Duration = Duration::from_secs(600);

const UNIX_PATH_BLOCK_MARKER: &str = "# Added by gdk-cli installer";

/// Maximum total uncompressed bytes allowed while extracting a single archive (1 GiB).
const MAX_ARCHIVE_UNCOMPRESSED_BYTES: u64 = 1024 * 1024 * 1024;

/// Computes the lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Verifies `bytes` against `expected_hex` (case-insensitive), failing closed
/// if `expected_hex` is missing or malformed.
pub fn verify_sha256(bytes: &[u8], expected_hex: &str, label: &str) -> Result<(), String> {
    let expected = expected_hex.trim();
    if expected.is_empty() {
        return Err(format!("missing SHA-256 checksum for {label}"));
    }
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid SHA-256 checksum format for {label} (expected 64 hex characters)"
        ));
    }
    let actual = sha256_hex(bytes);
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(format!(
            "SHA-256 verification failed for {label} (expected {expected}, got {actual})"
        ));
    }
    Ok(())
}

fn copy_bounded<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    total_written: &mut u64,
    label: &str,
) -> Result<(), String> {
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("failed to read {label}: {e}"))?;
        if n == 0 {
            break;
        }
        *total_written = total_written.saturating_add(n as u64);
        if *total_written > MAX_ARCHIVE_UNCOMPRESSED_BYTES {
            return Err(format!(
                "refusing to extract {label}: archive exceeds maximum uncompressed size ({MAX_ARCHIVE_UNCOMPRESSED_BYTES} bytes)"
            ));
        }
        writer
            .write_all(&buf[..n])
            .map_err(|e| format!("failed to write {label}: {e}"))?;
    }
    Ok(())
}

#[cfg(unix)]
fn apply_safe_unix_mode(file: &fs::File, mode: Option<u32>) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(raw) = mode
        && (raw & 0o111) != 0
    {
        file.set_permissions(fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("failed to set executable permissions: {e}"))?;
    }
    Ok(())
}

/// Validates that an archive entry path is strictly relative with no parent
/// traversal, root anchor, or drive prefix.
pub fn validate_relative_archive_path(path: &Path) -> Result<PathBuf, String> {
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "refusing to extract unsafe archive path: {}",
                    path.display()
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err("empty archive entry path".to_string());
    }
    Ok(clean)
}

/// Safely extracts a `.tar.gz` archive into `dest`, rejecting path traversal
/// and bounding total uncompressed size.
pub fn extract_tar_gz_safely(bytes: &[u8], dest: &Path) -> Result<(), String> {
    let decoder = flate2::read::GzDecoder::new(Cursor::new(bytes));
    let mut archive = tar::Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|e| format!("invalid tar.gz archive: {e}"))?;
    let mut total_written = 0u64;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| format!("corrupt tar entry: {e}"))?;
        let raw_path = entry
            .path()
            .map_err(|e| format!("invalid tar entry path: {e}"))?;
        let rel = validate_relative_archive_path(&raw_path)?;
        let out_path = dest.join(rel);
        if entry.header().entry_type().is_dir() {
            fs::create_dir_all(&out_path)
                .map_err(|e| format!("failed to create {}: {e}", out_path.display()))?;
        } else if entry.header().entry_type().is_file() {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
            }
            #[cfg(unix)]
            let mode = entry.header().mode().ok();
            let mut out = fs::File::create(&out_path)
                .map_err(|e| format!("failed to create {}: {e}", out_path.display()))?;
            copy_bounded(
                &mut entry,
                &mut out,
                &mut total_written,
                &out_path.display().to_string(),
            )?;
            #[cfg(unix)]
            apply_safe_unix_mode(&out, mode)?;
        }
    }
    Ok(())
}

/// Safely extracts a `.zip` archive into `dest`, rejecting path traversal
/// and streaming entries with a bounded total uncompressed size.
pub fn extract_zip_safely(bytes: &[u8], dest: &Path) -> Result<(), String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| format!("invalid zip archive: {e}"))?;
    let mut total_written = 0u64;
    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|e| format!("corrupt zip entry {i}: {e}"))?;
        let Some(enclosed) = file.enclosed_name() else {
            return Err(format!("refusing unsafe zip entry: {}", file.name()));
        };
        if file.is_symlink() {
            continue;
        }
        let rel = validate_relative_archive_path(&enclosed)?;
        let out_path = dest.join(rel);
        if file.is_dir() {
            fs::create_dir_all(&out_path)
                .map_err(|e| format!("failed to create {}: {e}", out_path.display()))?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
            }
            #[cfg(unix)]
            let mode = file.unix_mode();
            let mut out = fs::File::create(&out_path)
                .map_err(|e| format!("failed to create {}: {e}", out_path.display()))?;
            copy_bounded(
                &mut file,
                &mut out,
                &mut total_written,
                &out_path.display().to_string(),
            )?;
            #[cfg(unix)]
            apply_safe_unix_mode(&out, mode)?;
        }
    }
    Ok(())
}

/// Dispatches archive extraction by filename suffix (`.zip` or `.tar.gz`/`.tgz`).
pub fn extract_archive_safely(filename: &str, bytes: &[u8], dest: &Path) -> Result<(), String> {
    if filename.ends_with(".zip") {
        extract_zip_safely(bytes, dest)
    } else if filename.ends_with(".tar.gz") || filename.ends_with(".tgz") {
        extract_tar_gz_safely(bytes, dest)
    } else {
        Err(format!("unsupported package format: {filename}"))
    }
}

/// RAII staging directory that automatically cleans itself up on drop unless
/// committed into its final destination.
#[derive(Debug)]
pub struct StagingDir {
    path: PathBuf,
    committed: bool,
}

impl StagingDir {
    /// Creates a unique staging directory inside `parent` with the given `prefix`.
    pub fn create_in(parent: &Path, prefix: &str) -> Result<Self, String> {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        let path = parent.join(format!("{prefix}-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path)
            .map_err(|e| format!("failed to create staging dir {}: {e}", path.display()))?;
        Ok(Self {
            path,
            committed: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Replaces `dest` (if it exists) and atomically renames the staging
    /// directory into `dest`.
    pub fn commit_replace(mut self, dest: &Path) -> Result<(), String> {
        if dest.exists() {
            fs::remove_dir_all(dest)
                .map_err(|e| format!("failed to replace {}: {e}", dest.display()))?;
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::rename(&self.path, dest)
            .map_err(|e| format!("failed to move staged files into {}: {e}", dest.display()))?;
        self.committed = true;
        Ok(())
    }

    /// Renames the staging directory into `dest` without removing any prior directory.
    pub fn commit_into(mut self, dest: &Path) -> Result<(), String> {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::rename(&self.path, dest)
            .map_err(|e| format!("failed to move staged files into {}: {e}", dest.display()))?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Moves a direct plugin folder under `<root>/plugins/` into
/// `<root>/removed-plugins/<name>-<uuid>` for safe recovery.
pub fn archive_plugin_dir(root: &Path, plugin_path: &Path) -> Result<PathBuf, String> {
    let parent = root.join("plugins");
    if plugin_path.parent() != Some(parent.as_path())
        || !plugin_path.is_dir()
        || plugin_path.is_symlink()
    {
        return Err("only direct local plugin folders can be moved".into());
    }
    let backup = root.join("removed-plugins");
    fs::create_dir_all(&backup).map_err(|e| e.to_string())?;
    let dest = backup.join(format!(
        "{}-{}",
        plugin_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy(),
        uuid::Uuid::new_v4()
    ));
    fs::rename(plugin_path, &dest).map_err(|e| format!("could not move plugin | {e}"))?;
    Ok(dest)
}

/// Options controlling [`wipe_gdk_data`].
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WipeOptions {
    /// Also remove `<data_dir>/projects` and remove `<data_dir>` if empty.
    #[serde(default)]
    pub include_projects: bool,
    /// Allow removing the currently executing binary inside `<data_dir>/bin`.
    #[serde(default)]
    pub remove_current_exe: bool,
    /// Remove GDK CLI `PATH` registrations (Windows `HKCU\Environment\Path` and
    /// Unix shell RC installer blocks).
    #[serde(default)]
    pub clean_path: bool,
    /// Preview exact filesystem and `PATH` removals without mutating anything.
    #[serde(default)]
    pub dry_run: bool,
    /// Optional override for the currently executing binary path. When `None`,
    /// `std::env::current_exe().ok()` is used.
    #[serde(skip)]
    pub current_exe: Option<PathBuf>,
    /// Optional override for the secondary OS config directory (such as Linux
    /// `$XDG_CONFIG_HOME/negative/gdk`). When `None`, `layout.linux_config_dir()`
    /// is used.
    #[serde(skip)]
    pub secondary_config_dir: Option<PathBuf>,
}

/// Result of cleaning a single OS `PATH` registration target.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PathCleanupResult {
    pub target: String,
    pub removed_entries: Vec<String>,
    pub modified: bool,
}

/// Structured report returned by [`wipe_gdk_data`].
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WipeReport {
    pub root: PathBuf,
    pub dry_run: bool,
    pub include_projects: bool,
    pub removed: Vec<PathBuf>,
    pub preserved: Vec<PathBuf>,
    pub path_cleanups: Vec<PathCleanupResult>,
}

fn paths_refer_to_same_entry(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b))
        && ca == cb
    {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        let sa = a.to_string_lossy().replace('/', "\\");
        let sb = b.to_string_lossy().replace('/', "\\");
        if sa.eq_ignore_ascii_case(&sb) {
            return true;
        }
    }
    false
}

fn is_retryable_remove_error(err: &io::Error) -> bool {
    #[cfg(target_os = "windows")]
    {
        if err.kind() == io::ErrorKind::PermissionDenied {
            return true;
        }
        // ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_DIR_NOT_EMPTY (145).
        matches!(err.raw_os_error(), Some(5 | 32 | 145))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = err;
        false
    }
}

fn remove_path_entry(path: &Path) -> Result<bool, String> {
    const MAX_ATTEMPTS: u32 = 10;
    for attempt in 0..MAX_ATTEMPTS {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(format!("failed to inspect {}: {err}", path.display())),
        };
        let result = if meta.is_dir() && !meta.file_type().is_symlink() {
            fs::remove_dir_all(path)
        } else {
            fs::remove_file(path)
        };
        match result {
            Ok(()) => return Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) if attempt + 1 < MAX_ATTEMPTS && is_retryable_remove_error(&err) => {
                std::thread::sleep(Duration::from_millis(150));
            }
            Err(err) => return Err(format!("failed to remove {}: {err}", path.display())),
        }
    }
    Ok(false)
}

fn is_dir_empty(path: &Path) -> bool {
    fs::read_dir(path)
        .map(|mut entries| entries.next().is_none())
        .unwrap_or(false)
}

/// Writes a short-lived `<data_dir>/.uninstall-wipe` handoff marker so an
/// external uninstaller (such as Velopack's `--veloapp-uninstall` hook) knows
/// to invoke [`wipe_gdk_data`] with the requested options.
pub fn write_uninstall_wipe_marker(
    layout: &DataLayout,
    opts: &WipeOptions,
) -> Result<PathBuf, String> {
    fs::create_dir_all(layout.root())
        .map_err(|e| format!("failed to create {}: {e}", layout.root().display()))?;
    let path = layout.uninstall_wipe_marker_path();
    let payload =
        serde_json::to_string(opts).map_err(|e| format!("failed to serialize wipe marker: {e}"))?;
    fs::write(&path, payload).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    Ok(path)
}

/// Consumes (and deletes) `<data_dir>/.uninstall-wipe` if present and younger
/// than `max_age`. Expired markers are deleted and ignored so stale files from
/// interrupted runs never trigger unintended data loss.
pub fn consume_uninstall_wipe_marker(
    layout: &DataLayout,
    max_age: Duration,
) -> Option<WipeOptions> {
    let path = layout.uninstall_wipe_marker_path();
    let meta = fs::symlink_metadata(&path).ok()?;
    let fresh = meta
        .modified()
        .ok()
        .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
        .is_none_or(|age| age <= max_age);
    let raw = fs::read_to_string(&path).ok().unwrap_or_default();
    let _ = fs::remove_file(&path);
    if !fresh {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(WipeOptions::default());
    }
    serde_json::from_str::<WipeOptions>(trimmed)
        .ok()
        .or_else(|| Some(WipeOptions::default()))
}

/// Strips `# Added by gdk-cli installer` PATH blocks from a Unix shell RC file
/// (`~/.bashrc`, `~/.bash_profile`, `~/.zshrc`, `~/.profile`, `config.fish`).
/// Returns the updated file contents and the removed PATH lines.
pub fn strip_gdk_path_blocks(contents: &str) -> (String, Vec<String>) {
    let line_ending = if contents.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let had_trailing_newline = contents.ends_with('\n');
    let lines: Vec<&str> = contents.lines().collect();
    let mut kept: Vec<&str> = Vec::with_capacity(lines.len());
    let mut removed: Vec<String> = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        if lines[i].trim() == UNIX_PATH_BLOCK_MARKER {
            // Drop a single blank separator line inserted directly before the installer block.
            if kept.last().is_some_and(|l| l.trim().is_empty()) {
                kept.pop();
            }
            if let Some(next) = lines.get(i + 1) {
                let next_trimmed = next.trim();
                if next_trimmed.starts_with("export PATH=")
                    || next_trimmed.starts_with("fish_add_path ")
                {
                    removed.push(next_trimmed.to_string());
                    i += 2;
                    continue;
                }
            }
            removed.push(lines[i].trim().to_string());
            i += 1;
            continue;
        }
        kept.push(lines[i]);
        i += 1;
    }

    if removed.is_empty() {
        return (contents.to_string(), removed);
    }

    let mut out = kept.join(line_ending);
    if had_trailing_newline && !out.is_empty() {
        out.push_str(line_ending);
    }
    (out, removed)
}

/// Removes `# Added by gdk-cli installer` blocks from the specified shell RC files.
pub fn clean_unix_rc_files(
    rc_paths: &[PathBuf],
    dry_run: bool,
) -> Result<Vec<PathCleanupResult>, String> {
    let mut results = Vec::new();
    for path in rc_paths {
        let raw = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(format!("failed to read {}: {err}", path.display()));
            }
        };
        let (updated, removed_entries) = strip_gdk_path_blocks(&raw);
        if removed_entries.is_empty() {
            continue;
        }
        let modified = if dry_run {
            false
        } else {
            fs::write(path, updated)
                .map_err(|e| format!("failed to update {}: {e}", path.display()))?;
            true
        };
        results.push(PathCleanupResult {
            target: path.display().to_string(),
            removed_entries,
            modified,
        });
    }
    Ok(results)
}

fn normalize_windows_path_entry(raw: &str) -> String {
    raw.trim()
        .trim_matches('"')
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

/// Removes any semicolon-separated Windows `PATH` entries matching `targets`
/// (case-insensitive, slash/trailing-backslash normalized) while preserving the
/// order and unexpanded `%VAR%` references of all unrelated entries.
pub fn remove_windows_path_entries(raw_path: &str, targets: &[PathBuf]) -> (String, Vec<String>) {
    let normalized_targets: HashSet<String> = targets
        .iter()
        .map(|p| normalize_windows_path_entry(&p.to_string_lossy()))
        .filter(|s| !s.is_empty())
        .collect();

    if normalized_targets.is_empty() {
        return (raw_path.to_string(), Vec::new());
    }

    let mut kept = Vec::new();
    let mut removed = Vec::new();
    for entry in raw_path.split(';') {
        if entry.is_empty() {
            continue;
        }
        let norm = normalize_windows_path_entry(entry);
        if normalized_targets.contains(&norm) {
            removed.push(entry.to_string());
        } else {
            kept.push(entry);
        }
    }

    if removed.is_empty() {
        return (raw_path.to_string(), removed);
    }
    (kept.join(";"), removed)
}

#[cfg(target_os = "windows")]
pub fn clean_windows_user_path(
    targets: &[PathBuf],
    dry_run: bool,
) -> Result<Option<PathCleanupResult>, String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    type HKey = isize;
    const HKEY_CURRENT_USER: HKey = -2_147_483_647; // 0x8000_0001
    const KEY_QUERY_VALUE: u32 = 0x0001;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const HWND_BROADCAST: isize = 0xffff;
    const WM_SETTINGCHANGE: u32 = 0x001A;
    const SMTO_ABORTIFHUNG: u32 = 0x0002;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            hkey: HKey,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut HKey,
        ) -> u32;
        fn RegQueryValueExW(
            hkey: HKey,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> u32;
        fn RegSetValueExW(
            hkey: HKey,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> u32;
        fn RegCloseKey(hkey: HKey) -> u32;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn SendMessageTimeoutW(
            hwnd: isize,
            msg: u32,
            wparam: usize,
            lparam: isize,
            fu_flags: u32,
            u_timeout: u32,
            lpdw_result: *mut usize,
        ) -> isize;
    }

    struct RegKeyGuard(HKey);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    let subkey = to_wide_null("Environment");
    let value_name = to_wide_null("Path");
    let access = if dry_run {
        KEY_QUERY_VALUE
    } else {
        KEY_QUERY_VALUE | KEY_SET_VALUE
    };

    let mut raw_key: HKey = 0;
    let open_status =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, access, &mut raw_key) };
    if open_status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if open_status != ERROR_SUCCESS {
        return Err(format!(
            "failed to open HKCU\\Environment (Win32 error {open_status})"
        ));
    }
    let key = RegKeyGuard(raw_key);

    let mut value_type: u32 = 0;
    let mut byte_len: u32 = 0;
    let size_status = unsafe {
        RegQueryValueExW(
            key.0,
            value_name.as_ptr(),
            ptr::null_mut(),
            &mut value_type,
            ptr::null_mut(),
            &mut byte_len,
        )
    };
    if size_status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if size_status != ERROR_SUCCESS {
        return Err(format!(
            "failed to query HKCU\\Environment\\Path (Win32 error {size_status})"
        ));
    }
    if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
        return Ok(None);
    }

    let mut wide_buf = vec![0u16; (byte_len as usize).div_ceil(2) + 1];
    let mut actual_bytes = (wide_buf.len() * 2) as u32;
    let read_status = unsafe {
        RegQueryValueExW(
            key.0,
            value_name.as_ptr(),
            ptr::null_mut(),
            &mut value_type,
            wide_buf.as_mut_ptr().cast::<u8>(),
            &mut actual_bytes,
        )
    };
    if read_status != ERROR_SUCCESS {
        return Err(format!(
            "failed to read HKCU\\Environment\\Path (Win32 error {read_status})"
        ));
    }
    let nul_pos = wide_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or((actual_bytes as usize) / 2);
    let current = String::from_utf16_lossy(&wide_buf[..nul_pos]);

    let (updated, removed_entries) = remove_windows_path_entries(&current, targets);
    if removed_entries.is_empty() {
        return Ok(None);
    }

    if dry_run {
        return Ok(Some(PathCleanupResult {
            target: r"HKCU\Environment\Path".to_string(),
            removed_entries,
            modified: false,
        }));
    }

    let encoded = to_wide_null(&updated);
    let write_status = unsafe {
        RegSetValueExW(
            key.0,
            value_name.as_ptr(),
            0,
            value_type,
            encoded.as_ptr().cast::<u8>(),
            (encoded.len() * 2) as u32,
        )
    };
    if write_status != ERROR_SUCCESS {
        return Err(format!(
            "failed to update HKCU\\Environment\\Path (Win32 error {write_status})"
        ));
    }

    let mut broadcast_result: usize = 0;
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            subkey.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            1000,
            &mut broadcast_result,
        );
    }

    Ok(Some(PathCleanupResult {
        target: r"HKCU\Environment\Path".to_string(),
        removed_entries,
        modified: true,
    }))
}

/// Removes GDK CLI `PATH` registrations on the current operating system.
pub fn clean_gdk_path_entries(
    layout: &DataLayout,
    dry_run: bool,
) -> Result<Vec<PathCleanupResult>, String> {
    #[cfg(target_os = "windows")]
    {
        let mut targets = vec![
            layout.bin_dir(),
            PathBuf::from(r"%LOCALAPPDATA%\negative\gdk\bin"),
        ];
        if !is_env_overridden() && layout.root() == default_data_dir() {
            let default_bin = default_data_dir().join("bin");
            if !targets.contains(&default_bin) {
                targets.push(default_bin);
            }
        }
        Ok(clean_windows_user_path(&targets, dry_run)?
            .into_iter()
            .collect())
    }
    #[cfg(unix)]
    {
        let _ = layout;
        let _ = (default_data_dir, is_env_overridden);
        let mut rc_paths = Vec::new();
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            let h = PathBuf::from(home);
            rc_paths.push(h.join(".bashrc"));
            rc_paths.push(h.join(".bash_profile"));
            rc_paths.push(h.join(".zshrc"));
            rc_paths.push(h.join(".profile"));
            let fish_base = std::env::var_os("XDG_CONFIG_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| h.join(".config"));
            rc_paths.push(fish_base.join("fish").join("config.fish"));
        }
        clean_unix_rc_files(&rc_paths, dry_run)
    }
}

/// Wipes GDK-managed data according to `opts` and returns a structured
/// [`WipeReport`] listing every removed (or planned-removal) path, preserved
/// path, and `PATH` cleanup action.
pub fn wipe_gdk_data(layout: &DataLayout, opts: &WipeOptions) -> Result<WipeReport, String> {
    let root = layout.root();
    if !root.is_absolute() || root.is_symlink() {
        return Err(format!(
            "refusing to wipe non-absolute or symlinked root: {}",
            root.display()
        ));
    }

    let mut report = WipeReport {
        root: root.to_path_buf(),
        dry_run: opts.dry_run,
        include_projects: opts.include_projects,
        removed: Vec::new(),
        preserved: Vec::new(),
        path_cleanups: Vec::new(),
    };

    let current_exe = opts
        .current_exe
        .clone()
        .or_else(|| std::env::current_exe().ok());

    let mut planned_root_children: HashSet<PathBuf> = HashSet::new();

    // 1. Standard managed state directories.
    for name in MANAGED_STATE_DIRS {
        let path = root.join(name);
        if fs::symlink_metadata(&path).is_ok() {
            if !opts.dry_run {
                remove_path_entry(&path)?;
            }
            planned_root_children.insert(path.clone());
            report.removed.push(path);
        }
    }

    // 2. `bin/` directory (preserving currently executing binary unless requested).
    let bin_dir = layout.bin_dir();
    let mut bin_kept = false;
    if let Ok(meta) = fs::symlink_metadata(&bin_dir) {
        let preserve_exe = if !opts.remove_current_exe
            && meta.is_dir()
            && !meta.file_type().is_symlink()
            && let Some(exe) = current_exe.as_deref()
        {
            let mut entries: Vec<PathBuf> = fs::read_dir(&bin_dir)
                .map_err(|e| format!("failed to read {}: {e}", bin_dir.display()))?
                .flatten()
                .map(|e| e.path())
                .collect();
            entries.sort();
            let matching = entries
                .iter()
                .find(|entry| paths_refer_to_same_entry(entry, exe))
                .cloned();
            matching.map(|kept_exe| (entries, kept_exe))
        } else {
            None
        };

        if let Some((entries, kept_exe)) = preserve_exe {
            bin_kept = true;
            for entry in entries {
                if paths_refer_to_same_entry(&entry, &kept_exe) {
                    report.preserved.push(entry);
                } else {
                    if !opts.dry_run {
                        remove_path_entry(&entry)?;
                    }
                    report.removed.push(entry);
                }
            }
        } else {
            if !opts.dry_run {
                remove_path_entry(&bin_dir)?;
            }
            planned_root_children.insert(bin_dir.clone());
            report.removed.push(bin_dir);
        }
    }

    // 3. Known legacy/stray root files, install receipt, and any wipe marker.
    for name in LEGACY_ROOT_FILES
        .iter()
        .copied()
        .chain([UNINSTALL_WIPE_MARKER_FILE, INSTALL_STATE_FILE])
    {
        let path = root.join(name);
        if fs::symlink_metadata(&path).is_ok() {
            if !opts.dry_run {
                remove_path_entry(&path)?;
            }
            planned_root_children.insert(path.clone());
            report.removed.push(path);
        }
    }

    // 4. Secondary OS config directory (Linux `$XDG_CONFIG_HOME/negative/gdk`).
    let secondary = opts
        .secondary_config_dir
        .clone()
        .or_else(|| layout.linux_config_dir());
    if let Some(sec_dir) = secondary
        && sec_dir != root
        && sec_dir.is_absolute()
        && !sec_dir.is_symlink()
        && fs::symlink_metadata(&sec_dir).is_ok()
    {
        if !opts.dry_run {
            remove_path_entry(&sec_dir)?;
        }
        report.removed.push(sec_dir);
    }

    // 5. `projects/` directory: removed on factory wipe or if empty, otherwise preserved.
    let projects_dir = layout.projects_dir();
    if let Ok(meta) = fs::symlink_metadata(&projects_dir) {
        let remove_projects = opts.include_projects
            || (meta.is_dir() && !meta.file_type().is_symlink() && is_dir_empty(&projects_dir));
        if remove_projects {
            if !opts.dry_run {
                remove_path_entry(&projects_dir)?;
            }
            planned_root_children.insert(projects_dir.clone());
            report.removed.push(projects_dir);
        } else {
            report.preserved.push(projects_dir);
        }
    }

    // 6. Inspect remaining root entries and remove root if empty.
    if root.is_dir() {
        let mut remaining_root_entries: Vec<PathBuf> = fs::read_dir(root)
            .map_err(|e| format!("failed to read {}: {e}", root.display()))?
            .flatten()
            .map(|e| e.path())
            .collect();
        remaining_root_entries.sort();

        let mut has_remaining = false;
        for entry in remaining_root_entries {
            if opts.dry_run && planned_root_children.contains(&entry) {
                continue;
            }
            has_remaining = true;
            if entry == layout.bin_dir() && bin_kept {
                continue;
            }
            if !report.preserved.contains(&entry) {
                report.preserved.push(entry);
            }
        }

        if !has_remaining && (opts.dry_run || fs::remove_dir(root).is_ok()) {
            report.removed.push(root.to_path_buf());
        }
    }

    // 7. Optional OS PATH cleanup.
    if opts.clean_path {
        report.path_cleanups = clean_gdk_path_entries(layout, opts.dry_run)?;
    }

    Ok(report)
}

/// Per-subdirectory disk usage entry reported by [`measure_data_dir_usage`].
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirDiskUsage {
    pub name: String,
    pub path: PathBuf,
    pub bytes: u64,
}

fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        total = total.saturating_add(dir_size_bytes(&entry.path()));
    }
    total
}

/// Measures disk usage (in bytes) for every existing canonical subdirectory
/// under `layout.root()`.
pub fn measure_data_dir_usage(layout: &DataLayout) -> Vec<DirDiskUsage> {
    let mut results = Vec::new();
    for name in MANAGED_STATE_DIRS
        .iter()
        .copied()
        .chain(["bin", "projects"])
    {
        let path = layout.root().join(name);
        if path.exists() {
            results.push(DirDiskUsage {
                name: name.to_string(),
                bytes: dir_size_bytes(&path),
                path,
            });
        }
    }
    results
}

/// Finds and optionally removes orphaned temporary artifacts left behind by
/// interrupted installs, updates, or uninstalls (`.staging-*`, `.setup-*`,
/// `.self-update-*`, `*.old`, `*.uninstall`, `.gdk*.new-*`, temp `.tmp` files,
/// and expired `.uninstall-wipe` markers).
pub fn sweep_orphaned_artifacts(
    layout: &DataLayout,
    dry_run: bool,
) -> Result<Vec<PathBuf>, String> {
    let mut targets = Vec::new();

    let scan_prefixes: &[(PathBuf, &[&str])] = &[
        (layout.engines_dir(), &[".staging-", ".active-"]),
        (layout.desktops_dir(), &[".staging-", ".setup-", ".active-"]),
        (layout.cache_dir(), &[".self-update-"]),
        (layout.root().to_path_buf(), &[".install-state-"]),
    ];

    for (dir, prefixes) in scan_prefixes {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && prefixes.iter().any(|p| name.starts_with(p))
            {
                targets.push(path);
            }
        }
    }

    if let Ok(entries) = fs::read_dir(layout.bin_dir()) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".old")
                    || lower.ends_with(".uninstall")
                    || lower.contains(".new-")
                {
                    targets.push(path);
                }
            }
        }
    }

    // Expired `.uninstall-wipe` markers are orphaned leftovers.
    let marker = layout.uninstall_wipe_marker_path();
    if let Ok(meta) = fs::symlink_metadata(&marker)
        && let Ok(mtime) = meta.modified()
        && let Ok(age) = SystemTime::now().duration_since(mtime)
        && age > DEFAULT_WIPE_MARKER_MAX_AGE
    {
        targets.push(marker);
    }

    targets.sort();
    targets.dedup();

    if !dry_run {
        for path in &targets {
            remove_path_entry(path)?;
        }
    }

    Ok(targets)
}

/// Removes managed GDK application state directories under `root` while
/// preserving `projects/` and any unrecognized user files.
pub fn remove_managed_app_state(root: &Path) -> Result<Vec<PathBuf>, String> {
    let layout = DataLayout::new(root);
    let report = wipe_gdk_data(&layout, &WipeOptions::default())?;
    Ok(report.removed)
}

/// Removes any leftover `.old` executable left behind by a Windows self-update swap.
pub fn cleanup_old_executable(current_exe: &Path) {
    let backup = old_executable_path(current_exe);
    if backup.is_file() {
        let _ = fs::remove_file(&backup);
    }
}

fn old_executable_path(current_exe: &Path) -> PathBuf {
    let mut os = current_exe.as_os_str().to_os_string();
    os.push(".old");
    PathBuf::from(os)
}

/// Atomically swaps `current_exe` with `replacement` (Windows-safe via rename-and-replace).
pub fn atomic_swap_executable(current_exe: &Path, replacement: &Path) -> Result<(), String> {
    if !replacement.is_file() {
        return Err(format!(
            "replacement binary does not exist: {}",
            replacement.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(replacement, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("failed to mark replacement executable: {e}"))?;
    }

    let parent = current_exe
        .parent()
        .ok_or_else(|| format!("invalid executable path: {}", current_exe.display()))?;
    let staged_copy = parent.join(format!(
        ".{}.new-{}",
        current_exe
            .file_name()
            .unwrap_or_default()
            .to_string_lossy(),
        uuid::Uuid::new_v4()
    ));
    fs::copy(replacement, &staged_copy)
        .map_err(|e| format!("failed to stage replacement binary: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&staged_copy, fs::Permissions::from_mode(0o755));
    }

    #[cfg(target_os = "windows")]
    {
        let backup = old_executable_path(current_exe);
        if backup.exists() {
            let _ = fs::remove_file(&backup);
        }
        if let Err(err) = fs::rename(current_exe, &backup) {
            let _ = fs::remove_file(&staged_copy);
            return Err(format!(
                "failed to stage running executable for swap ({}): {err}",
                current_exe.display()
            ));
        }
        if let Err(err) = fs::rename(&staged_copy, current_exe) {
            let _ = fs::rename(&backup, current_exe);
            let _ = fs::remove_file(&staged_copy);
            return Err(format!(
                "failed to move new binary into {}: {err}",
                current_exe.display()
            ));
        }
        // Best-effort removal (Windows may keep the renamed running image locked until exit).
        let _ = fs::remove_file(&backup);
    }

    #[cfg(not(target_os = "windows"))]
    {
        if let Err(err) = fs::rename(&staged_copy, current_exe) {
            let _ = fs::remove_file(&staged_copy);
            return Err(format!(
                "failed to replace {}: {err}",
                current_exe.display()
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_verification_accepts_match_and_rejects_mismatch_or_empty() {
        let digest = sha256_hex(b"hello gdk");
        assert_eq!(digest.len(), 64);
        verify_sha256(b"hello gdk", &digest.to_uppercase(), "fixture").unwrap();
        assert!(verify_sha256(b"tampered", &digest, "fixture").is_err());
        assert!(verify_sha256(b"hello gdk", "", "fixture").is_err());
        assert!(verify_sha256(b"hello gdk", "not-a-sha256", "fixture").is_err());
    }

    #[test]
    fn archive_path_validation_rejects_traversal() {
        assert!(validate_relative_archive_path(Path::new("../evil.dll")).is_err());
        assert!(validate_relative_archive_path(Path::new("/abs/path.so")).is_err());
        assert_eq!(
            validate_relative_archive_path(Path::new("./libgdk_backend.so")).unwrap(),
            PathBuf::from("libgdk_backend.so")
        );
    }

    #[test]
    fn staging_dir_cleans_up_on_drop_and_commits_on_replace() {
        let tmp = tempfile::tempdir().unwrap();
        let dropped_path = {
            let stage = StagingDir::create_in(tmp.path(), ".stage").unwrap();
            let p = stage.path().to_path_buf();
            assert!(p.is_dir());
            p
        };
        assert!(!dropped_path.exists());

        let stage = StagingDir::create_in(tmp.path(), ".stage").unwrap();
        fs::write(stage.path().join("marker.txt"), "ok").unwrap();
        let dest = tmp.path().join("final");
        stage.commit_replace(&dest).unwrap();
        assert_eq!(fs::read_to_string(dest.join("marker.txt")).unwrap(), "ok");
    }

    #[test]
    fn archive_plugin_dir_moves_direct_child_into_removed_plugins() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin = tmp.path().join("plugins").join("example.demo");
        fs::create_dir_all(&plugin).unwrap();
        fs::write(plugin.join("plugin.json"), "{}").unwrap();

        let archived = archive_plugin_dir(tmp.path(), &plugin).unwrap();
        assert!(!plugin.exists());
        assert!(archived.join("plugin.json").is_file());
        assert_eq!(
            archived.parent(),
            Some(tmp.path().join("removed-plugins").as_path())
        );
    }

    fn seed_full_gdk_tree(root: &Path) {
        for rel in [
            "config/web_lease_token",
            "config/settings.json",
            "licenses/test.gdk-license",
            "engines/0.2.0/gdk_backend.dll",
            "desktops/0.2.0/gdk.exe",
            "cache/state.json",
            "logs/session.log",
            "symbols/demo.pdb",
            "signatures/custom.sig",
            "plugins/example.demo/plugin.json",
            "removed-plugins/old/plugin.json",
            "agents/state.json",
            "agent/cache.json",
            "live_modules/mod.bin",
            "bin/gdk.exe",
            "bin/gdk.exe.old",
            "backend.txt",
            "engine.txt",
            "pdb-symbol-servers.txt",
            "projects/work/project.gdkp",
            "personal.txt",
        ] {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "fixture").unwrap();
        }
    }

    #[test]
    fn wipe_dry_run_previews_exact_removals_without_mutating_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("negative").join("gdk");
        let sec_cfg = tmp.path().join("xdg-config").join("negative").join("gdk");
        seed_full_gdk_tree(&root);
        fs::create_dir_all(&sec_cfg).unwrap();
        fs::write(sec_cfg.join("legacy.json"), "{}").unwrap();

        let layout = DataLayout::new(&root);
        let report = wipe_gdk_data(
            &layout,
            &WipeOptions {
                include_projects: false,
                remove_current_exe: false,
                clean_path: false,
                dry_run: true,
                current_exe: Some(root.join("bin").join("gdk.exe")),
                secondary_config_dir: Some(sec_cfg.clone()),
            },
        )
        .unwrap();

        assert!(report.dry_run);
        assert!(report.removed.contains(&root.join("config")));
        assert!(report.removed.contains(&root.join("signatures")));
        assert!(
            report
                .removed
                .contains(&root.join("bin").join("gdk.exe.old"))
        );
        assert!(report.removed.contains(&root.join("backend.txt")));
        assert!(report.removed.contains(&sec_cfg));
        assert!(report.preserved.contains(&root.join("bin").join("gdk.exe")));
        assert!(report.preserved.contains(&root.join("projects")));
        assert!(report.preserved.contains(&root.join("personal.txt")));
        // Nothing was deleted on disk.
        assert!(root.join("config/web_lease_token").is_file());
        assert!(root.join("signatures/custom.sig").is_file());
        assert!(root.join("bin/gdk.exe.old").is_file());
        assert!(sec_cfg.join("legacy.json").is_file());
    }

    #[test]
    fn wipe_managed_preserves_projects_personal_files_and_running_binary() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("negative").join("gdk");
        let sec_cfg = tmp.path().join("xdg-config").join("negative").join("gdk");
        seed_full_gdk_tree(&root);
        fs::create_dir_all(&sec_cfg).unwrap();
        fs::write(sec_cfg.join("legacy.json"), "{}").unwrap();

        let layout = DataLayout::new(&root);
        let running_exe = root.join("bin").join("gdk.exe");
        let report = wipe_gdk_data(
            &layout,
            &WipeOptions {
                include_projects: false,
                remove_current_exe: false,
                clean_path: false,
                dry_run: false,
                current_exe: Some(running_exe.clone()),
                secondary_config_dir: Some(sec_cfg.clone()),
            },
        )
        .unwrap();

        assert!(!report.dry_run);
        for deleted in [
            "config",
            "licenses",
            "engines",
            "desktops",
            "cache",
            "logs",
            "symbols",
            "signatures",
            "plugins",
            "removed-plugins",
            "agents",
            "agent",
            "live_modules",
            "backend.txt",
            "engine.txt",
            "pdb-symbol-servers.txt",
            "bin/gdk.exe.old",
        ] {
            assert!(!root.join(deleted).exists(), "{deleted} should be deleted");
        }
        assert!(!sec_cfg.exists());
        assert!(running_exe.is_file());
        assert!(root.join("projects/work/project.gdkp").is_file());
        assert!(root.join("personal.txt").is_file());
    }

    #[test]
    fn wipe_factory_removes_projects_bin_and_empty_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("negative").join("gdk");
        seed_full_gdk_tree(&root);
        fs::remove_file(root.join("personal.txt")).unwrap();

        let layout = DataLayout::new(&root);
        let report = wipe_gdk_data(
            &layout,
            &WipeOptions {
                include_projects: true,
                remove_current_exe: true,
                clean_path: false,
                dry_run: false,
                current_exe: Some(root.join("bin").join("gdk.exe")),
                secondary_config_dir: None,
            },
        )
        .unwrap();

        assert!(report.include_projects);
        assert!(report.removed.contains(&root.join("projects")));
        assert!(report.removed.contains(&root.join("bin")));
        assert!(report.removed.contains(&root));
        assert!(!root.exists());
    }

    #[test]
    fn unix_rc_block_cleanup_strips_installer_blocks_only() {
        let tmp = tempfile::tempdir().unwrap();
        let bashrc = tmp.path().join(".bashrc");
        let fish = tmp.path().join("config.fish");
        fs::write(
            &bashrc,
            "export FOO=bar\n\n# Added by gdk-cli installer\nexport PATH=\"/home/example/.local/bin:$PATH\"\nexport BAZ=1\n",
        )
        .unwrap();
        fs::write(
            &fish,
            "set -x EDITOR vim\n\n# Added by gdk-cli installer\nfish_add_path \"/home/example/.local/bin\"\n",
        )
        .unwrap();

        let dry = clean_unix_rc_files(&[bashrc.clone(), fish.clone()], true).unwrap();
        assert_eq!(dry.len(), 2);
        assert!(dry.iter().all(|r| !r.modified));
        assert!(
            fs::read_to_string(&bashrc)
                .unwrap()
                .contains("gdk-cli installer")
        );

        let applied = clean_unix_rc_files(&[bashrc.clone(), fish.clone()], false).unwrap();
        assert_eq!(applied.len(), 2);
        assert!(applied.iter().all(|r| r.modified));
        assert_eq!(
            fs::read_to_string(&bashrc).unwrap(),
            "export FOO=bar\nexport BAZ=1\n"
        );
        assert_eq!(fs::read_to_string(&fish).unwrap(), "set -x EDITOR vim\n");
    }

    #[test]
    fn windows_path_entry_removal_is_case_insensitive_and_preserves_other_vars() {
        let raw = r"%USERPROFILE%\.cargo\bin;C:\Users\example\AppData\Local\negative\gdk\bin\;C:\Tools;%LOCALAPPDATA%\negative\gdk\bin";
        let targets = vec![
            PathBuf::from(r"c:\users\example\appdata\local\negative\gdk\bin"),
            PathBuf::from(r"%LOCALAPPDATA%\negative\gdk\bin"),
        ];
        let (updated, removed) = remove_windows_path_entries(raw, &targets);
        assert_eq!(updated, r"%USERPROFILE%\.cargo\bin;C:\Tools");
        assert_eq!(removed.len(), 2);
    }

    #[test]
    fn uninstall_wipe_marker_round_trips_and_consumes_once() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(tmp.path());
        let expected = WipeOptions {
            include_projects: false,
            clean_path: true,
            ..WipeOptions::default()
        };
        let marker = write_uninstall_wipe_marker(&layout, &expected).unwrap();
        assert!(marker.is_file());

        let consumed = consume_uninstall_wipe_marker(&layout, DEFAULT_WIPE_MARKER_MAX_AGE)
            .expect("marker should be consumed");
        assert!(consumed.clean_path);
        assert!(!consumed.include_projects);
        assert!(!marker.exists(), "marker must be deleted after consumption");
        assert_eq!(
            consume_uninstall_wipe_marker(&layout, DEFAULT_WIPE_MARKER_MAX_AGE),
            None
        );
    }

    #[test]
    fn sweep_orphaned_artifacts_cleans_staging_setup_old_and_measures_disk_usage() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(tmp.path());

        let orphans = [
            layout.engines_dir().join(".staging-abc/partial.dll"),
            layout.desktops_dir().join(".setup-xyz/setup.exe"),
            layout.cache_dir().join(".self-update-123/gdk.zip"),
            layout.bin_dir().join("gdk.exe.old"),
            layout.bin_dir().join("gdk.exe.uninstall"),
            layout.root().join(".install-state-dead.tmp"),
        ];
        for file in &orphans {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, b"leftover-bytes").unwrap();
        }
        // Legitimate files must not be touched by orphan sweep.
        let keep = layout.bin_dir().join("gdk.exe");
        fs::write(&keep, b"real-cli-binary").unwrap();

        let usage = measure_data_dir_usage(&layout);
        assert!(usage.iter().any(|u| u.name == "bin" && u.bytes > 0));
        assert!(usage.iter().any(|u| u.name == "engines" && u.bytes > 0));

        let preview = sweep_orphaned_artifacts(&layout, true).unwrap();
        assert_eq!(preview.len(), 6);
        assert!(layout.bin_dir().join("gdk.exe.old").is_file());

        let cleaned = sweep_orphaned_artifacts(&layout, false).unwrap();
        assert_eq!(cleaned.len(), 6);
        assert!(!layout.bin_dir().join("gdk.exe.old").exists());
        assert!(!layout.bin_dir().join("gdk.exe.uninstall").exists());
        assert!(!layout.engines_dir().join(".staging-abc").exists());
        assert!(!layout.desktops_dir().join(".setup-xyz").exists());
        assert!(!layout.cache_dir().join(".self-update-123").exists());
        assert!(keep.is_file());
    }
}
