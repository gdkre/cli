//! SHA-256 verification, safe archive extraction (zip & tar.gz), atomic staging,
//! and safe plugin archival.

use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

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

/// Removes managed GDK application state directories under `root` while
/// preserving `projects/` and any unrecognized user files.
pub fn remove_managed_app_state(root: &Path) -> Result<Vec<PathBuf>, String> {
    if !root.is_absolute() || root.is_symlink() {
        return Err(format!(
            "refusing to purge non-absolute or symlinked root: {}",
            root.display()
        ));
    }
    let mut removed = Vec::new();
    for name in [
        "config",
        "licenses",
        "engines",
        "desktops",
        "cache",
        "logs",
        "symbols",
        "plugins",
        "removed-plugins",
        "agents",
        "agent",
        "live_modules",
    ] {
        let path = root.join(name);
        match fs::remove_dir_all(&path) {
            Ok(()) => removed.push(path),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("failed to remove {}: {err}", path.display())),
        }
    }
    // Only remove empty directories; projects and personal files belong to the user.
    let _ = fs::remove_dir(root.join("projects"));
    let _ = fs::remove_dir(root);
    Ok(removed)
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
}
