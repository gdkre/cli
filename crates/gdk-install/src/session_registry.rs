//! Shared local session registry descriptors for live Desktop instances.
//!
//! Each running Desktop instance with the local session bridge enabled writes
//! `<data_dir>/daemon/desktop-<pid>.json` with same-user restricted permissions
//! and removes it cleanly on exit. Stale descriptors left behind after a crash
//! are automatically pruned by scanning live PIDs.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Filename prefix for Desktop session registry descriptors inside `<data_dir>/daemon/`.
pub const DESKTOP_SESSION_PREFIX: &str = "desktop-";

/// Access level governing CLI and IPC debugger operations on a session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DebugAccessPolicy {
    /// Block all debugger commands (`gdk dbg ...`).
    Off,
    /// Permit read-only inspection of an already-attached debugger while
    /// blocking launching, attaching, and execution/state mutations.
    #[default]
    Inspect,
    /// Permit full debugger control; launching and attaching remain gated
    /// independently by `allow_launch` and `allow_attach`.
    Allow,
}

impl DebugAccessPolicy {
    /// Returns the canonical lowercase string label (`"off"`, `"inspect"`, `"allow"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Inspect => "inspect",
            Self::Allow => "allow",
        }
    }

    /// Parses a policy string (`"off"`, `"inspect"`, `"allow"`), case-insensitively.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "deny" | "disabled" | "none" => Some(Self::Off),
            "inspect" | "read_only" | "read-only" | "readonly" => Some(Self::Inspect),
            "allow" | "full" | "control" => Some(Self::Allow),
            _ => None,
        }
    }
}

/// Effective debugger authorization state advertised by a live session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DebugPermissions {
    /// Coarse debugger access level (`off`, `inspect`, or `allow`).
    pub policy: DebugAccessPolicy,
    /// Permit launching executables under a debugger (`gdk dbg launch`).
    pub allow_launch: bool,
    /// Permit attaching to running processes, remotes, or crash dumps (`gdk dbg attach|connect|dump`).
    pub allow_attach: bool,
}

impl DebugPermissions {
    /// Returns full autonomous permissions (`allow` + launch + attach).
    #[must_use]
    pub const fn full() -> Self {
        Self {
            policy: DebugAccessPolicy::Allow,
            allow_launch: true,
            allow_attach: true,
        }
    }

    /// Returns whether read-only debugger inspection commands are permitted.
    #[must_use]
    pub const fn allows_inspect(self) -> bool {
        !matches!(self.policy, DebugAccessPolicy::Off)
    }

    /// Returns whether mutating execution/state control commands are permitted.
    #[must_use]
    pub const fn allows_control(self) -> bool {
        matches!(self.policy, DebugAccessPolicy::Allow)
    }

    /// Returns whether launching a new process under the debugger is permitted.
    #[must_use]
    pub const fn allows_launch(self) -> bool {
        self.allows_control() && self.allow_launch
    }

    /// Returns whether attaching to a process, remote URI, or dump is permitted.
    #[must_use]
    pub const fn allows_attach(self) -> bool {
        self.allows_control() && self.allow_attach
    }
}

/// On-disk descriptor published by a live Desktop instance to
/// `<data_dir>/daemon/desktop-<pid>.json` for same-user loopback attach.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DesktopSessionDescriptor {
    /// Stable session identifier for this Desktop instance (e.g. `desktop-12345`).
    pub id: String,
    /// Optional human-readable alias (project name or active binary basename).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// OS process ID of the Desktop instance.
    pub pid: u32,
    /// Loopback TCP address (`127.0.0.1:<port>`).
    pub addr: String,
    /// Per-instance random authentication token.
    pub token: String,
    /// Desktop window title or label.
    #[serde(default)]
    pub window_label: String,
    /// Active binary path (empty if no binary is currently loaded).
    #[serde(default)]
    pub binary: String,
    /// SHA-256 of the active binary revision (empty when idle/unknown).
    #[serde(default)]
    pub binary_sha256: String,
    /// Exact binary revision identifier used for join matching.
    #[serde(default)]
    pub binary_revision: String,
    /// Active `.gdkp` project path, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Revision of the `.gdkp` project last loaded or saved by the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_revision: Option<String>,
    /// Active analysis engine version, if known.
    #[serde(default)]
    pub engine_version: String,
    /// Active binary architecture label (e.g. `"X64"`).
    #[serde(default)]
    pub architecture: String,
    /// Active binary pointer width in bits (`32` or `64`, `0` when idle).
    #[serde(default)]
    pub bitness: u8,
    /// Whether the Desktop session bridge is currently enforcing read-only mode.
    #[serde(default)]
    pub read_only: bool,
    /// Whether new clients may attach (false when the session bridge is disabled).
    #[serde(default = "default_attachable")]
    pub attachable: bool,
    /// Whether the active workspace has unsaved edits.
    #[serde(default)]
    pub dirty: bool,
    /// Count of recorded annotation/workspace edits in the current session.
    #[serde(default)]
    pub edit_count: usize,
    /// Whether a debugger backend is currently attached or running.
    #[serde(default)]
    pub debugger_attached: bool,
    /// Effective CLI/IPC debugger authorization permissions for this Desktop session.
    #[serde(default)]
    pub debug_permissions: DebugPermissions,
    /// UNIX epoch timestamp (seconds) when this session bridge started.
    #[serde(default)]
    pub started_at: u64,
    /// UNIX epoch timestamp (seconds) when this descriptor was last refreshed.
    #[serde(default)]
    pub updated_at: u64,
}

fn default_attachable() -> bool {
    true
}

/// Returns the canonical descriptor path `<daemon_dir>/desktop-<pid>.json`.
pub fn desktop_session_file_path(daemon_dir: &Path, pid: u32) -> PathBuf {
    daemon_dir.join(format!("{DESKTOP_SESSION_PREFIX}{pid}.json"))
}

/// Checks whether a process with `pid` is currently alive on the host OS.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        type Handle = isize;
        const INVALID_HANDLE_VALUE: Handle = -1;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(
                dw_desired_access: u32,
                b_inherit_handle: i32,
                dw_process_id: u32,
            ) -> Handle;
            fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut u32) -> i32;
            fn CloseHandle(h_object: Handle) -> i32;
        }

        // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is a pure
        // handle lookup; we check for NULL/INVALID_HANDLE_VALUE before querying the
        // stack-owned `exit_code` pointer and always close the handle before returning.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle == 0 || handle == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut exit_code = 0u32;
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        unsafe {
            let _ = CloseHandle(handle);
        }
        ok != 0 && exit_code == STILL_ACTIVE
    }
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let Ok(pid_i32) = i32::try_from(pid) else {
            return false;
        };
        // SAFETY: Signal `0` performs a kernel existence/permission check only
        // without delivering any signal to the target process.
        let rc = unsafe { kill(pid_i32, 0) };
        if rc == 0 {
            return true;
        }
        // EPERM (1) indicates the process exists even though we cannot signal it.
        std::io::Error::last_os_error().raw_os_error() == Some(1)
    }
}

/// Atomically writes `<daemon_dir>/desktop-<pid>.json` with restricted same-user
/// permissions (`0o600` on Unix) so the auth token is not world-readable.
pub fn write_desktop_session(
    daemon_dir: &Path,
    desc: &DesktopSessionDescriptor,
) -> Result<PathBuf, String> {
    fs::create_dir_all(daemon_dir)
        .map_err(|e| format!("failed to create {}: {e}", daemon_dir.display()))?;
    let path = desktop_session_file_path(daemon_dir, desc.pid);
    let json = serde_json::to_string_pretty(desc)
        .map_err(|e| format!("failed to serialize desktop session descriptor: {e}"))?;
    let tmp = daemon_dir.join(format!(
        ".{DESKTOP_SESSION_PREFIX}{}.{}.tmp",
        desc.pid,
        uuid::Uuid::new_v4()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("failed to create {}: {e}", tmp.display()))?;
    if let Err(err) = file.write_all(json.as_bytes()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write {}: {err}", tmp.display()));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&path);
        if fs::rename(&tmp, &path).is_err() {
            let _ = fs::remove_file(&tmp);
            return Err(format!("failed to publish {}: {err}", path.display()));
        }
    }
    Ok(path)
}

/// Removes `<daemon_dir>/desktop-<pid>.json` if present.
pub fn remove_desktop_session(daemon_dir: &Path, pid: u32) {
    let path = desktop_session_file_path(daemon_dir, pid);
    let _ = fs::remove_file(path);
}

/// Scans `<daemon_dir>/desktop-*.json`, automatically deletes descriptors whose
/// PID is no longer alive (or whose filename encodes a dead PID), and returns
/// all live descriptors sorted deterministically by `(started_at, pid)`.
pub fn scan_and_prune_desktop_sessions(daemon_dir: &Path) -> Vec<DesktopSessionDescriptor> {
    let Ok(entries) = fs::read_dir(daemon_dir) else {
        return Vec::new();
    };
    let mut live = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !fname.starts_with(DESKTOP_SESSION_PREFIX) || !fname.ends_with(".json") {
            continue;
        }
        let pid_from_name = fname
            .strip_prefix(DESKTOP_SESSION_PREFIX)
            .and_then(|s| s.strip_suffix(".json"))
            .and_then(|s| s.parse::<u32>().ok());

        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(_) => continue,
        };
        let parsed = match serde_json::from_str::<DesktopSessionDescriptor>(&raw) {
            Ok(desc) => desc,
            Err(_) => {
                // Only prune corrupt descriptor files if the PID encoded in the filename is dead.
                if pid_from_name.is_some_and(|p| !is_pid_alive(p)) {
                    let _ = fs::remove_file(&path);
                }
                continue;
            }
        };

        if !is_pid_alive(parsed.pid) {
            let _ = fs::remove_file(&path);
            continue;
        }
        live.push(parsed);
    }
    live.sort_by(|a, b| a.started_at.cmp(&b.started_at).then(a.pid.cmp(&b.pid)));
    live
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_descriptor(pid: u32) -> DesktopSessionDescriptor {
        DesktopSessionDescriptor {
            id: format!("desktop-{pid}"),
            name: Some("example".to_string()),
            pid,
            addr: "127.0.0.1:45123".to_string(),
            token: "tok-test-123".to_string(),
            window_label: "GDK - example".to_string(),
            binary: "/tmp/example.bin".to_string(),
            binary_sha256: "example-sha".to_string(),
            binary_revision: "example-revision".to_string(),
            project: Some("/tmp/example.gdkp".to_string()),
            project_revision: Some("example-project-revision".to_string()),
            engine_version: "0.2.1".to_string(),
            architecture: "X64".to_string(),
            bitness: 64,
            read_only: false,
            attachable: true,
            dirty: true,
            edit_count: 3,
            debugger_attached: false,
            debug_permissions: DebugPermissions::default(),
            started_at: 100,
            updated_at: 105,
        }
    }

    #[test]
    fn writes_scans_prunes_stale_and_removes_desktop_descriptors() {
        let tmp = tempfile::tempdir().unwrap();
        let daemon_dir = tmp.path().join("daemon");

        let live_pid = std::process::id();
        let live_desc = sample_descriptor(live_pid);
        let live_path = write_desktop_session(&daemon_dir, &live_desc).unwrap();
        assert!(live_path.is_file());

        // Write a stale descriptor for a guaranteed-dead PID.
        let dead_pid = 999_999_991;
        let dead_desc = sample_descriptor(dead_pid);
        let dead_path = write_desktop_session(&daemon_dir, &dead_desc).unwrap();
        assert!(dead_path.is_file());

        let found = scan_and_prune_desktop_sessions(&daemon_dir);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0], live_desc);
        assert!(!dead_path.exists(), "stale PID descriptor should be pruned");

        remove_desktop_session(&daemon_dir, live_pid);
        assert!(!live_path.exists());
        assert!(scan_and_prune_desktop_sessions(&daemon_dir).is_empty());
    }
}
