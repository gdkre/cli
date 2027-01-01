//! Pre-uninstall process detection and graceful termination so Windows DLL /
//! executable locks (e.g. `gdk.exe` desktop or `gdk mcp serve` holding
//! `gdk_backend.dll`) are detected before mutating installation directories.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::paths::DataLayout;
use crate::velopack::VelopackInstall;

/// Describes a running GDK process that may hold locks on installation files.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunningGdkProcess {
    pub pid: u32,
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<PathBuf>,
}

fn path_starts_with_ci(path: &Path, prefix: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        let p = path
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        let mut pre = prefix
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if pre.is_empty() {
            return false;
        }
        if p == pre {
            return true;
        }
        pre.push('\\');
        p.starts_with(&pre)
    }
    #[cfg(not(target_os = "windows"))]
    {
        if path.starts_with(prefix) {
            return true;
        }
        if let (Ok(canon_path), Ok(canon_prefix)) =
            (std::fs::canonicalize(path), std::fs::canonicalize(prefix))
        {
            return canon_path.starts_with(canon_prefix);
        }
        false
    }
}

/// Classifies whether an external running process belongs to the target GDK
/// installation (`layout` / `velopack`) and therefore risks locking files
/// during uninstall.
pub fn classify_candidate_process(
    pid: u32,
    name: &str,
    exe_path: Option<&Path>,
    cmd_line: Option<&str>,
    layout: &DataLayout,
    velopack: Option<&VelopackInstall>,
    isolated_data_dir: bool,
) -> Option<RunningGdkProcess> {
    if pid == std::process::id() {
        return None;
    }

    let lower_name = name.to_ascii_lowercase();
    let is_gdk_bin = matches!(lower_name.as_str(), "gdk" | "gdk.exe");
    if !is_gdk_bin {
        return None;
    }

    if let Some(vp) = velopack
        && let Some(exe) = exe_path
        && path_starts_with_ci(exe, &vp.root_dir)
    {
        return Some(RunningGdkProcess {
            pid,
            name: name.to_string(),
            kind: "desktop-velopack".to_string(),
            executable: Some(exe.to_path_buf()),
        });
    }

    if let Some(exe) = exe_path
        && path_starts_with_ci(exe, &layout.desktops_dir())
    {
        return Some(RunningGdkProcess {
            pid,
            name: name.to_string(),
            kind: "desktop-managed".to_string(),
            executable: Some(exe.to_path_buf()),
        });
    }

    if let Some(exe) = exe_path
        && path_starts_with_ci(exe, &layout.bin_dir())
    {
        return Some(RunningGdkProcess {
            pid,
            name: name.to_string(),
            kind: "cli".to_string(),
            executable: Some(exe.to_path_buf()),
        });
    }

    if !isolated_data_dir
        && let Some(cmd) = cmd_line
        && cmd.to_ascii_lowercase().contains("mcp")
        && cmd.to_ascii_lowercase().contains("serve")
    {
        return Some(RunningGdkProcess {
            pid,
            name: name.to_string(),
            kind: "mcp-server".to_string(),
            executable: exe_path.map(Path::to_path_buf),
        });
    }

    None
}

/// Detects running GDK processes (Desktop or CLI/MCP server) that may lock
/// `gdk.exe` or `gdk_backend.dll` under `layout` or `velopack`.
pub fn detect_running_gdk_processes(
    layout: &DataLayout,
    velopack: Option<&VelopackInstall>,
    isolated_data_dir: bool,
) -> Vec<RunningGdkProcess> {
    #[cfg(target_os = "windows")]
    {
        detect_windows_gdk_processes(layout, velopack, isolated_data_dir)
    }
    #[cfg(unix)]
    {
        detect_unix_gdk_processes(layout, velopack, isolated_data_dir)
    }
}

/// Gracefully terminates the given running GDK processes and waits up to
/// `timeout` for them to exit. Returns the list of PIDs that were terminated.
pub fn terminate_gdk_processes(
    processes: &[RunningGdkProcess],
    timeout: Duration,
) -> Result<Vec<u32>, String> {
    let mut terminated = Vec::new();
    for proc in processes {
        if proc.pid == std::process::id() {
            continue;
        }
        terminate_pid(proc.pid, timeout)?;
        terminated.push(proc.pid);
    }
    Ok(terminated)
}

#[cfg(target_os = "windows")]
fn detect_windows_gdk_processes(
    layout: &DataLayout,
    velopack: Option<&VelopackInstall>,
    isolated_data_dir: bool,
) -> Vec<RunningGdkProcess> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    type Handle = isize;
    const INVALID_HANDLE_VALUE: Handle = -1;
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> Handle;
        fn Process32FirstW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32)
        -> Handle;
        fn QueryFullProcessImageNameW(
            h_process: Handle,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    struct HandleGuard(Handle);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap == 0 {
        return Vec::new();
    }
    let _snap_guard = HandleGuard(snap);

    let mut entry = ProcessEntry32W {
        dw_size: std::mem::size_of::<ProcessEntry32W>() as u32,
        cnt_usage: 0,
        th32_process_id: 0,
        th32_default_heap_id: 0,
        th32_module_id: 0,
        cnt_threads: 0,
        th32_parent_process_id: 0,
        pc_pri_class_base: 0,
        dw_flags: 0,
        sz_exe_file: [0u16; 260],
    };

    let mut found = Vec::new();
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        let nul = entry
            .sz_exe_file
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.sz_exe_file.len());
        let name = String::from_utf16_lossy(&entry.sz_exe_file[..nul]);

        if name.eq_ignore_ascii_case("gdk.exe") && entry.th32_process_id != std::process::id() {
            let mut exe_path = None;
            let proc_h =
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32_process_id) };
            if proc_h != 0 && proc_h != INVALID_HANDLE_VALUE {
                let _proc_guard = HandleGuard(proc_h);
                let mut buf = vec![0u16; 1024];
                let mut size = buf.len() as u32;
                if unsafe { QueryFullProcessImageNameW(proc_h, 0, buf.as_mut_ptr(), &mut size) }
                    != 0
                {
                    let os = OsString::from_wide(&buf[..size as usize]);
                    exe_path = Some(PathBuf::from(os));
                }
            }

            if let Some(matched) = classify_candidate_process(
                entry.th32_process_id,
                &name,
                exe_path.as_deref(),
                None,
                layout,
                velopack,
                isolated_data_dir,
            ) {
                found.push(matched);
            }
        }

        ok = unsafe { Process32NextW(snap, &mut entry) };
    }

    found
}

#[cfg(target_os = "windows")]
fn terminate_pid(pid: u32, timeout: Duration) -> Result<(), String> {
    type Handle = isize;
    const INVALID_HANDLE_VALUE: Handle = -1;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const SYNCHRONIZE: u32 = 0x0010_0000;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32)
        -> Handle;
        fn TerminateProcess(h_process: Handle, u_exit_code: u32) -> i32;
        fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    let handle = unsafe { OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, 0, pid) };
    if handle == 0 || handle == INVALID_HANDLE_VALUE {
        // Process may already have exited.
        return Ok(());
    }
    let res = unsafe {
        let term = TerminateProcess(handle, 1);
        let wait_ms = u32::try_from(timeout.as_millis()).unwrap_or(5_000);
        let _ = WaitForSingleObject(handle, wait_ms);
        let _ = CloseHandle(handle);
        term
    };
    if res == 0 {
        return Err(format!("failed to terminate GDK process (pid {pid})"));
    }
    Ok(())
}

#[cfg(any(unix, test))]
fn parse_ps_pid_and_args_line(line: &str) -> Option<(u32, &str)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let split_idx = trimmed.find(char::is_whitespace)?;
    let pid = trimmed[..split_idx].parse::<u32>().ok()?;
    let cmd_line = trimmed[split_idx..].trim_start();
    if cmd_line.is_empty() {
        return None;
    }
    Some((pid, cmd_line))
}

#[cfg(target_os = "macos")]
fn unix_process_exe_path(pid: u32) -> Option<PathBuf> {
    use std::ffi::{OsStr, c_int, c_void};
    use std::os::unix::ffi::OsStrExt;

    // `PROC_PIDPATHINFO_MAXSIZE` on macOS (`4 * MAXPATHLEN`).
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

    unsafe extern "C" {
        fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
    }

    let pid_i32 = c_int::try_from(pid).ok()?;
    let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    let len = unsafe {
        proc_pidpath(
            pid_i32,
            buf.as_mut_ptr().cast::<c_void>(),
            PROC_PIDPATHINFO_MAXSIZE as u32,
        )
    };
    if len <= 0 {
        return None;
    }
    let bounded_len = usize::try_from(len).ok()?.min(buf.len());
    let slice = &buf[..bounded_len];
    let nul_end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if nul_end == 0 {
        return None;
    }
    Some(PathBuf::from(OsStr::from_bytes(&slice[..nul_end])))
}

#[cfg(target_os = "linux")]
fn unix_process_exe_path(pid: u32) -> Option<PathBuf> {
    let link = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    if let Some(s) = link.to_str()
        && let Some(stripped) = s.strip_suffix(" (deleted)")
    {
        return Some(PathBuf::from(stripped));
    }
    Some(link)
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn unix_process_exe_path(_pid: u32) -> Option<PathBuf> {
    None
}

#[cfg(unix)]
fn detect_unix_gdk_processes(
    layout: &DataLayout,
    velopack: Option<&VelopackInstall>,
    isolated_data_dir: bool,
) -> Vec<RunningGdkProcess> {
    use std::process::Command;

    // Use `-ww` so BSD `ps` (macOS) and procps `ps` (Linux) do not truncate
    // long paths/arguments at 80 columns, and avoid `comm=` as an intermediate
    // column (macOS BSD `ps` prints the full path for `comm=` and truncates it
    // to 16 chars when followed by `args=`).
    #[cfg(target_os = "macos")]
    let ps_args = ["-axww", "-o", "pid=,args="];
    #[cfg(not(target_os = "macos"))]
    let ps_args = ["-eww", "-o", "pid=,args="];

    let Ok(out) = Command::new("ps").args(ps_args).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }

    let self_pid = std::process::id();
    let text = String::from_utf8_lossy(&out.stdout);
    let mut found = Vec::new();
    for line in text.lines() {
        let Some((pid, cmd_line)) = parse_ps_pid_and_args_line(line) else {
            continue;
        };
        if pid == self_pid {
            continue;
        }

        let exe_path = unix_process_exe_path(pid)
            .or_else(|| cmd_line.split_whitespace().next().map(PathBuf::from));
        let Some(base_name) = exe_path
            .as_deref()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
        else {
            continue;
        };

        if let Some(matched) = classify_candidate_process(
            pid,
            base_name,
            exe_path.as_deref(),
            Some(cmd_line),
            layout,
            velopack,
            isolated_data_dir,
        ) {
            found.push(matched);
        }
    }
    found
}

#[cfg(unix)]
fn terminate_pid(pid: u32, timeout: Duration) -> Result<(), String> {
    use std::process::Command;
    use std::time::Instant;

    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let alive = Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .is_ok_and(|s| s.success());
        if !alive {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_velopack_managed_cli_and_ignores_unrelated_processes() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(tmp.path());
        let vp_root = tmp.path().join("GDK");
        let vp = VelopackInstall {
            version: "0.2.0".into(),
            channel: None,
            root_dir: vp_root.clone(),
            app_dir: vp_root.join("current"),
            executable: vp_root.join("current").join("gdk.exe"),
            launcher: None,
            updater: None,
            bundled_engine: None,
        };

        let vp_hit = classify_candidate_process(
            999_991,
            "gdk.exe",
            Some(&vp.executable),
            None,
            &layout,
            Some(&vp),
            true,
        )
        .unwrap();
        assert_eq!(vp_hit.kind, "desktop-velopack");

        let managed_exe = layout.desktops_dir().join("0.2.1").join("gdk.exe");
        let managed_hit = classify_candidate_process(
            999_992,
            "gdk.exe",
            Some(&managed_exe),
            None,
            &layout,
            Some(&vp),
            true,
        )
        .unwrap();
        assert_eq!(managed_hit.kind, "desktop-managed");

        let unrelated = classify_candidate_process(
            999_993,
            "gdk.exe",
            Some(Path::new("/tmp/other-build/target/debug/gdk.exe")),
            Some("gdk mcp serve"),
            &layout,
            Some(&vp),
            true,
        );
        assert!(unrelated.is_none());

        let self_proc = classify_candidate_process(
            std::process::id(),
            "gdk.exe",
            Some(&vp.executable),
            None,
            &layout,
            Some(&vp),
            false,
        );
        assert!(self_proc.is_none());
    }

    #[test]
    fn parses_ps_pid_and_args_preserving_spaces_in_paths() {
        let line = "  8450 /Users/example/Library/Application Support/negative/gdk/desktops/0.2.0/gdk --data-dir /tmp/test mcp stdio";
        let (pid, args) = parse_ps_pid_and_args_line(line).unwrap();
        assert_eq!(pid, 8450);
        assert_eq!(
            args,
            "/Users/example/Library/Application Support/negative/gdk/desktops/0.2.0/gdk --data-dir /tmp/test mcp stdio"
        );
        assert!(parse_ps_pid_and_args_line("   ").is_none());
        assert!(parse_ps_pid_and_args_line("1234").is_none());
        assert!(parse_ps_pid_and_args_line("notapid /bin/gdk").is_none());
    }

    #[test]
    fn classifies_managed_desktop_under_path_with_spaces() {
        let root = PathBuf::from("/Users/example/Library/Application Support/negative/gdk");
        let layout = DataLayout::new(&root);
        let exe = layout.desktops_dir().join("0.2.0").join("gdk");
        let hit = classify_candidate_process(
            999_994,
            "gdk",
            Some(&exe),
            Some("gdk mcp stdio"),
            &layout,
            None,
            true,
        )
        .unwrap();
        assert_eq!(hit.kind, "desktop-managed");
        assert_eq!(hit.executable.as_deref(), Some(exe.as_path()));
    }

    #[cfg(unix)]
    #[test]
    fn path_prefix_matches_across_symlinked_roots() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let real_root = tmp.path().join("private_var");
        let desk_dir = real_root.join("desktops").join("0.2.0");
        std::fs::create_dir_all(&desk_dir).unwrap();
        let real_exe = desk_dir.join("gdk");
        std::fs::write(&real_exe, b"bin").unwrap();

        let alias_root = tmp.path().join("var");
        symlink(&real_root, &alias_root).unwrap();

        let layout = DataLayout::new(&alias_root);
        let hit = classify_candidate_process(
            999_995,
            "gdk",
            Some(&real_exe),
            Some("gdk mcp stdio"),
            &layout,
            None,
            true,
        )
        .unwrap();
        assert_eq!(hit.kind, "desktop-managed");
    }
}
