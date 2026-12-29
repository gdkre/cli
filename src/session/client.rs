//! Thin CLI client for connecting to, auto-starting, and issuing RPCs to the
//! local GDK headless session daemon.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
#[cfg(not(windows))]
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::RuntimeContext;
use crate::output::CliError;
use crate::session::daemon::{daemon_state_path, resolve_idle_timeout_secs};
use crate::session::project_io::is_pid_alive;
use crate::session::protocol::{
    DaemonRequest, DaemonRequestEnvelope, DaemonResponse, DaemonStateFile, WorkerRequest,
    tcp_rpc_roundtrip,
};

const PING_TIMEOUT: Duration = Duration::from_secs(2);
const DAEMON_START_TIMEOUT: Duration = Duration::from_secs(12);
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(600);

/// Active connection details for a reachable local session daemon.
#[derive(Clone, Debug)]
pub struct DaemonConnection {
    pub state: DaemonStateFile,
}

impl DaemonConnection {
    pub fn request_raw(
        &self,
        request: DaemonRequest,
        timeout: Duration,
    ) -> Result<Value, CliError> {
        let env = DaemonRequestEnvelope {
            token: self.state.token.clone(),
            request,
        };
        let resp: DaemonResponse = tcp_rpc_roundtrip(&self.state.addr, &env, timeout)?;
        match resp {
            DaemonResponse::Ok { data } => Ok(data),
            DaemonResponse::Err { error } => Err(error.into_cli_error()),
        }
    }

    pub fn request<T: DeserializeOwned>(
        &self,
        request: DaemonRequest,
        timeout: Duration,
    ) -> Result<T, CliError> {
        let data = self.request_raw(request, timeout)?;
        serde_json::from_value(data).map_err(|e| {
            CliError::runtime_failure(format!("failed to decode daemon response: {e}"))
        })
    }

    pub fn forward_worker<T: DeserializeOwned>(
        &self,
        session: Option<&str>,
        binary_hint: Option<&str>,
        worker_request: WorkerRequest,
    ) -> Result<T, CliError> {
        self.request(
            DaemonRequest::Forward {
                session: session.map(ToString::to_string),
                binary_hint: binary_hint.map(ToString::to_string),
                worker_request,
            },
            DEFAULT_RPC_TIMEOUT,
        )
    }
}

/// Helper facade for connecting to or auto-starting the local session daemon.
pub struct DaemonClient;

impl DaemonClient {
    /// Connects to an already-running daemon for `ctx.layout` without auto-starting one.
    pub fn try_connect(ctx: &RuntimeContext) -> Option<DaemonConnection> {
        let state_path = daemon_state_path(ctx);
        let raw = fs::read_to_string(&state_path).ok()?;
        let state: DaemonStateFile = serde_json::from_str(&raw).ok()?;
        if !is_pid_alive(state.pid) {
            let _ = fs::remove_file(&state_path);
            return None;
        }
        let conn = DaemonConnection { state };
        if conn.request_raw(DaemonRequest::Ping, PING_TIMEOUT).is_ok() {
            Some(conn)
        } else {
            None
        }
    }

    /// Connects to the local daemon, transparently auto-starting it if needed.
    pub fn ensure_running(
        ctx: &RuntimeContext,
        idle_timeout_secs: Option<u64>,
    ) -> Result<DaemonConnection, CliError> {
        if let Some(conn) = Self::try_connect(ctx) {
            return Ok(conn);
        }

        let daemon_dir = ctx.layout.daemon_dir();
        fs::create_dir_all(&daemon_dir).map_err(|e| {
            CliError::runtime_failure(format!(
                "failed to create daemon directory '{}': {e}",
                daemon_dir.display()
            ))
        })?;

        // Coordinate concurrent auto-starts with a short-lived lock file so parallel
        // `gdk open` calls in separate terminals share a single daemon cleanly.
        let start_lock = daemon_dir.join("start.lock");
        let acquired_start_lock = try_acquire_start_lock(&start_lock);
        if acquired_start_lock {
            // Re-check after acquiring lock in case another process just started it.
            if let Some(conn) = Self::try_connect(ctx) {
                let _ = fs::remove_file(&start_lock);
                return Ok(conn);
            }
            if let Err(err) = spawn_detached_daemon(ctx, idle_timeout_secs) {
                let _ = fs::remove_file(&start_lock);
                return Err(err);
            }
        }

        let deadline = Instant::now() + DAEMON_START_TIMEOUT;
        let mut backoff_ms = 25u64;
        while Instant::now() < deadline {
            if let Some(conn) = Self::try_connect(ctx) {
                if acquired_start_lock {
                    let _ = fs::remove_file(&start_lock);
                }
                return Ok(conn);
            }
            thread::sleep(Duration::from_millis(backoff_ms));
            backoff_ms = (backoff_ms + 25).min(150);
        }

        if acquired_start_lock {
            let _ = fs::remove_file(&start_lock);
        }
        Err(CliError::runtime_failure(
            "timed out waiting for local GDK session daemon to start",
        )
        .with_remediation("Check `gdk doctor --json` or try `gdk daemon start --json`."))
    }
}

fn try_acquire_start_lock(path: &PathBuf) -> bool {
    for attempt in 0..2 {
        match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(mut f) => {
                let _ = write!(f, "{}", std::process::id());
                return true;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Clean up stale start lock if holder process is dead.
                if attempt == 0
                    && let Ok(raw) = fs::read_to_string(path)
                    && let Ok(pid) = raw.trim().parse::<u32>()
                    && !is_pid_alive(pid)
                {
                    let _ = fs::remove_file(path);
                    continue;
                }
                return false;
            }
            Err(_) => return false,
        }
    }
    false
}

fn spawn_detached_daemon(
    ctx: &RuntimeContext,
    idle_timeout_secs: Option<u64>,
) -> Result<(), CliError> {
    let exe = std::env::current_exe().map_err(|e| {
        CliError::runtime_failure(format!("failed to resolve gdk executable path: {e}"))
    })?;

    let mut args: Vec<std::ffi::OsString> = vec![
        "--data-dir".into(),
        ctx.layout.root().as_os_str().to_os_string(),
        "--origin".into(),
        ctx.origin.clone().into(),
    ];
    if let Some(ev) = &ctx.engine_override {
        args.push("--engine-version".into());
        args.push(ev.clone().into());
    }
    if let Some(ep) = &ctx.engine_path_override {
        args.push("--engine-path".into());
        args.push(ep.as_os_str().to_os_string());
    }
    args.push("daemon".into());
    args.push("serve".into());
    args.push("--idle-timeout".into());
    args.push(resolve_idle_timeout_secs(idle_timeout_secs).to_string().into());

    #[cfg(windows)]
    {
        spawn_detached_windows(&exe, &args)
    }

    #[cfg(not(windows))]
    {
        let mut cmd = Command::new(&exe);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.spawn()
            .map_err(|e| CliError::runtime_failure(format!("failed to start gdk daemon: {e}")))?;
        Ok(())
    }
}

#[cfg(windows)]
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Spawns the background daemon on Windows with `bInheritHandles = FALSE` so the
/// daemon never holds open parent stdout/stderr pipes captured by shells or tests.
#[cfg(windows)]
fn spawn_detached_windows(
    exe: &std::path::Path,
    args: &[std::ffi::OsString],
) -> Result<(), CliError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    type Handle = isize;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: Handle,
        h_std_output: Handle,
        h_std_error: Handle,
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: Handle,
        h_thread: Handle,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateProcessW(
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *const std::ffi::c_void,
            lp_thread_attributes: *const std::ffi::c_void,
            b_inherit_handles: i32,
            dw_creation_flags: u32,
            lp_environment: *const std::ffi::c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    let mut cmd_str = quote_windows_arg(&exe.to_string_lossy());
    for arg in args {
        cmd_str.push(' ');
        cmd_str.push_str(&quote_windows_arg(&arg.to_string_lossy()));
    }

    let app_w: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut cmd_w: Vec<u16> = OsStr::new(&cmd_str).encode_wide().chain(Some(0)).collect();

    let si = StartupInfoW {
        cb: std::mem::size_of::<StartupInfoW>() as u32,
        lp_reserved: std::ptr::null_mut(),
        lp_desktop: std::ptr::null_mut(),
        lp_title: std::ptr::null_mut(),
        dw_x: 0,
        dw_y: 0,
        dw_x_size: 0,
        dw_y_size: 0,
        dw_x_count_chars: 0,
        dw_y_count_chars: 0,
        dw_fill_attribute: 0,
        dw_flags: 0,
        w_show_window: 0,
        cb_reserved2: 0,
        lp_reserved2: std::ptr::null_mut(),
        h_std_input: 0,
        h_std_output: 0,
        h_std_error: 0,
    };
    let mut pi = ProcessInformation {
        h_process: 0,
        h_thread: 0,
        dw_process_id: 0,
        dw_thread_id: 0,
    };

    let base_flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS;
    let mut ok = unsafe {
        CreateProcessW(
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0, // bInheritHandles = FALSE
            base_flags | CREATE_BREAKAWAY_FROM_JOB,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        // Fallback when running inside a restricted Windows Job Object that disallows breakaway.
        ok = unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0, // bInheritHandles = FALSE
                base_flags,
                std::ptr::null(),
                std::ptr::null(),
                &si,
                &mut pi,
            )
        };
    }
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        return Err(CliError::runtime_failure(format!(
            "failed to start gdk daemon: {err}"
        )));
    }
    unsafe {
        if pi.h_thread != 0 {
            let _ = CloseHandle(pi.h_thread);
        }
        if pi.h_process != 0 {
            let _ = CloseHandle(pi.h_process);
        }
    }
    Ok(())
}
