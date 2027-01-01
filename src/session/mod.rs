//! Headless session daemon, isolated per-session workers, IPC protocol, and
//! `.gdkp` project persistence & locking.

pub mod client;
pub mod daemon;
pub mod debugger;
pub mod network_policy;
pub mod project_io;
pub mod protocol;
pub mod worker;

pub use client::{
    DaemonClient, DaemonConnection, LiveDesktopSession, discover_desktop_sessions,
    forward_to_session, forward_to_session_required, list_all_sessions,
};
pub use protocol::{
    AgentRequest, ClientAttachment, ClientContext, DaemonRequest, DaemonResponse,
    DaemonStatusPayload, DebugRequest, SessionClosePayload, SessionEvent, SessionEventsPayload,
    SessionIdentity, SessionInfo, SessionJob, SessionJobsPayload, SessionOpenPayload,
    SessionPermissions, SessionSavePayload, SessionSnapshot, SessionsListPayload, WorkerRequest,
};
