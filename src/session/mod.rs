//! Headless session daemon, isolated per-session workers, IPC protocol, and
//! `.gdkp` project persistence & locking.

pub mod client;
pub mod daemon;
pub mod project_io;
pub mod protocol;
pub mod worker;

pub use client::{DaemonClient, DaemonConnection};
pub use protocol::{
    DaemonRequest, DaemonResponse, DaemonStatusPayload, SessionClosePayload, SessionInfo,
    SessionOpenPayload, SessionSavePayload, SessionsListPayload, WorkerRequest,
};
