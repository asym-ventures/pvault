//! pvaultd, the headless pvault security daemon (ADR-0001, ADR-0002, ADR-0003).
//!
//! - [`daemon`]: [`Daemon`], the single-thread event loop that serves one verified UI over
//!   `/run/user/<UID>/pvault/pvault.sock`, and locks, wipes and stops when it disconnects.
//! - [`socket`]: the runtime directory lock and the `0600` socket, unlinked on exit.
//! - [`shutdown`]: `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` through a `signalfd`.
//! - [`keyfile`]: the bounded, non-blocking keyfile read and the `OD-SEC-04` check.
//! - [`harden`]: no dumps or core files, no new privileges, and `mlockall` when allowed.
//! - [`config`]: the command line; no configuration file is read or written.
//! - [`log`]: lifecycle lines on stderr, never secrets (`SEC-AUDIT-001`).
//!
//! The daemon opens Unix stream sockets only, has no network, UI or async dependency
//! (`SEC-OFFLINE-001`, `FR-UI-001`), and writes nothing outside the vault directory and the
//! RAM-backed runtime directory (`PORT-CLEAN-001`). Every `unsafe` libc call lives in one
//! private module.

#![deny(unsafe_code)]

pub mod config;
pub mod daemon;
pub mod error;
pub mod harden;
pub mod keyfile;
pub mod log;
pub mod shutdown;
pub mod socket;
mod sys;

pub use config::{parse_args, Command, Config};
pub use daemon::{check_peer, Daemon, DaemonSetup, Exit, Fault, Tuning};
pub use error::{DaemonError, HardeningStep};
pub use harden::{harden_process, Hardening};
pub use log::Logger;
pub use shutdown::{Shutdown, Signals, StopReason, SHUTDOWN_SIGNALS};
pub use socket::{Endpoint, SOCKET_MODE};
