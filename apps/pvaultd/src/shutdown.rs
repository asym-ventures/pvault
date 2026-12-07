//! What stops the daemon from outside the socket: `SIGINT`, `SIGTERM`, `SIGHUP` or `SIGQUIT`
//! in production, a stream end in tests (ADR-0002 rev 0.2.0, `FR-LOCK-004`)
//!
//! Signals are blocked and read from a `signalfd`, so the event loop sees them as one more
//! descriptor to poll: no handler runs at an arbitrary point, and the lock, wipe and unlink
//! happen in normal code. A signal that arrives during key derivation waits until it ends

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;

use crate::error::DaemonError;
use crate::sys;

/// Signals that lock the vault, unlink the socket and end the daemon. Without this, each
/// would kill the process outright and skip the wipe
pub const SHUTDOWN_SIGNALS: [libc::c_int; 4] =
    [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

/// Bytes in one `signalfd_siginfo` record
const SIGINFO_LEN: usize = 128;

const _: () = assert!(SIGINFO_LEN == std::mem::size_of::<libc::signalfd_siginfo>());

/// Why the daemon was told to stop
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    Signal(i32),

    /// The embedding code asked, through a [`Shutdown`] other than [`Signals`]
    Requested,
}

impl fmt::Display for StopReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            StopReason::Signal(libc::SIGINT) => f.write_str("SIGINT"),
            StopReason::Signal(libc::SIGTERM) => f.write_str("SIGTERM"),
            StopReason::Signal(libc::SIGHUP) => f.write_str("SIGHUP"),
            StopReason::Signal(libc::SIGQUIT) => f.write_str("SIGQUIT"),
            StopReason::Signal(other) => write!(f, "signal {other}"),
            StopReason::Requested => f.write_str("stop request"),
        }
    }
}

/// A descriptor that becomes readable when the daemon must stop
pub trait Shutdown: AsFd {
    /// Called once the descriptor polls readable; `None` for a spurious wakeup
    fn reason(&mut self) -> Option<StopReason>;
}

/// The shutdown signals, delivered through a `signalfd`
#[derive(Debug)]
pub struct Signals(File);

impl Signals {
    /// Blocks [`SHUTDOWN_SIGNALS`] and opens their `signalfd`
    ///
    /// Must run before any other thread starts, so that no thread is left where the default
    /// action would still kill the process
    pub fn install() -> Result<Self, DaemonError> {
        sys::signal_fd(&SHUTDOWN_SIGNALS)
            .map(Self)
            .map_err(DaemonError::Signals)
    }
}

impl AsFd for Signals {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Shutdown for Signals {
    fn reason(&mut self) -> Option<StopReason> {
        let mut info = [0u8; SIGINFO_LEN];
        match (&self.0).read(&mut info) {
            Ok(SIGINFO_LEN) => {
                let signo = u32::from_ne_bytes([info[0], info[1], info[2], info[3]]);
                Some(StopReason::Signal(i32::try_from(signo).unwrap_or(-1)))
            }
            _ => None,
        }
    }
}

/// Stops on any byte or on end of stream, so dropping or writing to the peer stops the daemon
impl Shutdown for UnixStream {
    fn reason(&mut self) -> Option<StopReason> {
        match self.read(&mut [0u8; 1]) {
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                None
            }
            _ => Some(StopReason::Requested),
        }
    }
}
