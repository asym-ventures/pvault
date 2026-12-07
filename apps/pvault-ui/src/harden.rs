//! Process hardening and shutdown signals (ADR-0007, `SEC-MEM-003`, Threat Model Scenario 6)
//!
//! pvault-ui holds the passphrase while it is typed and one revealed value while it is shown.
//! Core dumps are off and same-user processes can no longer ptrace it or read its memory
//! through `/proc`; each step fails closed, so the UI refuses to start.
//!
//! `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` are blocked and read from a `signalfd`, so the
//! event loop wipes the screen and closes the daemon connection in normal code instead of
//! dying with a secret still drawn. `SIGWINCH` arrives the same way, as a resize

use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd};

use crate::error::{HardeningStep, UiError};
use crate::sys;

/// Signals that wipe the screen, close the connection and end the UI. Without this, each would
/// kill the process outright with whatever was on screen left there
pub const SHUTDOWN_SIGNALS: [libc::c_int; 4] =
    [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

/// Bytes in one `signalfd_siginfo` record
const SIGINFO_LEN: usize = 128;

const _: () = assert!(SIGINFO_LEN == std::mem::size_of::<libc::signalfd_siginfo>());

/// Turns off dumps and core files, so no typed passphrase or revealed value can reach a core
/// file or a same-user debugger
pub fn harden_process() -> Result<(), UiError> {
    sys::set_not_dumpable().map_err(|source| UiError::Hardening {
        step: HardeningStep::NotDumpable,
        source,
    })?;
    sys::disable_core_dumps().map_err(|source| UiError::Hardening {
        step: HardeningStep::NoCoreDumps,
        source,
    })
}

/// A signal read from [`Signals`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// `SIGWINCH`: the terminal changed size
    Resize,

    /// One of [`SHUTDOWN_SIGNALS`]
    Shutdown(i32),
}

/// The shutdown signals and `SIGWINCH`, delivered through a `signalfd`
#[derive(Debug)]
pub struct Signals(File);

impl Signals {
    /// Blocks [`SHUTDOWN_SIGNALS`] and `SIGWINCH` and opens their `signalfd`
    ///
    /// Must run before any other thread starts, so that no thread is left where the default
    /// action would still kill the process
    pub fn install() -> Result<Self, UiError> {
        let mut signals = [libc::SIGWINCH; SHUTDOWN_SIGNALS.len() + 1];
        signals[..SHUTDOWN_SIGNALS.len()].copy_from_slice(&SHUTDOWN_SIGNALS);
        sys::signal_fd(&signals).map(Self).map_err(UiError::Signals)
    }

    /// The next pending signal, or `None` when none is pending
    pub fn pending(&mut self) -> Option<Signal> {
        let mut info = [0u8; SIGINFO_LEN];
        match self.0.read(&mut info) {
            Ok(SIGINFO_LEN) => {
                let signo = u32::from_ne_bytes([info[0], info[1], info[2], info[3]]);
                let signo = i32::try_from(signo).unwrap_or(-1);
                Some(if signo == libc::SIGWINCH {
                    Signal::Resize
                } else {
                    Signal::Shutdown(signo)
                })
            }
            _ => None,
        }
    }
}

impl AsFd for Signals {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}
