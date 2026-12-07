use std::error::Error;
use std::fmt;
use std::io;

use vault_platform::PlatformError;
use vault_storage::StorageError;

/// Process hardening steps that must succeed before the daemon starts
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardeningStep {
    /// `prctl(PR_SET_DUMPABLE, 0)`
    NotDumpable,

    /// `setrlimit(RLIMIT_CORE, 0)`
    NoCoreDumps,

    /// `prctl(PR_SET_NO_NEW_PRIVS, 1)`
    NoNewPrivileges,
}

impl fmt::Display for HardeningStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let step = match self {
            HardeningStep::NotDumpable => "disabling process dumps",
            HardeningStep::NoCoreDumps => "disabling core files",
            HardeningStep::NoNewPrivileges => "setting no-new-privileges",
        };
        f.write_str(step)
    }
}

/// Errors that stop the daemon from starting or keep it from serving
///
/// No variant carries a passphrase, keyfile byte, record, path or command-line value: wrapped
/// errors hold fixed reasons and OS error codes only, so `Debug` and `Display` output is safe
/// to log (`SEC-AUDIT-001`)
#[derive(Debug)]
pub enum DaemonError {
    /// The command line is invalid; the reason never echoes an argument
    Usage(&'static str),

    /// A process hardening step failed, so the daemon refuses to start
    Hardening {
        step: HardeningStep,
        source: io::Error,
    },

    /// Blocking the shutdown signals or creating their `signalfd` failed
    Signals(io::Error),

    /// `CLOCK_BOOTTIME` cannot be read, so the watchdog cannot run and the vault must not
    /// unlock (ADR-0001)
    Clock(PlatformError),

    /// The vault directory cannot be opened or locked
    Storage(StorageError),

    /// The runtime directory failed a safety check or could not be prepared (ADR-0002)
    RuntimeDir(PlatformError),

    /// Another pvaultd holds the runtime directory lock
    AlreadyRunning,

    /// Something other than a socket sits at the socket path; it is left alone
    SocketPathOccupied,

    /// Binding the socket or setting its mode failed
    Socket(io::Error),

    /// Waiting for socket or signal events failed
    Poll(io::Error),
}

impl fmt::Display for DaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DaemonError::Usage(reason) => write!(f, "Daemon-error: Invalid arguments: {reason}"),
            DaemonError::Hardening { step, source } => {
                write!(f, "Daemon-error: Hardening failed while {step}: {source}")
            }
            DaemonError::Signals(err) => {
                write!(f, "Daemon-error: Cannot set up signal handling: {err}")
            }
            DaemonError::Clock(err) => write!(f, "Daemon-error: {err}"),
            DaemonError::Storage(err) => write!(f, "Daemon-error: {err}"),
            DaemonError::RuntimeDir(err) => write!(f, "Daemon-error: {err}"),
            DaemonError::AlreadyRunning => write!(
                f,
                "Daemon-error: Another pvaultd is already running for this user"
            ),
            DaemonError::SocketPathOccupied => write!(
                f,
                "Daemon-error: Socket path is taken by something other than a socket"
            ),
            DaemonError::Socket(err) => write!(f, "Daemon-error: Cannot create socket: {err}"),
            DaemonError::Poll(err) => write!(f, "Daemon-error: Waiting for events failed: {err}"),
        }
    }
}

impl Error for DaemonError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            DaemonError::Hardening { source, .. } => Some(source),
            DaemonError::Signals(err) | DaemonError::Socket(err) | DaemonError::Poll(err) => {
                Some(err)
            }
            DaemonError::Clock(err) | DaemonError::RuntimeDir(err) => Some(err),
            DaemonError::Storage(err) => Some(err),
            DaemonError::Usage(_)
            | DaemonError::AlreadyRunning
            | DaemonError::SocketPathOccupied => None,
        }
    }
}
