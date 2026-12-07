use std::error::Error;
use std::fmt;
use std::io;

use vault_ipc::IpcError;
use vault_platform::PlatformError;

/// Process hardening steps that must succeed before the UI starts
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardeningStep {
    /// `prctl(PR_SET_DUMPABLE, 0)`
    NotDumpable,

    /// `setrlimit(RLIMIT_CORE, 0)`
    NoCoreDumps,
}

impl fmt::Display for HardeningStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let step = match self {
            HardeningStep::NotDumpable => "disabling process dumps",
            HardeningStep::NoCoreDumps => "disabling core files",
        };
        f.write_str(step)
    }
}

/// Why a clipboard action failed; none of them ends the session (`FR-CLIP-001`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardFailure {
    /// Neither a Wayland display nor a local X display is set. A remote X display is never
    /// used, since reaching it would open a network connection (`SEC-OFFLINE-001`)
    NoDisplay,

    /// The display has no clipboard tool on `PATH`: wl-copy and wl-paste, or xclip
    NoTool,

    /// The clipboard tool could not be started or failed
    ToolFailed,

    /// The clipboard tool did not answer in time, so it was stopped
    ToolTimeout,

    /// The clipboard did not take the value
    NotTaken,

    /// The timer that purges the clipboard cannot run, because the clock cannot be read, so
    /// nothing was copied
    NoClock,
}

impl fmt::Display for ClipboardFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            ClipboardFailure::NoDisplay => "no local display clipboard is available",
            ClipboardFailure::NoTool => "install wl-clipboard or xclip to copy",
            ClipboardFailure::ToolFailed => "the clipboard tool failed",
            ClipboardFailure::ToolTimeout => "the clipboard tool did not answer in time",
            ClipboardFailure::NotTaken => "the clipboard did not take the value",
            ClipboardFailure::NoClock => "the clock that clears the clipboard cannot be read",
        };
        f.write_str(reason)
    }
}

/// Errors that stop the UI or end its connection to pvaultd, or make a clipboard action fail
///
/// No variant carries a passphrase, keyfile path, record or command-line value: wrapped errors
/// hold fixed reasons and OS error codes only, and the daemon line in
/// [`UiError::DaemonExited`] is a pvaultd log line, which never holds secrets either
/// (`SEC-AUDIT-001`). `Debug` and `Display` output is safe to show and log
#[derive(Debug)]
pub enum UiError {
    /// The command line is invalid; the reason never echoes an argument
    Usage(&'static str),

    /// Standard input or output is not a terminal. Nothing is drawn, so no frame can end up in
    /// a file or pipe (`INV-01`)
    NotATerminal,

    /// A hardening step failed, so the UI refuses to start
    Hardening {
        step: HardeningStep,
        source: io::Error,
    },

    /// Blocking the shutdown signals or creating their `signalfd` failed
    Signals(io::Error),

    /// Raw mode, the terminal size, reading keys or writing a frame failed
    Terminal(io::Error),

    /// Waiting for keys, signals or the daemon failed
    Poll(io::Error),

    /// The pvaultd executable could not be started
    Spawn(io::Error),

    /// pvaultd exited before it was listening; `line` is its last log line, if any
    DaemonExited { line: Option<String> },

    /// pvaultd did not start listening in time, so it was killed
    DaemonTimeout,

    /// Connecting to the daemon socket failed
    Connect(io::Error),

    /// The socket is not served by the pvaultd this UI started (ADR-0002, Threat Model
    /// Scenario 6)
    UnexpectedDaemon(PlatformError),

    /// The daemon closed the connection
    Disconnected,

    /// The daemon did not answer in time
    Timeout,

    /// A frame could not be written or read, or was not a valid response
    Ipc(IpcError),

    /// The daemon's answer does not belong to the request
    UnexpectedResponse,

    /// A shutdown signal arrived while waiting for the daemon
    Interrupted,

    /// Copying to, reading or clearing the clipboard failed; the session goes on
    Clipboard(ClipboardFailure),
}

impl fmt::Display for UiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UiError::Usage(reason) => write!(f, "Ui-error: Invalid arguments: {reason}"),
            UiError::NotATerminal => write!(
                f,
                "Ui-error: pvault-ui must run in a terminal, with neither input nor output redirected"
            ),
            UiError::Hardening { step, source } => {
                write!(f, "Ui-error: Hardening failed while {step}: {source}")
            }
            UiError::Signals(err) => {
                write!(f, "Ui-error: Cannot set up signal handling: {err}")
            }
            UiError::Terminal(err) => write!(f, "Ui-error: Terminal failed: {err}"),
            UiError::Poll(err) => write!(f, "Ui-error: Waiting for events failed: {err}"),
            UiError::Spawn(err) => {
                write!(f, "Ui-error: Cannot start the vault service: {err}")
            }
            UiError::DaemonExited { line: Some(line) } => write!(
                f,
                "Ui-error: The vault service stopped before it was ready: {line}"
            ),
            UiError::DaemonExited { line: None } => {
                write!(f, "Ui-error: The vault service stopped before it was ready")
            }
            UiError::DaemonTimeout => {
                write!(f, "Ui-error: The vault service did not start in time")
            }
            UiError::Connect(err) => {
                write!(f, "Ui-error: Cannot connect to the vault service: {err}")
            }
            UiError::UnexpectedDaemon(err) => write!(
                f,
                "Ui-error: The socket is not served by the vault service this UI started: {err}"
            ),
            UiError::Disconnected => {
                write!(f, "Ui-error: The vault service closed the connection")
            }
            UiError::Timeout => write!(f, "Ui-error: The vault service did not answer in time"),
            UiError::Ipc(err) => write!(f, "Ui-error: {err}"),
            UiError::UnexpectedResponse => {
                write!(f, "Ui-error: The vault service gave an answer that does not fit")
            }
            UiError::Interrupted => write!(f, "Ui-error: Stopped by a signal"),
            UiError::Clipboard(reason) => write!(f, "Ui-error: Clipboard: {reason}"),
        }
    }
}

impl Error for UiError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            UiError::Hardening { source, .. } => Some(source),
            UiError::Signals(err)
            | UiError::Terminal(err)
            | UiError::Poll(err)
            | UiError::Spawn(err)
            | UiError::Connect(err) => Some(err),
            UiError::UnexpectedDaemon(err) => Some(err),
            UiError::Ipc(err) => Some(err),
            UiError::Usage(_)
            | UiError::NotATerminal
            | UiError::DaemonExited { .. }
            | UiError::DaemonTimeout
            | UiError::Disconnected
            | UiError::Timeout
            | UiError::UnexpectedResponse
            | UiError::Interrupted
            | UiError::Clipboard(_) => None,
        }
    }
}
