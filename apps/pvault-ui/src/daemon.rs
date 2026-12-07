//! Starting pvaultd for this UI and the one connection to it (ADR-0002 rev 0.2.0, ADR-0007)
//!
//! The UI spawns its own daemon with `--peer-pid` set to its own PID, so that daemon serves only
//! this process. The socket is never probed: the first connection would become the one client.
//! Instead the UI waits for the daemon's `pvaultd: listening` line on stderr, which pvaultd
//! logs once `listen` succeeded, connects once, and checks with `SO_PEERCRED` that the socket
//! is served by the process it spawned (Threat Model Scenario 6, both ways).
//!
//! The daemon's stderr is drained on a thread for its whole life, so its log never blocks it.
//! Only the last line is kept, to explain a stop; pvaultd logs lifecycle lines only, never
//! secrets (`SEC-AUDIT-001`). Its stdout and stdin are closed.
//!
//! Each request gets exactly one response, in order. A call that fails leaves the stream out of
//! step, so the connection must be dropped. Dropping it closes the socket, and pvaultd locks,
//! wipes and exits (ADR-0002 kill-switch, `FR-LOCK-004`); the UI then waits for that exit. A new
//! session needs a new daemon

use std::ffi::OsString;
use std::fmt;
use std::io::{self, BufRead, BufReader};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{self, Child, ChildStderr, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use vault_ipc::{read_message, write_message, IpcError, Request, Response, SOCKET_FILE_NAME};
use vault_platform::{verified_peer, ExpectedPeer, RuntimeDir, RUNTIME_DIR_NAME};

use crate::config::Config;
use crate::error::UiError;
use crate::sys;

/// What pvaultd logs once it accepts connections
pub const LISTENING_LINE: &str = "pvaultd: listening";

/// File name of the daemon executable looked for next to pvault-ui
pub const DAEMON_FILE_NAME: &str = "pvaultd";

/// Longest wait for pvaultd to start listening
pub const START_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest wait for any response but the one to an unlock or vault creation, and for one
/// frame to be written or read once it started
pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest wait for pvaultd to exit once its connection is closed; it finishes a key
/// derivation first. After that it is killed
pub const EXIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest daemon log line kept; longer ones are cut
const MAX_LOG_LINE: usize = 512;

/// Where a request waits for its response
#[derive(Clone, Copy)]
enum Wait<'a> {
    /// Up to [`RESPONSE_TIMEOUT`]
    Bounded,

    /// As long as key derivation takes, but a readable `interrupt` (the signal descriptor)
    /// gives up at once
    Derivation { interrupt: Option<BorrowedFd<'a>> },

    /// Up to [`RESPONSE_TIMEOUT`], but a readable `interrupt` gives up at once
    Interruptible { interrupt: Option<BorrowedFd<'a>> },
}

/// How to start pvaultd for this UI
#[derive(Debug, Clone)]
pub struct Launcher {
    pvaultd: PathBuf,
    vault_dir: PathBuf,
    runtime_dir_base: Option<PathBuf>,
    extra_args: Vec<OsString>,
    start_timeout: Duration,
}

impl Launcher {
    pub fn new(pvaultd: impl Into<PathBuf>, vault_dir: impl Into<PathBuf>) -> Self {
        Self {
            pvaultd: pvaultd.into(),
            vault_dir: vault_dir.into(),
            runtime_dir_base: None,
            extra_args: Vec::new(),
            start_timeout: START_TIMEOUT,
        }
    }

    /// From the command line; without `--pvaultd`, the `pvaultd` next to this executable
    pub fn from_config(config: &Config) -> Result<Self, UiError> {
        let pvaultd = match &config.pvaultd {
            Some(path) => path.clone(),
            None => std::env::current_exe()
                .map_err(UiError::Spawn)?
                .with_file_name(DAEMON_FILE_NAME),
        };
        let mut launcher = Self::new(pvaultd, &config.vault_dir);
        launcher
            .runtime_dir_base
            .clone_from(&config.runtime_dir_base);
        Ok(launcher)
    }

    /// Puts the daemon's runtime directory in `base` instead of `/run/user/<UID>`
    pub fn runtime_dir_base(mut self, base: impl Into<PathBuf>) -> Self {
        self.runtime_dir_base = Some(base.into());
        self
    }

    /// Passes one more argument to pvaultd, such as a KDF cost for a new vault
    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.extra_args.push(arg.into());
        self
    }

    pub fn start_timeout(mut self, timeout: Duration) -> Self {
        self.start_timeout = timeout;
        self
    }

    pub fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    /// `<base>/pvault/pvault.sock`, where pvaultd binds (ADR-0002)
    pub fn socket_path(&self) -> PathBuf {
        self.runtime_dir_base
            .clone()
            .unwrap_or_else(RuntimeDir::default_base)
            .join(RUNTIME_DIR_NAME)
            .join(SOCKET_FILE_NAME)
    }

    /// Spawns pvaultd pinned to this process, waits until it listens, connects once and checks
    /// that the socket is served by that daemon
    ///
    /// On any failure the daemon is stopped and reaped before this returns
    pub fn start(&self) -> Result<Connection, UiError> {
        let mut command = Command::new(&self.pvaultd);
        command.arg("--vault-dir").arg(&self.vault_dir);
        if let Some(base) = &self.runtime_dir_base {
            command.arg("--runtime-dir-base").arg(base);
        }
        command
            .arg("--peer-pid")
            .arg(process::id().to_string())
            .args(&self.extra_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(UiError::Spawn)?;
        let stderr = child
            .stderr
            .take()
            .ok_or(UiError::DaemonExited { line: None })?;

        let last_line = Arc::new(Mutex::new(String::new()));
        let (ready, listening) = mpsc::channel();
        let drain = {
            let last_line = Arc::clone(&last_line);
            thread::spawn(move || drain_log(stderr, &last_line, ready))
        };
        let mut daemon = DaemonProcess {
            child,
            last_line,
            drain: Some(drain),
        };

        match listening.recv_timeout(self.start_timeout) {
            Ok(()) => {}
            Err(RecvTimeoutError::Timeout) => {
                daemon.kill();
                return Err(UiError::DaemonTimeout);
            }
            Err(RecvTimeoutError::Disconnected) => {
                daemon.reap();
                return Err(UiError::DaemonExited {
                    line: daemon.last_line(),
                });
            }
        }

        let connected = UnixStream::connect(self.socket_path())
            .map_err(UiError::Connect)
            .and_then(|stream| {
                let expected = ExpectedPeer::current_user().with_pid(daemon.child.id());
                verified_peer(&stream, &expected).map_err(UiError::UnexpectedDaemon)?;
                Ok(stream)
            });
        match connected {
            Ok(stream) => Ok(Connection {
                stream,
                daemon: Some(daemon),
            }),
            Err(err) => {
                daemon.kill();
                Err(err)
            }
        }
    }
}

/// Reads the daemon's stderr until it closes, keeping the last line, and reports the listening
/// line once
fn drain_log(stderr: ChildStderr, last_line: &Mutex<String>, ready: Sender<()>) {
    let mut ready = Some(ready);
    let mut reader = BufReader::new(stderr);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim_end();
        if text == LISTENING_LINE {
            if let Some(ready) = ready.take() {
                let _ = ready.send(());
            }
        }
        if let Ok(mut last) = last_line.lock() {
            last.clear();
            last.extend(text.chars().take(MAX_LOG_LINE));
        }
    }
}

/// The spawned pvaultd: reaped, and killed if it does not exit in time, on drop
struct DaemonProcess {
    child: Child,
    last_line: Arc<Mutex<String>>,
    drain: Option<JoinHandle<()>>,
}

impl DaemonProcess {
    /// Waits for the daemon to exit, at most [`EXIT_TIMEOUT`], then kills it, and waits for its
    /// log to be drained
    fn reap(&mut self) {
        let deadline = Instant::now() + EXIT_TIMEOUT;
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
            }
        }
        if let Some(drain) = self.drain.take() {
            let _ = drain.join();
        }
    }

    /// Kills the daemon at once, for one that never became usable, and reaps it
    fn kill(&mut self) {
        let _ = self.child.kill();
        self.reap();
    }

    fn last_line(&self) -> Option<String> {
        let last = self.last_line.lock().ok()?;
        (!last.is_empty()).then(|| last.clone())
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        self.reap();
    }
}

/// The connection to pvaultd, and the daemon process when this UI started it
pub struct Connection {
    // Dropped first, so the daemon sees end of stream before it is waited for
    stream: UnixStream,
    daemon: Option<DaemonProcess>,
}

impl Connection {
    /// A connection over an already connected stream, with no daemon process to manage
    pub fn from_stream(stream: UnixStream) -> Self {
        Self {
            stream,
            daemon: None,
        }
    }

    /// Sends `request` and waits for its response, at most [`RESPONSE_TIMEOUT`]
    pub fn call(&mut self, request: &Request) -> Result<Response, UiError> {
        self.exchange(request, Wait::Bounded)
    }

    /// Sends an unlock or vault creation and waits as long as key derivation takes
    ///
    /// Gives up with [`UiError::Interrupted`] as soon as `interrupt`, the signal descriptor,
    /// becomes readable; the daemon then finishes deriving, finds the connection closed, and
    /// locks and exits
    pub fn call_waiting(
        &mut self,
        request: &Request,
        interrupt: Option<BorrowedFd<'_>>,
    ) -> Result<Response, UiError> {
        self.exchange(request, Wait::Derivation { interrupt })
    }

    /// Sends a commit and waits for it, at most [`RESPONSE_TIMEOUT`]
    ///
    /// Gives up with [`UiError::Interrupted`] as soon as `interrupt`, the signal descriptor,
    /// becomes readable. The daemon still finishes the commit, which is atomic (ADR-0006), then
    /// finds the connection closed, and locks and exits
    pub fn call_interruptible(
        &mut self,
        request: &Request,
        interrupt: Option<BorrowedFd<'_>>,
    ) -> Result<Response, UiError> {
        self.exchange(request, Wait::Interruptible { interrupt })
    }

    /// PID of the daemon this UI started, if it did
    pub fn daemon_pid(&self) -> Option<u32> {
        self.daemon.as_ref().map(|daemon| daemon.child.id())
    }

    /// Closes the connection, waits for the daemon to exit, and returns its last log line
    pub fn close(self) -> Option<String> {
        let Self { stream, daemon } = self;
        drop(stream);
        let mut daemon = daemon?;
        daemon.reap();
        daemon.last_line()
    }

    fn exchange(&mut self, request: &Request, wait: Wait<'_>) -> Result<Response, UiError> {
        self.stream
            .set_write_timeout(Some(RESPONSE_TIMEOUT))
            .map_err(UiError::Connect)?;
        write_message(&mut self.stream, request).map_err(from_ipc)?;

        let (timeout, interrupt) = match wait {
            Wait::Bounded => (Some(RESPONSE_TIMEOUT), None),
            Wait::Derivation { interrupt } => (None, interrupt),
            Wait::Interruptible { interrupt } => (Some(RESPONSE_TIMEOUT), interrupt),
        };
        let [answered, interrupted] =
            sys::poll_readable([Some(self.stream.as_fd()), interrupt], timeout)
                .map_err(UiError::Poll)?;
        if interrupted {
            return Err(UiError::Interrupted);
        }
        if !answered {
            return Err(UiError::Timeout);
        }

        self.stream
            .set_read_timeout(Some(RESPONSE_TIMEOUT))
            .map_err(UiError::Connect)?;
        match read_message::<Response>(&mut self.stream) {
            Ok(Some(response)) => Ok(response),
            Ok(None) => Err(UiError::Disconnected),
            Err(err) => Err(from_ipc(err)),
        }
    }
}

impl AsFd for Connection {
    /// The socket, for polling: it turns readable between requests only when the daemon has
    /// closed it
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("daemon_pid", &self.daemon_pid())
            .finish_non_exhaustive()
    }
}

/// A peer that went away reads as a disconnect; every other failure keeps its kind
fn from_ipc(err: IpcError) -> UiError {
    match err {
        IpcError::Truncated => UiError::Disconnected,
        IpcError::IdleTimeout | IpcError::Stalled => UiError::Timeout,
        IpcError::Io(err)
            if matches!(
                err.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::NotConnected
            ) =>
        {
            UiError::Disconnected
        }
        IpcError::Io(err)
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            UiError::Timeout
        }
        err => UiError::Ipc(err),
    }
}
