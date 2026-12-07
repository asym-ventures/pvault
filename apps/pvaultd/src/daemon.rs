//! The single-client event loop (ADR-0002 rev 0.2.0, `FR-LOCK-004`, `INV-05`)
//!
//! One thread `poll`s three descriptors: the shutdown source, the listening socket and the
//! connected UI. A connection is served only if `SO_PEERCRED` matches the expected user, group
//! and, when pinned, process; anything else is closed without a response. While the UI is
//! connected, every further connection is accepted and closed at once.
//!
//! Each request is answered in order with exactly one response. Key derivation runs inline, so
//! the loop waits for it; whatever arrives meanwhile is handled right after.
//!
//! The vault locks, wipes and the socket is unlinked the moment the UI's connection ends
//! (clean end of stream, a frame cut short or stalled, a malformed message or a socket error),
//! or a shutdown signal arrives. The daemon then stops: one daemon serves one UI session.
//!
//! Between events the loop wakes at the latest when the inactivity limit is due and at least
//! once per tick, so a suspend, which `poll` does not count, delays the lock by at most one
//! tick after resume. The watchdog itself runs on the session's `CLOCK_BOOTTIME` clock; only
//! I/O deadlines use `Instant`

use std::fmt;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use vault_core::{Session, SessionState, StateWatch, IDLE_LIMIT};
use vault_crypto::SecretBytes;
use vault_ipc::{read_message, write_message, ErrorKind, IpcError, KeyfilePath, Request, Response};
use vault_platform::{
    BootClock, Clock, ExpectedPeer, MemInfoSource, PeerCredentials, PeerMismatch, PlatformError,
    ProcMemInfo, RuntimeDir,
};
use zeroize::Zeroizing;

use crate::error::DaemonError;
use crate::keyfile::{read_keyfile, shares_vault_filesystem};
use crate::log::Logger;
use crate::shutdown::{Shutdown, StopReason};
use crate::socket::Endpoint;
use crate::sys;

/// Timing of the event loop
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tuning {
    /// Longest wait between watchdog checks
    pub tick: Duration,

    /// Longest time one request frame may take to arrive once its first byte has, and the
    /// longest a response write may block. While unlocked, a frame may also not run past the
    /// inactivity limit (`INV-05`)
    pub frame_deadline: Duration,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            tick: Duration::from_secs(1),
            frame_deadline: Duration::from_secs(5),
        }
    }
}

/// Everything a daemon is built from
pub struct DaemonSetup<C: Clock + Clone, M: MemInfoSource> {
    /// A locked session over the opened vault directory
    pub session: Session<C, M>,

    /// The directory the session's storage holds, for the keyfile filesystem check
    pub vault_dir: PathBuf,

    pub runtime_dir: RuntimeDir,

    /// Credentials the UI must connect with
    pub peer: ExpectedPeer,

    pub shutdown: Box<dyn Shutdown>,

    pub tuning: Tuning,

    pub log: Logger,
}

/// Why the daemon stopped. The vault is locked and wiped, and the socket unlinked, in every case
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// The UI closed its connection between frames, or was killed there
    Disconnected,

    /// The UI's connection broke: a frame cut short or stalled, a malformed message or a
    /// socket error
    ConnectionLost(Fault),

    /// A shutdown signal or stop request
    Stopped(StopReason),
}

impl fmt::Display for Exit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Exit::Disconnected => f.write_str("client disconnected"),
            Exit::ConnectionLost(fault) => write!(f, "connection lost ({fault})"),
            Exit::Stopped(reason) => write!(f, "{reason}"),
        }
    }
}

/// How the UI's connection broke
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The stream ended inside a frame
    Truncated,

    /// A frame stopped arriving before its deadline
    Stalled,

    /// A frame that is not a valid request
    Protocol,

    /// Reading or writing the socket failed
    Io,
}

impl Fault {
    fn of(err: &IpcError) -> Self {
        match err {
            IpcError::Truncated => Fault::Truncated,
            IpcError::Stalled | IpcError::IdleTimeout => Fault::Stalled,
            IpcError::Io(_) => Fault::Io,
            IpcError::EmptyFrame
            | IpcError::FrameTooLarge
            | IpcError::UnsupportedVersion
            | IpcError::Malformed
            | IpcError::InvalidMessage
            | IpcError::InvalidKeyfilePath => Fault::Protocol,
        }
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fault = match self {
            Fault::Truncated => "truncated frame",
            Fault::Stalled => "stalled frame",
            Fault::Protocol => "malformed message",
            Fault::Io => "socket error",
        };
        f.write_str(fault)
    }
}

/// The headless daemon: one vault session served to one verified UI
///
/// `C` and `M` are the session's clock and meminfo source: `CLOCK_BOOTTIME` and
/// `/proc/meminfo` in production
pub struct Daemon<C: Clock + Clone = BootClock, M: MemInfoSource = ProcMemInfo> {
    // Dropped first, so the vault is locked before the socket goes
    session: Session<C, M>,
    client: Option<UnixStream>,
    endpoint: Endpoint,
    vault_dir: PathBuf,
    peer: ExpectedPeer,
    shutdown: Box<dyn Shutdown>,
    tuning: Tuning,
    log: Logger,
    exit: Option<Exit>,
}

impl<C: Clock + Clone, M: MemInfoSource> Daemon<C, M> {
    /// Binds the socket in `setup.runtime_dir` (see [`Endpoint::bind`]) and starts listening
    pub fn bind(setup: DaemonSetup<C, M>) -> Result<Self, DaemonError> {
        let endpoint = Endpoint::bind(&setup.runtime_dir)?;
        let mut daemon = Self {
            session: setup.session,
            client: None,
            endpoint,
            vault_dir: setup.vault_dir,
            peer: setup.peer,
            shutdown: setup.shutdown,
            tuning: setup.tuning,
            log: setup.log,
            exit: None,
        };
        daemon.log.line(format_args!("listening"));
        Ok(daemon)
    }

    /// `<runtime dir>/pvault.sock`
    pub fn socket_path(&self) -> &Path {
        self.endpoint.path()
    }

    pub fn state(&self) -> SessionState {
        self.session.state()
    }

    pub fn watch(&self) -> StateWatch {
        self.session.watch()
    }

    /// Whether a verified UI is connected
    pub fn has_client(&self) -> bool {
        self.client.is_some()
    }

    /// Why the daemon stopped, once it has
    pub fn exit(&self) -> Option<Exit> {
        self.exit
    }

    /// Serves until the UI disconnects or a shutdown arrives
    pub fn run(&mut self) -> Result<Exit, DaemonError> {
        loop {
            if let Some(exit) = self.step()? {
                return Ok(exit);
            }
        }
    }

    /// Waits for one round of events, at most one tick, and handles all that are ready:
    /// shutdown first, then the UI's request, then new connections. Returns the exit once the
    /// daemon has stopped, and the same exit on every later call
    pub fn step(&mut self) -> Result<Option<Exit>, DaemonError> {
        if self.exit.is_some() {
            return Ok(self.exit);
        }
        let timeout = self.poll_timeout();
        let mut fds = [
            poll_fd(self.shutdown.as_fd().as_raw_fd()),
            poll_fd(self.endpoint.listener().as_raw_fd()),
            poll_fd(self.client.as_ref().map_or(-1, AsRawFd::as_raw_fd)),
        ];
        sys::poll(&mut fds, timeout).map_err(DaemonError::Poll)?;

        self.idle_checked(|session| session.check_idle());
        if fds[0].revents != 0 {
            if let Some(reason) = self.shutdown.reason() {
                return Ok(Some(self.finish(Exit::Stopped(reason))));
            }
        }
        if fds[2].revents != 0 {
            if let Some(exit) = self.serve() {
                return Ok(Some(self.finish(exit)));
            }
        }
        if fds[1].revents != 0 {
            self.accept_pending();
        }
        Ok(None)
    }

    /// The next watchdog deadline, capped at one tick
    fn poll_timeout(&mut self) -> Duration {
        let tick = self.tuning.tick;
        if !self.session.state().is_unlocked() {
            return tick;
        }
        self.idle_checked(|session| session.idle_remaining())
            .map_or(Duration::ZERO, |remaining| remaining.min(tick))
    }

    /// Reads one request from the UI and answers it; returns why the connection ended, if it did
    fn serve(&mut self) -> Option<Exit> {
        let client = self.client.take()?;
        let deadline = self.frame_deadline();
        let read = read_message::<Request>(&mut FrameReader {
            stream: &client,
            deadline,
        });
        let outcome = match read {
            Ok(Some(request)) => {
                let response = self.respond(request);
                let written = write_message(&mut &client, &response);
                drop(response);
                written
                    .err()
                    .map(|err| Exit::ConnectionLost(Fault::of(&err)))
            }
            Ok(None) => Some(Exit::Disconnected),
            Err(IpcError::IdleTimeout) => None,
            Err(err) => Some(Exit::ConnectionLost(Fault::of(&err))),
        };
        // Kept until `finish` has locked, so the vault is wiped before the UI sees the close
        self.client = Some(client);
        outcome
    }

    /// When the frame being read must be complete
    fn frame_deadline(&mut self) -> Instant {
        let mut budget = self.tuning.frame_deadline;
        if self.session.state().is_unlocked() {
            if let Ok(remaining) = self.idle_checked(|session| session.idle_remaining()) {
                budget = budget.min(remaining);
            }
        }
        Instant::now() + budget
    }

    fn respond(&mut self, request: Request) -> Response {
        self.idle_checked(|session| session.observe(&request));
        let result = match request {
            Request::Status => Ok(Response::Status(self.session.status())),
            Request::CreateVault {
                passphrase,
                keyfile,
            } => return self.authenticate(Auth::Create, passphrase, keyfile),
            Request::Unlock {
                passphrase,
                keyfile,
            } => return self.authenticate(Auth::Unlock, passphrase, keyfile),
            Request::ListCatalog => self.session.catalog().map(Response::Catalog),
            Request::RevealField { id, field } | Request::CopyField { id, field } => {
                self.session.reveal(id, field).map(Response::FieldValue)
            }
            Request::GetRecord { id } => self.session.record(id).map(Response::Record),
            Request::CreateRecord(content) => self
                .session
                .create_record(content)
                .map(|id| Response::RecordCreated { id }),
            Request::UpdateRecord { id, content } => self
                .session
                .update_record(id, content)
                .map(|()| Response::Done),
            Request::DeleteRecord { id } => self.session.delete_record(id).map(|()| Response::Done),
            Request::Lock => {
                if self.session.state().is_unlocked() {
                    self.session.lock();
                    self.log.line(format_args!("locked: lock requested"));
                }
                Ok(Response::Done)
            }
            Request::IdleRemaining | Request::Activity => {
                self.session
                    .idle_remaining()
                    .map(|remaining| Response::IdleRemaining {
                        seconds: whole_seconds(remaining),
                    })
            }
        };
        result.unwrap_or_else(|err| {
            if matches!(err.kind(), ErrorKind::SaveFailed | ErrorKind::Internal) {
                self.log.line(format_args!("request failed: {err}"));
            }
            Response::Error(err.kind())
        })
    }

    /// Unlocks or creates the vault. The passphrase is copied into pinned memory and its wire
    /// copy wiped before anything else happens; both secrets are wiped once the session is done
    /// with them
    fn authenticate(
        &mut self,
        auth: Auth,
        passphrase: Zeroizing<String>,
        keyfile: Option<KeyfilePath>,
    ) -> Response {
        let secret = SecretBytes::from_slice(passphrase.as_bytes());
        drop(passphrase);
        // Outside `Locked` the session refuses before reading anything, so the keyfile is
        // not opened either
        let keyfile = match keyfile {
            Some(path) if self.session.state() == SessionState::Locked => {
                let Some(keyfile) = read_keyfile(path.as_path()) else {
                    self.log
                        .line(format_args!("{auth} refused: authentication failed"));
                    return Response::Error(ErrorKind::AuthenticationFailed);
                };
                if shares_vault_filesystem(&self.vault_dir, path.as_path()) {
                    self.log.line(format_args!(
                        "warning: the keyfile is on the vault's filesystem, so one stolen drive holds both factors (OD-SEC-04)"
                    ));
                }
                Some(keyfile)
            }
            _ => None,
        };
        let result = match auth {
            Auth::Create => self.session.create_vault(&secret, keyfile.as_ref()),
            Auth::Unlock => self.session.unlock(&secret, keyfile.as_ref()),
        };
        drop(secret);
        drop(keyfile);
        match result {
            Ok(()) => {
                self.log.line(format_args!("{}", auth.done()));
                Response::Unlocked
            }
            Err(err) => {
                let kind = err.kind();
                if kind == ErrorKind::AuthenticationFailed {
                    self.log
                        .line(format_args!("{auth} refused: authentication failed"));
                } else {
                    self.log.line(format_args!("{auth} refused: {err}"));
                }
                Response::Error(kind)
            }
        }
    }

    /// Accepts every pending connection
    fn accept_pending(&mut self) {
        loop {
            match self.endpoint.listener().accept() {
                Ok((stream, _)) => self.admit(stream),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return,
                Err(err) => {
                    self.log.line(format_args!("accept failed: {err}"));
                    return;
                }
            }
        }
    }

    /// Serves `stream` if it is the only client and its peer checks out; otherwise drops it
    /// without a response
    fn admit(&mut self, stream: UnixStream) {
        if self.client.is_some() {
            match PeerCredentials::of(&stream) {
                Ok(peer) => self.log.line(format_args!(
                    "refused a second client (pid {}): one client at a time",
                    peer.pid
                )),
                Err(_) => self.log.line(format_args!(
                    "refused a second client: one client at a time"
                )),
            }
            return;
        }
        let peer = match PeerCredentials::of(&stream).and_then(|peer| check_peer(&self.peer, peer))
        {
            Ok(peer) => peer,
            Err(err) => {
                self.log.line(format_args!("rejected a client: {err}"));
                return;
            }
        };
        let configured = stream
            .set_nonblocking(false)
            .and_then(|()| stream.set_write_timeout(Some(self.tuning.frame_deadline)));
        match configured {
            Ok(()) => {
                self.log
                    .line(format_args!("client connected (pid {})", peer.pid));
                self.client = Some(stream);
            }
            Err(err) => self.log.line(format_args!("client dropped: {err}")),
        }
    }

    /// The kill-switch: locks and wipes at once, closes the UI's connection, unlinks the socket
    fn finish(&mut self, exit: Exit) -> Exit {
        let was_unlocked = self.session.state().is_unlocked();
        self.session.lock();
        self.client = None;
        self.endpoint.unlink();
        self.exit = Some(exit);
        if was_unlocked {
            self.log.line(format_args!("locked: {exit}"));
        }
        self.log.line(format_args!("stopping: {exit}"));
        exit
    }

    /// Runs `f` on the session and logs the inactivity lock if `f` caused one
    fn idle_checked<T>(&mut self, f: impl FnOnce(&mut Session<C, M>) -> T) -> T {
        let was_unlocked = self.session.state().is_unlocked();
        let out = f(&mut self.session);
        if was_unlocked && !self.session.state().is_unlocked() {
            self.log.line(format_args!(
                "locked: {} s without user activity",
                IDLE_LIMIT.as_secs()
            ));
        }
        out
    }
}

impl<C: Clock + Clone, M: MemInfoSource> fmt::Debug for Daemon<C, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Daemon")
            .field("state", &self.state())
            .field("client", &self.has_client())
            .field("exit", &self.exit)
            .finish_non_exhaustive()
    }
}

/// Whether a peer with these `SO_PEERCRED` credentials may be served: they must match
/// `expected`, and a PID the kernel could not map into this namespace (0) is refused even when
/// no PID is pinned
pub fn check_peer(
    expected: &ExpectedPeer,
    peer: PeerCredentials,
) -> Result<PeerCredentials, PlatformError> {
    let peer = expected.check(peer)?;
    if peer.pid == 0 {
        return Err(PlatformError::PeerRejected {
            mismatch: PeerMismatch::Pid,
            peer,
        });
    }
    Ok(peer)
}

#[derive(Clone, Copy)]
enum Auth {
    Create,
    Unlock,
}

impl Auth {
    fn done(self) -> &'static str {
        match self {
            Auth::Create => "vault created and unlocked",
            Auth::Unlock => "vault unlocked",
        }
    }
}

impl fmt::Display for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Auth::Create => "vault creation",
            Auth::Unlock => "unlock",
        })
    }
}

/// Reads with a deadline for the whole frame, not per `read`, so a peer trickling bytes cannot
/// keep the daemon reading past it. Past the deadline it reports `TimedOut`, which the framing
/// layer turns into `Stalled` inside a frame
struct FrameReader<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl Read for FrameReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        let mut stream = self.stream;
        stream.read(buf)
    }
}

fn poll_fd(fd: RawFd) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }
}

/// Seconds for the countdown, rounded up, so it shows 0 only once the vault has locked
fn whole_seconds(duration: Duration) -> u32 {
    u32::try_from(duration.as_nanos().div_ceil(1_000_000_000)).unwrap_or(u32::MAX)
}
