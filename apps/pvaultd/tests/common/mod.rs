//! Shared fixtures: the in-process daemon harness driven one `step` at a time, the child-process
//! UI, and the real `pvaultd` executable; not every test binary uses every helper
#![allow(dead_code)]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, DirBuilder};
use std::io::{self, BufRead, BufReader, Cursor, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{self, Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pvaultd::{Daemon, DaemonSetup, Exit, Logger, Tuning};
use vault_core::Session;
use vault_crypto::KdfParams;
use vault_ipc::{
    read_message, write_message, Credentials, HashAlgorithm, Hashes, IpcError, ItemSet,
    KeyfilePath, Message, Notes, RecordContent, RecordPayload, Request, Response, SecretField,
    SecretTag, Secrets, SOCKET_FILE_NAME,
};
use vault_platform::{Clock, ExpectedPeer, MemInfoSource, RuntimeDir, RUNTIME_DIR_NAME};
use vault_storage::VaultStorage;
use zeroize::Zeroizing;

/// Every secret in the samples contains this, so freed memory and log output can be scanned
/// for it
pub const MARKER: &str = "s3cr3t";

pub const PASSPHRASE: &str = "s3cr3t correct horse battery staple";

/// Cheapest in-bounds Argon2id costs, as `--kdf-*` flags for the real executable
pub const CHEAP_KDF_ARGS: [&str; 4] = ["--kdf-memory-kib", "19456", "--kdf-time-cost", "1"];

pub type TestDaemon = Daemon<ManualClock, FakeMemInfo>;

/// Wiped copy of a static string; only ever called on literals, so no unwiped source is freed
pub fn zs(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

/// Cheapest in-bounds Argon2id costs, so creating and unlocking in tests stays fast
pub fn params() -> KdfParams {
    KdfParams::new(KdfParams::MIN_MEMORY_KIB, 1, 1).unwrap()
}

/// The default tuning with a 1 ms tick, so a `step` with nothing ready returns at once
pub fn fast_tuning() -> Tuning {
    Tuning {
        tick: Duration::from_millis(1),
        frame_deadline: Duration::from_secs(10),
    }
}

pub fn create_vault() -> Request {
    Request::CreateVault {
        passphrase: zs(PASSPHRASE),
        keyfile: None,
    }
}

pub fn unlock() -> Request {
    unlock_with(PASSPHRASE, None)
}

pub fn unlock_with(passphrase: &str, keyfile: Option<&Path>) -> Request {
    Request::Unlock {
        passphrase: zs(passphrase),
        keyfile: keyfile.map(|path| KeyfilePath::new(path).unwrap()),
    }
}

pub fn create_vault_with(keyfile: &Path) -> Request {
    Request::CreateVault {
        passphrase: zs(PASSPHRASE),
        keyfile: Some(KeyfilePath::new(keyfile).unwrap()),
    }
}

/// `CLOCK_BOOTTIME` stand-in moved by hand and shared with the session; it can be made to fail
#[derive(Clone)]
pub struct ManualClock(Rc<ClockState>);

pub struct ClockState {
    now: Cell<Duration>,
    failing: Cell<bool>,
}

impl ManualClock {
    pub fn new() -> Self {
        Self(Rc::new(ClockState {
            now: Cell::new(Duration::from_secs(10_000)),
            failing: Cell::new(false),
        }))
    }

    pub fn advance(&self, by: Duration) {
        self.0.now.set(self.0.now.get() + by);
    }

    pub fn set_failing(&self, failing: bool) {
        self.0.failing.set(failing);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> io::Result<Duration> {
        if self.0.failing.get() {
            Err(io::Error::from_raw_os_error(22))
        } else {
            Ok(self.0.now.get())
        }
    }
}

/// `/proc/meminfo` stand-in reporting a chosen `MemAvailable`, or failing when it is `None`;
/// counts reads, so a test can tell whether the RAM pre-flight ran
#[derive(Clone)]
pub struct FakeMemInfo(Rc<MemState>);

pub struct MemState {
    available_kib: Cell<Option<u64>>,
    reads: Cell<usize>,
}

impl FakeMemInfo {
    /// 64 GiB available
    pub fn plenty() -> Self {
        Self(Rc::new(MemState {
            available_kib: Cell::new(Some(64 * 1024 * 1024)),
            reads: Cell::new(0),
        }))
    }

    pub fn set_available_kib(&self, kib: Option<u64>) {
        self.0.available_kib.set(kib);
    }

    pub fn reads(&self) -> usize {
        self.0.reads.get()
    }
}

impl MemInfoSource for FakeMemInfo {
    type Reader = Cursor<Vec<u8>>;

    fn open(&self) -> io::Result<Self::Reader> {
        self.0.reads.set(self.0.reads.get() + 1);
        let kib = self
            .0
            .available_kib
            .get()
            .ok_or_else(|| io::Error::from_raw_os_error(2))?;
        let text = format!("MemTotal:       67108864 kB\nMemAvailable:   {kib} kB\n");
        Ok(Cursor::new(text.into_bytes()))
    }
}

/// Log sink shared with the daemon, so tests can read what it logged
#[derive(Clone, Default)]
pub struct SharedLog(Arc<Mutex<Vec<u8>>>);

impl SharedLog {
    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    pub fn lines(&self) -> Vec<String> {
        self.text().lines().map(str::to_owned).collect()
    }

    /// How many lines contain `text`
    pub fn count(&self, text: &str) -> usize {
        self.lines()
            .iter()
            .filter(|line| line.contains(text))
            .count()
    }
}

impl Write for SharedLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// An in-process daemon on RAM-backed directories, with an injected clock and meminfo, driven
/// one `step` at a time from the test thread
pub struct Harness {
    pub daemon: TestDaemon,
    pub clock: ManualClock,
    pub mem: FakeMemInfo,
    pub log: SharedLog,
    /// Writing to or dropping this stops the daemon
    pub stop: Option<UnixStream>,
    pub vault: TempDir,
    pub base: TempDir,
}

impl Harness {
    /// A daemon serving this user, any PID; `None` when the host has no tmpfs
    pub fn new(test: &str) -> Option<Self> {
        Self::with(test, ExpectedPeer::current_user(), fast_tuning())
    }

    pub fn with(test: &str, peer: ExpectedPeer, tuning: Tuning) -> Option<Self> {
        let vault = ram_backed_or_skip(test)?;
        let base = TempDir::ram_backed().unwrap();
        Some(Self::in_dirs(vault, base, peer, tuning))
    }

    /// A daemon over existing directories, e.g. after children were told the socket path
    pub fn in_dirs(vault: TempDir, base: TempDir, peer: ExpectedPeer, tuning: Tuning) -> Self {
        let clock = ManualClock::new();
        let mem = FakeMemInfo::plenty();
        let log = SharedLog::default();
        let storage = VaultStorage::open(vault.path()).unwrap();
        let session = Session::new(storage, clock.clone(), mem.clone(), params());
        let (stop, daemon_end) = UnixStream::pair().unwrap();
        let daemon = Daemon::bind(DaemonSetup {
            session,
            vault_dir: vault.path().to_owned(),
            runtime_dir: RuntimeDir::open_in(base.path()).unwrap(),
            peer,
            shutdown: Box::new(daemon_end),
            tuning,
            log: Logger::to(log.clone()),
        })
        .unwrap();
        Self {
            daemon,
            clock,
            mem,
            log,
            stop: Some(stop),
            vault,
            base,
        }
    }

    pub fn socket_path(&self) -> PathBuf {
        self.daemon.socket_path().to_owned()
    }

    /// One round of the event loop
    pub fn step(&mut self) -> Option<Exit> {
        self.daemon.step().unwrap()
    }

    /// Connects a client and lets the daemon admit it
    pub fn connect(&mut self) -> UnixStream {
        let client = raw_client(&self.socket_path());
        assert_eq!(self.step(), None);
        assert!(self.daemon.has_client(), "client was not admitted");
        client
    }

    /// Sends `request`, lets the daemon serve it, and returns the response
    pub fn call(&mut self, client: &mut UnixStream, request: &Request) -> Response {
        write_message(client, request).unwrap();
        assert_eq!(self.step(), None);
        read_message::<Response>(client)
            .unwrap()
            .expect("the daemon answered")
    }

    /// A connected client with a new, empty vault unlocked
    pub fn unlocked(&mut self) -> UnixStream {
        let mut client = self.connect();
        assert_eq!(self.call(&mut client, &create_vault()), Response::Unlocked);
        client
    }

    /// A connected client with the sample records stored and the vault unlocked
    pub fn with_samples(&mut self) -> UnixStream {
        let mut client = self.unlocked();
        for (n, content) in sample_contents().into_iter().enumerate() {
            let id = u64::try_from(n).unwrap() + 1;
            assert_eq!(
                self.call(&mut client, &Request::CreateRecord(content)),
                Response::RecordCreated { id }
            );
        }
        client
    }

    /// Stops the daemon through its shutdown source
    pub fn request_stop(&mut self) -> Exit {
        drop(self.stop.take());
        self.step().expect("the daemon stopped")
    }
}

/// A blocking client stream with a read timeout, so a missing response fails instead of hanging
pub fn raw_client(socket: &Path) -> UnixStream {
    let client = UnixStream::connect(socket).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    client
}

/// Whether the daemon closed `client` without sending anything. A reset instead of a clean
/// end means the daemon closed with the client's request still unread
pub fn closed_without_response(client: &mut UnixStream) -> bool {
    match read_message::<Response>(client) {
        Ok(None) => true,
        Err(IpcError::Io(err)) => err.kind() == io::ErrorKind::ConnectionReset,
        _ => false,
    }
}

/// `message` as one whole frame
pub fn frame_of<M: Message>(message: &M) -> Vec<u8> {
    let mut frame = Vec::new();
    write_message(&mut frame, message).unwrap();
    frame
}

/// One record of every ADR-0005 variant, both option states and non-ASCII text. Every string
/// contains [`MARKER`] and is built without reallocating
pub fn sample_contents() -> Vec<RecordContent> {
    vec![
        RecordContent {
            title: zs("s3cr3t bank"),
            payload: RecordPayload::Credentials(Credentials {
                service: zs("s3cr3t-service"),
                username: zs("s3cr3t-user"),
                password: zs("s3cr3t-pässwörd ✓"),
                url: Some(zs("s3cr3t.example.org")),
                notes: Some(zs("s3cr3t-credential-notes")),
            }),
        },
        RecordContent {
            title: zs("s3cr3t api"),
            payload: RecordPayload::Secrets(Secrets {
                identifier: zs("s3cr3t-id"),
                secret_value: zs("s3cr3t-api-key"),
                tag: SecretTag::PrivateKey,
            }),
        },
        RecordContent {
            title: zs("s3cr3t iso"),
            payload: RecordPayload::Hashes(Hashes {
                target_name: zs("s3cr3t.iso"),
                hash_value: zs("s3cr3t-digest"),
                algorithm: HashAlgorithm::Other(zs("s3cr3t-algo")),
                salt: Some(zs("s3cr3t-salt")),
            }),
        },
        RecordContent {
            title: zs("s3cr3t note"),
            payload: RecordPayload::Notes(Notes {
                content: zs("s3cr3t\nmulti-line note"),
            }),
        },
        RecordContent {
            title: zs("s3cr3t set"),
            payload: RecordPayload::ItemSet(ItemSet {
                service: zs("s3cr3t-recovery"),
                url: None,
                notes: Some(zs("s3cr3t-set-notes")),
                set: BTreeMap::from([(0, zs("s3cr3t-first")), (7, zs("s3cr3t-seventh"))]),
            }),
        },
    ]
}

/// Every masked field of the samples with its plaintext, by record id
pub fn sample_fields() -> Vec<(u64, SecretField, &'static str)> {
    vec![
        (1, SecretField::Password, "s3cr3t-pässwörd ✓"),
        (1, SecretField::Notes, "s3cr3t-credential-notes"),
        (2, SecretField::SecretValue, "s3cr3t-api-key"),
        (3, SecretField::HashValue, "s3cr3t-digest"),
        (3, SecretField::Salt, "s3cr3t-salt"),
        (4, SecretField::Content, "s3cr3t\nmulti-line note"),
        (5, SecretField::Notes, "s3cr3t-set-notes"),
        (5, SecretField::Entry(0), "s3cr3t-first"),
        (5, SecretField::Entry(7), "s3cr3t-seventh"),
    ]
}

/// A note record with the given title and content
pub fn note(title: &str, content: &str) -> RecordContent {
    RecordContent {
        title: zs(title),
        payload: RecordPayload::Notes(Notes {
            content: zs(content),
        }),
    }
}

/// Environment variables that turn a copy of a test binary into a UI child
pub const CHILD_SOCKET: &str = "PVAULTD_TEST_SOCKET";
pub const CHILD_ROLE: &str = "PVAULTD_TEST_ROLE";

/// Printed by a child once it has done its part
pub const READY: &str = "PVAULTD-CHILD-READY";

/// Child role: create the vault, store, list and reveal the samples, then wait to be killed
pub const SESSION: &str = "session";

/// Child role: as [`SESSION`], then send the first bytes of one more frame
pub const PARTIAL: &str = "partial";

/// Child role: on a `go` line on stdin, connect and send `Status`, then report whether the
/// daemon `ANSWERED` or `CLOSED` the connection
pub const KNOCK: &str = "knock";

/// Body run when a test binary is spawned as the UI child; a no-op in a normal test run
pub fn child_entry() {
    let (Some(path), Ok(role)) = (env::var_os(CHILD_SOCKET), env::var(CHILD_ROLE)) else {
        return;
    };
    if role == KNOCK {
        io::stdin().read_line(&mut String::new()).unwrap();
    }
    let mut stream = connect_when_bound(Path::new(&path));
    match role.as_str() {
        KNOCK => {
            write_message(&mut stream, &Request::Status).unwrap();
            report(READY);
            let answered = matches!(read_message::<Response>(&mut stream), Ok(Some(_)));
            report(if answered { "ANSWERED" } else { "CLOSED" });
        }
        SESSION | PARTIAL => {
            run_session(&mut stream);
            if role == PARTIAL {
                stream
                    .write_all(&frame_of(&Request::Activity)[..5])
                    .unwrap();
            }
            report(READY);
        }
        other => panic!("unknown child role {other}"),
    }
    io::stdin().read_to_end(&mut Vec::new()).unwrap();
}

/// What a UI does in a typical session, so the daemon holds a key and decrypted records
pub fn run_session(stream: &mut UnixStream) {
    let mut call = |request: &Request| {
        write_message(stream, request).unwrap();
        read_message::<Response>(stream).unwrap().unwrap()
    };
    assert_eq!(call(&create_vault()), Response::Unlocked);
    for content in sample_contents() {
        assert!(matches!(
            call(&Request::CreateRecord(content)),
            Response::RecordCreated { .. }
        ));
    }
    assert!(matches!(call(&Request::ListCatalog), Response::Catalog(_)));
    for (id, field, _) in sample_fields() {
        assert!(matches!(
            call(&Request::RevealField { id, field }),
            Response::FieldValue(_)
        ));
    }
    assert!(matches!(
        call(&Request::GetRecord { id: 1 }),
        Response::Record(_)
    ));
}

fn report(line: &str) {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}").unwrap();
    stdout.flush().unwrap();
}

/// Connects as soon as the socket exists, for children started before the daemon binds
fn connect_when_bound(path: &Path) -> UnixStream {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match UnixStream::connect(path) {
            Ok(stream) => return stream,
            Err(err) if Instant::now() < deadline => {
                assert!(
                    matches!(
                        err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ),
                    "connect failed: {err}"
                );
                thread::sleep(Duration::from_millis(5));
            }
            Err(err) => panic!("socket never appeared: {err}"),
        }
    }
}

/// A copy of the calling test binary running only `child_entry` in `role`; killed on drop
pub struct UiChild {
    child: Child,
    stdout: BufReader<ChildStdout>,
}

impl UiChild {
    pub fn spawn(role: &str, socket: &Path) -> Self {
        let mut child = Command::new(env::current_exe().unwrap())
            .args(["child_entry", "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_SOCKET, socket)
            .env(CHILD_ROLE, role)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdout }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Lets a [`KNOCK`] child connect
    pub fn go(&mut self) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "go").unwrap();
        stdin.flush().unwrap();
    }

    /// Blocks until the child prints a line containing `tag`
    pub fn wait_for(&mut self, tag: &str) {
        loop {
            let line = self.next_line();
            if line.contains(tag) {
                return;
            }
        }
    }

    /// The child's next stdout line; panics if it exited first
    pub fn next_line(&mut self) -> String {
        let mut line = String::new();
        assert_ne!(
            self.stdout.read_line(&mut line).unwrap(),
            0,
            "child exited early"
        );
        line
    }

    /// `kill -9`, then reap
    pub fn kill(mut self) -> ExitStatus {
        self.child.kill().unwrap();
        self.child.wait().unwrap()
    }
}

impl Drop for UiChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Where a test daemon keeps its vault and runtime directory
pub struct Dirs {
    pub vault: TempDir,
    pub base: TempDir,
}

impl Dirs {
    pub fn new(test: &str) -> Option<Self> {
        Some(Self {
            vault: ram_backed_or_skip(test)?,
            base: TempDir::ram_backed().unwrap(),
        })
    }

    /// `<base>/pvault`
    pub fn runtime_dir(&self) -> PathBuf {
        self.base.join(RUNTIME_DIR_NAME)
    }

    /// `<base>/pvault/pvault.sock`
    pub fn socket(&self) -> PathBuf {
        self.runtime_dir().join(SOCKET_FILE_NAME)
    }

    /// The arguments that point the real executable at these directories, with cheap KDF costs
    pub fn args(&self) -> Vec<PathBuf> {
        let mut args: Vec<PathBuf> = vec![
            "--vault-dir".into(),
            self.vault.path().into(),
            "--runtime-dir-base".into(),
            self.base.path().into(),
        ];
        args.extend(CHEAP_KDF_ARGS.iter().map(PathBuf::from));
        args
    }
}

/// The real `pvaultd` executable, or a wrapper around it, running on RAM-backed directories
pub struct DaemonProcess {
    child: Child,
    stderr: BufReader<ChildStderr>,
    /// Stderr read while waiting for the daemon to listen
    seen: String,
    pub socket: PathBuf,
}

impl DaemonProcess {
    pub fn pvaultd() -> &'static Path {
        Path::new(env!("CARGO_BIN_EXE_pvaultd"))
    }

    /// Starts pvaultd on `dirs` with `extra` arguments, and waits until it listens
    pub fn start(dirs: &Dirs, extra: &[&str]) -> Self {
        let mut command = Command::new(Self::pvaultd());
        command.args(dirs.args()).args(extra);
        Self::start_command(command, dirs)
    }

    /// Starts `command`, which must end up running pvaultd on `dirs`, and waits until it listens
    ///
    /// The socket file appears at `bind`, a moment before `listen`, so its existence does not
    /// mean a connect would succeed, and a probing connect would itself be the one client. The
    /// daemon's `listening` line, logged once `listen` succeeded, is the readiness signal
    pub fn start_command(mut command: Command, dirs: &Dirs) -> Self {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = BufReader::new(child.stderr.take().unwrap());
        let mut daemon = Self {
            child,
            stderr,
            seen: String::new(),
            socket: dirs.socket(),
        };
        loop {
            let start = daemon.seen.len();
            if daemon.stderr.read_line(&mut daemon.seen).unwrap() == 0 {
                let status = daemon.child.wait().unwrap();
                panic!(
                    "pvaultd exited with {status} before listening: {}",
                    daemon.seen
                );
            }
            if daemon.seen[start..] == *"pvaultd: listening\n" {
                assert!(daemon.socket.exists(), "listening without a socket");
                return daemon;
            }
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn signal(&self, signal: libc::c_int) {
        let pid = libc::pid_t::try_from(self.pid()).unwrap();
        // SAFETY: `kill` only sends a signal to the child this test spawned and still owns
        let rc = unsafe { libc::kill(pid, signal) };
        assert_eq!(rc, 0, "kill failed");
    }

    /// Waits for the exit, at most 30 s, and returns the status with all of stdout and stderr
    pub fn finish(mut self) -> (ExitStatus, String, String) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                panic!("pvaultd did not exit");
            }
            thread::sleep(Duration::from_millis(5));
        };
        let mut stdout = String::new();
        if let Some(mut out) = self.child.stdout.take() {
            out.read_to_string(&mut stdout).unwrap();
        }
        let mut stderr = std::mem::take(&mut self.seen);
        self.stderr.read_to_string(&mut stderr).unwrap();
        (status, stdout, stderr)
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Owner-only scratch directory on tmpfs or ramfs, removed on drop, so vault files and sockets
/// never touch a disk (`PORT-CLEAN-001`)
pub struct TempDir(PathBuf);

impl TempDir {
    /// A new `0700` directory on `/dev/shm`, or `None` when it is not RAM-backed
    pub fn ram_backed() -> Option<Self> {
        let root = PathBuf::from("/dev/shm");
        if !root.is_dir() || !is_ram_fs(&root) {
            return None;
        }
        Some(Self::create_in(&root))
    }

    /// A new `0700` directory on a RAM-backed filesystem other than the one `/dev/shm` is on,
    /// if the host has one: the system temp dir when it is tmpfs
    pub fn second_ram_backed() -> Option<Self> {
        let root = env::temp_dir();
        let shm = fs::metadata("/dev/shm").ok()?;
        let other = fs::metadata(&root).ok()?;
        (is_ram_fs(&root) && shm.dev() != other.dev()).then(|| Self::create_in(&root))
    }

    fn create_in(root: &Path) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let path = root.join(format!(
            "pvaultd-test-{}-{}-{nanos}",
            process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        // `create` fails rather than reuse an existing path; the umask may narrow the mode
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A RAM-backed scratch directory, or `None` after saying why the calling test is skipped
pub fn ram_backed_or_skip(test: &str) -> Option<TempDir> {
    let dir = TempDir::ram_backed();
    if dir.is_none() {
        eprintln!("SKIPPED {test}: /dev/shm is not on tmpfs or ramfs");
    }
    dir
}

/// Filesystem type as `stat -f` names it: an oracle that does not share code with the crate
pub fn is_ram_fs(path: &Path) -> bool {
    let output = Command::new("stat")
        .args(["-f", "-c", "%T"])
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success(), "stat -f failed for {path:?}");
    matches!(
        String::from_utf8(output.stdout).unwrap().trim(),
        "tmpfs" | "ramfs"
    )
}

/// Effective UID and GID of this process, from `id`: an oracle independent of the crate
pub fn effective_ids() -> (u32, u32) {
    let id = |flag: &str| -> u32 {
        let output = Command::new("id").arg(flag).output().unwrap();
        String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };
    (id("-u"), id("-g"))
}
