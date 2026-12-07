//! Shared E2E fixtures driving the real `pvault-ui` and `pvaultd` binaries on a pseudo-terminal,
//! plus a real `pvaultd::Daemon` over `UnixStream` with controllable clock/meminfo for
//! deterministic acceptance criteria (`ACC-LOCK-01`, `ACC-CLIP-01`, `ACC-RAM-01`).
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::{CStr, OsStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{self, Child, ChildStderr, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pvault_ui::{AppClock, Connect, Connection, Launcher, UiError};
use pvaultd::{Daemon, DaemonSetup, Exit, Logger, Tuning};
use vault_core::Session;
use vault_crypto::KdfParams;
use vault_ipc::{
    Credentials, HashAlgorithm, Hashes, ItemSet, Notes, RecordContent, RecordPayload, Request,
    Response, SecretField, SecretTag, Secrets, SOCKET_FILE_NAME,
};
use vault_platform::{Clock, ExpectedPeer, MemInfoSource, RuntimeDir, RUNTIME_DIR_NAME};
use vault_storage::VaultStorage;
use zeroize::Zeroizing;

/// Substring present in every test secret so PTY frames, logs, and disk artifacts can be audited.
pub const MARKER: &str = "s3cr3t";

pub const PASSPHRASE: &str = "s3cr3t correct horse battery staple";

pub const CHEAP_KDF_ARGS: [&str; 4] = ["--kdf-memory-kib", "19456", "--kdf-time-cost", "1"];

pub const ENTER: &[u8] = b"\r";
pub const ESC: &[u8] = b"\x1b";
pub const TAB: &[u8] = b"\t";
pub const DOWN: &[u8] = b"\x1b[B";
pub const UP: &[u8] = b"\x1b[A";
pub const RIGHT: &[u8] = b"\x1b[C";
pub const LEFT: &[u8] = b"\x1b[D";
pub const HOME: &[u8] = b"\x1b[H";
pub const END: &[u8] = b"\x1b[F";
pub const CTRL_D: &[u8] = b"\x04";
pub const CTRL_E: &[u8] = b"\x05";
pub const CTRL_L: &[u8] = b"\x0c";
pub const CTRL_N: &[u8] = b"\x0e";
pub const CTRL_Q: &[u8] = b"\x11";
pub const CTRL_R: &[u8] = b"\x12";
pub const CTRL_S: &[u8] = b"\x13";
pub const CTRL_Y: &[u8] = b"\x19";

/// Sequence `pvault-ui` emits when leaving the alternate screen after clearing it.
pub const LEAVE_ALT_SCREEN: &str = "\x1b[2J\x1b[H\x1b[?25h\x1b[?1049l";

pub fn zs(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn target_profile_dir() -> PathBuf {
    let target_dir = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root().join("target"));
    let is_release = env::current_exe()
        .ok()
        .is_some_and(|exe| exe.components().any(|c| c.as_os_str() == "release"));
    target_dir.join(if is_release { "release" } else { "debug" })
}

/// Builds both `pvault-ui` and `pvaultd` binaries once per test executable and returns `(ui, daemon)`.
pub fn binaries() -> (&'static Path, &'static Path) {
    static BUILT: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();
    let (ui, daemon) = BUILT.get_or_init(|| {
        let profile_dir = target_profile_dir();
        let is_release = profile_dir.file_name().is_some_and(|n| n == "release");
        let mut cmd = Command::new(env!("CARGO"));
        cmd.args([
            "build",
            "--quiet",
            "--package",
            "pvaultd",
            "--package",
            "pvault-ui",
            "--bins",
        ])
        .current_dir(workspace_root());
        if is_release {
            cmd.arg("--release");
        }
        let status = cmd.status().expect("spawn cargo build");
        assert!(status.success(), "building pvaultd and pvault-ui failed");
        let ui = profile_dir.join("pvault-ui");
        let daemon = profile_dir.join("pvaultd");
        assert!(ui.is_file(), "missing pvault-ui at {}", ui.display());
        assert!(daemon.is_file(), "missing pvaultd at {}", daemon.display());
        (ui, daemon)
    });
    (ui.as_path(), daemon.as_path())
}

pub fn ui_binary() -> &'static Path {
    binaries().0
}

pub fn daemon_binary() -> &'static Path {
    binaries().1
}

/// Owner-only temporary directory on `/dev/shm` (tmpfs/ramfs), cleaned up on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn ram_backed() -> Option<Self> {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let base = Path::new("/dev/shm");
        if !is_ram_fs(base) {
            return None;
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        for _ in 0..32 {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("pvault-e2e-{}-{nanos}-{n}", process::id()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Some(Self(path)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => return None,
            }
        }
        None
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

pub fn ram_backed_or_skip(test: &str) -> Option<TempDir> {
    let dir = TempDir::ram_backed();
    if dir.is_none() {
        eprintln!("SKIPPED {test}: /dev/shm is not tmpfs/ramfs or not writable");
    }
    dir
}

pub fn is_ram_fs(path: &Path) -> bool {
    let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    // SAFETY: `cpath` is a valid NUL-terminated path and `stat` is a valid zeroed `statfs` struct.
    unsafe {
        let mut stat: libc::statfs = std::mem::zeroed();
        if libc::statfs(cpath.as_ptr(), &mut stat) != 0 {
            return false;
        }
        let fs_type = stat.f_type as libc::c_long;
        const RAMFS_MAGIC: libc::c_long = 0x8584_58f6u32 as libc::c_long;
        fs_type == libc::TMPFS_MAGIC || fs_type == RAMFS_MAGIC
    }
}

pub struct E2eDirs {
    pub vault: TempDir,
    pub base: TempDir,
    pub home: TempDir,
    pub bin: TempDir,
}

impl E2eDirs {
    pub fn new(test: &str) -> Option<Self> {
        Some(Self {
            vault: ram_backed_or_skip(test)?,
            base: TempDir::ram_backed()?,
            home: TempDir::ram_backed()?,
            bin: TempDir::ram_backed()?,
        })
    }

    pub fn socket(&self) -> PathBuf {
        self.base.join(RUNTIME_DIR_NAME).join(SOCKET_FILE_NAME)
    }

    pub fn launcher(&self) -> Launcher {
        CHEAP_KDF_ARGS.iter().fold(
            Launcher::new(daemon_binary(), self.vault.path()).runtime_dir_base(self.base.path()),
            |launcher, arg| launcher.arg(arg),
        )
    }

    pub fn ui_args(&self) -> Vec<OsString> {
        vec![
            "--vault-dir".into(),
            self.vault.path().into(),
            "--runtime-dir-base".into(),
            self.base.path().into(),
            "--pvaultd".into(),
            daemon_binary().into(),
        ]
    }

    /// Seeds a real `vault.enc` with one record of every category using the real `pvaultd` binary.
    pub fn seed(&self) {
        let mut conn = self.launcher().start().expect("start pvaultd for seeding");
        assert_eq!(conn.call(&create_vault()).unwrap(), Response::Unlocked);
        for (content, id) in sample_contents().into_iter().zip(1..) {
            assert_eq!(
                conn.call(&Request::CreateRecord(content)).unwrap(),
                Response::RecordCreated { id }
            );
        }
        conn.close();
        assert!(!self.socket().exists(), "seeding daemon left its socket");
    }
}

pub fn create_vault() -> Request {
    Request::CreateVault {
        passphrase: zs(PASSPHRASE),
        keyfile: None,
    }
}

pub fn sample_contents() -> Vec<RecordContent> {
    let mut set = BTreeMap::new();
    set.insert(1, zs("s3cr3t-backup-one"));
    set.insert(2, zs("s3cr3t-backup-two"));
    vec![
        RecordContent {
            title: zs("s3cr3t bank"),
            payload: RecordPayload::Credentials(Credentials {
                service: zs("bank.example"),
                username: zs("s3cr3t-user"),
                password: zs("s3cr3t-pässwörd ✓"),
                url: Some(zs("https://bank.example/s3cr3t")),
                notes: Some(zs("s3cr3t login note")),
            }),
        },
        RecordContent {
            title: zs("s3cr3t api"),
            payload: RecordPayload::Secrets(Secrets {
                identifier: zs("deploy-token"),
                secret_value: zs("s3cr3t-api-key"),
                tag: SecretTag::ApiKey,
            }),
        },
        RecordContent {
            title: zs("s3cr3t sha"),
            payload: RecordPayload::Hashes(Hashes {
                target_name: zs("release.tar"),
                hash_value: zs("s3cr3t-digest"),
                algorithm: HashAlgorithm::Sha256,
                salt: Some(zs("s3cr3t-salt")),
            }),
        },
        RecordContent {
            title: zs("s3cr3t note"),
            payload: RecordPayload::Notes(Notes {
                content: zs("first line\ns3cr3t second line"),
            }),
        },
        RecordContent {
            title: zs("s3cr3t set"),
            payload: RecordPayload::ItemSet(ItemSet {
                service: zs("forge.example"),
                url: None,
                notes: None,
                set,
            }),
        },
    ]
}

pub fn sample_fields() -> Vec<(u64, SecretField, &'static str)> {
    vec![
        (1, SecretField::Password, "s3cr3t-pässwörd ✓"),
        (2, SecretField::SecretValue, "s3cr3t-api-key"),
        (3, SecretField::HashValue, "s3cr3t-digest"),
    ]
}

/// Real `pvault-ui` executable (or wrapper such as `strace`) running on a PTY.
pub struct PtyUi {
    child: Child,
    master: File,
    output: Arc<Mutex<Vec<u8>>>,
    reader: Option<JoinHandle<()>>,
    stderr: Option<ChildStderr>,
}

impl PtyUi {
    pub fn spawn(args: &[OsString], cols: u16, rows: u16) -> Self {
        Self::spawn_cmd(ui_binary(), args, &[], false, cols, rows)
    }

    pub fn spawn_cmd(
        program: &Path,
        args: &[OsString],
        env_overrides: &[(&str, &OsStr)],
        clear_env: bool,
        cols: u16,
        rows: u16,
    ) -> Self {
        let (master, slave) = open_pty(cols, rows);
        let mut cmd = Command::new(program);
        if clear_env {
            cmd.env_clear();
        }
        for (k, v) in env_overrides {
            cmd.env(k, v);
        }
        let mut child = cmd
            .args(args)
            .stdin(slave.try_clone().expect("clone PTY slave"))
            .stdout(slave)
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn PtyUi child");
        let stderr = child.stderr.take();
        let output = Arc::new(Mutex::new(Vec::new()));
        let reader = {
            let mut master = master.try_clone().expect("clone PTY master");
            let output = Arc::clone(&output);
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(read @ 1..) = master.read(&mut buf) {
                    output.lock().unwrap().extend_from_slice(&buf[..read]);
                }
            })
        };
        Self {
            child,
            master,
            output,
            reader: Some(reader),
            stderr,
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn send(&mut self, bytes: &[u8]) {
        self.master.write_all(bytes).expect("write to PTY");
        self.master.flush().expect("flush PTY");
    }

    pub fn mark(&self) -> usize {
        self.output.lock().unwrap().len()
    }

    pub fn since(&self, mark: usize) -> String {
        String::from_utf8_lossy(&self.output.lock().unwrap()[mark..]).into_owned()
    }

    pub fn wait_for(&self, mark: usize, text: &str) -> usize {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            {
                let output = self.output.lock().unwrap();
                if let Some(at) = output[mark..]
                    .windows(text.len())
                    .position(|w| w == text.as_bytes())
                {
                    return mark + at + text.len();
                }
            }
            assert!(
                Instant::now() < deadline,
                "UI never drew {text:?}; output since mark:\n{}",
                self.since(mark)
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn signal(&self, signal: libc::c_int) {
        send_signal(self.pid(), signal);
    }

    pub fn finish(mut self) -> (ExitStatus, String, String) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("wait PTY child") {
                break status;
            }
            assert!(Instant::now() < deadline, "PTY child did not exit in time");
            thread::sleep(Duration::from_millis(10));
        };
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let mut stderr = String::new();
        if let Some(mut pipe) = self.stderr.take() {
            pipe.read_to_string(&mut stderr).expect("read stderr");
        }
        (status, self.since(0), stderr)
    }
}

impl Drop for PtyUi {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn open_pty(cols: u16, rows: u16) -> (File, File) {
    let master = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open("/dev/ptmx")
        .expect("open /dev/ptmx");
    let fd = master.as_raw_fd();
    let mut name = [0 as libc::c_char; 128];
    // SAFETY: `fd` is an open PTY master owned by `master`; `name` is 128 writable bytes.
    let path = unsafe {
        assert_eq!(libc::grantpt(fd), 0, "grantpt failed");
        assert_eq!(libc::unlockpt(fd), 0, "unlockpt failed");
        assert_eq!(libc::ptsname_r(fd, name.as_mut_ptr(), name.len()), 0);
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        assert_eq!(libc::ioctl(fd, libc::TIOCSWINSZ, &size), 0);
        CStr::from_ptr(name.as_ptr()).to_str().unwrap().to_owned()
    };
    let slave = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(path)
        .expect("open PTY slave");
    (master, slave)
}

pub fn send_signal(pid: u32, signal: libc::c_int) {
    let pid = libc::pid_t::try_from(pid).expect("pid fits pid_t");
    // SAFETY: sends signal to a spawned test child PID.
    let rc = unsafe { libc::kill(pid, signal) };
    assert_eq!(rc, 0, "kill failed");
}

pub fn children_of(parent: u32) -> Vec<u32> {
    fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| {
            let pid: u32 = entry.ok()?.file_name().to_str()?.parse().ok()?;
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let after_comm = stat.rsplit_once(") ")?.1;
            let ppid: u32 = after_comm.split_whitespace().nth(1)?.parse().ok()?;
            (ppid == parent).then_some(pid)
        })
        .collect()
}

pub fn is_running(pid: u32) -> bool {
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(after_comm) = stat.rsplit_once(") ").map(|(_, rest)| rest) else {
        return false;
    };
    !matches!(after_comm.split_whitespace().next(), Some("Z"))
}

pub fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

pub fn strace_available() -> bool {
    Command::new("strace")
        .arg("-V")
        .output()
        .is_ok_and(|o| o.status.success())
}

pub fn require_strace(test_name: &str) -> bool {
    if strace_available() {
        return true;
    }
    assert!(
        env::var_os("PVAULT_REQUIRE_STRACE").is_none(),
        "{test_name}: strace is required because PVAULT_REQUIRE_STRACE is set"
    );
    eprintln!("SKIPPED {test_name}: strace not installed");
    false
}

/// Captures socket inodes currently held by this process (including inherited parent IDE fds).
pub fn socket_fd_inodes() -> BTreeSet<u64> {
    fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
        .filter_map(|target| {
            let target = target.to_str()?;
            target
                .strip_prefix("socket:[")?
                .strip_suffix(']')?
                .parse()
                .ok()
        })
        .collect()
}

/// Socket inodes opened since `baseline` was captured.
pub fn baseline_or_new_sockets(baseline: &BTreeSet<u64>) -> BTreeSet<u64> {
    socket_fd_inodes().difference(baseline).copied().collect()
}

pub fn table_inodes(table: &str) -> BTreeSet<u64> {
    let Ok(text) = fs::read_to_string(format!("/proc/self/net/{table}")) else {
        return BTreeSet::new();
    };
    let inode_column = if table == "unix" { 6 } else { 9 };
    text.lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().nth(inode_column)?.parse().ok())
        .collect()
}

/// Wayland clipboard shims (`wl-copy` / `wl-paste`) recording clipboard state and argv.
pub struct WlShims {
    pub state_file: PathBuf,
    pub args_file: PathBuf,
    pub helper_pid_file: PathBuf,
}

fn write_executable(path: &Path, contents: &str) {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, contents).unwrap();
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700)).unwrap();
    fs::rename(&tmp, path).unwrap();
}

fn probe_exec(path: &Path, args: &[&str]) -> bool {
    for _ in 0..10 {
        match Command::new(path).args(args).output() {
            Err(err) if err.raw_os_error() == Some(libc::ETXTBSY) => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("SKIPPED: /dev/shm is mounted noexec");
                return false;
            }
            Err(err) => panic!("failed running {}: {err}", path.display()),
            Ok(_) => return true,
        }
    }
    panic!("persistent ETXTBSY running {}", path.display());
}

pub fn install_wl_shims(dir: &Path) -> Option<WlShims> {
    let state_file = dir.join("clip.txt");
    let args_file = dir.join("args.txt");
    let helper_pid_file = dir.join("helper.pid");

    let wl_copy = dir.join("wl-copy");
    write_executable(
        &wl_copy,
        &format!(
            "#!/bin/sh\n\
             echo \"$*\" >> {args}\n\
             if [ \"$1\" = \"--clear\" ]; then\n\
               rm -f {state}\n\
               exit 0\n\
             fi\n\
             cat > {state}\n\
             echo $$ > {pid}\n\
             exec sleep 60\n",
            args = args_file.display(),
            state = state_file.display(),
            pid = helper_pid_file.display(),
        ),
    );

    let wl_paste = dir.join("wl-paste");
    write_executable(
        &wl_paste,
        &format!(
            "#!/bin/sh\n\
             if [ ! -f {state} ]; then exit 1; fi\n\
             cat {state}\n",
            state = state_file.display(),
        ),
    );

    if !probe_exec(&wl_paste, &[]) {
        return None;
    }
    Some(WlShims {
        state_file,
        args_file,
        helper_pid_file,
    })
}

/// Thin `exec` wrapper passing fast test KDF bounds so debug-mode vault creation stays <100 ms
/// while preserving `pvaultd`'s PID for `SO_PEERCRED` / `--peer-pid`.
pub fn install_fast_daemon_wrapper(dir: &Path) -> Option<PathBuf> {
    let wrapper = dir.join("pvaultd-fast");
    write_executable(
        &wrapper,
        &format!(
            "#!/bin/sh\nexec {} --kdf-memory-kib 19456 --kdf-time-cost 1 \"$@\"\n",
            daemon_binary().display()
        ),
    );
    probe_exec(&wrapper, &["--help"]).then_some(wrapper)
}

/// Thread-safe shared clock for driving `Daemon` + `App` together deterministically.
#[derive(Clone)]
pub struct SharedClock {
    nanos: Arc<AtomicU64>,
    failing: Arc<AtomicBool>,
}

impl SharedClock {
    pub fn new(start: Duration) -> Self {
        Self {
            nanos: Arc::new(AtomicU64::new(
                u64::try_from(start.as_nanos()).expect("duration fits u64"),
            )),
            failing: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn advance(&self, by: Duration) {
        let delta = u64::try_from(by.as_nanos()).expect("duration fits u64");
        self.nanos.fetch_add(delta, Ordering::SeqCst);
    }

    pub fn app_clock(&self) -> AppClock {
        AppClock::new(self.clone())
    }
}

impl Clock for SharedClock {
    fn now(&self) -> io::Result<Duration> {
        if self.failing.load(Ordering::SeqCst) {
            Err(io::Error::from_raw_os_error(22))
        } else {
            Ok(Duration::from_nanos(self.nanos.load(Ordering::SeqCst)))
        }
    }
}

/// Thread-safe `/proc/meminfo` stand-in for testing `ACC-RAM-01` across `Daemon` and `App`.
#[derive(Clone)]
pub struct SharedMemInfo(Arc<Mutex<Option<u64>>>);

impl SharedMemInfo {
    pub fn new(available_kib: Option<u64>) -> Self {
        Self(Arc::new(Mutex::new(available_kib)))
    }

    pub fn set_available_kib(&self, available_kib: Option<u64>) {
        *self.0.lock().unwrap() = available_kib;
    }
}

impl MemInfoSource for SharedMemInfo {
    type Reader = Cursor<Vec<u8>>;

    fn open(&self) -> io::Result<Self::Reader> {
        let text = match *self.0.lock().unwrap() {
            Some(kib) => format!("MemTotal: 16777216 kB\nMemAvailable: {kib} kB\n"),
            None => "MemTotal: 16777216 kB\n".to_owned(),
        };
        Ok(Cursor::new(text.into_bytes()))
    }
}

#[derive(Clone, Default)]
pub struct SharedLog(Arc<Mutex<Vec<u8>>>);

impl SharedLog {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

struct LogSink(Arc<Mutex<Vec<u8>>>);

impl Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Real `pvaultd::Daemon` running on a background thread over a real `UnixStream`.
pub struct LiveDaemon {
    pub socket: PathBuf,
    pub log: SharedLog,
    stop_tx: Option<UnixStream>,
    thread: Option<JoinHandle<Exit>>,
}

impl LiveDaemon {
    pub fn start(
        vault_dir: &Path,
        runtime_base: &Path,
        clock: SharedClock,
        mem: SharedMemInfo,
    ) -> Self {
        let vault_dir = vault_dir.to_path_buf();
        let runtime_base = runtime_base.to_path_buf();
        let peer_pid = process::id();
        let (stop_tx, stop_rx) = UnixStream::pair().expect("unix pair");
        let log = SharedLog::default();
        let log_clone = Arc::clone(&log.0);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let thread = thread::spawn(move || {
            let storage = VaultStorage::open(&vault_dir).expect("open vault storage");
            let runtime_dir = RuntimeDir::open_in(&runtime_base).expect("open runtime dir");
            let kdf = KdfParams::new(KdfParams::MIN_MEMORY_KIB, 1, 1).unwrap();
            let session = Session::new(storage, clock, mem, kdf);
            let mut daemon = Daemon::bind(DaemonSetup {
                session,
                vault_dir,
                runtime_dir,
                peer: ExpectedPeer::current_user().with_pid(peer_pid),
                shutdown: Box::new(stop_rx),
                tuning: Tuning {
                    tick: Duration::from_millis(10),
                    frame_deadline: Duration::from_secs(10),
                },
                log: Logger::to(LogSink(log_clone)),
            })
            .expect("bind LiveDaemon");
            ready_tx
                .send(daemon.socket_path().to_path_buf())
                .expect("send socket path");
            daemon.run().expect("daemon run")
        });
        let socket = ready_rx.recv().expect("receive daemon socket path");
        Self {
            socket,
            log,
            stop_tx: Some(stop_tx),
            thread: Some(thread),
        }
    }

    pub fn connector(&self) -> StreamConnector {
        StreamConnector(self.socket.clone())
    }

    pub fn stop(mut self) -> Exit {
        self.stop_tx.take();
        self.thread
            .take()
            .expect("daemon thread")
            .join()
            .expect("join daemon thread")
    }
}

impl Drop for LiveDaemon {
    fn drop(&mut self) {
        self.stop_tx.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub struct StreamConnector(pub PathBuf);

impl Connect for StreamConnector {
    fn connect(&mut self) -> Result<Connection, UiError> {
        let stream = UnixStream::connect(&self.0).map_err(UiError::Spawn)?;
        Ok(Connection::from_stream(stream))
    }
}
