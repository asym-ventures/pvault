//! Shared fixtures; not every test binary uses every helper
#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, DirBuilder};
use std::io::{self, Cursor};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use vault_core::{Session, SessionState, StateWatch};
use vault_crypto::{KdfParams, Keyfile, SecretBytes};
use vault_format::VaultHeader;
use vault_ipc::{
    Credentials, HashAlgorithm, Hashes, ItemSet, Notes, RecordContent, RecordPayload, SecretTag,
    Secrets,
};
use vault_platform::{Clock, MemInfoSource};
use vault_storage::{VaultStorage, BACKUP_FILE, VAULT_FILE};
use zeroize::Zeroizing;

/// Every sample string contains this, so freed memory and log output can be scanned for it
pub const MARKER: &str = "s3cr3t";

pub const PASSPHRASE: &str = "s3cr3t correct horse battery staple";

pub type TestSession = Session<ManualClock, FakeMemInfo>;

pub fn zs(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

/// Cheapest in-bounds Argon2id costs, so unlocking in tests stays fast
pub fn params() -> KdfParams {
    KdfParams::new(KdfParams::MIN_MEMORY_KIB, 1, 1).unwrap()
}

pub fn passphrase() -> SecretBytes {
    SecretBytes::from_slice(PASSPHRASE.as_bytes())
}

pub fn keyfile(byte: u8) -> Keyfile {
    Keyfile::from_slice(&[byte; Keyfile::LEN]).unwrap()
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

/// `/proc/meminfo` stand-in reporting a chosen `MemAvailable`, or failing when it is `None`.
/// It counts reads and can record the session state seen at each one
#[derive(Clone)]
pub struct FakeMemInfo(Rc<MemState>);

pub struct MemState {
    available_kib: Cell<Option<u64>>,
    reads: Cell<usize>,
    watch: RefCell<Option<StateWatch>>,
    seen: RefCell<Vec<SessionState>>,
}

impl FakeMemInfo {
    /// 64 GiB available
    pub fn plenty() -> Self {
        Self(Rc::new(MemState {
            available_kib: Cell::new(Some(64 * 1024 * 1024)),
            reads: Cell::new(0),
            watch: RefCell::new(None),
            seen: RefCell::new(Vec::new()),
        }))
    }

    pub fn set_available_kib(&self, kib: Option<u64>) {
        self.0.available_kib.set(kib);
    }

    pub fn reads(&self) -> usize {
        self.0.reads.get()
    }

    /// Records `watch`'s state at every later read
    pub fn observe(&self, watch: StateWatch) {
        *self.0.watch.borrow_mut() = Some(watch);
    }

    pub fn seen(&self) -> Vec<SessionState> {
        self.0.seen.borrow().clone()
    }
}

impl MemInfoSource for FakeMemInfo {
    type Reader = Cursor<Vec<u8>>;

    fn open(&self) -> io::Result<Self::Reader> {
        self.0.reads.set(self.0.reads.get() + 1);
        if let Some(watch) = self.0.watch.borrow().as_ref() {
            self.0.seen.borrow_mut().push(watch.get());
        }
        let kib = self
            .0
            .available_kib
            .get()
            .ok_or_else(|| io::Error::from_raw_os_error(2))?;
        let text = format!("MemTotal:       67108864 kB\nMemAvailable:   {kib} kB\n");
        Ok(Cursor::new(text.into_bytes()))
    }
}

/// A RAM-backed vault directory with the clock and meminfo its sessions share
pub struct Fixture {
    pub dir: TempDir,
    pub clock: ManualClock,
    pub mem: FakeMemInfo,
}

impl Fixture {
    /// `None`, after saying why the calling test is skipped, when the host has no tmpfs
    pub fn new(test: &str) -> Option<Self> {
        Some(Self {
            dir: ram_backed_or_skip(test)?,
            clock: ManualClock::new(),
            mem: FakeMemInfo::plenty(),
        })
    }

    /// A locked session; the previous one on this directory must be dropped first
    pub fn session(&self) -> TestSession {
        let storage = VaultStorage::open(self.dir.path()).unwrap();
        Session::new(storage, self.clock.clone(), self.mem.clone(), params())
    }

    /// A session holding a new, empty, unlocked vault
    pub fn created(&self) -> TestSession {
        let mut session = self.session();
        session.create_vault(&passphrase(), None).unwrap();
        session
    }

    /// A fresh session unlocked with the test passphrase
    pub fn reopened(&self) -> TestSession {
        let mut session = self.session();
        session.unlock(&passphrase(), None).unwrap();
        session
    }

    pub fn vault_bytes(&self) -> Vec<u8> {
        fs::read(self.dir.join(VAULT_FILE)).unwrap()
    }

    pub fn backup_bytes(&self) -> Option<Vec<u8>> {
        fs::read(self.dir.join(BACKUP_FILE)).ok()
    }

    pub fn write_vault(&self, bytes: &[u8]) {
        fs::write(self.dir.join(VAULT_FILE), bytes).unwrap();
    }

    /// Revision in the header of `vault.enc`, readable without unlocking
    pub fn file_revision(&self) -> u64 {
        VaultHeader::parse(&self.vault_bytes()).unwrap().revision()
    }
}

/// One record of every ADR-0005 variant, both option states, and non-ASCII text. Every
/// string contains [`MARKER`] and is built without reallocating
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
            title: zs("s3cr3t shell"),
            payload: RecordPayload::Credentials(Credentials {
                service: zs("s3cr3t-ssh"),
                username: zs("s3cr3t-root"),
                password: zs("s3cr3t-hunter2"),
                url: None,
                notes: None,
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
            title: zs("s3cr3t tarball"),
            payload: RecordPayload::Hashes(Hashes {
                target_name: zs("s3cr3t.tar"),
                hash_value: zs("s3cr3t-sha256"),
                algorithm: HashAlgorithm::Sha256,
                salt: None,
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
                set: BTreeMap::from([
                    (0, zs("s3cr3t-first")),
                    (7, zs("s3cr3t")),
                    (u32::MAX, zs("s3cr3t-last")),
                ]),
            }),
        },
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

/// Ids in catalog order
pub fn catalog_ids(session: &mut TestSession) -> Vec<u64> {
    session
        .catalog()
        .unwrap()
        .iter()
        .map(|entry| entry.id)
        .collect()
}

/// Owner-only scratch directory on tmpfs or ramfs, removed on drop, so vault files never
/// touch a disk (`PORT-CLEAN-001`)
pub struct TempDir(PathBuf);

impl TempDir {
    /// A new `0700` directory on tmpfs or ramfs, or `None` when the host offers neither
    pub fn ram_backed() -> Option<Self> {
        let root = ["/dev/shm".into(), env::temp_dir()]
            .into_iter()
            .find(|root: &PathBuf| root.is_dir() && is_ram_fs(root))?;
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let path = root.join(format!(
            "pvault-core-{}-{}-{nanos}",
            process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        // `create` fails rather than reuse an existing path; the umask may narrow the mode
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Some(Self(path))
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
        eprintln!("SKIPPED {test}: neither /dev/shm nor the temp dir is on tmpfs or ramfs");
    }
    dir
}

/// Filesystem type as `stat -f` names it: an oracle that does not share code with the crate
fn is_ram_fs(path: &Path) -> bool {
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
