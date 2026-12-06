//! Shared fixtures and the child-process harness; not every test binary uses every helper
#![allow(dead_code)]

use std::env;
use std::fs::{self, DirBuilder};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{self, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use vault_storage::fault::{self, FaultPoint};
use vault_storage::{VaultStorage, BACKUP_FILE, BACKUP_TEMP_FILE, TEMP_FILE, VAULT_FILE};

/// Owner-only scratch directory under the system temp dir, removed on drop
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn create() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let path = env::temp_dir().join(format!(
            "pvault-storage-{}-{}-{nanos}",
            process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        // `create` fails rather than reuse an existing path
        DirBuilder::new().mode(0o700).create(&path).unwrap();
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

/// Stand-in for a sealed envelope: opaque bytes, distinct in length and content per `version`
pub fn sealed(version: u8) -> Vec<u8> {
    let len = 1_000 + 997 * usize::from(version);
    (0..len)
        .map(|i| u8::try_from(i % 251).unwrap() ^ version.wrapping_mul(0x5B))
        .collect()
}

/// Leaves `sealed(2)` in `vault.enc` and `sealed(1)` in `vault.enc.bak`, with no handle open
pub fn seeded(dir: &TempDir) {
    let mut storage = VaultStorage::open(dir.path()).unwrap();
    storage.save(&sealed(1)).unwrap();
    storage.save(&sealed(2)).unwrap();
}

/// Contents of `name` in `dir`, or `None` when it does not exist
pub fn file(dir: &Path, name: &str) -> Option<Vec<u8>> {
    match fs::read(dir.join(name)) {
        Ok(bytes) => Some(bytes),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => panic!("reading {name}: {err}"),
    }
}

/// Sorted names of every entry in `dir`
pub fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Permission bits of `name` in `dir`, without following a symlink
pub fn mode(dir: &Path, name: &str) -> u32 {
    fs::symlink_metadata(dir.join(name))
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

/// The four files a save can leave in the vault directory
#[derive(Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub vault: Option<Vec<u8>>,
    pub backup: Option<Vec<u8>>,
    pub temp: Option<Vec<u8>>,
    pub backup_temp: Option<Vec<u8>>,
}

/// Reads the four files, asserting that nothing else exists (`ACC-TEMP-01`) and that every file
/// present is owner-only `0600`
pub fn snapshot(dir: &Path) -> Snapshot {
    let known = [VAULT_FILE, BACKUP_FILE, TEMP_FILE, BACKUP_TEMP_FILE];
    for name in entries(dir) {
        assert!(known.contains(&name.as_str()), "unexpected file {name}");
        assert_eq!(mode(dir, &name), 0o600, "{name} is not 0600");
    }
    Snapshot {
        vault: file(dir, VAULT_FILE),
        backup: file(dir, BACKUP_FILE),
        temp: file(dir, TEMP_FILE),
        backup_temp: file(dir, BACKUP_TEMP_FILE),
    }
}

/// The files while a save of `sealed(3)` over a `seeded` vault is stopped at `point`
pub fn expected_at(point: FaultPoint) -> Snapshot {
    let (older, old, new) = (sealed(1), sealed(2), sealed(3));
    let half = new[..new.len() / 2].to_vec();
    let (vault, backup, temp, backup_temp) = match point {
        FaultPoint::TempHalfWritten => (old, older, Some(half), None),
        FaultPoint::BeforeTempSync | FaultPoint::BeforeBackup => (old, older, Some(new), None),
        FaultPoint::BeforeBackupReplace => (old.clone(), older, Some(new), Some(old)),
        FaultPoint::BeforeBackupSync | FaultPoint::BeforeSwap => {
            (old.clone(), old, Some(new), None)
        }
        FaultPoint::BeforeDirSync => (new, old, None, None),
    };
    Snapshot {
        vault: Some(vault),
        backup: Some(backup),
        temp,
        backup_temp,
    }
}

/// Installs a fault hook on this thread and removes it on drop, even when an assertion fails
pub struct Hook;

impl Hook {
    pub fn set(hook: impl FnMut(FaultPoint) -> io::Result<()> + 'static) -> Self {
        fault::set_hook(hook);
        Self
    }
}

impl Drop for Hook {
    fn drop(&mut self) {
        fault::clear_hook();
    }
}

pub fn eio() -> io::Error {
    io::Error::from_raw_os_error(libc::EIO)
}

const CHILD_ROLE: &str = "PVAULT_STORAGE_TEST_ROLE";
const CHILD_DIR: &str = "PVAULT_STORAGE_TEST_DIR";
const PARKED: &str = "PVAULT-STORAGE-PARKED ";

/// Child role: open the vault and hold its lock until released
pub const HOLD_LOCK: &str = "hold-lock";

/// Child role prefix: save `sealed(3)` and park at the named fault point
pub const CRASH_AT: &str = "crash-at:";

/// A copy of the current test binary running only its `child_entry` test in `role`; killed on
/// drop if still alive
pub struct Child {
    process: process::Child,
    stdout: BufReader<ChildStdout>,
}

impl Child {
    pub fn spawn(role: &str, dir: &TempDir) -> Self {
        let mut process = Command::new(env::current_exe().unwrap())
            .args(["child_entry", "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_ROLE, role)
            .env(CHILD_DIR, dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(process.stdout.take().unwrap());
        Self { process, stdout }
    }

    /// Blocks until the child reports it is parked, and returns what it parked at
    pub fn parked(&mut self) -> String {
        let mut line = String::new();
        loop {
            line.clear();
            let read = self.stdout.read_line(&mut line).unwrap();
            assert_ne!(read, 0, "child exited before parking");
            if let Some(at) = line.find(PARKED) {
                return line[at + PARKED.len()..].trim().to_owned();
            }
        }
    }

    /// `kill -9`
    pub fn kill(mut self) -> ExitStatus {
        self.process.kill().unwrap();
        self.process.wait().unwrap()
    }

    /// Closes the child's stdin so a parked child carries on, then waits for it to exit
    pub fn release(mut self) -> ExitStatus {
        drop(self.process.stdin.take());
        self.process.wait().unwrap()
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// In a child: reports `tag`, then blocks until the parent closes stdin or kills the process
fn park(tag: &str) {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{PARKED}{tag}").unwrap();
    stdout.flush().unwrap();
    drop(stdout);
    io::stdin().read_to_end(&mut Vec::new()).unwrap();
}

pub fn fault_point(name: &str) -> Option<FaultPoint> {
    FaultPoint::ALL
        .into_iter()
        .find(|point| format!("{point:?}") == name)
}

/// Body of a binary's `child_entry` test: a no-op unless this process was spawned by `Child`
pub fn child_entry() {
    let Ok(role) = env::var(CHILD_ROLE) else {
        return;
    };
    let dir = env::var_os(CHILD_DIR).unwrap();
    let mut storage = VaultStorage::open(&dir).unwrap();
    if role == HOLD_LOCK {
        park(HOLD_LOCK);
        return;
    }
    let target = role.strip_prefix(CRASH_AT).and_then(fault_point).unwrap();
    let _hook = Hook::set(move |point| {
        if point == target {
            park(&format!("{point:?}"));
        }
        Ok(())
    });
    storage.save(&sealed(3)).unwrap();
}
