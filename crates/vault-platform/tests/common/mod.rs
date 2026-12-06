//! Shared fixtures and host oracles; not every test binary uses every helper
#![allow(dead_code)]

use std::env;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Owner-only scratch directory, removed on drop
pub struct TempDir(PathBuf);

impl TempDir {
    /// A new `0700` directory under `root`
    pub fn create_in(root: &Path) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let path = root.join(format!(
            "pvault-platform-{}-{}-{nanos}",
            process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        // `create` fails rather than reuse an existing path; the umask may narrow the mode
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    /// A new `0700` directory on tmpfs or ramfs, or `None` when the host offers neither. Never
    /// placed under the real `/run/user`
    pub fn ram_backed() -> Option<Self> {
        ["/dev/shm".into(), env::temp_dir()]
            .into_iter()
            .find(|root| root.is_dir() && is_ram_fs(root))
            .map(|root| Self::create_in(&root))
    }

    /// A RAM-backed scratch dir when the host has one, else one in the system temp dir
    pub fn scratch() -> Self {
        Self::ram_backed().unwrap_or_else(|| Self::create_in(&env::temp_dir()))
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

/// Filesystem type as `stat -f` names it (`tmpfs`, `ext2/ext3`, ...): an oracle that does not
/// share code with the crate under test
pub fn fs_type(path: &Path) -> String {
    let output = Command::new("stat")
        .args(["-f", "-c", "%T"])
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success(), "stat -f failed for {path:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

pub fn is_ram_fs(path: &Path) -> bool {
    matches!(fs_type(path).as_str(), "tmpfs" | "ramfs")
}

/// This crate's directory: on the repository's filesystem, and only ever read
pub fn repo_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Effective UID and GID from `/proc/self/status`, independent of the crate's `geteuid`
pub fn effective_ids() -> (u32, u32) {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let field = |key: &str| -> u32 {
        let line = status.lines().find(|line| line.starts_with(key)).unwrap();
        // Real, effective, saved, filesystem
        line.split_whitespace().nth(2).unwrap().parse().unwrap()
    };
    (field("Uid:"), field("Gid:"))
}

/// Permission bits of `path`, including setuid, setgid and sticky, without following a symlink
pub fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

pub fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Whether anything, a dangling symlink included, exists at `path`
pub fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}
