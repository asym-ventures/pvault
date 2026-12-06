//! The private, RAM-backed `/run/user/<UID>/pvault` directory that holds the daemon socket
//! (ADR-0002, `PORT-CLEAN-001`)
//!
//! Every check runs on a descriptor opened with `O_DIRECTORY | O_NOFOLLOW`, so a symlink planted
//! at the base or `pvault` path is refused, never followed, and the checked directory is the
//! one that gets `chmod`ed. The base directory is only inspected: it is never created or changed

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::error::{PlatformError, RuntimeDirIssue};
use crate::sys;

/// Directory created inside the base directory
pub const RUNTIME_DIR_NAME: &str = "pvault";

/// Exact permission bits of the runtime directory: owner-only
pub const RUNTIME_DIR_MODE: u32 = 0o700;

/// A `pvault` runtime directory that passed every check: owned by this user, mode `0700`, on
/// tmpfs or ramfs, inside a base directory with the same owner and no group or other access
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeDir {
    path: PathBuf,
}

impl RuntimeDir {
    /// `/run/user/<effective UID>`, as fixed by ADR-0002; `$XDG_RUNTIME_DIR` is not consulted
    pub fn default_base() -> PathBuf {
        PathBuf::from(format!("/run/user/{}", sys::euid()))
    }

    /// Creates or validates `/run/user/<UID>/pvault`
    pub fn open_default() -> Result<Self, PlatformError> {
        Self::open_in(Self::default_base())
    }

    /// Creates or validates `pvault` inside `base`
    ///
    /// `base` must already exist as a real directory owned by this user, with no group or other
    /// access, on tmpfs or ramfs. Otherwise nothing is created and the reason is returned.
    ///
    /// A missing `pvault` is created with mode `0700`. An existing one must be a real directory
    /// owned by this user on tmpfs or ramfs. Its mode is then set to exactly `0700`, which
    /// repairs a directory left by an older run or a narrow umask. One without owner read
    /// permission cannot be opened for checking and fails with [`PlatformError::RuntimeDir`]
    /// unchanged. It is never removed, so a running daemon's socket is never pulled out from
    /// under it
    pub fn open_in(base: impl AsRef<Path>) -> Result<Self, PlatformError> {
        let base = base.as_ref();
        let euid = sys::euid();

        let base_dir = open_dir(base, Some(RuntimeDirIssue::BaseMissing))?;
        let mode = check_dir(&base_dir, euid)?;
        if mode & 0o077 != 0 {
            return Err(PlatformError::UnsafeRuntimeDir(
                RuntimeDirIssue::BaseNotPrivate,
            ));
        }

        let path = base.join(RUNTIME_DIR_NAME);
        // The umask can only narrow the mode; the `chmod` below sets it exactly. `mkdir` never
        // follows a symlink: one in the way fails with `EEXIST` and is refused by the open
        match DirBuilder::new().mode(RUNTIME_DIR_MODE).create(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(PlatformError::RuntimeDir(err)),
        }
        let dir = open_dir(&path, None)?;
        if check_dir(&dir, euid)? != RUNTIME_DIR_MODE {
            dir.set_permissions(Permissions::from_mode(RUNTIME_DIR_MODE))
                .map_err(PlatformError::RuntimeDir)?;
        }
        Ok(Self { path })
    }

    /// The validated `pvault` directory
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Opens `path` as a directory without following a final-component symlink. `missing` is
/// reported when nothing exists there; without one, that is a plain I/O error
fn open_dir(path: &Path, missing: Option<RuntimeDirIssue>) -> Result<File, PlatformError> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|err| {
            let issue = match err.raw_os_error() {
                Some(libc::ENOENT) => missing,
                // Linux reports a symlink under `O_DIRECTORY | O_NOFOLLOW` as `ENOTDIR`, not
                // `ELOOP`. The open has already refused it; `lstat` only names the reason
                Some(libc::ELOOP | libc::ENOTDIR) => Some(
                    if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
                        RuntimeDirIssue::Symlink
                    } else {
                        RuntimeDirIssue::NotDirectory
                    },
                ),
                _ => None,
            };
            match issue {
                Some(issue) => PlatformError::UnsafeRuntimeDir(issue),
                None => PlatformError::RuntimeDir(err),
            }
        })
}

/// Checks the owner and filesystem of an open directory and returns its permission bits,
/// including setuid, setgid and sticky
fn check_dir(dir: &File, euid: u32) -> Result<u32, PlatformError> {
    let metadata = dir.metadata().map_err(PlatformError::RuntimeDir)?;
    if metadata.uid() != euid {
        return Err(PlatformError::UnsafeRuntimeDir(
            RuntimeDirIssue::ForeignOwner,
        ));
    }
    if !sys::is_ram_backed(dir).map_err(PlatformError::RuntimeDir)? {
        return Err(PlatformError::UnsafeRuntimeDir(
            RuntimeDirIssue::NotRamBacked,
        ));
    }
    Ok(metadata.mode() & 0o7777)
}
