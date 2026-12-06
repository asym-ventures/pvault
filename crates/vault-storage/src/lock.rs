//! Exclusive, non-blocking `flock(2)` on the vault directory (ADR-0003)

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::error::StorageError;

/// Open vault directory holding `LOCK_EX`
///
/// The lock belongs to this open file description, so a second handle conflicts even inside the
/// same process. Drop unlocks explicitly, so the release does not wait for a forked child that
/// briefly shares the descriptor; the kernel releases it when the process dies, so a crash never
/// leaves the vault locked. The same descriptor serves the directory `fsync` that makes renames
/// durable, and no lock file is ever left on the medium
#[derive(Debug)]
pub(crate) struct DirLock {
    dir: File,
}

impl DirLock {
    /// Opens `path` as a directory and takes the lock, failing at once if it is held
    pub(crate) fn acquire(path: &Path) -> Result<Self, StorageError> {
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(path)
            .map_err(StorageError::OpenDir)?;
        flock(&dir, libc::LOCK_EX | libc::LOCK_NB).map_err(|err| {
            if err.kind() == io::ErrorKind::WouldBlock {
                StorageError::Locked
            } else {
                StorageError::Lock(err)
            }
        })?;
        Ok(Self { dir })
    }

    /// `fsync(2)` on the directory, committing created, renamed and removed entries
    pub(crate) fn sync(&self) -> io::Result<()> {
        self.dir.sync_all()
    }
}

impl Drop for DirLock {
    fn drop(&mut self) {
        // Closing the descriptor right after releases the lock anyway
        let _ = flock(&self.dir, libc::LOCK_UN);
    }
}

#[allow(unsafe_code)]
fn flock(file: &File, operation: libc::c_int) -> io::Result<()> {
    loop {
        // SAFETY: `flock` only acts on the descriptor, which `file` owns and keeps open for the
        // duration of the call
        if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}
