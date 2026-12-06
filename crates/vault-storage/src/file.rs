//! Single-file primitives: no symlink following, no blocking on special files, owner-only
//! creation and bounded reads

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::error::StorageError;
use crate::recovery::Orphan;
use crate::storage::MAX_FILE_LEN;

/// Opens an existing regular file of at most [`MAX_FILE_LEN`] bytes read-only and returns it
/// with its length, or `None` when nothing exists at `path`
///
/// `O_NOFOLLOW` refuses a symlink in place of the file, so a planted link can never pull another
/// file's contents into memory or into the backup. `O_NONBLOCK` keeps a planted FIFO from
/// blocking the open; the type check then rejects it. `wrap` maps I/O errors for the caller
pub(crate) fn open_regular(
    path: &Path,
    wrap: impl Fn(io::Error) -> StorageError,
) -> Result<Option<(File, u64)>, StorageError> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(StorageError::NotRegularFile)
        }
        Err(err) => return Err(wrap(err)),
    };
    let metadata = file.metadata().map_err(wrap)?;
    if !metadata.is_file() {
        return Err(StorageError::NotRegularFile);
    }
    if metadata.len() > MAX_FILE_LEN {
        return Err(StorageError::TooLarge);
    }
    Ok(Some((file, metadata.len())))
}

/// Reads a whole vault file, allocating no more than its checked length
pub(crate) fn read(path: &Path) -> Result<Option<Vec<u8>>, StorageError> {
    let Some((file, len)) = open_regular(path, StorageError::Read)? else {
        return Ok(None);
    };
    let mut bytes = Vec::with_capacity(usize::try_from(len).map_err(|_| StorageError::TooLarge)?);
    // `take` keeps the bound even if the file grows after the length check
    file.take(MAX_FILE_LEN + 1)
        .read_to_end(&mut bytes)
        .map_err(StorageError::Read)?;
    if !fits(bytes.len()) {
        return Err(StorageError::TooLarge);
    }
    Ok(Some(bytes))
}

/// Whether `len` bytes stay within [`MAX_FILE_LEN`]
pub(crate) fn fits(len: usize) -> bool {
    u64::try_from(len).is_ok_and(|len| len <= MAX_FILE_LEN)
}

/// Creates a new file with mode `0600`, refusing any existing entry at `path`
///
/// `O_EXCL` already refuses every existing entry, dangling symlinks included; `O_NOFOLLOW`
/// states it explicitly. The umask can only narrow the mode
pub(crate) fn create_private(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Unlinks a leftover temp file; a symlink is unlinked itself, never followed
pub(crate) fn discard(path: &Path) -> Orphan {
    match fs::remove_file(path) {
        Ok(()) => Orphan::Removed,
        Err(err) if err.kind() == io::ErrorKind::NotFound => Orphan::Absent,
        Err(_) => Orphan::Ignored,
    }
}

/// Unlinks a temp file this save created when a later step fails; disarmed once the file has
/// been renamed into place
pub(crate) struct TempGuard<'a> {
    path: &'a Path,
    armed: bool,
}

impl<'a> TempGuard<'a> {
    pub(crate) fn new(path: &'a Path) -> Self {
        Self { path, armed: true }
    }

    pub(crate) fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for TempGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            // Best effort: a leftover is discarded by the next save or open
            let _ = fs::remove_file(self.path);
        }
    }
}
