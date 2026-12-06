use std::error::Error;
use std::fmt;
use std::io;

/// Save steps that can fail while `vault.enc` still holds the previous bytes (ADR-0006)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveStep {
    /// Creating `.vault.tmp` or writing the new bytes to it (step 1)
    WriteTemp,

    /// `fsync` of `.vault.tmp` (step 2)
    SyncTemp,

    /// Copying `vault.enc` to `.vault.bak.tmp` and `fsync`ing it (step 3)
    Backup,

    /// Renaming `.vault.bak.tmp` over `vault.enc.bak` and the directory `fsync` that makes the
    /// new backup durable before the swap (step 3)
    ReplaceBackup,

    /// Renaming `.vault.tmp` over `vault.enc` (step 4)
    Swap,
}

impl fmt::Display for SaveStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let step = match self {
            SaveStep::WriteTemp => "writing .vault.tmp",
            SaveStep::SyncTemp => "syncing .vault.tmp",
            SaveStep::Backup => "copying vault.enc to .vault.bak.tmp",
            SaveStep::ReplaceBackup => "replacing vault.enc.bak",
            SaveStep::Swap => "replacing vault.enc",
        };
        f.write_str(step)
    }
}

/// Errors produced while locking, recovering, loading or saving a vault directory
///
/// No variant carries file contents: wrapped `io::Error`s hold OS error codes only, so `Debug`
/// and `Display` output is safe to log (`SEC-AUDIT-001`)
#[derive(Debug)]
pub enum StorageError {
    /// Another handle, in this or another process, holds the vault directory lock
    Locked,

    /// The vault directory is missing, is not a directory or cannot be opened
    OpenDir(io::Error),

    /// `flock` failed for a reason other than another holder
    Lock(io::Error),

    /// `vault.enc` or `vault.enc.bak` is a symlink, directory, FIFO or other non-regular file.
    /// It is neither followed nor read
    NotRegularFile,

    /// A vault file, or the bytes to save, exceed [`MAX_FILE_LEN`](crate::MAX_FILE_LEN)
    TooLarge,

    /// Reading a vault file or the vault directory failed
    Read(io::Error),

    /// A save step failed before the swap: `vault.enc` still holds the previous bytes and the
    /// save's temp files were removed (best effort; leftovers are discarded by the next save
    /// or open). No `fsync` is retried: after a failure the kernel may have dropped the pages
    Save { step: SaveStep, source: io::Error },

    /// `vault.enc` already holds the new bytes, but the directory `fsync` failed, so the rename
    /// may not survive a power loss or unplug
    Unsynced(io::Error),
}

impl StorageError {
    pub(crate) fn at(step: SaveStep, source: io::Error) -> Self {
        StorageError::Save { step, source }
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageError::Locked => write!(
                f,
                "Storage-error: Vault is locked: another pvault instance has it open"
            ),
            StorageError::OpenDir(err) => {
                write!(f, "Storage-error: Cannot open vault directory: {err}")
            }
            StorageError::Lock(err) => {
                write!(f, "Storage-error: Cannot lock vault directory: {err}")
            }
            StorageError::NotRegularFile => {
                write!(f, "Storage-error: Vault file is not a regular file")
            }
            StorageError::TooLarge => write!(f, "Storage-error: Vault file exceeds maximum length"),
            StorageError::Read(err) => write!(f, "Storage-error: Cannot read vault file: {err}"),
            StorageError::Save { step, source } => write!(
                f,
                "Storage-error: Save failed while {step}, previous vault kept: {source}"
            ),
            StorageError::Unsynced(err) => write!(
                f,
                "Storage-error: Vault replaced but not confirmed durable (directory sync failed): {err}"
            ),
        }
    }
}

impl Error for StorageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            StorageError::OpenDir(err)
            | StorageError::Lock(err)
            | StorageError::Read(err)
            | StorageError::Save { source: err, .. }
            | StorageError::Unsynced(err) => Some(err),
            StorageError::Locked | StorageError::NotRegularFile | StorageError::TooLarge => None,
        }
    }
}
