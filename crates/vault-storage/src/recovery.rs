//! Startup recovery (ADR-0006, `REL-SAVE-002`): discards temp files left by an interrupted save
//! and reports which vault files exist, never touching `vault.enc` or `vault.enc.bak`

use std::fs;
use std::io;
use std::path::Path;

use crate::error::StorageError;
use crate::file;
use crate::storage::{BACKUP_FILE, BACKUP_TEMP_FILE, TEMP_FILE, VAULT_FILE};

/// What startup recovery found, taken once when the lock was acquired
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recovery {
    /// Which vault files existed after the leftovers were discarded
    pub vault: VaultState,

    /// `.vault.tmp` left by a save interrupted before its swap
    pub temp: Orphan,

    /// `.vault.bak.tmp` left by a save interrupted while refreshing the backup
    pub backup_temp: Orphan,
}

/// Which vault files exist
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultState {
    /// Neither `vault.enc` nor `vault.enc.bak`: a new vault
    Absent,

    /// `vault.enc` exists
    Present,

    /// Only `vault.enc.bak` exists. No save leaves this state, so `vault.enc` was removed or
    /// lost outside pvault. The backup is not restored automatically because storage cannot
    /// authenticate it: the caller reads it with
    /// [`load_backup`](crate::VaultStorage::load_backup) and, once it authenticates, restores
    /// it with [`save`](crate::VaultStorage::save), which leaves the backup itself untouched.
    /// Any later save replaces the backup, so the caller must settle this state first
    BackupOnly,
}

/// What happened to one leftover temp file
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Orphan {
    /// Nothing was left over
    Absent,

    /// Removed: the interrupted save is discarded
    Removed,

    /// Could not be removed, for example because a directory sits at its name. Opening goes
    /// ahead anyway (`REL-SAVE-002`), but saves fail until it is gone
    Ignored,
}

/// Runs startup recovery; the caller must hold the directory lock, or this could delete the temp
/// file of a save still running in another handle
pub(crate) fn recover(dir: &Path) -> Result<Recovery, StorageError> {
    let temp = file::discard(&dir.join(TEMP_FILE));
    let backup_temp = file::discard(&dir.join(BACKUP_TEMP_FILE));
    let vault = match (
        exists(&dir.join(VAULT_FILE))?,
        exists(&dir.join(BACKUP_FILE))?,
    ) {
        (true, _) => VaultState::Present,
        (false, true) => VaultState::BackupOnly,
        (false, false) => VaultState::Absent,
    };
    Ok(Recovery {
        vault,
        temp,
        backup_temp,
    })
}

/// Whether any entry exists at `path`, without following a symlink
fn exists(path: &Path) -> Result<bool, StorageError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(StorageError::Read(err)),
    }
}
