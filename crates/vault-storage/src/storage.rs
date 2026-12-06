//! Locked vault directory handle: startup recovery, bounded loads and the ADR-0006 atomic
//! write-replace cycle

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::error::{SaveStep, StorageError};
use crate::fault::{self, FaultPoint};
use crate::file::{self, TempGuard};
use crate::lock::DirLock;
use crate::recovery::{self, Recovery};

/// Live encrypted vault file
pub const VAULT_FILE: &str = "vault.enc";

/// Previous `vault.enc`, refreshed by every save that replaces one
pub const BACKUP_FILE: &str = "vault.enc.bak";

/// New vault bytes until they are renamed over `vault.enc`
pub const TEMP_FILE: &str = ".vault.tmp";

/// Backup copy until it is renamed over `vault.enc.bak`
pub const BACKUP_TEMP_FILE: &str = ".vault.bak.tmp";

/// Largest file loaded or saved: a full ADR-0004 envelope with a 73-byte header, 64 MiB of
/// ciphertext and a 16-byte tag. Anything larger is refused before it is read or written
pub const MAX_FILE_LEN: u64 = 73 + 64 * 1024 * 1024 + 16;

/// Exclusive handle on one vault directory
///
/// The directory `flock` is held from [`open`](Self::open) until drop, so at most one handle,
/// in any process, reads or writes the vault at a time
#[derive(Debug)]
pub struct VaultStorage {
    dir: PathBuf,
    lock: DirLock,
    recovery: Recovery,
}

impl VaultStorage {
    /// Locks `dir` without blocking, then discards temp files left by an interrupted save
    ///
    /// Fails with [`StorageError::Locked`] while another handle holds the lock, before touching
    /// any file. Leftovers that cannot be removed are reported, never fatal (`REL-SAVE-002`)
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, StorageError> {
        let dir = dir.as_ref().to_path_buf();
        let lock = DirLock::acquire(&dir)?;
        let recovery = recovery::recover(&dir)?;
        Ok(Self {
            dir,
            lock,
            recovery,
        })
    }

    /// The vault directory
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// What startup recovery found when this handle was opened
    pub fn recovery(&self) -> Recovery {
        self.recovery
    }

    /// Reads `vault.enc`, or `None` when there is none yet
    ///
    /// The bytes are untrusted until the caller authenticates them. A symlink or other
    /// non-regular file is refused without being followed or read, and a file over
    /// [`MAX_FILE_LEN`] is refused before anything is allocated
    pub fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
        file::read(&self.dir.join(VAULT_FILE))
    }

    /// Reads `vault.enc.bak` under the same rules as [`load`](Self::load)
    pub fn load_backup(&self) -> Result<Option<Vec<u8>>, StorageError> {
        file::read(&self.dir.join(BACKUP_FILE))
    }

    /// Atomically replaces `vault.enc` with `sealed`, which must already be an encrypted
    /// envelope: it is written byte for byte and never inspected (`INV-01`)
    ///
    /// The ADR-0006 cycle:
    /// 1. write `.vault.tmp`: a new file, mode `0600`, never through a symlink
    /// 2. `fsync` it
    /// 3. if `vault.enc` exists: copy it to `.vault.bak.tmp`, `fsync` that, rename it over
    ///    `vault.enc.bak` and `fsync` the directory, so the backup is durable before the swap.
    ///    On the first save an existing `vault.enc.bak` is left as it is
    /// 4. rename `.vault.tmp` over `vault.enc`
    /// 5. `fsync` the directory
    ///
    /// `vault.enc` is always either the previous or the new file in full (`INV-06`). Any
    /// failure up to step 4 is a [`StorageError::Save`] that leaves it unchanged; a failure
    /// in step 5 is [`StorageError::Unsynced`]
    pub fn save(&mut self, sealed: &[u8]) -> Result<(), StorageError> {
        if !file::fits(sealed.len()) {
            return Err(StorageError::TooLarge);
        }
        let temp = self.dir.join(TEMP_FILE);
        // The lock excludes every other writer, so anything here is an orphan
        file::discard(&temp);
        let temp_guard = write_temp(&temp, sealed)?;
        self.backup()?;
        fault::hit(FaultPoint::BeforeSwap)
            .and_then(|()| fs::rename(&temp, self.dir.join(VAULT_FILE)))
            .map_err(|err| StorageError::at(SaveStep::Swap, err))?;
        temp_guard.disarm();
        fault::hit(FaultPoint::BeforeDirSync)
            .and_then(|()| self.lock.sync())
            .map_err(StorageError::Unsynced)
    }

    /// Step 3: a durable copy of the current `vault.enc` replaces `vault.enc.bak` atomically,
    /// so a crash never leaves a torn backup (TB-07)
    fn backup(&self) -> Result<(), StorageError> {
        let wrap = |err| StorageError::at(SaveStep::Backup, err);
        let Some((mut current, _)) = file::open_regular(&self.dir.join(VAULT_FILE), wrap)? else {
            return Ok(());
        };
        let backup_temp = self.dir.join(BACKUP_TEMP_FILE);
        file::discard(&backup_temp);
        fault::hit(FaultPoint::BeforeBackup).map_err(wrap)?;
        let mut copy = file::create_private(&backup_temp).map_err(wrap)?;
        let backup_guard = TempGuard::new(&backup_temp);
        io::copy(&mut current, &mut copy)
            .and_then(|_| copy.sync_all())
            .map_err(wrap)?;

        let wrap = |err| StorageError::at(SaveStep::ReplaceBackup, err);
        fault::hit(FaultPoint::BeforeBackupReplace)
            .and_then(|()| fs::rename(&backup_temp, self.dir.join(BACKUP_FILE)))
            .map_err(wrap)?;
        backup_guard.disarm();
        fault::hit(FaultPoint::BeforeBackupSync)
            .and_then(|()| self.lock.sync())
            .map_err(wrap)
    }
}

/// Steps 1-2: the new bytes, durable in `.vault.tmp`, which the returned guard removes unless
/// the save gets as far as renaming it
fn write_temp<'a>(temp: &'a Path, sealed: &[u8]) -> Result<TempGuard<'a>, StorageError> {
    let mut out =
        file::create_private(temp).map_err(|err| StorageError::at(SaveStep::WriteTemp, err))?;
    let guard = TempGuard::new(temp);
    // Two writes, so a fault can land while the file on disk is torn
    let (first, second) = sealed.split_at(sealed.len() / 2);
    out.write_all(first)
        .and_then(|()| fault::hit(FaultPoint::TempHalfWritten))
        .and_then(|()| out.write_all(second))
        .map_err(|err| StorageError::at(SaveStep::WriteTemp, err))?;
    fault::hit(FaultPoint::BeforeTempSync)
        .and_then(|()| out.sync_all())
        .map_err(|err| StorageError::at(SaveStep::SyncTemp, err))?;
    Ok(guard)
}
