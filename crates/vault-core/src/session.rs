//! A vault session: the key, the decrypted records and the inactivity watchdog, held only
//! while unlocked (ADR-0001, PRD §6.1)
//!
//! Every public call first enforces the 300-second inactivity limit, so input that arrives
//! after the limit, for example on resume from suspend, locks the vault instead of reviving
//! it (`INV-05`, Threat Model Scenario 7). Only explicit user activity resets the countdown;
//! status and countdown polls never do (`FR-LOCK-002`)

use std::fmt;
use std::time::Duration;

use vault_crypto::{derive_key, KdfParams, Keyfile, MasterKey, Salt, SecretBytes};
use vault_format::{seal, Envelope, VaultContainer, VaultHeader};
use vault_ipc::{CatalogEntry, MemoryState, RecordContent, Request, SecretField, StatusReport};
use vault_platform::{BootClock, Clock, ElapsedTimer, MemInfoSource, ProcMemInfo};
use vault_storage::{StorageError, VaultStorage};
use zeroize::Zeroizing;

use crate::change::{self, Change};
use crate::convert;
use crate::error::CoreError;
use crate::preflight::{self, unlock_requirement};
use crate::state::{Event, Machine, SessionState, StateWatch};

/// Inactivity after which an unlocked vault locks itself (`FR-LOCK-001`, `ACC-LOCK-01`)
pub const IDLE_LIMIT: Duration = Duration::from_secs(300);

/// Revision written by `create_vault`; every commit writes the previous revision plus one
pub const FIRST_REVISION: u64 = 1;

/// One vault directory and, while unlocked, its key and records
///
/// `C` is the watchdog clock, `CLOCK_BOOTTIME` in production; `M` is the meminfo source for
/// the RAM pre-flight, `/proc/meminfo` in production. Dropping the session locks it
pub struct Session<C: Clock + Clone = BootClock, M: MemInfoSource = ProcMemInfo> {
    storage: VaultStorage,
    clock: C,
    meminfo: M,
    create_params: KdfParams,
    vault: vault_storage::VaultState,
    machine: Machine,
    open: Option<OpenVault<C>>,
}

/// Everything that exists only while unlocked. Dropping it wipes the pinned key, every
/// decrypted record and any staged change (`SEC-MEM-003`)
struct OpenVault<C: Clock> {
    key: MasterKey,
    kdf_params: KdfParams,
    salt: Salt,
    revision: u64,
    container: VaultContainer,
    timer: ElapsedTimer<C>,
    staged: Option<Change>,
}

impl<C: Clock + Clone, M: MemInfoSource> Session<C, M> {
    /// A locked session over an opened, locked vault directory
    ///
    /// `create_params` are the Argon2id costs for a new vault, calibrated by the caller
    /// (`PERF-KDF-001`); an existing vault keeps the costs in its header
    pub fn new(storage: VaultStorage, clock: C, meminfo: M, create_params: KdfParams) -> Self {
        let vault = storage.recovery().vault;
        Self {
            storage,
            clock,
            meminfo,
            create_params,
            vault,
            machine: Machine::new(),
            open: None,
        }
    }

    pub fn state(&self) -> SessionState {
        self.machine.state()
    }

    /// A read-only handle that also sees the transient states while a call runs
    pub fn watch(&self) -> StateWatch {
        self.machine.watch()
    }

    /// Revision of the vault as last opened or committed; `None` while locked
    pub fn revision(&self) -> Option<u64> {
        self.open.as_ref().map(|open| open.revision)
    }

    /// What the locked screen shows: whether a vault exists or is open, and whether an unlock
    /// would now pass the RAM pre-flight (`REL-SAFE-001`)
    ///
    /// The memory check uses the stored header's costs, or the create costs when there is no
    /// readable vault. A poll: never resets the inactivity countdown
    pub fn status(&mut self) -> StatusReport {
        self.check_idle();
        let vault = match (self.open.is_some(), self.vault) {
            (true, _) => vault_ipc::VaultState::Unlocked,
            (false, vault_storage::VaultState::Absent) => vault_ipc::VaultState::Missing,
            (false, _) => vault_ipc::VaultState::Locked,
        };
        let memory = match preflight::check(&self.meminfo, self.next_unlock_requirement()) {
            Ok(()) => MemoryState::Sufficient,
            Err(CoreError::InsufficientMemory) => MemoryState::Insufficient,
            Err(_) => MemoryState::Unverifiable,
        };
        StatusReport { vault, memory }
    }

    /// Unlocks the existing vault (`Locked` → `Authenticating` → `ReadOnly`)
    ///
    /// Probes the clock, loads and parses the file, checks available memory, derives the key
    /// and authenticates and decodes the records. Every credential and file failure is the
    /// same [`CoreError::AuthenticationFailed`]; only a memory shortfall, an unreadable meminfo
    /// or an unreadable clock is reported apart, and all three stop before key derivation.
    /// When only `vault.enc.bak` exists it is unlocked and restored to `vault.enc` byte for
    /// byte; a failed restore is a save error. On any failure the session is `Locked` and
    /// everything derived is wiped
    pub fn unlock(
        &mut self,
        passphrase: &SecretBytes,
        keyfile: Option<&Keyfile>,
    ) -> Result<(), CoreError> {
        self.machine.check(Event::Authenticate)?;
        let from_backup = match self.vault {
            vault_storage::VaultState::Absent => return Err(CoreError::NoVault),
            vault_storage::VaultState::Present => false,
            vault_storage::VaultState::BackupOnly => true,
        };
        self.authenticate(|session| session.open_existing(passphrase, keyfile, from_backup))
    }

    /// Creates an empty vault at revision [`FIRST_REVISION`] and leaves it unlocked
    ///
    /// Refused when the directory already holds a vault or only its backup, so a backup is
    /// never overwritten by a new vault. On failure the session is `Locked`
    pub fn create_vault(
        &mut self,
        passphrase: &SecretBytes,
        keyfile: Option<&Keyfile>,
    ) -> Result<(), CoreError> {
        self.machine.check(Event::Authenticate)?;
        if self.vault != vault_storage::VaultState::Absent {
            return Err(CoreError::VaultExists);
        }
        self.authenticate(|session| session.create_new(passphrase, keyfile))
    }

    /// Locks at once and wipes the key, every record and any staged change. Always succeeds
    /// and does nothing when already locked (`FR-LOCK-003`, `FR-LOCK-004`)
    pub fn lock(&mut self) {
        self.open = None;
        let locked = self.machine.apply(Event::Lock);
        debug_assert!(locked.is_ok(), "Lock is allowed from every state");
    }

    /// Locks if the inactivity limit has been reached; returns whether this call locked
    ///
    /// A clock that cannot be read counts as the limit reached (ADR-0001)
    pub fn check_idle(&mut self) -> bool {
        let expired = self
            .open
            .as_ref()
            .is_some_and(|open| open.timer.has_elapsed(IDLE_LIMIT));
        if expired {
            self.lock();
        }
        expired
    }

    /// Resets the countdown to the full limit on explicit user input (`FR-LOCK-002`), unless
    /// the limit was already reached, in which case the vault locks
    pub fn record_activity(&mut self) {
        if !self.check_idle() {
            if let Some(open) = self.open.as_mut() {
                open.timer.restart();
            }
        }
    }

    /// Enforces the limit for an incoming request, and resets the countdown only when the
    /// request is user activity: the status and countdown polls never reset it
    pub fn observe(&mut self, request: &Request) {
        if request.is_user_activity() {
            self.record_activity();
        } else {
            self.check_idle();
        }
    }

    /// Time left before the inactivity lock, for the live countdown (`FR-UI-007`). A poll:
    /// never resets the countdown
    pub fn idle_remaining(&mut self) -> Result<Duration, CoreError> {
        let remaining = self.open_mut()?.timer.remaining(IDLE_LIMIT);
        if remaining.is_zero() {
            self.lock();
            return Err(CoreError::VaultLocked);
        }
        Ok(remaining)
    }

    /// Masked summaries of every record, ids ascending (`FR-UI-002`)
    pub fn catalog(&mut self) -> Result<Vec<CatalogEntry>, CoreError> {
        let records = &self.open_mut()?.container.records;
        let mut entries = Vec::with_capacity(records.len());
        entries.extend(records.iter().map(convert::catalog_entry));
        Ok(entries)
    }

    /// One masked field's value, for display or the clipboard; nothing else is revealed
    /// (`FR-UI-003`, `FR-CLIP-001`)
    pub fn reveal(&mut self, id: u64, field: SecretField) -> Result<Zeroizing<String>, CoreError> {
        let container = &self.open_mut()?.container;
        let record = find(container, id)?;
        convert::field_value(&record.payload, field)
            .cloned()
            .ok_or(CoreError::NotFound)
    }

    /// A copy of one record's title and payload, to fill the edit form
    pub fn record(&mut self, id: u64) -> Result<RecordContent, CoreError> {
        let container = &self.open_mut()?.container;
        find(container, id).map(convert::record_content)
    }

    /// Stages a new record (`ReadOnly` → `Editing`); its id is assigned on commit
    pub fn stage_create(&mut self, mut content: RecordContent) -> Result<(), CoreError> {
        self.stage(|container| Change::create(container, &mut content))
    }

    /// Stages a replacement of record `id`'s title and payload (`ReadOnly` → `Editing`)
    pub fn stage_update(&mut self, id: u64, mut content: RecordContent) -> Result<(), CoreError> {
        self.stage(|container| Change::update(container, id, &mut content))
    }

    /// Stages deletion of record `id` (`ReadOnly` → `Editing`); the UI has already had the
    /// user confirm it twice (`FR-UI-006`)
    pub fn stage_delete(&mut self, id: u64) -> Result<(), CoreError> {
        self.stage(|container| Change::delete(container, id))
    }

    /// Discards and wipes the staged change without touching storage (`Editing` → `ReadOnly`)
    pub fn cancel(&mut self) -> Result<(), CoreError> {
        self.check_idle();
        let Some(open) = self.open.as_mut() else {
            return Err(CoreError::VaultLocked);
        };
        self.machine.apply(Event::Cancel)?;
        open.staged = None;
        Ok(())
    }

    /// Commits the staged change under the next revision (`Editing` → `Committing` →
    /// `ReadOnly`) and returns the affected record id
    ///
    /// On failure the session returns to `ReadOnly` with memory matching `vault.enc`: rolled
    /// back after a seal or save failure, kept after [`CoreError::Unsynced`], because the file
    /// already holds the change and its revision must never be written twice
    pub fn commit(&mut self) -> Result<u64, CoreError> {
        self.check_idle();
        let Some(open) = self.open.as_mut() else {
            return Err(CoreError::VaultLocked);
        };
        self.machine.apply(Event::Commit)?;
        let result = match open.staged.take() {
            Some(change) => open.commit(change, &mut self.storage),
            None => Err(CoreError::InvalidTransition {
                from: SessionState::Committing,
                event: Event::Commit,
            }),
        };
        self.advance(if result.is_ok() {
            Event::CommitSucceeded
        } else {
            Event::CommitFailed
        });
        result
    }

    /// Stages and commits a new record; returns its id
    pub fn create_record(&mut self, content: RecordContent) -> Result<u64, CoreError> {
        self.stage_create(content)?;
        self.commit()
    }

    /// Stages and commits a replacement of record `id`
    pub fn update_record(&mut self, id: u64, content: RecordContent) -> Result<(), CoreError> {
        self.stage_update(id, content)?;
        self.commit().map(drop)
    }

    /// Stages and commits deletion of record `id`
    pub fn delete_record(&mut self, id: u64) -> Result<(), CoreError> {
        self.stage_delete(id)?;
        self.commit().map(drop)
    }

    /// Runs `open` in `Authenticating` and settles in `ReadOnly` or `Locked`
    fn authenticate(
        &mut self,
        open: impl FnOnce(&mut Self) -> Result<OpenVault<C>, CoreError>,
    ) -> Result<(), CoreError> {
        self.machine.apply(Event::Authenticate)?;
        match open(self) {
            Ok(vault) => {
                self.open = Some(vault);
                self.advance(Event::AuthSucceeded);
                Ok(())
            }
            Err(err) => {
                self.advance(Event::AuthFailed);
                Err(err)
            }
        }
    }

    fn open_existing(
        &mut self,
        passphrase: &SecretBytes,
        keyfile: Option<&Keyfile>,
        from_backup: bool,
    ) -> Result<OpenVault<C>, CoreError> {
        self.clock.now().map_err(|_| CoreError::ClockUnavailable)?;
        let loaded = if from_backup {
            self.storage.load_backup()
        } else {
            self.storage.load()
        };
        let file = loaded
            .ok()
            .flatten()
            .ok_or(CoreError::AuthenticationFailed)?;
        let envelope = Envelope::parse(&file).map_err(|_| CoreError::AuthenticationFailed)?;
        let header = envelope.header();
        preflight::check(
            &self.meminfo,
            unlock_requirement(header.kdf_params(), header.ciphertext_len()),
        )?;
        let key = derive_key(passphrase, keyfile, header.salt(), header.kdf_params())
            .map_err(|_| CoreError::AuthenticationFailed)?;
        let container = envelope
            .open(&key)
            .map_err(|_| CoreError::AuthenticationFailed)?;
        let (kdf_params, salt, revision) = (
            *header.kdf_params(),
            header.salt().clone(),
            header.revision(),
        );
        if from_backup {
            self.save(&file)?;
        }
        self.arm(key, kdf_params, salt, revision, container)
    }

    fn create_new(
        &mut self,
        passphrase: &SecretBytes,
        keyfile: Option<&Keyfile>,
    ) -> Result<OpenVault<C>, CoreError> {
        self.clock.now().map_err(|_| CoreError::ClockUnavailable)?;
        let kdf_params = self.create_params;
        preflight::check(&self.meminfo, unlock_requirement(&kdf_params, 0))?;
        let salt = Salt::generate().map_err(CoreError::Crypto)?;
        let key = derive_key(passphrase, keyfile, &salt, &kdf_params).map_err(CoreError::Crypto)?;
        let container = VaultContainer::new();
        let file =
            seal(&key, &kdf_params, &salt, FIRST_REVISION, &container).map_err(CoreError::Seal)?;
        self.save(&file)?;
        self.arm(key, kdf_params, salt, FIRST_REVISION, container)
    }

    /// Writes a whole vault file during unlock or create, tracking whether `vault.enc` exists
    fn save(&mut self, file: &[u8]) -> Result<(), CoreError> {
        let saved = self.storage.save(file);
        if matches!(saved, Ok(()) | Err(StorageError::Unsynced(_))) {
            self.vault = vault_storage::VaultState::Present;
        }
        saved.map_err(storage_error)
    }

    /// Starts the watchdog; the vault opens only if `CLOCK_BOOTTIME` reads (ADR-0001)
    fn arm(
        &self,
        key: MasterKey,
        kdf_params: KdfParams,
        salt: Salt,
        revision: u64,
        container: VaultContainer,
    ) -> Result<OpenVault<C>, CoreError> {
        let timer =
            ElapsedTimer::start(self.clock.clone()).map_err(|_| CoreError::ClockUnavailable)?;
        Ok(OpenVault {
            key,
            kdf_params,
            salt,
            revision,
            container,
            timer,
            staged: None,
        })
    }

    fn stage(
        &mut self,
        build: impl FnOnce(&VaultContainer) -> Result<Change, CoreError>,
    ) -> Result<(), CoreError> {
        self.check_idle();
        let Some(open) = self.open.as_mut() else {
            return Err(CoreError::VaultLocked);
        };
        self.machine.check(Event::Stage)?;
        open.staged = Some(build(&open.container)?);
        self.advance(Event::Stage);
        Ok(())
    }

    /// The open vault after enforcing the inactivity limit
    fn open_mut(&mut self) -> Result<&mut OpenVault<C>, CoreError> {
        self.check_idle();
        self.open.as_mut().ok_or(CoreError::VaultLocked)
    }

    /// Applies an internal event the table allows wherever it is used; a rejection would
    /// mean a broken invariant, so the session fails closed and locks
    fn advance(&mut self, event: Event) {
        if self.machine.apply(event).is_err() {
            self.lock();
        }
    }

    /// Costs of the next unlock: from the stored header, or the create costs without one
    fn next_unlock_requirement(&self) -> u64 {
        let loaded = match self.vault {
            vault_storage::VaultState::Present => self.storage.load(),
            vault_storage::VaultState::BackupOnly => self.storage.load_backup(),
            vault_storage::VaultState::Absent => Ok(None),
        };
        match loaded.ok().flatten().map(|file| VaultHeader::parse(&file)) {
            Some(Ok(header)) => unlock_requirement(header.kdf_params(), header.ciphertext_len()),
            _ => unlock_requirement(&self.create_params, 0),
        }
    }
}

impl<C: Clock> OpenVault<C> {
    fn commit(&mut self, change: Change, storage: &mut VaultStorage) -> Result<u64, CoreError> {
        let revision = self.revision.checked_add(1).ok_or(CoreError::Exhausted)?;
        let (id, undo) = change.apply(&mut self.container, change::unix_now())?;
        let saved = match seal(
            &self.key,
            &self.kdf_params,
            &self.salt,
            revision,
            &self.container,
        ) {
            Ok(file) => storage.save(&file).map_err(storage_error),
            Err(err) => Err(CoreError::Seal(err)),
        };
        match saved {
            // Dropping `undo` wipes whatever the change replaced or removed
            Ok(()) => {
                self.revision = revision;
                Ok(id)
            }
            Err(err @ CoreError::Unsynced(_)) => {
                self.revision = revision;
                Err(err)
            }
            Err(err) => {
                undo.revert(&mut self.container);
                Err(err)
            }
        }
    }
}

impl<C: Clock + Clone, M: MemInfoSource> Drop for Session<C, M> {
    fn drop(&mut self) {
        self.lock();
    }
}

impl<C: Clock + Clone, M: MemInfoSource> fmt::Debug for Session<C, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("state", &self.state())
            .field("revision", &self.revision())
            .finish_non_exhaustive()
    }
}

fn find(container: &VaultContainer, id: u64) -> Result<&vault_format::Record, CoreError> {
    container
        .records
        .binary_search_by_key(&id, |record| record.id)
        .map(|index| &container.records[index])
        .map_err(|_| CoreError::NotFound)
}

fn storage_error(err: StorageError) -> CoreError {
    match err {
        StorageError::Unsynced(err) => CoreError::Unsynced(err),
        other => CoreError::Storage(other),
    }
}
