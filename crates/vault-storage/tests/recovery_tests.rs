//! AC-2: startup recovery, run only under the lock, discards temp files left by an interrupted
//! save without touching `vault.enc` or `vault.enc.bak`, never lets a leftover block opening
//! (`REL-SAVE-002`), and reports a backup-only directory. Loads refuse symlinks, special files
//! and oversized files without following, blocking on or reading them

mod common;

use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;

use common::{entries, file, sealed, seeded, TempDir};
use vault_storage::{
    Orphan, Recovery, SaveStep, StorageError, VaultState, VaultStorage, BACKUP_FILE,
    BACKUP_TEMP_FILE, MAX_FILE_LEN, TEMP_FILE, VAULT_FILE,
};

#[test]
fn fresh_directory_opens_as_a_new_vault() {
    let dir = TempDir::create();
    let storage = VaultStorage::open(dir.path()).unwrap();

    assert_eq!(
        storage.recovery(),
        Recovery {
            vault: VaultState::Absent,
            temp: Orphan::Absent,
            backup_temp: Orphan::Absent,
        }
    );
    assert_eq!(storage.load().unwrap(), None);
    assert_eq!(storage.load_backup().unwrap(), None);
    assert_eq!(storage.dir(), dir.path());
}

#[test]
fn orphaned_temp_files_are_removed_without_touching_the_vault() {
    let dir = TempDir::create();
    seeded(&dir);
    // A torn `.vault.tmp` and a stale backup copy, as a crash mid-save leaves them
    fs::write(dir.join(TEMP_FILE), &sealed(3)[..700]).unwrap();
    fs::write(dir.join(BACKUP_TEMP_FILE), sealed(2)).unwrap();

    let storage = VaultStorage::open(dir.path()).unwrap();
    assert_eq!(
        storage.recovery(),
        Recovery {
            vault: VaultState::Present,
            temp: Orphan::Removed,
            backup_temp: Orphan::Removed,
        }
    );
    assert_eq!(entries(dir.path()), [VAULT_FILE, BACKUP_FILE]);
    assert_eq!(storage.load().unwrap(), Some(sealed(2)));
    assert_eq!(storage.load_backup().unwrap(), Some(sealed(1)));
}

#[test]
fn orphaned_temp_symlinks_are_unlinked_not_followed() {
    let dir = TempDir::create();
    let outside = TempDir::create();
    seeded(&dir);
    fs::write(outside.join("target"), b"untouched").unwrap();
    symlink(outside.join("target"), dir.join(TEMP_FILE)).unwrap();

    let storage = VaultStorage::open(dir.path()).unwrap();
    assert_eq!(storage.recovery().temp, Orphan::Removed);
    assert_eq!(file(outside.path(), "target"), Some(b"untouched".to_vec()));
    assert_eq!(entries(dir.path()), [VAULT_FILE, BACKUP_FILE]);
}

#[test]
fn unremovable_orphan_is_ignored_and_never_blocks_opening() {
    let dir = TempDir::create();
    seeded(&dir);
    fs::create_dir(dir.join(TEMP_FILE)).unwrap();
    fs::write(dir.join(TEMP_FILE).join("inside"), b"x").unwrap();

    let mut storage = VaultStorage::open(dir.path()).unwrap();
    assert_eq!(storage.recovery().temp, Orphan::Ignored);
    assert_eq!(storage.load().unwrap(), Some(sealed(2)));

    // Saving cannot proceed while it is there, and fails without touching the vault
    match storage.save(&sealed(3)) {
        Err(StorageError::Save {
            step: SaveStep::WriteTemp,
            source,
        }) => assert_eq!(source.kind(), io::ErrorKind::AlreadyExists),
        other => panic!("expected a WriteTemp failure, got {other:?}"),
    }
    assert_eq!(file(dir.path(), VAULT_FILE), Some(sealed(2)));
    assert!(dir.join(TEMP_FILE).join("inside").exists());

    fs::remove_dir_all(dir.join(TEMP_FILE)).unwrap();
    storage.save(&sealed(3)).unwrap();
    assert_eq!(storage.load().unwrap(), Some(sealed(3)));
}

#[test]
fn backup_only_is_reported_and_restorable_by_saving_the_backup() {
    let dir = TempDir::create();
    fs::write(dir.join(BACKUP_FILE), sealed(1)).unwrap();

    let mut storage = VaultStorage::open(dir.path()).unwrap();
    assert_eq!(storage.recovery().vault, VaultState::BackupOnly);
    assert_eq!(storage.load().unwrap(), None);
    let backup = storage.load_backup().unwrap().unwrap();
    assert_eq!(backup, sealed(1));

    // Restoring is an ordinary first save: nothing to snapshot, the backup is left as it is
    storage.save(&backup).unwrap();
    assert_eq!(file(dir.path(), VAULT_FILE), Some(sealed(1)));
    assert_eq!(file(dir.path(), BACKUP_FILE), Some(sealed(1)));

    // The report is a snapshot of startup; a fresh open sees the restored vault
    drop(storage);
    let storage = VaultStorage::open(dir.path()).unwrap();
    assert_eq!(storage.recovery().vault, VaultState::Present);
}

#[test]
fn load_refuses_symlinks_without_following_them() {
    let dir = TempDir::create();
    let host = TempDir::create();
    fs::write(host.join("secret"), b"host plaintext").unwrap();
    symlink(host.join("secret"), dir.join(VAULT_FILE)).unwrap();
    symlink(host.join("secret"), dir.join(BACKUP_FILE)).unwrap();

    let storage = VaultStorage::open(dir.path()).unwrap();
    assert_eq!(storage.recovery().vault, VaultState::Present);
    assert!(matches!(storage.load(), Err(StorageError::NotRegularFile)));
    assert!(matches!(
        storage.load_backup(),
        Err(StorageError::NotRegularFile)
    ));
}

#[test]
fn load_refuses_a_fifo_without_blocking() {
    let dir = TempDir::create();
    let path = CString::new(dir.join(VAULT_FILE).as_os_str().as_bytes()).unwrap();
    // SAFETY: `path` is a valid NUL-terminated string that outlives the call
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);

    let storage = VaultStorage::open(dir.path()).unwrap();
    assert!(matches!(storage.load(), Err(StorageError::NotRegularFile)));
}

#[test]
fn load_refuses_a_directory() {
    let dir = TempDir::create();
    fs::create_dir(dir.join(VAULT_FILE)).unwrap();
    let storage = VaultStorage::open(dir.path()).unwrap();
    assert!(matches!(storage.load(), Err(StorageError::NotRegularFile)));
}

#[test]
fn load_refuses_oversized_files_before_reading() {
    let dir = TempDir::create();
    // Sparse: the length is real, the blocks are not
    File::create(dir.join(VAULT_FILE))
        .unwrap()
        .set_len(MAX_FILE_LEN + 1)
        .unwrap();
    File::create(dir.join(BACKUP_FILE))
        .unwrap()
        .set_len(MAX_FILE_LEN)
        .unwrap();

    let storage = VaultStorage::open(dir.path()).unwrap();
    assert!(matches!(storage.load(), Err(StorageError::TooLarge)));
    // Exactly at the bound is still accepted
    assert_eq!(
        storage.load_backup().unwrap().map(|bytes| bytes.len()),
        Some(usize::try_from(MAX_FILE_LEN).unwrap())
    );
}
