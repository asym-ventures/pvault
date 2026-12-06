//! AC-1: `save` runs the ADR-0006 rev 0.2.0 cycle in order (`.vault.tmp` -> fsync ->
//! `vault.enc.bak` snapshot -> rename -> directory fsync), writes only owner-only `0600` files
//! holding the caller's bytes, and never follows a symlink (`REL-SAVE-001`, `INV-01`, `INV-06`)

mod common;

use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::symlink;
use std::rc::Rc;

use common::{entries, expected_at, file, mode, sealed, seeded, snapshot, Hook, TempDir};
use vault_storage::fault::FaultPoint;
use vault_storage::{
    StorageError, VaultStorage, BACKUP_FILE, BACKUP_TEMP_FILE, MAX_FILE_LEN, TEMP_FILE, VAULT_FILE,
};

/// Runs `save(bytes)` and returns every fault point it passed, in order
fn points_passed(storage: &mut VaultStorage, bytes: &[u8]) -> Vec<FaultPoint> {
    let seen = Rc::new(RefCell::new(Vec::new()));
    let _hook = Hook::set({
        let seen = Rc::clone(&seen);
        move |point| {
            seen.borrow_mut().push(point);
            Ok(())
        }
    });
    storage.save(bytes).unwrap();
    seen.take()
}

#[test]
fn first_save_creates_an_owner_only_vault_and_no_backup() {
    let dir = TempDir::create();
    let mut storage = VaultStorage::open(dir.path()).unwrap();
    storage.save(&sealed(1)).unwrap();

    assert_eq!(entries(dir.path()), [VAULT_FILE]);
    assert_eq!(file(dir.path(), VAULT_FILE), Some(sealed(1)));
    assert_eq!(mode(dir.path(), VAULT_FILE), 0o600);
    assert_eq!(storage.load().unwrap(), Some(sealed(1)));
    assert_eq!(storage.load_backup().unwrap(), None);
}

#[test]
fn each_save_snapshots_the_previous_vault_to_the_backup() {
    let dir = TempDir::create();
    let mut storage = VaultStorage::open(dir.path()).unwrap();
    for version in 1..=4 {
        storage.save(&sealed(version)).unwrap();
        assert_eq!(storage.load().unwrap(), Some(sealed(version)));
    }

    // ACC-TEMP-01: only the vault and its backup remain, each a whole caller payload
    assert_eq!(entries(dir.path()), [VAULT_FILE, BACKUP_FILE]);
    assert_eq!(file(dir.path(), BACKUP_FILE), Some(sealed(3)));
    assert_eq!(storage.load_backup().unwrap(), Some(sealed(3)));
    assert_eq!(mode(dir.path(), BACKUP_FILE), 0o600);
}

#[test]
fn save_runs_the_adr_0006_steps_in_order_with_vault_enc_always_whole() {
    let dir = TempDir::create();
    seeded(&dir);
    let mut storage = VaultStorage::open(dir.path()).unwrap();

    // At every point the files on disk are exactly as specified: `.vault.tmp` is 0600 and holds
    // only caller bytes, the backup is durable before the swap, and `vault.enc` is the whole old
    // file until the rename and the whole new file after it
    let seen = Rc::new(RefCell::new(Vec::new()));
    let _hook = Hook::set({
        let seen = Rc::clone(&seen);
        let path = dir.path().to_path_buf();
        move |point| {
            assert_eq!(snapshot(&path), expected_at(point), "at {point:?}");
            seen.borrow_mut().push(point);
            Ok(())
        }
    });
    storage.save(&sealed(3)).unwrap();

    assert_eq!(seen.take(), FaultPoint::ALL);
    assert_eq!(entries(dir.path()), [VAULT_FILE, BACKUP_FILE]);
    assert_eq!(file(dir.path(), VAULT_FILE), Some(sealed(3)));
    assert_eq!(file(dir.path(), BACKUP_FILE), Some(sealed(2)));
}

#[test]
fn first_save_skips_the_backup_steps() {
    let dir = TempDir::create();
    let mut storage = VaultStorage::open(dir.path()).unwrap();
    assert_eq!(
        points_passed(&mut storage, &sealed(1)),
        [
            FaultPoint::TempHalfWritten,
            FaultPoint::BeforeTempSync,
            FaultPoint::BeforeSwap,
            FaultPoint::BeforeDirSync,
        ]
    );
    assert_eq!(points_passed(&mut storage, &sealed(2)), FaultPoint::ALL);
}

#[test]
fn empty_payload_round_trips() {
    let dir = TempDir::create();
    let mut storage = VaultStorage::open(dir.path()).unwrap();
    storage.save(&[]).unwrap();
    assert_eq!(storage.load().unwrap(), Some(Vec::new()));
}

#[test]
fn planted_temp_symlinks_are_replaced_never_followed() {
    let dir = TempDir::create();
    let outside = TempDir::create();
    seeded(&dir);
    fs::write(outside.join("existing"), b"untouched").unwrap();
    let mut storage = VaultStorage::open(dir.path()).unwrap();

    // Planted after open, so only the save itself can deal with them
    symlink(outside.join("existing"), dir.join(TEMP_FILE)).unwrap();
    symlink(outside.join("dangling"), dir.join(BACKUP_TEMP_FILE)).unwrap();
    storage.save(&sealed(3)).unwrap();

    assert_eq!(entries(outside.path()), ["existing"]);
    assert_eq!(
        file(outside.path(), "existing"),
        Some(b"untouched".to_vec())
    );
    assert_eq!(entries(dir.path()), [VAULT_FILE, BACKUP_FILE]);
    assert_eq!(file(dir.path(), VAULT_FILE), Some(sealed(3)));
    assert_eq!(file(dir.path(), BACKUP_FILE), Some(sealed(2)));
}

#[test]
fn symlinked_vault_is_never_copied_into_the_backup() {
    // A link planted on the medium must not pull a host file onto it as `vault.enc.bak`
    let dir = TempDir::create();
    let host = TempDir::create();
    fs::write(host.join("id_ed25519"), b"host plaintext secret").unwrap();
    symlink(host.join("id_ed25519"), dir.join(VAULT_FILE)).unwrap();
    let mut storage = VaultStorage::open(dir.path()).unwrap();

    assert!(matches!(
        storage.save(&sealed(1)),
        Err(StorageError::NotRegularFile)
    ));
    assert_eq!(entries(dir.path()), [VAULT_FILE]);
    assert!(fs::symlink_metadata(dir.join(VAULT_FILE))
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        file(host.path(), "id_ed25519"),
        Some(b"host plaintext secret".to_vec())
    );
}

#[test]
fn oversized_payload_is_refused_before_touching_disk() {
    let dir = TempDir::create();
    let mut storage = VaultStorage::open(dir.path()).unwrap();
    let oversized = vec![0u8; usize::try_from(MAX_FILE_LEN).unwrap() + 1];

    assert!(matches!(
        storage.save(&oversized),
        Err(StorageError::TooLarge)
    ));
    assert!(entries(dir.path()).is_empty());
}
