//! AC-2: an exclusive, non-blocking `flock` on the vault directory admits one handle at a time,
//! across handles and processes, fails fast with a clear `Locked` error, and is released on drop
//! and on process death

mod common;

use std::cell::Cell;
use std::fs;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::rc::Rc;

use common::{file, sealed, seeded, Child, Hook, TempDir, HOLD_LOCK};
use vault_storage::fault::FaultPoint;
use vault_storage::{StorageError, VaultStorage, TEMP_FILE};

#[test]
fn child_entry() {
    common::child_entry();
}

fn assert_locked(result: Result<VaultStorage, StorageError>) {
    match result {
        Err(err @ StorageError::Locked) => assert!(err.to_string().contains("locked")),
        other => panic!("expected Locked, got {other:?}"),
    }
}

#[test]
fn second_handle_fails_fast_with_locked() {
    let dir = TempDir::create();
    let mut first = VaultStorage::open(dir.path()).unwrap();
    assert_locked(VaultStorage::open(dir.path()));

    // Saving keeps the lock: the same directory descriptor serves the fsyncs
    first.save(&sealed(1)).unwrap();
    assert_locked(VaultStorage::open(dir.path()));
}

#[test]
fn lock_is_released_on_drop() {
    let dir = TempDir::create();
    let first = VaultStorage::open(dir.path()).unwrap();
    drop(first);
    let second = VaultStorage::open(dir.path()).unwrap();
    drop(second);
    VaultStorage::open(dir.path()).unwrap();
}

#[test]
fn contender_during_a_save_is_locked_out_before_any_recovery() {
    let dir = TempDir::create();
    seeded(&dir);
    let mut storage = VaultStorage::open(dir.path()).unwrap();

    let contended = Rc::new(Cell::new(false));
    let _hook = Hook::set({
        let contended = Rc::clone(&contended);
        let path = dir.path().to_path_buf();
        move |point| {
            if point == FaultPoint::BeforeSwap {
                assert_locked(VaultStorage::open(&path));
                // The losing open ran no recovery: the in-flight temp file is still whole
                assert_eq!(file(&path, TEMP_FILE), Some(sealed(3)));
                contended.set(true);
            }
            Ok(())
        }
    });
    storage.save(&sealed(3)).unwrap();

    assert!(contended.get());
    assert_eq!(storage.load().unwrap(), Some(sealed(3)));
}

#[test]
fn another_process_holding_the_lock_blocks_open_until_it_exits() {
    let dir = TempDir::create();
    let mut holder = Child::spawn(HOLD_LOCK, &dir);
    assert_eq!(holder.parked(), HOLD_LOCK);

    assert_locked(VaultStorage::open(dir.path()));

    assert!(holder.release().success());
    VaultStorage::open(dir.path()).unwrap();
}

#[test]
fn killed_lock_holder_never_leaves_the_vault_locked() {
    let dir = TempDir::create();
    let mut holder = Child::spawn(HOLD_LOCK, &dir);
    assert_eq!(holder.parked(), HOLD_LOCK);
    assert_locked(VaultStorage::open(dir.path()));

    assert_eq!(holder.kill().signal(), Some(libc::SIGKILL));
    VaultStorage::open(dir.path()).unwrap();
}

#[test]
fn open_requires_an_existing_directory() {
    let dir = TempDir::create();
    match VaultStorage::open(dir.join("missing")) {
        Err(StorageError::OpenDir(err)) => assert_eq!(err.kind(), io::ErrorKind::NotFound),
        other => panic!("expected OpenDir, got {other:?}"),
    }

    fs::write(dir.join("plain-file"), b"").unwrap();
    match VaultStorage::open(dir.join("plain-file")) {
        Err(StorageError::OpenDir(err)) => assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR)),
        other => panic!("expected OpenDir, got {other:?}"),
    }
}
