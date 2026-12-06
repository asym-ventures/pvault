//! AC-3: a save killed with `SIGKILL` at any step, or failing with an I/O error at any step,
//! leaves `vault.enc` whole (`INV-06`); the next open discards the leftovers and loads the vault
//! (`ACC-RECOV-01`, `REL-SAVE-002`). No temp file outlives an open or a failed save, and every
//! file left holds a whole caller payload (`ACC-TEMP-01`)

mod common;

use std::os::unix::process::ExitStatusExt;

use common::{
    eio, entries, expected_at, file, sealed, seeded, snapshot, Child, Hook, TempDir, CRASH_AT,
};
use vault_storage::fault::FaultPoint;
use vault_storage::{
    Orphan, SaveStep, StorageError, VaultState, VaultStorage, BACKUP_FILE, VAULT_FILE,
};

#[test]
fn child_entry() {
    common::child_entry();
}

/// The step a fault at `point` fails, for every point before the swap
fn step_failed_at(point: FaultPoint) -> SaveStep {
    match point {
        FaultPoint::TempHalfWritten => SaveStep::WriteTemp,
        FaultPoint::BeforeTempSync => SaveStep::SyncTemp,
        FaultPoint::BeforeBackup => SaveStep::Backup,
        FaultPoint::BeforeBackupReplace | FaultPoint::BeforeBackupSync => SaveStep::ReplaceBackup,
        FaultPoint::BeforeSwap => SaveStep::Swap,
        FaultPoint::BeforeDirSync => unreachable!("the swap already happened"),
    }
}

#[test]
fn sigkill_at_every_step_leaves_a_whole_vault_that_reopens() {
    for point in FaultPoint::ALL {
        let dir = TempDir::create();
        seeded(&dir);

        // ACC-RECOV-01: `kill -9` while the save is parked at `point`
        let mut child = Child::spawn(&format!("{CRASH_AT}{point:?}"), &dir);
        assert_eq!(child.parked(), format!("{point:?}"));
        assert_eq!(child.kill().signal(), Some(libc::SIGKILL), "{point:?}");

        // INV-06: whatever the crash left, `vault.enc` and the backup are whole versions
        let expected = expected_at(point);
        assert_eq!(snapshot(dir.path()), expected, "after kill at {point:?}");

        // Relaunch: the dead child's lock is gone and its leftovers are discarded
        let mut storage = VaultStorage::open(dir.path()).unwrap();
        let recovery = storage.recovery();
        assert_eq!(recovery.vault, VaultState::Present, "{point:?}");
        let orphan = |left: &Option<Vec<u8>>| match left {
            Some(_) => Orphan::Removed,
            None => Orphan::Absent,
        };
        assert_eq!(recovery.temp, orphan(&expected.temp), "{point:?}");
        assert_eq!(
            recovery.backup_temp,
            orphan(&expected.backup_temp),
            "{point:?}"
        );
        assert_eq!(entries(dir.path()), [VAULT_FILE, BACKUP_FILE], "{point:?}");
        assert_eq!(storage.load().unwrap(), expected.vault, "{point:?}");
        assert_eq!(storage.load_backup().unwrap(), expected.backup, "{point:?}");

        // And saving resumes normally
        storage.save(&sealed(4)).unwrap();
        assert_eq!(file(dir.path(), VAULT_FILE), Some(sealed(4)), "{point:?}");
        assert_eq!(file(dir.path(), BACKUP_FILE), expected.vault, "{point:?}");
    }
}

#[test]
fn io_error_at_every_step_keeps_a_whole_vault_and_no_temp_files() {
    for point in FaultPoint::ALL {
        let dir = TempDir::create();
        seeded(&dir);
        let mut storage = VaultStorage::open(dir.path()).unwrap();

        let err = {
            let _hook = Hook::set(move |at| if at == point { Err(eio()) } else { Ok(()) });
            storage.save(&sealed(3)).unwrap_err()
        };
        let source = match (point, err) {
            (FaultPoint::BeforeDirSync, StorageError::Unsynced(source)) => source,
            (_, StorageError::Save { step, source }) => {
                assert_eq!(step, step_failed_at(point));
                source
            }
            (_, other) => panic!("{point:?}: unexpected {other:?}"),
        };
        assert_eq!(source.raw_os_error(), Some(libc::EIO), "{point:?}");

        // ACC-TEMP-01: the failed save removed its temp files; INV-06: the vault is whole, the
        // old one unless the swap had already happened
        let expected = expected_at(point);
        assert_eq!(entries(dir.path()), [VAULT_FILE, BACKUP_FILE], "{point:?}");
        assert_eq!(file(dir.path(), VAULT_FILE), expected.vault, "{point:?}");
        assert_eq!(file(dir.path(), BACKUP_FILE), expected.backup, "{point:?}");

        // The handle stays usable
        storage.save(&sealed(4)).unwrap();
        assert_eq!(storage.load().unwrap(), Some(sealed(4)), "{point:?}");
        assert_eq!(storage.load_backup().unwrap(), expected.vault, "{point:?}");
    }
}

#[test]
fn repeated_failures_leave_only_whole_caller_payloads() {
    // A long run of saves failing at every step in turn: after each, the directory holds only
    // `vault.enc` and its backup, both byte-identical to payloads the caller handed in
    let dir = TempDir::create();
    let mut storage = VaultStorage::open(dir.path()).unwrap();
    let mut given = Vec::new();
    for (round, point) in FaultPoint::ALL.into_iter().cycle().take(24).enumerate() {
        let bytes = sealed(u8::try_from(round + 1).unwrap());
        given.push(bytes.clone());
        let fail = round % 2 == 1;
        {
            let _hook = Hook::set(move |at| {
                if fail && at == point {
                    Err(eio())
                } else {
                    Ok(())
                }
            });
            let _ = storage.save(&bytes);
        }
        for name in entries(dir.path()) {
            assert!(
                name == VAULT_FILE || name == BACKUP_FILE,
                "round {round}: {name}"
            );
            assert!(
                given.contains(&file(dir.path(), &name).unwrap()),
                "round {round}: {name} is not a whole payload"
            );
        }
    }
}
