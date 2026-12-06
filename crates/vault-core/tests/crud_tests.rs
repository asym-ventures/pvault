//! AC-3: record create, update and delete commit through vault-format and vault-storage under
//! a revision that grows by one per commit; ids are monotonic and never reused; a failed save
//! leaves memory matching `vault.enc` (ADR-0004, ADR-0005, ADR-0006, `FR-UI-002`, `FR-UI-003`)

mod common;

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::rc::Rc;

use common::{
    catalog_ids, keyfile, note, params, passphrase, sample_contents, zs, Fixture, MARKER,
};
use vault_core::{CoreError, SessionState, FIRST_REVISION};
use vault_format::FormatError;
use vault_ipc::{
    ErrorKind, HashAlgorithm, MemoryState, RecordContent, RecordPayload, RecordSummary,
    SecretField, SecretTag, Secrets, VaultState,
};
use vault_storage::fault::{self, FaultPoint};
use vault_storage::VAULT_FILE;

/// Fails the save step at `point` until the guard is dropped
struct FailAt(Rc<Cell<bool>>);

impl FailAt {
    fn new(point: FaultPoint) -> Self {
        let armed = Rc::new(Cell::new(true));
        let flag = Rc::clone(&armed);
        fault::set_hook(move |at| {
            if flag.get() && at == point {
                Err(io::Error::from_raw_os_error(5))
            } else {
                Ok(())
            }
        });
        Self(armed)
    }
}

impl Drop for FailAt {
    fn drop(&mut self) {
        self.0.set(false);
        fault::clear_hook();
    }
}

#[test]
fn every_record_kind_round_trips_through_commit_and_reopen() {
    let Some(fx) = Fixture::new("every_record_kind_round_trips_through_commit_and_reopen") else {
        return;
    };
    let mut session = fx.created();
    let mut ids = Vec::new();
    for content in sample_contents() {
        ids.push(session.create_record(content).unwrap());
    }
    assert_eq!(ids, [1, 2, 3, 4, 5, 6, 7]);
    for (id, expected) in ids.iter().zip(sample_contents()) {
        assert!(session.record(*id).unwrap() == expected, "record {id}");
    }
    drop(session);

    let mut session = fx.reopened();
    assert_eq!(catalog_ids(&mut session), ids);
    for (id, expected) in ids.iter().zip(sample_contents()) {
        assert!(
            session.record(*id).unwrap() == expected,
            "record {id} after reopen"
        );
    }
}

#[test]
fn update_replaces_title_and_payload_and_keeps_created_at() {
    let Some(fx) = Fixture::new("update_replaces_title_and_payload_and_keeps_created_at") else {
        return;
    };
    let mut session = fx.created();
    let id = session
        .create_record(note("s3cr3t old", "s3cr3t before"))
        .unwrap();
    let created = session.catalog().unwrap()[0].created_at;

    let replacement = || RecordContent {
        title: zs("s3cr3t new"),
        payload: RecordPayload::Secrets(Secrets {
            identifier: zs("s3cr3t-id"),
            secret_value: zs("s3cr3t-after"),
            tag: SecretTag::RecoveryCode,
        }),
    };
    session.update_record(id, replacement()).unwrap();
    assert!(session.record(id).unwrap() == replacement());
    drop(session);

    let mut session = fx.reopened();
    assert!(session.record(id).unwrap() == replacement());
    let entry = &session.catalog().unwrap()[0];
    assert_eq!(entry.id, id);
    assert_eq!(entry.created_at, created);
    assert!(entry.updated_at >= created);
    assert_eq!(entry.title.as_str(), "s3cr3t new");
}

#[test]
fn ids_are_monotonic_and_never_reused_after_delete() {
    let Some(fx) = Fixture::new("ids_are_monotonic_and_never_reused_after_delete") else {
        return;
    };
    let mut session = fx.created();
    for expected in 1..=3 {
        assert_eq!(
            session.create_record(note("s3cr3t", "s3cr3t")).unwrap(),
            expected
        );
    }
    // Deleting the highest id must not hand it out again
    session.delete_record(3).unwrap();
    assert_eq!(session.create_record(note("s3cr3t", "s3cr3t")).unwrap(), 4);
    session.delete_record(2).unwrap();
    assert!(matches!(session.record(2), Err(CoreError::NotFound)));
    assert!(matches!(session.delete_record(2), Err(CoreError::NotFound)));
    assert_eq!(catalog_ids(&mut session), [1, 4]);
    drop(session);

    // The high-water mark survives a reopen even after deleting every record
    let mut session = fx.reopened();
    session.delete_record(4).unwrap();
    session.delete_record(1).unwrap();
    drop(session);
    let mut session = fx.reopened();
    assert!(catalog_ids(&mut session).is_empty());
    assert_eq!(session.create_record(note("s3cr3t", "s3cr3t")).unwrap(), 5);
}

#[test]
fn every_commit_increments_the_revision_by_one() {
    let Some(fx) = Fixture::new("every_commit_increments_the_revision_by_one") else {
        return;
    };
    let mut session = fx.created();
    assert_eq!(session.revision(), Some(FIRST_REVISION));
    assert_eq!(fx.file_revision(), FIRST_REVISION);

    let id = session.create_record(note("s3cr3t", "s3cr3t")).unwrap();
    assert_eq!((session.revision(), fx.file_revision()), (Some(2), 2));
    session
        .update_record(id, note("s3cr3t 2", "s3cr3t"))
        .unwrap();
    assert_eq!((session.revision(), fx.file_revision()), (Some(3), 3));
    session.stage_delete(id).unwrap();
    session.cancel().unwrap();
    assert_eq!((session.revision(), fx.file_revision()), (Some(3), 3));
    session.delete_record(id).unwrap();
    assert_eq!((session.revision(), fx.file_revision()), (Some(4), 4));
    drop(session);

    let mut session = fx.reopened();
    assert_eq!(session.revision(), Some(4));
    session.create_record(note("s3cr3t", "s3cr3t")).unwrap();
    assert_eq!(fx.file_revision(), 5);
    // The previous file became the backup
    let backup = fx.backup_bytes().unwrap();
    assert_eq!(
        vault_format::VaultHeader::parse(&backup)
            .unwrap()
            .revision(),
        4
    );
}

#[test]
fn the_catalog_shows_only_unmasked_fields() {
    let Some(fx) = Fixture::new("the_catalog_shows_only_unmasked_fields") else {
        return;
    };
    let mut session = fx.created();
    for content in sample_contents() {
        session.create_record(content).unwrap();
    }
    let catalog = session.catalog().unwrap();
    assert!(!format!("{catalog:?}").contains(MARKER));
    match &catalog[0].summary {
        RecordSummary::Credentials {
            service,
            username,
            url,
            has_notes,
        } => {
            assert_eq!(service.as_str(), "s3cr3t-service");
            assert_eq!(username.as_str(), "s3cr3t-user");
            assert_eq!(
                url.as_deref().map(String::as_str),
                Some("s3cr3t.example.org")
            );
            assert!(has_notes);
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        &catalog[1].summary,
        RecordSummary::Credentials {
            url: None,
            has_notes: false,
            ..
        }
    ));
    assert!(matches!(
        &catalog[2].summary,
        RecordSummary::Secrets { identifier, tag: SecretTag::PrivateKey }
            if identifier.as_str() == "s3cr3t-id"
    ));
    assert!(matches!(
        &catalog[3].summary,
        RecordSummary::Hashes { algorithm: HashAlgorithm::Other(name), has_salt: true, .. }
            if name.as_str() == "s3cr3t-algo"
    ));
    assert!(matches!(
        &catalog[4].summary,
        RecordSummary::Hashes {
            algorithm: HashAlgorithm::Sha256,
            has_salt: false,
            ..
        }
    ));
    assert!(matches!(&catalog[5].summary, RecordSummary::Notes));
    match &catalog[6].summary {
        RecordSummary::ItemSet {
            service,
            url,
            has_notes,
            keys,
        } => {
            assert_eq!(service.as_str(), "s3cr3t-recovery");
            assert!(url.is_none() && *has_notes);
            assert_eq!(*keys, BTreeSet::from([0, 7, u32::MAX]));
        }
        other => panic!("{other:?}"),
    }
    let titles: Vec<&str> = catalog.iter().map(|entry| entry.title.as_str()).collect();
    assert_eq!(titles[0], "s3cr3t bank");
    assert_eq!(titles[6], "s3cr3t set");
}

#[test]
fn reveal_returns_exactly_the_requested_field() {
    let Some(fx) = Fixture::new("reveal_returns_exactly_the_requested_field") else {
        return;
    };
    let mut session = fx.created();
    for content in sample_contents() {
        session.create_record(content).unwrap();
    }
    let present = [
        (1, SecretField::Password, "s3cr3t-pässwörd ✓"),
        (1, SecretField::Notes, "s3cr3t-credential-notes"),
        (2, SecretField::Password, "s3cr3t-hunter2"),
        (3, SecretField::SecretValue, "s3cr3t-api-key"),
        (4, SecretField::HashValue, "s3cr3t-digest"),
        (4, SecretField::Salt, "s3cr3t-salt"),
        (5, SecretField::HashValue, "s3cr3t-sha256"),
        (6, SecretField::Content, "s3cr3t\nmulti-line note"),
        (7, SecretField::Notes, "s3cr3t-set-notes"),
        (7, SecretField::Entry(0), "s3cr3t-first"),
        (7, SecretField::Entry(7), "s3cr3t"),
        (7, SecretField::Entry(u32::MAX), "s3cr3t-last"),
    ];
    for (id, field, value) in present {
        assert_eq!(
            session.reveal(id, field).unwrap().as_str(),
            value,
            "{id} {field:?}"
        );
    }
    let absent = [
        (1, SecretField::Content),
        (2, SecretField::Notes),
        (3, SecretField::Password),
        (5, SecretField::Salt),
        (6, SecretField::Notes),
        (7, SecretField::Entry(1)),
        (7, SecretField::Password),
        (99, SecretField::Password),
    ];
    for (id, field) in absent {
        let err = session.reveal(id, field).unwrap_err();
        assert!(
            matches!(err, CoreError::NotFound),
            "{id} {field:?}: {err:?}"
        );
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }
    assert!(matches!(session.record(99), Err(CoreError::NotFound)));
}

#[test]
fn a_save_failing_before_the_swap_rolls_memory_back() {
    let Some(fx) = Fixture::new("a_save_failing_before_the_swap_rolls_memory_back") else {
        return;
    };
    let mut session = fx.created();
    let id = session
        .create_record(note("s3cr3t kept", "s3cr3t a"))
        .unwrap();
    let points = [
        FaultPoint::TempHalfWritten,
        FaultPoint::BeforeTempSync,
        FaultPoint::BeforeBackup,
        FaultPoint::BeforeBackupReplace,
        FaultPoint::BeforeBackupSync,
        FaultPoint::BeforeSwap,
    ];
    type Commit = fn(&mut common::TestSession, u64) -> Result<(), CoreError>;
    let commits: [Commit; 3] = [
        |s, _| s.create_record(note("s3cr3t new", "s3cr3t n")).map(drop),
        |s, id| s.update_record(id, note("s3cr3t edited", "s3cr3t e")),
        |s, id| s.delete_record(id),
    ];
    for point in points {
        for commit in commits {
            let before = fx.vault_bytes();
            let failing = FailAt::new(point);
            let err = commit(&mut session, id).unwrap_err();
            drop(failing);
            assert!(matches!(err, CoreError::Storage(_)), "{point:?}: {err:?}");
            assert_eq!(err.kind(), ErrorKind::SaveFailed);
            assert_eq!(session.state(), SessionState::ReadOnly);
            assert_eq!(session.revision(), Some(2), "{point:?}");
            assert_eq!(catalog_ids(&mut session), [id], "{point:?}");
            assert!(session.record(id).unwrap() == note("s3cr3t kept", "s3cr3t a"));
            assert_eq!(fx.vault_bytes(), before, "{point:?}");
        }
    }
    // Nothing was consumed by the failures: the next id and revision are the next ones
    assert_eq!(session.create_record(note("s3cr3t", "s3cr3t")).unwrap(), 2);
    assert_eq!((session.revision(), fx.file_revision()), (Some(3), 3));
    drop(session);
    let mut session = fx.reopened();
    assert_eq!(catalog_ids(&mut session), [1, 2]);
}

#[test]
fn an_unsynced_commit_keeps_the_change_and_never_reuses_its_revision() {
    let Some(fx) =
        Fixture::new("an_unsynced_commit_keeps_the_change_and_never_reuses_its_revision")
    else {
        return;
    };
    let mut session = fx.created();
    let failing = FailAt::new(FaultPoint::BeforeDirSync);
    let err = session
        .create_record(note("s3cr3t t", "s3cr3t c"))
        .unwrap_err();
    drop(failing);
    assert!(matches!(err, CoreError::Unsynced(_)), "{err:?}");
    assert_eq!(err.kind(), ErrorKind::SaveFailed);
    assert_eq!(session.state(), SessionState::ReadOnly);

    // vault.enc already holds the change, so memory keeps it and its revision
    assert_eq!(catalog_ids(&mut session), [1]);
    assert_eq!((session.revision(), fx.file_revision()), (Some(2), 2));
    session.create_record(note("s3cr3t t", "s3cr3t c")).unwrap();
    assert_eq!((session.revision(), fx.file_revision()), (Some(3), 3));
    drop(session);
    let mut session = fx.reopened();
    assert_eq!(catalog_ids(&mut session), [1, 2]);
}

#[test]
fn an_oversized_payload_is_refused_before_writing_and_rolled_back() {
    let Some(fx) = Fixture::new("an_oversized_payload_is_refused_before_writing_and_rolled_back")
    else {
        return;
    };
    let mut session = fx.created();
    let before = fx.vault_bytes();
    let huge = note("s3cr3t", &"x".repeat(vault_crypto::MAX_PAYLOAD_LEN + 1));
    let err = session.create_record(huge).unwrap_err();
    assert!(
        matches!(err, CoreError::Seal(FormatError::PayloadTooLarge)),
        "{err:?}"
    );
    assert_eq!(err.kind(), ErrorKind::SaveFailed);
    assert_eq!(session.state(), SessionState::ReadOnly);
    assert!(catalog_ids(&mut session).is_empty());
    assert_eq!(session.revision(), Some(FIRST_REVISION));
    assert_eq!(fx.vault_bytes(), before);
    assert_eq!(session.create_record(note("s3cr3t", "s3cr3t")).unwrap(), 1);
}

#[test]
fn a_failed_first_save_leaves_no_vault_and_stays_locked() {
    let Some(fx) = Fixture::new("a_failed_first_save_leaves_no_vault_and_stays_locked") else {
        return;
    };
    let mut session = fx.session();
    let failing = FailAt::new(FaultPoint::BeforeTempSync);
    let err = session.create_vault(&passphrase(), None).unwrap_err();
    drop(failing);
    assert!(matches!(err, CoreError::Storage(_)), "{err:?}");
    assert_eq!(err.kind(), ErrorKind::SaveFailed);
    assert_eq!(session.state(), SessionState::Locked);
    assert!(!fx.dir.join(VAULT_FILE).exists());
    assert_eq!(session.status().vault, VaultState::Missing);

    session.create_vault(&passphrase(), None).unwrap();
    assert_eq!(fx.file_revision(), FIRST_REVISION);
}

#[test]
fn create_and_unlock_are_refused_where_they_do_not_fit() {
    let Some(fx) = Fixture::new("create_and_unlock_are_refused_where_they_do_not_fit") else {
        return;
    };
    let mut session = fx.session();
    let err = session.unlock(&passphrase(), None).unwrap_err();
    assert!(matches!(err, CoreError::NoVault), "{err:?}");
    assert_eq!(err.kind(), ErrorKind::InvalidRequest);
    assert_eq!(session.state(), SessionState::Locked);

    session.create_vault(&passphrase(), None).unwrap();
    session.lock();
    let before = fx.vault_bytes();
    let err = session.create_vault(&passphrase(), None).unwrap_err();
    assert!(matches!(err, CoreError::VaultExists), "{err:?}");
    assert_eq!(err.kind(), ErrorKind::InvalidRequest);
    assert_eq!(session.state(), SessionState::Locked);
    assert_eq!(fx.vault_bytes(), before);
}

#[test]
fn a_backup_only_directory_unlocks_from_the_backup_and_restores_vault_enc() {
    let Some(fx) =
        Fixture::new("a_backup_only_directory_unlocks_from_the_backup_and_restores_vault_enc")
    else {
        return;
    };
    let mut session = fx.created();
    session.create_record(note("s3cr3t t", "s3cr3t c")).unwrap();
    drop(session);
    // vault.enc lost outside pvault; vault.enc.bak holds the empty revision-1 vault
    let backup = fx.backup_bytes().unwrap();
    fs::remove_file(fx.dir.join(VAULT_FILE)).unwrap();

    let mut session = fx.session();
    assert_eq!(session.status().vault, VaultState::Locked);
    let err = session.create_vault(&passphrase(), None).unwrap_err();
    assert!(matches!(err, CoreError::VaultExists), "{err:?}");
    assert!(!fx.dir.join(VAULT_FILE).exists());

    session.unlock(&passphrase(), None).unwrap();
    assert_eq!(fx.vault_bytes(), backup, "restored byte for byte");
    assert_eq!(fx.backup_bytes().unwrap(), backup);
    assert_eq!(session.revision(), Some(FIRST_REVISION));
    assert!(catalog_ids(&mut session).is_empty());
    session.create_record(note("s3cr3t", "s3cr3t")).unwrap();
    assert_eq!(fx.file_revision(), 2);
}

#[test]
fn a_vault_with_a_keyfile_round_trips() {
    let Some(fx) = Fixture::new("a_vault_with_a_keyfile_round_trips") else {
        return;
    };
    let mut session = fx.session();
    session
        .create_vault(&passphrase(), Some(&keyfile(0x42)))
        .unwrap();
    session.create_record(note("s3cr3t t", "s3cr3t c")).unwrap();
    session.lock();
    session.unlock(&passphrase(), Some(&keyfile(0x42))).unwrap();
    assert_eq!(catalog_ids(&mut session), [1]);
}

#[test]
fn status_reports_the_vault_and_the_memory_pre_flight() {
    let Some(fx) = Fixture::new("status_reports_the_vault_and_the_memory_pre_flight") else {
        return;
    };
    let mut session = fx.session();
    let status = session.status();
    assert_eq!(status.vault, VaultState::Missing);
    assert_eq!(status.memory, MemoryState::Sufficient);

    session.create_vault(&passphrase(), None).unwrap();
    assert_eq!(session.status().vault, VaultState::Unlocked);
    session.lock();
    assert_eq!(session.status().vault, VaultState::Locked);

    fx.mem.set_available_kib(Some(1024));
    assert_eq!(session.status().memory, MemoryState::Insufficient);
    fx.mem.set_available_kib(None);
    assert_eq!(session.status().memory, MemoryState::Unverifiable);

    // Just enough for the stored header's costs and the empty payload
    let header = vault_format::VaultHeader::parse(&fx.vault_bytes()).unwrap();
    let needed = vault_core::unlock_requirement(header.kdf_params(), header.ciphertext_len())
        + vault_platform::HEADROOM_BYTES;
    fx.mem.set_available_kib(Some(needed.div_ceil(1024)));
    assert_eq!(session.status().memory, MemoryState::Sufficient);
    assert_eq!(header.kdf_params(), &params());
}

#[test]
fn the_default_boottime_clock_and_proc_meminfo_drive_a_session() {
    let Some(dir) =
        common::ram_backed_or_skip("the_default_boottime_clock_and_proc_meminfo_drive_a_session")
    else {
        return;
    };
    let storage = vault_storage::VaultStorage::open(dir.path()).unwrap();
    let clock = vault_platform::BootClock::new().unwrap();
    let mut session: vault_core::Session =
        vault_core::Session::new(storage, clock, vault_platform::ProcMemInfo, params());
    match session.create_vault(&passphrase(), None) {
        Err(CoreError::InsufficientMemory) => {
            eprintln!("SKIPPED: host has under 800 MiB available");
            return;
        }
        result => result.unwrap(),
    }
    let id = session.create_record(note("s3cr3t t", "s3cr3t c")).unwrap();
    assert!(session.idle_remaining().unwrap() <= vault_core::IDLE_LIMIT);
    session.lock();
    session.unlock(&passphrase(), None).unwrap();
    assert_eq!(session.catalog().unwrap()[0].id, id);
}
