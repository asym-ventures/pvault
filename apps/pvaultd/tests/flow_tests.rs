//! AC-1, AC-2: every request crosses a real `UnixStream` to the daemon's event loop and comes
//! back as the right response or the right plain-language error kind (ADR-0002, `FR-AUTH-004`,
//! `FR-LOCK-003`, `FR-UI-007`, `REL-SAFE-001`)
//!
//! The daemon runs in-process on an injected clock and meminfo, one `step` per request, so
//! nothing here sleeps

mod common;

use std::io;
use std::os::unix::net::UnixStream;

use common::{
    create_vault, note, sample_contents, sample_fields, unlock, unlock_with, Harness, MARKER,
};
use vault_ipc::{
    ErrorKind, MemoryState, RecordPayload, RecordSummary, Request, Response, SecretField,
    StatusReport, VaultState,
};
use vault_storage::fault::{self, FaultPoint};

fn status(vault: VaultState, memory: MemoryState) -> Response {
    Response::Status(StatusReport { vault, memory })
}

fn error(kind: ErrorKind) -> Response {
    Response::Error(kind)
}

fn field_value(text: &str) -> Response {
    Response::FieldValue(common::zs(text))
}

fn catalog_ids(h: &mut Harness, client: &mut UnixStream) -> Vec<u64> {
    match h.call(client, &Request::ListCatalog) {
        Response::Catalog(entries) => entries.iter().map(|entry| entry.id).collect(),
        other => panic!("expected a catalog, got {other:?}"),
    }
}

/// Every request a locked vault refuses, with throwaway contents
fn needs_unlocked() -> Vec<Request> {
    vec![
        Request::ListCatalog,
        Request::RevealField {
            id: 1,
            field: SecretField::Password,
        },
        Request::CopyField {
            id: 1,
            field: SecretField::Password,
        },
        Request::GetRecord { id: 1 },
        Request::CreateRecord(note("s3cr3t t", "s3cr3t c")),
        Request::UpdateRecord {
            id: 1,
            content: note("s3cr3t t", "s3cr3t c"),
        },
        Request::DeleteRecord { id: 1 },
        Request::IdleRemaining,
        Request::Activity,
    ]
}

#[test]
fn every_request_is_answered_over_the_socket() {
    let Some(mut h) = Harness::new("every_request_is_answered_over_the_socket") else {
        return;
    };
    let mut ui = h.connect();
    let sufficient = MemoryState::Sufficient;

    // Status before and after the vault exists
    assert_eq!(
        h.call(&mut ui, &Request::Status),
        status(VaultState::Missing, sufficient)
    );
    assert_eq!(h.call(&mut ui, &create_vault()), Response::Unlocked);
    assert_eq!(
        h.call(&mut ui, &Request::Status),
        status(VaultState::Unlocked, sufficient)
    );

    // CreateRecord assigns ascending ids
    for (n, content) in sample_contents().into_iter().enumerate() {
        let id = u64::try_from(n).unwrap() + 1;
        assert_eq!(
            h.call(&mut ui, &Request::CreateRecord(content)),
            Response::RecordCreated { id }
        );
    }

    // ListCatalog: masked summaries, in id order, carrying no secret field
    match h.call(&mut ui, &Request::ListCatalog) {
        Response::Catalog(entries) => {
            assert_eq!(
                entries.iter().map(|entry| entry.id).collect::<Vec<_>>(),
                [1, 2, 3, 4, 5]
            );
            assert_eq!(*entries[0].title, "s3cr3t bank");
            assert!(matches!(
                &entries[0].summary,
                RecordSummary::Credentials { username, has_notes: true, .. }
                    if **username == *"s3cr3t-user"
            ));
            assert!(matches!(entries[3].summary, RecordSummary::Notes));
        }
        other => panic!("expected a catalog, got {other:?}"),
    }

    // RevealField and CopyField: one field each, nothing else
    for (id, field, plaintext) in sample_fields() {
        assert_eq!(
            h.call(&mut ui, &Request::RevealField { id, field }),
            field_value(plaintext),
            "reveal {id} {field:?}"
        );
        assert_eq!(
            h.call(&mut ui, &Request::CopyField { id, field }),
            field_value(plaintext),
            "copy {id} {field:?}"
        );
    }

    // GetRecord: the full content for the edit form
    assert_eq!(
        h.call(&mut ui, &Request::GetRecord { id: 1 }),
        Response::Record(sample_contents().swap_remove(0))
    );

    // UpdateRecord replaces title and payload
    assert_eq!(
        h.call(
            &mut ui,
            &Request::UpdateRecord {
                id: 4,
                content: note("s3cr3t renamed", "s3cr3t rewritten"),
            }
        ),
        Response::Done
    );
    match h.call(&mut ui, &Request::GetRecord { id: 4 }) {
        Response::Record(content) => {
            assert_eq!(*content.title, "s3cr3t renamed");
            assert!(matches!(
                &content.payload,
                RecordPayload::Notes(notes) if *notes.content == *"s3cr3t rewritten"
            ));
        }
        other => panic!("expected a record, got {other:?}"),
    }

    // DeleteRecord removes it for good
    assert_eq!(
        h.call(&mut ui, &Request::DeleteRecord { id: 2 }),
        Response::Done
    );
    assert_eq!(catalog_ids(&mut h, &mut ui), [1, 3, 4, 5]);
    assert_eq!(
        h.call(&mut ui, &Request::GetRecord { id: 2 }),
        error(ErrorKind::NotFound)
    );

    // IdleRemaining and Activity report the full countdown, rounded up
    assert_eq!(
        h.call(&mut ui, &Request::IdleRemaining),
        Response::IdleRemaining { seconds: 300 }
    );
    assert_eq!(
        h.call(&mut ui, &Request::Activity),
        Response::IdleRemaining { seconds: 300 }
    );

    // Lock wipes at once; a second Lock is harmless
    assert_eq!(h.call(&mut ui, &Request::Lock), Response::Done);
    assert_eq!(h.call(&mut ui, &Request::Lock), Response::Done);
    assert_eq!(
        h.call(&mut ui, &Request::Status),
        status(VaultState::Locked, sufficient)
    );
    assert_eq!(h.log.count("locked: lock requested"), 1);

    // Unlock: a wrong passphrase is AuthenticationFailed, the right one reopens the records
    assert_eq!(
        h.call(&mut ui, &unlock_with("s3cr3t wrong passphrase", None)),
        error(ErrorKind::AuthenticationFailed)
    );
    assert_eq!(h.call(&mut ui, &unlock()), Response::Unlocked);
    assert_eq!(catalog_ids(&mut h, &mut ui), [1, 3, 4, 5]);

    // The connection stayed up throughout
    assert!(h.daemon.has_client());
    assert_eq!(h.daemon.exit(), None);
}

#[test]
fn a_locked_vault_refuses_every_data_request() {
    let Some(mut h) = Harness::new("a_locked_vault_refuses_every_data_request") else {
        return;
    };
    let mut ui = h.connect();
    // Before any vault exists
    for request in needs_unlocked() {
        assert_eq!(
            h.call(&mut ui, &request),
            error(ErrorKind::VaultLocked),
            "{request:?}"
        );
    }
    // And after one was created and locked
    assert_eq!(h.call(&mut ui, &create_vault()), Response::Unlocked);
    assert_eq!(h.call(&mut ui, &Request::Lock), Response::Done);
    for request in needs_unlocked() {
        assert_eq!(
            h.call(&mut ui, &request),
            error(ErrorKind::VaultLocked),
            "{request:?}"
        );
    }
}

#[test]
fn requests_that_do_not_fit_the_state_are_invalid() {
    let Some(mut h) = Harness::new("requests_that_do_not_fit_the_state_are_invalid") else {
        return;
    };
    let mut ui = h.connect();
    // Unlock with no vault yet
    assert_eq!(h.call(&mut ui, &unlock()), error(ErrorKind::InvalidRequest));
    assert_eq!(h.call(&mut ui, &create_vault()), Response::Unlocked);
    // Create or unlock while already unlocked
    assert_eq!(
        h.call(&mut ui, &create_vault()),
        error(ErrorKind::InvalidRequest)
    );
    assert_eq!(h.call(&mut ui, &unlock()), error(ErrorKind::InvalidRequest));
    // Create over an existing, locked vault
    assert_eq!(h.call(&mut ui, &Request::Lock), Response::Done);
    assert_eq!(
        h.call(&mut ui, &create_vault()),
        error(ErrorKind::InvalidRequest)
    );
}

#[test]
fn missing_records_and_fields_are_not_found() {
    let Some(mut h) = Harness::new("missing_records_and_fields_are_not_found") else {
        return;
    };
    let mut ui = h.with_samples();
    let missing = [
        Request::GetRecord { id: 99 },
        Request::RevealField {
            id: 99,
            field: SecretField::Password,
        },
        // A Notes record has no password, a Secrets record no salt
        Request::RevealField {
            id: 4,
            field: SecretField::Password,
        },
        Request::CopyField {
            id: 2,
            field: SecretField::Salt,
        },
        Request::RevealField {
            id: 5,
            field: SecretField::Entry(1),
        },
        Request::UpdateRecord {
            id: 99,
            content: note("s3cr3t t", "s3cr3t c"),
        },
        Request::DeleteRecord { id: 99 },
    ];
    for request in missing {
        assert_eq!(
            h.call(&mut ui, &request),
            error(ErrorKind::NotFound),
            "{request:?}"
        );
    }
}

#[test]
fn memory_pre_flight_outcomes_reach_the_ui() {
    let Some(mut h) = Harness::new("memory_pre_flight_outcomes_reach_the_ui") else {
        return;
    };
    let mut ui = h.connect();

    h.mem.set_available_kib(Some(1024));
    assert_eq!(
        h.call(&mut ui, &Request::Status),
        status(VaultState::Missing, MemoryState::Insufficient)
    );
    assert_eq!(
        h.call(&mut ui, &create_vault()),
        error(ErrorKind::InsufficientMemory)
    );

    h.mem.set_available_kib(None);
    assert_eq!(
        h.call(&mut ui, &Request::Status),
        status(VaultState::Missing, MemoryState::Unverifiable)
    );
    assert_eq!(
        h.call(&mut ui, &create_vault()),
        error(ErrorKind::MemoryUnverifiable)
    );

    h.mem.set_available_kib(Some(64 * 1024 * 1024));
    assert_eq!(h.call(&mut ui, &create_vault()), Response::Unlocked);
    assert_eq!(h.call(&mut ui, &Request::Lock), Response::Done);
    h.mem.set_available_kib(Some(1024));
    assert_eq!(
        h.call(&mut ui, &unlock()),
        error(ErrorKind::InsufficientMemory)
    );
}

#[test]
fn a_failed_save_is_reported_and_rolled_back() {
    let Some(mut h) = Harness::new("a_failed_save_is_reported_and_rolled_back") else {
        return;
    };
    let mut ui = h.with_samples();
    fault::set_hook(|point| {
        if point == FaultPoint::BeforeSwap {
            Err(io::Error::from_raw_os_error(5))
        } else {
            Ok(())
        }
    });
    assert_eq!(
        h.call(&mut ui, &Request::DeleteRecord { id: 1 }),
        error(ErrorKind::SaveFailed)
    );
    assert_eq!(
        h.call(
            &mut ui,
            &Request::CreateRecord(note("s3cr3t t", "s3cr3t c"))
        ),
        error(ErrorKind::SaveFailed)
    );
    fault::clear_hook();
    assert_eq!(catalog_ids(&mut h, &mut ui), [1, 2, 3, 4, 5]);
    // The failure is logged without content
    assert_eq!(h.log.count("request failed: Core-error: Storage-error"), 2);
    assert!(!h.log.text().contains(MARKER));
}

#[test]
fn lifecycle_is_logged_without_secrets() {
    let Some(mut h) = Harness::new("lifecycle_is_logged_without_secrets") else {
        return;
    };
    let mut ui = h.with_samples();
    for (id, field, _) in sample_fields() {
        h.call(&mut ui, &Request::RevealField { id, field });
    }
    h.call(&mut ui, &Request::Lock);
    h.call(&mut ui, &unlock_with("s3cr3t wrong", None));
    h.call(&mut ui, &unlock());
    drop(ui);
    assert!(h.step().is_some());

    let log = h.log.text();
    assert!(!log.contains(MARKER), "{log}");
    let lines = h.log.lines();
    let expected = [
        "pvaultd: listening",
        "pvaultd: client connected (pid ",
        "pvaultd: vault created and unlocked",
        "pvaultd: locked: lock requested",
        "pvaultd: unlock refused: authentication failed",
        "pvaultd: vault unlocked",
        "pvaultd: locked: client disconnected",
        "pvaultd: stopping: client disconnected",
    ];
    assert_eq!(lines.len(), expected.len(), "{log}");
    for (line, expected) in lines.iter().zip(expected) {
        assert!(line.starts_with(expected), "{line:?} vs {expected:?}");
    }
}
