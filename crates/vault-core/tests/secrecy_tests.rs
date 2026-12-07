//! AC-3: error and diagnostic output never carries a passphrase, key or record content, and
//! every error maps to the plain-language kind `pvault-ui` shows (`SEC-AUDIT-001`,
//! `ACC-LOG-01`, `FR-AUTH-003`, `FR-AUTH-004`)

mod common;

use std::io;

use common::{passphrase, sample_contents, Fixture, MARKER, PASSPHRASE};
use vault_core::{CoreError, Event, SessionState};
use vault_crypto::CryptoError;
use vault_format::FormatError;
use vault_ipc::{ErrorKind, SecretField};
use vault_storage::{SaveStep, StorageError};

/// Every variant with the kind it must map to
fn every_error() -> Vec<(CoreError, ErrorKind)> {
    vec![
        (
            CoreError::AuthenticationFailed,
            ErrorKind::AuthenticationFailed,
        ),
        (CoreError::InsufficientMemory, ErrorKind::InsufficientMemory),
        (CoreError::MemoryUnverifiable, ErrorKind::MemoryUnverifiable),
        (CoreError::ClockUnavailable, ErrorKind::Internal),
        (CoreError::VaultLocked, ErrorKind::VaultLocked),
        (
            CoreError::InvalidTransition {
                from: SessionState::Locked,
                event: Event::Stage,
            },
            ErrorKind::VaultLocked,
        ),
        (
            CoreError::InvalidTransition {
                from: SessionState::ReadOnly,
                event: Event::Commit,
            },
            ErrorKind::InvalidRequest,
        ),
        (
            CoreError::InvalidTransition {
                from: SessionState::Editing,
                event: Event::Stage,
            },
            ErrorKind::InvalidRequest,
        ),
        (CoreError::NoVault, ErrorKind::InvalidRequest),
        (CoreError::VaultExists, ErrorKind::InvalidRequest),
        (CoreError::NotFound, ErrorKind::NotFound),
        (CoreError::Exhausted, ErrorKind::InvalidRequest),
        (
            CoreError::Crypto(CryptoError::RngFailure),
            ErrorKind::Internal,
        ),
        (
            CoreError::Seal(FormatError::PayloadTooLarge),
            ErrorKind::SaveFailed,
        ),
        (
            CoreError::Storage(StorageError::Save {
                step: SaveStep::Swap,
                source: io::Error::from_raw_os_error(5),
            }),
            ErrorKind::SaveFailed,
        ),
        (
            CoreError::Unsynced(io::Error::from_raw_os_error(5)),
            ErrorKind::SaveFailed,
        ),
    ]
}

#[test]
fn every_error_has_the_core_prefix_and_its_kind() {
    for (err, kind) in every_error() {
        let shown = format!("{err}");
        assert!(shown.starts_with("Core-error: "), "{shown}");
        assert_eq!(err.kind(), kind, "{err:?}");
        assert!(!shown.contains(MARKER) && !format!("{err:?}").contains(MARKER));
    }
}

#[test]
fn only_the_memory_pre_flight_is_told_apart_from_a_failed_unlock() {
    let unlock_kinds = [
        ErrorKind::AuthenticationFailed,
        ErrorKind::InsufficientMemory,
        ErrorKind::MemoryUnverifiable,
    ];
    let told_apart: Vec<ErrorKind> = every_error()
        .into_iter()
        .map(|(err, _)| err.kind())
        .filter(|kind| unlock_kinds.contains(kind))
        .collect();
    assert_eq!(told_apart, unlock_kinds);
}

#[test]
fn debug_output_of_an_unlocked_session_shows_no_secret() {
    let Some(fx) = Fixture::new("debug_output_of_an_unlocked_session_shows_no_secret") else {
        return;
    };
    let mut session = fx.created();
    for content in sample_contents() {
        session.create_record(content).unwrap();
    }
    session
        .stage_update(1, sample_contents().swap_remove(6))
        .unwrap();

    let outputs = [
        format!("{session:?}"),
        format!("{:?}", session.watch()),
        format!("{:?}", session.catalog().unwrap()),
        format!("{:?}", session.record(1).unwrap()),
        format!("{:?}", session.reveal(1, SecretField::Password).unwrap()),
        format!("{:?}", session.status()),
        format!("{:?}", passphrase()),
        format!("{:?}", session.unlock(&passphrase(), None).unwrap_err()),
        format!("{:?}", session.stage_delete(1).unwrap_err()),
    ];
    for output in outputs {
        assert!(!output.contains(MARKER), "{output}");
        assert!(!output.contains(PASSPHRASE), "{output}");
    }
    assert_eq!(
        format!("{session:?}"),
        "Session { state: Editing, revision: Some(8), .. }"
    );
}
