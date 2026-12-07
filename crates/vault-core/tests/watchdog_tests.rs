//! AC-2: the suspend-aware watchdog locks and wipes the vault at exactly 300 s without user
//! activity, resets to 300 s only on user activity, never on polls, and fails closed on a
//! clock error (`FR-LOCK-001`, `FR-LOCK-002`, `INV-05`, `ACC-LOCK-01`, Threat Model Scenario 7)
//!
//! Time moves only on the injected clock, so nothing here sleeps

mod common;

use std::path::PathBuf;
use std::time::Duration;

use common::{catalog_ids, note, passphrase, zs, Fixture, TestSession};
use vault_core::{CoreError, SessionState, IDLE_LIMIT};
use vault_ipc::{ErrorKind, KeyfilePath, Request, SecretField, VaultState};
use vault_storage::fault::{self, FaultPoint};
use vault_storage::VAULT_FILE;

const NANO: Duration = Duration::from_nanos(1);

fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

fn assert_locked(session: &mut TestSession) {
    assert_eq!(session.state(), SessionState::Locked);
    assert_eq!(session.revision(), None);
    assert!(matches!(session.catalog(), Err(CoreError::VaultLocked)));
}

/// One request of every kind, with throwaway contents
fn every_request() -> Vec<Request> {
    let keyfile = || Some(KeyfilePath::new(PathBuf::from("/media/key/s3cr3t.key")).unwrap());
    vec![
        Request::Status,
        Request::CreateVault {
            passphrase: zs("s3cr3t"),
            keyfile: keyfile(),
        },
        Request::Unlock {
            passphrase: zs("s3cr3t"),
            keyfile: None,
        },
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
        Request::Lock,
        Request::IdleRemaining,
        Request::Activity,
    ]
}

#[test]
fn locks_at_exactly_300_seconds_of_inactivity() {
    let Some(fx) = Fixture::new("locks_at_exactly_300_seconds_of_inactivity") else {
        return;
    };
    let mut session = fx.created();
    session.create_record(note("s3cr3t t", "s3cr3t c")).unwrap();
    assert_eq!(session.idle_remaining().unwrap(), IDLE_LIMIT);
    assert_eq!(IDLE_LIMIT, secs(300));

    fx.clock.advance(secs(300) - NANO);
    assert!(!session.check_idle());
    assert_eq!(session.state(), SessionState::ReadOnly);
    assert_eq!(session.idle_remaining().unwrap(), NANO);

    fx.clock.advance(NANO);
    assert!(session.check_idle());
    assert_locked(&mut session);
    assert!(!session.check_idle(), "already locked");
}

#[test]
fn user_activity_resets_the_countdown_to_the_full_limit() {
    let Some(fx) = Fixture::new("user_activity_resets_the_countdown_to_the_full_limit") else {
        return;
    };
    let mut session = fx.created();
    fx.clock.advance(secs(200));
    session.record_activity();
    assert_eq!(session.idle_remaining().unwrap(), secs(300));

    fx.clock.advance(secs(299));
    session.record_activity();
    fx.clock.advance(secs(299));
    assert!(!session.check_idle());
    fx.clock.advance(secs(1));
    assert!(session.check_idle());
    assert_locked(&mut session);
}

#[test]
fn every_user_request_resets_the_countdown_and_the_polls_do_not() {
    let Some(fx) = Fixture::new("every_user_request_resets_the_countdown_and_the_polls_do_not")
    else {
        return;
    };
    let mut session = fx.created();
    for request in every_request() {
        fx.clock.advance(secs(250));
        session.observe(&request);
        let remaining = session.idle_remaining().unwrap();
        match request {
            Request::Status | Request::IdleRemaining => {
                assert_eq!(remaining, secs(50), "{request:?} reset the countdown");
                session.record_activity();
            }
            _ => assert_eq!(remaining, secs(300), "{request:?} did not reset"),
        }
    }
    assert_eq!(session.state(), SessionState::ReadOnly);
}

#[test]
fn status_countdown_and_record_reads_do_not_reset_by_themselves() {
    let Some(fx) = Fixture::new("status_countdown_and_record_reads_do_not_reset_by_themselves")
    else {
        return;
    };
    let mut session = fx.created();
    let id = session.create_record(note("s3cr3t t", "s3cr3t c")).unwrap();
    fx.clock.advance(secs(250));

    // Only `observe` and `record_activity` reset; pvaultd calls them for user requests
    assert_eq!(session.status().vault, VaultState::Unlocked);
    session.idle_remaining().unwrap();
    session.catalog().unwrap();
    session.reveal(id, SecretField::Content).unwrap();
    session.record(id).unwrap();
    assert_eq!(session.idle_remaining().unwrap(), secs(50));

    fx.clock.advance(secs(50));
    assert_eq!(session.status().vault, VaultState::Locked);
    assert_locked(&mut session);
}

#[test]
fn input_after_a_suspend_past_the_limit_locks_instead_of_reviving() {
    let Some(fx) = Fixture::new("input_after_a_suspend_past_the_limit_locks_instead_of_reviving")
    else {
        return;
    };
    let mut session = fx.created();
    // CLOCK_BOOTTIME kept counting through an hour of suspend
    fx.clock.advance(secs(3_600));
    session.observe(&Request::Activity);
    assert_locked(&mut session);

    session.unlock(&passphrase(), None).unwrap();
    fx.clock.advance(secs(300));
    session.record_activity();
    assert_locked(&mut session);
}

#[test]
fn any_call_after_the_limit_locks_before_it_runs() {
    let Some(fx) = Fixture::new("any_call_after_the_limit_locks_before_it_runs") else {
        return;
    };
    let mut session = fx.created();
    let id = session.create_record(note("s3cr3t t", "s3cr3t c")).unwrap();
    let before = fx.vault_bytes();
    type Call = fn(&mut TestSession, u64) -> Result<(), CoreError>;
    let calls: [Call; 8] = [
        |s, _| s.catalog().map(drop),
        |s, id| s.reveal(id, SecretField::Content).map(drop),
        |s, id| s.record(id).map(drop),
        |s, _| s.stage_create(note("t", "c")),
        |s, id| s.stage_update(id, note("t", "c")),
        |s, id| s.stage_delete(id),
        |s, _| s.idle_remaining().map(drop),
        |s, _| s.create_record(note("t", "c")).map(drop),
    ];
    for call in calls {
        fx.clock.advance(IDLE_LIMIT);
        let err = call(&mut session, id).unwrap_err();
        assert!(matches!(err, CoreError::VaultLocked), "{err:?}");
        assert_eq!(err.kind(), ErrorKind::VaultLocked);
        assert_locked(&mut session);
        session.unlock(&passphrase(), None).unwrap();
    }
    assert_eq!(fx.vault_bytes(), before);
}

#[test]
fn the_countdown_keeps_running_while_editing_and_the_timeout_discards_the_change() {
    let Some(fx) = Fixture::new(
        "the_countdown_keeps_running_while_editing_and_the_timeout_discards_the_change",
    ) else {
        return;
    };
    let mut session = fx.created();
    let before = fx.vault_bytes();
    session.stage_create(note("s3cr3t t", "s3cr3t c")).unwrap();
    fx.clock.advance(secs(299));
    assert!(!session.check_idle());
    assert_eq!(session.state(), SessionState::Editing);

    fx.clock.advance(secs(1));
    assert!(matches!(session.commit(), Err(CoreError::VaultLocked)));
    assert_locked(&mut session);
    assert_eq!(fx.vault_bytes(), before);

    session.unlock(&passphrase(), None).unwrap();
    assert!(catalog_ids(&mut session).is_empty());
    assert_eq!(session.revision(), Some(1));
}

#[test]
fn the_countdown_keeps_running_while_committing() {
    let Some(fx) = Fixture::new("the_countdown_keeps_running_while_committing") else {
        return;
    };
    let mut session = fx.created();
    {
        // A save that stalls for the whole limit, e.g. a slow USB flush
        let clock = fx.clock.clone();
        fault::set_hook(move |point| {
            if point == FaultPoint::BeforeSwap {
                clock.advance(IDLE_LIMIT);
            }
            Ok(())
        });
    }
    let id = session.create_record(note("s3cr3t t", "s3cr3t c")).unwrap();
    fault::clear_hook();
    assert_eq!(session.state(), SessionState::ReadOnly);

    // The commit landed, but the stall counted towards the limit
    assert!(session.check_idle());
    assert_locked(&mut session);
    session.unlock(&passphrase(), None).unwrap();
    assert_eq!(catalog_ids(&mut session), [id]);
}

#[test]
fn the_countdown_starts_when_the_unlock_completes() {
    let Some(fx) = Fixture::new("the_countdown_starts_when_the_unlock_completes") else {
        return;
    };
    let mut session = fx.created();
    session.lock();
    // Time spent locked does not count
    fx.clock.advance(secs(1_000));
    session.unlock(&passphrase(), None).unwrap();
    assert_eq!(session.idle_remaining().unwrap(), IDLE_LIMIT);
    fx.clock.advance(secs(10));
    assert_eq!(session.idle_remaining().unwrap(), secs(290));
}

#[test]
fn an_unreadable_clock_counts_as_the_limit_reached() {
    let Some(fx) = Fixture::new("an_unreadable_clock_counts_as_the_limit_reached") else {
        return;
    };
    let mut session = fx.created();
    fx.clock.set_failing(true);
    assert!(session.check_idle());
    assert_locked(&mut session);

    fx.clock.set_failing(false);
    session.unlock(&passphrase(), None).unwrap();
    fx.clock.set_failing(true);
    // Activity cannot extend a session whose clock fails: it locks instead
    session.record_activity();
    assert_locked(&mut session);

    fx.clock.set_failing(false);
    session.unlock(&passphrase(), None).unwrap();
    fx.clock.set_failing(true);
    assert!(matches!(
        session.idle_remaining(),
        Err(CoreError::VaultLocked)
    ));
    assert_locked(&mut session);
}

#[test]
fn unlock_and_create_are_refused_when_the_clock_cannot_be_read() {
    let Some(fx) = Fixture::new("unlock_and_create_are_refused_when_the_clock_cannot_be_read")
    else {
        return;
    };
    let mut session = fx.session();
    fx.clock.set_failing(true);
    let err = session.create_vault(&passphrase(), None).unwrap_err();
    assert!(matches!(err, CoreError::ClockUnavailable), "{err:?}");
    assert_eq!(err.kind(), ErrorKind::Internal);
    assert_eq!(session.state(), SessionState::Locked);
    assert!(!fx.dir.join(VAULT_FILE).exists(), "nothing was written");
    assert_eq!(
        fx.mem.reads(),
        0,
        "refused before the RAM check and derivation"
    );

    fx.clock.set_failing(false);
    session.create_vault(&passphrase(), None).unwrap();
    session.lock();
    let reads = fx.mem.reads();
    fx.clock.set_failing(true);
    let err = session.unlock(&passphrase(), None).unwrap_err();
    assert!(matches!(err, CoreError::ClockUnavailable), "{err:?}");
    assert_locked(&mut session);
    assert_eq!(
        fx.mem.reads(),
        reads,
        "refused before the RAM check and derivation"
    );
}
