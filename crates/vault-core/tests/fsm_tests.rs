//! AC-1: the session follows the PRD §6.1 state machine. Every legal transition happens, every
//! illegal one is rejected without changing state, and `Locked` holds no records (`INV-02`,
//! `FR-AUTH-002`, `FR-UI-004`, `FR-UI-005`)

mod common;

use std::cell::RefCell;
use std::rc::Rc;
use std::thread;

use common::{catalog_ids, note, passphrase, sample_contents, Fixture};
use vault_core::{CoreError, Event, SessionState};
use vault_ipc::{ErrorKind, SecretField};
use vault_storage::fault::{self, FaultPoint};

/// The table as PRD §6.1 draws it, written independently of the crate
fn expected(state: SessionState, event: Event) -> Option<SessionState> {
    use Event::*;
    use SessionState::*;
    let legal_from = match event {
        Lock => return Some(Locked),
        Authenticate => Locked,
        AuthSucceeded | AuthFailed => Authenticating,
        Stage => ReadOnly,
        Cancel | Commit => Editing,
        CommitSucceeded | CommitFailed => Committing,
    };
    let target = match event {
        Authenticate => Authenticating,
        AuthSucceeded | Cancel | CommitSucceeded | CommitFailed => ReadOnly,
        AuthFailed => Locked,
        Stage => Editing,
        Commit => Committing,
        Lock => unreachable!(),
    };
    (state == legal_from).then_some(target)
}

fn assert_rejected(result: Result<(), CoreError>, from: SessionState, event: Event) {
    match result {
        Err(CoreError::InvalidTransition { from: f, event: e }) => {
            assert_eq!((f, e), (from, event));
        }
        other => panic!("{event:?} from {from:?}: expected a rejection, got {other:?}"),
    }
}

#[test]
fn transition_table_matches_prd_for_every_state_and_event() {
    let mut legal = 0;
    for state in SessionState::ALL {
        for event in Event::ALL {
            assert_eq!(
                state.next(event),
                expected(state, event),
                "{event:?} from {state:?}"
            );
            legal += usize::from(state.next(event).is_some());
        }
    }
    // Lock from all five states, plus one edge for each of the other eight events
    assert_eq!(legal, 5 + 8);
}

#[test]
fn only_the_three_unlocked_states_hold_records() {
    let unlocked: Vec<SessionState> = SessionState::ALL
        .into_iter()
        .filter(|state| state.is_unlocked())
        .collect();
    assert_eq!(
        unlocked,
        [
            SessionState::ReadOnly,
            SessionState::Editing,
            SessionState::Committing
        ]
    );
}

#[test]
fn a_locked_session_refuses_everything_but_unlock_create_and_lock() {
    let Some(fx) = Fixture::new("a_locked_session_refuses_everything_but_unlock_create_and_lock")
    else {
        return;
    };
    let mut session = fx.created();
    session.create_record(note("s3cr3t t", "s3cr3t c")).unwrap();
    drop(session);
    let mut session = fx.session();
    let before = fx.vault_bytes();

    assert_eq!(session.state(), SessionState::Locked);
    assert_eq!(session.revision(), None);
    let refusals: [Result<(), CoreError>; 10] = [
        session.catalog().map(drop),
        session.reveal(1, SecretField::Content).map(drop),
        session.record(1).map(drop),
        session.stage_create(note("t", "c")),
        session.stage_update(1, note("t", "c")),
        session.stage_delete(1),
        session.cancel(),
        session.commit().map(drop),
        session.idle_remaining().map(drop),
        session.create_record(note("t", "c")).map(drop),
    ];
    for refusal in refusals {
        let err = refusal.unwrap_err();
        assert!(matches!(err, CoreError::VaultLocked), "{err:?}");
        assert_eq!(err.kind(), ErrorKind::VaultLocked);
    }
    assert_eq!(session.state(), SessionState::Locked);

    // The kill-switch is idempotent
    session.lock();
    session.lock();
    assert_eq!(session.state(), SessionState::Locked);
    assert!(!session.check_idle());
    assert_eq!(fx.vault_bytes(), before);

    session.unlock(&passphrase(), None).unwrap();
    assert_eq!(session.state(), SessionState::ReadOnly);
}

#[test]
fn unlock_and_create_pass_through_authenticating() {
    let Some(fx) = Fixture::new("unlock_and_create_pass_through_authenticating") else {
        return;
    };
    let mut session = fx.session();
    let watch = session.watch();
    fx.mem.observe(session.watch());

    session.create_vault(&passphrase(), None).unwrap();
    assert_eq!(fx.mem.seen(), [SessionState::Authenticating]);
    assert_eq!(watch.get(), SessionState::ReadOnly);

    session.lock();
    assert_eq!(watch.get(), SessionState::Locked);
    session.unlock(&passphrase(), None).unwrap();
    assert_eq!(fx.mem.seen(), [SessionState::Authenticating; 2]);
    assert_eq!(session.state(), SessionState::ReadOnly);
    // The watch can be read from another thread
    let remote = session.watch();
    assert_eq!(
        thread::spawn(move || remote.get()).join().unwrap(),
        SessionState::ReadOnly
    );
}

#[test]
fn a_failed_unlock_or_create_returns_to_locked() {
    let Some(fx) = Fixture::new("a_failed_unlock_or_create_returns_to_locked") else {
        return;
    };
    let mut session = fx.session();
    fx.mem.observe(session.watch());

    // No memory figure: the create fails inside Authenticating, before anything is written
    fx.mem.set_available_kib(None);
    let err = session.create_vault(&passphrase(), None).unwrap_err();
    assert!(matches!(err, CoreError::MemoryUnverifiable), "{err:?}");
    assert_eq!(session.state(), SessionState::Locked);
    assert_eq!(session.watch().get(), SessionState::Locked);
    fx.mem.set_available_kib(Some(64 * 1024 * 1024));

    session.create_vault(&passphrase(), None).unwrap();
    session.lock();
    let wrong = vault_crypto::SecretBytes::from_slice(b"s3cr3t wrong");
    let err = session.unlock(&wrong, None).unwrap_err();
    assert!(matches!(err, CoreError::AuthenticationFailed), "{err:?}");
    assert_eq!(session.state(), SessionState::Locked);
    assert_eq!(
        fx.mem.seen(),
        [SessionState::Authenticating; 3],
        "every attempt ran inside Authenticating"
    );
    assert!(matches!(session.catalog(), Err(CoreError::VaultLocked)));
}

#[test]
fn read_only_rejects_unlock_create_cancel_and_commit_without_changing_anything() {
    let Some(fx) =
        Fixture::new("read_only_rejects_unlock_create_cancel_and_commit_without_changing_anything")
    else {
        return;
    };
    let mut session = fx.created();
    let id = session.create_record(note("s3cr3t t", "s3cr3t c")).unwrap();
    let before = fx.vault_bytes();

    assert_rejected(
        session.unlock(&passphrase(), None),
        SessionState::ReadOnly,
        Event::Authenticate,
    );
    assert_rejected(
        session.create_vault(&passphrase(), None),
        SessionState::ReadOnly,
        Event::Authenticate,
    );
    assert_rejected(session.cancel(), SessionState::ReadOnly, Event::Cancel);
    assert_rejected(
        session.commit().map(drop),
        SessionState::ReadOnly,
        Event::Commit,
    );
    let err = session.commit().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidRequest);

    assert_eq!(session.state(), SessionState::ReadOnly);
    assert_eq!(session.revision(), Some(2));
    assert_eq!(catalog_ids(&mut session), [id]);
    assert_eq!(fx.vault_bytes(), before);
}

#[test]
fn a_change_for_a_missing_record_is_not_staged() {
    let Some(fx) = Fixture::new("a_change_for_a_missing_record_is_not_staged") else {
        return;
    };
    let mut session = fx.created();
    for result in [
        session.stage_update(7, note("t", "c")),
        session.stage_delete(7),
    ] {
        assert!(matches!(result, Err(CoreError::NotFound)), "{result:?}");
        assert_eq!(session.state(), SessionState::ReadOnly);
    }
    assert_rejected(session.cancel(), SessionState::ReadOnly, Event::Cancel);
}

#[test]
fn editing_holds_one_change_and_rejects_another_stage_or_unlock() {
    let Some(fx) = Fixture::new("editing_holds_one_change_and_rejects_another_stage_or_unlock")
    else {
        return;
    };
    let mut session = fx.created();
    let before = fx.vault_bytes();

    session
        .stage_create(note("s3cr3t first", "s3cr3t a"))
        .unwrap();
    assert_eq!(session.state(), SessionState::Editing);
    assert_rejected(
        session.stage_create(note("s3cr3t second", "s3cr3t b")),
        SessionState::Editing,
        Event::Stage,
    );
    assert_rejected(session.stage_delete(1), SessionState::Editing, Event::Stage);
    assert_rejected(
        session.unlock(&passphrase(), None),
        SessionState::Editing,
        Event::Authenticate,
    );
    assert_rejected(
        session.create_vault(&passphrase(), None),
        SessionState::Editing,
        Event::Authenticate,
    );
    assert_eq!(session.state(), SessionState::Editing);
    // Reads still work while editing, and show only committed records
    assert!(catalog_ids(&mut session).is_empty());
    assert_eq!(fx.vault_bytes(), before, "staging writes nothing");

    assert_eq!(session.commit().unwrap(), 1);
    assert_eq!(session.state(), SessionState::ReadOnly);
    let catalog = session.catalog().unwrap();
    assert_eq!(catalog.len(), 1);
    assert_eq!(catalog[0].title.as_str(), "s3cr3t first");
}

#[test]
fn cancel_discards_the_staged_change_and_leaves_storage_untouched() {
    let Some(fx) = Fixture::new("cancel_discards_the_staged_change_and_leaves_storage_untouched")
    else {
        return;
    };
    let mut session = fx.created();
    let id = session.create_record(note("s3cr3t t", "s3cr3t c")).unwrap();
    let before = fx.vault_bytes();
    type Stage = fn(&mut common::TestSession, u64) -> Result<(), CoreError>;
    let stages: [Stage; 3] = [
        |session, _| session.stage_create(note("s3cr3t new", "s3cr3t n")),
        |session, id| session.stage_update(id, note("s3cr3t edited", "s3cr3t e")),
        |session, id| session.stage_delete(id),
    ];
    for stage in stages {
        stage(&mut session, id).unwrap();
        assert_eq!(session.state(), SessionState::Editing);
        session.cancel().unwrap();
        assert_eq!(session.state(), SessionState::ReadOnly);
        assert_eq!(catalog_ids(&mut session), [id]);
        assert_eq!(session.record(id).unwrap(), note("s3cr3t t", "s3cr3t c"));
        assert_eq!(session.revision(), Some(2));
        assert_eq!(fx.vault_bytes(), before);
    }
    // A cancelled change is gone: committing now has nothing to commit
    assert_rejected(
        session.commit().map(drop),
        SessionState::ReadOnly,
        Event::Commit,
    );
}

#[test]
fn commit_passes_through_committing_and_ends_read_only_either_way() {
    let Some(fx) = Fixture::new("commit_passes_through_committing_and_ends_read_only_either_way")
    else {
        return;
    };
    let mut session = fx.created();
    let watch = session.watch();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let fail = Rc::new(RefCell::new(false));
    {
        let (seen, fail) = (Rc::clone(&seen), Rc::clone(&fail));
        fault::set_hook(move |point| {
            seen.borrow_mut().push(watch.get());
            if *fail.borrow() && point == FaultPoint::BeforeSwap {
                Err(std::io::Error::from_raw_os_error(5))
            } else {
                Ok(())
            }
        });
    }

    session.create_record(note("s3cr3t t", "s3cr3t c")).unwrap();
    assert!(!seen.borrow().is_empty());
    assert!(seen
        .borrow()
        .iter()
        .all(|state| *state == SessionState::Committing));
    assert_eq!(session.state(), SessionState::ReadOnly);

    seen.borrow_mut().clear();
    *fail.borrow_mut() = true;
    let err = session
        .create_record(note("s3cr3t u", "s3cr3t d"))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::SaveFailed);
    assert!(seen
        .borrow()
        .iter()
        .all(|state| *state == SessionState::Committing));
    assert_eq!(session.state(), SessionState::ReadOnly);
    fault::clear_hook();
}

#[test]
fn lock_is_legal_from_read_only_and_editing_and_drops_the_staged_change() {
    let Some(fx) =
        Fixture::new("lock_is_legal_from_read_only_and_editing_and_drops_the_staged_change")
    else {
        return;
    };
    let mut session = fx.created();
    session.lock();
    assert_eq!(session.state(), SessionState::Locked);

    session.unlock(&passphrase(), None).unwrap();
    session.stage_create(note("s3cr3t t", "s3cr3t c")).unwrap();
    session.lock();
    assert_eq!(session.state(), SessionState::Locked);
    assert_eq!(session.watch().get(), SessionState::Locked);

    session.unlock(&passphrase(), None).unwrap();
    assert_eq!(session.state(), SessionState::ReadOnly);
    assert!(
        catalog_ids(&mut session).is_empty(),
        "the staged change died with the lock"
    );
    assert_eq!(session.revision(), Some(1));
}

#[test]
fn every_sample_record_can_be_staged_from_read_only() {
    let Some(fx) = Fixture::new("every_sample_record_can_be_staged_from_read_only") else {
        return;
    };
    let mut session = fx.created();
    for content in sample_contents() {
        session.stage_create(content).unwrap();
        assert_eq!(session.state(), SessionState::Editing);
        session.commit().unwrap();
        assert_eq!(session.state(), SessionState::ReadOnly);
    }
    assert_eq!(catalog_ids(&mut session), [1, 2, 3, 4, 5, 6, 7]);
}
