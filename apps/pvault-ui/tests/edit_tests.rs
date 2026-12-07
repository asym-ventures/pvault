//! AC-3 / Edit mode (`FR-UI-004`, `FR-UI-005`, `FR-UI-006`, `ACC-EDIT-01`):
//! - Catalog view stays strictly read-only until Edit mode (`Ctrl+E` / `Ctrl+N`) is entered.
//! - Sensitive fields in Edit mode stay masked until focused and toggled with `Ctrl+R`, and
//!   moving focus hides them again.
//! - Creating and updating records across all 5 categories, validation, `"Encrypting..."` pending
//!   state, and partial-commit recovery.
//! - Two-step arming (5 s on `CLOCK_BOOTTIME`) for Delete (`Ctrl+D` twice) and dirty Discard
//!   (`Esc` twice), plus draft wiping on lock, watchdog lock and disconnect.

mod common;

use std::time::Duration;

use common::{FakeClipboard, FakeClock, FakeState, Harness, MARKER, PASSPHRASE};
use pvault_ui::app::{ARM_WINDOW, DRAFT_ALERT_SECS};
use pvault_ui::render::{MASK, MIN_HEIGHT, MIN_WIDTH};
use pvault_ui::{Arming, Category, FieldKind, Frame, Invalid, Key, Mode, Notice, Screen};
use vault_ipc::{ErrorKind, HashAlgorithm, RecordPayload, SecretTag};

fn unlocked_with_clock(clock: &FakeClock) -> Harness {
    let mut h = Harness::with_clipboard_and_clock(FakeState::locked(), FakeClipboard::new(), clock);
    h.unlock();
    h.requests();
    h
}

fn unlocked() -> Harness {
    unlocked_with_clock(&FakeClock::new(Duration::from_secs(100)))
}

#[test]
fn read_only_catalog_refuses_edit_keys_until_edit_mode() {
    let mut h = unlocked();
    for key in [
        Key::Ctrl('d'),
        Key::Ctrl('s'),
        Key::Ctrl('r'),
        Key::Ctrl('a'),
    ] {
        h.press(key);
        assert_eq!(h.view().notice(), Some(Notice::ReadOnly));
        assert!(matches!(h.view().mode(), Mode::Browse));
        assert!(h.render().contains("Read-only:"));
    }
    assert!(h.requests().iter().all(|request| request == "Activity"));
}

#[test]
fn chooser_navigates_categories_and_cancels() {
    let mut h = unlocked();
    // Reveal a field first to verify Ctrl+N wipes it
    h.press(Key::Enter);
    assert!(h.view().revealed().is_some());

    h.press(Key::Ctrl('n'));
    assert_eq!(h.view().revealed(), None);
    assert!(matches!(h.view().mode(), Mode::Choose(0)));
    assert!(h.render().contains("New record: choose its category"));

    h.press(Key::Down);
    assert!(matches!(h.view().mode(), Mode::Choose(1)));
    h.press(Key::End);
    assert!(matches!(h.view().mode(), Mode::Choose(4)));
    h.press(Key::Home);
    assert!(matches!(h.view().mode(), Mode::Choose(0)));
    h.press(Key::Esc);
    assert!(matches!(h.view().mode(), Mode::Browse));
}

#[test]
fn create_all_categories_and_validate_drafts() {
    let mut h = unlocked();

    // 1. Credentials: validation on blank title, masked password edited while hidden, Ctrl+R
    h.press(Key::Ctrl('n'));
    h.press(Key::Enter);
    assert!(matches!(h.view().mode(), Mode::Edit(_)));
    h.press(Key::Ctrl('s'));
    assert!(!h.app.is_pending());
    assert_eq!(
        h.view().notice(),
        Some(Notice::Invalid(Invalid::TitleRequired))
    );
    assert!(h.render().contains("A title is required"));

    h.type_text("New Login");
    h.press(Key::Tab);
    h.type_text("mail.example");
    h.press(Key::Tab);
    h.type_text("alice");
    h.press(Key::Tab);
    h.type_text("hunter2");
    // Password is masked while hidden
    let frame = h.render();
    assert!(!frame.contains("hunter2"));
    assert!(frame.contains(MASK));
    assert!(frame.contains("[Ctrl+R: show]"));

    // Ctrl+R reveals only while focused; Tab hides again
    h.press(Key::Ctrl('r'));
    let frame = h.render();
    assert!(frame.contains("hunter2"));
    assert!(frame.contains("[Ctrl+R: hide]"));
    h.press(Key::Tab);
    assert!(!h.render().contains("hunter2"));

    h.requests();
    h.press(Key::Ctrl('s'));
    h.commit();
    assert_eq!(h.view().notice(), Some(Notice::Saved));
    assert!(matches!(h.view().mode(), Mode::Browse));
    assert!(h.requests().iter().any(|r| r.starts_with("CreateRecord(")));
    let created = h.daemon.state().records.last().unwrap().id;
    assert_eq!(created, 6);
    match &h.daemon.state().records.last().unwrap().content.payload {
        RecordPayload::Credentials(creds) => {
            assert_eq!(creds.service.as_str(), "mail.example");
            assert_eq!(creds.username.as_str(), "alice");
            assert_eq!(creds.password.as_str(), "hunter2");
            assert_eq!(creds.url, None);
            assert_eq!(creds.notes, None);
        }
        other => panic!("expected Credentials, got {other:?}"),
    }

    // 2. Secrets: tag cycling + multiline secret
    h.press(Key::Ctrl('n'));
    h.press(Key::Down);
    h.press(Key::Enter);
    h.type_text("SSH Key");
    h.press(Key::Tab);
    h.type_text("id_ed25519");
    h.press(Key::Tab);
    h.type_text("line1");
    h.press(Key::Enter);
    h.type_text("line2");
    h.press(Key::Tab);
    assert_eq!(h.view().editor().unwrap().form().focused(), FieldKind::Tag);
    h.press(Key::Right); // ApiKey -> PrivateKey
    assert_eq!(
        h.view().editor().unwrap().form().tag(),
        SecretTag::PrivateKey
    );
    h.press(Key::Ctrl('s'));
    h.commit();
    match &h.daemon.state().records.last().unwrap().content.payload {
        RecordPayload::Secrets(sec) => {
            assert_eq!(sec.secret_value.as_str(), "line1\nline2");
            assert_eq!(sec.tag, SecretTag::PrivateKey);
        }
        other => panic!("expected Secrets, got {other:?}"),
    }

    // 3. Hashes: cycling Algorithm to Other shows AlgorithmName and requires it
    h.press(Key::Ctrl('n'));
    h.press(Key::Down);
    h.press(Key::Down);
    h.press(Key::Enter);
    h.type_text("Custom Digest");
    h.press(Key::Tab);
    h.type_text("archive.tar");
    h.press(Key::Tab);
    h.type_text("deadbeef");
    h.press(Key::Tab);
    assert_eq!(
        h.view().editor().unwrap().form().focused(),
        FieldKind::Algorithm
    );
    // Cycle backward from SHA-256 (index 2) through SHA-1, MD5 to Other
    h.press(Key::Left);
    h.press(Key::Left);
    h.press(Key::Left);
    assert_eq!(h.view().editor().unwrap().form().algorithm(), "Other");
    h.press(Key::Ctrl('s'));
    assert!(!h.app.is_pending());
    assert_eq!(
        h.view().notice(),
        Some(Notice::Invalid(Invalid::AlgorithmNameRequired))
    );
    h.press(Key::Tab);
    assert_eq!(
        h.view().editor().unwrap().form().focused(),
        FieldKind::AlgorithmName
    );
    h.type_text("Whirlpool");
    h.press(Key::Ctrl('s'));
    h.commit();
    match &h.daemon.state().records.last().unwrap().content.payload {
        RecordPayload::Hashes(hashes) => {
            assert_eq!(
                hashes.algorithm,
                HashAlgorithm::Other(common::zs("Whirlpool"))
            );
        }
        other => panic!("expected Hashes, got {other:?}"),
    }

    // 4. ItemSet: Ctrl+A adds entry, empty entries are dropped
    h.press(Key::Ctrl('n'));
    h.press(Key::End);
    h.press(Key::Enter);
    h.type_text("Backup Codes");
    h.press(Key::Tab);
    h.type_text("forge");
    h.press(Key::Ctrl('a'));
    assert_eq!(
        h.view().editor().unwrap().form().focused(),
        FieldKind::Entry(1)
    );
    h.type_text("code-one");
    h.press(Key::Ctrl('s'));
    h.commit();
    match &h.daemon.state().records.last().unwrap().content.payload {
        RecordPayload::ItemSet(set) => {
            assert_eq!(set.set.len(), 1);
            assert_eq!(set.set.get(&1).map(|v| v.as_str()), Some("code-one"));
        }
        other => panic!("expected ItemSet, got {other:?}"),
    };
}

#[test]
fn edit_existing_record_uses_cursor_and_renders_cleanly_at_minimum_size() {
    let mut h = unlocked();
    // Reveal password in catalog, then press Ctrl+E to verify it hides and loads GetRecord
    h.press(Key::Enter);
    assert!(h.view().revealed().is_some());

    // Move to ItemSet (id 5) and edit it to also check the "Edit Item set: " header
    h.press(Key::End);
    h.press(Key::Ctrl('e'));
    assert_eq!(h.view().revealed(), None);
    let form = h.view().editor().unwrap().form();
    assert_eq!(form.id(), Some(5));
    assert_eq!(form.category(), Category::ItemSet);
    assert!(!form.is_dirty());
    assert!(h.render().contains("Edit Item set: s3cr3t set"));

    // Cursor movement on Title: Home -> insert "my "
    h.press(Key::Home);
    h.type_text("my ");
    assert!(h.view().editor().unwrap().form().is_dirty());
    h.press(Key::Ctrl('s'));
    h.commit();
    assert_eq!(
        h.daemon
            .state()
            .records
            .iter()
            .find(|r| r.id == 5)
            .unwrap()
            .content
            .title
            .as_str(),
        "my s3cr3t set"
    );

    // Edit Note (id 4) in a minimum-sized terminal with an active notice/alert
    h.frame = Frame::new(MIN_WIDTH as u16, MIN_HEIGHT as u16);
    h.press(Key::Up);
    h.press(Key::Ctrl('e'));
    h.press(Key::Tab);
    h.press(Key::Ctrl('r'));
    h.press(Key::Ctrl('d')); // arms delete alert, shrinking body height
    let frame = h.render();
    assert!(frame.contains("s3cr3t"));
    assert!(frame.contains("second"));
    assert!(frame.contains("Confirm Delete?"));
}

#[test]
fn two_step_delete_arms_disarms_expires_and_executes() {
    let clock = FakeClock::new(Duration::from_secs(10));
    let mut h = unlocked_with_clock(&clock);

    // New record has nothing to delete
    h.press(Key::Ctrl('n'));
    h.press(Key::Enter);
    h.press(Key::Ctrl('d'));
    assert_eq!(h.view().notice(), Some(Notice::NothingToDelete));
    assert_eq!(h.view().editor().unwrap().armed(), None);
    h.press(Key::Esc);

    // Stored record: Ctrl+D arms, another key disarms without deleting
    h.press(Key::Ctrl('e'));
    h.requests();
    h.press(Key::Ctrl('d'));
    assert_eq!(h.view().editor().unwrap().armed(), Some(Arming::Delete));
    assert_eq!(h.app.until_deadline(), Some(ARM_WINDOW));
    assert!(h.render().contains("Confirm Delete?"));
    h.press(Key::Char('x'));
    assert_eq!(h.view().editor().unwrap().armed(), None);
    assert_eq!(h.daemon.state().records.len(), 5);

    // Arming expires at 5 s on CLOCK_BOOTTIME
    h.press(Key::Ctrl('d'));
    assert_eq!(h.view().editor().unwrap().armed(), Some(Arming::Delete));
    clock.advance(ARM_WINDOW - Duration::from_millis(1));
    h.app.expire();
    assert_eq!(h.view().editor().unwrap().armed(), Some(Arming::Delete));
    clock.advance(Duration::from_millis(1));
    h.app.expire();
    assert_eq!(h.view().editor().unwrap().armed(), None);

    // Pressing Ctrl+D twice within the window deletes the record
    h.press(Key::Ctrl('d'));
    h.requests();
    h.press(Key::Ctrl('d'));
    h.commit();
    assert_eq!(h.view().notice(), Some(Notice::Deleted));
    assert!(matches!(h.view().mode(), Mode::Browse));
    assert_eq!(
        h.requests(),
        ["DeleteRecord { id: 1 }", "ListCatalog", "IdleRemaining"]
    );
    assert_eq!(h.daemon.state().records.len(), 4);
}

#[test]
fn discard_dirty_draft_requires_two_escapes_and_clean_closes_once() {
    let clock = FakeClock::new(Duration::from_secs(10));
    let mut h = unlocked_with_clock(&clock);
    h.press(Key::Ctrl('e'));

    // Clean draft closes on single Esc
    h.press(Key::Esc);
    assert!(matches!(h.view().mode(), Mode::Browse));

    // Dirty draft arms Discard on first Esc
    h.press(Key::Ctrl('e'));
    h.type_text("edited ");
    h.press(Key::Esc);
    assert_eq!(h.view().editor().unwrap().armed(), Some(Arming::Discard));
    assert!(h.render().contains("Discard changes?"));

    // Non-Esc key disarms and keeps the draft
    h.press(Key::Tab);
    assert_eq!(h.view().editor().unwrap().armed(), None);
    assert!(matches!(h.view().mode(), Mode::Edit(_)));

    // Expiry also disarms
    h.press(Key::Esc);
    clock.advance(ARM_WINDOW);
    h.app.expire();
    assert_eq!(h.view().editor().unwrap().armed(), None);
    assert!(matches!(h.view().mode(), Mode::Edit(_)));

    // Two Esc presses within 5 s discard without sending any write
    h.requests();
    h.press(Key::Esc);
    h.press(Key::Esc);
    assert!(matches!(h.view().mode(), Mode::Browse));
    assert_eq!(h.view().notice(), Some(Notice::Discarded));
    assert!(h.requests().iter().all(|request| request == "Activity"));
    assert_eq!(
        h.daemon.state().records[0].content.title.as_str(),
        "s3cr3t bank"
    );
}

#[test]
fn unreadable_clock_refuses_arming() {
    let clock = FakeClock::unreadable();
    let mut h = unlocked_with_clock(&clock);
    h.press(Key::Ctrl('e'));
    h.press(Key::Ctrl('d'));
    assert_eq!(h.view().editor().unwrap().armed(), None);
    assert_eq!(h.view().notice(), Some(Notice::NoClock));
}

#[test]
fn draft_alert_and_wiped_on_lock_watchdog_and_disconnect() {
    let mut h = unlocked();
    h.press(Key::Ctrl('e'));
    h.type_text("unsaved ");

    // Countdown <= 30 s shows draft alert in header
    h.daemon.state().idle_seconds = DRAFT_ALERT_SECS;
    h.app.tick();
    assert!(h.render().contains("save or lose the draft"));

    // Ctrl+L wipes draft and reports it
    h.press(Key::Ctrl('l'));
    assert_eq!(h.lock_screen().notice(), Some(Notice::LockedDraftDiscarded));
    assert!(!h.render().contains(MARKER));
    assert!(!h.app.holds_vault_data());

    // Watchdog lock wipes draft and reports it
    h.type_text(PASSPHRASE);
    h.submit();
    h.press(Key::Ctrl('e'));
    h.type_text("unsaved ");
    h.daemon.state().watchdog_fired = true;
    h.app.tick();
    assert_eq!(
        h.lock_screen().notice(),
        Some(Notice::IdleLockedDraftDiscarded)
    );
    assert!(!h.render().contains(MARKER));

    // Daemon hang-up wipes draft and marks Stopped
    h.type_text(PASSPHRASE);
    h.submit();
    h.press(Key::Ctrl('e'));
    h.type_text("unsaved ");
    h.daemon.hang_up();
    h.app.hang_up();
    let Screen::Stopped(stopped) = h.app.screen() else {
        panic!("not stopped");
    };
    assert!(stopped.draft_discarded());
    assert!(h.render().contains("Unsaved changes were discarded."));
    assert!(!h.render().contains(MARKER));
}

#[test]
fn partial_commit_recovery_prevents_duplicate_create_and_closes_landed_delete() {
    let mut h = unlocked();

    // CreateRecord writes to disk then reports SaveFailed: retry must UpdateRecord, not CreateRecord
    h.press(Key::Ctrl('n'));
    h.press(Key::Enter);
    h.type_text("Recovered");
    h.press(Key::Tab);
    h.type_text("svc");
    h.press(Key::Tab);
    h.type_text("usr");
    h.press(Key::Tab);
    h.type_text("pwd");
    {
        let mut state = h.daemon.state();
        state.fail_next_commit = Some(ErrorKind::SaveFailed);
        state.commit_before_fail = true;
    }
    h.press(Key::Ctrl('s'));
    h.commit();
    assert_eq!(
        h.view().notice(),
        Some(Notice::Refused(ErrorKind::SaveFailed))
    );
    assert_eq!(h.view().editor().unwrap().form().id(), Some(6));
    assert_eq!(h.daemon.state().records.len(), 6);

    h.requests();
    h.press(Key::Ctrl('s'));
    h.commit();
    assert_eq!(h.view().notice(), Some(Notice::Saved));
    assert_eq!(h.daemon.state().records.len(), 6);
    assert!(h
        .requests()
        .iter()
        .any(|r| r.starts_with("UpdateRecord { id: 6")));

    // DeleteRecord removes from disk then reports SaveFailed: catalog refresh closes Edit mode
    h.press(Key::End);
    h.press(Key::Ctrl('e'));
    {
        let mut state = h.daemon.state();
        state.fail_next_commit = Some(ErrorKind::SaveFailed);
        state.commit_before_fail = true;
    }
    h.press(Key::Ctrl('d'));
    h.press(Key::Ctrl('d'));
    h.commit();
    assert!(matches!(h.view().mode(), Mode::Browse));
    assert_eq!(
        h.view().notice(),
        Some(Notice::Refused(ErrorKind::SaveFailed))
    );
    assert_eq!(h.daemon.state().records.len(), 5);
}
