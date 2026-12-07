//! AC-3: the unlocked catalog is read-only and masked. No sensitive value is drawn or held
//! until revealed (`FR-UI-002`); Enter fetches exactly the focused field with one request, and
//! at most one value is revealed at a time (`FR-UI-003`); hiding it, changing the record or
//! filter, locking, the daemon's watchdog lock and a lost connection all wipe it; and nothing
//! that changes the vault is ever sent (`FR-UI-004`). `Debug` output never holds record content
//! (`SEC-AUDIT-001`)

mod common;

use common::{sample_fields, samples, zs, Body, FakeState, Harness, Sample, MARKER};
use pvault_ui::render::MASK;
use pvault_ui::{Key, Notice, Screen};
use vault_ipc::{ErrorKind, SecretField};

/// Moves the focus to `field` of record `id`
fn focus(h: &mut Harness, id: u64, field: SecretField) {
    for _ in 0..32 {
        if h.view().focused() == Some((id, field)) {
            return;
        }
        let selected = h.view().selected().map(|entry| entry.id);
        let key = match selected {
            Some(selected) if selected == id => Key::Tab,
            Some(selected) if selected > id => Key::Up,
            _ => Key::Down,
        };
        h.press(key);
    }
    panic!("cannot focus {field:?} of record {id}");
}

fn unlocked() -> Harness {
    let mut h = Harness::new(FakeState::locked());
    h.unlock();
    h.requests();
    h
}

/// Which sample values are drawn
fn drawn_values(h: &mut Harness) -> Vec<&'static str> {
    let frame = h.render();
    sample_fields()
        .into_iter()
        .map(|(_, _, value)| value)
        .filter(|value| frame.contains(value))
        .collect()
}

#[test]
fn every_sensitive_value_is_masked_until_revealed() {
    let mut h = unlocked();
    assert_eq!(h.view().entries().len(), 5);
    for sample in samples() {
        assert!(h.render().contains(&sample.title));
    }
    for (id, field, _) in sample_fields() {
        focus(&mut h, id, field);
        let frame = h.render();
        assert!(frame.contains(MASK));
        assert!(frame.contains("[Enter: show]"));
        assert_eq!(drawn_values(&mut h), Vec::<&str>::new());
        assert_eq!(h.view().revealed(), None);
    }
    // Moving around asked for nothing but activity
    assert!(h.requests().iter().all(|request| request == "Activity"));
}

#[test]
fn enter_reveals_exactly_the_focused_field() {
    let mut h = unlocked();
    for (id, field, value) in sample_fields() {
        focus(&mut h, id, field);
        h.requests();
        h.press(Key::Enter);
        assert_eq!(
            h.requests(),
            [
                format!("RevealField {{ id: {id}, field: {field:?} }}"),
                "IdleRemaining".to_owned()
            ]
        );
        assert_eq!(h.view().revealed(), Some((id, field)));
        assert_eq!(
            h.view().revealed_value(id, field).unwrap().lines().next(),
            Some(value)
        );
        assert_eq!(drawn_values(&mut h), [value]);
        assert!(h.render().contains("[Enter: hide]"));
    }
}

#[test]
fn one_value_is_revealed_at_a_time() {
    let mut h = unlocked();
    focus(&mut h, 1, SecretField::Password);
    h.press(Key::Enter);
    assert_eq!(drawn_values(&mut h), ["s3cr3t-pässwörd ✓"]);
    // Moving the focus keeps it; revealing another field wipes it first
    h.press(Key::Tab);
    assert_eq!(h.view().revealed(), Some((1, SecretField::Password)));
    h.press(Key::Enter);
    assert_eq!(h.view().revealed(), Some((1, SecretField::Notes)));
    assert_eq!(h.view().revealed_value(1, SecretField::Password), None);
    assert_eq!(drawn_values(&mut h), ["s3cr3t-credential-notes"]);
}

#[test]
fn a_multi_line_value_is_drawn_on_its_own_lines() {
    let mut h = unlocked();
    focus(&mut h, 4, SecretField::Content);
    h.press(Key::Enter);
    let frame = h.render();
    assert!(frame.contains("s3cr3t-note-line"));
    assert!(frame.contains("second line"));
    assert!(!frame.contains("s3cr3t-note-line\nsecond"));
}

#[test]
fn hiding_moving_filtering_and_locking_wipe_the_revealed_value() {
    let reveal = |h: &mut Harness| {
        focus(h, 1, SecretField::Password);
        h.press(Key::Enter);
        assert_eq!(drawn_values(h), ["s3cr3t-pässwörd ✓"]);
        h.requests();
    };
    let mut h = unlocked();

    // Enter again hides it, which only counts as activity
    reveal(&mut h);
    h.press(Key::Enter);
    assert_eq!(h.requests(), ["Activity"]);
    assert_eq!(h.view().revealed(), None);
    assert!(drawn_values(&mut h).is_empty());

    reveal(&mut h);
    h.press(Key::Down);
    assert_eq!(h.view().revealed(), None);
    assert!(drawn_values(&mut h).is_empty());

    reveal(&mut h);
    h.press(Key::Char('s'));
    assert_eq!(h.view().revealed(), None);
    assert!(drawn_values(&mut h).is_empty());
    h.press(Key::Esc);

    // Esc with no filter hides it too
    reveal(&mut h);
    h.press(Key::Esc);
    assert_eq!(h.view().revealed(), None);

    reveal(&mut h);
    h.press(Key::Ctrl('l'));
    assert!(matches!(h.app.screen(), Screen::Locked(_)));
    assert!(!h.render().contains(MARKER));
}

#[test]
fn the_watchdog_lock_and_a_lost_daemon_wipe_the_revealed_value() {
    let mut h = unlocked();
    focus(&mut h, 2, SecretField::SecretValue);
    h.press(Key::Enter);
    h.daemon.state().watchdog_fired = true;
    h.app.tick();
    assert!(!h.app.holds_vault_data());
    assert_eq!(h.lock_screen().notice(), Some(Notice::IdleLocked));
    let frame = h.render();
    assert!(!frame.contains(MARKER));
    assert!(frame.contains(&Notice::IdleLocked.to_string()));

    h.unlock();
    focus(&mut h, 2, SecretField::SecretValue);
    h.press(Key::Enter);
    h.daemon.hang_up();
    h.app.hang_up();
    assert!(!h.app.holds_vault_data());
    assert!(matches!(h.app.screen(), Screen::Stopped(_)));
    assert!(!h.render().contains(MARKER));
}

#[test]
fn nothing_that_changes_the_vault_is_ever_sent() {
    let mut h = unlocked();
    let keys = [
        Key::Char('e'),
        Key::Char('d'),
        Key::Char('n'),
        Key::Backspace,
        Key::Ctrl('e'),
        Key::Ctrl('d'),
        Key::Ctrl('n'),
        Key::Ctrl('s'),
        Key::Ctrl('x'),
        Key::Ctrl('v'),
        Key::Other,
        Key::Esc,
        Key::Down,
        Key::Enter,
        Key::Tab,
        Key::Enter,
        Key::Right,
        Key::Left,
        Key::BackTab,
        Key::PageDown,
        Key::PageUp,
        Key::End,
        Key::Enter,
        Key::Home,
        Key::Up,
        Key::Enter,
        Key::Enter,
    ];
    for key in keys {
        h.press(key);
        h.app.tick();
    }
    // Edit keys on a populated catalog refuse with ReadOnly and send nothing mutating
    for edit_key in [
        Key::Ctrl('d'),
        Key::Ctrl('s'),
        Key::Ctrl('r'),
        Key::Ctrl('a'),
    ] {
        h.press(edit_key);
        assert_eq!(h.view().notice(), Some(Notice::ReadOnly));
    }
    h.press(Key::Ctrl('l'));
    h.unlock();
    let allowed = [
        "Status",
        "Unlock { .. }",
        "ListCatalog",
        "IdleRemaining",
        "Activity",
        "Lock",
    ];
    for request in h.daemon.take_requests() {
        assert!(
            allowed.contains(&request.as_str()) || request.starts_with("RevealField "),
            "the UI sent {request}"
        );
    }
    // The records are as they were
    assert_eq!(h.view().entries().len(), 5);
}

#[test]
fn the_filter_searches_titles_and_clear_fields_ignoring_case() {
    let mut h = unlocked();
    let visible_ids = |h: &Harness| h.view().visible().map(|entry| entry.id).collect::<Vec<_>>();
    for (filter, ids) in [
        ("BANK", vec![1]),
        ("user", vec![1]),
        ("Example.ORG", vec![1]),
        ("ALGO", vec![3]),
        ("recovery", vec![5]),
        ("s3cr3t", vec![1, 2, 3, 4, 5]),
        // Masked values are not in the catalog, so they can never match
        ("api-key", vec![]),
        ("pässwörd", vec![]),
    ] {
        h.press(Key::Esc);
        h.type_text(filter);
        assert_eq!(visible_ids(&h), ids, "filter {filter:?}");
        let frame = h.render();
        assert!(frame.contains(&format!("{} of 5", ids.len())));
        if ids.is_empty() {
            assert!(frame.contains("No record matches the filter"));
        }
    }
    h.press(Key::Esc);
    assert_eq!(visible_ids(&h), [1, 2, 3, 4, 5]);
}

#[test]
fn a_field_that_vanished_shows_why() {
    let mut h = unlocked();
    focus(&mut h, 5, SecretField::Entry(7));
    h.daemon.state().records.truncate(4);
    h.press(Key::Enter);
    assert_eq!(h.view().revealed(), None);
    assert_eq!(
        h.view().notice(),
        Some(Notice::Refused(ErrorKind::NotFound))
    );
    assert!(h.render().contains(&ErrorKind::NotFound.to_string()));
    // The next key clears the message
    h.press(Key::Up);
    assert_eq!(h.view().notice(), None);
}

#[test]
fn debug_output_never_holds_record_content() {
    let mut h = unlocked();
    focus(&mut h, 1, SecretField::Password);
    h.press(Key::Enter);
    h.type_text("bank");
    focus(&mut h, 1, SecretField::Password);
    h.press(Key::Enter);
    assert!(h.view().revealed().is_some());
    let debug = format!("{:?} {:?} {:?}", h.app, h.view(), h.frame);
    assert!(!debug.contains(MARKER), "{debug}");
    assert!(!debug.contains("bank"), "{debug}");
}

#[test]
fn record_text_cannot_steer_the_terminal() {
    let mut records = samples();
    records[0].title = zs("evil\x1b]0;pwned\x07\x1b[2J title");
    records.push(Sample::new(
        "colours",
        Body::Notes {
            content: "s3cr3t\x1b[31m red\x1b[0m",
        },
    ));
    let mut h = Harness::new(FakeState::with_records(records));
    h.unlock();
    focus(&mut h, 6, SecretField::Content);
    h.press(Key::Enter);
    h.render();
    let out: &[u8] = &h.out;
    for injected in [&b"\x1b]0;"[..], b"\x07", b"\x1b[2J", b"\x1b[31m"] {
        assert!(
            !out.windows(injected.len()).any(|window| window == injected),
            "{injected:?} reached the terminal"
        );
    }
    // Control characters are drawn as U+FFFD instead
    assert!(h
        .frame
        .contains("evil\u{FFFD}]0;pwned\u{FFFD}\u{FFFD}[2J title"));
    assert!(h.frame.contains("s3cr3t\u{FFFD}[31m red\u{FFFD}[0m"));
}
