//! AC-3: the live countdown shows the daemon's seconds and polling it never resets them
//! (`FR-UI-007`); every key while unlocked counts as user activity (`FR-LOCK-002`); Ctrl+L
//! locks in one action (`FR-LOCK-003`); the daemon's own watchdog lock is followed at once
//! (`FR-LOCK-001`); and a daemon that goes away ends the session, wiped, with R starting a new
//! one (`FR-LOCK-004`, ADR-0002 rev 0.2.0)

mod common;

use common::{FakeState, Harness, IDLE_LIMIT_SECS, MARKER, PASSPHRASE};
use pvault_ui::{Flow, Key, Notice, Screen};
use vault_ipc::VaultState;

fn unlocked() -> Harness {
    let mut h = Harness::new(FakeState::locked());
    h.unlock();
    h.requests();
    h
}

#[test]
fn the_countdown_shows_the_daemons_seconds_and_polls_do_not_reset_it() {
    let mut h = unlocked();
    assert_eq!(h.view().countdown(), Some(IDLE_LIMIT_SECS));
    assert!(h.render().contains("Auto-lock in 300 s"));
    for seconds in [123, 122, 1] {
        h.daemon.state().idle_seconds = seconds;
        h.app.tick();
        assert_eq!(h.requests(), ["IdleRemaining"]);
        assert_eq!(h.view().countdown(), Some(seconds));
        assert!(h.render().contains(&format!("Auto-lock in {seconds} s")));
        // The poll did not reset the daemon's countdown
        assert_eq!(h.daemon.state().idle_seconds, seconds);
    }
}

#[test]
fn every_key_while_unlocked_is_activity() {
    let mut h = unlocked();
    let keys = [
        Key::Down,
        Key::Up,
        Key::PageDown,
        Key::PageUp,
        Key::End,
        Key::Home,
        Key::Tab,
        Key::BackTab,
        Key::Right,
        Key::Left,
        Key::Char('x'),
        Key::Backspace,
        Key::Esc,
        Key::Other,
        Key::Ctrl('d'),
        Key::Ctrl('s'),
        Key::Ctrl('r'),
        Key::Ctrl('a'),
    ];
    for key in keys {
        h.daemon.state().idle_seconds = 42;
        h.app.tick();
        assert_eq!(h.view().countdown(), Some(42));
        h.requests();
        assert_eq!(h.press(key), Flow::Continue);
        assert_eq!(h.requests(), ["Activity"], "after {key:?}");
        assert_eq!(h.view().countdown(), Some(IDLE_LIMIT_SECS), "after {key:?}");
    }

    // A reveal counts on its own; hiding again is plain activity
    h.daemon.state().idle_seconds = 42;
    h.press(Key::Enter);
    assert_eq!(
        h.requests(),
        ["RevealField { id: 1, field: Password }", "IdleRemaining"]
    );
    assert_eq!(h.view().countdown(), Some(IDLE_LIMIT_SECS));
    h.press(Key::Enter);
    assert_eq!(h.requests(), ["Activity"]);

    // Opening Edit mode counts on its own; escaping a clean draft is plain activity
    h.daemon.state().idle_seconds = 42;
    h.press(Key::Ctrl('e'));
    assert_eq!(h.requests(), ["GetRecord { id: 1 }", "IdleRemaining"]);
    assert_eq!(h.view().countdown(), Some(IDLE_LIMIT_SECS));
    h.press(Key::Esc);
    assert_eq!(h.requests(), ["Activity"]);
}

#[test]
fn keys_on_the_lock_screen_send_nothing() {
    let mut h = Harness::new(FakeState::locked());
    h.requests();
    h.type_text(PASSPHRASE);
    for key in [
        Key::Tab,
        Key::Backspace,
        Key::Up,
        Key::Down,
        Key::Other,
        Key::Esc,
    ] {
        h.press(key);
    }
    assert!(h.requests().is_empty());
}

#[test]
fn ctrl_l_locks_in_one_action() {
    let mut h = unlocked();
    h.press(Key::Down);
    h.press(Key::Enter);
    h.requests();
    assert_eq!(h.press(Key::Ctrl('l')), Flow::Continue);
    assert_eq!(h.requests(), ["Lock", "Status"]);
    assert_eq!(h.daemon.state().vault, VaultState::Locked);
    assert!(!h.app.holds_vault_data());
    assert_eq!(h.lock_screen().notice(), Some(Notice::Locked));
    let frame = h.render();
    assert!(!frame.contains(MARKER));
    assert!(frame.contains("Unlock the vault"));

    // The lock control is on screen the whole time the vault is open
    h.unlock();
    assert!(h.render().contains("Ctrl+L lock"));
}

#[test]
fn the_daemons_watchdog_lock_is_followed_at_once() {
    // Seen by the countdown poll
    let mut h = unlocked();
    h.daemon.state().watchdog_fired = true;
    h.app.tick();
    assert_eq!(h.requests(), ["IdleRemaining", "Status"]);
    assert!(!h.app.holds_vault_data());
    assert_eq!(h.lock_screen().notice(), Some(Notice::IdleLocked));
    assert!(h
        .render()
        .contains("Locked after 5 minutes without activity"));

    // Seen by a key: the key does not take effect on a vault that is gone
    let mut h = unlocked();
    h.daemon.state().watchdog_fired = true;
    h.press(Key::Down);
    assert_eq!(h.requests(), ["Activity", "Status"]);
    assert!(!h.app.holds_vault_data());
    assert_eq!(h.lock_screen().notice(), Some(Notice::IdleLocked));

    // Seen by a reveal
    let mut h = unlocked();
    h.daemon.state().watchdog_fired = true;
    h.press(Key::Enter);
    assert!(!h.app.holds_vault_data());
    assert!(!h.render().contains(MARKER));
}

#[test]
fn a_daemon_that_hangs_up_stops_the_session_and_r_starts_a_new_one() {
    let mut h = unlocked();
    h.daemon.hang_up();
    // As the event loop does when the socket turns readable between requests
    h.app.hang_up();
    let Screen::Stopped(stopped) = h.app.screen() else {
        panic!("not stopped: {:?}", h.app);
    };
    assert!(stopped.reason().contains("closed the connection"));
    assert!(h.app.connection().is_none());
    let frame = h.render();
    assert!(frame.contains("The vault service stopped. Everything shown was cleared."));
    assert!(!frame.contains(MARKER));

    h.press(Key::Char('x'));
    assert!(matches!(h.app.screen(), Screen::Stopped(_)));
    h.press(Key::Char('r'));
    assert_eq!(h.daemon.connections(), 1);
    assert!(matches!(h.app.screen(), Screen::Locked(_)));
    h.unlock();
}

#[test]
fn a_request_to_a_daemon_that_is_gone_stops_the_session() {
    for poke in [
        (|h: &mut Harness| h.app.tick()) as fn(&mut Harness),
        |h| {
            h.press(Key::Down);
        },
        |h| {
            h.press(Key::Enter);
        },
        |h| {
            h.press(Key::Ctrl('l'));
        },
    ] {
        let mut h = unlocked();
        h.daemon.hang_up();
        poke(&mut h);
        assert!(matches!(h.app.screen(), Screen::Stopped(_)), "{:?}", h.app);
        assert!(!h.app.holds_vault_data());
        assert!(!h.render().contains(MARKER));
    }

    // While locked too
    let mut h = Harness::new(FakeState::locked());
    h.daemon.hang_up();
    h.type_text(PASSPHRASE);
    h.submit();
    assert!(matches!(h.app.screen(), Screen::Stopped(_)));
}

#[test]
fn ctrl_q_and_ctrl_c_quit_from_every_screen() {
    for quit in [Key::Ctrl('q'), Key::Ctrl('c')] {
        let mut h = Harness::new(FakeState::locked());
        assert_eq!(h.press(quit), Flow::Quit);
        h.unlock();
        assert_eq!(h.press(quit), Flow::Quit);
        h.type_text("bank");
        assert_eq!(h.press(quit), Flow::Quit);
        h.daemon.hang_up();
        h.app.hang_up();
        assert_eq!(h.press(quit), Flow::Quit);
        assert_eq!(h.press(Key::Char('q')), Flow::Quit);
    }
}

#[test]
fn a_daemon_that_still_reports_the_vault_open_is_told_to_lock() {
    let mut h = unlocked();
    // The lock request was lost, as far as the lock screen can tell
    h.press(Key::Ctrl('l'));
    h.daemon.state().vault = VaultState::Unlocked;
    h.requests();
    for _ in 0..pvault_ui::app::STATUS_REFRESH_TICKS {
        h.app.tick();
    }
    assert_eq!(h.requests(), ["Status", "Lock"]);
    assert_eq!(h.daemon.state().vault, VaultState::Locked);
}
