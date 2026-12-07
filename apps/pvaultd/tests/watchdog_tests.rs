//! AC-2: the event loop itself enforces the 300-second inactivity lock, with no request needed,
//! resets it only on user activity, and fails closed when the clock breaks (`FR-LOCK-001`,
//! `FR-LOCK-002`, `INV-05`, `ACC-LOCK-01`, ADR-0001 rev 0.2.0, Threat Model Scenario 7)
//!
//! Time moves only on the injected clock and each round of the loop is one `step`, so nothing
//! here waits for real time except the tick test, which bounds a wait from above

mod common;

use std::io::Write;
use std::time::{Duration, Instant};

use common::{fast_tuning, frame_of, Harness};
use pvaultd::{Exit, Fault, Tuning};
use vault_core::{SessionState, IDLE_LIMIT};
use vault_ipc::{ErrorKind, Request, Response, VaultState};
use vault_platform::ExpectedPeer;

const NANO: Duration = Duration::from_nanos(1);

fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

const IDLE_LOCK_LINE: &str = "locked: 300 s without user activity";

#[test]
fn the_loop_locks_at_exactly_300_seconds_without_a_request() {
    let Some(mut h) = Harness::new("the_loop_locks_at_exactly_300_seconds_without_a_request")
    else {
        return;
    };
    let mut ui = h.with_samples();
    assert_eq!(IDLE_LIMIT, secs(300));

    h.clock.advance(secs(300) - NANO);
    assert_eq!(h.step(), None);
    assert_eq!(h.daemon.state(), SessionState::ReadOnly);

    h.clock.advance(NANO);
    assert_eq!(h.step(), None);
    assert_eq!(h.daemon.state(), SessionState::Locked);
    assert_eq!(h.log.count(IDLE_LOCK_LINE), 1);

    // The UI stays connected and sees a locked vault
    assert!(h.daemon.has_client());
    assert_eq!(
        h.call(&mut ui, &Request::ListCatalog),
        Response::Error(ErrorKind::VaultLocked)
    );
    match h.call(&mut ui, &Request::Status) {
        Response::Status(report) => assert_eq!(report.vault, VaultState::Locked),
        other => panic!("expected a status, got {other:?}"),
    }
    assert_eq!(h.log.count(IDLE_LOCK_LINE), 1);
}

#[test]
fn a_request_after_the_limit_is_refused_and_locks_first() {
    let Some(mut h) = Harness::new("a_request_after_the_limit_is_refused_and_locks_first") else {
        return;
    };
    let mut ui = h.with_samples();
    // Resume from suspend: the limit passed while nothing ran
    h.clock.advance(secs(3600));
    for request in [
        Request::Activity,
        Request::RevealField {
            id: 1,
            field: vault_ipc::SecretField::Password,
        },
    ] {
        assert_eq!(
            h.call(&mut ui, &request),
            Response::Error(ErrorKind::VaultLocked)
        );
    }
    assert_eq!(h.daemon.state(), SessionState::Locked);
    assert_eq!(h.log.count(IDLE_LOCK_LINE), 1);
}

#[test]
fn polls_never_reset_the_countdown() {
    let Some(mut h) = Harness::new("polls_never_reset_the_countdown") else {
        return;
    };
    let mut ui = h.with_samples();
    h.clock.advance(secs(200));
    assert_eq!(
        h.call(&mut ui, &Request::IdleRemaining),
        Response::IdleRemaining { seconds: 100 }
    );
    assert!(matches!(
        h.call(&mut ui, &Request::Status),
        Response::Status(_)
    ));
    h.clock.advance(secs(99) + Duration::from_millis(500));
    // Rounded up: half a second left still shows 1
    assert_eq!(
        h.call(&mut ui, &Request::IdleRemaining),
        Response::IdleRemaining { seconds: 1 }
    );
    h.clock.advance(Duration::from_millis(500));
    assert_eq!(h.step(), None);
    assert_eq!(h.daemon.state(), SessionState::Locked);
}

#[test]
fn user_activity_resets_the_countdown() {
    let Some(mut h) = Harness::new("user_activity_resets_the_countdown") else {
        return;
    };
    let mut ui = h.with_samples();
    for request in [
        Request::Activity,
        Request::ListCatalog,
        Request::GetRecord { id: 1 },
    ] {
        h.clock.advance(secs(299));
        h.call(&mut ui, &request);
        assert_eq!(
            h.call(&mut ui, &Request::IdleRemaining),
            Response::IdleRemaining { seconds: 300 },
            "{request:?}"
        );
    }
    h.clock.advance(secs(299));
    assert_eq!(h.step(), None);
    assert_eq!(h.daemon.state(), SessionState::ReadOnly);
}

#[test]
fn a_failing_clock_locks_on_the_next_tick() {
    let Some(mut h) = Harness::new("a_failing_clock_locks_on_the_next_tick") else {
        return;
    };
    let _ui = h.with_samples();
    h.clock.set_failing(true);
    assert_eq!(h.step(), None);
    assert_eq!(h.daemon.state(), SessionState::Locked);
    assert_eq!(h.log.count(IDLE_LOCK_LINE), 1);
}

#[test]
fn a_failing_clock_keeps_the_vault_closed() {
    let Some(mut h) = Harness::new("a_failing_clock_keeps_the_vault_closed") else {
        return;
    };
    let mut ui = h.connect();
    h.clock.set_failing(true);
    assert_eq!(
        h.call(&mut ui, &common::create_vault()),
        Response::Error(ErrorKind::Internal)
    );
    assert_eq!(h.daemon.state(), SessionState::Locked);
}

#[test]
fn the_loop_wakes_when_the_limit_is_due_even_with_a_long_tick() {
    let tuning = Tuning {
        tick: secs(60),
        ..fast_tuning()
    };
    let Some(mut h) = Harness::with(
        "the_loop_wakes_when_the_limit_is_due_even_with_a_long_tick",
        ExpectedPeer::current_user(),
        tuning,
    ) else {
        return;
    };
    let _ui = h.with_samples();
    h.clock.advance(secs(300) - Duration::from_millis(20));
    // The injected clock does not move while `poll` waits, so the round ends after about 20 ms
    // of real time instead of the 60 s tick, and the limit is not reached yet
    let started = Instant::now();
    assert_eq!(h.step(), None);
    assert!(started.elapsed() < secs(30), "waited for the whole tick");
    assert_eq!(h.daemon.state(), SessionState::ReadOnly);
}

#[test]
fn a_stalled_frame_cannot_hold_the_vault_open_past_the_limit() {
    let tuning = Tuning {
        frame_deadline: secs(60),
        ..fast_tuning()
    };
    let Some(mut h) = Harness::with(
        "a_stalled_frame_cannot_hold_the_vault_open_past_the_limit",
        ExpectedPeer::current_user(),
        tuning,
    ) else {
        return;
    };
    let mut ui = h.with_samples();
    // 50 ms of the 300 s are left when half a frame arrives and nothing more does
    h.clock.advance(secs(300) - Duration::from_millis(50));
    ui.write_all(&frame_of(&Request::ListCatalog)[..5]).unwrap();
    let started = Instant::now();
    assert_eq!(h.step(), Some(Exit::ConnectionLost(Fault::Stalled)));
    assert!(
        started.elapsed() < secs(30),
        "waited for the whole frame deadline"
    );
    assert_eq!(h.daemon.state(), SessionState::Locked);
}
