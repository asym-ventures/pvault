//! AC-2 (clock): elapsed time keeps counting across host suspend, so an inactivity limit that
//! passed while the host slept is reached the moment it wakes (Threat Model Scenario 7). Driven
//! by an injected clock, with no sleeps; the real clock is checked against `/proc/uptime`

use std::cell::Cell;
use std::fs;
use std::io;
use std::time::Duration;

use vault_platform::{BootClock, Clock, ElapsedTimer, PlatformError};

const LIMIT: Duration = Duration::from_secs(300);

/// Hand-driven clock; `None` makes reads fail
#[derive(Debug)]
struct ManualClock(Cell<Option<Duration>>);

impl ManualClock {
    fn at(secs: u64) -> Self {
        Self(Cell::new(Some(Duration::from_secs(secs))))
    }

    fn advance(&self, secs: u64) {
        let now = self.0.get().expect("clock is failing");
        self.0.set(Some(now + Duration::from_secs(secs)));
    }

    fn set(&self, secs: u64) {
        self.0.set(Some(Duration::from_secs(secs)));
    }

    fn fail(&self) {
        self.0.set(None);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> io::Result<Duration> {
        self.0
            .get()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))
    }
}

#[test]
fn suspend_longer_than_the_limit_expires_on_wake() {
    let clock = ManualClock::at(10_000);
    let timer = ElapsedTimer::start(&clock).unwrap();
    clock.advance(20);
    assert!(!timer.has_elapsed(LIMIT));

    // The host sleeps for an hour: no event loop runs, yet the clock moves on
    clock.advance(3_600);
    assert!(timer.has_elapsed(LIMIT));
    assert_eq!(timer.elapsed(), Duration::from_secs(3_620));
    assert_eq!(timer.remaining(LIMIT), Duration::ZERO);
}

#[test]
fn limit_is_reached_exactly_at_300_seconds() {
    let clock = ManualClock::at(0);
    let timer = ElapsedTimer::start(&clock).unwrap();
    clock.advance(299);
    assert!(!timer.has_elapsed(LIMIT));
    assert_eq!(timer.remaining(LIMIT), Duration::from_secs(1));
    clock.advance(1);
    assert!(timer.has_elapsed(LIMIT));
}

#[test]
fn restart_on_input_resets_the_countdown() {
    let clock = ManualClock::at(500);
    let mut timer = ElapsedTimer::start(&clock).unwrap();
    clock.advance(299);
    timer.restart();
    clock.advance(299);
    assert!(!timer.has_elapsed(LIMIT));
    assert_eq!(timer.remaining(LIMIT), Duration::from_secs(1));
}

#[test]
fn clock_that_cannot_be_read_refuses_to_start() {
    let clock = ManualClock::at(0);
    clock.fail();
    match ElapsedTimer::start(&clock) {
        Err(PlatformError::Clock(err)) => assert_eq!(err.raw_os_error(), Some(libc::EINVAL)),
        other => panic!("expected Clock error, got {other:?}"),
    }
}

#[test]
fn clock_failure_mid_session_counts_as_expired() {
    let clock = ManualClock::at(0);
    let timer = ElapsedTimer::start(&clock).unwrap();
    clock.fail();
    assert_eq!(timer.elapsed(), Duration::MAX);
    assert!(timer.has_elapsed(LIMIT));
    assert_eq!(timer.remaining(LIMIT), Duration::ZERO);
}

#[test]
fn failed_restart_never_pushes_expiry_back() {
    let clock = ManualClock::at(0);
    let mut timer = ElapsedTimer::start(&clock).unwrap();
    clock.advance(200);
    clock.fail();
    timer.restart();
    clock.set(300);
    assert!(timer.has_elapsed(LIMIT));
}

#[test]
fn clock_going_backwards_counts_as_expired() {
    let clock = ManualClock::at(1_000);
    let timer = ElapsedTimer::start(&clock).unwrap();
    clock.set(999);
    assert_eq!(timer.elapsed(), Duration::MAX);
    assert!(timer.has_elapsed(LIMIT));
}

#[test]
fn boot_clock_is_available_and_never_goes_backwards() {
    let clock = BootClock::new().unwrap();
    let mut last = clock.now().unwrap();
    for _ in 0..1_000 {
        let now = clock.now().unwrap();
        assert!(now >= last);
        last = now;
    }
    let timer = ElapsedTimer::start(clock).unwrap();
    assert!(timer.elapsed() < Duration::from_secs(5));
    assert!(!timer.has_elapsed(LIMIT));
}

#[test]
fn boot_clock_matches_proc_uptime_which_counts_suspend() {
    // `/proc/uptime` is kernel boot time, suspend included. `CLOCK_MONOTONIC` would trail it by
    // every suspend since boot
    let before = BootClock::new().unwrap().now().unwrap();
    let uptime = fs::read_to_string("/proc/uptime").unwrap();
    let after = BootClock::new().unwrap().now().unwrap();

    let uptime = Duration::from_secs_f64(
        uptime
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<f64>()
            .unwrap(),
    );
    // `/proc/uptime` has 10 ms resolution
    let slack = Duration::from_millis(50);
    assert!(
        uptime + slack >= before && uptime <= after + slack,
        "boottime {before:?}..{after:?}, uptime {uptime:?}"
    );
}
