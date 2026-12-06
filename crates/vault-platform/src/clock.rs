//! Suspend-aware elapsed time for the inactivity watchdog (Threat Model Scenario 7, ADR-0001)
//!
//! On Linux, `CLOCK_MONOTONIC`, and with it `std::time::Instant`, stops while the host is
//! suspended, so a vault left unlocked over a suspend would wake with its idle time short by the
//! whole sleep. [`BootClock`] reads `CLOCK_BOOTTIME`, which keeps counting through suspend. There
//! is deliberately no `CLOCK_MONOTONIC` fallback: a host without `CLOCK_BOOTTIME` must not unlock

use std::io;
use std::time::Duration;

use crate::error::PlatformError;
use crate::sys;

/// A time source that never goes backwards and keeps advancing while the host is suspended
pub trait Clock {
    /// Time since the clock's fixed origin
    fn now(&self) -> io::Result<Duration>;
}

impl<C: Clock + ?Sized> Clock for &C {
    fn now(&self) -> io::Result<Duration> {
        (**self).now()
    }
}

/// `CLOCK_BOOTTIME`: time since boot, including time spent suspended
#[derive(Debug, Clone, Copy)]
pub struct BootClock {
    _probed: (),
}

impl BootClock {
    /// Reads the clock once to prove the kernel provides it (Linux 2.6.39 and later)
    ///
    /// Fails with [`PlatformError::Clock`] otherwise, and the vault must then refuse to unlock
    pub fn new() -> Result<Self, PlatformError> {
        sys::boottime().map_err(PlatformError::Clock)?;
        Ok(Self { _probed: () })
    }
}

impl Clock for BootClock {
    fn now(&self) -> io::Result<Duration> {
        sys::boottime()
    }
}

/// Time since a start point, suspend included, that fails towards expiry
///
/// A clock that cannot be read, or that reads earlier than the start, reports
/// [`Duration::MAX`] elapsed, so any inactivity limit counts as reached and the vault locks
#[derive(Debug)]
pub struct ElapsedTimer<C: Clock = BootClock> {
    clock: C,
    start: Duration,
}

impl<C: Clock> ElapsedTimer<C> {
    /// Starts timing from now; fails with [`PlatformError::Clock`] if the clock cannot be read
    pub fn start(clock: C) -> Result<Self, PlatformError> {
        let start = clock.now().map_err(PlatformError::Clock)?;
        Ok(Self { clock, start })
    }

    /// Starts again from now, as on user input (`FR-LOCK-002`)
    ///
    /// If the clock cannot be read the previous start is kept, so a failure can only bring
    /// expiry closer, never push it back
    pub fn restart(&mut self) {
        if let Ok(now) = self.clock.now() {
            self.start = now;
        }
    }

    /// Time since the start, including any time the host spent suspended
    pub fn elapsed(&self) -> Duration {
        self.clock
            .now()
            .ok()
            .and_then(|now| now.checked_sub(self.start))
            .unwrap_or(Duration::MAX)
    }

    /// Whether `limit` has been reached, e.g. the 300-second inactivity lock (`FR-LOCK-001`)
    pub fn has_elapsed(&self, limit: Duration) -> bool {
        self.elapsed() >= limit
    }

    /// Time left until `limit`, zero once reached, e.g. for the live countdown (`FR-UI-007`)
    pub fn remaining(&self, limit: Duration) -> Duration {
        limit.saturating_sub(self.elapsed())
    }
}
