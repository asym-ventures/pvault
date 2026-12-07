//! Process-wide hardening, applied before the daemon reads anything (ADR-0001, `SEC-MEM-002`,
//! `SEC-AUDIT-001`)
//!
//! Core dumps are off and same-user processes can no longer ptrace the daemon or read its
//! memory through `/proc`. Each of these steps fails closed: the daemon refuses to start.
//!
//! Pinning every page with `mlockall(MCL_CURRENT | MCL_FUTURE)` is attempted only when
//! `RLIMIT_MEMLOCK` is unlimited. Under a finite limit, such as the usual 8 MiB, `MCL_FUTURE`
//! would make every allocation past the limit fail, the Argon2id matrix (19 MiB or more)
//! included, so no vault could ever unlock. The key, passphrase, keyfile and decrypted payload
//! buffer are pinned by vault-crypto either way; decoded records and the matrix are then
//! wiped but not pinned (ADR-0001 rev 0.3.0)

use crate::error::{DaemonError, HardeningStep};
use crate::sys;

/// Owner-only permissions on anything the daemon creates, the socket included
pub const UMASK: u32 = 0o077;

/// What hardening achieved beyond the mandatory steps
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hardening {
    /// Whether every present and future page is pinned in RAM
    pub memory_locked: bool,
}

/// Sets the umask, turns off dumps and core files, forbids privilege gain on `execve` and pins
/// all memory when the limit allows it
pub fn harden_process() -> Result<Hardening, DaemonError> {
    sys::set_umask(UMASK);
    sys::set_not_dumpable().map_err(|source| DaemonError::Hardening {
        step: HardeningStep::NotDumpable,
        source,
    })?;
    sys::disable_core_dumps().map_err(|source| DaemonError::Hardening {
        step: HardeningStep::NoCoreDumps,
        source,
    })?;
    sys::set_no_new_privs().map_err(|source| DaemonError::Hardening {
        step: HardeningStep::NoNewPrivileges,
        source,
    })?;
    let memory_locked =
        sys::raise_memlock_limit().unwrap_or(false) && sys::lock_all_memory().is_ok();
    Ok(Hardening { memory_locked })
}
