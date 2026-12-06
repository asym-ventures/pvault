//! Linux x86-64 host hooks for pvault (ADR-0002, ADR-0003).
//!
//! - [`memory`]: `/proc/meminfo` `MemAvailable` parser and the pre-flight RAM guard
//!   (`REL-SAFE-001`).
//! - [`clock`]: `CLOCK_BOOTTIME` elapsed timer that keeps counting while the host is suspended
//!   (Threat Model Scenario 7).
//! - [`peer`]: `SO_PEERCRED` peer credentials of a connected Unix stream (ADR-0002).
//! - [`runtime_dir`]: the private `/run/user/<UID>/pvault` directory on tmpfs (ADR-0002).
//! - [`mount`]: whether a keyfile shares the vault's filesystem (`OD-SEC-04`, Scenario 12).
//!
//! This crate depends on no other pvault crate (ADR-0003), never sees secrets, opens no network
//! sockets and writes nothing outside the runtime directory (`SEC-OFFLINE-001`,
//! `PORT-CLEAN-001`). Every `unsafe` FFI call lives in one private module.

#![deny(unsafe_code)]

pub mod clock;
pub mod error;
pub mod memory;
pub mod mount;
pub mod peer;
pub mod runtime_dir;
mod sys;

pub use clock::{BootClock, Clock, ElapsedTimer};
pub use error::{PeerMismatch, PlatformError, RuntimeDirIssue};
pub use memory::{
    check_available_ram, mem_available, parse_mem_available, MemInfoSource, ProcMemInfo,
    HEADROOM_BYTES, MAX_MEMINFO_LEN, MAX_MEMINFO_LINE_LEN,
};
pub use mount::{keyfile_location, KeyfileLocation};
pub use peer::{verified_peer, ExpectedPeer, PeerCredentials};
pub use runtime_dir::{RuntimeDir, RUNTIME_DIR_MODE, RUNTIME_DIR_NAME};
