//! Crash-resilient storage of the encrypted vault file for pvault (ADR-0003, ADR-0006).
//!
//! - [`VaultStorage`]: holds an exclusive `flock` on the vault directory for its lifetime, runs
//!   startup recovery, loads `vault.enc` and replaces it through the atomic write-replace cycle.
//! - [`Recovery`]: what startup recovery found and discarded.
//! - [`StorageError`]: lock, file-type, size and per-step I/O failures.
//!
//! This crate handles encrypted bytes only: callers hand it a sealed envelope and get bytes back.
//! It never inspects, decrypts or logs them, and performs no networking or IPC (`INV-01`, `INV-04`).

#![deny(unsafe_code)]

pub mod error;
#[cfg(feature = "fault-injection")]
pub mod fault;
#[cfg(not(feature = "fault-injection"))]
mod fault;
mod file;
mod lock;
pub mod recovery;
pub mod storage;

pub use error::{SaveStep, StorageError};
pub use recovery::{Orphan, Recovery, VaultState};
pub use storage::{
    VaultStorage, BACKUP_FILE, BACKUP_TEMP_FILE, MAX_FILE_LEN, TEMP_FILE, VAULT_FILE,
};
