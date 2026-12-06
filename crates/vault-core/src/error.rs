use std::error::Error;
use std::fmt;
use std::io;

use vault_crypto::CryptoError;
use vault_format::FormatError;
use vault_ipc::ErrorKind;
use vault_storage::StorageError;

use crate::state::{Event, SessionState};

/// Errors produced by a vault session
///
/// No variant carries a passphrase, keyfile bytes, key or record content: wrapped errors hold
/// fixed reasons and OS error codes only, so `Debug` and `Display` output is safe to log
/// (`SEC-AUDIT-001`). [`CoreError::kind`] is what `pvault-ui` is told
#[derive(Debug)]
pub enum CoreError {
    /// Unlock failed: wrong passphrase, wrong, missing or unexpected keyfile, or a vault file
    /// that is unreadable, truncated, tampered, malformed or out of bounds. The cause is
    /// deliberately dropped, so every such failure is identical down to its `Debug` output
    /// (`FR-AUTH-004`, ADR-0004)
    AuthenticationFailed,

    /// Available memory is below what unlocking needs plus the platform headroom; key
    /// derivation did not start (`REL-SAFE-001`)
    InsufficientMemory,

    /// Available memory could not be read; key derivation did not start (`REL-SAFE-001`)
    MemoryUnverifiable,

    /// `CLOCK_BOOTTIME` could not be read, so the watchdog cannot be armed and the vault stays
    /// locked (ADR-0001)
    ClockUnavailable,

    /// The request needs an unlocked vault, including after the watchdog locked it
    VaultLocked,

    /// The session machine does not allow `event` in state `from`; nothing changed
    InvalidTransition { from: SessionState, event: Event },

    /// Unlock was requested, but the directory holds no vault
    NoVault,

    /// Create was requested, but the directory already holds a vault or its backup
    VaultExists,

    /// No record with that id, or the record has no such field
    NotFound,

    /// The next record id or revision would overflow `u64`
    Exhausted,

    /// Creating a vault failed in the crypto engine: OS entropy or key derivation
    Crypto(CryptoError),

    /// Encoding or sealing failed, for example a payload over 64 MiB. Nothing was written and
    /// memory was rolled back
    Seal(FormatError),

    /// The save failed before the swap: `vault.enc` is unchanged and memory was rolled back
    /// (ADR-0006)
    Storage(StorageError),

    /// `vault.enc` already holds the change, but the directory `fsync` failed, so it may not
    /// survive a power loss. Memory keeps the change and its revision, matching the file
    /// (ADR-0006)
    Unsynced(io::Error),
}

impl CoreError {
    /// The plain-language kind sent to `pvault-ui`
    ///
    /// Every credential and vault-file failure is the one `AuthenticationFailed`; only the
    /// memory pre-flight has kinds of its own, without figures (`FR-AUTH-003`, `FR-AUTH-004`)
    pub fn kind(&self) -> ErrorKind {
        match self {
            CoreError::AuthenticationFailed => ErrorKind::AuthenticationFailed,
            CoreError::InsufficientMemory => ErrorKind::InsufficientMemory,
            CoreError::MemoryUnverifiable => ErrorKind::MemoryUnverifiable,
            CoreError::VaultLocked
            | CoreError::InvalidTransition {
                from: SessionState::Locked,
                ..
            } => ErrorKind::VaultLocked,
            CoreError::InvalidTransition { .. }
            | CoreError::NoVault
            | CoreError::VaultExists
            | CoreError::Exhausted => ErrorKind::InvalidRequest,
            CoreError::NotFound => ErrorKind::NotFound,
            CoreError::Seal(_) | CoreError::Storage(_) | CoreError::Unsynced(_) => {
                ErrorKind::SaveFailed
            }
            CoreError::ClockUnavailable | CoreError::Crypto(_) => ErrorKind::Internal,
        }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::AuthenticationFailed => write!(f, "Core-error: Authentication failed"),
            CoreError::InsufficientMemory => {
                write!(f, "Core-error: Not enough free memory to unlock safely")
            }
            CoreError::MemoryUnverifiable => {
                write!(f, "Core-error: Free memory could not be checked")
            }
            CoreError::ClockUnavailable => {
                write!(f, "Core-error: Suspend-aware clock unavailable")
            }
            CoreError::VaultLocked => write!(f, "Core-error: Vault is locked"),
            CoreError::InvalidTransition { from, event } => {
                write!(f, "Core-error: {event:?} is not allowed while {from:?}")
            }
            CoreError::NoVault => write!(f, "Core-error: No vault exists yet"),
            CoreError::VaultExists => write!(f, "Core-error: A vault already exists"),
            CoreError::NotFound => write!(f, "Core-error: No such record or field"),
            CoreError::Exhausted => {
                write!(f, "Core-error: Record id or revision counter exhausted")
            }
            CoreError::Crypto(err) => write!(f, "Core-error: Vault creation failed: {err}"),
            CoreError::Seal(err) => write!(f, "Core-error: Sealing the vault failed: {err}"),
            CoreError::Storage(err) => write!(f, "Core-error: {err}"),
            CoreError::Unsynced(err) => write!(
                f,
                "Core-error: Change written but not confirmed durable (directory sync failed): {err}"
            ),
        }
    }
}

impl Error for CoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            CoreError::Crypto(err) => Some(err),
            CoreError::Seal(err) => Some(err),
            CoreError::Storage(err) => Some(err),
            CoreError::Unsynced(err) => Some(err),
            _ => None,
        }
    }
}
