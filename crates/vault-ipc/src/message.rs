//! The request and response catalogue between `pvault-ui` and `pvaultd` (ADR-0002)
//!
//! `pvault-ui` sends a [`Request`] and `pvaultd` answers each with exactly one [`Response`],
//! in order. Nothing on the wire names KDF parameters, memory figures or algorithm IDs:
//! progress and failures are coarse, plain-language states (`FR-AUTH-003`), and every unlock
//! failure is the same [`ErrorKind::AuthenticationFailed`] (`FR-AUTH-004`).
//!
//! Secret fields are `Zeroizing` and wipe themselves when the message is dropped
//! (`SEC-MEM-003`). `Debug` prints variant names, ids and states, never secrets or record
//! contents (`SEC-AUDIT-001`)

use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::catalog::{CatalogEntry, SecretField};
use crate::error::IpcError;
use crate::record::RecordContent;

/// Longest keyfile path accepted: Linux `PATH_MAX` (4096) less its terminating NUL
pub const MAX_KEYFILE_PATH_LEN: usize = 4095;

/// Sent by `pvault-ui`
#[derive(PartialEq, Eq)]
pub enum Request {
    /// Vault and host-memory state, for the locked screen (`REL-SAFE-001`). Answered with
    /// [`Response::Status`]
    Status,

    /// Creates a vault where none exists and leaves it unlocked. Answered with
    /// [`Response::Unlocked`]
    CreateVault {
        passphrase: Zeroizing<String>,
        keyfile: Option<KeyfilePath>,
    },

    /// Unlocks the existing vault. Answered with [`Response::Unlocked`]; the UI shows a fixed
    /// "Decrypting..." while it waits (`FR-AUTH-003`)
    Unlock {
        passphrase: Zeroizing<String>,
        keyfile: Option<KeyfilePath>,
    },

    /// Masked summaries of every record (`FR-UI-002`). Answered with [`Response::Catalog`]
    ListCatalog,

    /// One masked field's plaintext, to display (`FR-UI-003`). Answered with
    /// [`Response::FieldValue`]
    RevealField { id: u64, field: SecretField },

    /// One masked field's plaintext, for the clipboard without unmasking it on screen
    /// (`FR-CLIP-001`). Answered with [`Response::FieldValue`]
    CopyField { id: u64, field: SecretField },

    /// A record's full content, to fill the edit form (`FR-UI-005`). Answered with
    /// [`Response::Record`]
    GetRecord { id: u64 },

    /// Adds a record; `pvaultd` assigns its id and timestamps. Answered with
    /// [`Response::RecordCreated`]
    CreateRecord(RecordContent),

    /// Replaces a record's title and payload. Answered with [`Response::Done`]
    UpdateRecord { id: u64, content: RecordContent },

    /// Deletes a record, sent only after the UI's two-step confirmation (`FR-UI-006`).
    /// Answered with [`Response::Done`]
    DeleteRecord { id: u64 },

    /// Locks at once (`FR-LOCK-003`). Answered with [`Response::Done`]
    Lock,

    /// Seconds left before the inactivity lock, for the live countdown (`FR-UI-007`). Does not
    /// reset the countdown. Answered with [`Response::IdleRemaining`]
    IdleRemaining,

    /// The user pressed a key, moved the pointer or navigated: resets the inactivity countdown
    /// (`FR-LOCK-002`). Answered with [`Response::IdleRemaining`]
    Activity,
}

impl Request {
    /// Whether `pvaultd` must reset the inactivity countdown on this request (`FR-LOCK-002`)
    ///
    /// Every request but the two polls is a user action. Polls must not count, or a UI that
    /// refreshes its countdown would keep the vault unlocked forever (`INV-05`)
    pub fn is_user_activity(&self) -> bool {
        !matches!(self, Request::Status | Request::IdleRemaining)
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Request::Status => f.write_str("Status"),
            Request::CreateVault { .. } => f.write_str("CreateVault { .. }"),
            Request::Unlock { .. } => f.write_str("Unlock { .. }"),
            Request::ListCatalog => f.write_str("ListCatalog"),
            Request::RevealField { id, field } => f
                .debug_struct("RevealField")
                .field("id", id)
                .field("field", field)
                .finish(),
            Request::CopyField { id, field } => f
                .debug_struct("CopyField")
                .field("id", id)
                .field("field", field)
                .finish(),
            Request::GetRecord { id } => f.debug_struct("GetRecord").field("id", id).finish(),
            Request::CreateRecord(content) => f.debug_tuple("CreateRecord").field(content).finish(),
            Request::UpdateRecord { id, content } => f
                .debug_struct("UpdateRecord")
                .field("id", id)
                .field("content", content)
                .finish(),
            Request::DeleteRecord { id } => f.debug_struct("DeleteRecord").field("id", id).finish(),
            Request::Lock => f.write_str("Lock"),
            Request::IdleRemaining => f.write_str("IdleRemaining"),
            Request::Activity => f.write_str("Activity"),
        }
    }
}

/// Sent by `pvaultd`, one per request
#[derive(PartialEq, Eq)]
pub enum Response {
    Status(StatusReport),

    /// The vault is open: unlocked, or created and unlocked
    Unlocked,

    /// Masked summaries, ids strictly ascending
    Catalog(Vec<CatalogEntry>),

    /// One revealed or copied field
    FieldValue(Zeroizing<String>),

    /// One record's content, for the edit form
    Record(RecordContent),

    RecordCreated {
        id: u64,
    },

    /// The request succeeded and returns nothing: update, delete or lock
    Done,

    /// Seconds left before the inactivity lock
    IdleRemaining {
        seconds: u32,
    },

    Error(ErrorKind),
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Response::Status(report) => f.debug_tuple("Status").field(report).finish(),
            Response::Unlocked => f.write_str("Unlocked"),
            Response::Catalog(entries) => f.debug_tuple("Catalog").field(entries).finish(),
            Response::FieldValue(_) => f.write_str("FieldValue(..)"),
            Response::Record(content) => f.debug_tuple("Record").field(content).finish(),
            Response::RecordCreated { id } => {
                f.debug_struct("RecordCreated").field("id", id).finish()
            }
            Response::Done => f.write_str("Done"),
            Response::IdleRemaining { seconds } => f
                .debug_struct("IdleRemaining")
                .field("seconds", seconds)
                .finish(),
            Response::Error(kind) => f.debug_tuple("Error").field(kind).finish(),
        }
    }
}

/// What the locked screen shows before unlocking: no figures, parameters or algorithms
/// (`FR-AUTH-003`, `REL-SAFE-001`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusReport {
    pub vault: VaultState,
    pub memory: MemoryState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultState {
    /// No vault file yet: the UI offers [`Request::CreateVault`]
    Missing,
    Locked,
    Unlocked,
}

/// Host memory as the pre-flight check sees it (`REL-SAFE-001`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryState {
    /// Enough free memory to derive the key
    Sufficient,

    /// Too little free memory: unlocking would be refused
    Insufficient,

    /// Free memory could not be read, so unlocking would be refused
    Unverifiable,
}

/// Why `pvaultd` refused or failed a request. Each kind displays a plain-language reason fit
/// to show the user as it is
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// Wrong passphrase, wrong or unreadable keyfile, or a tampered or malformed vault file,
    /// deliberately indistinguishable (`FR-AUTH-004`, ADR-0004)
    AuthenticationFailed,

    /// Too little free memory to derive the key; derivation did not start (`REL-SAFE-001`)
    InsufficientMemory,

    /// Free memory could not be checked; derivation did not start (`REL-SAFE-001`)
    MemoryUnverifiable,

    /// The request needs an unlocked vault
    VaultLocked,

    /// No record with that id, or the record has no such field
    NotFound,

    /// The request does not fit the vault's current state, such as creating a vault that
    /// already exists
    InvalidRequest,

    /// The change could not be committed to storage (ADR-0006)
    SaveFailed,

    /// Any other failure inside `pvaultd`
    Internal,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            ErrorKind::AuthenticationFailed => {
                "Could not unlock. Check the passphrase and keyfile, or the vault file may be damaged"
            }
            ErrorKind::InsufficientMemory => {
                "Not enough free memory to unlock safely. Close other programs and try again"
            }
            ErrorKind::MemoryUnverifiable => {
                "Free memory could not be checked, so unlocking was stopped to keep this computer stable"
            }
            ErrorKind::VaultLocked => "The vault is locked",
            ErrorKind::NotFound => "That record or field no longer exists",
            ErrorKind::InvalidRequest => "That action is not available right now",
            ErrorKind::SaveFailed => "The change could not be saved",
            ErrorKind::Internal => "Something went wrong in the vault service",
        };
        f.write_str(reason)
    }
}

/// Where `pvaultd` reads the optional keyfile from (`FR-AUTH-001`)
///
/// The keyfile's bytes never cross the socket: `pvaultd` reads them itself (Threat Model
/// §3.2). The path is absolute, because the daemon's working directory is not the UI's,
/// non-empty, free of NUL bytes and at most [`MAX_KEYFILE_PATH_LEN`] bytes. It need not be
/// UTF-8. It is wiped on drop and never printed
#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct KeyfilePath(Zeroizing<Vec<u8>>);

impl KeyfilePath {
    pub fn new(path: impl AsRef<Path>) -> Result<Self, IpcError> {
        Self::from_bytes(path.as_ref().as_os_str().as_bytes())
    }

    /// Validates before copying, so a rejected path is never allocated
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, IpcError> {
        let valid = bytes.first() == Some(&b'/')
            && bytes.len() <= MAX_KEYFILE_PATH_LEN
            && !bytes.contains(&0);
        if !valid {
            return Err(IpcError::InvalidKeyfilePath);
        }
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }

    pub fn as_path(&self) -> &Path {
        Path::new(OsStr::from_bytes(&self.0))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for KeyfilePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyfilePath(..)")
    }
}
