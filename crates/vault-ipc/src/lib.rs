//! Framing and typed messages between `pvaultd` and `pvault-ui` (ADR-0002, ADR-0003).
//!
//! - [`frame`]: length-prefixed frames over a blocking byte stream, bounded before any
//!   allocation, with clean end of stream told apart from a frame cut short.
//! - [`message`]: the request and response catalogue, status and failure kinds.
//! - [`record`]: editable record content, mirroring the ADR-0005 variants.
//! - [`catalog`]: masked catalog summaries and single-field references (`FR-UI-002`,
//!   `FR-UI-003`).
//!
//! The wire encoding itself is private and documented in `codec.rs`.
//!
//! This crate depends on no other pvault crate, so `pvault-ui` can link it without pulling in
//! `vault-crypto`, `vault-format`, `vault-storage` or `vault-core` (ADR-0003). It opens no
//! sockets of its own and has no network dependencies (`SEC-OFFLINE-001`): callers hand it a
//! connected `UnixStream`. Every string that crosses the wire, and every frame buffer, wipes
//! itself before it is freed (`SEC-MEM-003`).

#![forbid(unsafe_code)]

pub mod catalog;
mod codec;
pub mod error;
pub mod frame;
pub mod message;
pub mod record;

pub use catalog::{CatalogEntry, RecordSummary, SecretField};
pub use codec::{Message, PROTOCOL_VERSION};
pub use error::IpcError;
pub use frame::{read_message, write_message, MAX_FRAME_LEN, SOCKET_FILE_NAME};
pub use message::{
    ErrorKind, KeyfilePath, MemoryState, Request, Response, StatusReport, VaultState,
    MAX_KEYFILE_PATH_LEN,
};
pub use record::{
    Credentials, HashAlgorithm, Hashes, ItemSet, Notes, RecordContent, RecordPayload, SecretTag,
    Secrets,
};
