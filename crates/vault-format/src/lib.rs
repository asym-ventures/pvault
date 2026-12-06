//! PVAULT v1 file format for pvault (ADR-0003, ADR-0004, ADR-0005).
//!
//! - [`header`]: the fixed 73-byte authenticated header, bounds-checked before any allocation.
//! - [`envelope`]: exact-length file parsing, and sealing/opening with the header as AAD.
//! - [`container`]: the `VaultContainer` data model and its five record variants.
//! - [`codec`]: canonical binary serialization of the decrypted payload.
//!
//! This crate performs no file I/O, networking or IPC: callers hand it bytes and get bytes back.

#![forbid(unsafe_code)]

pub mod codec;
pub mod container;
pub mod envelope;
pub mod error;
pub mod header;

pub use codec::{decode, encode, SCHEMA_VERSION};
pub use container::{
    Credentials, HashAlgorithm, Hashes, ItemSet, Notes, Record, RecordPayload, SecretTag, Secrets,
    VaultContainer,
};
pub use envelope::{seal, Envelope};
pub use error::FormatError;
pub use header::{VaultHeader, HEADER_LEN, MAX_CIPHERTEXT_LEN};
