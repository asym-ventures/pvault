//! Pure cryptographic engine for pvault (ADR-0003, ADR-0004).
//!
//! - [`kdf`]: Argon2id key derivation with bounded cost parameters and native keyfile mixing.
//! - [`aead`]: XChaCha20-Poly1305 authenticated encryption with caller-supplied header AAD.
//! - [`random`]: OS CSPRNG salts and nonces.
//! - [`memory`]: `mlock`-pinned, zeroize-on-drop secret buffers.
//!
//! This crate performs no file I/O, networking or IPC: callers hand it bytes and get bytes back.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod aead;
pub mod error;
pub mod kdf;
pub mod memory;
pub mod random;

pub use aead::{decrypt, encrypt, MAX_PAYLOAD_LEN, TAG_LEN};
pub use error::CryptoError;
pub use kdf::{derive_key, KdfParams};
pub use memory::{Keyfile, MasterKey, SecretBytes};
pub use random::{Nonce, Salt};
