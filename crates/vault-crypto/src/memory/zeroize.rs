use std::fmt;

use ::zeroize::{Zeroize, ZeroizeOnDrop};

use super::locked::LockedRegion;
use crate::error::CryptoError;

/// Variable-length secret on `mlock`-pinned pages that self-wipes with `0x00` when dropped
///
/// Used for master passphrase inputs and decrypted AEAD payloads; `Debug` is redacted and
/// does not reveal the length (`SEC-AUDIT-001`)
pub struct SecretBytes(LockedRegion);

impl SecretBytes {
    /// Copies `bytes` into pinned memory; the caller remains responsible for wiping its source
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self(LockedRegion::copy_from(bytes))
    }

    /// Zero-filled pinned buffer for callers to fill in place via `as_mut_bytes`, so the
    /// secret never passes through unpinned memory; `len` must already be bounded by the caller
    pub fn zeroed(len: usize) -> Self {
        Self(LockedRegion::zeroed(len))
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub fn len(&self) -> usize {
        self.0.as_slice().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the kernel pinned the buffer's pages; policy on `false` belongs to the caller
    pub fn is_locked(&self) -> bool {
        self.0.is_locked()
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// The underlying `LockedRegion` wipes itself on drop
impl ZeroizeOnDrop for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

/// Optional 256-bit second factor (`FR-AUTH-001`), mixed into Argon2id as its native
/// `secret` input (ADR-0004)
///
/// Supplied externally at unlock and never persisted by pvault; lives on `mlock`-pinned
/// pages and self-wipes with `0x00` when dropped
pub struct Keyfile(LockedRegion);

impl Keyfile {
    pub const LEN: usize = 32;

    /// Takes raw keyfile bytes, anything but exactly 32 bytes is rejected
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::LEN {
            return Err(CryptoError::InvalidLengthFailure {
                expected: Self::LEN,
                actual: bytes.len(),
            });
        }
        Ok(Self(LockedRegion::copy_from(bytes)))
    }

    /// All-zero keyfile on pinned pages, to read the keyfile straight into via `as_mut_bytes`
    pub fn zeroed() -> Self {
        Self(LockedRegion::zeroed(Self::LEN))
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }

    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        self.0
            .as_slice()
            .try_into()
            .expect("Keyfile region holds exactly LEN bytes")
    }

    /// Whether the kernel pinned the keyfile's pages; policy on `false` belongs to the caller
    pub fn is_locked(&self) -> bool {
        self.0.is_locked()
    }
}

impl Zeroize for Keyfile {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// The underlying `LockedRegion` wipes itself on drop
impl ZeroizeOnDrop for Keyfile {}

impl fmt::Debug for Keyfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Keyfile([REDACTED])")
    }
}
