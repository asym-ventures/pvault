use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::locked::LockedRegion;
use crate::error::CryptoError;

/// 256-bit vault key derived by Argon2id, used as the XChaCha20-Poly1305 key for `vault.enc`
///
/// Lives on dedicated `mlock`-pinned pages and is overwritten with `0x00` on drop
/// (`SEC-MEM-002`, `SEC-MEM-003`); `Debug` is redacted (`SEC-AUDIT-001`)
pub struct MasterKey(LockedRegion);

impl MasterKey {
    pub const LEN: usize = 32;

    /// Takes a byte slice of unknown length, anything but 32 bytes is rejected
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::LEN {
            return Err(CryptoError::InvalidLengthFailure {
                expected: Self::LEN,
                actual: bytes.len(),
            });
        }
        Ok(Self(LockedRegion::copy_from(bytes)))
    }

    /// All-zero key on pinned pages, filled in place by the KDF so the key never
    /// touches unpinned memory
    pub(crate) fn zeroed() -> Self {
        Self(LockedRegion::zeroed(Self::LEN))
    }

    pub(crate) fn as_mut_bytes(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }

    /// Allow read-only view for other functions
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        self.0
            .as_slice()
            .try_into()
            .expect("MasterKey region holds exactly LEN bytes")
    }

    /// Whether the kernel pinned the key's pages; policy on `false` belongs to the caller
    pub fn is_locked(&self) -> bool {
        self.0.is_locked()
    }
}

impl Zeroize for MasterKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// The underlying `LockedRegion` wipes itself on drop
impl ZeroizeOnDrop for MasterKey {}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}
