use zeroize::{Zeroize, ZeroizeOnDrop};

use super::fill_random;
use crate::error::CryptoError;

/// 128-bit Argon2id salt, stored in the vault header (ADR-0004, offset 21)
///
/// Not secret, but wiped on drop together with the rest of the derivation state (`SEC-MEM-003`)
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Salt([u8; Salt::LEN]);

impl Salt {
    pub const LEN: usize = 16;

    /// Generates a fresh random salt, used when a vault is created or its passphrase changes
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; Self::LEN];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Wraps a salt parsed from an existing vault header
    pub fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}
