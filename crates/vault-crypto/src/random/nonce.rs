use super::fill_random;
use crate::error::CryptoError;

/// 192-bit XChaCha20-Poly1305 nonce, stored in the vault header (ADR-0004, offset 45)
///
/// The 192-bit width makes random generation safe for every commit; a nonce MUST never be
/// reused with the same key, so generate a fresh one for every encryption
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nonce([u8; Nonce::LEN]);

impl Nonce {
    pub const LEN: usize = 24;

    /// Generates a fresh random nonce for one encryption
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; Self::LEN];
        fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Wraps a nonce parsed from an existing vault header
    pub fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}
