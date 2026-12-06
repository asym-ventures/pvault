use std::error::Error;
use std::fmt;

/// Cryptographic errors produced in vault crypto operations
///
/// No variant carries key material, passphrases or plaintext, so `Debug` and `Display`
/// output is safe to log (`SEC-AUDIT-001`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// Os entropy source failed to generate random bytes
    RngFailure,

    /// KDF cost parameters fall outside the ADR-0004 bounds
    /// Unlock paths must report this to the user exactly like `DecryptionFailure`
    /// (ADR-0004, `FR-AUTH-004`)
    KdfParamsFailure,

    /// Internal key derivation failed
    KdfFailure,

    /// Plaintext handed to `encrypt` exceeds the ADR-0004 ciphertext length bound
    PayloadLengthFailure,

    /// Encryption failed
    EncryptionFailure,

    /// Decryption failed: wrong key, tampered header/ciphertext/tag or truncated input
    /// Deliberately generic, the cause is never disclosed (`FR-AUTH-004`, `INV-03`)
    DecryptionFailure,

    /// Provided buffer, key or nonce length does not match mandatory dimensions
    InvalidLengthFailure { expected: usize, actual: usize },
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::RngFailure => {
                write!(
                    f,
                    "Cryptography-error: OS entropy failed for random bytes generation"
                )
            }
            CryptoError::KdfParamsFailure => {
                write!(
                    f,
                    "Cryptography-error: Key derivation parameters out of bounds"
                )
            }
            CryptoError::KdfFailure => {
                write!(f, "Cryptography-error: Internal key derivation failed")
            }
            CryptoError::PayloadLengthFailure => {
                write!(f, "Cryptography-error: Payload exceeds maximum length")
            }
            CryptoError::EncryptionFailure => {
                write!(f, "Cryptography-error: Encryption failed")
            }
            CryptoError::DecryptionFailure => {
                write!(
                    f,
                    "Cryptography-error: Decryption failed (invalid key or data corruption)"
                )
            }
            CryptoError::InvalidLengthFailure { expected, actual } => {
                write!(
                    f,
                    "Cryptography-error: Invalid length, expected {expected}, received {actual}"
                )
            }
        }
    }
}

impl Error for CryptoError {}
