use std::error::Error;
use std::fmt;

use vault_crypto::CryptoError;

/// Errors produced while parsing, sealing, opening or (de)serializing a vault
///
/// No variant carries key material, passphrases or record contents, so `Debug` and `Display`
/// output is safe to log (`SEC-AUDIT-001`). The variants exist for tests and diagnostics:
/// unlock paths must report every header, length and authentication failure to the user as
/// the same generic failure (ADR-0004, `FR-AUTH-004`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatError {
    /// Input is shorter than the 73-byte header
    Truncated,

    /// Bytes `[0, 6)` are not `"PVAULT"`
    BadMagic,

    /// Envelope format version is not 1
    UnsupportedVersion,

    /// KDF algorithm ID is not 0 (Argon2id)
    UnsupportedKdf,

    /// Header KDF costs fall outside the ADR-0004 bounds
    KdfParamsOutOfBounds,

    /// Header ciphertext length exceeds the 64 MiB bound
    CiphertextTooLarge,

    /// Total length differs from `73 + ciphertext length + 16`: truncated or padded file
    LengthMismatch,

    /// AEAD verification failed: wrong key, or tampered header, ciphertext or tag
    AuthenticationFailure,

    /// Decrypted payload declares a schema version this build cannot read
    UnsupportedSchemaVersion,

    /// Decrypted payload is not a canonical v1 encoding
    MalformedPayload,

    /// Container to encode breaks an invariant: record ids must ascend strictly and stay
    /// below `next_id`
    InvalidContainer,

    /// Payload to encode or decode exceeds the 64 MiB ciphertext bound
    PayloadTooLarge,

    /// Crypto engine failure while sealing, such as OS entropy failure
    Crypto(CryptoError),
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FormatError::Truncated => write!(f, "Format-error: Vault header truncated"),
            FormatError::BadMagic => write!(f, "Format-error: Not a pvault file"),
            FormatError::UnsupportedVersion => {
                write!(f, "Format-error: Unsupported vault format version")
            }
            FormatError::UnsupportedKdf => {
                write!(f, "Format-error: Unsupported key derivation algorithm")
            }
            FormatError::KdfParamsOutOfBounds => {
                write!(f, "Format-error: Key derivation parameters out of bounds")
            }
            FormatError::CiphertextTooLarge => {
                write!(f, "Format-error: Ciphertext length exceeds maximum")
            }
            FormatError::LengthMismatch => {
                write!(f, "Format-error: Vault length does not match its header")
            }
            FormatError::AuthenticationFailure => {
                write!(
                    f,
                    "Format-error: Authentication failed (invalid key or data corruption)"
                )
            }
            FormatError::UnsupportedSchemaVersion => {
                write!(f, "Format-error: Unsupported record schema version")
            }
            FormatError::MalformedPayload => write!(f, "Format-error: Malformed record payload"),
            FormatError::InvalidContainer => {
                write!(f, "Format-error: Container violates record id invariants")
            }
            FormatError::PayloadTooLarge => {
                write!(f, "Format-error: Payload exceeds maximum length")
            }
            FormatError::Crypto(err) => write!(f, "Format-error: {err}"),
        }
    }
}

impl Error for FormatError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            FormatError::Crypto(err) => Some(err),
            _ => None,
        }
    }
}
