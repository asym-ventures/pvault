use super::xchacha20::{open_in_place, seal_in_place, TAG_LEN};
use crate::error::CryptoError;
use crate::memory::{MasterKey, SecretBytes};
use crate::random::Nonce;

/// Largest payload accepted for encryption or decryption: 64 MiB (ADR-0004 ciphertext bound)
pub const MAX_PAYLOAD_LEN: usize = 64 * 1024 * 1024;

/// Encrypts `plaintext` into the ADR-0004 body layout `ciphertext || tag` (offsets 73, 73+N)
///
/// `aad` is the caller's serialized header `[0, 73)`: authenticated but not encrypted, which
/// binds every header field to the ciphertext. `nonce` MUST be fresh for every call under
/// the same key
pub fn encrypt(
    key: &MasterKey,
    nonce: &Nonce,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if plaintext.len() > MAX_PAYLOAD_LEN {
        return Err(CryptoError::PayloadLengthFailure);
    }
    // Encrypt in pinned memory, so no plaintext copy ever lands on an unpinned page
    let mut buffer = SecretBytes::from_slice(plaintext);
    let tag = seal_in_place(key, nonce, aad, buffer.as_mut_bytes())?;

    let mut sealed = Vec::with_capacity(buffer.len() + TAG_LEN);
    sealed.extend_from_slice(buffer.as_bytes());
    sealed.extend_from_slice(&tag);
    Ok(sealed)
}

/// Authenticates and decrypts an ADR-0004 body `ciphertext || tag` into pinned memory
///
/// A mismatch in key, nonce, `aad`, ciphertext or tag, and input shorter than a tag or longer
/// than the 64 MiB bound, all yield the same generic `DecryptionFailure` and no plaintext
/// (`INV-03`, `FR-AUTH-004`). The length bound is enforced before anything is allocated
pub fn decrypt(
    key: &MasterKey,
    nonce: &Nonce,
    aad: &[u8],
    sealed: &[u8],
) -> Result<SecretBytes, CryptoError> {
    let ciphertext_len = sealed
        .len()
        .checked_sub(TAG_LEN)
        .filter(|&len| len <= MAX_PAYLOAD_LEN)
        .ok_or(CryptoError::DecryptionFailure)?;
    let (ciphertext, tag) = sealed.split_at(ciphertext_len);
    let tag: &[u8; TAG_LEN] = tag.try_into().map_err(|_| CryptoError::DecryptionFailure)?;

    let mut plaintext = SecretBytes::from_slice(ciphertext);
    open_in_place(key, nonce, aad, plaintext.as_mut_bytes(), tag)?;
    Ok(plaintext)
}
