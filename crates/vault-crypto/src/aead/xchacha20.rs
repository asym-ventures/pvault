use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Key, Tag, XChaCha20Poly1305, XNonce};

use crate::error::CryptoError;
use crate::memory::MasterKey;
use crate::random::Nonce;

/// Poly1305 authentication tag length
pub const TAG_LEN: usize = 16;

/// Encrypts `buffer` in place and returns the detached tag over `aad` and the ciphertext
pub(crate) fn seal_in_place(
    key: &MasterKey,
    nonce: &Nonce,
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_LEN], CryptoError> {
    let tag = cipher(key)
        .encrypt_in_place_detached(XNonce::from_slice(nonce.as_bytes()), aad, buffer)
        .map_err(|_| CryptoError::EncryptionFailure)?;
    Ok(tag.into())
}

/// Verifies `tag` over `aad` and `buffer`, then decrypts `buffer` in place
///
/// The keystream is applied only after the constant-time tag check passes, so on failure
/// `buffer` still holds ciphertext and no plaintext is ever produced (`INV-03`)
pub(crate) fn open_in_place(
    key: &MasterKey,
    nonce: &Nonce,
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), CryptoError> {
    cipher(key)
        .decrypt_in_place_detached(
            XNonce::from_slice(nonce.as_bytes()),
            aad,
            buffer,
            Tag::from_slice(tag),
        )
        .map_err(|_| CryptoError::DecryptionFailure)
}

/// The cipher keeps its own copy of the key and wipes it on drop (`ZeroizeOnDrop`)
fn cipher(key: &MasterKey) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(Key::from_slice(key.as_bytes()))
}
