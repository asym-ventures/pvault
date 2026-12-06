//! Whole `vault.enc` file `header || ciphertext || tag` (ADR-0004): exact-length parsing,
//! and sealing/opening with the serialized header as AEAD associated data
//!
//! Key derivation stays with the caller, so the host RAM pre-flight check can run before
//! Argon2id allocates (`REL-SAFE-001`); this module only takes a derived `MasterKey`

use std::fmt;

use vault_crypto::{decrypt, encrypt, KdfParams, MasterKey, Nonce, Salt, TAG_LEN};

use crate::codec::{decode, encode};
use crate::container::VaultContainer;
use crate::error::FormatError;
use crate::header::{VaultHeader, HEADER_LEN};

/// Structurally valid vault file, not yet authenticated
pub struct Envelope<'a> {
    header: VaultHeader,
    aad: &'a [u8],
    sealed: &'a [u8],
}

impl<'a> Envelope<'a> {
    /// Validates an untrusted vault file without allocating: the header must be in bounds
    /// and the file exactly `73 + ciphertext length + 16` bytes long. The body is borrowed
    pub fn parse(file: &'a [u8]) -> Result<Self, FormatError> {
        let header = VaultHeader::parse(file)?;
        let ciphertext_len =
            usize::try_from(header.ciphertext_len()).map_err(|_| FormatError::LengthMismatch)?;
        if file.len() != HEADER_LEN + ciphertext_len + TAG_LEN {
            return Err(FormatError::LengthMismatch);
        }
        let (aad, sealed) = file.split_at(HEADER_LEN);
        Ok(Self {
            header,
            aad,
            sealed,
        })
    }

    /// Header fields, readable without unlocking (`OD-SEC-01`)
    pub fn header(&self) -> &VaultHeader {
        &self.header
    }

    /// Authenticates and decrypts the body under `key`, then decodes the payload
    ///
    /// The plaintext stays in pinned memory until decoded, and nothing is returned unless
    /// both the tag and the whole payload are valid (`INV-03`, `SEC-TAMPER-001`)
    pub fn open(&self, key: &MasterKey) -> Result<VaultContainer, FormatError> {
        let plaintext = decrypt(key, self.header.nonce(), self.aad, self.sealed)
            .map_err(|_| FormatError::AuthenticationFailure)?;
        decode(plaintext.as_bytes())
    }
}

impl fmt::Debug for Envelope<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Envelope")
            .field("header", &self.header)
            .finish_non_exhaustive()
    }
}

/// Encodes `container` and seals it into a complete vault file under a fresh random nonce
///
/// `kdf_params` and `salt` must be the ones `key` was derived with. The caller increments
/// `revision` on every commit (`OD-SEC-01`)
pub fn seal(
    key: &MasterKey,
    kdf_params: &KdfParams,
    salt: &Salt,
    revision: u64,
    container: &VaultContainer,
) -> Result<Vec<u8>, FormatError> {
    let plaintext = encode(container)?;
    let ciphertext_len =
        u32::try_from(plaintext.len()).map_err(|_| FormatError::PayloadTooLarge)?;
    let nonce = Nonce::generate().map_err(FormatError::Crypto)?;
    let header = VaultHeader::new(*kdf_params, salt.clone(), revision, nonce, ciphertext_len)?;

    let aad = header.to_bytes();
    let sealed = encrypt(key, &nonce, &aad, plaintext.as_bytes()).map_err(FormatError::Crypto)?;
    let mut file = Vec::with_capacity(HEADER_LEN + sealed.len());
    file.extend_from_slice(&aad);
    file.extend_from_slice(&sealed);
    Ok(file)
}
