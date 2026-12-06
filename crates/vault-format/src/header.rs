//! Fixed 73-byte little-endian `PVAULT` v1 header (ADR-0004)
//!
//! | Offset | Size | Field |
//! | ---: | ---: | :--- |
//! | 0 | 6 | Magic `"PVAULT"` |
//! | 6 | 2 | Format version (`u16`) = 1 |
//! | 8 | 1 | KDF algorithm ID (`u8`) = 0 (Argon2id) |
//! | 9 | 4 | KDF memory cost, KiB (`u32`) |
//! | 13 | 4 | KDF time cost (`u32`) |
//! | 17 | 4 | KDF parallelism (`u32`) |
//! | 21 | 16 | KDF salt |
//! | 37 | 8 | Monotonic revision counter (`u64`) |
//! | 45 | 24 | AEAD nonce |
//! | 69 | 4 | Ciphertext length (`u32`) |
//!
//! All fields are fixed width, so parsing reads stack arrays only: every bound is enforced
//! before anything is allocated (Threat Model Scenario 3)

use vault_crypto::{KdfParams, Nonce, Salt, MAX_PAYLOAD_LEN};

use crate::error::FormatError;

/// Header length; bytes `[0, 73)` are the AEAD associated data
pub const HEADER_LEN: usize = 73;
pub const MAGIC: [u8; 6] = *b"PVAULT";
pub const FORMAT_VERSION: u16 = 1;
pub const KDF_ARGON2ID: u8 = 0;
/// 64 MiB, the ADR-0004 ciphertext bound
pub const MAX_CIPHERTEXT_LEN: u32 = 64 * 1024 * 1024;

const _: () = assert!(MAX_CIPHERTEXT_LEN as usize == MAX_PAYLOAD_LEN);

const VERSION_AT: usize = 6;
const KDF_ID_AT: usize = 8;
const MEMORY_AT: usize = 9;
const TIME_AT: usize = 13;
const PARALLELISM_AT: usize = 17;
const SALT_AT: usize = 21;
const REVISION_AT: usize = 37;
const NONCE_AT: usize = 45;
const CIPHERTEXT_LEN_AT: usize = 69;

/// Parsed and bounds-checked v1 header
///
/// A `VaultHeader` value is always in bounds: KDF costs are held as `KdfParams` and the
/// ciphertext length never exceeds 64 MiB. Nothing in it is secret, and it is readable
/// without unlocking, so the revision counter can be checked against a recorded value
/// (`OD-SEC-01`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultHeader {
    kdf_params: KdfParams,
    salt: Salt,
    revision: u64,
    nonce: Nonce,
    ciphertext_len: u32,
}

impl VaultHeader {
    /// Assembles a header for sealing; rejects a ciphertext length above 64 MiB
    pub fn new(
        kdf_params: KdfParams,
        salt: Salt,
        revision: u64,
        nonce: Nonce,
        ciphertext_len: u32,
    ) -> Result<Self, FormatError> {
        if ciphertext_len > MAX_CIPHERTEXT_LEN {
            return Err(FormatError::CiphertextTooLarge);
        }
        Ok(Self {
            kdf_params,
            salt,
            revision,
            nonce,
            ciphertext_len,
        })
    }

    /// Parses and validates the header from the first 73 bytes of untrusted `bytes`
    ///
    /// Trailing bytes are ignored, so a header-only read works; use `Envelope::parse` to
    /// validate a whole file. Allocates nothing
    pub fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        let header: &[u8; HEADER_LEN] = bytes
            .get(..HEADER_LEN)
            .and_then(|prefix| prefix.try_into().ok())
            .ok_or(FormatError::Truncated)?;

        if header[..VERSION_AT] != MAGIC {
            return Err(FormatError::BadMagic);
        }
        if u16::from_le_bytes(field(header, VERSION_AT)) != FORMAT_VERSION {
            return Err(FormatError::UnsupportedVersion);
        }
        if header[KDF_ID_AT] != KDF_ARGON2ID {
            return Err(FormatError::UnsupportedKdf);
        }
        let kdf_params = KdfParams::new(
            u32::from_le_bytes(field(header, MEMORY_AT)),
            u32::from_le_bytes(field(header, TIME_AT)),
            u32::from_le_bytes(field(header, PARALLELISM_AT)),
        )
        .map_err(|_| FormatError::KdfParamsOutOfBounds)?;

        Self::new(
            kdf_params,
            Salt::from_bytes(field(header, SALT_AT)),
            u64::from_le_bytes(field(header, REVISION_AT)),
            Nonce::from_bytes(field(header, NONCE_AT)),
            u32::from_le_bytes(field(header, CIPHERTEXT_LEN_AT)),
        )
    }

    /// Serializes the header; these bytes are the AEAD associated data
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut header = [0u8; HEADER_LEN];
        header[..VERSION_AT].copy_from_slice(&MAGIC);
        header[VERSION_AT..KDF_ID_AT].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        header[KDF_ID_AT] = KDF_ARGON2ID;
        header[MEMORY_AT..TIME_AT].copy_from_slice(&self.kdf_params.memory_kib().to_le_bytes());
        header[TIME_AT..PARALLELISM_AT].copy_from_slice(&self.kdf_params.time_cost().to_le_bytes());
        header[PARALLELISM_AT..SALT_AT]
            .copy_from_slice(&self.kdf_params.parallelism().to_le_bytes());
        header[SALT_AT..REVISION_AT].copy_from_slice(self.salt.as_bytes());
        header[REVISION_AT..NONCE_AT].copy_from_slice(&self.revision.to_le_bytes());
        header[NONCE_AT..CIPHERTEXT_LEN_AT].copy_from_slice(self.nonce.as_bytes());
        header[CIPHERTEXT_LEN_AT..].copy_from_slice(&self.ciphertext_len.to_le_bytes());
        header
    }

    pub fn kdf_params(&self) -> &KdfParams {
        &self.kdf_params
    }

    pub fn salt(&self) -> &Salt {
        &self.salt
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn nonce(&self) -> &Nonce {
        &self.nonce
    }

    pub fn ciphertext_len(&self) -> u32 {
        self.ciphertext_len
    }
}

/// Copies the `N`-byte field at `offset`; offsets are constants inside the 73-byte array
fn field<const N: usize>(header: &[u8; HEADER_LEN], offset: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&header[offset..offset + N]);
    out
}
