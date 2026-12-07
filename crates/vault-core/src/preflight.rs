//! The memory an unlock needs, checked against `/proc/meminfo` before key derivation starts
//! (`REL-SAFE-001`, Threat Model Scenario 3)
//!
//! Unlocking allocates the Argon2id matrix, then a pinned copy of the plaintext and the
//! decoded records. Decoded records take several times their encoded size, because every
//! string, record and item-set entry carries fixed `String`, `Vec` and `BTreeMap` overhead
//! (ADR-0005). Both come from the in-bounds header, so a hostile file can ask for at most
//! 2 GiB plus 16 x 64 MiB

use vault_crypto::KdfParams;
use vault_platform::{check_available_ram, MemInfoSource, PlatformError};

use crate::error::CoreError;

/// Bytes budgeted per ciphertext byte for the pinned plaintext copy and the decoded records
///
/// Measured worst cases (minimal records, one-byte item-set entries) stay near 11, with
/// allocator chunk overhead included
pub const DECODE_BUDGET_FACTOR: u64 = 16;

/// Bytes an unlock allocates: the KDF matrix plus the decode budget for `ciphertext_len`
pub fn unlock_requirement(kdf_params: &KdfParams, ciphertext_len: u32) -> u64 {
    u64::from(kdf_params.memory_kib()) * 1024 + u64::from(ciphertext_len) * DECODE_BUDGET_FACTOR
}

/// Fails closed: memory that is short or cannot be read stops derivation
pub(crate) fn check<M: MemInfoSource>(meminfo: &M, required: u64) -> Result<(), CoreError> {
    check_available_ram(meminfo, required).map_err(|err| match err {
        PlatformError::InsufficientMemory => CoreError::InsufficientMemory,
        _ => CoreError::MemoryUnverifiable,
    })
}
