use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroizing;

use super::params::KdfParams;
use crate::error::CryptoError;
use crate::memory::{Keyfile, MasterKey, SecretBytes};
use crate::random::Salt;

/// Derives the 256-bit vault key from the passphrase and optional keyfile (`FR-AUTH-001`)
///
/// The keyfile is passed as Argon2id's native `secret` input rather than concatenated with
/// the passphrase (ADR-0004), so a wrong passphrase and a wrong or missing keyfile surface
/// identically downstream (`FR-AUTH-004`)
///
/// `params` are bounds-checked by construction, the memory-hard matrix is reserved fallibly
/// only after that, and it is wiped before release (`SEC-MEM-003`); `argon2`'s own
/// `hash_password_into` would leave it on the heap. The matrix (19 MiB - 2 GiB) is not
/// `mlock`ed, as that exceeds the default 8 MiB `RLIMIT_MEMLOCK`: swap and core-dump exposure
/// during derivation is left to process-level hardening in `pvaultd`
pub fn derive_key(
    passphrase: &SecretBytes,
    keyfile: Option<&Keyfile>,
    salt: &Salt,
    params: &KdfParams,
) -> Result<MasterKey, CryptoError> {
    let argon2_params = Params::new(
        params.memory_kib(),
        params.time_cost(),
        params.parallelism(),
        Some(MasterKey::LEN),
    )
    .map_err(|_| CryptoError::KdfFailure)?;
    let block_count = argon2_params.block_count();

    let argon2 = match keyfile {
        Some(keyfile) => Argon2::new_with_secret(
            keyfile.as_bytes(),
            Algorithm::Argon2id,
            Version::V0x13,
            argon2_params,
        )
        .map_err(|_| CryptoError::KdfFailure)?,
        None => Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params),
    };

    let mut blocks: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    blocks
        .try_reserve_exact(block_count)
        .map_err(|_| CryptoError::KdfFailure)?;
    blocks.resize(block_count, Block::default());

    let mut key = MasterKey::zeroed();
    argon2
        .hash_password_into_with_memory(
            passphrase.as_bytes(),
            salt.as_bytes(),
            key.as_mut_bytes(),
            blocks.as_mut_slice(),
        )
        .map_err(|_| CryptoError::KdfFailure)?;
    Ok(key)
}
