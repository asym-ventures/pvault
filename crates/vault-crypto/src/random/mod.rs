//! CSPRNG-backed salt and nonce generation via the OS `getrandom(2)` syscall

mod nonce;
mod salt;

pub use nonce::Nonce;
pub use salt::Salt;

use crate::error::CryptoError;

/// Fills `buf` from the OS CSPRNG
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::getrandom(buf).map_err(|_| CryptoError::RngFailure)
}
