//! XChaCha20-Poly1305 authenticated encryption of the vault payload (ADR-0004)
//!
//! `xchacha20` wraps the primitive, `envelope` applies the ADR-0004 body layout and bounds;
//! header serialization and parsing belong to `vault-format` (ADR-0003)

mod envelope;
mod xchacha20;

pub use envelope::{decrypt, encrypt, MAX_PAYLOAD_LEN};
pub use xchacha20::TAG_LEN;
