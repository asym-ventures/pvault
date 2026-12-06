//! `mlock`-pinned, zeroize-on-drop secret buffers (`SEC-MEM-001..003`)

mod locked;
mod masterkey;
mod zeroize;

pub use self::masterkey::MasterKey;
pub use self::zeroize::{Keyfile, SecretBytes};
