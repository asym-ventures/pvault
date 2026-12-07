//! In-memory vault session for pvaultd (ADR-0001, ADR-0003, PRD §6.1).
//!
//! - [`state`]: the five session states as a pure transition table, and a read-only
//!   [`StateWatch`] that sees the transient `Authenticating` and `Committing` states.
//! - [`session`]: [`Session`], which unlocks or creates the vault, serves masked catalog,
//!   reveal and record reads, stages and commits one change at a time with a monotonic
//!   revision, and locks on request or after 300 seconds without user activity.
//! - [`preflight`]: the memory an unlock needs, checked before key derivation
//!   (`REL-SAFE-001`).
//! - [`error`]: [`CoreError`] and its plain-language [`vault_ipc::ErrorKind`].
//!
//! While locked, a session holds no key, derived material or decrypted record (`INV-02`).
//! Storage, the suspend-aware clock and the meminfo source are injected; this crate reads no
//! paths of its own, opens no sockets and uses vault-ipc for its message types only
//! (`SEC-OFFLINE-001`). Nothing it logs or displays carries a secret (`SEC-AUDIT-001`).

#![forbid(unsafe_code)]

mod change;
mod convert;
pub mod error;
pub mod preflight;
pub mod session;
pub mod state;

pub use error::CoreError;
pub use preflight::{unlock_requirement, DECODE_BUDGET_FACTOR};
pub use session::{Session, FIRST_REVISION, IDLE_LIMIT};
pub use state::{Event, SessionState, StateWatch};
