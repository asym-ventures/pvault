//! pvault-ui, the pvault terminal client (ADR-0001, ADR-0003, ADR-0007).
//!
//! - [`config`]: the command line; no configuration file is read or written.
//! - [`daemon`]: [`Launcher`] spawns a pvaultd pinned to this process, waits until it listens,
//!   connects once and checks that the socket belongs to that daemon; [`Connection`] sends one
//!   request and reads its one response.
//! - [`app`]: [`App`], the screen state machine: lock screen, "Decrypting...", the masked
//!   read-only catalog, Edit mode with its armed delete, the clipboard purge and the stopped
//!   screen. It holds no terminal and is driven by keys, ticks and its own deadlines, so it
//!   runs headless.
//! - [`edit`]: [`EditForm`], one record's draft, kept apart from the vault until Save.
//! - [`clipboard`]: [`SystemClipboard`] copies through the display's clipboard tools and reads
//!   the clipboard back to check that it still holds a copied value.
//! - [`render`]: draws an [`App`] into an in-memory [`Frame`], and a frame into terminal bytes.
//! - [`input`]: keys decoded from terminal bytes, and text fields that never reallocate.
//! - [`terminal`]: raw mode, the alternate screen and the event loop on the terminal.
//! - [`harden`]: no dumps or core files, and shutdown signals through a `signalfd`.
//! - [`error`]: [`UiError`], safe to show and log.
//!
//! pvault-ui never holds a key (`SEC-ISOL-001`): it links vault-ipc and vault-platform and none
//! of vault-crypto, vault-format, vault-storage or vault-core (ADR-0003). It opens one Unix
//! stream socket and no network socket (`SEC-OFFLINE-001`), writes nothing to disk
//! (`PORT-CLEAN-001`), and every record string, revealed value, draft field, copied value,
//! typed secret and frame buffer wipes itself before it is freed (`SEC-MEM-003`). Every `unsafe`
//! libc call lives in one private module.

#![deny(unsafe_code)]

pub mod app;
pub mod clipboard;
pub mod config;
pub mod daemon;
pub mod edit;
pub mod error;
pub mod harden;
pub mod input;
pub mod render;
mod sys;
pub mod terminal;

pub use app::{
    AppClock, Arming, AuthMode, CatalogView, CommitKind, Connect, Editor, Flow, FormField,
    LockScreen, Mode, Notice, Purge, Screen, Stopped, Warning,
};
pub use clipboard::{Clipboard, NoClipboard, SystemClipboard, Tools};
pub use config::{parse_args, Command, Config};
pub use daemon::{Connection, Launcher};
pub use edit::{Category, EditField, EditForm, FieldKind, Invalid};
pub use error::{ClipboardFailure, HardeningStep, UiError};
pub use harden::{harden_process, Signal, Signals};
pub use input::{decode_keys, Key, TextInput};
pub use render::{render, Frame};
