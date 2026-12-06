//! The five session states of PRD §6.1 and the table of transitions between them
//!
//! ```text
//!         Authenticate                 AuthSucceeded               Stage
//! Locked ─────────────▶ Authenticating ─────────────▶ ReadOnly ─────────────▶ Editing
//!   ▲                         │                        ▲    ▲                  │    │
//!   └──────── AuthFailed ─────┘                        │    └───── Cancel ─────┘    │ Commit
//!                                                      │                            ▼
//!                                                      └── CommitSucceeded ─── Committing
//!                                                          or CommitFailed
//!
//! Lock: every state ──▶ Locked
//! ```
//!
//! [`SessionState::next`] is the only source of truth: a session changes state only through
//! it, so an event the table rejects leaves the state as it was

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use crate::error::CoreError;

/// Where a session is in PRD §6.1
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionState {
    /// No key, derived material or decrypted record in memory (`INV-02`, `FR-AUTH-002`).
    /// Also the state of a directory that holds no vault yet
    Locked = 0,

    /// RAM pre-flight, key derivation and authenticated decryption, or creation of a new
    /// vault. Transient: lasts only while `unlock` or `create_vault` runs
    Authenticating = 1,

    /// Records browsable and fields revealable on request; nothing changes (`FR-UI-004`).
    /// The inactivity watchdog is armed
    ReadOnly = 2,

    /// One checked change staged, waiting for `commit` or `cancel` (`FR-UI-005`). The
    /// watchdog keeps running: only user activity resets it (`INV-05`)
    Editing = 3,

    /// The staged change being sealed under a new revision and saved. Transient: lasts only
    /// while `commit` runs
    Committing = 4,
}

impl SessionState {
    pub const ALL: [SessionState; 5] = [
        SessionState::Locked,
        SessionState::Authenticating,
        SessionState::ReadOnly,
        SessionState::Editing,
        SessionState::Committing,
    ];

    /// The state `event` leads to from `self`, or `None` when the table does not allow it
    pub fn next(self, event: Event) -> Option<SessionState> {
        use Event::*;
        use SessionState::*;
        match (self, event) {
            // The kill-switch is never refused: manual lock, timeout, disconnect, drop
            (_, Lock) => Some(Locked),
            (Locked, Authenticate) => Some(Authenticating),
            (Authenticating, AuthSucceeded) => Some(ReadOnly),
            (Authenticating, AuthFailed) => Some(Locked),
            (ReadOnly, Stage) => Some(Editing),
            (Editing, Cancel) => Some(ReadOnly),
            (Editing, Commit) => Some(Committing),
            (Committing, CommitSucceeded | CommitFailed) => Some(ReadOnly),
            _ => None,
        }
    }

    /// Whether decrypted records are held: `ReadOnly`, `Editing` or `Committing`
    pub fn is_unlocked(self) -> bool {
        matches!(
            self,
            SessionState::ReadOnly | SessionState::Editing | SessionState::Committing
        )
    }

    fn from_u8(value: u8) -> SessionState {
        match value {
            1 => SessionState::Authenticating,
            2 => SessionState::ReadOnly,
            3 => SessionState::Editing,
            4 => SessionState::Committing,
            // Only `Machine` stores into the watch, so this is 0; any other value reads as
            // the safe state
            _ => SessionState::Locked,
        }
    }
}

/// What drives a transition
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Unlock or create requested
    Authenticate,

    /// Key derived and the vault opened, or created and saved
    AuthSucceeded,

    /// Any unlock or create failure; everything derived so far is already dropped
    AuthFailed,

    /// A create, update or delete was checked and staged
    Stage,

    /// The staged change was discarded without touching storage
    Cancel,

    /// The staged change is being committed
    Commit,

    /// The change was saved
    CommitSucceeded,

    /// The commit failed; memory matches `vault.enc` again
    CommitFailed,

    /// Manual lock, inactivity timeout, UI disconnect or drop (`FR-LOCK-001..004`)
    Lock,
}

impl Event {
    pub const ALL: [Event; 9] = [
        Event::Authenticate,
        Event::AuthSucceeded,
        Event::AuthFailed,
        Event::Stage,
        Event::Cancel,
        Event::Commit,
        Event::CommitSucceeded,
        Event::CommitFailed,
        Event::Lock,
    ];
}

/// Read-only view of a session's current state that can be cloned and sent to other threads
///
/// It also sees the transient `Authenticating` and `Committing` states while `unlock`,
/// `create_vault` or `commit` runs, for example to show a discreet "Decrypting..."
/// (`FR-AUTH-003`)
#[derive(Clone, Debug)]
pub struct StateWatch(Arc<AtomicU8>);

impl StateWatch {
    pub fn get(&self) -> SessionState {
        SessionState::from_u8(self.0.load(Ordering::SeqCst))
    }
}

/// The current state and its watch; every change goes through [`SessionState::next`]
#[derive(Debug)]
pub(crate) struct Machine {
    state: SessionState,
    watch: Arc<AtomicU8>,
}

impl Machine {
    pub(crate) fn new() -> Self {
        Self {
            state: SessionState::Locked,
            watch: Arc::new(AtomicU8::new(SessionState::Locked as u8)),
        }
    }

    pub(crate) fn state(&self) -> SessionState {
        self.state
    }

    pub(crate) fn watch(&self) -> StateWatch {
        StateWatch(Arc::clone(&self.watch))
    }

    /// Whether `event` is allowed now, without applying it
    pub(crate) fn check(&self, event: Event) -> Result<SessionState, CoreError> {
        self.state.next(event).ok_or(CoreError::InvalidTransition {
            from: self.state,
            event,
        })
    }

    /// Applies `event`, or rejects it and leaves the state unchanged
    pub(crate) fn apply(&mut self, event: Event) -> Result<(), CoreError> {
        let next = self.check(event)?;
        self.state = next;
        self.watch.store(next as u8, Ordering::SeqCst);
        Ok(())
    }
}
