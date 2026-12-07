//! The screen state machine (PRD §6.1, ADR-0007)
//!
//! ```text
//! Starting ──▶ Locked ──Enter──▶ Decrypting ──Unlocked──▶ Unlocked: read-only catalog
//!                ▲                    │ refused              │ Ctrl+E, Ctrl+N ▲ Save, Cancel,
//!                │                    │                      ▼                │ Delete
//!                └────────────────────┘◀── Ctrl+L, watchdog ─ Unlocked: Edit ──▶ Encrypting...
//! any state ── connection lost ──▶ Stopped ──R──▶ Starting
//! ```
//!
//! The app holds no terminal. The event loop feeds it keys, one tick a second and the
//! deadlines of its own timers, draws it, and runs a queued unlock or commit with
//! [`App::complete`] only after "Decrypting..." or "Encrypting..." is on screen, so it runs
//! headless in tests.
//!
//! - Locked: the passphrase, an optional confirmation and keyfile path are typed into
//!   [`TextInput`]s and wiped once sent. Unlock stays disabled, behind a banner, while the
//!   daemon reports host memory as insufficient or unverifiable (`REL-SAFE-001`). Every refusal
//!   is shown as the daemon's fixed, plain-language reason; all credential and vault file
//!   failures are one generic message (`FR-AUTH-003`, `FR-AUTH-004`). A keyfile on the vault's
//!   filesystem is warned about as soon as it is chosen (`RR-02`). Nothing from the vault
//!   exists in the app while locked (`ACC-STATE-01`).
//! - Unlocked, read-only: the catalog carries no sensitive value (`FR-UI-002`). Enter fetches
//!   exactly the focused field with one `RevealField` (`FR-UI-003`); at most one value is
//!   revealed at a time, and it is wiped on hide, record or filter change, lock, the daemon's
//!   watchdog lock and disconnect. Ctrl+Y copies the focused field with one `CopyField`
//!   without drawing it (`FR-CLIP-001`). Nothing that changes the vault is sent from here
//!   (`FR-UI-004`); edit keys are refused with a message (`ACC-EDIT-01`).
//! - Unlocked, Edit (`FR-UI-005`): Ctrl+E fills a draft from one `GetRecord`, Ctrl+N starts an
//!   empty one of a chosen category. Only Save sends the draft, as exactly one `UpdateRecord`
//!   or `CreateRecord`; Cancel sends nothing. Delete needs Ctrl+D twice within 5 s, and
//!   discarding unsaved changes needs Esc twice within 5 s; any other key disarms (`FR-UI-006`).
//! - A copied value is purged after 15 s if the clipboard still holds it, and left alone if
//!   anything replaced it (`FR-CLIP-002`); every lock, disconnect and quit purges it at once.
//!   The purge and the arming window run on `CLOCK_BOOTTIME`, so suspended time counts.
//! - Every key while unlocked is user activity (`FR-LOCK-002`): one that sends no request of
//!   its own sends `Activity` before it takes effect. Ticks poll `IdleRemaining`, which never
//!   resets the countdown (`FR-UI-007`). Ctrl+L locks in one action (`FR-LOCK-003`).
//! - A daemon that answers `VaultLocked` has locked on its own watchdog; the app wipes, draft
//!   included, and shows the lock screen. A broken connection wipes everything and stops

use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::mem;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use vault_ipc::{
    CatalogEntry, ErrorKind, HashAlgorithm, KeyfilePath, MemoryState, RecordSummary, Request,
    Response, SecretField, SecretTag, StatusReport, VaultState, MAX_KEYFILE_PATH_LEN,
};
use vault_platform::{keyfile_location, BootClock, Clock, ElapsedTimer, KeyfileLocation};
use zeroize::{Zeroize, Zeroizing};

use crate::clipboard::{Clipboard, NoClipboard};
use crate::daemon::{Connection, Launcher};
use crate::edit::{Category, EditForm, Invalid};
use crate::error::{ClipboardFailure, UiError};
use crate::input::{Key, TextInput};

/// How often the event loop ticks: the countdown is polled once per tick while unlocked
pub const TICK: Duration = Duration::from_secs(1);

/// How long a copied value may stay on the clipboard (`FR-CLIP-002`, `ACC-CLIP-01`)
pub const CLIPBOARD_LIFETIME: Duration = Duration::from_secs(15);

/// How long Delete or Discard stays armed for its confirming key (`FR-UI-006`)
pub const ARM_WINDOW: Duration = Duration::from_secs(5);

/// Seconds left before the inactivity lock below which an open draft shows an alert
pub const DRAFT_ALERT_SECS: u32 = 30;

/// Ticks between `Status` refreshes on the lock screen. pvaultd reads the vault header from the
/// drive for each, so it is not polled every second
pub const STATUS_REFRESH_TICKS: u32 = 5;

/// Longest passphrase accepted, in characters
pub const MAX_PASSPHRASE_CHARS: usize = 1024;

/// Longest filter accepted, in characters
pub const MAX_FILTER_CHARS: usize = 256;

/// Records moved by PageUp and PageDown
const PAGE: usize = 10;

/// Starts a session: in production a [`Launcher`] spawning a new pvaultd
pub trait Connect {
    fn connect(&mut self) -> Result<Connection, UiError>;
}

/// The clock the app's own timers run on: `CLOCK_BOOTTIME` in production, so the clipboard
/// purge and an armed action count time the host spent suspended, and an armed delete never
/// survives a suspend. A clock that cannot be read counts as expired
#[derive(Clone)]
pub struct AppClock(Rc<dyn Clock>);

impl AppClock {
    pub fn new(clock: impl Clock + 'static) -> Self {
        Self(Rc::new(clock))
    }

    /// `CLOCK_BOOTTIME`, or, on a kernel without it, a clock that is never readable: nothing
    /// is then copied or armed, since neither could be timed
    pub fn boot_time() -> Self {
        match BootClock::new() {
            Ok(clock) => Self::new(clock),
            Err(_) => Self::new(Unreadable),
        }
    }
}

impl Clock for AppClock {
    fn now(&self) -> io::Result<Duration> {
        self.0.now()
    }
}

impl fmt::Debug for AppClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AppClock")
    }
}

struct Unreadable;

impl Clock for Unreadable {
    fn now(&self) -> io::Result<Duration> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

impl Connect for Launcher {
    fn connect(&mut self) -> Result<Connection, UiError> {
        self.start()
    }
}

/// Whether the event loop goes on after a key or an unlock
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    Continue,
    Quit,
}

/// What the lock screen sets up
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    /// A vault exists: passphrase and optional keyfile
    Unlock,

    /// No vault yet: passphrase twice and an optional keyfile
    Create,
}

/// A lock-screen field
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormField {
    Passphrase,
    Confirm,
    Keyfile,
}

/// A fixed, secret-free message
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    /// The daemon refused; its kind displays a plain-language reason. Every credential and
    /// vault file failure is the same [`ErrorKind::AuthenticationFailed`] (`FR-AUTH-004`)
    Refused(ErrorKind),

    /// Enter was pressed with no passphrase
    PassphraseRequired,

    /// The two passphrases for a new vault differ; both were wiped
    PassphrasesDiffer,

    /// The keyfile path is longer than the daemon accepts
    KeyfilePathTooLong,

    /// Unlock is disabled until the daemon reports enough free memory
    MemoryBlocked,

    /// Locked by the user
    Locked,

    /// Locked by the daemon's inactivity watchdog
    IdleLocked,

    /// Locked by the user while a draft had unsaved changes, which were wiped
    LockedDraftDiscarded,

    /// Locked by the daemon's watchdog while a draft had unsaved changes, which were wiped
    IdleLockedDraftDiscarded,

    /// An edit key in the read-only catalog: nothing changes outside Edit mode (`FR-UI-004`,
    /// `ACC-EDIT-01`)
    ReadOnly,

    /// The focused field is on the clipboard (`FR-CLIP-001`)
    Copied,

    /// The clipboard did not take the value
    CopyFailed(ClipboardFailure),

    /// The daemon refused the copy
    CopyRefused(ErrorKind),

    /// The copied value was still on the clipboard and was cleared (`FR-CLIP-002`)
    ClipboardCleared,

    /// Something else replaced the copied value, so the clipboard was left alone
    /// (`FR-CLIP-002`, Threat Model Scenario 10)
    ClipboardLeftAlone,

    /// The clipboard could not be read back; pvault stopped serving its copy, which takes it
    /// off the clipboard if it was still there, and touched nothing else
    ClipboardUnchecked,

    /// The draft cannot be saved yet
    Invalid(Invalid),

    Saved,
    Deleted,

    /// Unsaved changes were discarded on the user's confirmation
    Discarded,

    /// Delete on a new record, which is not stored yet
    NothingToDelete,

    /// The clock that times an armed action cannot be read, so nothing was armed
    NoClock,
}

impl Notice {
    /// Whether the message reports a failure that needs the user's attention
    pub fn is_alert(self) -> bool {
        matches!(
            self,
            Notice::CopyFailed(_)
                | Notice::CopyRefused(_)
                | Notice::ClipboardUnchecked
                | Notice::NoClock
                | Notice::Refused(ErrorKind::SaveFailed | ErrorKind::Internal)
        )
    }
}

impl fmt::Display for Notice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Notice::Refused(kind) => write!(f, "{kind}"),
            Notice::PassphraseRequired => f.write_str("Enter the passphrase"),
            Notice::PassphrasesDiffer => f.write_str("The passphrases do not match"),
            Notice::KeyfilePathTooLong => f.write_str("The keyfile path is too long"),
            Notice::MemoryBlocked => f.write_str("Unlocking stays off until enough memory is free"),
            Notice::Locked => f.write_str("Locked"),
            Notice::IdleLocked => f.write_str("Locked after 5 minutes without activity"),
            Notice::LockedDraftDiscarded => f.write_str("Locked. Unsaved changes were discarded"),
            Notice::IdleLockedDraftDiscarded => f.write_str(
                "Locked after 5 minutes without activity. Unsaved changes were discarded",
            ),
            Notice::ReadOnly => {
                f.write_str("Read-only: Ctrl+E edits the selected record, Ctrl+N adds one")
            }
            Notice::Copied => f.write_str("Copied on clipboard!"),
            Notice::CopyFailed(reason) => write!(f, "Copy failed! ({reason})"),
            Notice::CopyRefused(kind) => write!(f, "Copy failed! {kind}"),
            Notice::ClipboardCleared => f.write_str("Clipboard cleared"),
            Notice::ClipboardLeftAlone => {
                f.write_str("The clipboard changed after the copy, so it was left alone")
            }
            Notice::ClipboardUnchecked => {
                f.write_str("The clipboard could not be checked; pvault stopped serving its copy")
            }
            Notice::Invalid(invalid) => write!(f, "{invalid}"),
            Notice::Saved => f.write_str("Saved"),
            Notice::Deleted => f.write_str("Deleted"),
            Notice::Discarded => f.write_str("Changes discarded"),
            Notice::NothingToDelete => {
                f.write_str("A new record is not stored yet: Esc discards it")
            }
            Notice::NoClock => f.write_str(
                "The system clock cannot be read, so delete and discard cannot be armed",
            ),
        }
    }
}

/// A warning about the user's setup that does not stop anything
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Warning {
    /// The keyfile sits on the vault's filesystem, so one lost drive gives away both factors
    /// (`OD-SEC-04`, Threat Model Scenario 12). Warned about, not refused (ADR-0007)
    KeyfileBesideVault,
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Warning::KeyfileBesideVault => f.write_str(
                "The keyfile is on the same drive as the vault: whoever takes the drive has both factors",
            ),
        }
    }
}

/// What the app shows
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Screen {
    /// The daemon is being started
    Starting,

    Locked(LockScreen),

    /// An unlock or vault creation is queued or running; input is ignored
    Decrypting(Pending),

    Unlocked(CatalogView),

    /// The daemon is gone; R starts a new one
    Stopped(Stopped),
}

/// The lock screen: the form, the daemon's last status and the last message
pub struct LockScreen {
    mode: AuthMode,
    status: Option<StatusReport>,
    passphrase: TextInput,
    confirm: TextInput,
    keyfile: TextInput,
    focus: FormField,
    notice: Option<Notice>,
    /// About the keyfile path, from when focus last left it (`RR-02`)
    warning: Option<Warning>,
    ticks: u32,
}

impl LockScreen {
    fn new(notice: Option<Notice>) -> Self {
        Self {
            mode: AuthMode::Unlock,
            status: None,
            passphrase: TextInput::new(MAX_PASSPHRASE_CHARS),
            confirm: TextInput::new(MAX_PASSPHRASE_CHARS),
            keyfile: TextInput::new(MAX_KEYFILE_PATH_LEN),
            focus: FormField::Passphrase,
            notice,
            warning: None,
            ticks: 0,
        }
    }

    /// The warning about the chosen keyfile, set when focus leaves the path or on Enter
    /// (`RR-02`, Threat Model Scenario 12). It never stops the unlock
    pub fn warning(&self) -> Option<Warning> {
        self.warning
    }

    pub fn mode(&self) -> AuthMode {
        self.mode
    }

    pub fn status(&self) -> Option<StatusReport> {
        self.status
    }

    pub fn focus(&self) -> FormField {
        self.focus
    }

    pub fn notice(&self) -> Option<Notice> {
        self.notice
    }

    /// Whether unlocking is offered: the daemon has reported enough free memory
    /// (`REL-SAFE-001`)
    pub fn can_execute(&self) -> bool {
        self.status
            .is_some_and(|status| status.memory == MemoryState::Sufficient)
    }

    /// The field's text; the passphrase and confirmation are never drawn, only counted
    pub fn field(&self, field: FormField) -> &TextInput {
        match field {
            FormField::Passphrase => &self.passphrase,
            FormField::Confirm => &self.confirm,
            FormField::Keyfile => &self.keyfile,
        }
    }

    /// The fields shown in this mode, in tab order
    pub fn fields(&self) -> &'static [FormField] {
        match self.mode {
            AuthMode::Unlock => &[FormField::Passphrase, FormField::Keyfile],
            AuthMode::Create => &[
                FormField::Passphrase,
                FormField::Confirm,
                FormField::Keyfile,
            ],
        }
    }

    fn focused_mut(&mut self) -> &mut TextInput {
        match self.focus {
            FormField::Passphrase => &mut self.passphrase,
            FormField::Confirm => &mut self.confirm,
            FormField::Keyfile => &mut self.keyfile,
        }
    }

    fn move_focus(&mut self, forward: bool) {
        let fields = self.fields();
        let at = fields
            .iter()
            .position(|field| *field == self.focus)
            .unwrap_or(0);
        let next = if forward {
            (at + 1) % fields.len()
        } else {
            (at + fields.len() - 1) % fields.len()
        };
        self.focus = fields[next];
    }

    fn wipe(&mut self) {
        self.passphrase.clear();
        self.confirm.clear();
        self.keyfile.clear();
        self.focus = FormField::Passphrase;
        self.warning = None;
    }

    fn set_status(&mut self, status: StatusReport) {
        let mode = match status.vault {
            VaultState::Missing => AuthMode::Create,
            VaultState::Locked | VaultState::Unlocked => AuthMode::Unlock,
        };
        if mode != self.mode {
            self.wipe();
            self.mode = mode;
        }
        self.status = Some(status);
    }
}

impl fmt::Debug for LockScreen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockScreen")
            .field("mode", &self.mode)
            .field("status", &self.status)
            .field("focus", &self.focus)
            .field("notice", &self.notice)
            .field("warning", &self.warning)
            .finish_non_exhaustive()
    }
}

/// An unlock or vault creation waiting to be sent, and what to show after it
pub struct Pending {
    request: Request,
    mode: AuthMode,
    warning: Option<Warning>,
}

impl Pending {
    pub fn mode(&self) -> AuthMode {
        self.mode
    }

    /// The keyfile warning, still shown while the key is derived
    pub fn warning(&self) -> Option<Warning> {
        self.warning
    }
}

impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

/// The one revealed value
struct Revealed {
    id: u64,
    field: SecretField,
    value: Zeroizing<String>,
}

/// An action that waits for its confirming key (`FR-UI-006`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arming {
    /// "Confirm Delete?": Ctrl+D again deletes the record
    Delete,

    /// "Discard changes?": Esc again drops the draft
    Discard,
}

struct Armed {
    action: Arming,
    timer: ElapsedTimer<AppClock>,
}

/// What a queued commit does, while "Encrypting..." is shown (PRD §6.1 state 5)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitKind {
    Save,
    Delete,
}

/// A request that changes the vault, queued until "Encrypting..." is drawn
struct Commit {
    request: Request,
    kind: CommitKind,
}

/// Edit mode: the draft, an armed action and a queued commit
pub struct Editor {
    form: EditForm,
    armed: Option<Armed>,
    commit: Option<Commit>,
}

impl Editor {
    fn new(form: EditForm) -> Self {
        Self {
            form,
            armed: None,
            commit: None,
        }
    }

    pub fn form(&self) -> &EditForm {
        &self.form
    }

    /// The action waiting for its confirming key, if its window is still open
    pub fn armed(&self) -> Option<Arming> {
        self.armed
            .as_ref()
            .filter(|armed| !armed.timer.has_elapsed(ARM_WINDOW))
            .map(|armed| armed.action)
    }

    /// Time left to confirm the armed action
    pub fn armed_remaining(&self) -> Option<Duration> {
        self.armed
            .as_ref()
            .map(|armed| armed.timer.remaining(ARM_WINDOW))
    }

    /// The commit queued to run once "Encrypting..." is drawn
    pub fn committing(&self) -> Option<CommitKind> {
        self.commit.as_ref().map(|commit| commit.kind)
    }
}

impl fmt::Debug for Editor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Editor")
            .field("form", &self.form)
            .field("armed", &self.armed())
            .field("committing", &self.committing())
            .finish()
    }
}

/// What the unlocked screen is doing
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Mode {
    /// The read-only catalog
    Browse,

    /// Choosing the category of a new record; the index into [`Category::ALL`]
    Choose(usize),

    Edit(Editor),
}

/// The unlocked catalog, and Edit mode over it
pub struct CatalogView {
    entries: Vec<CatalogEntry>,
    filter: TextInput,
    /// Indices into `entries` that match the filter, in id order
    visible: Vec<usize>,
    /// Position of the selected record in `visible`
    selected: usize,
    /// Position of the focused masked field in the selected record's fields
    field: usize,
    revealed: Option<Revealed>,
    countdown: Option<u32>,
    notice: Option<Notice>,
    warning: Option<Warning>,
    mode: Mode,
}

impl CatalogView {
    fn new(entries: Vec<CatalogEntry>, warning: Option<Warning>) -> Self {
        let mut view = Self {
            entries,
            filter: TextInput::new(MAX_FILTER_CHARS),
            visible: Vec::new(),
            selected: 0,
            field: 0,
            revealed: None,
            countdown: None,
            notice: None,
            warning,
            mode: Mode::Browse,
        };
        view.apply_filter();
        view
    }

    pub fn mode(&self) -> &Mode {
        &self.mode
    }

    /// Edit mode, if the view is in it
    pub fn editor(&self) -> Option<&Editor> {
        match &self.mode {
            Mode::Edit(editor) => Some(editor),
            Mode::Browse | Mode::Choose(_) => None,
        }
    }

    fn editor_mut(&mut self) -> Option<&mut Editor> {
        match &mut self.mode {
            Mode::Edit(editor) => Some(editor),
            Mode::Browse | Mode::Choose(_) => None,
        }
    }

    /// Whether a draft with unsaved changes is open
    pub fn has_unsaved_draft(&self) -> bool {
        self.editor().is_some_and(|editor| editor.form.is_dirty())
    }

    /// The highest record id in the catalog, 0 when it is empty
    fn last_id(&self) -> u64 {
        self.entries.last().map_or(0, |entry| entry.id)
    }

    fn contains(&self, id: u64) -> bool {
        self.entries
            .binary_search_by_key(&id, |entry| entry.id)
            .is_ok()
    }

    /// Takes a fresh catalog: the filter is kept and applied again, the revealed value wiped,
    /// and `select` selected if it is visible. The old entries are wiped as they are dropped
    fn replace_entries(&mut self, entries: Vec<CatalogEntry>, select: Option<u64>) {
        self.hide();
        self.entries = entries;
        self.apply_filter();
        if let Some(id) = select {
            if let Some(position) = self
                .visible
                .iter()
                .position(|&index| self.entries[index].id == id)
            {
                self.selected = position;
            }
        }
    }

    pub fn entries(&self) -> &[CatalogEntry] {
        &self.entries
    }

    /// The records that match the filter, in id order
    pub fn visible(&self) -> impl ExactSizeIterator<Item = &CatalogEntry> + '_ {
        self.visible.iter().map(|&index| &self.entries[index])
    }

    pub fn filter(&self) -> &TextInput {
        &self.filter
    }

    /// Position of the selected record among the visible ones
    pub fn selected_position(&self) -> Option<usize> {
        (self.selected < self.visible.len()).then_some(self.selected)
    }

    pub fn selected(&self) -> Option<&CatalogEntry> {
        self.visible
            .get(self.selected)
            .map(|&index| &self.entries[index])
    }

    /// The selected record's masked fields, in display order
    pub fn fields(&self) -> Vec<SecretField> {
        self.selected()
            .map(|entry| masked_fields(&entry.summary))
            .unwrap_or_default()
    }

    /// Position of the focused field in [`CatalogView::fields`]
    pub fn focused_position(&self) -> usize {
        self.field
    }

    /// The selected record's id and focused field
    pub fn focused(&self) -> Option<(u64, SecretField)> {
        let entry = self.selected()?;
        let field = *masked_fields(&entry.summary).get(self.field)?;
        Some((entry.id, field))
    }

    /// Which field is revealed, if any
    pub fn revealed(&self) -> Option<(u64, SecretField)> {
        self.revealed
            .as_ref()
            .map(|revealed| (revealed.id, revealed.field))
    }

    /// The revealed value of `field` in record `id`, if that is the one revealed
    pub fn revealed_value(&self, id: u64, field: SecretField) -> Option<&str> {
        self.revealed
            .as_ref()
            .filter(|revealed| revealed.id == id && revealed.field == field)
            .map(|revealed| revealed.value.as_str())
    }

    /// Seconds left before the daemon locks, as it last reported
    pub fn countdown(&self) -> Option<u32> {
        self.countdown
    }

    pub fn notice(&self) -> Option<Notice> {
        self.notice
    }

    pub fn warning(&self) -> Option<Warning> {
        self.warning
    }

    fn hide(&mut self) {
        self.revealed = None;
    }

    fn select(&mut self, position: usize) {
        let position = position.min(self.visible.len().saturating_sub(1));
        if position != self.selected {
            self.hide();
            self.selected = position;
            self.field = 0;
        }
    }

    fn move_field(&mut self, forward: bool) {
        let count = self.fields().len();
        if count == 0 {
            return;
        }
        self.field = if forward {
            (self.field + 1) % count
        } else {
            (self.field + count - 1) % count
        };
    }

    fn edit_filter(&mut self, edit: impl FnOnce(&mut TextInput)) {
        self.hide();
        edit(&mut self.filter);
        self.apply_filter();
    }

    fn apply_filter(&mut self) {
        let filter = self.filter.chars();
        self.visible.clear();
        self.visible.extend(
            self.entries
                .iter()
                .enumerate()
                .filter(|(_, entry)| matches_filter(entry, filter))
                .map(|(index, _)| index),
        );
        self.selected = 0;
        self.field = 0;
    }
}

impl fmt::Debug for CatalogView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CatalogView")
            .field("entries", &self.entries.len())
            .field("visible", &self.visible.len())
            .field("selected", &self.selected)
            .field("revealed", &self.revealed())
            .field("countdown", &self.countdown)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

/// Why the daemon is gone
#[derive(Debug)]
pub struct Stopped {
    reason: String,
    daemon_line: Option<String>,
    draft_discarded: bool,
}

impl Stopped {
    /// The UI's own reason, from [`UiError`]'s secret-free `Display`
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// pvaultd's last log line, which never holds secrets
    pub fn daemon_line(&self) -> Option<&str> {
        self.daemon_line.as_deref()
    }

    /// Whether a draft with unsaved changes was wiped with everything else
    pub fn draft_discarded(&self) -> bool {
        self.draft_discarded
    }
}

/// A value on the clipboard, kept to check at purge time that the clipboard still holds it
struct Copied {
    value: Zeroizing<String>,
    timer: ElapsedTimer<AppClock>,
}

/// What a purge did to the clipboard (`FR-CLIP-002`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purge {
    /// It still held the copied value, which was replaced with empty content
    Cleared,

    /// It held something else, which was left alone
    LeftAlone,

    /// It could not be read back; pvault's copy was withdrawn, nothing else touched
    Unchecked,
}

/// The pvault-ui state machine over one daemon connection at a time
pub struct App {
    // Dropped first: everything shown is wiped before the connection closes
    screen: Screen,
    conn: Option<Connection>,
    connector: Box<dyn Connect>,
    vault_dir: Option<PathBuf>,
    clipboard: Box<dyn Clipboard>,
    clock: AppClock,
    copied: Option<Copied>,
}

impl App {
    /// An app that has not started its daemon yet; `vault_dir` is where the daemon's vault
    /// lives, for the keyfile check (`OD-SEC-04`). It has no clipboard until given one, and
    /// times on `CLOCK_BOOTTIME`
    pub fn new(connector: Box<dyn Connect>, vault_dir: Option<PathBuf>) -> Self {
        Self {
            screen: Screen::Starting,
            conn: None,
            connector,
            vault_dir,
            clipboard: Box::new(NoClipboard),
            clock: AppClock::boot_time(),
            copied: None,
        }
    }

    /// Copies go to `clipboard`
    pub fn with_clipboard(mut self, clipboard: Box<dyn Clipboard>) -> Self {
        self.clipboard = clipboard;
        self
    }

    /// The clipboard purge and armed actions are timed on `clock`
    pub fn with_clock(mut self, clock: AppClock) -> Self {
        self.clock = clock;
        self
    }

    /// Starts a daemon and shows the lock screen; on failure the stopped screen says why
    pub fn start(&mut self) {
        self.screen = Screen::Starting;
        if let Some(conn) = self.conn.take() {
            conn.close();
        }
        match self.connector.connect() {
            Ok(conn) => {
                self.conn = Some(conn);
                self.screen = Screen::Locked(LockScreen::new(None));
                self.refresh_status();
            }
            Err(err) => self.fail(err),
        }
    }

    pub fn screen(&self) -> &Screen {
        &self.screen
    }

    /// The daemon connection, polled by the event loop between requests
    pub fn connection(&self) -> Option<&Connection> {
        self.conn.as_ref()
    }

    /// Whether anything read from the vault is held: catalog entries, a revealed value, a
    /// draft or a copied value. Never while locked (`ACC-STATE-01`)
    pub fn holds_vault_data(&self) -> bool {
        matches!(self.screen, Screen::Unlocked(_)) || self.copied.is_some()
    }

    /// Whether an unlock or a commit waits for [`App::complete`]
    pub fn is_pending(&self) -> bool {
        match &self.screen {
            Screen::Decrypting(_) => true,
            Screen::Unlocked(view) => view.editor().is_some_and(|editor| editor.commit.is_some()),
            Screen::Starting | Screen::Locked(_) | Screen::Stopped(_) => false,
        }
    }

    /// Whole seconds before the copied value is purged, if one is on the clipboard
    pub fn clipboard_countdown(&self) -> Option<u32> {
        self.copied.as_ref().map(|copied| {
            let left = copied.timer.remaining(CLIPBOARD_LIFETIME);
            u32::try_from(left.as_millis().div_ceil(1000)).unwrap_or(u32::MAX)
        })
    }

    /// Time until the next of the app's own deadlines: the clipboard purge or the end of an
    /// armed window. The event loop wakes then and calls [`App::expire`]
    pub fn until_deadline(&self) -> Option<Duration> {
        let purge = self
            .copied
            .as_ref()
            .map(|copied| copied.timer.remaining(CLIPBOARD_LIFETIME));
        let disarm = self
            .view()
            .and_then(CatalogView::editor)
            .and_then(Editor::armed_remaining);
        purge.into_iter().chain(disarm).min()
    }

    /// Acts on every deadline reached: purges the clipboard after [`CLIPBOARD_LIFETIME`] and
    /// disarms after [`ARM_WINDOW`]. Every key runs this first, so a key never acts on
    /// something that has expired
    pub fn expire(&mut self) {
        let due = self
            .copied
            .as_ref()
            .is_some_and(|copied| copied.timer.has_elapsed(CLIPBOARD_LIFETIME));
        if due {
            let purged = self.purge_clipboard();
            if let (Some(purged), Screen::Unlocked(view)) = (purged, &mut self.screen) {
                view.notice = Some(match purged {
                    Purge::Cleared => Notice::ClipboardCleared,
                    Purge::LeftAlone => Notice::ClipboardLeftAlone,
                    Purge::Unchecked => Notice::ClipboardUnchecked,
                });
            }
        }
        if let Some(editor) = self.view_mut().and_then(CatalogView::editor_mut) {
            if editor.armed().is_none() {
                editor.armed = None;
            }
        }
    }

    /// Handles one key
    pub fn key(&mut self, key: Key) -> Flow {
        if matches!(key, Key::Ctrl('q' | 'c')) {
            return Flow::Quit;
        }
        self.expire();
        match &self.screen {
            Screen::Starting | Screen::Decrypting(_) => {}
            Screen::Locked(_) => self.lock_screen_key(key),
            Screen::Unlocked(view) => match view.mode {
                // Nothing is typed while a commit waits to be sent
                Mode::Edit(Editor {
                    commit: Some(_), ..
                }) => {}
                Mode::Edit(_) => self.editor_key(key),
                Mode::Choose(_) => self.chooser_key(key),
                Mode::Browse => self.catalog_key(key),
            },
            Screen::Stopped(_) => match key {
                Key::Char('r' | 'R') => self.start(),
                Key::Char('q' | 'Q') | Key::Esc => return Flow::Quit,
                _ => {}
            },
        }
        Flow::Continue
    }

    /// One tick: polls the countdown while unlocked, refreshes the status now and then while
    /// locked
    pub fn tick(&mut self) {
        match &mut self.screen {
            Screen::Unlocked(_) => self.poll_countdown(),
            Screen::Locked(lock) => {
                lock.ticks = lock.ticks.wrapping_add(1);
                if lock.ticks % STATUS_REFRESH_TICKS == 0 {
                    self.refresh_status();
                }
            }
            Screen::Starting | Screen::Decrypting(_) | Screen::Stopped(_) => {}
        }
    }

    /// Sends the queued unlock, vault creation or commit and waits for it. An unlock opens the
    /// catalog or returns to the lock screen with the daemon's reason; a commit returns to the
    /// catalog or keeps the draft with the reason. `interrupt`, the signal descriptor, ends
    /// the wait; the app must then quit
    pub fn complete(&mut self, interrupt: Option<BorrowedFd<'_>>) -> Flow {
        let commit = self
            .view_mut()
            .and_then(CatalogView::editor_mut)
            .and_then(|editor| editor.commit.take());
        match commit {
            Some(commit) => self.complete_commit(commit, interrupt),
            None => self.complete_unlock(interrupt),
        }
    }

    /// The daemon's socket turned readable with no request in flight: it closed the
    /// connection. Everything is wiped
    pub fn hang_up(&mut self) {
        self.fail(UiError::Disconnected);
    }

    fn complete_unlock(&mut self, interrupt: Option<BorrowedFd<'_>>) -> Flow {
        let Screen::Decrypting(_) = self.screen else {
            return Flow::Continue;
        };
        let Screen::Decrypting(pending) =
            mem::replace(&mut self.screen, Screen::Locked(LockScreen::new(None)))
        else {
            return Flow::Continue;
        };
        let Pending {
            request,
            mode,
            warning,
        } = pending;
        let Some(conn) = self.conn.as_mut() else {
            return Flow::Continue;
        };
        let result = conn.call_waiting(&request, interrupt);
        // The passphrase is wiped here, before anything else happens
        drop(request);
        match result {
            Ok(Response::Unlocked) => self.open_catalog(warning),
            Ok(Response::Error(kind)) => {
                if let Screen::Locked(lock) = &mut self.screen {
                    lock.mode = mode;
                    lock.notice = Some(Notice::Refused(kind));
                }
                self.refresh_status();
            }
            Ok(_) => self.fail(UiError::UnexpectedResponse),
            Err(UiError::Interrupted) => return Flow::Quit,
            Err(err) => self.fail(err),
        }
        Flow::Continue
    }

    /// Sends a save or delete and shows its outcome (PRD §6.1 state 5)
    fn complete_commit(&mut self, commit: Commit, interrupt: Option<BorrowedFd<'_>>) -> Flow {
        let Commit { request, kind } = commit;
        let target = match &request {
            Request::UpdateRecord { id, .. } | Request::DeleteRecord { id } => Some(*id),
            _ => None,
        };
        let creating = matches!(request, Request::CreateRecord(_));
        let last_id = self.view().map_or(0, CatalogView::last_id);
        let result = match self.conn.as_mut() {
            Some(conn) => conn.call_interruptible(&request, interrupt),
            None => Err(UiError::Disconnected),
        };
        // The record's content is wiped here, before anything else happens
        drop(request);
        if matches!(result, Err(UiError::Interrupted)) {
            return Flow::Quit;
        }
        match (self.unlocked(result), kind) {
            (Some(Response::Done), CommitKind::Save) if !creating => {
                self.finish_edit(target, Notice::Saved);
            }
            (Some(Response::RecordCreated { id }), CommitKind::Save) if creating => {
                self.finish_edit(Some(id), Notice::Saved);
            }
            (Some(Response::Done), CommitKind::Delete) => self.finish_edit(None, Notice::Deleted),
            (Some(Response::Error(ErrorKind::NotFound)), _) => {
                self.finish_edit(None, Notice::Refused(ErrorKind::NotFound));
            }
            (Some(Response::Error(error)), _) => self.commit_failed(error, kind, target, last_id),
            (Some(_), _) => self.fail(UiError::UnexpectedResponse),
            (None, _) => {}
        }
        Flow::Continue
    }

    /// Leaves Edit mode, wiping the draft, and shows the refreshed catalog with `select`
    /// selected
    fn finish_edit(&mut self, select: Option<u64>, notice: Notice) {
        if let Some(view) = self.view_mut() {
            view.mode = Mode::Browse;
        }
        self.refresh_catalog(select);
        if let Some(view) = self.view_mut() {
            view.notice = Some(notice);
        }
        self.poll_countdown();
    }

    /// A commit the daemon refused or failed to save. The draft stays for another try or a
    /// cancel, but the catalog is fetched again: a commit that was written but not confirmed
    /// on the drive reports `SaveFailed` with the change already stored. A create that landed
    /// shows up as a new last id, and the draft then becomes an edit of that record, so saving
    /// again cannot add it twice; a delete that landed ends Edit mode
    fn commit_failed(
        &mut self,
        error: ErrorKind,
        kind: CommitKind,
        target: Option<u64>,
        last_id: u64,
    ) {
        self.refresh_catalog(target);
        let Some(view) = self.view_mut() else {
            return;
        };
        let new_id = view.last_id();
        let landed = match (kind, target) {
            (CommitKind::Delete, Some(id)) => !view.contains(id),
            _ => false,
        };
        if landed {
            view.mode = Mode::Browse;
        } else if let Some(editor) = view.editor_mut() {
            if kind == CommitKind::Save && editor.form.id().is_none() && new_id > last_id {
                editor.form.became(new_id);
            }
        }
        view.notice = Some(Notice::Refused(error));
    }

    fn lock_screen_key(&mut self, key: Key) {
        let Screen::Locked(lock) = &mut self.screen else {
            return;
        };
        let leaves_keyfile = lock.focus == FormField::Keyfile
            && matches!(key, Key::Tab | Key::Down | Key::BackTab | Key::Up);
        if leaves_keyfile {
            // The keyfile is chosen: warn now if it sits beside the vault (RR-02)
            lock.warning = keyfile_warning(&lock.keyfile, self.vault_dir.as_deref());
        }
        match key {
            Key::Enter => self.submit(),
            Key::Tab | Key::Down => lock.move_focus(true),
            Key::BackTab | Key::Up => lock.move_focus(false),
            Key::Backspace => {
                lock.focused_mut().pop();
                if lock.focus == FormField::Keyfile {
                    lock.warning = None;
                }
            }
            Key::Esc => {
                lock.wipe();
                lock.notice = None;
            }
            Key::Char(ch) => {
                lock.focused_mut().push(ch);
                lock.notice = None;
                if lock.focus == FormField::Keyfile {
                    lock.warning = None;
                }
            }
            _ => {}
        }
    }

    /// Validates the form and queues the request; the form is wiped once the request holds
    /// its own copy
    fn submit(&mut self) {
        let Screen::Locked(lock) = &mut self.screen else {
            return;
        };
        if !lock.can_execute() {
            lock.notice = Some(Notice::MemoryBlocked);
            self.refresh_status();
            return;
        }
        if lock.passphrase.is_empty() {
            lock.notice = Some(Notice::PassphraseRequired);
            return;
        }
        if lock.mode == AuthMode::Create && !lock.passphrase.same_text(&lock.confirm) {
            lock.wipe();
            lock.notice = Some(Notice::PassphrasesDiffer);
            return;
        }
        let (keyfile, warning) = match keyfile_request(&lock.keyfile, self.vault_dir.as_deref()) {
            Ok(keyfile) => keyfile,
            Err(notice) => {
                lock.notice = Some(notice);
                return;
            }
        };
        let passphrase = lock.passphrase.to_secret();
        let mode = lock.mode;
        let request = match mode {
            AuthMode::Unlock => Request::Unlock {
                passphrase,
                keyfile,
            },
            AuthMode::Create => Request::CreateVault {
                passphrase,
                keyfile,
            },
        };
        lock.wipe();
        self.screen = Screen::Decrypting(Pending {
            request,
            mode,
            warning,
        });
    }

    /// The read-only catalog. Enter, Ctrl+Y and Ctrl+E send requests that count as activity
    /// on their own; every other key sends `Activity` first
    fn catalog_key(&mut self, key: Key) {
        match key {
            Key::Ctrl('l') => return self.lock(),
            Key::Enter => return self.toggle_reveal(),
            Key::Ctrl('y') => return self.copy_focused(),
            Key::Ctrl('e') => return self.open_editor(),
            _ => {}
        }
        // Every other key is user activity the daemon cannot see on its own (FR-LOCK-002)
        if !self.report_activity() {
            return;
        }
        let Screen::Unlocked(view) = &mut self.screen else {
            return;
        };
        view.notice = None;
        match key {
            Key::Up => view.select(view.selected.saturating_sub(1)),
            Key::Down => view.select(view.selected.saturating_add(1)),
            Key::PageUp => view.select(view.selected.saturating_sub(PAGE)),
            Key::PageDown => view.select(view.selected.saturating_add(PAGE)),
            Key::Home => view.select(0),
            Key::End => view.select(usize::MAX),
            Key::Tab | Key::Right => view.move_field(true),
            Key::BackTab | Key::Left => view.move_field(false),
            Key::Char(ch) => view.edit_filter(|filter| {
                filter.push(ch);
            }),
            Key::Backspace => view.edit_filter(TextInput::pop),
            Key::Esc if view.filter.is_empty() => view.hide(),
            Key::Esc => view.edit_filter(TextInput::clear),
            Key::Ctrl('n') => {
                view.hide();
                view.mode = Mode::Choose(0);
            }
            // Nothing outside Edit mode changes a record (FR-UI-004, ACC-EDIT-01)
            Key::Ctrl('d' | 's' | 'r' | 'a') => view.notice = Some(Notice::ReadOnly),
            _ => {}
        }
    }

    /// The category list for a new record
    fn chooser_key(&mut self, key: Key) {
        if key == Key::Ctrl('l') {
            return self.lock();
        }
        if !self.report_activity() {
            return;
        }
        let Screen::Unlocked(view) = &mut self.screen else {
            return;
        };
        view.notice = None;
        let Mode::Choose(at) = view.mode else {
            return;
        };
        let last = Category::ALL.len() - 1;
        view.mode = match key {
            Key::Up | Key::BackTab => Mode::Choose(at.saturating_sub(1)),
            Key::Down | Key::Tab => Mode::Choose((at + 1).min(last)),
            Key::Home => Mode::Choose(0),
            Key::End => Mode::Choose(last),
            Key::Enter => Mode::Edit(Editor::new(EditForm::new(Category::ALL[at]))),
            Key::Esc => Mode::Browse,
            _ => Mode::Choose(at),
        };
    }

    /// Edit mode. Ctrl+S and a confirming Ctrl+D send their own request, which counts as
    /// activity; every other key sends `Activity` first. While an action is armed, any key but
    /// its confirming one only disarms it (`FR-UI-006`)
    fn editor_key(&mut self, key: Key) {
        if key == Key::Ctrl('l') {
            return self.lock();
        }
        let armed = self
            .view()
            .and_then(CatalogView::editor)
            .and_then(Editor::armed);
        match (armed, key) {
            (Some(Arming::Delete), Key::Ctrl('d')) => return self.queue_delete(),
            (None, Key::Ctrl('s')) => return self.queue_save(),
            _ => {}
        }
        if !self.report_activity() {
            return;
        }
        let Screen::Unlocked(view) = &mut self.screen else {
            return;
        };
        view.notice = None;
        let Mode::Edit(editor) = &mut view.mode else {
            return;
        };
        if editor.armed.take().is_some() {
            if armed == Some(Arming::Discard) && key == Key::Esc {
                view.mode = Mode::Browse;
                view.notice = Some(Notice::Discarded);
            }
            return;
        }
        let form = &mut editor.form;
        let arm = match key {
            Key::Esc if form.is_dirty() => Some(Arming::Discard),
            Key::Esc => {
                view.mode = Mode::Browse;
                return;
            }
            Key::Ctrl('d') if form.id().is_some() => Some(Arming::Delete),
            Key::Ctrl('d') => {
                view.notice = Some(Notice::NothingToDelete);
                None
            }
            Key::Ctrl('r') => {
                form.toggle_shown();
                None
            }
            Key::Ctrl('a') => {
                form.add_entry();
                None
            }
            Key::Tab | Key::Down => {
                form.move_focus(true);
                None
            }
            Key::BackTab | Key::Up => {
                form.move_focus(false);
                None
            }
            Key::Enter => {
                form.enter();
                None
            }
            Key::Left => {
                form.arrow(false);
                None
            }
            Key::Right => {
                form.arrow(true);
                None
            }
            Key::Home => {
                form.home();
                None
            }
            Key::End => {
                form.end();
                None
            }
            Key::Backspace => {
                form.backspace();
                None
            }
            Key::Char(ch) => {
                form.type_char(ch);
                None
            }
            _ => None,
        };
        if let Some(action) = arm {
            match ElapsedTimer::start(self.clock.clone()) {
                Ok(timer) => editor.armed = Some(Armed { action, timer }),
                Err(_) => view.notice = Some(Notice::NoClock),
            }
        }
    }

    /// Ctrl+S: queues the draft as one `UpdateRecord` or `CreateRecord`, sent once
    /// "Encrypting..." is drawn. A draft that cannot be saved stays, with the reason
    fn queue_save(&mut self) {
        let Some(view) = self.view_mut() else {
            return;
        };
        view.notice = None;
        let Some(editor) = view.editor_mut() else {
            return;
        };
        let request = editor.form.content().map(|content| match editor.form.id() {
            Some(id) => Request::UpdateRecord { id, content },
            None => Request::CreateRecord(content),
        });
        match request {
            Ok(request) => {
                editor.commit = Some(Commit {
                    request,
                    kind: CommitKind::Save,
                });
            }
            Err(invalid) => {
                view.notice = Some(Notice::Invalid(invalid));
                // Nothing was sent, so the key still has to count
                self.report_activity();
            }
        }
    }

    /// The second Ctrl+D within the window: queues one `DeleteRecord`
    fn queue_delete(&mut self) {
        let Some(view) = self.view_mut() else {
            return;
        };
        view.notice = None;
        let Some(editor) = view.editor_mut() else {
            return;
        };
        editor.armed = None;
        if let Some(id) = editor.form.id() {
            editor.commit = Some(Commit {
                request: Request::DeleteRecord { id },
                kind: CommitKind::Delete,
            });
        }
    }

    /// Ctrl+E: fills a draft of the selected record from one `GetRecord`
    fn open_editor(&mut self) {
        let Some(view) = self.view_mut() else {
            return;
        };
        view.notice = None;
        let Some(id) = view.selected().map(|entry| entry.id) else {
            self.report_activity();
            return;
        };
        // One secret context at a time: the revealed value goes before the record comes
        view.hide();
        match self.unlocked_call(&Request::GetRecord { id }) {
            Some(Response::Record(content)) => {
                if let Some(view) = self.view_mut() {
                    view.mode = Mode::Edit(Editor::new(EditForm::existing(id, &content)));
                }
                // The response's copy is wiped here; the draft holds its own
                drop(content);
                self.poll_countdown();
            }
            Some(Response::Error(ErrorKind::NotFound)) => {
                self.refresh_catalog(None);
                if let Some(view) = self.view_mut() {
                    view.notice = Some(Notice::Refused(ErrorKind::NotFound));
                }
            }
            Some(Response::Error(kind)) => {
                if let Some(view) = self.view_mut() {
                    view.notice = Some(Notice::Refused(kind));
                }
            }
            Some(_) => self.fail(UiError::UnexpectedResponse),
            None => {}
        }
    }

    /// Shows the focused field, fetching only it, or hides it if it is the one shown
    fn toggle_reveal(&mut self) {
        let Screen::Unlocked(view) = &mut self.screen else {
            return;
        };
        view.notice = None;
        let Some((id, field)) = view.focused() else {
            self.report_activity();
            return;
        };
        let was_shown = view.revealed() == Some((id, field));
        // One revealed value at a time: the old one is wiped before another is fetched
        view.hide();
        if was_shown {
            self.report_activity();
            return;
        }
        match self.unlocked_call(&Request::RevealField { id, field }) {
            Some(Response::FieldValue(value)) => {
                if let Screen::Unlocked(view) = &mut self.screen {
                    view.revealed = Some(Revealed { id, field, value });
                }
                self.poll_countdown();
            }
            Some(Response::Error(kind)) => {
                if let Screen::Unlocked(view) = &mut self.screen {
                    view.notice = Some(Notice::Refused(kind));
                }
            }
            Some(_) => self.fail(UiError::UnexpectedResponse),
            None => {}
        }
    }

    /// Ctrl+Y: fetches the focused field with one `CopyField` and puts it on the clipboard
    /// without drawing it (`FR-CLIP-001`). The previous copy is purged first, so one value at
    /// most is on the clipboard and timed
    fn copy_focused(&mut self) {
        let Some(view) = self.view_mut() else {
            return;
        };
        view.notice = None;
        let Some((id, field)) = view.focused() else {
            self.report_activity();
            return;
        };
        let notice = match self.unlocked_call(&Request::CopyField { id, field }) {
            Some(Response::FieldValue(value)) => {
                self.purge_clipboard();
                match self.put_on_clipboard(value) {
                    Ok(()) => Notice::Copied,
                    Err(failure) => Notice::CopyFailed(failure),
                }
            }
            Some(Response::Error(kind)) => Notice::CopyRefused(kind),
            Some(_) => return self.fail(UiError::UnexpectedResponse),
            None => return,
        };
        if let Some(view) = self.view_mut() {
            view.notice = Some(notice);
        }
        self.poll_countdown();
    }

    /// Copies `value` and starts its 15 s. Nothing is copied when the clock cannot be read,
    /// since the purge could then never be timed; a value that fails to copy is wiped
    fn put_on_clipboard(&mut self, value: Zeroizing<String>) -> Result<(), ClipboardFailure> {
        let mut timer =
            ElapsedTimer::start(self.clock.clone()).map_err(|_| ClipboardFailure::NoClock)?;
        match self.clipboard.copy(&value) {
            Ok(()) => {
                // The 15 s count from the moment the clipboard holds the value
                timer.restart();
                self.copied = Some(Copied { value, timer });
                Ok(())
            }
            Err(UiError::Clipboard(failure)) => Err(failure),
            Err(_) => Err(ClipboardFailure::ToolFailed),
        }
    }

    /// Takes the copied value off the clipboard if the clipboard still holds it, and wipes the
    /// app's copy (`FR-CLIP-002`). Content that replaced it is never overwritten. Returns
    /// `None` when nothing was copied
    fn purge_clipboard(&mut self) -> Option<Purge> {
        let copied = self.copied.take()?;
        let purge = match self.clipboard.holds(&copied.value) {
            // Cleared before the helper stops, so nothing can put the value back in between
            Ok(true) => match self.clipboard.clear() {
                Ok(()) => Purge::Cleared,
                Err(_) => Purge::Unchecked,
            },
            Ok(false) => Purge::LeftAlone,
            Err(_) => Purge::Unchecked,
        };
        self.clipboard.release();
        drop(copied);
        Some(purge)
    }

    /// Wipes everything, then tells the daemon to lock (`FR-LOCK-003`), then purges the
    /// clipboard
    fn lock(&mut self) {
        let notice = if self.has_unsaved_draft() {
            Notice::LockedDraftDiscarded
        } else {
            Notice::Locked
        };
        self.screen = Screen::Locked(LockScreen::new(Some(notice)));
        match self.call(&Request::Lock) {
            Ok(Response::Done) => {
                self.purge_clipboard();
                self.refresh_status();
            }
            Ok(_) => self.fail(UiError::UnexpectedResponse),
            Err(err) => self.fail(err),
        }
    }

    /// Sends `Activity`; returns whether the vault is still open
    fn report_activity(&mut self) -> bool {
        self.countdown_request(&Request::Activity)
    }

    fn poll_countdown(&mut self) {
        self.countdown_request(&Request::IdleRemaining);
    }

    /// Sends `Activity` or `IdleRemaining` and shows the seconds left; returns whether the vault
    /// is still open
    fn countdown_request(&mut self, request: &Request) -> bool {
        match self.unlocked_call(request) {
            Some(Response::IdleRemaining { seconds }) => {
                if let Screen::Unlocked(view) = &mut self.screen {
                    view.countdown = Some(seconds);
                }
                true
            }
            Some(_) => {
                self.fail(UiError::UnexpectedResponse);
                false
            }
            None => false,
        }
    }

    /// Fetches the catalog right after an unlock
    fn open_catalog(&mut self, warning: Option<Warning>) {
        match self.unlocked_call(&Request::ListCatalog) {
            Some(Response::Catalog(entries)) => {
                self.screen = Screen::Unlocked(CatalogView::new(entries, warning));
                self.poll_countdown();
            }
            Some(_) => self.fail(UiError::UnexpectedResponse),
            None => {}
        }
    }

    /// Fetches the catalog again after a commit, keeping the filter and the mode
    fn refresh_catalog(&mut self, select: Option<u64>) {
        match self.unlocked_call(&Request::ListCatalog) {
            Some(Response::Catalog(entries)) => {
                if let Some(view) = self.view_mut() {
                    view.replace_entries(entries, select);
                }
            }
            Some(_) => self.fail(UiError::UnexpectedResponse),
            None => {}
        }
    }

    /// A request that needs the vault open
    fn unlocked_call(&mut self, request: &Request) -> Option<Response> {
        let result = self.call(request);
        self.unlocked(result)
    }

    /// The answer to a request that needs the vault open. `VaultLocked` means the daemon's
    /// watchdog locked it: everything is wiped, draft and clipboard included, and the lock
    /// screen says so. Returns `None` once the vault is locked or the connection is gone
    fn unlocked(&mut self, result: Result<Response, UiError>) -> Option<Response> {
        match result {
            Ok(Response::Error(ErrorKind::VaultLocked)) => {
                let notice = if self.has_unsaved_draft() {
                    Notice::IdleLockedDraftDiscarded
                } else {
                    Notice::IdleLocked
                };
                self.screen = Screen::Locked(LockScreen::new(Some(notice)));
                self.purge_clipboard();
                self.refresh_status();
                None
            }
            Ok(response) => Some(response),
            Err(err) => {
                self.fail(err);
                None
            }
        }
    }

    /// Fetches the daemon's status for the lock screen. A daemon that still reports the vault
    /// unlocked is told to lock, so the lock screen never sits over an open vault
    fn refresh_status(&mut self) {
        let status = match self.call(&Request::Status) {
            Ok(Response::Status(status)) => status,
            Ok(_) => return self.fail(UiError::UnexpectedResponse),
            Err(err) => return self.fail(err),
        };
        if status.vault == VaultState::Unlocked {
            match self.call(&Request::Lock) {
                Ok(Response::Done) => {}
                Ok(_) => return self.fail(UiError::UnexpectedResponse),
                Err(err) => return self.fail(err),
            }
        }
        if let Screen::Locked(lock) = &mut self.screen {
            lock.set_status(status);
        }
    }

    fn call(&mut self, request: &Request) -> Result<Response, UiError> {
        self.conn
            .as_mut()
            .ok_or(UiError::Disconnected)?
            .call(request)
    }

    fn view(&self) -> Option<&CatalogView> {
        match &self.screen {
            Screen::Unlocked(view) => Some(view),
            _ => None,
        }
    }

    fn view_mut(&mut self) -> Option<&mut CatalogView> {
        match &mut self.screen {
            Screen::Unlocked(view) => Some(view),
            _ => None,
        }
    }

    fn has_unsaved_draft(&self) -> bool {
        self.view().is_some_and(CatalogView::has_unsaved_draft)
    }

    /// Wipes everything, purges the clipboard, closes the connection and waits for the daemon
    /// to exit
    fn fail(&mut self, err: UiError) {
        let draft_discarded = self.has_unsaved_draft();
        self.screen = Screen::Starting;
        self.purge_clipboard();
        let daemon_line = self.conn.take().and_then(Connection::close);
        self.screen = Screen::Stopped(Stopped {
            reason: err.to_string(),
            daemon_line,
            draft_discarded,
        });
    }
}

/// Quitting, by key, signal or panic, takes a copied value off the clipboard
impl Drop for App {
    fn drop(&mut self) {
        self.screen = Screen::Starting;
        self.purge_clipboard();
    }
}

impl fmt::Debug for App {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("App")
            .field("screen", &self.screen)
            .field("connected", &self.conn.is_some())
            .field("copied", &self.copied.is_some())
            .finish_non_exhaustive()
    }
}

/// The keyfile to send and whether to warn about where it is. A relative path is made
/// absolute against this process's working directory, since the daemon's may differ
fn keyfile_request(
    input: &TextInput,
    vault_dir: Option<&Path>,
) -> Result<(Option<KeyfilePath>, Option<Warning>), Notice> {
    if input.is_empty() {
        return Ok((None, None));
    }
    let bytes = keyfile_path(input);
    let path = Path::new(OsStr::from_bytes(&bytes));
    let keyfile = KeyfilePath::new(path).map_err(|_| Notice::KeyfilePathTooLong)?;
    Ok((Some(keyfile), location_warning(path, vault_dir)))
}

/// The warning about a typed keyfile path, if it names a file on the vault's filesystem
/// (`RR-02`); none for an empty path or one that cannot be checked
fn keyfile_warning(input: &TextInput, vault_dir: Option<&Path>) -> Option<Warning> {
    if input.is_empty() {
        return None;
    }
    let bytes = keyfile_path(input);
    location_warning(Path::new(OsStr::from_bytes(&bytes)), vault_dir)
}

/// The typed path as absolute bytes in a wiped buffer
fn keyfile_path(input: &TextInput) -> Zeroizing<Vec<u8>> {
    let cwd = if input.chars().first() == Some(&'/') {
        None
    } else {
        Some(env::current_dir().unwrap_or_else(|_| PathBuf::from("/")))
    };
    let prefix = cwd
        .as_ref()
        .map_or(&[][..], |cwd| cwd.as_os_str().as_bytes());
    let mut bytes = Zeroizing::new(Vec::with_capacity(prefix.len() + 1 + input.utf8_len()));
    if cwd.is_some() {
        bytes.extend_from_slice(prefix);
        bytes.push(b'/');
    }
    let mut utf8 = [0u8; 4];
    for ch in input.chars() {
        bytes.extend_from_slice(ch.encode_utf8(&mut utf8).as_bytes());
    }
    utf8.zeroize();
    bytes
}

fn location_warning(path: &Path, vault_dir: Option<&Path>) -> Option<Warning> {
    vault_dir
        .and_then(|vault| keyfile_location(vault, path).ok())
        .filter(|location| *location == KeyfileLocation::SameFilesystem)
        .map(|_| Warning::KeyfileBesideVault)
}

/// The masked fields a record has, in display order
pub fn masked_fields(summary: &RecordSummary) -> Vec<SecretField> {
    match summary {
        RecordSummary::Credentials { has_notes, .. } => {
            let mut fields = vec![SecretField::Password];
            if *has_notes {
                fields.push(SecretField::Notes);
            }
            fields
        }
        RecordSummary::Secrets { .. } => vec![SecretField::SecretValue],
        RecordSummary::Hashes { has_salt, .. } => {
            let mut fields = vec![SecretField::HashValue];
            if *has_salt {
                fields.push(SecretField::Salt);
            }
            fields
        }
        RecordSummary::Notes => vec![SecretField::Content],
        RecordSummary::ItemSet {
            has_notes, keys, ..
        } => {
            let mut fields = Vec::with_capacity(keys.len() + 1);
            if *has_notes {
                fields.push(SecretField::Notes);
            }
            fields.extend(keys.iter().map(|key| SecretField::Entry(*key)));
            fields
        }
    }
}

/// The record category's display name
pub fn kind_name(summary: &RecordSummary) -> &'static str {
    Category::of(summary).name()
}

/// The label of a masked field
pub fn field_label(field: SecretField) -> FieldLabel {
    FieldLabel(field)
}

/// Displays a masked field's label without allocating
#[derive(Debug, Clone, Copy)]
pub struct FieldLabel(SecretField);

impl fmt::Display for FieldLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            SecretField::Password => f.write_str("Password"),
            SecretField::Notes => f.write_str("Notes"),
            SecretField::SecretValue => f.write_str("Secret"),
            SecretField::HashValue => f.write_str("Hash"),
            SecretField::Salt => f.write_str("Salt"),
            SecretField::Content => f.write_str("Note"),
            SecretField::Entry(key) => write!(f, "Entry {key}"),
        }
    }
}

pub fn tag_name(tag: SecretTag) -> &'static str {
    match tag {
        SecretTag::ApiKey => "API key",
        SecretTag::PrivateKey => "Private key",
        SecretTag::SeedPhrase => "Seed phrase",
        SecretTag::RecoveryCode => "Recovery code",
        SecretTag::Custom => "Custom",
    }
}

pub fn algorithm_name(algorithm: &HashAlgorithm) -> &str {
    match algorithm {
        HashAlgorithm::Md5 => "MD5",
        HashAlgorithm::Sha1 => "SHA-1",
        HashAlgorithm::Sha256 => "SHA-256",
        HashAlgorithm::Sha384 => "SHA-384",
        HashAlgorithm::Sha512 => "SHA-512",
        HashAlgorithm::Sha3_256 => "SHA3-256",
        HashAlgorithm::Sha3_512 => "SHA3-512",
        HashAlgorithm::Blake2b => "BLAKE2b",
        HashAlgorithm::Blake3 => "BLAKE3",
        HashAlgorithm::Other(name) => name.as_str(),
    }
}

/// The record's fields shown in clear: the non-sensitive ones of its category
pub fn clear_fields(summary: &RecordSummary) -> [Option<(&'static str, &str)>; 3] {
    match summary {
        RecordSummary::Credentials {
            service,
            username,
            url,
            ..
        } => [
            Some(("Service", service.as_str())),
            Some(("Username", username.as_str())),
            url.as_ref().map(|url| ("URL", url.as_str())),
        ],
        RecordSummary::Secrets { identifier, tag } => [
            Some(("Identifier", identifier.as_str())),
            Some(("Kind", tag_name(*tag))),
            None,
        ],
        RecordSummary::Hashes {
            target_name,
            algorithm,
            ..
        } => [
            Some(("Target", target_name.as_str())),
            Some(("Algorithm", algorithm_name(algorithm))),
            None,
        ],
        RecordSummary::Notes => [None, None, None],
        RecordSummary::ItemSet { service, url, .. } => [
            Some(("Service", service.as_str())),
            url.as_ref().map(|url| ("URL", url.as_str())),
            None,
        ],
    }
}

/// Whether the title or a clear field contains the filter, ignoring case. Masked values are
/// not in the catalog, so they are never searched
fn matches_filter(entry: &CatalogEntry, filter: &[char]) -> bool {
    filter.is_empty()
        || contains_folded(&entry.title, filter)
        || clear_fields(&entry.summary)
            .iter()
            .flatten()
            .any(|(_, value)| contains_folded(value, filter))
}

/// Case-insensitive substring search that allocates nothing
fn contains_folded(haystack: &str, needle: &[char]) -> bool {
    haystack.char_indices().any(|(start, _)| {
        let mut rest = haystack[start..].chars();
        needle
            .iter()
            .all(|want| rest.next().is_some_and(|got| fold(got) == fold(*want)))
    })
}

fn fold(ch: char) -> char {
    ch.to_lowercase().next().unwrap_or(ch)
}
