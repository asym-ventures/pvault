//! The screen state machine (PRD §6.1, ADR-0007)
//!
//! ```text
//! Starting ──▶ Locked ──Enter──▶ Decrypting ──Unlocked──▶ Unlocked (read-only catalog)
//!                ▲                    │ refused                │
//!                └────────────────────┘◀── Ctrl+L, watchdog ───┘
//! any state ── connection lost ──▶ Stopped ──R──▶ Starting
//! ```
//!
//! The app holds no terminal. The event loop feeds it keys and one tick a second, draws it, and
//! runs a queued unlock with [`App::complete`] only after "Decrypting..." is on screen, so it
//! runs headless in tests.
//!
//! - Locked: the passphrase, an optional confirmation and keyfile path are typed into
//!   [`TextInput`]s and wiped once sent. Unlock stays disabled, behind a banner, while the
//!   daemon reports host memory as insufficient or unverifiable (`REL-SAFE-001`). Every refusal
//!   is shown as the daemon's fixed, plain-language reason; all credential and vault file
//!   failures are one generic message (`FR-AUTH-003`, `FR-AUTH-004`). Nothing from the vault
//!   exists in the app while locked (`ACC-STATE-01`).
//! - Unlocked: the catalog carries no sensitive value (`FR-UI-002`). Enter fetches exactly the
//!   focused field with one `RevealField` (`FR-UI-003`); at most one value is revealed at a
//!   time, and it is wiped on hide, record or filter change, lock, the daemon's watchdog lock
//!   and disconnect. Nothing is ever sent that changes the vault (`FR-UI-004`).
//! - Every key while unlocked is user activity (`FR-LOCK-002`): one that sends no request of
//!   its own sends `Activity` before it takes effect. Ticks poll `IdleRemaining`, which never
//!   resets the countdown (`FR-UI-007`). Ctrl+L locks in one action (`FR-LOCK-003`).
//! - A daemon that answers `VaultLocked` has locked on its own watchdog; the app wipes and
//!   shows the lock screen. A broken connection wipes everything and stops

use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::mem;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use vault_ipc::{
    CatalogEntry, ErrorKind, HashAlgorithm, KeyfilePath, MemoryState, RecordSummary, Request,
    Response, SecretField, SecretTag, StatusReport, VaultState, MAX_KEYFILE_PATH_LEN,
};
use vault_platform::{keyfile_location, KeyfileLocation};
use zeroize::{Zeroize, Zeroizing};

use crate::daemon::{Connection, Launcher};
use crate::error::UiError;
use crate::input::{Key, TextInput};

/// How often the event loop ticks: the countdown is polled once per tick while unlocked
pub const TICK: Duration = Duration::from_secs(1);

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
            ticks: 0,
        }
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

/// The unlocked, read-only catalog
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
        };
        view.apply_filter();
        view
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
            .finish_non_exhaustive()
    }
}

/// Why the daemon is gone
#[derive(Debug)]
pub struct Stopped {
    reason: String,
    daemon_line: Option<String>,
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
}

/// The pvault-ui state machine over one daemon connection at a time
pub struct App {
    // Dropped first: everything shown is wiped before the connection closes
    screen: Screen,
    conn: Option<Connection>,
    connector: Box<dyn Connect>,
    vault_dir: Option<PathBuf>,
}

impl App {
    /// An app that has not started its daemon yet; `vault_dir` is where the daemon's vault
    /// lives, for the keyfile check (`OD-SEC-04`)
    pub fn new(connector: Box<dyn Connect>, vault_dir: Option<PathBuf>) -> Self {
        Self {
            screen: Screen::Starting,
            conn: None,
            connector,
            vault_dir,
        }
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

    /// Whether anything read from the vault is held: catalog entries or a revealed value.
    /// Never while locked (`ACC-STATE-01`)
    pub fn holds_vault_data(&self) -> bool {
        matches!(self.screen, Screen::Unlocked(_))
    }

    /// Whether an unlock waits for [`App::complete`]
    pub fn is_pending(&self) -> bool {
        matches!(self.screen, Screen::Decrypting(_))
    }

    /// Handles one key
    pub fn key(&mut self, key: Key) -> Flow {
        if matches!(key, Key::Ctrl('q' | 'c')) {
            return Flow::Quit;
        }
        match &self.screen {
            Screen::Starting | Screen::Decrypting(_) => {}
            Screen::Locked(_) => self.lock_screen_key(key),
            Screen::Unlocked(_) => self.catalog_key(key),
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

    /// Sends the queued unlock or vault creation and waits for it, then opens the catalog or
    /// returns to the lock screen with the daemon's reason. `interrupt`, the signal
    /// descriptor, ends the wait; the app must then quit
    pub fn complete(&mut self, interrupt: Option<BorrowedFd<'_>>) -> Flow {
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

    /// The daemon's socket turned readable with no request in flight: it closed the
    /// connection. Everything is wiped
    pub fn hang_up(&mut self) {
        self.fail(UiError::Disconnected);
    }

    fn lock_screen_key(&mut self, key: Key) {
        let Screen::Locked(lock) = &mut self.screen else {
            return;
        };
        match key {
            Key::Enter => self.submit(),
            Key::Tab | Key::Down => lock.move_focus(true),
            Key::BackTab | Key::Up => lock.move_focus(false),
            Key::Backspace => lock.focused_mut().pop(),
            Key::Esc => {
                lock.wipe();
                lock.notice = None;
            }
            Key::Char(ch) => {
                lock.focused_mut().push(ch);
                lock.notice = None;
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

    fn catalog_key(&mut self, key: Key) {
        match key {
            Key::Ctrl('l') => return self.lock(),
            Key::Enter => return self.toggle_reveal(),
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
            _ => {}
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

    /// Wipes everything, then tells the daemon to lock (`FR-LOCK-003`)
    fn lock(&mut self) {
        self.screen = Screen::Locked(LockScreen::new(Some(Notice::Locked)));
        match self.call(&Request::Lock) {
            Ok(Response::Done) => self.refresh_status(),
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

    /// A request that needs the vault open. `VaultLocked` means the daemon's watchdog locked
    /// it: everything is wiped and the lock screen says so. Returns `None` once the vault is
    /// locked or the connection is gone
    fn unlocked_call(&mut self, request: &Request) -> Option<Response> {
        match self.call(request) {
            Ok(Response::Error(ErrorKind::VaultLocked)) => {
                self.screen = Screen::Locked(LockScreen::new(Some(Notice::IdleLocked)));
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

    /// Wipes everything, closes the connection and waits for the daemon to exit
    fn fail(&mut self, err: UiError) {
        self.screen = Screen::Starting;
        let daemon_line = self.conn.take().and_then(Connection::close);
        self.screen = Screen::Stopped(Stopped {
            reason: err.to_string(),
            daemon_line,
        });
    }
}

impl fmt::Debug for App {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("App")
            .field("screen", &self.screen)
            .field("connected", &self.conn.is_some())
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
    let cwd = if input.chars()[0] == '/' {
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
    let path = Path::new(OsStr::from_bytes(&bytes));
    let keyfile = KeyfilePath::new(path).map_err(|_| Notice::KeyfilePathTooLong)?;
    let warning = vault_dir
        .and_then(|vault| keyfile_location(vault, path).ok())
        .filter(|location| *location == KeyfileLocation::SameFilesystem)
        .map(|_| Warning::KeyfileBesideVault);
    Ok((Some(keyfile), warning))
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
    match summary {
        RecordSummary::Credentials { .. } => "Login",
        RecordSummary::Secrets { .. } => "Secret",
        RecordSummary::Hashes { .. } => "Hash",
        RecordSummary::Notes => "Note",
        RecordSummary::ItemSet { .. } => "Item set",
    }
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
