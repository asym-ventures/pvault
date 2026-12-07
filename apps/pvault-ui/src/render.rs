//! Draws the app into an in-memory grid of cells, and the grid into terminal bytes (ADR-0007)
//!
//! Everything is drawn into a [`Frame`] first, so the same code renders to the terminal and to
//! memory for headless tests and the `PERF-RESP-001` benchmark. The whole frame is rewritten
//! each time, so text from an earlier frame, a revealed value included, never survives on
//! screen once the app stops showing it.
//!
//! The cell grid and the byte buffer are allocated once per terminal size and wiped before they
//! are freed or reused, so record text and revealed values never reach freed memory
//! (`SEC-MEM-003`). No `String` is built from record content: text is copied cell by cell.
//!
//! Record text never steers the terminal: control characters are drawn as U+FFFD and
//! zero-width characters are dropped, so a hostile title cannot inject an escape sequence.
//! Sensitive fields are drawn as [`MASK`] unless revealed, in the catalog and in the edit form
//! alike (`FR-UI-002`). A copied value is never drawn (`FR-CLIP-001`)

use std::fmt::{self, Write as _};

use unicode_width::UnicodeWidthChar;
use vault_ipc::{ErrorKind, MemoryState};
use zeroize::{Zeroize, Zeroizing};

use crate::app::{
    clear_fields, field_label, kind_name, masked_fields, tag_name, App, Arming, AuthMode,
    CatalogView, Editor, FormField, LockScreen, Mode, Notice, Pending, Screen, Stopped, Warning,
    DRAFT_ALERT_SECS,
};
use crate::edit::{Category, EditField, EditForm, FieldKind};

/// What every masked field shows: the same twelve bullets whatever the value, so not even its
/// length shows (`FR-UI-002`)
pub const MASK: &str = "••••••••••••";

/// Smallest terminal anything is drawn in; smaller ones get a request to enlarge it
pub const MIN_WIDTH: usize = 40;
pub const MIN_HEIGHT: usize = 12;

/// Marks the second column of a wide character
const WIDE_TAIL: char = '\0';

/// Rows a shown multi-line field takes in the edit form
const MULTILINE_ROWS: usize = 6;

/// Longest SGR sequence plus the longest UTF-8 character: the most bytes one cell encodes to
const CELL_MAX: usize = 16;

/// Most bytes a row adds besides its cells: cursor position and the closing reset
const ROW_OVERHEAD: usize = 16;

const FRAME_BEGIN: &[u8] = b"\x1b[?2026h\x1b[?25l";
const FRAME_END: &[u8] = b"\x1b[?2026l";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    Plain,
    Dim,
    Bold,
    Inverse,
    /// The RAM banner and warnings
    Alert,
}

impl Style {
    /// The SGR sequence; at most `CELL_MAX - 4` bytes
    fn sgr(self) -> &'static [u8] {
        match self {
            Style::Plain => b"\x1b[0m",
            Style::Dim => b"\x1b[0;2m",
            Style::Bold => b"\x1b[0;1m",
            Style::Inverse => b"\x1b[0;7m",
            Style::Alert => b"\x1b[0;1;37;41m",
        }
    }
}

#[derive(Clone, Copy)]
struct Cell {
    ch: char,
    style: Style,
}

const BLANK: Cell = Cell {
    ch: ' ',
    style: Style::Plain,
};

impl Zeroize for Cell {
    fn zeroize(&mut self) {
        self.ch.zeroize();
        self.style = Style::Plain;
    }
}

/// One screenful of styled cells
pub struct Frame {
    width: usize,
    height: usize,
    cells: Zeroizing<Vec<Cell>>,
}

impl Frame {
    pub fn new(width: u16, height: u16) -> Self {
        let (width, height) = (usize::from(width), usize::from(height));
        Self {
            width,
            height,
            cells: Zeroizing::new(vec![BLANK; width * height]),
        }
    }

    pub fn width(&self) -> usize {
        self.width
    }

    pub fn height(&self) -> usize {
        self.height
    }

    /// A blank frame of the new size; the old cells are wiped as they are freed
    pub fn resize(&mut self, width: u16, height: u16) {
        if (usize::from(width), usize::from(height)) != (self.width, self.height) {
            *self = Self::new(width, height);
        }
    }

    /// Blanks every cell
    pub fn clear(&mut self) {
        self.cells.fill(BLANK);
    }

    /// Writes `text` on row `y` from column `x`, in at most `max` columns, and returns the
    /// columns used. Text that does not fit is cut and ends in '…'
    pub fn put(&mut self, x: usize, y: usize, max: usize, text: &str, style: Style) -> usize {
        self.put_chars(x, y, max, text.chars(), style)
    }

    /// As [`Frame::put`], for formatted text that holds no record content
    pub fn put_fmt(
        &mut self,
        x: usize,
        y: usize,
        max: usize,
        style: Style,
        args: fmt::Arguments<'_>,
    ) -> usize {
        let mut text = String::new();
        let _ = text.write_fmt(args);
        self.put(x, y, max, &text, style)
    }

    /// Writes `count` copies of `ch`, cut at `max` columns; returns the columns used
    pub fn put_repeat(
        &mut self,
        x: usize,
        y: usize,
        max: usize,
        ch: char,
        count: usize,
        style: Style,
    ) -> usize {
        self.put_chars(x, y, max, std::iter::repeat_n(ch, count), style)
    }

    /// Writes the end of `chars` that fits in `max` columns, starting with '…' when cut, so the
    /// end of a long path stays visible while it is typed; returns the columns used
    pub fn put_tail(
        &mut self,
        x: usize,
        y: usize,
        max: usize,
        chars: &[char],
        style: Style,
    ) -> usize {
        let max = self.room(x, y, max);
        let total: usize = chars
            .iter()
            .filter_map(|ch| shown(*ch))
            .map(|(_, w)| w)
            .sum();
        if total <= max {
            return self.put_chars(x, y, max, chars.iter().copied(), style);
        }
        let mut skip = total - max.saturating_sub(1);
        let mut start = 0;
        for (index, ch) in chars.iter().enumerate() {
            if skip == 0 {
                start = index;
                break;
            }
            skip = skip.saturating_sub(shown(*ch).map_or(0, |(_, w)| w));
            start = index + 1;
        }
        self.set(x, y, '…', 1, style);
        1 + self.put_chars(x + 1, y, max - 1, chars[start..].iter().copied(), style)
    }

    /// Writes `text` wrapped into `width` columns and at most `rows` rows; '\n' starts a new row.
    /// Returns the rows used, at least one
    pub fn put_wrapped(
        &mut self,
        x: usize,
        y: usize,
        width: usize,
        rows: usize,
        text: &str,
        style: Style,
    ) -> usize {
        let width = self.room(x, y, width);
        if width == 0 || rows == 0 {
            return 1;
        }
        let (mut row, mut col) = (0, 0);
        for ch in text.chars() {
            if ch == '\n' {
                row += 1;
                col = 0;
                if row == rows {
                    return rows;
                }
                continue;
            }
            if ch == '\r' {
                continue;
            }
            let Some((ch, w)) = shown(ch) else {
                continue;
            };
            if col + w > width {
                row += 1;
                col = 0;
                if row == rows {
                    return rows;
                }
            }
            self.set(x + col, y + row, ch, w, style);
            col += w;
        }
        row + 1
    }

    /// As [`Frame::put`], for typed text held as `char`s
    pub fn put_text(
        &mut self,
        x: usize,
        y: usize,
        max: usize,
        chars: &[char],
        style: Style,
    ) -> usize {
        self.put_chars(x, y, max, chars.iter().copied(), style)
    }

    /// Writes an edited field's `chars` wrapped into `width` columns, showing at most `rows`
    /// rows: those around `cursor`, which is drawn inverted, or the first ones without a cursor.
    /// In a multi-line field '\n' starts a new row; elsewhere it is drawn as U+FFFD. Returns
    /// the rows used, at least one
    #[allow(clippy::too_many_arguments)]
    pub fn put_editable(
        &mut self,
        x: usize,
        y: usize,
        width: usize,
        rows: usize,
        chars: &[char],
        multiline: bool,
        cursor: Option<usize>,
        style: Style,
    ) -> usize {
        let width = self.room(x, y, width);
        if width == 0 || rows == 0 {
            return 1;
        }
        let mut at_cursor = None;
        let end = lay_out(chars, width, multiline, |index, row, col, ch, _| {
            if Some(index) == cursor {
                at_cursor = Some((row, col, ch));
            }
        });
        let (cursor_row, cursor_col, cursor_ch) = match (cursor, at_cursor) {
            (Some(_), Some(place)) => place,
            (Some(_), None) => (end.0, end.1, ' '),
            (None, _) => (0, 0, ' '),
        };
        let first = cursor_row.saturating_sub(rows - 1);
        lay_out(chars, width, multiline, |_, row, col, ch, w| {
            if w > 0 && row >= first && row < first + rows {
                self.set(x + col, y + row - first, ch, w, style);
            }
        });
        if cursor.is_some() {
            let ch = if cursor_ch == '\0' { ' ' } else { cursor_ch };
            let w = shown(ch).map_or(1, |(_, w)| w);
            self.set(
                x + cursor_col,
                y + cursor_row - first,
                ch,
                w,
                Style::Inverse,
            );
        }
        (end.0 + 1).min(rows).max(cursor_row + 1 - first)
    }

    /// Gives every cell of row `y` this style, as a background for what is written next
    pub fn fill_row(&mut self, y: usize, style: Style) {
        if y < self.height {
            let row = y * self.width;
            self.cells[row..row + self.width].fill(Cell { ch: ' ', style });
        }
    }

    /// Whether `needle` appears within one row; allocates nothing
    pub fn contains(&self, needle: &str) -> bool {
        (0..self.height).any(|y| {
            let row = &self.cells[y * self.width..(y + 1) * self.width];
            (0..row.len()).any(|start| {
                let mut cells = row[start..].iter().filter(|cell| cell.ch != WIDE_TAIL);
                needle
                    .chars()
                    .all(|want| cells.next().is_some_and(|cell| cell.ch == want))
            })
        })
    }

    /// Row `y` as text with trailing blanks removed. The string is not wiped: for tests and
    /// debugging only, never with a secret on screen outside a test
    pub fn row_text(&self, y: usize) -> String {
        let row = &self.cells[y * self.width..(y + 1) * self.width];
        let text: String = row
            .iter()
            .filter(|cell| cell.ch != WIDE_TAIL)
            .map(|cell| cell.ch)
            .collect();
        text.trim_end().to_owned()
    }

    /// Encodes the frame as terminal bytes into `out`: synchronized output, every row from its
    /// first column, styles as SGR sequences. `out` is wiped first, and replaced by a wiped-on-drop
    /// buffer large enough for any frame of this size, so it never grows while written
    pub fn encode(&self, out: &mut Zeroizing<Vec<u8>>) {
        let bound = FRAME_BEGIN.len()
            + FRAME_END.len()
            + self.height * (ROW_OVERHEAD + self.width * CELL_MAX);
        out.zeroize();
        if out.capacity() < bound {
            *out = Zeroizing::new(Vec::with_capacity(bound));
        }
        out.extend_from_slice(FRAME_BEGIN);
        let mut utf8 = [0u8; 4];
        for (y, row) in self.cells.chunks(self.width.max(1)).enumerate() {
            out.extend_from_slice(b"\x1b[");
            push_decimal(out, y + 1);
            out.extend_from_slice(b";1H");
            let mut style = None;
            for cell in row.iter().filter(|cell| cell.ch != WIDE_TAIL) {
                if style != Some(cell.style) {
                    out.extend_from_slice(cell.style.sgr());
                    style = Some(cell.style);
                }
                out.extend_from_slice(cell.ch.encode_utf8(&mut utf8).as_bytes());
            }
            out.extend_from_slice(Style::Plain.sgr());
        }
        out.extend_from_slice(FRAME_END);
        utf8.zeroize();
        debug_assert!(out.len() <= bound, "frame outgrew its buffer");
    }

    /// Columns left on row `y` from column `x`, at most `max`; 0 off the frame
    fn room(&self, x: usize, y: usize, max: usize) -> usize {
        if y >= self.height || x >= self.width {
            0
        } else {
            max.min(self.width - x)
        }
    }

    fn put_chars(
        &mut self,
        x: usize,
        y: usize,
        max: usize,
        chars: impl Iterator<Item = char> + Clone,
        style: Style,
    ) -> usize {
        let max = self.room(x, y, max);
        if max == 0 {
            return 0;
        }
        let total: usize = chars.clone().filter_map(shown).map(|(_, w)| w).sum();
        let budget = if total > max { max - 1 } else { max };
        let mut col = 0;
        for (ch, w) in chars.filter_map(shown) {
            if col + w > budget {
                break;
            }
            self.set(x + col, y, ch, w, style);
            col += w;
        }
        if total > max {
            self.set(x + col, y, '…', 1, style);
            col += 1;
        }
        col
    }

    fn set(&mut self, x: usize, y: usize, ch: char, width: usize, style: Style) {
        let at = y * self.width + x;
        self.cells[at] = Cell { ch, style };
        if width == 2 && x + 1 < self.width {
            self.cells[at + 1] = Cell {
                ch: WIDE_TAIL,
                style,
            };
        }
    }
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("width", &self.width)
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

/// Steps through `chars` as laid out from column 0 of row 0 in `width` columns, calling
/// `each(index, row, col, ch, columns)` for every character: what is drawn and where, with 0
/// columns for one that draws nothing, such as '\n' in a multi-line field. Returns the row and
/// column just past the last character
fn lay_out(
    chars: &[char],
    width: usize,
    multiline: bool,
    mut each: impl FnMut(usize, usize, usize, char, usize),
) -> (usize, usize) {
    let (mut row, mut col) = (0, 0);
    for (index, &ch) in chars.iter().enumerate() {
        if multiline && ch == '\n' {
            each(index, row, col, ' ', 0);
            row += 1;
            col = 0;
            continue;
        }
        let Some((drawn, w)) = shown(ch) else {
            each(index, row, col, ' ', 0);
            continue;
        };
        if col + w > width {
            row += 1;
            col = 0;
        }
        each(index, row, col, drawn, w);
        col += w;
    }
    if col >= width {
        (row + 1, 0)
    } else {
        (row, col)
    }
}

/// How a character is drawn: control characters as U+FFFD, zero-width ones not at all
fn shown(ch: char) -> Option<(char, usize)> {
    if ch.is_control() {
        return Some(('\u{FFFD}', 1));
    }
    match ch.width() {
        Some(0) | None => None,
        Some(width) => Some((ch, width.min(2))),
    }
}

fn push_decimal(out: &mut Vec<u8>, mut value: usize) {
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..]);
}

/// Draws `app` into `frame`, replacing everything on it
pub fn render(app: &App, frame: &mut Frame) {
    frame.clear();
    if frame.width < MIN_WIDTH || frame.height < MIN_HEIGHT {
        frame.put(
            0,
            0,
            frame.width,
            "Enlarge the terminal to use pvault",
            Style::Plain,
        );
        return;
    }
    match app.screen() {
        Screen::Starting => {
            header(frame, "Starting");
            frame.put(
                2,
                2,
                frame.width - 4,
                "Starting the vault service...",
                Style::Bold,
            );
        }
        Screen::Locked(lock) => lock_screen(lock, frame),
        Screen::Decrypting(pending) => decrypting(pending, frame),
        Screen::Unlocked(view) => unlocked(app, view, frame),
        Screen::Stopped(stopped) => stopped_screen(stopped, frame),
    }
}

/// Top row: the name on the left, `right` right-aligned
fn header(frame: &mut Frame, right: &str) {
    header_styled(frame, right, Style::Plain);
}

fn header_styled(frame: &mut Frame, right: &str, style: Style) {
    frame.put(1, 0, 8, "pvault", Style::Bold);
    let width = right
        .chars()
        .filter_map(shown)
        .map(|(_, w)| w)
        .sum::<usize>();
    let x = frame.width.saturating_sub(width + 1).max(9);
    frame.put(x, 0, frame.width - x, right, style);
}

/// A full-width alert row, for warnings that must not be missed
fn alert_row(frame: &mut Frame, y: usize, args: fmt::Arguments<'_>) {
    frame.fill_row(y, Style::Alert);
    frame.put_fmt(1, y, frame.width - 2, Style::Alert, args);
}

fn warning_row(frame: &mut Frame, y: usize, warning: Warning) {
    alert_row(frame, y, format_args!("! {warning}"));
}

/// Bottom row: key hints
fn footer(frame: &mut Frame, hints: &str) {
    let y = frame.height - 1;
    frame.put(1, y, frame.width - 2, hints, Style::Dim);
}

fn lock_screen(lock: &LockScreen, frame: &mut Frame) {
    let width = frame.width - 4;
    header(frame, "Locked");
    let mut y = 2;
    let banner = lock.status().and_then(|status| match status.memory {
        MemoryState::Sufficient => None,
        MemoryState::Insufficient => Some(ErrorKind::InsufficientMemory),
        MemoryState::Unverifiable => Some(ErrorKind::MemoryUnverifiable),
    });
    if let Some(kind) = banner {
        frame.fill_row(y, Style::Alert);
        frame.put_fmt(
            1,
            y,
            frame.width - 2,
            Style::Alert,
            format_args!(" ! {kind}"),
        );
        y += 2;
    }
    let (title, action) = match lock.mode() {
        AuthMode::Unlock => ("Unlock the vault", "Unlock"),
        AuthMode::Create => ("No vault yet: create one", "Create vault"),
    };
    frame.put(2, y, width, title, Style::Bold);
    y += 2;
    for &field in lock.fields() {
        let focused = field == lock.focus();
        if focused {
            frame.put(2, y, 1, "▸", Style::Bold);
        }
        let label = match field {
            FormField::Passphrase => "Passphrase",
            FormField::Confirm => "Repeat it",
            FormField::Keyfile => "Keyfile",
        };
        frame.put(4, y, 12, label, Style::Plain);
        let input = lock.field(field);
        let room = frame.width.saturating_sub(19);
        match field {
            // Only bullets: the passphrase itself is never drawn
            FormField::Passphrase | FormField::Confirm => {
                frame.put_repeat(17, y, room, '•', input.len(), Style::Plain);
            }
            FormField::Keyfile if input.is_empty() => {
                frame.put(17, y, room, "optional path", Style::Dim);
            }
            FormField::Keyfile => {
                frame.put_tail(17, y, room, input.chars(), Style::Plain);
            }
        }
        y += 1;
    }
    y += 1;
    if lock.can_execute() {
        frame.put_fmt(2, y, width, Style::Inverse, format_args!(" {action} "));
    } else {
        frame.put_fmt(
            2,
            y,
            width,
            Style::Dim,
            format_args!("[{action} unavailable]"),
        );
    }
    y += 2;
    if let Some(notice) = lock.notice() {
        frame.put_fmt(2, y, width, Style::Bold, format_args!("{notice}"));
        y += 1;
    }
    if let Some(warning) = lock.warning() {
        warning_row(frame, (y + 1).min(frame.height - 2), warning);
    }
    footer(
        frame,
        "Tab next field · Enter submit · Esc clear · Ctrl+Q quit",
    );
}

/// "Decrypting..." and nothing else: no parameters, sizes or algorithms (`FR-AUTH-003`). A
/// keyfile warning stays up
fn decrypting(pending: &Pending, frame: &mut Frame) {
    header(frame, "Locked");
    let text = match pending.mode() {
        AuthMode::Unlock => "Decrypting...",
        AuthMode::Create => "Creating the vault...",
    };
    frame.put(2, 2, frame.width - 4, text, Style::Bold);
    if let Some(warning) = pending.warning() {
        warning_row(frame, 4, warning);
    }
}

/// The unlocked screen: the header with both countdowns, the mode's body, the messages and the
/// key hints
fn unlocked(app: &App, view: &CatalogView, frame: &mut Frame) {
    let editor = view.editor();
    let committing = editor.and_then(Editor::committing).is_some();
    let mut status = String::new();
    if let Some(seconds) = app.clipboard_countdown() {
        let _ = write!(status, "Clipboard clears in {seconds} s · ");
    }
    // An open draft is lost when the vault locks: warn before it does
    let alert = editor.is_some()
        && view
            .countdown()
            .is_some_and(|seconds| seconds <= DRAFT_ALERT_SECS);
    match view.countdown() {
        Some(seconds) if alert => {
            let _ = write!(
                status,
                "Auto-lock in {seconds} s: save or lose the draft · Ctrl+L lock"
            );
        }
        Some(seconds) => {
            let _ = write!(status, "Auto-lock in {seconds} s · Ctrl+L lock");
        }
        None => status.push_str("Ctrl+L lock"),
    }
    header_styled(
        frame,
        &status,
        if alert { Style::Alert } else { Style::Plain },
    );

    if committing {
        // Nothing but the discreet state while the vault is written (PRD §6.1 state 5)
        frame.put(2, 2, frame.width - 4, "Encrypting...", Style::Bold);
        return;
    }
    let armed = editor.and_then(|editor| Some((editor.armed()?, editor.armed_remaining()?)));
    let messages = usize::from(view.notice().is_some())
        + usize::from(view.warning().is_some())
        + usize::from(armed.is_some());
    // The header, the messages and the footer
    let body = frame.height - 2 - messages;
    match view.mode() {
        Mode::Browse => catalog(view, frame, body),
        Mode::Choose(at) => chooser(*at, frame),
        Mode::Edit(editor) => edit_form(editor.form(), frame, body),
    }

    let width = frame.width;
    let mut y = frame.height - 1 - messages;
    if let Some((action, left)) = armed {
        let seconds = left.as_millis().div_ceil(1000);
        match action {
            Arming::Delete => alert_row(
                frame,
                y,
                format_args!(
                    "Confirm Delete? Press Ctrl+D again within {seconds} s to delete this record"
                ),
            ),
            Arming::Discard => alert_row(
                frame,
                y,
                format_args!("Discard changes? Press Esc again within {seconds} s to discard them"),
            ),
        }
        y += 1;
    }
    if let Some(notice) = view.notice() {
        notice_row(frame, y, width, notice);
        y += 1;
    }
    if let Some(warning) = view.warning() {
        warning_row(frame, y, warning);
    }
    let hints = match view.mode() {
        Mode::Browse => "↑↓ record · Tab field · Enter show/hide · Ctrl+Y copy · Ctrl+E edit · Ctrl+N new · type to filter · Ctrl+Q quit",
        Mode::Choose(_) => "↑↓ category · Enter open the form · Esc back · Ctrl+Q quit",
        Mode::Edit(editor) => edit_hints(editor.form()),
    };
    footer(frame, hints);
}

fn notice_row(frame: &mut Frame, y: usize, width: usize, notice: Notice) {
    if notice.is_alert() {
        alert_row(frame, y, format_args!("{notice}"));
    } else {
        frame.put_fmt(1, y, width - 2, Style::Bold, format_args!("{notice}"));
    }
}

fn edit_hints(form: &EditForm) -> &'static str {
    match (form.id().is_some(), form.category() == Category::ItemSet) {
        (true, true) => "Tab next · Ctrl+S save · Esc cancel · Ctrl+R show/hide · Ctrl+A add entry · Ctrl+D delete",
        (true, false) => "Tab next · Ctrl+S save · Esc cancel · Ctrl+R show/hide · Ctrl+D delete",
        (false, true) => "Tab next · Ctrl+S save · Esc cancel · Ctrl+R show/hide · Ctrl+A add entry",
        (false, false) => "Tab next · Ctrl+S save · Esc cancel · Ctrl+R show/hide",
    }
}

/// The category list of a new record
fn chooser(at: usize, frame: &mut Frame) {
    let width = frame.width - 4;
    frame.put(2, 1, width, "New record: choose its category", Style::Bold);
    frame.put_repeat(0, 2, frame.width, '─', frame.width, Style::Dim);
    for (index, category) in Category::ALL.iter().enumerate() {
        let y = 3 + index;
        if index == at {
            frame.fill_row(y, Style::Inverse);
            frame.put(1, y, 1, "▸", Style::Inverse);
            frame.put(3, y, width, category.name(), Style::Inverse);
        } else {
            frame.put(3, y, width, category.name(), Style::Plain);
        }
    }
}

/// The draft: one row per field, a shown multi-line field more. Sensitive fields show the mask
/// unless the focused one is shown; the focused text field shows its cursor
fn edit_form(form: &EditForm, frame: &mut Frame, body: usize) {
    let width = frame.width;
    let used = match form.id() {
        Some(_) => frame.put_fmt(
            2,
            1,
            20,
            Style::Bold,
            format_args!("Edit {}: ", form.category().name()),
        ),
        None => frame.put_fmt(
            2,
            1,
            20,
            Style::Bold,
            format_args!("New {}: ", form.category().name()),
        ),
    };
    if let Some(title) = form.text(FieldKind::Title) {
        frame.put_text(
            2 + used,
            1,
            width.saturating_sub(4 + used),
            title.chars(),
            Style::Bold,
        );
    }
    frame.put_repeat(0, 2, width, '─', width, Style::Dim);

    let fields: Vec<&EditField> = form.fields().collect();
    let focus = fields
        .iter()
        .position(|field| field.kind() == form.focused())
        .unwrap_or(0);
    let rows_of = |index: usize| {
        let field = fields[index];
        let kind = field.kind();
        let clear = !kind.is_sensitive() || (index == focus && form.is_shown());
        if index == focus && kind.is_multiline() && clear {
            MULTILINE_ROWS
        } else {
            1
        }
    };
    let top = 3;
    let room = body.saturating_sub(top);
    // The first field drawn: as early as still leaves the focused one in view
    let mut first = 0;
    while first < focus && (first..=focus).map(rows_of).sum::<usize>() > room {
        first += 1;
    }
    let mut y = top;
    for (index, field) in fields.iter().enumerate().skip(first) {
        if y >= body {
            break;
        }
        let rows = if index == focus {
            rows_of(index).min(body - y)
        } else {
            let rows = rows_of(index);
            if y + rows > body {
                break;
            }
            rows
        };
        y += edit_field(form, field, index == focus, frame, y, rows);
    }
}

/// One field of the draft; returns the rows used
fn edit_field(
    form: &EditForm,
    field: &EditField,
    focused: bool,
    frame: &mut Frame,
    y: usize,
    rows: usize,
) -> usize {
    let kind = field.kind();
    let input = field.input();
    if focused {
        frame.put(1, y, 1, "▸", Style::Bold);
    }
    frame.put_fmt(3, y, 12, Style::Dim, format_args!("{kind}"));
    let hint_width = if focused && kind.is_sensitive() {
        16
    } else {
        0
    };
    let value_width = frame.width.saturating_sub(18 + hint_width);
    let shown = !kind.is_sensitive() || (focused && form.is_shown());
    let used = if kind.is_choice() {
        let value = match kind {
            FieldKind::Tag => tag_name(form.tag()),
            _ => form.algorithm(),
        };
        let style = if focused {
            Style::Inverse
        } else {
            Style::Plain
        };
        frame.put_fmt(16, y, value_width, style, format_args!("◂ {value} ▸"));
        1
    } else if !shown {
        // Never the value, nor its length (FR-UI-002)
        if input.is_empty() {
            frame.put(16, y, value_width, "(empty)", Style::Dim);
        } else {
            frame.put(16, y, value_width, MASK, Style::Dim);
        }
        1
    } else if input.is_empty() && !focused {
        frame.put(
            16,
            y,
            value_width,
            if kind.is_optional() {
                "(none)"
            } else {
                "(empty)"
            },
            Style::Dim,
        );
        1
    } else {
        frame.put_editable(
            16,
            y,
            value_width,
            rows,
            input.chars(),
            input.is_multiline(),
            focused.then(|| input.cursor()),
            Style::Plain,
        )
    };
    if hint_width > 0 {
        let hint = if form.is_shown() {
            "[Ctrl+R: hide]"
        } else {
            "[Ctrl+R: show]"
        };
        frame.put(16 + value_width + 1, y, hint_width, hint, Style::Dim);
    }
    used.max(1)
}

fn catalog(view: &CatalogView, frame: &mut Frame, body: usize) {
    let width = frame.width;

    let label = "Filter: ";
    frame.put(1, 1, label.len(), label, Style::Dim);
    let used = frame.put_tail(
        1 + label.len(),
        1,
        width / 2,
        view.filter().chars(),
        Style::Plain,
    );
    frame.put(1 + label.len() + used, 1, 1, "_", Style::Dim);
    let counts = format!("{} of {}", view.visible().len(), view.entries().len());
    frame.put(
        width - counts.len() - 1,
        1,
        counts.len(),
        &counts,
        Style::Dim,
    );
    frame.put_repeat(0, 2, width, '─', width, Style::Dim);

    // Below the filter and two rules
    let rows = body.saturating_sub(4);
    let list_rows = (rows / 2).max(3);
    let detail_rows = rows.saturating_sub(list_rows);
    record_list(view, frame, 3, list_rows);
    frame.put_repeat(0, 3 + list_rows, width, '─', width, Style::Dim);
    record_detail(view, frame, 4 + list_rows, detail_rows);
}

fn record_list(view: &CatalogView, frame: &mut Frame, top: usize, rows: usize) {
    let width = frame.width;
    if view.visible().len() == 0 {
        let text = if view.entries().is_empty() {
            "The vault has no records"
        } else {
            "No record matches the filter"
        };
        frame.put(3, top, width - 4, text, Style::Dim);
        return;
    }
    let selected = view.selected_position().unwrap_or(0);
    let first = (selected + 1).saturating_sub(rows);
    let title_width = ((width - 3) * 2 / 5).min(40);
    let kind_x = 3 + title_width + 2;
    let summary_x = kind_x + 10;
    for (row, entry) in view.visible().skip(first).take(rows).enumerate() {
        let y = top + row;
        let style = if first + row == selected {
            frame.fill_row(y, Style::Inverse);
            frame.put(1, y, 1, "▸", Style::Inverse);
            Style::Inverse
        } else {
            Style::Plain
        };
        frame.put(3, y, title_width, &entry.title, style);
        frame.put(kind_x, y, 9, kind_name(&entry.summary), style);
        let mut x = summary_x;
        for (index, (_, value)) in clear_fields(&entry.summary).iter().flatten().enumerate() {
            if index > 0 {
                x += frame.put(x, y, width.saturating_sub(x + 1), " · ", style);
            }
            x += frame.put(x, y, width.saturating_sub(x + 1), value, style);
        }
    }
}

fn record_detail(view: &CatalogView, frame: &mut Frame, top: usize, rows: usize) {
    let Some(entry) = view.selected() else {
        return;
    };
    let width = frame.width;
    let bottom = top + rows;
    let used = frame.put(1, top, width / 2, &entry.title, Style::Bold);
    frame.put(1 + used + 2, top, 12, kind_name(&entry.summary), Style::Dim);
    let mut y = top + 1;
    for (label, value) in clear_fields(&entry.summary).iter().flatten() {
        if y >= bottom {
            return;
        }
        frame.put(3, y, 12, label, Style::Dim);
        frame.put(16, y, width - 17, value, Style::Plain);
        y += 1;
    }

    let fields = masked_fields(&entry.summary);
    let focused = view.focused_position();
    let room = bottom.saturating_sub(y).max(1);
    let first = (focused + 1).saturating_sub(room);
    for (index, field) in fields.iter().enumerate().skip(first) {
        if y >= bottom {
            return;
        }
        let is_focused = index == focused;
        if is_focused {
            frame.put(1, y, 1, "▸", Style::Bold);
        }
        frame.put_fmt(
            3,
            y,
            12,
            Style::Dim,
            format_args!("{}", field_label(*field)),
        );
        let hint_width = if is_focused { 14 } else { 0 };
        let value_width = width.saturating_sub(17 + hint_width);
        match view.revealed_value(entry.id, *field) {
            Some(value) => {
                let lines = frame.put_wrapped(16, y, value_width, bottom - y, value, Style::Bold);
                if is_focused {
                    frame.put(
                        16 + value_width + 1,
                        y,
                        hint_width,
                        "[Enter: hide]",
                        Style::Dim,
                    );
                }
                y += lines;
            }
            None => {
                frame.put(16, y, value_width, MASK, Style::Dim);
                if is_focused {
                    frame.put(
                        16 + value_width + 1,
                        y,
                        hint_width,
                        "[Enter: show]",
                        Style::Dim,
                    );
                }
                y += 1;
            }
        }
    }
}

fn stopped_screen(stopped: &Stopped, frame: &mut Frame) {
    let width = frame.width - 4;
    header(frame, "Stopped");
    frame.put(
        2,
        2,
        width,
        "The vault service stopped. Everything shown was cleared.",
        Style::Bold,
    );
    let mut y = 4;
    if stopped.draft_discarded() {
        frame.put(2, 3, width, "Unsaved changes were discarded.", Style::Bold);
        y += 1;
    }
    frame.put(2, y, width, stopped.reason(), Style::Dim);
    if let Some(line) = stopped.daemon_line() {
        frame.put(2, y + 1, width, line, Style::Dim);
    }
    footer(frame, "R start it again · Q quit");
}
