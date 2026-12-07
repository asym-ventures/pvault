//! Keys decoded from terminal bytes, and text fields that never reallocate (`SEC-MEM-003`)
//!
//! Printable text, the passphrase included, is decoded here straight from the read buffer
//! without allocating. Only control bytes and escape sequences go through termion's parser,
//! which allocates for multibyte characters and would leave typed secrets in freed memory.
//!
//! A [`TextInput`] allocates its whole buffer once, so typing never moves a secret into a new
//! allocation and leaves the old one behind. Deleted characters are wiped where they were, and
//! the buffer is wiped when the field is cleared or dropped

use std::fmt;
use std::io;
use std::str;

use termion::event::{parse_event, Event, Key as TermKey};
use zeroize::{Zeroize, Zeroizing};

const ESC: u8 = 0x1B;

/// A key the app understands
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Tab,
    BackTab,
    Backspace,
    Esc,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Home,
    End,
    /// Ctrl with a lowercase letter or digit
    Ctrl(char),
    /// Anything else: function keys, Alt combinations, unknown sequences
    Other,
}

/// Never prints a typed character, which could be part of a passphrase (`SEC-AUDIT-001`)
impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Key::Char(_) => f.write_str("Char(..)"),
            Key::Enter => f.write_str("Enter"),
            Key::Tab => f.write_str("Tab"),
            Key::BackTab => f.write_str("BackTab"),
            Key::Backspace => f.write_str("Backspace"),
            Key::Esc => f.write_str("Esc"),
            Key::Up => f.write_str("Up"),
            Key::Down => f.write_str("Down"),
            Key::Left => f.write_str("Left"),
            Key::Right => f.write_str("Right"),
            Key::PageUp => f.write_str("PageUp"),
            Key::PageDown => f.write_str("PageDown"),
            Key::Home => f.write_str("Home"),
            Key::End => f.write_str("End"),
            Key::Ctrl(ch) => write!(f, "Ctrl({ch:?})"),
            Key::Other => f.write_str("Other"),
        }
    }
}

/// Decodes one read's worth of terminal bytes into keys, in order
///
/// A sequence split across two reads decodes as unknown keys; terminals send each key's bytes
/// in one write, so this only happens under heavy load
pub fn decode_keys(bytes: &[u8], mut on_key: impl FnMut(Key)) {
    let mut rest = bytes;
    while let Some(&first) = rest.first() {
        if first >= 0x20 && first != 0x7F {
            let len = utf8_len(first);
            let ch = rest
                .get(..len)
                .and_then(|bytes| str::from_utf8(bytes).ok())
                .and_then(|text| text.chars().next());
            match ch {
                Some(ch) => {
                    on_key(Key::Char(ch));
                    rest = &rest[len..];
                }
                None => {
                    on_key(Key::Other);
                    rest = &rest[1..];
                }
            }
            continue;
        }
        // An escape with nothing after it, or another escape, is the Esc key itself; termion's
        // parser would wait for the rest of a sequence
        if first == ESC && rest.get(1).is_none_or(|next| *next == ESC) {
            on_key(Key::Esc);
            rest = &rest[1..];
            continue;
        }
        let mut more = rest[1..].iter().map(|byte| Ok::<u8, io::Error>(*byte));
        let key = match parse_event(first, &mut more) {
            Ok(Event::Key(key)) => from_termion(key),
            _ => Key::Other,
        };
        let left = more.len();
        rest = &rest[rest.len() - left..];
        on_key(key);
    }
}

fn from_termion(key: TermKey) -> Key {
    match key {
        TermKey::Char('\n') => Key::Enter,
        TermKey::Char('\t') => Key::Tab,
        TermKey::Char(ch) => Key::Char(ch),
        TermKey::Backspace | TermKey::Ctrl('h') => Key::Backspace,
        TermKey::BackTab => Key::BackTab,
        TermKey::Esc => Key::Esc,
        TermKey::Up => Key::Up,
        TermKey::Down => Key::Down,
        TermKey::Left => Key::Left,
        TermKey::Right => Key::Right,
        TermKey::PageUp => Key::PageUp,
        TermKey::PageDown => Key::PageDown,
        TermKey::Home => Key::Home,
        TermKey::End => Key::End,
        TermKey::Ctrl(ch) => Key::Ctrl(ch),
        _ => Key::Other,
    }
}

/// Length of the UTF-8 sequence a lead byte starts; 1 for a stray continuation byte
fn utf8_len(lead: u8) -> usize {
    match lead {
        0xF0..=0xF7 => 4,
        0xE0..=0xEF => 3,
        0xC0..=0xDF => 2,
        _ => 1,
    }
}

/// A text field over a buffer allocated once, at most `max_chars` long, edited at a cursor
///
/// Characters are stored one `char` each. Inserting moves the characters after the cursor up
/// within the buffer, and deleting moves them down and wipes the slot that falls free, so no
/// copy of a deleted character is left behind. Typed control characters are refused, so a
/// field never holds anything that could steer the terminal; a multi-line field takes '\n'.
/// The cursor sits at the end unless moved, so a field edited only with [`TextInput::push`]
/// and [`TextInput::pop`] appends and deletes at its end
pub struct TextInput {
    chars: Zeroizing<Vec<char>>,
    cursor: usize,
    multiline: bool,
}

impl TextInput {
    pub fn new(max_chars: usize) -> Self {
        Self {
            chars: Zeroizing::new(Vec::with_capacity(max_chars)),
            cursor: 0,
            multiline: false,
        }
    }

    /// A field that also takes '\n'
    pub fn multiline(max_chars: usize) -> Self {
        Self {
            multiline: true,
            ..Self::new(max_chars)
        }
    }

    /// A field holding `text`, with room for at least `max_chars` and always for all of
    /// `text`, cursor at the end. `text` is stored as it is, control characters included, so a
    /// stored value is never altered by loading it; they are drawn as U+FFFD
    pub fn with_text(max_chars: usize, multiline: bool, text: &str) -> Self {
        let mut chars = Zeroizing::new(Vec::with_capacity(max_chars.max(text.chars().count())));
        chars.extend(text.chars());
        Self {
            cursor: chars.len(),
            chars,
            multiline,
        }
    }

    /// Inserts `ch` at the cursor and moves past it; returns false, changing nothing, when the
    /// field is full or `ch` is a control character other than '\n' in a multi-line field
    pub fn push(&mut self, ch: char) -> bool {
        let allowed = !ch.is_control() || (self.multiline && ch == '\n');
        if !allowed || self.chars.len() == self.chars.capacity() {
            return false;
        }
        // Within capacity, so the buffer never moves
        self.chars.insert(self.cursor, ch);
        self.cursor += 1;
        true
    }

    /// Removes the character before the cursor and wipes the slot that falls free
    pub fn pop(&mut self) {
        let Some(at) = self.cursor.checked_sub(1) else {
            return;
        };
        self.chars.copy_within(at + 1.., at);
        if let Some(last) = self.chars.last_mut() {
            last.zeroize();
        }
        self.chars.pop();
        self.cursor = at;
    }

    /// Wipes every character; the buffer is kept for reuse
    pub fn clear(&mut self) {
        let capacity = self.chars.capacity();
        self.chars.zeroize();
        self.cursor = 0;
        debug_assert_eq!(self.chars.capacity(), capacity);
    }

    /// Moves the cursor one character left, if it can
    pub fn left(&mut self) {
        self.cursor = self.cursor.saturating_sub(1);
    }

    /// Moves the cursor one character right, if it can
    pub fn right(&mut self) {
        self.cursor = (self.cursor + 1).min(self.chars.len());
    }

    /// Moves the cursor to the start
    pub fn home(&mut self) {
        self.cursor = 0;
    }

    /// Moves the cursor to the end
    pub fn end(&mut self) {
        self.cursor = self.chars.len();
    }

    /// Position of the cursor: the number of characters before it
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn is_multiline(&self) -> bool {
        self.multiline
    }

    /// Characters the field holds at most
    pub fn capacity(&self) -> usize {
        self.chars.capacity()
    }

    pub fn len(&self) -> usize {
        self.chars.len()
    }

    pub fn is_empty(&self) -> bool {
        self.chars.is_empty()
    }

    pub fn chars(&self) -> &[char] {
        &self.chars
    }

    /// Whether both fields hold the same text
    pub fn same_text(&self, other: &TextInput) -> bool {
        *self.chars == *other.chars
    }

    /// UTF-8 bytes the text takes
    pub fn utf8_len(&self) -> usize {
        self.chars.iter().map(|ch| ch.len_utf8()).sum()
    }

    /// The text as a wiped string of exactly its length, so it never reallocates
    pub fn to_secret(&self) -> Zeroizing<String> {
        let mut text = Zeroizing::new(String::with_capacity(self.utf8_len()));
        text.extend(self.chars.iter());
        text
    }
}

/// Never prints the text (`SEC-AUDIT-001`)
impl fmt::Debug for TextInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TextInput")
            .field("len", &self.chars.len())
            .field("cursor", &self.cursor)
            .finish_non_exhaustive()
    }
}
