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

/// A single-line text field over a buffer allocated once, at most `max_chars` long
///
/// Characters are stored one `char` each, so deleting one wipes exactly its slot.
/// Control characters are refused: a field never holds anything that could steer the terminal
pub struct TextInput {
    chars: Zeroizing<Vec<char>>,
}

impl TextInput {
    pub fn new(max_chars: usize) -> Self {
        Self {
            chars: Zeroizing::new(Vec::with_capacity(max_chars)),
        }
    }

    /// Appends `ch`; returns false, changing nothing, when the field is full or `ch` is a
    /// control character
    pub fn push(&mut self, ch: char) -> bool {
        if ch.is_control() || self.chars.len() == self.chars.capacity() {
            return false;
        }
        self.chars.push(ch);
        true
    }

    /// Removes the last character and wipes its slot
    pub fn pop(&mut self) {
        if let Some(last) = self.chars.last_mut() {
            last.zeroize();
            self.chars.pop();
        }
    }

    /// Wipes every character; the buffer is kept for reuse
    pub fn clear(&mut self) {
        let capacity = self.chars.capacity();
        self.chars.zeroize();
        debug_assert_eq!(self.chars.capacity(), capacity);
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
            .finish_non_exhaustive()
    }
}
