//! Keys decoded from terminal bytes, and text fields that never reallocate (`SEC-MEM-003`):
//! printable text, the passphrase included, decodes without termion's allocating path; a field
//! refuses control characters and anything past its capacity; and `Debug` never prints what
//! was typed (`SEC-AUDIT-001`)

use pvault_ui::{decode_keys, Key, TextInput};

fn keys(bytes: &[u8]) -> Vec<Key> {
    let mut keys = Vec::new();
    decode_keys(bytes, |key| keys.push(key));
    keys
}

#[test]
fn printable_text_decodes_to_characters() {
    assert_eq!(
        keys("aZ 9ä✓😀".as_bytes()),
        "aZ 9ä✓😀".chars().map(Key::Char).collect::<Vec<_>>()
    );
}

#[test]
fn control_bytes_and_escape_sequences_decode_to_keys() {
    for (bytes, key) in [
        (&b"\r"[..], Key::Enter),
        (b"\n", Key::Enter),
        (b"\t", Key::Tab),
        (b"\x7f", Key::Backspace),
        (b"\x08", Key::Backspace),
        (b"\x1b", Key::Esc),
        (b"\x1b[A", Key::Up),
        (b"\x1b[B", Key::Down),
        (b"\x1b[C", Key::Right),
        (b"\x1b[D", Key::Left),
        (b"\x1b[5~", Key::PageUp),
        (b"\x1b[6~", Key::PageDown),
        (b"\x1b[H", Key::Home),
        (b"\x1b[F", Key::End),
        (b"\x1b[Z", Key::BackTab),
        (b"\x0c", Key::Ctrl('l')),
        (b"\x11", Key::Ctrl('q')),
        (b"\x03", Key::Ctrl('c')),
        (b"\x1bOP", Key::Other),
    ] {
        assert_eq!(keys(bytes), [key], "{bytes:?}");
    }
    assert_eq!(keys(b"\x1b\x1b"), [Key::Esc, Key::Esc]);
    assert_eq!(
        keys(b"ab\x1b[Bc\r"),
        [
            Key::Char('a'),
            Key::Char('b'),
            Key::Down,
            Key::Char('c'),
            Key::Enter
        ]
    );
}

#[test]
fn invalid_utf8_decodes_as_unknown_without_losing_what_follows() {
    assert_eq!(keys(b"\xffa"), [Key::Other, Key::Char('a')]);
    assert_eq!(keys(b"\xc3"), [Key::Other]);
}

#[test]
fn a_text_input_keeps_to_its_capacity_and_refuses_control_characters() {
    let mut input = TextInput::new(4);
    for ch in ['a', 'ä', '✓', '😀'] {
        assert!(input.push(ch));
    }
    assert!(!input.push('x'));
    assert_eq!(input.len(), 4);
    assert_eq!(input.utf8_len(), 1 + 2 + 3 + 4);
    let secret = input.to_secret();
    assert_eq!(secret.as_str(), "aä✓😀");
    assert_eq!(secret.capacity(), secret.len());

    input.pop();
    assert_eq!(input.chars(), ['a', 'ä', '✓']);
    for control in ['\n', '\r', '\t', '\x1b', '\0', '\u{7f}', '\u{9b}'] {
        assert!(!input.push(control), "{control:?} accepted");
    }

    let mut other = TextInput::new(8);
    other.push('a');
    other.push('ä');
    other.push('✓');
    assert!(input.same_text(&other));
    other.pop();
    assert!(!input.same_text(&other));

    input.clear();
    assert!(input.is_empty());
    for ch in "wxyz".chars() {
        assert!(input.push(ch), "capacity was lost on clear");
    }
}

#[test]
fn debug_never_prints_typed_text() {
    let mut input = TextInput::new(16);
    for ch in "s3cr3t".chars() {
        input.push(ch);
    }
    let debug = format!("{input:?}");
    assert!(!debug.contains("s3c"), "{debug}");
    assert_eq!(format!("{:?}", Key::Char('s')), "Char(..)");
    assert_eq!(format!("{:?}", Key::Ctrl('l')), "Ctrl('l')");
}

#[test]
fn cursor_edits_multiline_and_loaded_text() {
    let mut input = TextInput::new(8);
    for ch in "ac".chars() {
        assert!(input.push(ch));
    }
    assert_eq!(input.cursor(), 2);
    input.left();
    assert_eq!(input.cursor(), 1);
    assert!(input.push('b'));
    assert_eq!(input.to_secret().as_str(), "abc");
    assert_eq!(input.cursor(), 2);

    input.home();
    assert_eq!(input.cursor(), 0);
    input.pop();
    assert_eq!(input.to_secret().as_str(), "abc");

    input.right();
    input.pop();
    assert_eq!(input.to_secret().as_str(), "bc");
    assert_eq!(input.cursor(), 0);

    input.end();
    assert_eq!(input.cursor(), 2);
    input.right();
    assert_eq!(input.cursor(), 2);

    // Multi-line accepts '\n' and still rejects other control characters
    let mut note = TextInput::multiline(16);
    assert!(note.is_multiline());
    assert!(note.push('a'));
    assert!(note.push('\n'));
    assert!(note.push('b'));
    assert!(!note.push('\x1b'));
    assert_eq!(note.to_secret().as_str(), "a\nb");

    // Loading stored text keeps it verbatim even if longer than default capacity or containing controls
    let loaded = TextInput::with_text(2, false, "hi\x1bthere");
    assert_eq!(loaded.capacity(), 8);
    assert_eq!(loaded.cursor(), 8);
    assert_eq!(loaded.to_secret().as_str(), "hi\x1bthere");
}
