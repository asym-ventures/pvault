//! AC-3, `PERF-RESP-001`: with 2,000 records, filtering, record selection, field switching and
//! reveal toggles each respond within 500 ms, measured headless from the key to a fully drawn
//! and encoded 200 x 60 frame
//!
//! The catalog comes from a fake pvaultd over a real Unix stream, so every key's `Activity`
//! round trip and every reveal's `RevealField` are inside the measurement. The test runs in the
//! ordinary unoptimised test build, the slowest the code ever runs

mod common;

use std::time::{Duration, Instant};

use common::{many_samples, FakeState, Harness, MARKER, PASSPHRASE};
use pvault_ui::{Frame, Key};

const RECORDS: usize = 2_000;
const LIMIT: Duration = Duration::from_millis(500);

/// Presses `key`, draws and encodes the frame, and returns how long that took
fn timed(h: &mut Harness, key: Key) -> Duration {
    let start = Instant::now();
    h.press(key);
    h.render();
    start.elapsed()
}

#[test]
fn two_thousand_records_filter_and_render_within_500_ms() {
    let mut h = Harness::new(FakeState::with_records(many_samples(RECORDS)));
    h.frame = Frame::new(200, 60);
    let mut slowest = Duration::ZERO;
    let mut check = |what: &str, took: Duration| {
        assert!(took < LIMIT, "{what} took {took:?}");
        slowest = slowest.max(took);
    };

    // Opening the vault: catalog transfer, decoding and the first frame
    h.type_text(PASSPHRASE);
    h.press(Key::Enter);
    let start = Instant::now();
    h.app.complete(None);
    h.render();
    check("opening the catalog", start.elapsed());
    assert_eq!(h.view().entries().len(), RECORDS);

    // Filtering, one key at a time, down to a single record and back
    for ch in "1999".chars() {
        check("a filter key", timed(&mut h, Key::Char(ch)));
    }
    assert_eq!(h.view().visible().len(), 1);
    check("a filter deletion", timed(&mut h, Key::Backspace));
    assert!(h.view().visible().len() > 1);
    check("clearing the filter", timed(&mut h, Key::Esc));
    assert_eq!(h.view().visible().len(), RECORDS);
    for ch in MARKER.chars() {
        check("a filter key", timed(&mut h, Key::Char(ch)));
    }
    assert_eq!(h.view().visible().len(), RECORDS / 10);
    check("clearing the filter", timed(&mut h, Key::Esc));

    // Selection, across the whole catalog
    for key in [
        Key::End,
        Key::Home,
        Key::PageDown,
        Key::Down,
        Key::Up,
        Key::PageUp,
    ] {
        check("a selection key", timed(&mut h, key));
    }
    for _ in 0..50 {
        check("a selection key", timed(&mut h, Key::Down));
    }

    // Field focus and reveal toggles
    check("a field switch", timed(&mut h, Key::Tab));
    check("a reveal", timed(&mut h, Key::Enter));
    assert!(h.view().revealed().is_some());
    check("a hide", timed(&mut h, Key::Enter));
    assert!(h.view().revealed().is_none());

    eprintln!("slowest of {RECORDS} records: {slowest:?}");
}
