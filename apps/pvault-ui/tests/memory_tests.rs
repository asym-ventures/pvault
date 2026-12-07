//! AC-2, AC-3: once the UI is locked, by Ctrl+L, by the daemon's watchdog or by losing the
//! daemon, none of its memory holds anything read from the vault, and at no point does a
//! freed heap block hold a secret: not the typed passphrase or keyfile path, not record
//! content, not a revealed value, not a drawn or encoded frame (`ACC-STATE-01`, `SEC-MEM-003`)
//!
//! A checking global allocator records every block the UI thread allocates while armed, and
//! scans every block that thread frees, for the marker that every sample string and the
//! passphrase contain. The marker is searched as UTF-8, as `char`s four bytes apart (text
//! fields) and as one `char` per eight-byte cell (frames). The blocks the UI still holds can be
//! scanned the same way at any moment; that they are found while unlocked shows the scan sees
//! all three forms. The fake daemon runs on its own, unarmed thread: its memory stands for
//! pvaultd's. Kept as the only test in this binary

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::slice;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use std::time::Duration;

use common::{FakeClipboard, FakeClock, FakeState, Harness, MARKER, PASSPHRASE};
use pvault_ui::app::CLIPBOARD_LIFETIME;
use pvault_ui::{Key, Screen};

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
}

static SCANNED_FREES: AtomicUsize = AtomicUsize::new(0);
static DIRTY_FREES: AtomicUsize = AtomicUsize::new(0);
static LARGEST_DIRTY_FREE: AtomicUsize = AtomicUsize::new(0);
static TABLE_FULL: AtomicBool = AtomicBool::new(false);

/// Open-addressed table of the blocks the armed thread holds: address and size
const SLOTS: usize = 1 << 16;
const EMPTY: usize = 0;
const REMOVED: usize = usize::MAX;

struct Live {
    addresses: [usize; SLOTS],
    sizes: [usize; SLOTS],
}

static LIVE: Mutex<Live> = Mutex::new(Live {
    addresses: [EMPTY; SLOTS],
    sizes: [0; SLOTS],
});

fn slot(address: usize) -> usize {
    ((address >> 4).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 48) & (SLOTS - 1)
}

impl Live {
    fn insert(&mut self, address: usize, size: usize) {
        let start = slot(address);
        for probe in 0..SLOTS {
            let at = (start + probe) & (SLOTS - 1);
            if matches!(self.addresses[at], EMPTY | REMOVED) {
                self.addresses[at] = address;
                self.sizes[at] = size;
                return;
            }
        }
        TABLE_FULL.store(true, Ordering::SeqCst);
    }

    fn remove(&mut self, address: usize) {
        let start = slot(address);
        for probe in 0..SLOTS {
            let at = (start + probe) & (SLOTS - 1);
            match self.addresses[at] {
                EMPTY => return,
                found if found == address => {
                    self.addresses[at] = REMOVED;
                    return;
                }
                _ => {}
            }
        }
    }
}

/// Whether `block` holds the marker as UTF-8, as `char`s, or as one `char` per 8-byte cell
fn holds_marker(block: &[u8]) -> bool {
    let marker = MARKER.as_bytes();
    if block.windows(marker.len()).any(|window| window == marker) {
        return true;
    }
    [4, 8].into_iter().any(|stride| {
        let span = stride * (marker.len() - 1) + 4;
        block.len() >= span
            && (0..=block.len() - span).any(|start| {
                marker.iter().enumerate().all(|(index, byte)| {
                    let at = start + index * stride;
                    block[at] == *byte && block[at + 1..at + 4] == [0, 0, 0]
                })
            })
    })
}

struct CheckingAllocator;

// SAFETY: every call is forwarded unchanged to `System`. `dealloc` only reads the block it is
// about to free, and the table lock is held from the moment a block is untracked until it is
// freed, so `live_blocks_with_marker` never reads a freed block. `realloc` keeps its default,
// which allocates and frees through the two methods below, so moved blocks are tracked and
// scanned too
unsafe impl GlobalAlloc for CheckingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds the `GlobalAlloc::alloc` contract
        let ptr = unsafe { System.alloc(layout) };
        track(ptr, layout);
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds the `GlobalAlloc::alloc_zeroed` contract
        let ptr = unsafe { System.alloc_zeroed(layout) };
        track(ptr, layout);
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.try_with(Cell::get).unwrap_or(false) {
            // SAFETY: `ptr` is a live, initialised block of `layout.size()` bytes until freed below
            let block = unsafe { slice::from_raw_parts(ptr, layout.size()) };
            if holds_marker(block) {
                DIRTY_FREES.fetch_add(1, Ordering::SeqCst);
                LARGEST_DIRTY_FREE.fetch_max(layout.size(), Ordering::SeqCst);
            }
            SCANNED_FREES.fetch_add(1, Ordering::SeqCst);
        }
        let mut live = LIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        live.remove(ptr as usize);
        // SAFETY: the caller upholds the `GlobalAlloc::dealloc` contract
        unsafe { System.dealloc(ptr, layout) };
        drop(live);
    }
}

fn track(ptr: *mut u8, layout: Layout) {
    if !ptr.is_null() && ARMED.try_with(Cell::get).unwrap_or(false) {
        let mut live = LIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        live.insert(ptr as usize, layout.size());
    }
}

#[global_allocator]
static ALLOCATOR: CheckingAllocator = CheckingAllocator;

/// How many blocks the UI thread still holds that contain the marker
fn live_blocks_with_marker() -> usize {
    let live = LIVE.lock().unwrap();
    (0..SLOTS)
        .filter(|&at| !matches!(live.addresses[at], EMPTY | REMOVED))
        .filter(|&at| {
            // SAFETY: the block is tracked, so it was allocated with this size and not freed:
            // freeing it would first need the lock held here
            let block =
                unsafe { slice::from_raw_parts(live.addresses[at] as *const u8, live.sizes[at]) };
            holds_marker(block)
        })
        .count()
}

fn armed<T>(f: impl FnOnce() -> T) -> T {
    ARMED.with(|armed| armed.set(true));
    let result = f();
    ARMED.with(|armed| armed.set(false));
    result
}

/// Unlocks, reveals every masked field of every record in turn and filters on the marker, so
/// the UI holds as much vault content as it ever does
fn use_the_vault(h: &mut Harness) {
    h.unlock();
    for _ in 0..5 {
        for _ in 0..h.view().fields().len() {
            h.press(Key::Enter);
            h.render();
            assert!(h.view().revealed().is_some());
            h.press(Key::Tab);
        }
        h.press(Key::Down);
    }
    h.press(Key::Home);
    h.press(Key::Enter);
    h.type_text("s3c");
    h.render();
    assert!(
        live_blocks_with_marker() > 0,
        "the scan sees nothing while unlocked"
    );
}

#[test]
fn nothing_from_the_vault_stays_in_memory_once_locked_and_no_secret_is_freed() {
    let state = FakeState::locked();
    let clip = FakeClipboard::new();
    let clock = FakeClock::new(Duration::from_secs(10));
    armed(|| {
        let mut h = Harness::with_clipboard_and_clock(state, clip.clone(), &clock);
        h.render();
        assert_eq!(live_blocks_with_marker(), 0, "locked at start");

        // Deleted characters are wiped where they were, before the field is ever cleared
        h.type_text(MARKER);
        assert!(live_blocks_with_marker() > 0, "the scan misses text fields");
        for _ in MARKER.chars() {
            h.press(Key::Backspace);
        }
        assert_eq!(live_blocks_with_marker(), 0, "after deleting typed text");

        // Typed text is held as chars, and wiped with the attempt; so is a keyfile path
        h.type_text(PASSPHRASE);
        assert!(live_blocks_with_marker() > 0, "the scan misses text fields");
        h.press(Key::Tab);
        h.type_text("/media/s3cr3t-drive/vault.key");
        h.submit();
        assert!(!h.app.holds_vault_data());
        h.render();
        assert_eq!(live_blocks_with_marker(), 0, "after a refused attempt");

        // Unlocked: catalog text, then frame cells once drawn
        h.type_text(PASSPHRASE);
        h.press(Key::Enter);
        h.render();
        h.app.complete(None);
        assert!(live_blocks_with_marker() > 0, "the scan misses the catalog");
        h.frame.clear();
        let before = live_blocks_with_marker();
        h.render();
        assert!(live_blocks_with_marker() > before, "the scan misses frames");

        // Copy to clipboard, then expire after 15 s and lock
        h.press(Key::Ctrl('y'));
        assert!(h.app.clipboard_countdown().is_some());
        clock.advance(CLIPBOARD_LIFETIME);
        h.app.expire();
        assert_eq!(h.app.clipboard_countdown(), None);
        h.press(Key::Ctrl('y'));

        // Edit an existing record with cursor edits and reveal, then lock while editing
        h.press(Key::Ctrl('e'));
        h.type_text("draft-s3cr3t ");
        h.press(Key::Tab);
        h.press(Key::Ctrl('r'));
        h.render();

        h.press(Key::Ctrl('l'));
        h.render();
        assert_eq!(
            live_blocks_with_marker(),
            0,
            "after Ctrl+L with edit and clipboard"
        );

        // Create and save a record, then discard an edit draft, then watchdog lock
        use_the_vault(&mut h);
        h.press(Key::Ctrl('n'));
        h.press(Key::Enter);
        h.type_text("s3cr3t-new");
        h.press(Key::Tab);
        h.type_text("s3cr3t-svc");
        h.press(Key::Tab);
        h.type_text("s3cr3t-usr");
        h.press(Key::Tab);
        h.type_text("s3cr3t-pwd");
        h.press(Key::Ctrl('s'));
        h.commit();
        h.press(Key::Ctrl('e'));
        h.type_text("s3cr3t-discard");
        h.press(Key::Esc);
        h.press(Key::Esc);
        h.press(Key::Ctrl('y'));
        h.press(Key::Ctrl('e'));
        h.type_text("s3cr3t-watchdog");
        h.daemon.state().watchdog_fired = true;
        h.app.tick();
        assert!(matches!(h.app.screen(), Screen::Locked(_)));
        h.render();
        assert_eq!(live_blocks_with_marker(), 0, "after the watchdog lock");

        use_the_vault(&mut h);
        h.press(Key::Ctrl('y'));
        h.press(Key::Ctrl('e'));
        h.type_text("s3cr3t-hangup");
        h.daemon.hang_up();
        h.app.hang_up();
        assert!(matches!(h.app.screen(), Screen::Stopped(_)));
        h.render();
        assert_eq!(live_blocks_with_marker(), 0, "after the daemon went away");

        // A new daemon, a last session, and the UI quits while unlocked with active clipboard & draft
        h.press(Key::Char('r'));
        use_the_vault(&mut h);
        h.press(Key::Ctrl('y'));
        h.press(Key::Ctrl('e'));
        h.type_text("s3cr3t-drop");
        h.frame.resize(80, 24);
        h.render();
        drop(h);
        drop(clip);
        assert_eq!(live_blocks_with_marker(), 0, "after quitting");
    });

    assert!(
        !TABLE_FULL.load(Ordering::SeqCst),
        "the live-block table overflowed"
    );
    let scanned = SCANNED_FREES.load(Ordering::SeqCst);
    assert!(scanned > 500, "only {scanned} frees observed");
    assert_eq!(
        DIRTY_FREES.load(Ordering::SeqCst),
        0,
        "freed heap blocks still held a secret, the largest {} bytes",
        LARGEST_DIRTY_FREE.load(Ordering::SeqCst)
    );
}
