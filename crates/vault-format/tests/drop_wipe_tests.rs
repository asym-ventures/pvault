//! AC-2: encoding, decoding, sealing and opening leave no record plaintext in freed heap
//! memory, including when decoding fails halfway (`SEC-MEM-003`, `INV-02`)
//!
//! A checking global allocator scans every block freed on the test thread for the marker
//! that every sample string contains. Kept as the only test in this binary

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::slice;

use common::{kdf_params, key, salt, sample_container, MARKER};
use vault_format::{decode, encode, seal, Envelope};
use zeroize::Zeroize;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static SCANNED_FREES: Cell<usize> = const { Cell::new(0) };
    static DIRTY_FREES: Cell<usize> = const { Cell::new(0) };
}

fn bump(counter: &'static std::thread::LocalKey<Cell<usize>>) {
    let _ = counter.try_with(|count| count.set(count.get() + 1));
}

struct MarkerScanningAllocator;

// SAFETY: every call is forwarded unchanged to `System`; `dealloc` only reads the block it is
// about to free. `realloc` keeps its default, which frees the old block through `dealloc`,
// so moved blocks are scanned too
unsafe impl GlobalAlloc for MarkerScanningAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds the `GlobalAlloc::alloc` contract
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds the `GlobalAlloc::alloc_zeroed` contract
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.try_with(Cell::get).unwrap_or(false) {
            // SAFETY: `ptr` is a live, initialised block of `layout.size()` bytes until freed below
            let block = unsafe { slice::from_raw_parts(ptr, layout.size()) };
            if block
                .windows(MARKER.len())
                .any(|window| window == MARKER.as_bytes())
            {
                bump(&DIRTY_FREES);
            }
            bump(&SCANNED_FREES);
        }
        // SAFETY: the caller upholds the `GlobalAlloc::dealloc` contract
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: MarkerScanningAllocator = MarkerScanningAllocator;

#[test]
fn record_plaintext_never_reaches_freed_heap_memory() {
    ARMED.with(|armed| armed.set(true));
    {
        let key = key();
        let container = sample_container();

        let encoded = encode(&container).unwrap();
        assert!(decode(encoded.as_bytes()).unwrap() == container);
        // Fails in the last record, after earlier records and strings were decoded
        assert!(decode(&encoded.as_bytes()[..encoded.len() - 3]).is_err());

        let file = seal(&key, &kdf_params(), &salt(), 1, &container).unwrap();
        assert!(Envelope::parse(&file).unwrap().open(&key).unwrap() == container);

        let mut wiped = sample_container();
        wiped.zeroize();
    }
    ARMED.with(|armed| armed.set(false));

    let scanned = SCANNED_FREES.with(Cell::get);
    assert!(scanned > 50, "only {scanned} frees observed");
    assert_eq!(
        DIRTY_FREES.with(Cell::get),
        0,
        "a freed heap block still held record plaintext"
    );
}
