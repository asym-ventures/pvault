//! AC-1: hostile lengths and counts are rejected before allocation, and a forged length can
//! only make the reader allocate in step with bytes that actually arrive (ADV-05)
//!
//! A counting global allocator tallies bytes requested on the current thread only, so
//! parallel tests in this binary do not disturb each other's measurements

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::mem;

use common::Wire;
use vault_ipc::{read_message, CatalogEntry, IpcError, Request, Response, MAX_FRAME_LEN};

thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

fn record(size: usize) {
    // `try_with` cannot fail for a const-initialized `Cell`; ignored rather than panicking
    let _ = ALLOCATED.try_with(|total| total.set(total.get() + size));
}

struct CountingAllocator;

// SAFETY: every call is forwarded unchanged to `System`; counting touches only a thread-local
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        // SAFETY: the caller upholds the `GlobalAlloc::alloc` contract
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        // SAFETY: the caller upholds the `GlobalAlloc::alloc_zeroed` contract
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record(new_size);
        // SAFETY: the caller upholds the `GlobalAlloc::realloc` contract
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller upholds the `GlobalAlloc::dealloc` contract
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// Runs `f` and returns its result with the heap bytes it requested on this thread
fn allocated_by<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = ALLOCATED.with(Cell::get);
    let result = f();
    (result, ALLOCATED.with(Cell::get) - before)
}

/// Body bytes the reader allocates before any arrive (mirrors the crate's private constant)
const INITIAL_BODY_CAPACITY: usize = 64 * 1024;

/// Catalog entries the decoder reserves up front (mirrors the crate's private constant)
const INITIAL_CATALOG_CAPACITY: usize = 256;

#[test]
fn oversize_and_empty_frames_are_rejected_without_allocating() {
    let too_large = u32::try_from(MAX_FRAME_LEN + 1).unwrap();
    for (prefix, oversize) in [(too_large, true), (u32::MAX, true), (0, false)] {
        let mut bytes = prefix.to_le_bytes().to_vec();
        bytes.extend_from_slice(&[0x5A; 32]);
        let (result, allocated) =
            allocated_by(|| read_message::<Request>(&mut bytes.as_slice()).map(|_| ()));
        match result {
            Err(IpcError::FrameTooLarge) => assert!(oversize),
            Err(IpcError::EmptyFrame) => assert!(!oversize),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(allocated, 0);
    }
}

#[test]
fn a_forged_length_allocates_only_in_step_with_bytes_received() {
    let declared = u32::try_from(MAX_FRAME_LEN).unwrap().to_le_bytes();
    for received in [0, 100, 200 * 1024, 3 * 1024 * 1024] {
        let mut bytes = declared.to_vec();
        bytes.resize(4 + received, 0x5A);
        let (result, allocated) =
            allocated_by(|| read_message::<Response>(&mut bytes.as_slice()).map(|_| ()));
        assert!(matches!(result, Err(IpcError::Truncated)));
        // Doubling from the initial capacity allocates under four times what arrived
        let bound = INITIAL_BODY_CAPACITY + 4 * received;
        assert!(
            allocated <= bound,
            "{allocated} bytes allocated for {received} received"
        );
        assert!(allocated < MAX_FRAME_LEN);
    }
}

#[test]
fn forged_counts_and_lengths_do_not_drive_allocation() {
    let cases = [
        // String length far past the body
        Wire::body(0x84).u32(u32::MAX).raw(&[b'a'; 64]).frame(),
        Wire::body(0x84).u32(4_096).raw(&[b'a'; 4_095]).frame(),
        // Catalog, item-set and key counts far past the body
        Wire::body(0x83).u32(u32::MAX).frame(),
        Wire::body(0x85)
            .str("t")
            .u8(5)
            .str("s")
            .none()
            .none()
            .u32(u32::MAX)
            .u32(0)
            .str("a")
            .frame(),
        Wire::body(0x83)
            .u32(1)
            .entry(1, "t", 5)
            .str("s")
            .none()
            .u8(0)
            .u32(u32::MAX)
            .frame(),
    ];
    for bytes in cases {
        let (result, allocated) =
            allocated_by(|| read_message::<Response>(&mut bytes.as_slice()).map(|_| ()));
        assert!(matches!(result, Err(IpcError::Malformed)));
        // The body buffer itself plus at most a few one-byte strings, never the forged size
        assert!(
            allocated < bytes.len() + 1_024,
            "{allocated} bytes allocated for a {}-byte frame",
            bytes.len()
        );
    }
}

#[test]
fn a_plausible_catalog_count_does_not_reserve_the_whole_catalog() {
    // One MiB of zero entries passes the count check, but the first entry's kind 0 fails
    let body_len = 1024 * 1024;
    let count = u32::try_from(body_len / (8 + 8 + 8 + 4 + 1)).unwrap();
    let mut wire = Wire::body(0x83).u32(count);
    wire.0.resize(body_len, 0);
    let bytes = wire.frame();

    let (result, allocated) =
        allocated_by(|| read_message::<Response>(&mut bytes.as_slice()).map(|_| ()));
    assert!(matches!(result, Err(IpcError::Malformed)));

    // Body buffers double from 64 KiB up to 1 MiB: under two MiB in total
    let body_buffers = 2 * body_len;
    let reservation = INITIAL_CATALOG_CAPACITY * mem::size_of::<CatalogEntry>();
    let naive = usize::try_from(count).unwrap() * mem::size_of::<CatalogEntry>();
    assert!(
        allocated <= body_buffers + reservation + 1_024,
        "{allocated}"
    );
    assert!(allocated < body_buffers + naive / 4);
}
