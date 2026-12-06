//! AC-1 / AC-3: hostile headers and forged payload lengths are rejected before any heap
//! allocation (Threat Model Scenario 3, ADV-05)
//!
//! A counting global allocator tallies bytes requested on the current thread only, so
//! parallel tests in this binary do not disturb each other's measurements

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use common::{kdf_params, key, salt, sample_container, Wire};
use vault_crypto::KdfParams;
use vault_format::{decode, seal, Envelope, FormatError, VaultHeader, MAX_CIPHERTEXT_LEN};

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

fn header_with(memory: u32, time: u32, parallelism: u32, ciphertext_len: u32) -> Vec<u8> {
    let mut header = Vec::with_capacity(73);
    header.extend_from_slice(b"PVAULT");
    header.extend_from_slice(&1u16.to_le_bytes());
    header.push(0);
    header.extend_from_slice(&memory.to_le_bytes());
    header.extend_from_slice(&time.to_le_bytes());
    header.extend_from_slice(&parallelism.to_le_bytes());
    header.extend_from_slice(&[0; 16 + 8 + 24]);
    header.extend_from_slice(&ciphertext_len.to_le_bytes());
    header
}

#[test]
fn hostile_headers_are_rejected_without_allocating() {
    let m = KdfParams::MIN_MEMORY_KIB;
    // A 128 GiB memory cost does not fit u32 KiB; u32::MAX KiB (~4 TiB) is the extreme
    let hostile = [
        (
            header_with(u32::MAX, 1, 1, 0),
            FormatError::KdfParamsOutOfBounds,
        ),
        (
            header_with(m, 1_000_000_000, 1, 0),
            FormatError::KdfParamsOutOfBounds,
        ),
        (
            header_with(m, 1, u32::MAX, 0),
            FormatError::KdfParamsOutOfBounds,
        ),
        (header_with(0, 0, 0, 0), FormatError::KdfParamsOutOfBounds),
        (
            header_with(m, 1, 1, u32::MAX),
            FormatError::CiphertextTooLarge,
        ),
        (b"PVAULT\x01\x00".to_vec(), FormatError::Truncated),
        (vec![0xFF; 73], FormatError::BadMagic),
    ];
    for (bytes, expected) in hostile {
        let (header, header_bytes) = allocated_by(|| VaultHeader::parse(&bytes));
        let (envelope, envelope_bytes) = allocated_by(|| Envelope::parse(&bytes).map(|_| ()));
        assert_eq!(header, Err(expected.clone()));
        assert_eq!(envelope, Err(expected));
        assert_eq!((header_bytes, envelope_bytes), (0, 0));
    }
}

#[test]
fn envelope_length_checks_and_parsing_do_not_allocate() {
    // Header claims 64 MiB of ciphertext; the file holds 100 bytes
    let mut short = header_with(KdfParams::MIN_MEMORY_KIB, 1, 1, MAX_CIPHERTEXT_LEN);
    short.extend_from_slice(&[0; 100]);
    let (result, bytes) = allocated_by(|| Envelope::parse(&short).map(|_| ()));
    assert_eq!(result, Err(FormatError::LengthMismatch));
    assert_eq!(bytes, 0);

    // A genuine file parses zero-copy
    let file = seal(&key(), &kdf_params(), &salt(), 1, &sample_container()).unwrap();
    let (result, bytes) = allocated_by(|| Envelope::parse(&file).map(|_| ()));
    assert_eq!(result, Ok(()));
    assert_eq!(bytes, 0);
}

#[test]
fn forged_payload_counts_and_lengths_do_not_drive_allocation() {
    let cases = [
        // Count is checked against the remaining input before the record vector is sized
        Wire::container(2, u32::MAX).0,
        Wire::container(2, u32::MAX).note(1, "a").0,
        // String lengths are checked before the string is allocated
        Wire::container(2, 1)
            .u64(1)
            .u64(0)
            .u64(0)
            .u32(u32::MAX)
            .raw(&[b'a'; 64])
            .0,
        Wire::container(2, 1)
            .u64(1)
            .u64(0)
            .u64(0)
            .u32(4_096)
            .raw(&[b'a'; 4_095])
            .0,
        Wire::container(2, 1)
            .record(1, "t", 5)
            .str("s")
            .none()
            .none()
            .u32(u32::MAX)
            .u32(0)
            .str("a")
            .0,
    ];
    for bytes in cases {
        let (result, allocated) = allocated_by(|| decode(&bytes).map(|_| ()));
        assert_eq!(result, Err(FormatError::MalformedPayload));
        // At most a one-record vector and a few one-byte strings, never the forged size
        assert!(allocated < 1_024, "{allocated} bytes allocated");
    }
}
