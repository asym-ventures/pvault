//! AC-3: encoding, sending, receiving and decoding every message leaves no secret in freed
//! heap memory: not the frame buffers, not the buffers vacated as a large frame grows, not
//! the decoded fields, and not what a decode that fails halfway had built (`SEC-MEM-003`)
//!
//! A checking global allocator scans every block freed by an armed thread for the marker
//! that every sample secret contains. The kernel's socket buffers are outside its reach.
//! Kept as the only test in this binary

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::os::unix::net::UnixStream;
use std::slice;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use common::{all_requests, all_responses, notes_catalog, MARKER};
use vault_ipc::{read_message, write_message, IpcError, Request, Response};
use zeroize::{Zeroize, Zeroizing};

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
}

static SCANNED_FREES: AtomicUsize = AtomicUsize::new(0);
static DIRTY_FREES: AtomicUsize = AtomicUsize::new(0);
static LARGEST_DIRTY_FREE: AtomicUsize = AtomicUsize::new(0);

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
                DIRTY_FREES.fetch_add(1, Ordering::SeqCst);
                LARGEST_DIRTY_FREE.fetch_max(layout.size(), Ordering::SeqCst);
            }
            SCANNED_FREES.fetch_add(1, Ordering::SeqCst);
        }
        // SAFETY: the caller upholds the `GlobalAlloc::dealloc` contract
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: MarkerScanningAllocator = MarkerScanningAllocator;

fn armed<T>(f: impl FnOnce() -> T) -> T {
    ARMED.with(|armed| armed.set(true));
    let result = f();
    ARMED.with(|armed| armed.set(false));
    result
}

#[test]
fn secrets_never_reach_freed_heap_memory() {
    armed(|| {
        let (mut ui, mut daemon) = UnixStream::pair().unwrap();

        for request in all_requests() {
            write_message(&mut ui, &request).unwrap();
            assert!(read_message::<Request>(&mut daemon).unwrap().unwrap() == request);
        }
        for response in all_responses() {
            write_message(&mut daemon, &response).unwrap();
            assert!(read_message::<Response>(&mut ui).unwrap().unwrap() == response);
        }

        // Catalog growth past its initial reservation
        let catalog = Response::Catalog(notes_catalog(600));
        write_message(&mut daemon, &catalog).unwrap();
        assert!(read_message::<Response>(&mut ui).unwrap().unwrap() == catalog);

        // A 240 KiB frame: larger than the socket buffer, so it is written from a second
        // armed thread, and larger than the initial body buffer, so the reader grows it
        let large = Zeroizing::new(MARKER.repeat(40_000));
        let writer = {
            let mut daemon = daemon.try_clone().unwrap();
            let value = Zeroizing::new(large.as_str().to_owned());
            thread::spawn(move || {
                armed(|| write_message(&mut daemon, &Response::FieldValue(value)).unwrap());
            })
        };
        match read_message::<Response>(&mut ui).unwrap().unwrap() {
            Response::FieldValue(value) => assert!(value == large),
            other => panic!("unexpected {other:?}"),
        }
        writer.join().unwrap();

        // Fails in the last entry, after earlier entries and strings were decoded
        let mut frame = Vec::with_capacity(4_096);
        write_message(&mut frame, &Response::Catalog(notes_catalog(8))).unwrap();
        let last = frame.len() - 1;
        frame[last] = 9;
        assert!(matches!(
            read_message::<Response>(&mut frame.as_slice()),
            Err(IpcError::Malformed)
        ));
        frame.zeroize();

        // Fails after the passphrase was decoded, on the keyfile presence byte
        let mut frame = Vec::with_capacity(256);
        write_message(
            &mut frame,
            &Request::Unlock {
                passphrase: common::zs("s3cr3t passphrase"),
                keyfile: None,
            },
        )
        .unwrap();
        let last = frame.len() - 1;
        frame[last] = 2;
        assert!(matches!(
            read_message::<Request>(&mut frame.as_slice()),
            Err(IpcError::Malformed)
        ));
        frame.zeroize();

        let mut wiped = common::contents();
        wiped.zeroize();
    });

    let scanned = SCANNED_FREES.load(Ordering::SeqCst);
    assert!(scanned > 500, "only {scanned} frees observed");
    assert_eq!(
        DIRTY_FREES.load(Ordering::SeqCst),
        0,
        "freed heap blocks still held a secret, the largest {} bytes",
        LARGEST_DIRTY_FREE.load(Ordering::SeqCst)
    );
}
