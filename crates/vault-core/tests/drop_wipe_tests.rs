//! AC-1, AC-2: no secret reaches freed heap memory over a session's life, and locking by
//! request, by inactivity timeout or by drop releases the pinned key and every record at once
//! (`INV-02`, `SEC-MEM-003`, `FR-AUTH-002`, `ACC-STATE-01`, `ACC-LOCK-01`)
//!
//! A checking global allocator scans every block freed by the armed test thread for the
//! string marker in the passphrase and in every sample secret, and requires every page-aligned
//! block, which only pinned secret buffers allocate, to be all zeros when it is freed. Only a
//! string marker is used: numeric markers false-positive on enum padding. Kept as the only
//! test in this binary

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io;
use std::mem::{align_of, size_of};
use std::slice;

use common::{note, passphrase, sample_contents, Fixture, TestSession, MARKER};
use vault_core::{SessionState, IDLE_LIMIT};
use vault_format::Record;
use vault_ipc::SecretField;
use vault_storage::fault::{self, FaultPoint};

const PAGE_ALIGN: usize = 4096;

/// Blocks an unlocked session frees when it locks: the 26 strings of the seven records left by
/// `exercise`, the item-set node, the record vector and the pinned key
const OPEN_VAULT_BLOCKS: usize = 29;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static RECORD_VECTORS: Cell<bool> = const { Cell::new(false) };
    static RECORD_VECTOR_FREES: Cell<usize> = const { Cell::new(0) };
    static DIRTY_RECORD_VECTOR_FREES: Cell<usize> = const { Cell::new(0) };
    static FREES: Cell<usize> = const { Cell::new(0) };
    static DIRTY_FREES: Cell<usize> = const { Cell::new(0) };
    static PINNED_FREES: Cell<usize> = const { Cell::new(0) };
    static DIRTY_PINNED_FREES: Cell<usize> = const { Cell::new(0) };
}

fn bump(counter: &'static std::thread::LocalKey<Cell<usize>>) {
    let _ = counter.try_with(|count| count.set(count.get() + 1));
}

fn count(counter: &'static std::thread::LocalKey<Cell<usize>>) -> usize {
    counter.with(Cell::get)
}

fn contains_marker(block: &[u8]) -> bool {
    let marker = MARKER.as_bytes();
    let mut rest = block;
    while let Some(at) = rest.iter().position(|&byte| byte == marker[0]) {
        if rest[at..].starts_with(marker) {
            return true;
        }
        rest = &rest[at + 1..];
    }
    false
}

struct WipeCheckingAllocator;

// SAFETY: every call is forwarded unchanged to `System`; `dealloc` only reads the block it is
// about to free. `realloc` keeps its default, which frees the old block through `dealloc`,
// so moved blocks are scanned too
unsafe impl GlobalAlloc for WipeCheckingAllocator {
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
            if contains_marker(block) {
                bump(&DIRTY_FREES);
            }
            // While records are only being added, a freed block shaped like a record vector is
            // one the vector grew out of: it must hold no stale record metadata or lengths
            if RECORD_VECTORS.try_with(Cell::get).unwrap_or(false)
                && layout.align() == align_of::<Record>()
                && layout.size().is_multiple_of(size_of::<Record>())
            {
                if block.iter().any(|&byte| byte != 0) {
                    bump(&DIRTY_RECORD_VECTOR_FREES);
                }
                bump(&RECORD_VECTOR_FREES);
            }
            if layout.align() >= PAGE_ALIGN {
                if block.iter().any(|&byte| byte != 0) {
                    bump(&DIRTY_PINNED_FREES);
                }
                bump(&PINNED_FREES);
            }
            bump(&FREES);
        }
        // SAFETY: the caller upholds the `GlobalAlloc::dealloc` contract
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: WipeCheckingAllocator = WipeCheckingAllocator;

/// Frees and pinned-buffer frees that happen while `f` runs
fn frees_during(f: impl FnOnce()) -> (usize, usize) {
    let (frees, pinned) = (count(&FREES), count(&PINNED_FREES));
    f();
    (count(&FREES) - frees, count(&PINNED_FREES) - pinned)
}

/// Fails the next save at `point` with an I/O error
fn fail_next_save_at(point: FaultPoint) {
    fault::set_hook(move |at| {
        if at == point {
            Err(io::Error::from_raw_os_error(5))
        } else {
            Ok(())
        }
    });
}

/// Every read path, so their copies are freed while armed
fn read_everything(session: &mut TestSession) {
    let catalog = session.catalog().unwrap();
    assert!(catalog.len() >= 5);
    for entry in &catalog {
        let content = session.record(entry.id).unwrap();
        assert!(content.title.contains(MARKER));
    }
    for (id, field) in [
        (1, SecretField::Password),
        (1, SecretField::Notes),
        (3, SecretField::SecretValue),
        (4, SecretField::Salt),
        (6, SecretField::Content),
        (7, SecretField::Entry(7)),
    ] {
        assert!(session.reveal(id, field).unwrap().contains(MARKER));
    }
}

/// Creates every kind of record and runs every kind of change and failure path
fn exercise(session: &mut TestSession) {
    for content in sample_contents() {
        session.create_record(content).unwrap();
    }
    read_everything(session);
    session
        .stage_update(1, note("s3cr3t staged", "s3cr3t staged"))
        .unwrap();
    let (frees, _) = frees_during(|| session.cancel().unwrap());
    assert!(frees >= 2, "cancel kept the staged title and content");
    fail_next_save_at(FaultPoint::BeforeSwap);
    assert!(session
        .update_record(1, note("s3cr3t rolled", "s3cr3t back"))
        .is_err());
    fail_next_save_at(FaultPoint::BeforeDirSync);
    assert!(session
        .update_record(2, note("s3cr3t kept", "s3cr3t unsynced"))
        .is_err());
    fault::clear_hook();
    session
        .update_record(5, sample_contents().swap_remove(0))
        .unwrap();
    session.delete_record(5).unwrap();
    session
        .create_record(note("s3cr3t again", "s3cr3t new"))
        .unwrap();
}

#[test]
fn secrets_never_reach_freed_heap_memory_and_every_lock_wipes_at_once() {
    let Some(fx) =
        Fixture::new("secrets_never_reach_freed_heap_memory_and_every_lock_wipes_at_once")
    else {
        return;
    };
    ARMED.with(|armed| armed.set(true));
    {
        let passphrase = passphrase();

        let mut session = fx.session();
        session.create_vault(&passphrase, None).unwrap();
        exercise(&mut session);
        // A failed unlock derives a key and then drops it
        session.lock();
        let wrong = vault_crypto::SecretBytes::from_slice(b"s3cr3t wrong passphrase");
        assert!(session.unlock(&wrong, None).is_err());
        drop(wrong);

        // Lock by request: the pinned key and every record go at once
        session.unlock(&passphrase, None).unwrap();
        read_everything(&mut session);
        let (frees, pinned) = frees_during(|| session.lock());
        assert_eq!(session.state(), SessionState::Locked);
        assert!(pinned >= 1, "lock did not free the pinned key");
        assert!(frees >= OPEN_VAULT_BLOCKS, "lock freed only {frees} blocks");

        // Lock by inactivity timeout
        session.unlock(&passphrase, None).unwrap();
        read_everything(&mut session);
        fx.clock.advance(IDLE_LIMIT);
        let (frees, pinned) = frees_during(|| assert!(session.check_idle()));
        assert!(pinned >= 1, "the timeout did not free the pinned key");
        assert!(
            frees >= OPEN_VAULT_BLOCKS,
            "the timeout freed only {frees} blocks"
        );

        // A locked session holds nothing pinned: dropping it frees no key (INV-02)
        let (_, pinned) = frees_during(move || drop(session));
        assert_eq!(pinned, 0, "a locked session still held pinned memory");
        let mut session = fx.session();
        session.unlock(&passphrase, None).unwrap();

        // Growing the decoded, exact-capacity record vector several times
        RECORD_VECTORS.with(|on| on.set(true));
        for _ in 0..20 {
            session
                .create_record(note("s3cr3t grow", "s3cr3t n"))
                .unwrap();
        }
        RECORD_VECTORS.with(|on| on.set(false));
        assert!(
            count(&RECORD_VECTOR_FREES) >= 2,
            "the record vector never grew"
        );
        drop(session);

        // Lock by drop, as on daemon exit
        let mut session = fx.session();
        session.unlock(&passphrase, None).unwrap();
        read_everything(&mut session);
        let (frees, pinned) = frees_during(move || drop(session));
        assert!(pinned >= 1, "drop did not free the pinned key");
        assert!(frees >= OPEN_VAULT_BLOCKS, "drop freed only {frees} blocks");
    }
    ARMED.with(|armed| armed.set(false));

    let frees = count(&FREES);
    assert!(frees > 500, "only {frees} frees observed");
    assert!(
        count(&PINNED_FREES) > 20,
        "only {} pinned frees",
        count(&PINNED_FREES)
    );
    assert_eq!(
        count(&DIRTY_FREES),
        0,
        "a freed heap block still held a secret"
    );
    assert_eq!(
        count(&DIRTY_PINNED_FREES),
        0,
        "a pinned buffer was freed without being wiped"
    );
    assert_eq!(
        count(&DIRTY_RECORD_VECTOR_FREES),
        0,
        "a grown record vector left stale records behind"
    );
}
