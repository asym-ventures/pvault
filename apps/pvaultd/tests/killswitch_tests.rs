//! AC-2, AC-3: the kill-switch. A UI process `SIGKILL`ed while the vault is unlocked, between
//! frames or inside one, or a UI that stalls mid-frame, makes the daemon lock and wipe in the
//! same round of its loop, unlink the socket and stop. A lock request, the inactivity timeout,
//! a clean disconnect and a shutdown do the same, and no secret reaches freed heap memory on
//! the way (`FR-LOCK-004`, `ACC-DISC-01`, `INV-02`, `SEC-MEM-003`, Threat Model Scenario 5)
//!
//! A checking global allocator scans every block freed by the armed test thread, which runs
//! the daemon, for the string marker in the passphrase and in every sample secret, and requires
//! every page-aligned block, which only pinned secret buffers allocate, to be all zeros when
//! freed. Only a string marker is used: numeric markers false-positive on enum padding. The UI
//! runs in a child process, so its own memory is not scanned

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::thread;
use std::time::Duration;

use common::{
    create_vault, fast_tuning, sample_fields, unlock, Harness, UiChild, MARKER, PARTIAL, READY,
    SESSION,
};
use pvaultd::{Exit, Fault, StopReason, Tuning};
use vault_core::{SessionState, IDLE_LIMIT};
use vault_ipc::{read_message, write_message, ErrorKind, Request, Response, SecretField};
use vault_platform::ExpectedPeer;

const PAGE_ALIGN: usize = 4096;

/// Heap blocks the five sample records alone hold: 21 strings, before counting the item-set
/// node, the record vector and the pinned key
const SAMPLE_STRINGS: usize = 21;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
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
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if contains_marker(block) {
                bump(&DIRTY_FREES);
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

#[test]
fn child_entry() {
    common::child_entry();
}

/// Frees and pinned-buffer frees that happen while `f` runs
fn frees_during<T>(f: impl FnOnce() -> T) -> (T, usize, usize) {
    let (frees, pinned) = (count(&FREES), count(&PINNED_FREES));
    let out = f();
    (out, count(&FREES) - frees, count(&PINNED_FREES) - pinned)
}

/// Arms the allocator for `f`, then requires that nothing secret or unwiped was freed
fn armed(f: impl FnOnce()) {
    ARMED.with(|armed| armed.set(true));
    f();
    ARMED.with(|armed| armed.set(false));
    assert!(count(&FREES) > 100, "only {} frees observed", count(&FREES));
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
}

/// Steps the daemon until it stops; the stopping round must have locked the vault and freed
/// the pinned key and the decrypted records in one go
fn run_to_exit(h: &mut Harness) -> Exit {
    loop {
        let unlocked = h.daemon.state().is_unlocked();
        let (exit, frees, pinned) = frees_during(|| h.step());
        if let Some(exit) = exit {
            assert!(
                unlocked,
                "the vault was not unlocked when {exit:?} happened"
            );
            assert_eq!(h.daemon.state(), SessionState::Locked);
            assert!(pinned >= 1, "{exit:?} did not free the pinned key");
            assert!(
                frees >= SAMPLE_STRINGS,
                "{exit:?} freed only {frees} blocks"
            );
            assert!(!h.socket_path().exists(), "{exit:?} left the socket");
            assert!(!h.daemon.has_client());
            return exit;
        }
    }
}

/// A locked daemon holds nothing pinned: dropping it frees no key (`INV-02`)
fn drop_frees_nothing_pinned(h: Harness) {
    let ((), _, pinned) = frees_during(move || drop(h));
    assert_eq!(pinned, 0, "a locked daemon still held pinned memory");
}

/// A UI child in `role` serves a whole session through the daemon on this thread, then is
/// killed, or with `kill: false` left alive
fn killed_ui(test: &str, role: &'static str, tuning: Tuning, kill: bool) -> Option<Exit> {
    let mut h = Harness::with(test, ExpectedPeer::current_user(), tuning)?;
    let mut exit = None;
    armed(|| {
        let mut child = UiChild::spawn(role, &h.socket_path());
        let killer = thread::spawn(move || {
            child.wait_for(READY);
            if kill {
                let status = child.kill();
                assert_eq!(status.signal(), Some(libc::SIGKILL));
                None
            } else {
                Some(child)
            }
        });
        exit = Some(run_to_exit(&mut h));
        drop(killer.join().unwrap());
        assert_eq!(h.log.count("locked: "), 1, "{}", h.log.text());
        assert!(!h.log.text().contains(MARKER));
        drop_frees_nothing_pinned(h);
    });
    exit
}

#[test]
fn a_ui_killed_between_frames_locks_and_wipes_at_once() {
    let exit = killed_ui(
        "a_ui_killed_between_frames_locks_and_wipes_at_once",
        SESSION,
        fast_tuning(),
        true,
    );
    assert!(matches!(exit, None | Some(Exit::Disconnected)), "{exit:?}");
}

#[test]
fn a_ui_killed_inside_a_frame_locks_and_wipes_at_once() {
    let exit = killed_ui(
        "a_ui_killed_inside_a_frame_locks_and_wipes_at_once",
        PARTIAL,
        fast_tuning(),
        true,
    );
    assert!(
        matches!(exit, None | Some(Exit::ConnectionLost(Fault::Truncated))),
        "{exit:?}"
    );
}

#[test]
fn a_ui_stalled_inside_a_frame_locks_and_wipes_at_the_deadline() {
    let tuning = Tuning {
        frame_deadline: Duration::from_millis(200),
        ..fast_tuning()
    };
    let exit = killed_ui(
        "a_ui_stalled_inside_a_frame_locks_and_wipes_at_the_deadline",
        PARTIAL,
        tuning,
        false,
    );
    assert!(
        matches!(exit, None | Some(Exit::ConnectionLost(Fault::Stalled))),
        "{exit:?}"
    );
}

/// The vault unlocked with the samples, every field revealed and one copied
fn opened(h: &mut Harness) -> UnixStream {
    let mut ui = h.with_samples();
    for (id, field, _) in sample_fields() {
        assert!(matches!(
            h.call(&mut ui, &Request::RevealField { id, field }),
            Response::FieldValue(_)
        ));
    }
    assert!(matches!(
        h.call(&mut ui, &Request::GetRecord { id: 1 }),
        Response::Record(_)
    ));
    ui
}

#[test]
fn every_lock_path_wipes_at_once_and_leaves_no_secret_in_freed_memory() {
    let Some(mut h) =
        Harness::new("every_lock_path_wipes_at_once_and_leaves_no_secret_in_freed_memory")
    else {
        return;
    };
    armed(|| {
        // Lock by request
        let mut ui = opened(&mut h);
        write_and_step(&mut h, &mut ui, &Request::Lock, |h, frees, pinned| {
            assert_eq!(h.daemon.state(), SessionState::Locked);
            assert!(pinned >= 1, "lock did not free the pinned key");
            assert!(frees >= SAMPLE_STRINGS, "lock freed only {frees} blocks");
        });
        assert_eq!(recv(&mut ui), Response::Done);

        // A wrong passphrase derives a key and drops it
        assert_eq!(
            h.call(&mut ui, &common::unlock_with("s3cr3t wrong", None)),
            Response::Error(ErrorKind::AuthenticationFailed)
        );

        // Lock by inactivity, in a round with no request
        assert_eq!(h.call(&mut ui, &unlock()), Response::Unlocked);
        h.call(&mut ui, &Request::ListCatalog);
        h.clock.advance(IDLE_LIMIT);
        let (exit, frees, pinned) = frees_during(|| h.step());
        assert_eq!(exit, None);
        assert_eq!(h.daemon.state(), SessionState::Locked);
        assert!(pinned >= 1, "the timeout did not free the pinned key");
        assert!(
            frees >= SAMPLE_STRINGS,
            "the timeout freed only {frees} blocks"
        );

        // Lock by clean disconnect
        assert_eq!(h.call(&mut ui, &unlock()), Response::Unlocked);
        h.call(
            &mut ui,
            &Request::RevealField {
                id: 1,
                field: SecretField::Password,
            },
        );
        drop(ui);
        assert_eq!(run_to_exit(&mut h), Exit::Disconnected);
        assert!(!h.log.text().contains(MARKER));
        drop_frees_nothing_pinned(h);

        // Lock by shutdown
        let mut h = Harness::new("lock_by_shutdown").unwrap();
        let _ui = opened(&mut h);
        drop(h.stop.take());
        assert_eq!(run_to_exit(&mut h), Exit::Stopped(StopReason::Requested));
        drop_frees_nothing_pinned(h);

        // A daemon dropped while unlocked, as on an error path, still locks and wipes
        let mut h = Harness::new("lock_by_drop").unwrap();
        let _ui = opened(&mut h);
        let ((), frees, pinned) = frees_during(move || drop(h));
        assert!(pinned >= 1, "drop did not free the pinned key");
        assert!(frees >= SAMPLE_STRINGS, "drop freed only {frees} blocks");

        // Creating a vault wipes the passphrase copies too
        let mut h = Harness::new("create_wipes").unwrap();
        let mut ui = h.connect();
        assert_eq!(h.call(&mut ui, &create_vault()), Response::Unlocked);
    });
}

/// Sends `request` and checks the frees of the one round that serves it
fn write_and_step(
    h: &mut Harness,
    ui: &mut UnixStream,
    request: &Request,
    check: impl FnOnce(&Harness, usize, usize),
) {
    write_message(ui, request).unwrap();
    let (exit, frees, pinned) = frees_during(|| h.step());
    assert_eq!(exit, None);
    check(h, frees, pinned);
}

fn recv(ui: &mut UnixStream) -> Response {
    read_message::<Response>(ui).unwrap().unwrap()
}
