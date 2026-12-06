//! AC-3: the RAM pre-flight refuses before Argon2id allocates its matrix, and the decode budget
//! of 16 bytes per ciphertext byte covers worst-case payloads (`REL-SAFE-001`, ADR-0005,
//! Threat Model Scenario 3)
//!
//! A tracking global allocator follows heap use on the current thread only, so parallel tests
//! in this binary do not disturb each other's measurements. Live bytes are counted as glibc
//! chunks (16-byte granules, 8 bytes of header, 32 bytes minimum), not just the bytes asked for

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;

use common::{note, params, passphrase, zs, Fixture};
use vault_core::{CoreError, DECODE_BUDGET_FACTOR};
use vault_crypto::{MasterKey, Salt};
use vault_format::{
    seal, Credentials, Envelope, HashAlgorithm, Hashes, ItemSet, Notes, Record, RecordPayload,
    VaultContainer,
};

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
    static REQUESTED: Cell<usize> = const { Cell::new(0) };
}

fn chunk(size: usize) -> isize {
    let size = ((size + 8 + 15) & !15).max(32);
    isize::try_from(size).unwrap_or(isize::MAX)
}

fn track(freed: usize, allocated: usize) {
    // `try_with` cannot fail for const-initialized cells; ignored rather than panicking
    let _ = LIVE.try_with(|live| {
        let now = live.get() - if freed > 0 { chunk(freed) } else { 0 }
            + if allocated > 0 { chunk(allocated) } else { 0 };
        live.set(now);
        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(now)));
    });
    let _ = REQUESTED.try_with(|total| total.set(total.get() + allocated));
}

struct TrackingAllocator;

// SAFETY: every call is forwarded unchanged to `System`; tracking touches only thread-locals
unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        track(0, layout.size());
        // SAFETY: the caller upholds the `GlobalAlloc::alloc` contract
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        track(0, layout.size());
        // SAFETY: the caller upholds the `GlobalAlloc::alloc_zeroed` contract
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        track(layout.size(), new_size);
        // SAFETY: the caller upholds the `GlobalAlloc::realloc` contract
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        track(layout.size(), 0);
        // SAFETY: the caller upholds the `GlobalAlloc::dealloc` contract
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: TrackingAllocator = TrackingAllocator;

/// Runs `f` and returns its result, the peak live bytes above the starting point, and the
/// total bytes requested, all on this thread
fn measured<T>(f: impl FnOnce() -> T) -> (T, usize, usize) {
    let start = LIVE.with(Cell::get);
    PEAK.with(|peak| peak.set(start));
    let requested = REQUESTED.with(Cell::get);
    let result = f();
    let peak = usize::try_from(PEAK.with(Cell::get) - start).unwrap();
    (result, peak, REQUESTED.with(Cell::get) - requested)
}

const KDF_MATRIX: usize = vault_crypto::KdfParams::MIN_MEMORY_KIB as usize * 1024;

#[test]
fn a_refused_pre_flight_never_allocates_the_kdf_matrix() {
    let Some(fx) = Fixture::new("a_refused_pre_flight_never_allocates_the_kdf_matrix") else {
        return;
    };
    let mut session = fx.created();
    session.create_record(note("s3cr3t t", "s3cr3t c")).unwrap();
    session.lock();

    fx.mem.set_available_kib(Some(1024));
    let (result, _, requested) = measured(|| session.unlock(&passphrase(), None));
    assert!(matches!(result, Err(CoreError::InsufficientMemory)));
    assert!(requested < 1024 * 1024, "{requested} bytes requested");

    fx.mem.set_available_kib(None);
    let (result, _, requested) = measured(|| session.unlock(&passphrase(), None));
    assert!(matches!(result, Err(CoreError::MemoryUnverifiable)));
    assert!(requested < 1024 * 1024, "{requested} bytes requested");

    // The same measurement sees the matrix once the pre-flight passes
    fx.mem.set_available_kib(Some(64 * 1024 * 1024));
    let (result, _, requested) = measured(|| session.unlock(&passphrase(), None));
    result.unwrap();
    assert!(requested >= KDF_MATRIX, "{requested} bytes requested");
}

fn record(id: u64, title: &str, payload: RecordPayload) -> Record {
    Record {
        id,
        title: zs(title),
        created_at: 0,
        updated_at: 0,
        payload,
    }
}

fn container(records: Vec<Record>) -> VaultContainer {
    let next_id = records.last().map_or(1, |record| record.id + 1);
    VaultContainer { next_id, records }
}

fn notes(count: u64, text: &str) -> VaultContainer {
    container(
        (1..=count)
            .map(|id| record(id, text, RecordPayload::Notes(Notes { content: zs(text) })))
            .collect(),
    )
}

fn item_set(entries: u32, value: &str) -> VaultContainer {
    let set: BTreeMap<u32, _> = (0..entries).map(|key| (key, zs(value))).collect();
    container(vec![record(
        1,
        "t",
        RecordPayload::ItemSet(ItemSet {
            service: zs("s"),
            url: None,
            notes: None,
            set,
        }),
    )])
}

fn credentials(count: u64) -> VaultContainer {
    container(
        (1..=count)
            .map(|id| {
                record(
                    id,
                    "t",
                    RecordPayload::Credentials(Credentials {
                        service: zs("s"),
                        username: zs("u"),
                        password: zs("p"),
                        url: Some(zs("u")),
                        notes: Some(zs("n")),
                    }),
                )
            })
            .collect(),
    )
}

fn hashes(count: u64) -> VaultContainer {
    container(
        (1..=count)
            .map(|id| {
                record(
                    id,
                    "t",
                    RecordPayload::Hashes(Hashes {
                        target_name: zs("t"),
                        hash_value: zs("h"),
                        algorithm: HashAlgorithm::Other(zs("a")),
                        salt: Some(zs("s")),
                    }),
                )
            })
            .collect(),
    )
}

#[test]
fn the_decode_budget_covers_worst_case_payloads() {
    let key = MasterKey::from_slice(&[0xA5; MasterKey::LEN]).unwrap();
    let salt = Salt::from_bytes([0x5A; Salt::LEN]);
    // Roughly 1.5 MiB each: the smallest records and entries the codec accepts, where fixed
    // per-string, per-record and per-node overhead is largest against the encoded size
    let cases = [
        ("empty notes", notes(48_000, "")),
        ("one-byte notes", notes(45_000, "n")),
        ("one-byte item set", item_set(170_000, "v")),
        ("empty item set", item_set(190_000, "")),
        ("one-byte credentials", credentials(27_000)),
        ("one-byte hashes", hashes(30_000)),
    ];
    let mut worst = 0.0_f64;
    for (case, container) in cases {
        let file = seal(&key, &params(), &salt, 1, &container).unwrap();
        drop(container);
        let envelope = Envelope::parse(&file).unwrap();
        let ciphertext_len = envelope.header().ciphertext_len();
        assert!(ciphertext_len > 1_000_000, "{case}: {ciphertext_len}");

        let (opened, peak, _) = measured(|| envelope.open(&key));
        drop(opened.unwrap());
        let ratio = peak as f64 / f64::from(ciphertext_len);
        assert!(
            ratio <= DECODE_BUDGET_FACTOR as f64,
            "{case}: {peak} bytes peak for {ciphertext_len} ciphertext bytes ({ratio:.2}x)"
        );
        worst = worst.max(ratio);
    }
    eprintln!("worst decode ratio {worst:.2}x of budget {DECODE_BUDGET_FACTOR}x");
    // The budget is not padded beyond need
    assert!(worst > DECODE_BUDGET_FACTOR as f64 / 2.0, "{worst:.2}x");
}
