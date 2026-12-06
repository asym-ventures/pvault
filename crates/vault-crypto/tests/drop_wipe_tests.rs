//! AC-3: dropping a secret wipes its pages before they return to the allocator (`SEC-MEM-003`)
//!
//! A checking global allocator inspects every page-aligned block, which only the crate's
//! pinned secret buffers allocate, at the moment it is freed. Kept as the only test in this
//! binary so no other allocation activity is counted

use std::alloc::{GlobalAlloc, Layout, System};
use std::slice;
use std::sync::atomic::{AtomicUsize, Ordering};

use vault_crypto::{decrypt, encrypt, Keyfile, MasterKey, Nonce, SecretBytes};

const PAGE_ALIGN: usize = 4096;

static PAGE_ALIGNED_FREES: AtomicUsize = AtomicUsize::new(0);
static DIRTY_FREES: AtomicUsize = AtomicUsize::new(0);

struct WipeCheckingAllocator;

// SAFETY: every call is forwarded unchanged to `System`; `dealloc` only reads the block it is
// about to free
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
        if layout.align() >= PAGE_ALIGN {
            // SAFETY: `ptr` is a live, initialised block of `layout.size()` bytes until freed below
            let block = unsafe { slice::from_raw_parts(ptr, layout.size()) };
            if block.iter().any(|&byte| byte != 0) {
                DIRTY_FREES.fetch_add(1, Ordering::SeqCst);
            }
            PAGE_ALIGNED_FREES.fetch_add(1, Ordering::SeqCst);
        }
        // SAFETY: the caller upholds the `GlobalAlloc::dealloc` contract
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: WipeCheckingAllocator = WipeCheckingAllocator;

#[test]
fn dropped_secrets_leave_only_zeroed_pages() {
    let frees_before = PAGE_ALIGNED_FREES.load(Ordering::SeqCst);
    {
        let key = MasterKey::from_slice(&[0xA5; MasterKey::LEN]).unwrap();
        let _keyfile = Keyfile::from_slice(&[0x5A; Keyfile::LEN]).unwrap();
        let _passphrase = SecretBytes::from_slice(b"correct horse battery staple");
        let nonce = Nonce::from_bytes([0x24; Nonce::LEN]);

        // encrypt's pinned working buffer, a failed decrypt's buffer and a decrypted payload
        let sealed = encrypt(&key, &nonce, b"header", b"plaintext record").unwrap();
        assert!(decrypt(&key, &nonce, b"tampered", &sealed).is_err());
        let plaintext = decrypt(&key, &nonce, b"header", &sealed).unwrap();
        assert_eq!(plaintext.as_bytes(), b"plaintext record");
    }
    let frees = PAGE_ALIGNED_FREES.load(Ordering::SeqCst) - frees_before;

    assert_eq!(frees, 6, "expected six pinned secret buffers to be freed");
    assert_eq!(
        DIRTY_FREES.load(Ordering::SeqCst),
        0,
        "a secret buffer was freed without being wiped"
    );
}
