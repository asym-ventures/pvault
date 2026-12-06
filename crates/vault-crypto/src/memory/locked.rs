//! Page-aligned heap allocation pinned with `mlock(2)` and wiped before it is released
//!
//! Every region owns whole pages, so `munlock` on drop can never unpin a neighbouring secret
//! (Linux page locks do not nest). Pinning is best effort: when `RLIMIT_MEMLOCK` is exhausted
//! the region stays usable but unpinned, which callers observe through `is_locked`

use std::alloc::{self, Layout};
use std::ptr::NonNull;
use std::slice;
use std::sync::OnceLock;

use zeroize::Zeroize;

pub(crate) struct LockedRegion {
    ptr: NonNull<u8>,
    len: usize,
    layout: Layout,
    locked: bool,
}

// SAFETY: the region uniquely owns its allocation (like `Box<[u8]>`) and only lends it out
// through `&self` / `&mut self`
unsafe impl Send for LockedRegion {}
// SAFETY: shared access is read-only
unsafe impl Sync for LockedRegion {}

impl LockedRegion {
    /// Allocates `len` zeroed bytes on dedicated pages and attempts to pin them
    pub(crate) fn zeroed(len: usize) -> Self {
        let page = page_size();
        // At least one page, so an empty region still owns a real allocation
        let size = len
            .max(1)
            .checked_next_multiple_of(page)
            .expect("secret buffer size overflows usize");
        let layout = Layout::from_size_align(size, page).expect("secret buffer layout is valid");
        // SAFETY: `layout` has a non-zero size
        let ptr = unsafe { alloc::alloc_zeroed(layout) };
        let ptr = NonNull::new(ptr).unwrap_or_else(|| alloc::handle_alloc_error(layout));

        let mut region = Self {
            ptr,
            len,
            layout,
            locked: false,
        };
        region.lock();
        region
    }

    /// Allocates a pinned region and copies `bytes` into it
    pub(crate) fn copy_from(bytes: &[u8]) -> Self {
        let mut region = Self::zeroed(bytes.len());
        region.as_mut_slice().copy_from_slice(bytes);
        region
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` is valid for `layout.size() >= len` initialised bytes owned by `self`
        unsafe { slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as in `as_slice`, and `&mut self` guarantees exclusive access
        unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    pub(crate) fn is_locked(&self) -> bool {
        self.locked
    }

    /// Pins the whole allocation in RAM (`mlock(2)`), recording whether the kernel agreed
    fn lock(&mut self) {
        if !self.locked {
            // SAFETY: the range is exactly this region's live, page-aligned allocation
            self.locked = unsafe { libc::mlock(self.ptr.as_ptr().cast(), self.layout.size()) } == 0;
        }
    }

    /// Releases the pin (`munlock(2)`); runs unconditionally, because a failed `mlock` may
    /// still have marked part of the range as locked
    fn unlock(&mut self) {
        // SAFETY: the range is exactly this region's live, page-aligned allocation
        unsafe { libc::munlock(self.ptr.as_ptr().cast(), self.layout.size()) };
        self.locked = false;
    }

    /// The full allocation, including the page-rounding tail beyond `len`
    fn allocation_mut(&mut self) -> &mut [u8] {
        // SAFETY: `ptr` is valid for `layout.size()` initialised bytes owned by `self`
        unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.layout.size()) }
    }
}

impl Zeroize for LockedRegion {
    fn zeroize(&mut self) {
        self.allocation_mut().zeroize();
    }
}

impl Drop for LockedRegion {
    fn drop(&mut self) {
        // Wipe while still pinned, so the secret never sits on an unpinned page
        self.zeroize();
        self.unlock();
        // SAFETY: allocated in `zeroed` with exactly this layout and released only here
        unsafe { alloc::dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

fn page_size() -> usize {
    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        // SAFETY: `sysconf` has no preconditions
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(size)
            .ok()
            .filter(|size| size.is_power_of_two())
            .expect("sysconf(_SC_PAGESIZE) reports a power of two")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pinning is only asserted when `RLIMIT_MEMLOCK` leaves headroom for parallel tests
    fn memlock_headroom() -> bool {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a valid out-pointer for the duration of the call
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) };
        rc == 0 && (limit.rlim_cur == libc::RLIM_INFINITY || limit.rlim_cur >= 1024 * 1024)
    }

    #[test]
    fn region_owns_whole_aligned_pages() {
        let page = page_size();
        for len in [0, 1, 32, page, page + 1] {
            let region = LockedRegion::zeroed(len);
            assert_eq!(region.as_slice().len(), len);
            assert_eq!(region.ptr.as_ptr().addr() % page, 0);
            assert_eq!(region.layout.size() % page, 0);
            assert!(region.layout.size() >= len.max(1));
        }
    }

    #[test]
    fn copy_from_preserves_contents() {
        let region = LockedRegion::copy_from(&[0xA5; 48]);
        assert_eq!(region.as_slice(), &[0xA5; 48]);
    }

    #[test]
    fn region_is_pinned_and_can_be_unpinned() {
        let mut region = LockedRegion::copy_from(&[0xA5; 32]);
        if !memlock_headroom() {
            eprintln!("RLIMIT_MEMLOCK below 1 MiB: skipping pin assertions");
            return;
        }
        assert!(region.is_locked());
        region.unlock();
        assert!(!region.is_locked());
        region.lock();
        assert!(region.is_locked());
    }

    #[test]
    fn zeroize_wipes_entire_allocation() {
        let mut region = LockedRegion::copy_from(&[0xA5; 64]);
        region.allocation_mut().fill(0x5A);
        region.zeroize();
        assert!(region.allocation_mut().iter().all(|&byte| byte == 0));
    }
}
