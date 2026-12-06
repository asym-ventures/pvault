//! Fault-injection points inside the save cycle (ADR-0006)
//!
//! Each point sits immediately before the step it names, except
//! [`FaultPoint::TempHalfWritten`], which sits halfway through writing `.vault.tmp`. Without
//! the `fault-injection` feature every point compiles to nothing. With it, tests install a
//! per-thread hook that can inspect the files on disk, fail the next step with an I/O error,
//! or park the process so a parent can `SIGKILL` it at exactly that point

/// Points where a save can be interrupted, in execution order
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPoint {
    /// First half of the new bytes written to `.vault.tmp`
    TempHalfWritten,

    /// `.vault.tmp` fully written, not yet `fsync`ed (step 2)
    BeforeTempSync,

    /// `.vault.tmp` durable, `vault.enc` not yet copied to `.vault.bak.tmp` (step 3)
    BeforeBackup,

    /// `.vault.bak.tmp` durable, not yet renamed over `vault.enc.bak` (step 3)
    BeforeBackupReplace,

    /// `vault.enc.bak` replaced, directory not yet `fsync`ed: the backup barrier (step 3)
    BeforeBackupSync,

    /// New backup durable, `.vault.tmp` not yet renamed over `vault.enc` (step 4)
    BeforeSwap,

    /// `vault.enc` replaced, directory not yet `fsync`ed (step 5)
    BeforeDirSync,
}

#[cfg(feature = "fault-injection")]
impl FaultPoint {
    /// Every point, in the order a save that replaces an existing `vault.enc` reaches them
    pub const ALL: [FaultPoint; 7] = [
        FaultPoint::TempHalfWritten,
        FaultPoint::BeforeTempSync,
        FaultPoint::BeforeBackup,
        FaultPoint::BeforeBackupReplace,
        FaultPoint::BeforeBackupSync,
        FaultPoint::BeforeSwap,
        FaultPoint::BeforeDirSync,
    ];
}

#[cfg(feature = "fault-injection")]
mod hook {
    use std::cell::RefCell;
    use std::io;

    use super::FaultPoint;

    type Hook = Box<dyn FnMut(FaultPoint) -> io::Result<()>>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Installs `hook` for saves on the current thread, replacing any previous one
    ///
    /// An `Err` fails the step the point precedes exactly as if its system call had failed
    pub fn set_hook(hook: impl FnMut(FaultPoint) -> io::Result<()> + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    /// Removes the current thread's hook
    pub fn clear_hook() {
        HOOK.with(|slot| slot.borrow_mut().take());
    }

    pub(crate) fn hit(point: FaultPoint) -> io::Result<()> {
        HOOK.with(|slot| match slot.borrow_mut().as_mut() {
            Some(hook) => hook(point),
            None => Ok(()),
        })
    }
}

#[cfg(feature = "fault-injection")]
pub(crate) use hook::hit;
#[cfg(feature = "fault-injection")]
pub use hook::{clear_hook, set_hook};

#[cfg(not(feature = "fault-injection"))]
#[inline]
pub(crate) fn hit(_point: FaultPoint) -> std::io::Result<()> {
    Ok(())
}
