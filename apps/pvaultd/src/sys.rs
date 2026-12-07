//! The crate's only `unsafe` code: thin, checked wrappers over the libc calls std does not cover

use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

const OFF: libc::c_ulong = 0;
const ON: libc::c_ulong = 1;

/// `prctl(PR_SET_DUMPABLE, 0)`: no core dump, and same-user processes can no longer ptrace this
/// one or read its `/proc/<pid>/mem` and `environ`
#[allow(unsafe_code)]
pub(crate) fn set_not_dumpable() -> io::Result<()> {
    // SAFETY: `PR_SET_DUMPABLE` reads only its integer arguments and touches no memory
    check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, OFF, OFF, OFF, OFF) })
}

/// `prctl(PR_SET_NO_NEW_PRIVS, 1)`: no later `execve` can gain privileges
#[allow(unsafe_code)]
pub(crate) fn set_no_new_privs() -> io::Result<()> {
    // SAFETY: `PR_SET_NO_NEW_PRIVS` reads only its integer arguments and touches no memory
    check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, ON, OFF, OFF, OFF) })
}

/// `setrlimit(RLIMIT_CORE, 0, 0)`: no core file, and the hard limit stops it being raised again
#[allow(unsafe_code)]
pub(crate) fn disable_core_dumps() -> io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `none` is a valid `rlimit` that outlives the call, which only reads it
    check(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) })
}

/// `umask(mask)`; cannot fail
#[allow(unsafe_code)]
pub(crate) fn set_umask(mask: u32) {
    // SAFETY: `umask` takes a plain mode, touches no memory and cannot fail
    unsafe { libc::umask(mask) };
}

/// Raises the `RLIMIT_MEMLOCK` soft limit to the hard limit; returns whether it is now unlimited
#[allow(unsafe_code)]
pub(crate) fn raise_memlock_limit() -> io::Result<bool> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid, writable `rlimit` that outlives the call
    check(unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) })?;
    if limit.rlim_cur != limit.rlim_max {
        limit.rlim_cur = limit.rlim_max;
        // SAFETY: `limit` is a valid `rlimit` that outlives the call, which only reads it
        check(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) })?;
    }
    Ok(limit.rlim_cur == libc::RLIM_INFINITY)
}

/// `mlockall(MCL_CURRENT | MCL_FUTURE)`: every page, present and future, stays in RAM
#[allow(unsafe_code)]
pub(crate) fn lock_all_memory() -> io::Result<()> {
    // SAFETY: `mlockall` takes only flags and touches no memory
    check(unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) })
}

/// Exclusive `flock` without blocking; `WouldBlock` while another descriptor holds it
#[allow(unsafe_code)]
pub(crate) fn try_lock_exclusive(file: &File) -> io::Result<()> {
    loop {
        // SAFETY: `flock` only acts on the descriptor, which `file` owns and keeps open for the
        // duration of the call
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Blocks `signals` for the calling thread and returns a non-blocking `signalfd` that receives
/// them instead. Threads spawned later inherit the mask
#[allow(unsafe_code)]
pub(crate) fn signal_fd(signals: &[libc::c_int]) -> io::Result<File> {
    let mut set = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: `set` is valid for writes of one `sigset_t`, which `sigemptyset` initialises
    check(unsafe { libc::sigemptyset(set.as_mut_ptr()) })?;
    for &signal in signals {
        // SAFETY: `set` was initialised by `sigemptyset` above
        check(unsafe { libc::sigaddset(set.as_mut_ptr(), signal) })?;
    }
    // SAFETY: `sigemptyset` and `sigaddset` succeeded, so the whole set is initialised
    let set = unsafe { set.assume_init() };
    // SAFETY: `set` is a valid signal set that outlives the call; the old mask is not wanted
    let rc = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    // SAFETY: `set` is a valid signal set that outlives the call; -1 asks for a new descriptor
    let fd = unsafe { libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `signalfd` just returned this descriptor, and nothing else owns it
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// `poll(2)` over `fds`, waiting at most `timeout` rounded up to whole milliseconds. A signal
/// interrupting the wait returns early with every `revents` cleared
#[allow(unsafe_code)]
pub(crate) fn poll(fds: &mut [libc::pollfd], timeout: Duration) -> io::Result<()> {
    let millis = timeout.as_nanos().div_ceil(1_000_000);
    let millis = libc::c_int::try_from(millis).unwrap_or(libc::c_int::MAX);
    let count = libc::nfds_t::try_from(fds.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: `fds` is a valid, writable slice of exactly `count` `pollfd`s for the call
    if unsafe { libc::poll(fds.as_mut_ptr(), count, millis) } >= 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.kind() == io::ErrorKind::Interrupted {
        fds.iter_mut().for_each(|fd| fd.revents = 0);
        return Ok(());
    }
    Err(err)
}

fn check(rc: libc::c_int) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
