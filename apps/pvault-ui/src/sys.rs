//! The crate's only `unsafe` code: thin, checked wrappers over the libc calls std and termion do
//! not cover

use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{self, Command};
use std::time::Duration;

const OFF: libc::c_ulong = 0;

/// `prctl(PR_SET_DUMPABLE, 0)`: no core dump, and same-user processes can no longer ptrace this
/// one or read its `/proc/<pid>/mem` and `environ`
#[allow(unsafe_code)]
pub(crate) fn set_not_dumpable() -> io::Result<()> {
    // SAFETY: `PR_SET_DUMPABLE` reads only its integer arguments and touches no memory
    check(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, OFF, OFF, OFF, OFF) })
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

/// Blocks `signals` for the calling thread and returns a non-blocking `signalfd` that receives
/// them instead. Threads spawned later inherit the mask; child processes do not, because std
/// resets the mask before `execve`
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

/// `poll(2)` for input on `fds`, waiting at most `timeout` rounded up to whole milliseconds, or
/// without limit when it is `None`. Returns which descriptors are readable or hung up; a signal
/// interrupting the wait returns early with none ready
#[allow(unsafe_code)]
pub(crate) fn poll_readable<const N: usize>(
    fds: [Option<BorrowedFd<'_>>; N],
    timeout: Option<Duration>,
) -> io::Result<[bool; N]> {
    let mut polled = fds.map(|fd| libc::pollfd {
        fd: fd.map_or(-1, |fd| fd.as_raw_fd()),
        events: libc::POLLIN,
        revents: 0,
    });
    let millis = timeout.map_or(-1, |timeout| {
        libc::c_int::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(libc::c_int::MAX)
    });
    let count = libc::nfds_t::try_from(N).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: `polled` is a valid, writable array of exactly `count` `pollfd`s for the call,
    // and every descriptor in it is borrowed for at least that long
    if unsafe { libc::poll(polled.as_mut_ptr(), count, millis) } < 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
        return Ok([false; N]);
    }
    Ok(polled.map(|fd| fd.revents != 0))
}

/// `tcflush(TCIFLUSH)`: discards terminal input that arrived but was not read yet
#[allow(unsafe_code)]
pub(crate) fn discard_input(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: `tcflush` only acts on the descriptor, which is borrowed for the call
    check(unsafe { libc::tcflush(fd.as_raw_fd(), libc::TCIFLUSH) })
}

/// Makes the process `command` starts get `SIGKILL` as soon as this one dies, by any signal
/// including `SIGKILL`, so a clipboard helper never outlives the UI that started it. The child
/// refuses to start if the death signal cannot be set, or if this process already died
#[allow(unsafe_code)]
pub(crate) fn die_with_parent(command: &mut Command) {
    let parent = libc::pid_t::try_from(process::id()).unwrap_or(-1);
    // SAFETY: the hook runs in the child between fork and exec, where only async-signal-safe
    // work is allowed. It makes two plain system calls and allocates nothing: an error is
    // built from errno or a kind, neither of which allocates
    unsafe {
        command.pre_exec(move || set_death_signal(parent));
    }
}

/// `prctl(PR_SET_PDEATHSIG, SIGKILL)`, then a check that the parent is still `parent`: had it
/// died before the call, the signal would never come
#[allow(unsafe_code)]
fn set_death_signal(parent: libc::pid_t) -> io::Result<()> {
    let signal = libc::c_ulong::try_from(libc::SIGKILL).unwrap_or(OFF);
    // SAFETY: `PR_SET_PDEATHSIG` reads only its integer arguments and touches no memory
    check(unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, signal, OFF, OFF, OFF) })?;
    // SAFETY: `getppid` takes no arguments, touches no memory and cannot fail
    if unsafe { libc::getppid() } != parent {
        return Err(io::ErrorKind::Other.into());
    }
    Ok(())
}

fn check(rc: libc::c_int) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
