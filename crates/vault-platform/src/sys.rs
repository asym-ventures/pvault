//! The crate's only `unsafe` code: thin, checked wrappers over the libc calls std does not cover

use std::fs::File;
use std::io;
use std::mem::{self, MaybeUninit};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// `RAMFS_MAGIC` from `<linux/magic.h>`; libc only exports the tmpfs one
const RAMFS_MAGIC: libc::c_long = 0x8584_58f6;

const UCRED_LEN: libc::socklen_t = mem::size_of::<libc::ucred>() as libc::socklen_t;

/// Effective UID of this process
#[allow(unsafe_code)]
pub(crate) fn euid() -> u32 {
    // SAFETY: `geteuid` takes no arguments, touches no memory and cannot fail
    unsafe { libc::geteuid() }
}

/// Effective GID of this process
#[allow(unsafe_code)]
pub(crate) fn egid() -> u32 {
    // SAFETY: `getegid` takes no arguments, touches no memory and cannot fail
    unsafe { libc::getegid() }
}

/// `clock_gettime(CLOCK_BOOTTIME)`: time since boot, including time spent suspended
///
/// Fails with `EINVAL` on kernels before 2.6.39, which lack the clock
#[allow(unsafe_code)]
pub(crate) fn boottime() -> io::Result<Duration> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable `timespec` that outlives the call
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let secs = u64::try_from(ts.tv_sec).map_err(|_| invalid("negative boot time"))?;
    let nanos = u32::try_from(ts.tv_nsec)
        .ok()
        .filter(|nanos| *nanos < 1_000_000_000)
        .ok_or_else(|| invalid("boot time nanoseconds out of range"))?;
    Ok(Duration::new(secs, nanos))
}

/// `getsockopt(SO_PEERCRED)`: the peer's PID, effective UID and effective GID as the kernel
/// recorded them at `connect` (or `socketpair`) time
#[allow(unsafe_code)]
pub(crate) fn peer_cred(stream: &UnixStream) -> io::Result<libc::ucred> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = UCRED_LEN;
    // SAFETY: the descriptor is owned by `stream` and stays open for the call; `cred` and `len`
    // are valid, writable and outlive it, and `len` holds the exact size of `cred`
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len != UCRED_LEN {
        return Err(invalid("short SO_PEERCRED reply"));
    }
    Ok(cred)
}

/// Whether the open file lives on tmpfs or ramfs, which never write to a disk
#[allow(unsafe_code)]
pub(crate) fn is_ram_backed(file: &File) -> io::Result<bool> {
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the descriptor is owned by `file` and stays open for the call; `stat` is valid
    // for writes of one `statfs`
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatfs` returned 0, so the kernel filled in the whole struct
    let stat = unsafe { stat.assume_init() };
    Ok(stat.f_type == libc::TMPFS_MAGIC || stat.f_type == RAMFS_MAGIC)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
