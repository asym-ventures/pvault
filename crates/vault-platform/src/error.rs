use std::error::Error;
use std::fmt;
use std::io;

use crate::peer::PeerCredentials;

/// Which expected peer credential a connecting process failed (ADR-0002)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerMismatch {
    /// Effective UID differs from the expected user
    Uid,

    /// Effective GID differs from the expected group
    Gid,

    /// PID differs from the expected process, or is 0 because the peer sits in a PID namespace
    /// this process cannot see
    Pid,
}

impl fmt::Display for PeerMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let field = match self {
            PeerMismatch::Uid => "user id",
            PeerMismatch::Gid => "group id",
            PeerMismatch::Pid => "process id",
        };
        f.write_str(field)
    }
}

/// Why the runtime directory, or the base directory it lives in, was refused (ADR-0002)
///
/// Every check runs on a descriptor opened with `O_NOFOLLOW`, so a symlink is reported, never
/// followed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeDirIssue {
    /// The base directory (`/run/user/<UID>`) does not exist; it is never created here
    BaseMissing,

    /// The base or `pvault` path is a symlink
    Symlink,

    /// The base or `pvault` path exists but is not a directory
    NotDirectory,

    /// The base or `pvault` directory belongs to another user
    ForeignOwner,

    /// The base directory grants group or other users any access; it is never `chmod`ed here
    BaseNotPrivate,

    /// The base or `pvault` directory is not on tmpfs or ramfs, so its contents could reach a
    /// disk (`PORT-CLEAN-001`)
    NotRamBacked,
}

impl fmt::Display for RuntimeDirIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let issue = match self {
            RuntimeDirIssue::BaseMissing => "user runtime directory does not exist",
            RuntimeDirIssue::Symlink => "path is a symlink",
            RuntimeDirIssue::NotDirectory => "path is not a directory",
            RuntimeDirIssue::ForeignOwner => "directory belongs to another user",
            RuntimeDirIssue::BaseNotPrivate => {
                "user runtime directory is accessible to other users"
            }
            RuntimeDirIssue::NotRamBacked => "directory is not on a RAM-backed filesystem",
        };
        f.write_str(issue)
    }
}

/// Errors produced by the host checks in this crate
///
/// No variant carries secrets, paths or file contents: wrapped `io::Error`s hold OS error codes
/// only, so `Debug` and `Display` output is safe to log (`SEC-AUDIT-001`). The two memory
/// variants display plain-language reasons without figures or parameters, fit to show the user
/// as they are (`REL-SAFE-001`, `FR-AUTH-003`)
#[derive(Debug)]
pub enum PlatformError {
    /// Available host memory is below the derivation requirement plus the 768 MiB headroom.
    /// Derivation must not start
    InsufficientMemory,

    /// `/proc/meminfo` could not be read, or holds no single well-formed `MemAvailable` line.
    /// The check fails closed: derivation must not start
    MemoryUnverifiable,

    /// `CLOCK_BOOTTIME` could not be read, so suspend time cannot be counted. The vault must not
    /// unlock
    Clock(io::Error),

    /// `getsockopt(SO_PEERCRED)` failed on the stream
    PeerCredentials(io::Error),

    /// The connecting process does not have the expected credentials. The connection must be
    /// closed without a response (ADR-0002)
    PeerRejected {
        mismatch: PeerMismatch,
        peer: PeerCredentials,
    },

    /// The runtime directory or its base failed a safety check. Nothing past the failed check
    /// was created or changed
    UnsafeRuntimeDir(RuntimeDirIssue),

    /// Opening, creating or `chmod`ing the runtime directory failed
    RuntimeDir(io::Error),

    /// `stat` of the vault or keyfile path failed
    Stat(io::Error),
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlatformError::InsufficientMemory => write!(
                f,
                "Platform-error: Not enough free memory to unlock safely. Close other programs and try again"
            ),
            PlatformError::MemoryUnverifiable => write!(
                f,
                "Platform-error: Free memory could not be checked, so unlocking was stopped to keep this computer stable"
            ),
            PlatformError::Clock(err) => {
                write!(f, "Platform-error: Suspend-aware clock unavailable: {err}")
            }
            PlatformError::PeerCredentials(err) => {
                write!(f, "Platform-error: Cannot read peer credentials: {err}")
            }
            PlatformError::PeerRejected { mismatch, peer } => write!(
                f,
                "Platform-error: Peer process {} rejected: {mismatch} does not match",
                peer.pid
            ),
            PlatformError::UnsafeRuntimeDir(issue) => {
                write!(f, "Platform-error: Runtime directory refused: {issue}")
            }
            PlatformError::RuntimeDir(err) => {
                write!(f, "Platform-error: Cannot prepare runtime directory: {err}")
            }
            PlatformError::Stat(err) => {
                write!(f, "Platform-error: Cannot inspect vault or keyfile path: {err}")
            }
        }
    }
}

impl Error for PlatformError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            PlatformError::Clock(err)
            | PlatformError::PeerCredentials(err)
            | PlatformError::RuntimeDir(err)
            | PlatformError::Stat(err) => Some(err),
            PlatformError::InsufficientMemory
            | PlatformError::MemoryUnverifiable
            | PlatformError::PeerRejected { .. }
            | PlatformError::UnsafeRuntimeDir(_) => None,
        }
    }
}
