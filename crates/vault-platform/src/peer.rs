//! `SO_PEERCRED` verification of the process at the other end of a Unix stream (ADR-0002,
//! Threat Model Scenario 6)
//!
//! The kernel records the peer's credentials when it calls `connect` (or `socketpair`), so the
//! peer cannot forge or later change them

use std::os::unix::net::UnixStream;

use crate::error::{PeerMismatch, PlatformError};
use crate::sys;

/// Kernel-reported identity of the peer process
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    /// Effective UID at connect time
    pub uid: u32,

    /// Effective GID at connect time
    pub gid: u32,

    /// PID at connect time; 0 when the peer sits in a PID namespace this process cannot see
    pub pid: u32,
}

impl PeerCredentials {
    /// Reads `SO_PEERCRED` from a connected stream, without checking anything
    pub fn of(stream: &UnixStream) -> Result<Self, PlatformError> {
        let cred = sys::peer_cred(stream).map_err(PlatformError::PeerCredentials)?;
        Ok(Self {
            uid: cred.uid,
            gid: cred.gid,
            // The kernel never reports a negative PID; 0 is refused whenever a PID is expected
            pid: u32::try_from(cred.pid).unwrap_or(0),
        })
    }
}

/// Credentials a peer must present to be served
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedPeer {
    uid: u32,
    gid: u32,
    pid: Option<u32>,
}

impl ExpectedPeer {
    /// The effective UID and GID of this process, any PID
    pub fn current_user() -> Self {
        Self::new(sys::euid(), sys::egid())
    }

    /// An explicit UID and GID, any PID
    pub fn new(uid: u32, gid: u32) -> Self {
        Self {
            uid,
            gid,
            pid: None,
        }
    }

    /// Also requires this exact PID, for a caller that knows which process it spawned. A peer
    /// reporting PID 0 never matches
    pub fn with_pid(self, pid: u32) -> Self {
        Self {
            pid: Some(pid),
            ..self
        }
    }

    pub fn uid(&self) -> u32 {
        self.uid
    }

    pub fn gid(&self) -> u32 {
        self.gid
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Checks `peer` against these expectations, UID first, then GID, then PID
    pub fn check(&self, peer: PeerCredentials) -> Result<PeerCredentials, PlatformError> {
        let mismatch = if peer.uid != self.uid {
            Some(PeerMismatch::Uid)
        } else if peer.gid != self.gid {
            Some(PeerMismatch::Gid)
        } else if self.pid.is_some_and(|pid| peer.pid == 0 || peer.pid != pid) {
            Some(PeerMismatch::Pid)
        } else {
            None
        };
        match mismatch {
            Some(mismatch) => Err(PlatformError::PeerRejected { mismatch, peer }),
            None => Ok(peer),
        }
    }
}

/// Reads the peer's credentials from `stream` and returns them only if they match `expected`
///
/// On [`PlatformError::PeerRejected`] the caller must close the connection without a response
/// (ADR-0002)
pub fn verified_peer(
    stream: &UnixStream,
    expected: &ExpectedPeer,
) -> Result<PeerCredentials, PlatformError> {
    expected.check(PeerCredentials::of(stream)?)
}
