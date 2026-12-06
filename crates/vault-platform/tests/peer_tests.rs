//! AC-2 (peer): `SO_PEERCRED` yields the kernel-verified (uid, gid, pid) of the process at the
//! other end of a `UnixStream`, and a mismatch in any expected field is rejected (ADR-0002).
//! Local `AF_UNIX` sockets only: socketpairs, plus one listener in a RAM-backed temp dir so the
//! peer can be another process

mod common;

use std::env;
use std::io;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{self, Command};

use common::{effective_ids, ram_backed_or_skip};
use vault_platform::{verified_peer, ExpectedPeer, PeerCredentials, PeerMismatch, PlatformError};

const CHILD_CONNECT: &str = "PVAULT_PLATFORM_TEST_CONNECT";

/// Body run when this binary is spawned as the connecting child: connect, then exit
#[test]
fn child_entry() {
    if let Some(path) = env::var_os(CHILD_CONNECT) {
        UnixStream::connect(path).unwrap();
    }
}

fn own() -> PeerCredentials {
    let (uid, gid) = effective_ids();
    PeerCredentials {
        uid,
        gid,
        pid: process::id(),
    }
}

fn assert_rejected(result: Result<PeerCredentials, PlatformError>, expected: PeerMismatch) {
    match result {
        Err(PlatformError::PeerRejected { mismatch, .. }) => assert_eq!(mismatch, expected),
        other => panic!("expected {expected:?} mismatch, got {other:?}"),
    }
}

#[test]
fn socketpair_reports_the_creating_process() {
    let (left, right) = UnixStream::pair().unwrap();
    assert_eq!(PeerCredentials::of(&left).unwrap(), own());
    assert_eq!(PeerCredentials::of(&right).unwrap(), own());
}

#[test]
fn current_user_matches_the_effective_ids() {
    let expected = ExpectedPeer::current_user();
    let (uid, gid) = effective_ids();
    assert_eq!(
        (expected.uid(), expected.gid(), expected.pid()),
        (uid, gid, None)
    );
}

#[test]
fn same_user_peer_is_verified() {
    let (left, _right) = UnixStream::pair().unwrap();
    let peer = verified_peer(&left, &ExpectedPeer::current_user()).unwrap();
    assert_eq!(peer, own());

    let pinned = ExpectedPeer::current_user().with_pid(process::id());
    assert_eq!(verified_peer(&left, &pinned).unwrap(), own());
}

#[test]
fn unexpected_pid_is_rejected_with_the_peer_reported() {
    let (left, _right) = UnixStream::pair().unwrap();
    let expected = ExpectedPeer::current_user().with_pid(process::id() + 1);
    let err = verified_peer(&left, &expected).unwrap_err();
    assert!(err.to_string().contains("process id does not match"));
    match err {
        PlatformError::PeerRejected { mismatch, peer } => {
            assert_eq!(mismatch, PeerMismatch::Pid);
            assert_eq!(peer, own());
        }
        other => panic!("expected Pid mismatch, got {other:?}"),
    }
}

#[test]
fn foreign_uid_or_gid_is_rejected() {
    // A peer under another user cannot be produced without root, so the stream is checked
    // against expectations for another user instead
    let (left, _right) = UnixStream::pair().unwrap();
    let (uid, gid) = effective_ids();
    assert_rejected(
        verified_peer(&left, &ExpectedPeer::new(uid.wrapping_add(1), gid)),
        PeerMismatch::Uid,
    );
    assert_rejected(
        verified_peer(&left, &ExpectedPeer::new(uid, gid.wrapping_add(1))),
        PeerMismatch::Gid,
    );
}

#[test]
fn checks_run_uid_then_gid_then_pid() {
    let expected = ExpectedPeer::new(1000, 1000).with_pid(42);
    let peer = |uid, gid, pid| PeerCredentials { uid, gid, pid };
    expected.check(peer(1000, 1000, 42)).unwrap();
    assert_rejected(expected.check(peer(0, 0, 0)), PeerMismatch::Uid);
    assert_rejected(expected.check(peer(1000, 0, 0)), PeerMismatch::Gid);
    assert_rejected(expected.check(peer(1000, 1000, 43)), PeerMismatch::Pid);
}

#[test]
fn pid_zero_never_matches_an_expected_pid() {
    // PID 0: the peer sits in a PID namespace this process cannot see
    let hidden = PeerCredentials {
        uid: 1000,
        gid: 1000,
        pid: 0,
    };
    ExpectedPeer::new(1000, 1000).check(hidden).unwrap();
    assert_rejected(
        ExpectedPeer::new(1000, 1000).with_pid(7).check(hidden),
        PeerMismatch::Pid,
    );
    assert_rejected(
        ExpectedPeer::new(1000, 1000).with_pid(0).check(hidden),
        PeerMismatch::Pid,
    );
}

#[test]
fn connecting_child_process_is_identified_by_its_pid() {
    let Some(dir) = ram_backed_or_skip("connecting_child_process_is_identified_by_its_pid") else {
        return;
    };
    let path = dir.join("peer.sock");
    let listener = UnixListener::bind(&path).unwrap();

    let mut child = Command::new(env::current_exe().unwrap())
        .args(["child_entry", "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD_CONNECT, &path)
        .spawn()
        .unwrap();
    let child_pid = child.id();
    // The child connects and exits; the kernel keeps its credentials on the queued connection
    assert!(child.wait().unwrap().success());

    listener.set_nonblocking(true).unwrap();
    let (stream, _) = match listener.accept() {
        Ok(accepted) => accepted,
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => panic!("child never connected"),
        Err(err) => panic!("accept failed: {err}"),
    };

    let (uid, gid) = effective_ids();
    let expected = ExpectedPeer::current_user().with_pid(child_pid);
    assert_eq!(
        verified_peer(&stream, &expected).unwrap(),
        PeerCredentials {
            uid,
            gid,
            pid: child_pid
        }
    );
    // The listening process itself is not the peer
    assert_rejected(
        verified_peer(
            &stream,
            &ExpectedPeer::current_user().with_pid(process::id()),
        ),
        PeerMismatch::Pid,
    );
}
