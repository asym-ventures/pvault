//! AC-1, AC-3: a connection whose `SO_PEERCRED` user, group or pinned process does not match is
//! closed without a response, and while the UI is connected every further connection is
//! refused the same way (ADR-0002 rev 0.2.0, Threat Model Scenario 6). Neither disturbs the
//! served UI or the listener
//!
//! Unauthorized users and groups are simulated by expecting IDs other than this process's,
//! since a test cannot connect as another user without root. Process pinning uses real
//! child processes

mod common;

use std::process;

use common::{
    closed_without_response, create_vault, effective_ids, fast_tuning, raw_client, Dirs, Harness,
    UiChild, KNOCK, READY,
};
use pvaultd::check_peer;
use vault_ipc::{write_message, Request, Response};
use vault_platform::{ExpectedPeer, PeerCredentials, PeerMismatch, PlatformError};

#[test]
fn child_entry() {
    common::child_entry();
}

/// A daemon expecting `peer` refuses this process: the connection is closed unanswered and
/// the daemon keeps listening
fn assert_refused(test: &str, peer: ExpectedPeer, mismatch: &str) {
    let Some(mut h) = Harness::with(test, peer, fast_tuning()) else {
        return;
    };
    for _ in 0..2 {
        let mut intruder = raw_client(&h.socket_path());
        write_message(&mut intruder, &Request::Status).unwrap();
        assert_eq!(h.step(), None);
        assert!(!h.daemon.has_client());
        assert!(closed_without_response(&mut intruder), "{test}");
    }
    assert_eq!(h.daemon.exit(), None);
    assert!(h.socket_path().exists());
    assert_eq!(
        h.log.count(&format!(
            "rejected a client: Platform-error: Peer process {} rejected: {mismatch} does not match",
            process::id()
        )),
        2,
        "{}",
        h.log.text()
    );
}

#[test]
fn a_foreign_user_is_closed_without_a_response() {
    let (uid, gid) = effective_ids();
    assert_refused(
        "a_foreign_user_is_closed_without_a_response",
        ExpectedPeer::new(uid.wrapping_add(1), gid),
        "user id",
    );
}

#[test]
fn a_foreign_group_is_closed_without_a_response() {
    let (uid, gid) = effective_ids();
    assert_refused(
        "a_foreign_group_is_closed_without_a_response",
        ExpectedPeer::new(uid, gid.wrapping_add(1)),
        "group id",
    );
}

#[test]
fn an_unexpected_process_is_closed_without_a_response() {
    assert_refused(
        "an_unexpected_process_is_closed_without_a_response",
        ExpectedPeer::current_user().with_pid(process::id() + 1),
        "process id",
    );
}

#[test]
fn the_pinned_process_is_served_and_any_other_is_refused() {
    let Some(dirs) = Dirs::new("the_pinned_process_is_served_and_any_other_is_refused") else {
        return;
    };
    let socket = dirs.socket();
    let mut pinned = UiChild::spawn(KNOCK, &socket);
    let mut other = UiChild::spawn(KNOCK, &socket);
    let peer = ExpectedPeer::current_user().with_pid(pinned.pid());
    let mut h = Harness::in_dirs(dirs.vault, dirs.base, peer, fast_tuning());

    // The other process knocks first and is refused
    other.go();
    other.wait_for(READY);
    h.step();
    assert!(!h.daemon.has_client());
    assert_eq!(other.next_line().trim(), "CLOSED");

    // The pinned one is admitted and answered
    pinned.go();
    pinned.wait_for(READY);
    h.step();
    assert!(h.daemon.has_client());
    h.step();
    assert_eq!(pinned.next_line().trim(), "ANSWERED");
    let log = h.log.text();
    assert!(log.contains(&format!("client connected (pid {})", pinned.pid())));
    assert!(log.contains(&format!(
        "Peer process {} rejected: process id does not match",
        other.pid()
    )));
}

#[test]
fn a_second_client_is_refused_while_the_first_is_served() {
    let Some(mut h) = Harness::new("a_second_client_is_refused_while_the_first_is_served") else {
        return;
    };
    let mut ui = h.connect();
    assert_eq!(h.call(&mut ui, &create_vault()), Response::Unlocked);

    for _ in 0..3 {
        let mut second = raw_client(&h.socket_path());
        write_message(&mut second, &Request::ListCatalog).unwrap();
        assert_eq!(h.step(), None);
        assert!(closed_without_response(&mut second));
    }
    assert_eq!(
        h.log.count(&format!(
            "refused a second client (pid {}): one client at a time",
            process::id()
        )),
        3
    );

    // The first client is still served and the vault still open
    assert!(matches!(
        h.call(&mut ui, &Request::ListCatalog),
        Response::Catalog(_)
    ));
    assert_eq!(h.daemon.exit(), None);
}

#[test]
fn of_two_clients_in_one_round_only_the_first_is_served() {
    let Some(mut h) = Harness::new("of_two_clients_in_one_round_only_the_first_is_served") else {
        return;
    };
    let mut first = raw_client(&h.socket_path());
    let mut second = raw_client(&h.socket_path());
    write_message(&mut first, &Request::Status).unwrap();
    write_message(&mut second, &Request::Status).unwrap();
    // One accept round admits the first and closes the second
    assert_eq!(h.step(), None);
    assert!(h.daemon.has_client());
    assert!(closed_without_response(&mut second));
    assert_eq!(h.step(), None);
    assert!(matches!(
        vault_ipc::read_message::<Response>(&mut first),
        Ok(Some(Response::Status(_)))
    ));
}

#[test]
fn a_peer_in_an_unseen_pid_namespace_is_refused_even_without_a_pinned_pid() {
    let (uid, gid) = effective_ids();
    let expected = ExpectedPeer::current_user();
    let seen = PeerCredentials {
        uid,
        gid,
        pid: 4242,
    };
    assert_eq!(check_peer(&expected, seen).unwrap(), seen);
    let unseen = PeerCredentials { pid: 0, ..seen };
    assert!(matches!(
        check_peer(&expected, unseen),
        Err(PlatformError::PeerRejected {
            mismatch: PeerMismatch::Pid,
            ..
        })
    ));
    // The user and group are still checked first
    let foreign = PeerCredentials {
        uid: uid.wrapping_add(1),
        ..unseen
    };
    assert!(matches!(
        check_peer(&expected, foreign),
        Err(PlatformError::PeerRejected {
            mismatch: PeerMismatch::Uid,
            ..
        })
    ));
}
