//! AC-3: no network activity (`SEC-OFFLINE-001`, `INV-04`, `ACC-NET-01`). The only sockets the
//! daemon ever creates are the `AF_UNIX` stream sockets ADR-0002 requires: it never makes an
//! `AF_INET`, `AF_INET6`, netlink or packet socket, and never connects anywhere
//!
//! Two oracles that share no code with the crate: `strace -e trace=network` over a whole session
//! of the real executable, skipped when strace is not installed, and the socket descriptors of
//! an in-process daemon matched against the kernel's per-family tables in `/proc`

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

use common::{
    create_vault, raw_client, run_session, sample_fields, DaemonProcess, Dirs, Harness, TempDir,
};
use vault_ipc::{read_message, write_message, Request, Response};

fn strace_available() -> bool {
    Command::new("strace")
        .arg("-V")
        .output()
        .is_ok_and(|output| output.status.success())
}

#[test]
fn a_whole_session_makes_only_unix_sockets_under_strace() {
    let Some(dirs) = Dirs::new("a_whole_session_makes_only_unix_sockets_under_strace") else {
        return;
    };
    if !strace_available() {
        eprintln!("SKIPPED a_whole_session_makes_only_unix_sockets_under_strace: no strace");
        return;
    }
    let traces = TempDir::ram_backed().unwrap();
    let trace = traces.join("pvaultd.trace");
    let mut command = Command::new("strace");
    command
        .args(["-f", "-qq", "-e", "trace=network", "-o"])
        .arg(&trace)
        .arg(DaemonProcess::pvaultd())
        .args(dirs.args());
    let daemon = DaemonProcess::start_command(command, &dirs);

    let mut ui = raw_client(&daemon.socket);
    run_session(&mut ui);
    write_message(&mut ui, &Request::Lock).unwrap();
    assert_eq!(
        read_message::<Response>(&mut ui).unwrap(),
        Some(Response::Done)
    );
    write_message(&mut ui, &common::unlock()).unwrap();
    assert_eq!(
        read_message::<Response>(&mut ui).unwrap(),
        Some(Response::Unlocked)
    );
    // A refused second client exercises accept and close too
    drop(raw_client(&daemon.socket));
    drop(ui);
    let (status, _, stderr) = daemon.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");

    let trace = fs::read_to_string(&trace).unwrap();
    let calls: Vec<&str> = trace.lines().collect();
    let creating: Vec<&&str> = calls
        .iter()
        .filter(|line| line.contains("socket(") || line.contains("socketpair("))
        .collect();
    assert!(
        !creating.is_empty(),
        "strace saw no socket at all:\n{trace}"
    );
    for line in &creating {
        assert!(
            line.contains("socket(AF_UNIX") || line.contains("socketpair(AF_UNIX"),
            "non-Unix socket: {line}"
        );
    }
    for family in [
        "AF_INET",
        "AF_INET6",
        "AF_NETLINK",
        "AF_PACKET",
        "AF_BLUETOOTH",
    ] {
        assert!(!trace.contains(family), "{family} in trace:\n{trace}");
    }
    assert!(
        !calls.iter().any(|line| line.contains(" connect(")),
        "the daemon connected somewhere:\n{trace}"
    );
    assert!(calls.iter().any(|line| line.contains(" bind(")));
    assert!(calls.iter().any(|line| line.contains(" accept4(")));
}

/// Inodes of every socket listed in `/proc/self/net/<table>`
fn table_inodes(table: &str) -> BTreeSet<u64> {
    let Ok(text) = fs::read_to_string(format!("/proc/self/net/{table}")) else {
        return BTreeSet::new();
    };
    let inode_column = if table == "unix" { 6 } else { 9 };
    text.lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().nth(inode_column)?.parse().ok())
        .collect()
}

/// Inodes of every socket descriptor this process holds
fn socket_fd_inodes() -> BTreeSet<u64> {
    fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
        .filter_map(|target| {
            let target = target.to_str()?.to_owned();
            target
                .strip_prefix("socket:[")?
                .strip_suffix(']')?
                .parse()
                .ok()
        })
        .collect()
}

#[test]
fn every_socket_the_daemon_holds_is_a_unix_socket() {
    let Some(mut h) = Harness::new("every_socket_the_daemon_holds_is_a_unix_socket") else {
        return;
    };
    let mut ui = h.connect();
    assert_eq!(h.call(&mut ui, &create_vault()), Response::Unlocked);
    for content in common::sample_contents() {
        h.call(&mut ui, &Request::CreateRecord(content));
    }
    for (id, field, _) in sample_fields() {
        h.call(&mut ui, &Request::RevealField { id, field });
    }

    // Listener, served UI, its client end and the stop pair are all open now
    let held = socket_fd_inodes();
    assert!(held.len() >= 4, "only {} sockets held", held.len());
    let unix = table_inodes("unix");
    let network: BTreeSet<u64> = ["tcp", "tcp6", "udp", "udp6", "raw", "raw6", "udplite"]
        .into_iter()
        .flat_map(table_inodes)
        .collect();
    for inode in &held {
        assert!(unix.contains(inode), "socket {inode} is not AF_UNIX");
        assert!(
            !network.contains(inode),
            "socket {inode} is a network socket"
        );
    }
}
