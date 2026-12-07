//! No network activity (`SEC-OFFLINE-001`, `INV-04`, `ACC-NET-01`). The only sockets a UI
//! session creates are `AF_UNIX`: its connection to pvaultd and pvaultd's own. Nothing makes an
//! `AF_INET`, `AF_INET6`, netlink or packet socket, and the UI connects only to the daemon's
//! Unix socket
//!
//! Two oracles that share no code with the crate: `strace -e trace=network` over a whole UI
//! session in a child process, daemon included, skipped when strace is not installed, and the
//! socket descriptors of an in-process session matched against the kernel's per-family tables
//! in `/proc`

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

use common::{strace_available, Dirs, Harness, TempDir, UiChild, READY, SESSION};
use pvault_ui::Key;
use vault_ipc::SOCKET_FILE_NAME;

#[test]
fn child_entry() {
    common::child_entry();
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
    dirs.seed();
    let traces = TempDir::ram_backed().unwrap();
    let trace = traces.join("pvault-ui.trace");
    let mut command = Command::new("strace");
    command
        .args(["-f", "-qq", "-e", "trace=network", "-o"])
        .arg(&trace)
        .arg(std::env::current_exe().unwrap());
    let mut ui = UiChild::spawn_with(command, SESSION, &dirs);
    ui.wait_for(READY);
    assert!(ui.wait().success());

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
    let connects: Vec<&&str> = calls
        .iter()
        .filter(|line| line.contains(" connect("))
        .collect();
    assert!(!connects.is_empty(), "the UI never connected:\n{trace}");
    for line in connects {
        assert!(
            line.contains("AF_UNIX") && line.contains(SOCKET_FILE_NAME),
            "connected elsewhere: {line}"
        );
    }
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
fn every_socket_an_unlocked_ui_holds_is_a_unix_socket() {
    let Some(dirs) = Dirs::new("every_socket_an_unlocked_ui_holds_is_a_unix_socket") else {
        return;
    };
    dirs.seed();
    let mut h = Harness::on(dirs.launcher(), Some(dirs.vault.path().to_owned()));
    h.unlock();
    h.press(Key::Enter);
    assert!(h.view().revealed().is_some());

    let held = socket_fd_inodes();
    assert!(!held.is_empty());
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
