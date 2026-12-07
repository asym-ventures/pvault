//! End-to-end V1.0 acceptance tests for zero runtime network activity (`ACC-NET-01`,
//! `SEC-OFFLINE-001`, `INV-04`).

mod common;

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::time::Duration;

use common::{
    baseline_or_new_sockets, install_wl_shims, require_strace, ui_binary, E2eDirs, LiveDaemon,
    PtyUi, SharedClock, SharedMemInfo, TempDir, CTRL_D, CTRL_E, CTRL_L, CTRL_Q, CTRL_S, CTRL_Y,
    ENTER, PASSPHRASE,
};
use pvault_ui::app::App;
use pvault_ui::Key;
use vault_ipc::SOCKET_FILE_NAME;

#[test]
fn acc_net_01_full_pty_session_zero_network_syscalls_under_strace() {
    let Some(dirs) = E2eDirs::new("acc_net_01_full_pty_session_zero_network_syscalls_under_strace")
    else {
        return;
    };
    if !require_strace("acc_net_01_full_pty_session_zero_network_syscalls_under_strace") {
        return;
    }
    let Some(_shims) = install_wl_shims(dirs.bin.path()) else {
        return;
    };
    let Some(trace_dir) = TempDir::ram_backed() else {
        return;
    };
    dirs.seed();
    let trace_file = trace_dir.join("net.trace");

    let path_env = format!("{}:/usr/bin:/bin", dirs.bin.path().display());
    let env_overrides = [
        ("PATH", OsString::from(path_env)),
        ("WAYLAND_DISPLAY", OsString::from("wayland-0")),
        ("HOME", dirs.home.path().as_os_str().to_os_string()),
    ];
    let env_refs: Vec<(&str, &std::ffi::OsStr)> = env_overrides
        .iter()
        .map(|(k, v)| (*k, v.as_os_str()))
        .collect();

    let mut strace_args: Vec<OsString> = vec![
        "-f".into(),
        "-qq".into(),
        "-e".into(),
        "trace=network".into(),
        "-o".into(),
        trace_file.as_os_str().into(),
        ui_binary().as_os_str().into(),
    ];
    strace_args.extend(dirs.ui_args());

    let mut ui = PtyUi::spawn_cmd(Path::new("strace"), &strace_args, &env_refs, false, 100, 32);

    // Exercise every state & operation: failed unlock, unlock, reveal, copy, edit, save, delete, lock, unlock, quit.
    let mark = ui.wait_for(0, "Unlock the vault");
    ui.send(b"wrong-passphrase\r");
    let mark = ui.wait_for(mark, "Could not unlock");
    ui.send(PASSPHRASE.as_bytes());
    ui.send(ENTER);
    let mark = ui.wait_for(mark, "Auto-lock in");
    ui.send(ENTER);
    let mark = ui.wait_for(mark, "s3cr3t-pässwörd ✓");
    ui.send(CTRL_Y);
    let mark = ui.wait_for(mark, "Copied on clipboard!");
    ui.send(CTRL_E);
    let mark = ui.wait_for(mark, "Edit Login:");
    ui.send(b" netcheck");
    ui.send(CTRL_S);
    let mark = ui.wait_for(mark, "Saved");
    ui.send(CTRL_E);
    let mark = ui.wait_for(mark, "Edit Login:");
    ui.send(CTRL_D);
    let mark = ui.wait_for(mark, "Confirm Delete?");
    ui.send(CTRL_D);
    let mark = ui.wait_for(mark, "Deleted");
    ui.send(CTRL_L);
    let mark = ui.wait_for(mark, "Unlock the vault");
    ui.send(PASSPHRASE.as_bytes());
    ui.send(ENTER);
    ui.wait_for(mark, "Auto-lock in");
    ui.send(CTRL_Q);
    let (status, _, stderr) = ui.finish();
    assert_eq!(status.code(), Some(0), "stderr: {stderr}");

    let trace = fs::read_to_string(&trace_file).expect("read strace network trace");
    let lines: Vec<&str> = trace.lines().collect();
    let sockets: Vec<&&str> = lines
        .iter()
        .filter(|line| line.contains("socket(") || line.contains("socketpair("))
        .collect();
    assert!(
        !sockets.is_empty(),
        "expected AF_UNIX socket creation in trace:\n{trace}"
    );
    for line in &sockets {
        assert!(
            line.contains("socket(AF_UNIX") || line.contains("socketpair(AF_UNIX"),
            "non-AF_UNIX socket created: {line}"
        );
    }
    for forbidden in [
        "AF_INET",
        "AF_INET6",
        "AF_NETLINK",
        "AF_PACKET",
        "AF_BLUETOOTH",
        "AF_VSOCK",
    ] {
        assert!(
            !trace.contains(forbidden),
            "forbidden socket family {forbidden} in trace:\n{trace}"
        );
    }
    let connects: Vec<&&str> = lines
        .iter()
        .filter(|line| line.contains(" connect("))
        .collect();
    assert!(!connects.is_empty(), "expected connect() to pvault.sock");
    // `PR_SET_DUMPABLE=0` blocks `strace` from dereferencing pointer structs in user memory,
    // so `connect` may render the sockaddr as `0x..., <len>` where `<len>` is the exact
    // `sockaddr_un` length (`2 + sun_path.len() + 1`, strictly larger than IPv4/IPv6/netlink).
    let expected_sun_len = 2 + dirs.socket().as_os_str().len() + 1;
    let sun_len_suffix = format!(", {expected_sun_len})");
    for line in &connects {
        let decoded_unix = line.contains("AF_UNIX") && line.contains(SOCKET_FILE_NAME);
        let masked_unix_len = expected_sun_len > 28 && line.contains(&sun_len_suffix);
        assert!(
            decoded_unix || masked_unix_len,
            "unexpected connect() target: {line}"
        );
    }
}

#[test]
fn acc_net_01_baseline_clean_fd_audit_across_ui_and_daemon() {
    let Some(dirs) = E2eDirs::new("acc_net_01_baseline_clean_fd_audit_across_ui_and_daemon") else {
        return;
    };
    dirs.seed();
    // Snapshot pre-existing socket fds inherited from the parent shell/IDE before starting.
    let baseline = common::socket_fd_inodes();

    let clock = SharedClock::new(Duration::from_secs(100));
    let mem = SharedMemInfo::new(Some(8 * 1024 * 1024));
    let daemon = LiveDaemon::start(dirs.vault.path(), dirs.base.path(), clock.clone(), mem);
    let mut app = App::new(Box::new(daemon.connector()), Some(dirs.vault.path().into()))
        .with_clock(clock.app_clock());
    app.start();
    for ch in PASSPHRASE.chars() {
        app.key(Key::Char(ch));
    }
    app.key(Key::Enter);
    app.complete(None);
    app.key(Key::Enter);

    let new_sockets: BTreeSet<u64> = baseline_or_new_sockets(&baseline);
    assert!(
        new_sockets.len() >= 4,
        "expected >= 4 new AF_UNIX sockets, saw {new_sockets:?}"
    );
    let unix = common::table_inodes("unix");
    let network: BTreeSet<u64> = ["tcp", "tcp6", "udp", "udp6", "raw", "raw6", "udplite"]
        .into_iter()
        .flat_map(common::table_inodes)
        .collect();
    for inode in &new_sockets {
        assert!(unix.contains(inode), "new socket {inode} is not AF_UNIX");
        assert!(
            !network.contains(inode),
            "new socket {inode} is a network socket"
        );
    }

    drop(app);
    daemon.stop();
}
