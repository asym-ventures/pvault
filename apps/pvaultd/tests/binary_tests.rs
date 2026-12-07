//! AC-1, AC-2, AC-3 on the real executable: the process is hardened before it serves; every
//! shutdown signal, a disconnecting or `SIGKILL`ed UI and a broken connection lock the vault,
//! unlink the socket and end the process with the documented status; a pinned PID refuses
//! everyone else; and nothing secret reaches stdout or stderr (`ACC-DISC-01`, `ACC-LOG-01`,
//! `SEC-AUDIT-001`, ADR-0001 rev 0.3.0, ADR-0002 rev 0.2.0)
//!
//! Each daemon runs on RAM-backed directories with the cheapest KDF costs and real
//! `CLOCK_BOOTTIME` and `/proc/meminfo`. Hardening is checked through `/proc`, an oracle that
//! shares no code with the crate

mod common;

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};

use common::{
    closed_without_response, create_vault, frame_of, note, raw_client, sample_fields, unlock_with,
    zs, DaemonProcess, Dirs, TempDir, UiChild, MARKER, PASSPHRASE, READY, SESSION,
};
use vault_ipc::{read_message, write_message, ErrorKind, KeyfilePath, Request, Response};

#[test]
fn child_entry() {
    common::child_entry();
}

fn call(ui: &mut UnixStream, request: &Request) -> Response {
    write_message(ui, request).unwrap();
    read_message::<Response>(ui).unwrap().expect("a response")
}

/// A value from `/proc/<pid>/status`
fn status_field(pid: u32, field: &str) -> String {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .unwrap_or_else(|| panic!("no {field} in /proc/{pid}/status"))
        .trim()
        .to_owned()
}

#[test]
fn the_process_is_hardened_before_it_serves() {
    let Some(dirs) = Dirs::new("the_process_is_hardened_before_it_serves") else {
        return;
    };
    let daemon = DaemonProcess::start(&dirs, &[]);
    let pid = daemon.pid();

    // RLIMIT_CORE = 0, soft and hard
    let limits = fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let core = limits
        .lines()
        .find(|line| line.starts_with("Max core file size"))
        .unwrap();
    let values: Vec<&str> = core.split_whitespace().skip(4).take(2).collect();
    assert_eq!(values, ["0", "0"], "{core}");

    // PR_SET_NO_NEW_PRIVS
    assert_eq!(status_field(pid, "NoNewPrivs:"), "1");

    // PR_SET_DUMPABLE = 0: same-user access to the process's private /proc files is gone,
    // while a plain child of this test stays readable
    let (uid, _) = common::effective_ids();
    if uid != 0 {
        let err = fs::read(format!("/proc/{pid}/environ")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(fs::metadata(format!("/proc/{pid}/fd")).unwrap().uid(), 0);
        let mut plain = Command::new("sleep").arg("30").spawn().unwrap();
        assert!(fs::read(format!("/proc/{}/environ", plain.id())).is_ok());
        plain.kill().unwrap();
        plain.wait().unwrap();
    }

    // umask 077
    assert_eq!(status_field(pid, "Umask:"), "0077");

    daemon.signal(libc::SIGTERM);
    let (status, _, _) = daemon.finish();
    assert_eq!(status.code(), Some(0));
}

#[test]
fn every_shutdown_signal_locks_unlinks_and_exits_0() {
    for (signal, name) in [
        (libc::SIGINT, "SIGINT"),
        (libc::SIGTERM, "SIGTERM"),
        (libc::SIGHUP, "SIGHUP"),
        (libc::SIGQUIT, "SIGQUIT"),
    ] {
        let Some(dirs) = Dirs::new("every_shutdown_signal_locks_unlinks_and_exits_0") else {
            return;
        };
        let daemon = DaemonProcess::start(&dirs, &[]);
        let mut ui = raw_client(&daemon.socket);
        assert_eq!(call(&mut ui, &create_vault()), Response::Unlocked);

        daemon.signal(signal);
        let socket = daemon.socket.clone();
        let (status, _, stderr) = daemon.finish();
        assert_eq!(status.code(), Some(0), "{name}: {stderr}");
        assert!(!socket.exists(), "{name} left the socket");
        assert!(
            stderr.contains(&format!("pvaultd: locked: {name}\n")),
            "{stderr}"
        );
        assert!(
            stderr.contains(&format!("pvaultd: stopping: {name}\n")),
            "{stderr}"
        );
        // The UI sees its connection closed
        assert!(closed_without_response(&mut ui));
    }
}

#[test]
fn a_disconnecting_ui_ends_the_daemon_with_0() {
    let Some(dirs) = Dirs::new("a_disconnecting_ui_ends_the_daemon_with_0") else {
        return;
    };
    let daemon = DaemonProcess::start(&dirs, &[]);
    let mut ui = raw_client(&daemon.socket);
    assert_eq!(call(&mut ui, &create_vault()), Response::Unlocked);
    drop(ui);
    let socket = daemon.socket.clone();
    let (status, _, stderr) = daemon.finish();
    assert_eq!(status.code(), Some(0));
    assert!(!socket.exists());
    assert!(
        stderr.contains("pvaultd: locked: client disconnected\n"),
        "{stderr}"
    );
}

#[test]
fn a_killed_ui_process_locks_the_daemon_and_ends_it() {
    let Some(dirs) = Dirs::new("a_killed_ui_process_locks_the_daemon_and_ends_it") else {
        return;
    };
    let daemon = DaemonProcess::start(&dirs, &[]);
    let mut child = UiChild::spawn(SESSION, &daemon.socket);
    child.wait_for(READY);
    assert_eq!(child.kill().signal(), Some(libc::SIGKILL));

    let socket = daemon.socket.clone();
    let (status, _, stderr) = daemon.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
    assert!(!socket.exists());
    assert!(
        stderr.contains("pvaultd: locked: client disconnected\n"),
        "{stderr}"
    );
}

#[test]
fn a_broken_connection_locks_and_exits_2() {
    let Some(dirs) = Dirs::new("a_broken_connection_locks_and_exits_2") else {
        return;
    };
    let daemon = DaemonProcess::start(&dirs, &[]);
    let mut ui = raw_client(&daemon.socket);
    assert_eq!(call(&mut ui, &create_vault()), Response::Unlocked);
    // A frame whose body is a response, which a UI never sends
    ui.write_all(&frame_of(&Response::Done)).unwrap();
    let (status, _, stderr) = daemon.finish();
    assert_eq!(status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("pvaultd: locked: connection lost (malformed message)\n"),
        "{stderr}"
    );
}

#[test]
fn a_pinned_peer_pid_refuses_every_other_process() {
    let Some(dirs) = Dirs::new("a_pinned_peer_pid_refuses_every_other_process") else {
        return;
    };
    // PID 1 is never this test
    let daemon = DaemonProcess::start(&dirs, &["--peer-pid", "1"]);
    for _ in 0..2 {
        let mut ui = raw_client(&daemon.socket);
        // The daemon runs concurrently and may already have closed the connection, so the
        // request may not even be sent; either way no response may come back
        let _ = write_message(&mut ui, &Request::Status);
        assert!(closed_without_response(&mut ui));
    }
    assert!(daemon.socket.exists());
    daemon.signal(libc::SIGTERM);
    let (status, _, stderr) = daemon.finish();
    assert_eq!(status.code(), Some(0));
    assert_eq!(
        stderr.matches("process id does not match").count(),
        2,
        "{stderr}"
    );
    assert!(!stderr.contains("client connected"));
}

#[test]
fn a_second_daemon_is_refused_while_the_first_runs() {
    let Some(dirs) = Dirs::new("a_second_daemon_is_refused_while_the_first_runs") else {
        return;
    };
    let first = DaemonProcess::start(&dirs, &[]);
    let socket_ino = fs::symlink_metadata(&first.socket).unwrap().ino();

    // Same runtime directory, another vault
    let other_vault = TempDir::ram_backed().unwrap();
    let output = Command::new(DaemonProcess::pvaultd())
        .arg("--vault-dir")
        .arg(other_vault.path())
        .arg("--runtime-dir-base")
        .arg(dirs.base.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .ends_with("pvaultd: Daemon-error: Another pvaultd is already running for this user\n"));

    // Same vault, another runtime directory
    let other_base = TempDir::ram_backed().unwrap();
    let output = Command::new(DaemonProcess::pvaultd())
        .arg("--vault-dir")
        .arg(dirs.vault.path())
        .arg("--runtime-dir-base")
        .arg(other_base.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("pvaultd: Daemon-error: Storage-error: Vault is locked"));

    // The first daemon still owns its socket and serves
    assert_eq!(
        fs::symlink_metadata(&first.socket).unwrap().ino(),
        socket_ino
    );
    let mut ui = raw_client(&first.socket);
    assert!(matches!(
        call(&mut ui, &Request::Status),
        Response::Status(_)
    ));
}

#[test]
fn bad_arguments_exit_1_without_echoing_them() {
    let pvaultd = DaemonProcess::pvaultd();
    let cases: [&[&str]; 6] = [
        &[],
        &["--s3cr3t-option"],
        &["s3cr3t-positional"],
        &["--vault-dir"],
        &["--vault-dir", "/dev/shm/s3cr3t", "--peer-pid", "s3cr3t"],
        &["--vault-dir", "/dev/shm/s3cr3t", "--kdf-time-cost", "999"],
    ];
    for args in cases {
        let output = Command::new(pvaultd).args(args).output().unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(
            stderr.contains("Daemon-error: Invalid arguments: "),
            "{stderr}"
        );
        assert!(!stderr.contains(MARKER), "{args:?} echoed: {stderr}");
        assert!(output.stdout.is_empty());
    }

    let help = Command::new(pvaultd).arg("--help").output().unwrap();
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8(help.stdout)
        .unwrap()
        .starts_with("Usage: pvaultd --vault-dir DIR"));
}

#[test]
fn an_unsafe_or_missing_runtime_base_stops_the_daemon_before_it_binds() {
    let Some(dirs) =
        Dirs::new("an_unsafe_or_missing_runtime_base_stops_the_daemon_before_it_binds")
    else {
        return;
    };
    fs::set_permissions(dirs.base.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let run = |base: &Path| {
        Command::new(DaemonProcess::pvaultd())
            .arg("--vault-dir")
            .arg(dirs.vault.path())
            .arg("--runtime-dir-base")
            .arg(base)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let output = run(dirs.base.path());
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("user runtime directory is accessible to other users"));
    assert!(!dirs.runtime_dir().exists());

    let output = run(&dirs.base.join("missing"));
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("user runtime directory does not exist"));
}

#[test]
fn nothing_secret_reaches_stdout_or_stderr() {
    let Some(dirs) = Dirs::new("nothing_secret_reaches_stdout_or_stderr") else {
        return;
    };
    let keys = TempDir::ram_backed().unwrap();
    let keyfile = keys.join("s3cr3t-key.bin");
    fs::write(&keyfile, [0x5A; 32]).unwrap();
    let wrong_keyfile = keys.join("s3cr3t-short.bin");
    fs::write(&wrong_keyfile, [0x5A; 31]).unwrap();

    let daemon = DaemonProcess::start(&dirs, &[]);
    let mut ui = raw_client(&daemon.socket);
    // Create with a keyfile beside the vault, so the OD-SEC-04 warning is logged too
    assert_eq!(
        call(
            &mut ui,
            &Request::CreateVault {
                passphrase: zs(PASSPHRASE),
                keyfile: Some(KeyfilePath::new(&keyfile).unwrap()),
            }
        ),
        Response::Unlocked
    );
    for content in common::sample_contents() {
        assert!(matches!(
            call(&mut ui, &Request::CreateRecord(content)),
            Response::RecordCreated { .. }
        ));
    }
    for (id, field, _) in sample_fields() {
        call(&mut ui, &Request::RevealField { id, field });
        call(&mut ui, &Request::CopyField { id, field });
    }
    call(
        &mut ui,
        &Request::UpdateRecord {
            id: 1,
            content: note("s3cr3t new title", "s3cr3t new content"),
        },
    );
    call(&mut ui, &Request::DeleteRecord { id: 2 });
    call(&mut ui, &Request::Lock);
    for (passphrase, keyfile) in [
        ("s3cr3t wrong passphrase", Some(keyfile.as_path())),
        (PASSPHRASE, Some(wrong_keyfile.as_path())),
        (PASSPHRASE, Some(keys.join("s3cr3t-missing.bin").as_path())),
        (PASSPHRASE, None),
    ] {
        assert_eq!(
            call(&mut ui, &unlock_with(passphrase, keyfile)),
            Response::Error(ErrorKind::AuthenticationFailed)
        );
    }
    assert_eq!(
        call(&mut ui, &unlock_with(PASSPHRASE, Some(&keyfile))),
        Response::Unlocked
    );
    call(&mut ui, &Request::ListCatalog);
    drop(ui);

    let (status, stdout, stderr) = daemon.finish();
    assert_eq!(status.code(), Some(0));
    for (stream, text) in [("stdout", &stdout), ("stderr", &stderr)] {
        assert!(!text.contains(MARKER), "{stream}: {text}");
        assert!(!text.contains(PASSPHRASE), "{stream}: {text}");
        assert!(
            !text.contains(&*keys.path().to_string_lossy()),
            "{stream}: {text}"
        );
        assert!(
            !text.contains(&*dirs.vault.path().to_string_lossy()),
            "{stream}: {text}"
        );
    }
    assert!(stdout.is_empty());
    assert!(stderr.contains("warning: the keyfile is on the vault's filesystem"));
    assert_eq!(
        stderr
            .matches("pvaultd: unlock refused: authentication failed\n")
            .count(),
        4,
        "{stderr}"
    );
    // A second session by another UI process sees the same vault
    let daemon = DaemonProcess::start(&dirs, &[]);
    let mut ui = raw_client(&daemon.socket);
    assert_eq!(
        call(&mut ui, &unlock_with(PASSPHRASE, Some(&keyfile))),
        Response::Unlocked
    );
    drop(ui);
    let (status, _, _) = daemon.finish();
    assert_eq!(status.code(), Some(0));
}
