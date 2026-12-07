//! The UI against the real pvaultd, built from this workspace: the UI spawns its own daemon
//! pinned to its PID, waits for it to listen and checks the socket's owner (ADR-0002 rev 0.2.0,
//! Threat Model Scenario 6); a whole session runs locked → decrypting → unlocked → locked; a
//! daemon that cannot start is reported with its own reason; and a UI that goes away, by
//! closing or by `SIGKILL`, takes its daemon down (`FR-LOCK-004`, `ACC-DISC-01`)
//!
//! Every daemon runs on RAM-backed directories with the cheapest KDF costs and the host's real
//! `/proc/meminfo` and `CLOCK_BOOTTIME`

mod common;

use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

use common::{
    children_of, eventually, is_running, sample_fields, send_signal, Dirs, FakeClipboard,
    FakeClock, Harness, UiChild, MARKER, PASSPHRASE, READY, UNLOCKED,
};
use pvault_ui::{AuthMode, Key, Launcher, Notice, Screen, UiError};
use vault_ipc::{write_message, ErrorKind, MemoryState, Request, SecretField};
use vault_platform::{PeerMismatch, PlatformError, RUNTIME_DIR_NAME};

#[test]
fn child_entry() {
    common::child_entry();
}

/// `/proc/<pid>/cmdline` as its arguments
fn cmdline(pid: u32) -> Vec<String> {
    fs::read(format!("/proc/{pid}/cmdline"))
        .unwrap()
        .split(|byte| *byte == 0)
        .filter(|arg| !arg.is_empty())
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect()
}

#[test]
fn the_ui_starts_its_own_daemon_pinned_to_itself() {
    let Some(dirs) = Dirs::new("the_ui_starts_its_own_daemon_pinned_to_itself") else {
        return;
    };
    let conn = dirs.launcher().start().unwrap();
    let pid = conn.daemon_pid().unwrap();
    assert!(children_of(std::process::id()).contains(&pid));
    let args = cmdline(pid);
    let pinned = args
        .windows(2)
        .find(|pair| pair[0] == "--peer-pid")
        .map(|pair| pair[1].clone());
    assert_eq!(pinned, Some(std::process::id().to_string()));
    assert!(dirs.socket().exists());

    // Every other connection is closed without a response. The daemon may close before the
    // request is written, so a failed write is fine
    let mut other = UnixStream::connect(dirs.socket()).unwrap();
    other
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let _ = write_message(&mut other, &Request::Status);
    let mut byte = [0u8; 1];
    assert!(matches!(other.read(&mut byte), Ok(0) | Err(_)));

    // Closing the connection stops the daemon, which removes its socket
    let last_line = conn.close();
    assert!(!is_running(pid));
    assert!(!dirs.socket().exists());
    assert_eq!(
        last_line.as_deref(),
        Some("pvaultd: stopping: client disconnected")
    );
}

#[test]
fn a_socket_served_by_anyone_but_the_spawned_daemon_is_refused() {
    let Some(dirs) = Dirs::new("a_socket_served_by_anyone_but_the_spawned_daemon_is_refused")
    else {
        return;
    };
    // This test process serves the socket path, and a stand-in "pvaultd" only claims to listen
    fs::create_dir(dirs.base.join(RUNTIME_DIR_NAME)).unwrap();
    let impostor = UnixListener::bind(dirs.socket()).unwrap();
    let script = dirs.vault.join("fake-pvaultd");
    fs::write(
        &script,
        "#!/bin/sh\necho 'pvaultd: listening' >&2\nexec sleep 60\n",
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();

    let launcher = Launcher::new(&script, dirs.vault.path()).runtime_dir_base(dirs.base.path());
    match launcher.start() {
        Err(UiError::UnexpectedDaemon(PlatformError::PeerRejected {
            mismatch: PeerMismatch::Pid,
            peer,
        })) => assert_eq!(peer.pid, std::process::id()),
        Err(UiError::Spawn(err)) if err.kind() == io::ErrorKind::PermissionDenied => {
            eprintln!(
                "SKIPPED a_socket_served_by_anyone_but_the_spawned_daemon_is_refused: \
                 /dev/shm does not allow executables"
            );
            return;
        }
        other => panic!("the impostor was accepted: {other:?}"),
    }
    // The UI connected, found the wrong owner and hung up without sending anything
    let (mut stream, _) = impostor.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut byte = [0u8; 1];
    assert_eq!(stream.read(&mut byte).unwrap(), 0);
}

#[test]
fn a_whole_session_against_the_real_daemon() {
    let Some(dirs) = Dirs::new("a_whole_session_against_the_real_daemon") else {
        return;
    };
    dirs.seed();
    let mut h = Harness::on(dirs.launcher(), Some(dirs.vault.path().to_owned()));
    let lock = h.lock_screen();
    assert_eq!(lock.mode(), AuthMode::Unlock);
    assert_eq!(lock.status().unwrap().memory, MemoryState::Sufficient);

    h.type_text("not the passphrase");
    h.submit();
    assert_eq!(
        h.lock_screen().notice(),
        Some(Notice::Refused(ErrorKind::AuthenticationFailed))
    );
    assert!(!h.app.holds_vault_data());

    h.unlock();
    assert_eq!(h.view().entries().len(), 5);
    let countdown = h.view().countdown().unwrap();
    assert!((295..=300).contains(&countdown), "{countdown}");
    for (id, field, value) in sample_fields() {
        while h.view().focused() != Some((id, field)) {
            let key = if h.view().selected().map(|entry| entry.id) == Some(id) {
                Key::Tab
            } else {
                Key::Down
            };
            h.press(key);
        }
        assert!(!h.render().contains(value));
        h.press(Key::Enter);
        assert_eq!(h.view().revealed(), Some((id, field)));
        assert!(h.render().contains(value));
    }

    h.press(Key::Ctrl('l'));
    assert!(!h.app.holds_vault_data());
    assert!(!h.render().contains(MARKER));
    h.unlock();
    assert_eq!(h.view().entries().len(), 5);

    let pid = h.app.connection().unwrap().daemon_pid().unwrap();
    drop(h);
    assert!(!is_running(pid));
    assert!(!dirs.socket().exists());
}

#[test]
fn a_new_vault_is_created_from_the_ui() {
    let Some(dirs) = Dirs::new("a_new_vault_is_created_from_the_ui") else {
        return;
    };
    let mut h = Harness::on(dirs.launcher(), Some(dirs.vault.path().to_owned()));
    assert_eq!(h.lock_screen().mode(), AuthMode::Create);
    h.type_text(PASSPHRASE);
    h.press(Key::Tab);
    h.type_text(PASSPHRASE);
    h.submit();
    assert!(h.app.holds_vault_data());
    assert!(h.view().entries().is_empty());
    assert!(dirs.vault.join("vault.enc").is_file());
}

#[test]
fn a_daemon_that_cannot_start_is_reported_with_its_reason() {
    let Some(dirs) = Dirs::new("a_daemon_that_cannot_start_is_reported_with_its_reason") else {
        return;
    };
    // The runtime base does not exist, so pvaultd refuses before it listens
    let launcher = Launcher::new(common::pvaultd(), dirs.vault.path())
        .runtime_dir_base(dirs.base.join("missing"));
    let h = Harness::on(launcher, None);
    let Screen::Stopped(stopped) = h.app.screen() else {
        panic!("not stopped: {:?}", h.app);
    };
    // The daemon's own last line is the reason: it never started, so there is no session line
    let reason = stopped.reason();
    assert!(
        reason.starts_with(
            "Ui-error: The vault service stopped before it was ready: pvaultd: Daemon-error:"
        ),
        "{reason}"
    );
    assert_eq!(stopped.daemon_line(), None);

    // A missing executable is reported too
    let launcher = Launcher::new(dirs.base.join("no-such-pvaultd"), dirs.vault.path());
    let h = Harness::on(launcher, None);
    let Screen::Stopped(stopped) = h.app.screen() else {
        panic!("not stopped: {:?}", h.app);
    };
    assert!(stopped.reason().contains("Cannot start the vault service"));
}

#[test]
fn a_killed_daemon_ends_the_session_and_r_starts_a_new_one() {
    let Some(dirs) = Dirs::new("a_killed_daemon_ends_the_session_and_r_starts_a_new_one") else {
        return;
    };
    dirs.seed();
    let mut h = Harness::on(dirs.launcher(), Some(dirs.vault.path().to_owned()));
    h.unlock();
    h.press(Key::Enter);
    assert_eq!(h.view().revealed(), Some((1, SecretField::Password)));
    let pid = h.app.connection().unwrap().daemon_pid().unwrap();
    send_signal(pid, libc::SIGKILL);
    eventually("the daemon to die", || !is_running(pid));
    h.app.tick();
    assert!(matches!(h.app.screen(), Screen::Stopped(_)), "{:?}", h.app);
    assert!(!h.app.holds_vault_data());
    assert!(!h.render().contains(MARKER));

    // A killed daemon could not unlink its socket; the new one replaces it
    h.press(Key::Char('r'));
    assert_eq!(h.lock_screen().mode(), AuthMode::Unlock);
    let new_pid = h.app.connection().unwrap().daemon_pid().unwrap();
    assert_ne!(new_pid, pid);
    h.unlock();
    assert_eq!(h.view().entries().len(), 5);
}

#[test]
fn a_killed_ui_takes_its_daemon_down() {
    let Some(dirs) = Dirs::new("a_killed_ui_takes_its_daemon_down") else {
        return;
    };
    dirs.seed();
    let mut ui = UiChild::spawn(UNLOCKED, &dirs);
    ui.wait_for(READY);
    let daemons = children_of(ui.pid());
    assert_eq!(daemons.len(), 1, "{daemons:?}");
    let daemon = daemons[0];
    assert!(dirs.socket().exists());

    send_signal(ui.pid(), libc::SIGKILL);
    eventually("the daemon to stop", || !is_running(daemon));
    eventually("the socket to go", || !dirs.socket().exists());
}

#[test]
fn edit_copy_and_delete_against_the_real_daemon() {
    let Some(dirs) = Dirs::new("edit_copy_and_delete_against_the_real_daemon") else {
        return;
    };
    dirs.seed();
    let clip = FakeClipboard::new();
    let clock = FakeClock::new(Duration::from_secs(10));
    let mut h = Harness::on_with(
        dirs.launcher(),
        Some(dirs.vault.path().to_owned()),
        clip.clone(),
        &clock,
    );
    h.unlock();

    // Create a new Login record
    h.press(Key::Ctrl('n'));
    h.press(Key::Enter);
    h.type_text("Real Daemon Login");
    h.press(Key::Tab);
    h.type_text("svc.local");
    h.press(Key::Tab);
    h.type_text("bob");
    h.press(Key::Tab);
    h.type_text("real-daemon-secret");
    h.press(Key::Ctrl('s'));
    h.commit();
    assert_eq!(h.view().notice(), Some(Notice::Saved));
    assert_eq!(h.view().entries().len(), 6);

    // Copy its password via CopyField without revealing it
    h.press(Key::Ctrl('y'));
    assert_eq!(clip.current().as_deref(), Some("real-daemon-secret"));
    assert_eq!(h.view().revealed(), None);
    assert_eq!(h.view().notice(), Some(Notice::Copied));

    // Edit its title and save
    h.press(Key::Ctrl('e'));
    h.type_text(" v2");
    h.press(Key::Ctrl('s'));
    h.commit();
    assert_eq!(h.view().notice(), Some(Notice::Saved));
    assert_eq!(
        h.view().selected().unwrap().title.as_str(),
        "Real Daemon Login v2"
    );

    // Delete it with two-step Ctrl+D
    h.press(Key::Ctrl('e'));
    h.press(Key::Ctrl('d'));
    h.press(Key::Ctrl('d'));
    h.commit();
    assert_eq!(h.view().notice(), Some(Notice::Deleted));
    assert_eq!(h.view().entries().len(), 5);

    // Re-unlock to confirm persistence on disk
    h.press(Key::Ctrl('l'));
    h.unlock();
    assert_eq!(h.view().entries().len(), 5);
}
