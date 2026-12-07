//! AC-1, AC-2: the runtime directory is `0700` and the socket `0600`, both owned by this user
//! and RAM-backed; one daemon per runtime directory; a stale socket is replaced and anything
//! else in the way is refused; and the socket is unlinked on every way the daemon stops, but
//! never once something else has replaced it (ADR-0002 rev 0.2.0, `PORT-CLEAN-001`)

mod common;

use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;

use common::{
    create_vault, effective_ids, fast_tuning, frame_of, is_ram_fs, raw_client, Dirs, Harness,
    TempDir,
};
use pvaultd::{DaemonError, Endpoint, Exit, Fault, StopReason};
use vault_ipc::{Request, Response, SOCKET_FILE_NAME};
use vault_platform::{ExpectedPeer, PlatformError, RuntimeDir, RuntimeDirIssue};

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

#[test]
fn runtime_dir_is_0700_and_socket_0600_owned_by_this_user() {
    let Some(h) = Harness::new("runtime_dir_is_0700_and_socket_0600_owned_by_this_user") else {
        return;
    };
    let (uid, _) = effective_ids();
    let socket = h.socket_path();
    let dir = socket.parent().unwrap();
    assert_eq!(socket.file_name().unwrap(), SOCKET_FILE_NAME);
    assert_eq!(dir, h.base.join("pvault"));

    let dir_meta = fs::symlink_metadata(dir).unwrap();
    assert!(dir_meta.is_dir());
    assert_eq!(mode(dir), 0o700);
    assert_eq!(dir_meta.uid(), uid);
    assert!(is_ram_fs(dir));

    let meta = fs::symlink_metadata(&socket).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(mode(&socket), 0o600);
    assert_eq!(meta.uid(), uid);
}

#[test]
fn socket_mode_is_exact_whatever_the_existing_directory_mode() {
    let Some(dirs) = Dirs::new("socket_mode_is_exact_whatever_the_existing_directory_mode") else {
        return;
    };
    // A runtime directory left with a loose mode is tightened, and the socket is still 0600
    fs::create_dir(dirs.runtime_dir()).unwrap();
    fs::set_permissions(dirs.runtime_dir(), Permissions::from_mode(0o755)).unwrap();
    let h = Harness::in_dirs(
        dirs.vault,
        dirs.base,
        ExpectedPeer::current_user(),
        fast_tuning(),
    );
    assert_eq!(mode(h.socket_path().parent().unwrap()), 0o700);
    assert_eq!(mode(&h.socket_path()), 0o600);
}

#[test]
fn a_second_daemon_on_the_same_runtime_dir_is_refused_and_leaves_the_socket() {
    let Some(h) =
        Harness::new("a_second_daemon_on_the_same_runtime_dir_is_refused_and_leaves_the_socket")
    else {
        return;
    };
    let runtime = RuntimeDir::open_in(h.base.path()).unwrap();
    assert!(matches!(
        Endpoint::bind(&runtime),
        Err(DaemonError::AlreadyRunning)
    ));
    // The running daemon still owns a working socket
    assert!(fs::symlink_metadata(h.socket_path())
        .unwrap()
        .file_type()
        .is_socket());
    raw_client(&h.socket_path());
}

#[test]
fn a_stale_socket_from_a_dead_daemon_is_replaced() {
    let Some(dirs) = Dirs::new("a_stale_socket_from_a_dead_daemon_is_replaced") else {
        return;
    };
    RuntimeDir::open_in(dirs.base.path()).unwrap();
    // Bound and dropped without unlinking, as `SIGKILL` leaves it
    drop(UnixListener::bind(dirs.socket()).unwrap());
    let stale = fs::symlink_metadata(dirs.socket()).unwrap().ino();

    let mut h = Harness::in_dirs(
        dirs.vault,
        dirs.base,
        ExpectedPeer::current_user(),
        fast_tuning(),
    );
    assert_ne!(fs::symlink_metadata(h.socket_path()).unwrap().ino(), stale);
    let mut ui = h.connect();
    assert!(matches!(
        h.call(&mut ui, &Request::Status),
        Response::Status(_)
    ));
}

#[test]
fn anything_but_a_socket_at_the_path_is_refused_and_left_alone() {
    let Some(dirs) = Dirs::new("anything_but_a_socket_at_the_path_is_refused_and_left_alone")
    else {
        return;
    };
    let runtime = RuntimeDir::open_in(dirs.base.path()).unwrap();
    let path = dirs.socket();
    let target = dirs.base.join("target");
    fs::write(&target, b"untouched").unwrap();

    for kind in ["file", "dir", "symlink"] {
        match kind {
            "file" => fs::write(&path, b"untouched").unwrap(),
            "dir" => fs::create_dir(&path).unwrap(),
            _ => symlink(&target, &path).unwrap(),
        }
        assert!(
            matches!(
                Endpoint::bind(&runtime),
                Err(DaemonError::SocketPathOccupied)
            ),
            "{kind}"
        );
        let meta = fs::symlink_metadata(&path).unwrap();
        assert!(!meta.file_type().is_socket(), "{kind} was replaced");
        if meta.is_dir() {
            fs::remove_dir(&path).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
    }
    assert_eq!(fs::read(&target).unwrap(), b"untouched");
}

#[test]
fn an_unsafe_runtime_base_is_refused_before_anything_is_created() {
    let Some(base) = TempDir::ram_backed() else {
        return;
    };
    fs::set_permissions(base.path(), Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        RuntimeDir::open_in(base.path()),
        Err(PlatformError::UnsafeRuntimeDir(
            RuntimeDirIssue::BaseNotPrivate
        ))
    ));
    assert!(!base.join("pvault").exists());
}

/// Runs `end` against a fresh daemon with an unlocked vault and returns the exit it caused,
/// after checking the socket is gone
fn socket_is_unlinked_after(test: &str, end: impl FnOnce(&mut Harness)) -> Option<Exit> {
    let mut h = Harness::new(test)?;
    let socket = h.socket_path();
    end(&mut h);
    let exit = h.daemon.exit().expect("the daemon stopped");
    assert!(!socket.exists(), "{test}: socket left after {exit:?}");
    assert!(socket.parent().unwrap().is_dir());
    Some(exit)
}

#[test]
fn the_socket_is_unlinked_on_every_exit() {
    let exits = [
        socket_is_unlinked_after("unlink_on_eof", |h| {
            let mut ui = h.connect();
            assert_eq!(h.call(&mut ui, &create_vault()), Response::Unlocked);
            drop(ui);
            h.step();
        }),
        socket_is_unlinked_after("unlink_on_truncation", |h| {
            let mut ui = h.connect();
            ui.write_all(&frame_of(&Request::Status)[..3]).unwrap();
            drop(ui);
            h.step();
        }),
        socket_is_unlinked_after("unlink_on_malformed", |h| {
            let mut ui = h.connect();
            // Version 1, unknown request tag
            ui.write_all(&[3, 0, 0, 0, 1, 0, 0x7F]).unwrap();
            h.step();
        }),
        socket_is_unlinked_after("unlink_on_stop", |h| {
            h.connect();
            h.request_stop();
        }),
        socket_is_unlinked_after("unlink_on_stop_without_client", |h| {
            h.request_stop();
        }),
    ];
    if exits.iter().any(Option::is_none) {
        return;
    }
    assert_eq!(
        exits.map(Option::unwrap),
        [
            Exit::Disconnected,
            Exit::ConnectionLost(Fault::Truncated),
            Exit::ConnectionLost(Fault::Protocol),
            Exit::Stopped(StopReason::Requested),
            Exit::Stopped(StopReason::Requested),
        ]
    );
}

#[test]
fn a_replaced_socket_path_is_not_unlinked() {
    let Some(mut h) = Harness::new("a_replaced_socket_path_is_not_unlinked") else {
        return;
    };
    let socket = h.socket_path();
    fs::remove_file(&socket).unwrap();
    let other = UnixListener::bind(&socket).unwrap();
    h.request_stop();
    assert!(socket.exists(), "another socket at the path was removed");
    drop(other);
}

#[test]
fn dropping_the_daemon_unlinks_the_socket() {
    let Some(h) = Harness::new("dropping_the_daemon_unlinks_the_socket") else {
        return;
    };
    let socket = h.socket_path();
    drop(h);
    assert!(!socket.exists());
}
