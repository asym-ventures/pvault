//! AC-1: end of stream, truncation and read timeouts over real Unix stream sockets. A peer
//! that closes or is killed between frames reads as `Ok(None)`, one that dies inside a frame
//! as `Truncated`; both are the ADR-0002 kill-switch (`FR-LOCK-004`, `ACC-DISC-01`). A read
//! timeout keeps the stream usable only if no byte of a frame had arrived (`INV-05`).
//!
//! Local `AF_UNIX` sockets only: socketpairs, plus a listener in a RAM-backed temp dir so the
//! peer can be another process that gets `SIGKILL`ed

mod common;

use std::env;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{self, ChildStdout, Command, Stdio};
use std::time::Duration;

use common::{frame_of, ram_backed_or_skip};
use vault_ipc::{read_message, write_message, IpcError, Request, Response, SOCKET_FILE_NAME};

const CHILD_SOCKET: &str = "PVAULT_IPC_TEST_SOCKET";
const CHILD_ROLE: &str = "PVAULT_IPC_TEST_ROLE";
const READY: &str = "PVAULT-IPC-CHILD-READY";

/// Child role: send one whole `Lock` request
const WHOLE: &str = "whole";
/// Child role: send one whole `Lock` request, then the first bytes of another frame
const PARTIAL: &str = "partial";

/// Body run when this binary is spawned as the UI child: connect, send, report ready, then
/// block until killed
#[test]
fn child_entry() {
    let (Some(path), Ok(role)) = (env::var_os(CHILD_SOCKET), env::var(CHILD_ROLE)) else {
        return;
    };
    let mut stream = UnixStream::connect(path).unwrap();
    write_message(&mut stream, &Request::Lock).unwrap();
    if role == PARTIAL {
        stream
            .write_all(&frame_of(&Request::Activity)[..5])
            .unwrap();
    }
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{READY}").unwrap();
    stdout.flush().unwrap();
    drop(stdout);
    io::stdin().read_to_end(&mut Vec::new()).unwrap();
}

/// A copy of this test binary running only `child_entry` in `role`; killed on drop
struct UiChild(process::Child);

impl UiChild {
    fn spawn(role: &str, socket: &std::path::Path) -> Self {
        let child = Command::new(env::current_exe().unwrap())
            .args(["child_entry", "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_SOCKET, socket)
            .env(CHILD_ROLE, role)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Self(child)
    }

    /// Blocks until the child has connected and written everything
    fn wait_ready(&mut self) {
        let mut stdout: BufReader<&mut ChildStdout> =
            BufReader::new(self.0.stdout.as_mut().unwrap());
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(
                stdout.read_line(&mut line).unwrap(),
                0,
                "child exited early"
            );
            if line.contains(READY) {
                return;
            }
        }
    }

    /// `kill -9`, then reap
    fn kill(mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

impl Drop for UiChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Accepts the child's connection after `role` sent its bytes and was killed
fn stream_from_killed_child(test: &str, role: &str) -> Option<UnixStream> {
    let dir = ram_backed_or_skip(test)?;
    let path = dir.join(SOCKET_FILE_NAME);
    let listener = UnixListener::bind(&path).unwrap();
    let mut child = UiChild::spawn(role, &path);
    child.wait_ready();
    // The connection waits in the backlog with the child's bytes already queued
    let (stream, _) = listener.accept().unwrap();
    child.kill();
    Some(stream)
}

#[test]
fn killed_peer_between_frames_reads_as_end_of_stream() {
    let Some(mut daemon) =
        stream_from_killed_child("killed_peer_between_frames_reads_as_end_of_stream", WHOLE)
    else {
        return;
    };
    assert_eq!(
        read_message::<Request>(&mut daemon).unwrap(),
        Some(Request::Lock)
    );
    assert!(read_message::<Request>(&mut daemon).unwrap().is_none());
}

#[test]
fn killed_peer_inside_a_frame_reads_as_truncation() {
    let Some(mut daemon) =
        stream_from_killed_child("killed_peer_inside_a_frame_reads_as_truncation", PARTIAL)
    else {
        return;
    };
    assert_eq!(
        read_message::<Request>(&mut daemon).unwrap(),
        Some(Request::Lock)
    );
    assert!(matches!(
        read_message::<Request>(&mut daemon),
        Err(IpcError::Truncated)
    ));
}

#[test]
fn closing_between_frames_reads_as_end_of_stream() {
    let (mut ui, mut daemon) = UnixStream::pair().unwrap();
    write_message(&mut ui, &Request::Status).unwrap();
    drop(ui);
    assert_eq!(
        read_message::<Request>(&mut daemon).unwrap(),
        Some(Request::Status)
    );
    assert!(read_message::<Request>(&mut daemon).unwrap().is_none());
    // And stays that way
    assert!(read_message::<Request>(&mut daemon).unwrap().is_none());
}

#[test]
fn closing_inside_the_prefix_or_the_body_is_truncation() {
    let frame = frame_of(&Request::GetRecord { id: 7 });
    for cut in [1, 3, 4, 5, frame.len() - 1] {
        let (mut ui, mut daemon) = UnixStream::pair().unwrap();
        ui.write_all(&frame[..cut]).unwrap();
        drop(ui);
        assert!(
            matches!(
                read_message::<Request>(&mut daemon),
                Err(IpcError::Truncated)
            ),
            "cut at {cut}"
        );
    }
}

#[test]
fn read_timeout_before_a_frame_is_idle_and_keeps_the_stream_in_step() {
    let (mut ui, mut daemon) = UnixStream::pair().unwrap();
    // `SO_RCVTIMEO`: no data will ever arrive in time, so the outcome does not depend on timing
    daemon
        .set_read_timeout(Some(Duration::from_millis(1)))
        .unwrap();
    assert!(matches!(
        read_message::<Request>(&mut daemon),
        Err(IpcError::IdleTimeout)
    ));

    write_message(&mut ui, &Request::IdleRemaining).unwrap();
    assert_eq!(
        read_message::<Request>(&mut daemon).unwrap(),
        Some(Request::IdleRemaining)
    );
}

#[test]
fn nonblocking_read_without_data_is_idle() {
    let (mut ui, mut daemon) = UnixStream::pair().unwrap();
    daemon.set_nonblocking(true).unwrap();
    assert!(matches!(
        read_message::<Request>(&mut daemon),
        Err(IpcError::IdleTimeout)
    ));
    write_message(&mut ui, &Request::Activity).unwrap();
    assert_eq!(
        read_message::<Request>(&mut daemon).unwrap(),
        Some(Request::Activity)
    );
}

#[test]
fn read_timeout_inside_a_frame_is_a_stall() {
    let frame = frame_of(&Request::DeleteRecord { id: 3 });
    for cut in [2, 4, 6] {
        let (mut ui, mut daemon) = UnixStream::pair().unwrap();
        daemon
            .set_read_timeout(Some(Duration::from_millis(1)))
            .unwrap();
        ui.write_all(&frame[..cut]).unwrap();
        assert!(
            matches!(read_message::<Request>(&mut daemon), Err(IpcError::Stalled)),
            "cut at {cut}"
        );
    }
}

#[test]
fn writing_to_a_closed_peer_fails() {
    let (ui, mut daemon) = UnixStream::pair().unwrap();
    drop(ui);
    // Rust's runtime ignores SIGPIPE, so the write reports EPIPE instead of killing the test
    match write_message(&mut daemon, &Response::Done) {
        Err(IpcError::Io(err)) => assert_eq!(err.kind(), io::ErrorKind::BrokenPipe),
        other => panic!("unexpected {other:?}"),
    }
}
