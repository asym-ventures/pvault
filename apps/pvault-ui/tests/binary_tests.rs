//! The real pvault-ui executable on a pseudo-terminal: it refuses to draw into anything but a
//! terminal (`INV-01`); it is hardened before it shows anything (ADR-0007); a whole session runs
//! on the alternate screen with every masked value hidden until revealed; a shutdown signal
//! clears the screen and stops the daemon; a killed UI takes its daemon down and a killed daemon
//! leaves the UI on a wiped stopped screen (`FR-LOCK-004`, `ACC-DISC-01`); and nothing secret
//! reaches stderr (`ACC-LOG-01`, `SEC-AUDIT-001`)
//!
//! Hardening is checked through `/proc`, an oracle that shares no code with the crate

mod common;

use std::ffi::OsString;
use std::fs;
use std::io;
use std::process::{Command, Stdio};

use common::{
    children_of, effective_uid, eventually, is_running, open_pty, send_signal, ui_binary, Dirs,
    PtyUi, MARKER, PASSPHRASE,
};
use pvault_ui::config::USAGE;
use pvault_ui::render::MASK;
use pvault_ui::{parse_args, Command as UiCommand, Config, UiError};

const ENTER: &[u8] = b"\r";
const CTRL_L: &[u8] = b"\x0c";
const CTRL_Q: &[u8] = b"\x11";

/// Leaves the alternate screen after clearing it
const LEAVE: &str = "\x1b[2J\x1b[H\x1b[?25h\x1b[?1049l";

fn os(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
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

/// Unlocks a seeded vault on the terminal and returns the mark past the unlocked frame
fn unlock(ui: &mut PtyUi) -> usize {
    let mark = ui.wait_for(0, "Unlock the vault");
    ui.send(PASSPHRASE.as_bytes());
    ui.send(ENTER);
    let mark = ui.wait_for(mark, "Decrypting...");
    ui.wait_for(mark, "Auto-lock in")
}

#[test]
fn arguments_are_parsed_without_echoing_them() {
    let parse = |args: &[&str]| parse_args(os(args));
    assert_eq!(parse(&["--help"]).unwrap(), UiCommand::Help);
    assert_eq!(
        parse(&[
            "--vault-dir",
            "/v",
            "--pvaultd",
            "/bin/d",
            "--runtime-dir-base",
            "/r"
        ])
        .unwrap(),
        UiCommand::Run(Config {
            vault_dir: "/v".into(),
            runtime_dir_base: Some("/r".into()),
            pvaultd: Some("/bin/d".into()),
        })
    );
    for (args, reason) in [
        (&[][..], "--vault-dir is required"),
        (&["--vault-dir"][..], "an option is missing its value"),
        (
            &["--vault-dir", "/v", "--vault-dir", "/w"][..],
            "an option is given twice",
        ),
        (
            &["--vault-dir", "/v", "--peer-pid", "1"][..],
            "unknown option",
        ),
        (&["s3cr3t-typo"][..], "unexpected argument"),
    ] {
        let err = parse(args).unwrap_err();
        assert!(
            matches!(err, UiError::Usage(text) if text == reason),
            "{err}"
        );
        assert!(!err.to_string().contains(MARKER));
    }

    let output = Command::new(ui_binary()).arg("--help").output().unwrap();
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap(), USAGE);

    let output = Command::new(ui_binary())
        .arg("s3cr3t-typo")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.starts_with("pvault-ui: Ui-error: Invalid arguments"),
        "{stderr}"
    );
    assert!(!stderr.contains(MARKER));
}

#[test]
fn redirected_output_is_refused_before_anything_starts() {
    let Some(dirs) = Dirs::new("redirected_output_is_refused_before_anything_starts") else {
        return;
    };
    // Neither stream a terminal, then a terminal on input but not on output
    let (_master, slave) = open_pty(80, 24);
    for stdin in [Stdio::null(), Stdio::from(slave)] {
        let output = Command::new(ui_binary())
            .args(dirs.ui_args())
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty(), "a frame went to a pipe");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("must run in a terminal"), "{stderr}");
        // No daemon was started: it would have created the runtime directory
        assert!(!dirs.base.join("pvault").exists());
    }
}

#[test]
fn a_whole_session_on_a_terminal() {
    let Some(dirs) = Dirs::new("a_whole_session_on_a_terminal") else {
        return;
    };
    dirs.seed();
    let mut ui = PtyUi::spawn(&dirs.ui_args(), 100, 32);
    let locked = ui.wait_for(0, "Unlock the vault");

    // Hardened before anything was drawn
    let pid = ui.pid();
    let limits = fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let core = limits
        .lines()
        .find(|line| line.starts_with("Max core file size"))
        .unwrap();
    let values: Vec<&str> = core.split_whitespace().skip(4).take(2).collect();
    assert_eq!(values, ["0", "0"], "{core}");
    if effective_uid() != 0 {
        let err = fs::read(format!("/proc/{pid}/environ")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
    let signals = u64::from_str_radix(&status_field(pid, "SigBlk:"), 16).unwrap();
    for signal in [
        libc::SIGINT,
        libc::SIGTERM,
        libc::SIGHUP,
        libc::SIGQUIT,
        libc::SIGWINCH,
    ] {
        assert_ne!(
            signals & (1 << (signal - 1)),
            0,
            "signal {signal} not blocked"
        );
    }

    // The alternate screen, and nothing from the vault before the unlock: the typed
    // passphrase only as bullets
    assert!(ui.since(0).starts_with("\x1b[?1049h"));
    ui.send(PASSPHRASE.as_bytes());
    let typed = ui.wait_for(locked, &"•".repeat(PASSPHRASE.chars().count()));
    assert!(!ui.since(0).contains(MARKER));
    ui.send(ENTER);
    let decrypting = ui.wait_for(typed, "Decrypting...");
    let unlocked = ui.wait_for(decrypting, "Auto-lock in");
    let shown = ui.wait_for(unlocked, "s3cr3t bank");
    assert!(ui.since(0).contains(MASK));
    assert!(!ui.since(0).contains("pässwörd"));

    // Enter reveals the focused password, Enter again hides it
    ui.send(ENTER);
    let revealed = ui.wait_for(shown, "s3cr3t-pässwörd ✓");
    ui.send(ENTER);
    let hidden = ui.wait_for(revealed, "[Enter: show]");
    let after_hide = ui.wait_for(hidden, "\x1b[?2026l");
    assert!(!ui.since(after_hide).contains("pässwörd"));

    // Ctrl+L locks: nothing from the vault is drawn after that
    ui.send(CTRL_L);
    let relocked = ui.wait_for(after_hide, "Unlock the vault");
    let frame_end = ui.wait_for(relocked, "\x1b[?2026l");
    assert!(!ui.since(frame_end).contains(MARKER));

    // SIGTERM clears the screen, restores the terminal and stops the daemon
    let daemon = children_of(pid);
    assert_eq!(daemon.len(), 1);
    ui.signal(libc::SIGTERM);
    let (status, drawn, stderr) = ui.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
    assert!(drawn.ends_with(LEAVE), "the screen was not cleared on exit");
    assert!(stderr.is_empty(), "{stderr}");
    assert!(!is_running(daemon[0]));
    assert!(!dirs.socket().exists());
}

#[test]
fn ctrl_q_quits_and_stderr_holds_no_secret() {
    let Some(dirs) = Dirs::new("ctrl_q_quits_and_stderr_holds_no_secret") else {
        return;
    };
    dirs.seed();
    let mut ui = PtyUi::spawn(&dirs.ui_args(), 100, 32);
    // A failed attempt first, then a session with every kind of record revealed once
    let mark = ui.wait_for(0, "Unlock the vault");
    ui.send(b"s3cr3t wrong passphrase\r");
    let mark = ui.wait_for(mark, "Could not unlock");
    ui.send(PASSPHRASE.as_bytes());
    ui.send(ENTER);
    let mut mark = ui.wait_for(mark, "Auto-lock in");
    for value in ["s3cr3t-pässwörd ✓", "s3cr3t-api-key", "s3cr3t-digest"] {
        ui.send(ENTER);
        mark = ui.wait_for(mark, value);
        ui.send(b"\x1b[B");
        mark = ui.wait_for(mark, "\x1b[?2026l");
    }
    ui.send(CTRL_Q);
    let (status, drawn, stderr) = ui.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
    assert!(drawn.ends_with(LEAVE));
    for secret in [MARKER, "correct horse", "pässwörd", "api-key", "digest"] {
        assert!(
            !stderr.contains(secret),
            "stderr holds {secret:?}: {stderr}"
        );
    }
    eventually("the socket to go", || !dirs.socket().exists());
}

#[test]
fn a_killed_ui_takes_its_daemon_down() {
    let Some(dirs) = Dirs::new("a_killed_ui_takes_its_daemon_down") else {
        return;
    };
    dirs.seed();
    let mut ui = PtyUi::spawn(&dirs.ui_args(), 100, 32);
    let mark = unlock(&mut ui);
    ui.send(ENTER);
    ui.wait_for(mark, "s3cr3t-pässwörd ✓");
    let daemon = children_of(ui.pid());
    assert_eq!(daemon.len(), 1);

    ui.signal(libc::SIGKILL);
    eventually("the daemon to stop", || !is_running(daemon[0]));
    eventually("the socket to go", || !dirs.socket().exists());
}

#[test]
fn a_killed_daemon_leaves_a_wiped_stopped_screen() {
    let Some(dirs) = Dirs::new("a_killed_daemon_leaves_a_wiped_stopped_screen") else {
        return;
    };
    dirs.seed();
    let mut ui = PtyUi::spawn(&dirs.ui_args(), 100, 32);
    let mark = unlock(&mut ui);
    ui.send(ENTER);
    let mark = ui.wait_for(mark, "s3cr3t-pässwörd ✓");
    let daemon = children_of(ui.pid());
    assert_eq!(daemon.len(), 1);

    // The UI notices without any key: the socket turns readable
    send_signal(daemon[0], libc::SIGKILL);
    let stopped = ui.wait_for(mark, "The vault service stopped");
    let frame_end = ui.wait_for(stopped, "\x1b[?2026l");
    assert!(!ui.since(stopped).contains(MARKER));

    // R starts a new daemon on the same vault
    ui.send(b"r");
    let relocked = ui.wait_for(frame_end, "Unlock the vault");
    ui.send(PASSPHRASE.as_bytes());
    ui.send(ENTER);
    ui.wait_for(relocked, "Auto-lock in");
    ui.send(CTRL_Q);
    let (status, _, stderr) = ui.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
}
