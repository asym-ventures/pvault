//! End-to-end V1.0 acceptance tests for full `pvault-ui` <-> `pvaultd` <-> `vault.enc` PTY
//! workflows (`ACC-STATE-01`, `ACC-EDIT-01`, `ACC-DISC-01`, `ACC-LOG-01`, `ACC-PORT-01`).

mod common;

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use common::{
    children_of, daemon_binary, eventually, install_fast_daemon_wrapper, is_running, ui_binary,
    E2eDirs, PtyUi, TempDir, CTRL_D, CTRL_E, CTRL_L, CTRL_N, CTRL_Q, CTRL_R, CTRL_S, DOWN, END,
    ENTER, ESC, HOME, LEAVE_ALT_SCREEN, MARKER, PASSPHRASE, TAB,
};
use pvault_ui::render::MASK;

#[test]
fn acc_state_01_and_acc_edit_01_full_pty_lifecycle() {
    let Some(dirs) = E2eDirs::new("acc_state_01_and_acc_edit_01_full_pty_lifecycle") else {
        return;
    };
    let Some(fast_daemon) = install_fast_daemon_wrapper(dirs.bin.path()) else {
        return;
    };
    let args: Vec<OsString> = vec![
        "--vault-dir".into(),
        dirs.vault.path().into(),
        "--runtime-dir-base".into(),
        dirs.base.path().into(),
        "--pvaultd".into(),
        fast_daemon.as_os_str().into(),
    ];
    let mut ui = PtyUi::spawn(&args, 100, 32);

    // ACC-STATE-01: Missing vault opens in Create mode with zero vault data in terminal or stderr.
    let mark = ui.wait_for(0, "No vault yet: create one");
    assert!(!ui.since(0).contains(MARKER));
    ui.send(PASSPHRASE.as_bytes());
    ui.send(TAB);
    ui.send(PASSPHRASE.as_bytes());
    ui.send(ENTER);
    let mark = ui.wait_for(mark, "Creating the vault...");
    let mut mark = ui.wait_for(mark, "Auto-lock in");
    assert!(dirs.vault.join("vault.enc").is_file());

    // ACC-EDIT-01: Create a Login record via Ctrl+N -> Edit mode -> Ctrl+S.
    ui.send(CTRL_N);
    mark = ui.wait_for(mark, "New record: choose its category");
    ui.send(ENTER);
    mark = ui.wait_for(mark, "New Login");
    ui.send(b"s3cr3t portal");
    ui.send(TAB);
    ui.send(b"portal.local");
    ui.send(TAB);
    ui.send(b"s3cr3t-alice");
    ui.send(TAB);
    ui.send(b"s3cr3t-pass-v1");
    // Sensitive password field remains masked in Edit mode until Ctrl+R.
    assert!(!ui.since(mark).contains("s3cr3t-pass-v1"));
    ui.send(CTRL_R);
    mark = ui.wait_for(mark, "s3cr3t-pass-v1");
    ui.send(CTRL_S);
    mark = ui.wait_for(mark, "Encrypting...");
    mark = ui.wait_for(mark, "Saved");
    mark = ui.wait_for(mark, "s3cr3t portal");
    // Catalog hides password by default once back in Browse mode.
    let frame_end = ui.wait_for(mark, "\x1b[?2026l");
    assert!(ui.since(mark).contains(MASK));
    assert!(!ui.since(frame_end).contains("s3cr3t-pass-v1"));

    // ACC-EDIT-01: Read-only Browse mode rejects edit keys without modifying anything.
    for key in [CTRL_D, CTRL_S, CTRL_R, b"\x01"] {
        ui.send(key);
        mark = ui.wait_for(mark, "Read-only:");
    }

    // Create a second record (Notes) so we can exercise Discard + Delete.
    ui.send(CTRL_N);
    mark = ui.wait_for(mark, "New record: choose its category");
    ui.send(DOWN);
    ui.send(DOWN);
    ui.send(DOWN);
    ui.send(ENTER);
    mark = ui.wait_for(mark, "New Note");
    ui.send(b"s3cr3t scratch note");
    ui.send(TAB);
    ui.send(b"s3cr3t body");
    ui.send(CTRL_S);
    mark = ui.wait_for(mark, "Saved");

    // ACC-EDIT-01: Editing a record and pressing Esc twice discards draft edits cleanly.
    ui.send(HOME);
    ui.send(CTRL_E);
    mark = ui.wait_for(mark, "Edit Login: s3cr3t portal");
    ui.send(b"-unsaved");
    ui.send(ESC);
    mark = ui.wait_for(mark, "Discard changes?");
    ui.send(ESC);
    mark = ui.wait_for(mark, "Changes discarded");
    let frame_end = ui.wait_for(mark, "\x1b[?2026l");
    assert!(!ui.since(frame_end).contains("-unsaved"));

    // Explicit edit + save persists to vault.enc.
    ui.send(CTRL_E);
    mark = ui.wait_for(mark, "Edit Login: s3cr3t portal");
    ui.send(b" v2");
    ui.send(CTRL_S);
    mark = ui.wait_for(mark, "Saved");
    mark = ui.wait_for(mark, "s3cr3t portal v2");

    // Selective reveal on focused password (Enter), then hide (Enter).
    ui.send(ENTER);
    mark = ui.wait_for(mark, "s3cr3t-pass-v1");
    ui.send(ENTER);
    mark = ui.wait_for(mark, "[Enter: show]");

    // Two-step delete on the second record (Note).
    ui.send(END);
    ui.send(CTRL_E);
    mark = ui.wait_for(mark, "Edit Note: s3cr3t scratch note");
    ui.send(CTRL_D);
    mark = ui.wait_for(mark, "Confirm Delete?");
    ui.send(CTRL_D);
    mark = ui.wait_for(mark, "Deleted");

    // ACC-STATE-01: Ctrl+L returns to Lock screen and emits zero record titles/secrets afterward.
    ui.send(CTRL_L);
    let locked = ui.wait_for(mark, "Unlock the vault");
    let after_lock = ui.wait_for(locked, "\x1b[?2026l");
    assert!(!ui.since(after_lock).contains(MARKER));
    assert!(!ui.since(after_lock).contains("portal"));

    ui.send(CTRL_Q);
    let (status, drawn, stderr) = ui.finish();
    assert_eq!(status.code(), Some(0), "stderr: {stderr}");
    assert!(drawn.ends_with(LEAVE_ALT_SCREEN));
    assert!(!dirs.socket().exists());

    // ACC-LOG-01: Zero secret leakage in UI stderr.
    for secret in [
        MARKER,
        "correct horse",
        "s3cr3t-pass-v1",
        "s3cr3t-alice",
        "scratch note",
    ] {
        assert!(!stderr.contains(secret), "stderr leaked {secret:?}");
    }

    // Relaunch a fresh UI session and confirm edits + deletion persisted on disk.
    let mut ui2 = PtyUi::spawn(&args, 100, 32);
    let m2 = ui2.wait_for(0, "Unlock the vault");
    assert!(!ui2.since(0).contains(MARKER));
    ui2.send(PASSPHRASE.as_bytes());
    ui2.send(ENTER);
    let m2 = ui2.wait_for(m2, "s3cr3t portal v2");
    assert!(!ui2.since(m2).contains("scratch note"));
    ui2.send(CTRL_Q);
    let (status2, _, stderr2) = ui2.finish();
    assert_eq!(status2.code(), Some(0), "{stderr2}");
}

#[test]
fn acc_disc_01_sigkill_ui_mid_edit_locks_daemon_and_preserves_vault() {
    let Some(dirs) =
        E2eDirs::new("acc_disc_01_sigkill_ui_mid_edit_locks_daemon_and_preserves_vault")
    else {
        return;
    };
    dirs.seed();
    let mut ui = PtyUi::spawn(&dirs.ui_args(), 100, 32);
    let mark = ui.wait_for(0, "Unlock the vault");
    ui.send(PASSPHRASE.as_bytes());
    ui.send(ENTER);
    let mark = ui.wait_for(mark, "Auto-lock in");
    ui.send(CTRL_E);
    let mark = ui.wait_for(mark, "Edit Login: s3cr3t bank");
    ui.send(b"unsaved-mid-edit");
    ui.wait_for(mark, "unsaved-mid-edit");

    let daemons = children_of(ui.pid());
    assert_eq!(daemons.len(), 1, "expected 1 child pvaultd: {daemons:?}");
    let daemon_pid = daemons[0];

    // ACC-DISC-01: SIGKILL on UI immediately ends daemon and unlinks socket.
    ui.signal(libc::SIGKILL);
    eventually("pvaultd to terminate after UI SIGKILL", || {
        !is_running(daemon_pid)
    });
    eventually("pvault.sock to unlink after UI SIGKILL", || {
        !dirs.socket().exists()
    });

    // Vault remains cleanly unlockable without uncommitted draft or orphan temp files.
    let mut ui2 = PtyUi::spawn(&dirs.ui_args(), 100, 32);
    let m2 = ui2.wait_for(0, "Unlock the vault");
    ui2.send(PASSPHRASE.as_bytes());
    ui2.send(ENTER);
    let m2 = ui2.wait_for(m2, "s3cr3t bank");
    assert!(!ui2.since(m2).contains("unsaved-mid-edit"));
    ui2.send(CTRL_Q);
    let (status, _, stderr) = ui2.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
}

#[test]
fn acc_port_01_isolated_portable_bundle_runs_without_sudo_or_host_footprint() {
    let Some(dirs) =
        E2eDirs::new("acc_port_01_isolated_portable_bundle_runs_without_sudo_or_host_footprint")
    else {
        return;
    };
    let Some(bundle) = TempDir::ram_backed() else {
        return;
    };

    // Copy both binaries into an isolated directory mimicking removable media.
    let bundle_ui = bundle.join("pvault-ui");
    let bundle_daemon = bundle.join("pvaultd");
    fs::copy(ui_binary(), &bundle_ui).unwrap();
    fs::copy(daemon_binary(), &bundle_daemon).unwrap();
    fs::set_permissions(&bundle_ui, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&bundle_daemon, fs::Permissions::from_mode(0o700)).unwrap();

    // Verify dynamic shared libraries contain no GUI, X11, Wayland, TLS, HTTP, or Python deps.
    for bin in [&bundle_ui, &bundle_daemon] {
        let ldd = Command::new("ldd").arg(bin).output().unwrap();
        assert!(ldd.status.success(), "ldd failed for {}", bin.display());
        let libs = String::from_utf8_lossy(&ldd.stdout);
        for forbidden in [
            "libX11",
            "libwayland",
            "libgtk",
            "libQt",
            "libssl",
            "libcrypto",
            "libcurl",
            "libpython",
        ] {
            assert!(
                !libs.contains(forbidden),
                "{} unexpectedly links {forbidden}:\n{libs}",
                bin.display()
            );
        }
    }

    // Run without --pvaultd so portable sibling discovery is exercised under clean env.
    let args: Vec<OsString> = vec![
        "--vault-dir".into(),
        dirs.vault.path().into(),
        "--runtime-dir-base".into(),
        dirs.base.path().into(),
    ];
    let xdg_config = dirs.home.join("xdg-config");
    let xdg_data = dirs.home.join("xdg-data");
    fs::create_dir_all(&xdg_config).unwrap();
    fs::create_dir_all(&xdg_data).unwrap();
    let env_overrides = [
        ("HOME", dirs.home.path().as_os_str()),
        ("XDG_CONFIG_HOME", xdg_config.as_os_str()),
        ("XDG_DATA_HOME", xdg_data.as_os_str()),
        ("PATH", std::ffi::OsStr::new("/usr/bin:/bin")),
        ("TERM", std::ffi::OsStr::new("xterm-256color")),
    ];

    dirs.seed();
    let mut ui = PtyUi::spawn_cmd(&bundle_ui, &args, &env_overrides, true, 100, 32);
    let mark = ui.wait_for(0, "Unlock the vault");
    ui.send(PASSPHRASE.as_bytes());
    ui.send(ENTER);
    let mark = ui.wait_for(mark, "Auto-lock in");
    ui.send(CTRL_L);
    ui.wait_for(mark, "Unlock the vault");
    ui.send(CTRL_Q);
    let (status, _, stderr) = ui.finish();
    assert_eq!(status.code(), Some(0), "stderr: {stderr}");

    // Zero configuration or cache files written to HOME or XDG directories (`PORT-CLEAN-001`).
    assert_eq!(fs::read_dir(&xdg_config).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&xdg_data).unwrap().count(), 0);
    assert_eq!(
        fs::read_dir(dirs.home.path()).unwrap().count(),
        2,
        "unexpected files created in isolated HOME"
    );
}
