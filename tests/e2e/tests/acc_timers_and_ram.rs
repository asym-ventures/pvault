//! End-to-end V1.0 acceptance tests for time-bound lock/clipboard lifecycles and RAM
//! pre-flight guardrails (`ACC-LOCK-01`, `ACC-CLIP-01`, `ACC-RAM-01`).

mod common;

use std::ffi::OsStr;
use std::fs;
use std::time::{Duration, Instant};

use common::{
    eventually, install_wl_shims, E2eDirs, LiveDaemon, PtyUi, SharedClock, SharedMemInfo, CTRL_L,
    CTRL_Q, CTRL_Y, ENTER, MARKER, PASSPHRASE,
};
use pvault_ui::app::{App, CLIPBOARD_LIFETIME};
use pvault_ui::render::MASK;
use pvault_ui::{Frame, Key, Notice, Screen, SystemClipboard};
use vault_core::IDLE_LIMIT;
use vault_ipc::ErrorKind;

fn type_and_unlock(app: &mut App, passphrase: &str) {
    for ch in passphrase.chars() {
        app.key(Key::Char(ch));
    }
    app.key(Key::Enter);
    app.complete(None);
    assert!(
        matches!(app.screen(), Screen::Unlocked(_)),
        "expected unlocked screen, got {:?}",
        app.screen()
    );
}

#[test]
fn acc_clip_01_pty_copy_with_shims_and_immediate_purge_on_lock() {
    let Some(dirs) = E2eDirs::new("acc_clip_01_pty_copy_with_shims_and_immediate_purge_on_lock")
    else {
        return;
    };
    let Some(shims) = install_wl_shims(dirs.bin.path()) else {
        return;
    };
    dirs.seed();

    let path_env = format!("{}:/usr/bin:/bin", dirs.bin.path().display());
    let env_overrides = [
        ("PATH", OsStr::new(&path_env)),
        ("WAYLAND_DISPLAY", OsStr::new("wayland-0")),
        ("HOME", dirs.home.path().as_os_str()),
    ];
    let mut args = dirs.ui_args();
    let _ = &mut args;
    let mut ui = PtyUi::spawn_cmd(common::ui_binary(), &args, &env_overrides, false, 100, 32);

    let mark = ui.wait_for(0, "Unlock the vault");
    ui.send(PASSPHRASE.as_bytes());
    ui.send(ENTER);
    let mark = ui.wait_for(mark, "Auto-lock in");

    // Ctrl+Y copies password without unmasking it on screen.
    ui.send(CTRL_Y);
    let mark = ui.wait_for(mark, "Copied on clipboard!");
    assert!(!ui.since(0).contains("s3cr3t-pässwörd ✓"));
    assert!(ui.since(0).contains(MASK));

    eventually("wl-copy shim state file", || shims.state_file.exists());
    assert_eq!(
        fs::read_to_string(&shims.state_file).unwrap(),
        "s3cr3t-pässwörd ✓"
    );
    let argv = fs::read_to_string(&shims.args_file).unwrap();
    assert!(!argv.contains(MARKER), "secret appeared on argv: {argv}");

    // Manual lock immediately purges clipboard.
    ui.send(CTRL_L);
    ui.wait_for(mark, "Unlock the vault");
    eventually("clipboard cleared on lock", || !shims.state_file.exists());

    ui.send(CTRL_Q);
    let (status, _, stderr) = ui.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
}

#[test]
fn acc_clip_01_14s_retained_15s_purged_and_external_preserved_with_real_daemon() {
    let Some(dirs) =
        E2eDirs::new("acc_clip_01_14s_retained_15s_purged_and_external_preserved_with_real_daemon")
    else {
        return;
    };
    let Some(shims) = install_wl_shims(dirs.bin.path()) else {
        return;
    };
    dirs.seed();

    let clock = SharedClock::new(Duration::from_secs(100));
    let mem = SharedMemInfo::new(Some(8 * 1024 * 1024));
    let daemon = LiveDaemon::start(dirs.vault.path(), dirs.base.path(), clock.clone(), mem);
    let clip = SystemClipboard::detect(
        Some(OsStr::new("wayland-0")),
        None,
        Some(dirs.bin.path().as_os_str()),
    );
    let mut app = App::new(Box::new(daemon.connector()), Some(dirs.vault.path().into()))
        .with_clock(clock.app_clock())
        .with_clipboard(Box::new(clip));
    app.start();
    type_and_unlock(&mut app, PASSPHRASE);

    // Copy secret: at t = 14 s it is still in the clipboard; at t = 15 s it is cleared.
    app.key(Key::Ctrl('y'));
    assert_eq!(
        fs::read_to_string(&shims.state_file).unwrap(),
        "s3cr3t-pässwörd ✓"
    );
    clock.advance(Duration::from_secs(14));
    app.expire();
    assert_eq!(app.clipboard_countdown(), Some(1));
    assert_eq!(
        fs::read_to_string(&shims.state_file).unwrap(),
        "s3cr3t-pässwörd ✓"
    );

    clock.advance(CLIPBOARD_LIFETIME - Duration::from_secs(14));
    app.expire();
    assert_eq!(app.clipboard_countdown(), None);
    assert!(
        !shims.state_file.exists(),
        "clipboard was not purged at 15 s"
    );

    // External replacement before 15 s is preserved at 15 s (`FR-CLIP-002`).
    app.key(Key::Ctrl('y'));
    assert_eq!(
        fs::read_to_string(&shims.state_file).unwrap(),
        "s3cr3t-pässwörd ✓"
    );
    clock.advance(Duration::from_secs(5));
    fs::write(&shims.state_file, "external user paste").unwrap();
    clock.advance(Duration::from_secs(10));
    app.expire();
    assert_eq!(
        fs::read_to_string(&shims.state_file).unwrap(),
        "external user paste"
    );
    let Screen::Unlocked(view) = app.screen() else {
        panic!("expected unlocked screen");
    };
    assert_eq!(view.notice(), Some(Notice::ClipboardLeftAlone));

    drop(app);
    daemon.stop();
}

#[test]
fn acc_lock_01_300s_inactivity_locks_and_wipes_across_real_ui_and_daemon() {
    let Some(dirs) =
        E2eDirs::new("acc_lock_01_300s_inactivity_locks_and_wipes_across_real_ui_and_daemon")
    else {
        return;
    };
    dirs.seed();

    let clock = SharedClock::new(Duration::from_secs(1_000));
    let mem = SharedMemInfo::new(Some(8 * 1024 * 1024));
    let daemon = LiveDaemon::start(dirs.vault.path(), dirs.base.path(), clock.clone(), mem);
    let mut app = App::new(Box::new(daemon.connector()), Some(dirs.vault.path().into()))
        .with_clock(clock.app_clock());
    app.start();
    type_and_unlock(&mut app, PASSPHRASE);
    app.key(Key::Enter);

    // At t = 299 s the vault is still unlocked with 1 s remaining.
    clock.advance(IDLE_LIMIT - Duration::from_secs(1));
    app.tick();
    assert!(app.holds_vault_data());
    if let Screen::Unlocked(view) = app.screen() {
        assert_eq!(view.countdown(), Some(1));
    } else {
        panic!("locked early at 299 s");
    }

    // At t = 300 s the daemon's watchdog locks and wipes; UI tick follows immediately.
    clock.advance(Duration::from_secs(1));
    // Give the daemon thread's 10 ms poll loop a moment to notice the 300 s deadline.
    std::thread::sleep(Duration::from_millis(30));
    app.tick();
    assert!(!app.holds_vault_data(), "UI still holds data after 300 s");
    let Screen::Locked(lock) = app.screen() else {
        panic!("UI did not return to Locked at 300 s: {:?}", app.screen());
    };
    assert_eq!(lock.notice(), Some(Notice::IdleLocked));
    let mut frame = Frame::new(100, 32);
    pvault_ui::render(&app, &mut frame);
    assert!(frame.contains("Locked after 5 minutes without activity"));
    assert!(!frame.contains(MARKER));
    assert!(daemon
        .log
        .text()
        .contains("locked: 300 s without user activity"));

    drop(app);
    daemon.stop();
}

#[test]
fn acc_ram_01_constrained_ram_blocks_derivation_across_daemon_and_ui() {
    let Some(dirs) =
        E2eDirs::new("acc_ram_01_constrained_ram_blocks_derivation_across_daemon_and_ui")
    else {
        return;
    };
    dirs.seed();

    let clock = SharedClock::new(Duration::from_secs(10));
    // Constrained host: 1024 KiB available (far below KDF + 768 MiB headroom).
    let mem = SharedMemInfo::new(Some(1024));
    let daemon = LiveDaemon::start(
        dirs.vault.path(),
        dirs.base.path(),
        clock.clone(),
        mem.clone(),
    );
    let mut app = App::new(Box::new(daemon.connector()), Some(dirs.vault.path().into()))
        .with_clock(clock.app_clock());
    app.start();

    let mut frame = Frame::new(100, 32);
    pvault_ui::render(&app, &mut frame);
    assert!(frame.contains(&ErrorKind::InsufficientMemory.to_string()));
    assert!(frame.contains("[Unlock unavailable]"));

    // Submitting passphrase does NOT trigger derivation while constrained.
    for ch in PASSPHRASE.chars() {
        app.key(Key::Char(ch));
    }
    app.key(Key::Enter);
    assert!(!app.is_pending(), "derivation started despite low RAM");
    assert!(!app.holds_vault_data());

    // Host memory frees up -> first Enter refreshes status & re-enables unlock; passphrase
    // remains in the input field, so the next Enter unlocks cleanly.
    mem.set_available_kib(Some(8 * 1024 * 1024));
    app.key(Key::Enter);
    let Screen::Locked(lock) = app.screen() else {
        panic!("expected lock screen");
    };
    assert!(lock.can_execute());
    app.key(Key::Enter);
    app.complete(None);
    assert!(matches!(app.screen(), Screen::Unlocked(_)));

    drop(app);
    daemon.stop();
}

#[test]
#[ignore = "real-time 15 s PTY clipboard expiry check (run with --ignored)"]
fn acc_clip_01_realtime_15s_pty_purge() {
    let Some(dirs) = E2eDirs::new("acc_clip_01_realtime_15s_pty_purge") else {
        return;
    };
    let Some(shims) = install_wl_shims(dirs.bin.path()) else {
        return;
    };
    dirs.seed();

    let path_env = format!("{}:/usr/bin:/bin", dirs.bin.path().display());
    let env_overrides = [
        ("PATH", OsStr::new(&path_env)),
        ("WAYLAND_DISPLAY", OsStr::new("wayland-0")),
        ("HOME", dirs.home.path().as_os_str()),
    ];
    let mut ui = PtyUi::spawn_cmd(
        common::ui_binary(),
        &dirs.ui_args(),
        &env_overrides,
        false,
        100,
        32,
    );
    let mark = ui.wait_for(0, "Unlock the vault");
    ui.send(PASSPHRASE.as_bytes());
    ui.send(ENTER);
    let mark = ui.wait_for(mark, "Auto-lock in");
    ui.send(CTRL_Y);
    ui.wait_for(mark, "Copied on clipboard!");
    let copied_at = Instant::now();
    eventually("clipboard state file", || shims.state_file.exists());

    std::thread::sleep(Duration::from_secs(14).saturating_sub(copied_at.elapsed()));
    assert_eq!(
        fs::read_to_string(&shims.state_file).unwrap(),
        "s3cr3t-pässwörd ✓",
        "clipboard purged early before t=14 s"
    );

    eventually("clipboard cleared after 15 s", || {
        !shims.state_file.exists()
    });
    assert!(copied_at.elapsed() >= Duration::from_secs(15));
    ui.send(CTRL_Q);
    let (status, _, stderr) = ui.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
}

#[test]
#[ignore = "real-time 300 s PTY inactivity auto-lock check (run with --ignored)"]
fn acc_lock_01_realtime_300s_pty_lock() {
    let Some(dirs) = E2eDirs::new("acc_lock_01_realtime_300s_pty_lock") else {
        return;
    };
    dirs.seed();
    let mut ui = PtyUi::spawn(&dirs.ui_args(), 100, 32);
    let mark = ui.wait_for(0, "Unlock the vault");
    ui.send(PASSPHRASE.as_bytes());
    ui.send(ENTER);
    let mark = ui.wait_for(mark, "Auto-lock in");

    std::thread::sleep(Duration::from_secs(301));
    ui.wait_for(mark, "Locked after 5 minutes without activity");
    ui.send(CTRL_Q);
    let (status, _, stderr) = ui.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
}
