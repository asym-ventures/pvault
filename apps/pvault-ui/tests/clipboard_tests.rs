//! Clipboard integration (`FR-CLIP-001`, `FR-CLIP-002`, `ACC-CLIP-01`, Threat Model Scenario 10):
//! - `Ctrl+Y` copies the focused field via `CopyField` without unmasking or drawing it.
//! - 15 s lifetime on `CLOCK_BOOTTIME`: purges if clipboard still matches, leaves alone if replaced,
//!   releases without overwriting if unreadable.
//! - Immediate purge on lock, watchdog lock, disconnect and drop; fails closed if clock unreadable.
//! - Tool selection (`wl-copy`/`wl-paste` vs local `xclip`), remote X11 rejection, relative `PATH`
//!   rejection, real `SystemClipboard` flow via tool shims, and `PR_SET_PDEATHSIG` cleanup.

mod common;

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use common::{
    eventually, is_running, ram_backed_or_skip, FakeClipboard, FakeClock, FakeState, Harness,
    MARKER,
};
use pvault_ui::app::CLIPBOARD_LIFETIME;
use pvault_ui::render::MASK;
use pvault_ui::{Clipboard, ClipboardFailure, Key, Notice, SystemClipboard, Tools, UiError};
use vault_ipc::ErrorKind;

const CHILD_DIR_ENV: &str = "PVAULT_CLIP_CHILD_DIR";

fn unlocked(clipboard: FakeClipboard, clock: &FakeClock) -> Harness {
    let mut h = Harness::with_clipboard_and_clock(FakeState::locked(), clipboard, clock);
    h.unlock();
    h.requests();
    h
}

#[test]
fn child_entry() {
    let Some(dir) = env::var_os(CHILD_DIR_ENV) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let mut clip =
        SystemClipboard::detect(Some(OsStr::new("wayland-0")), None, Some(dir.as_os_str()));
    clip.copy("s3cr3t-pdeathsig").unwrap();
    // Wait until the parent kills us with SIGKILL
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
fn ctrl_y_copies_without_unmasking_and_purges_at_15s_if_unchanged() {
    let clip = FakeClipboard::new();
    let clock = FakeClock::new(Duration::from_secs(100));
    let mut h = unlocked(clip.clone(), &clock);

    h.press(Key::Ctrl('y'));
    assert_eq!(
        h.requests(),
        ["CopyField { id: 1, field: Password }", "IdleRemaining"]
    );
    assert_eq!(clip.current().as_deref(), Some("s3cr3t-pässwörd ✓"));
    assert!(clip.is_serving());
    assert_eq!(h.view().revealed(), None);
    assert_eq!(h.view().notice(), Some(Notice::Copied));
    assert_eq!(h.app.clipboard_countdown(), Some(15));
    assert_eq!(h.app.until_deadline(), Some(CLIPBOARD_LIFETIME));

    let frame = h.render();
    assert!(!frame.contains("s3cr3t-pässwörd ✓"));
    assert!(frame.contains(MASK));
    assert!(frame.contains("Copied on clipboard!"));
    assert!(frame.contains("Clipboard clears in 15 s"));

    // At t = 14 s, clipboard still holds the copied value
    clock.advance(Duration::from_secs(14));
    h.app.expire();
    assert_eq!(h.app.clipboard_countdown(), Some(1));
    assert_eq!(clip.current().as_deref(), Some("s3cr3t-pässwörd ✓"));

    // At t = 15 s, ownership is verified and clipboard is replaced with empty content
    clock.advance(Duration::from_secs(1));
    h.app.expire();
    assert_eq!(h.app.clipboard_countdown(), None);
    assert_eq!(clip.current().as_deref(), Some(""));
    assert!(!clip.is_serving());
    assert_eq!(h.view().notice(), Some(Notice::ClipboardCleared));
    assert_eq!(clip.ops(), ["copy", "holds", "clear", "release"]);
}

#[test]
fn external_clipboard_replacement_is_left_alone() {
    let clip = FakeClipboard::new();
    let clock = FakeClock::new(Duration::from_secs(10));
    let mut h = unlocked(clip.clone(), &clock);

    h.press(Key::Ctrl('y'));
    clip.ops();

    // Another application overwrites the clipboard at t = 5 s
    clock.advance(Duration::from_secs(5));
    clip.replace("copied from browser");
    clock.advance(Duration::from_secs(10));
    h.app.expire();

    assert_eq!(clip.current().as_deref(), Some("copied from browser"));
    assert_eq!(clip.ops(), ["holds", "release"]);
    assert_eq!(h.view().notice(), Some(Notice::ClipboardLeftAlone));
}

#[test]
fn unreadable_clipboard_stops_serving_without_clearing() {
    let clip = FakeClipboard::new();
    let clock = FakeClock::new(Duration::from_secs(10));
    let mut h = unlocked(clip.clone(), &clock);

    h.press(Key::Ctrl('y'));
    clip.ops();
    clip.0.lock().unwrap().holds_err = Some(ClipboardFailure::ToolTimeout);

    clock.advance(CLIPBOARD_LIFETIME);
    h.app.expire();
    assert_eq!(clip.ops(), ["holds", "release"]);
    assert_eq!(h.view().notice(), Some(Notice::ClipboardUnchecked));
}

#[test]
fn copy_failures_and_unreadable_clock_do_not_end_session() {
    // Missing display / tool failure
    let clip = FakeClipboard::new();
    clip.0.lock().unwrap().copy_err = Some(ClipboardFailure::NoTool);
    let clock = FakeClock::new(Duration::from_secs(10));
    let mut h = unlocked(clip.clone(), &clock);
    h.press(Key::Ctrl('y'));
    assert_eq!(
        h.view().notice(),
        Some(Notice::CopyFailed(ClipboardFailure::NoTool))
    );
    assert!(h
        .render()
        .contains("Copy failed! (install wl-clipboard or xclip to copy)"));

    // Daemon NotFound refusal on CopyField
    h.daemon.state().records.clear();
    h.press(Key::Ctrl('y'));
    assert_eq!(
        h.view().notice(),
        Some(Notice::CopyRefused(ErrorKind::NotFound))
    );

    // Unreadable clock must refuse copy before placing anything on clipboard
    let clip = FakeClipboard::new();
    let bad_clock = FakeClock::unreadable();
    let mut h = unlocked(clip.clone(), &bad_clock);
    h.press(Key::Ctrl('y'));
    assert_eq!(
        h.view().notice(),
        Some(Notice::CopyFailed(ClipboardFailure::NoClock))
    );
    assert!(clip.ops().is_empty());
    assert_eq!(clip.current(), None);
}

#[test]
fn lock_watchdog_disconnect_and_drop_purge_immediately() {
    // Manual lock
    let clip = FakeClipboard::new();
    let clock = FakeClock::new(Duration::from_secs(10));
    let mut h = unlocked(clip.clone(), &clock);
    h.press(Key::Ctrl('y'));
    assert_eq!(clip.current().as_deref(), Some("s3cr3t-pässwörd ✓"));
    h.press(Key::Ctrl('l'));
    assert_eq!(clip.current().as_deref(), Some(""));
    assert!(!clip.is_serving());
    assert!(!h.app.holds_vault_data());

    // Watchdog lock
    h.unlock();
    h.press(Key::Ctrl('y'));
    h.daemon.state().watchdog_fired = true;
    h.app.tick();
    assert_eq!(clip.current().as_deref(), Some(""));
    assert!(!h.app.holds_vault_data());

    // Daemon hang-up
    h.unlock();
    h.press(Key::Ctrl('y'));
    h.daemon.hang_up();
    h.app.hang_up();
    assert_eq!(clip.current().as_deref(), Some(""));
    assert!(!h.app.holds_vault_data());

    // App::drop
    let mut h = unlocked(clip.clone(), &clock);
    h.press(Key::Ctrl('y'));
    assert_eq!(clip.current().as_deref(), Some("s3cr3t-pässwörd ✓"));
    drop(h);
    assert_eq!(clip.current().as_deref(), Some(""));
}

#[test]
fn tool_detection_enforces_local_display_and_absolute_path() {
    let Some(dir) = ram_backed_or_skip("tool_detection_enforces_local_display_and_absolute_path")
    else {
        return;
    };
    let make_exec = |name: &str| {
        let path = dir.join(name);
        fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    };
    let wl_copy = make_exec("wl-copy");
    let wl_paste = make_exec("wl-paste");
    let xclip = make_exec("xclip");

    // No display
    assert_eq!(
        SystemClipboard::detect(None, None, Some(dir.path().as_os_str())).tools(),
        Err(ClipboardFailure::NoDisplay)
    );
    // Remote X11 display is rejected (SEC-OFFLINE-001)
    assert_eq!(
        SystemClipboard::detect(
            None,
            Some(OsStr::new("localhost:10.0")),
            Some(dir.path().as_os_str())
        )
        .tools(),
        Err(ClipboardFailure::NoDisplay)
    );
    // Local X11 displays work
    assert_eq!(
        SystemClipboard::detect(None, Some(OsStr::new(":0")), Some(dir.path().as_os_str())).tools(),
        Ok(&Tools::X11 {
            xclip: xclip.clone()
        })
    );
    assert_eq!(
        SystemClipboard::detect(
            None,
            Some(OsStr::new("unix:0")),
            Some(dir.path().as_os_str())
        )
        .tools(),
        Ok(&Tools::X11 { xclip })
    );
    // Wayland takes precedence when both wl-copy and wl-paste exist
    assert_eq!(
        SystemClipboard::detect(
            Some(OsStr::new("wayland-0")),
            Some(OsStr::new(":0")),
            Some(dir.path().as_os_str())
        )
        .tools(),
        Ok(&Tools::Wayland {
            copy: wl_copy,
            paste: wl_paste,
        })
    );
    // Relative PATH entry is never searched
    assert_eq!(
        SystemClipboard::detect(Some(OsStr::new("wayland-0")), None, Some(OsStr::new("."))).tools(),
        Err(ClipboardFailure::NoTool)
    );
}

#[test]
fn system_clipboard_shims_and_pdeathsig_cleanup() {
    let Some(dir) = ram_backed_or_skip("system_clipboard_shims_and_pdeathsig_cleanup") else {
        return;
    };
    let state_file = dir.join("clip.txt");
    let args_file = dir.join("args.txt");
    let helper_pid_file = dir.join("helper.pid");

    let wl_copy = dir.join("wl-copy");
    fs::write(
        &wl_copy,
        format!(
            "#!/bin/sh\n\
             echo \"$*\" >> {args}\n\
             if [ \"$1\" = \"--clear\" ]; then\n\
               rm -f {state}\n\
               exit 0\n\
             fi\n\
             cat > {state}\n\
             echo $$ > {pid}\n\
             exec sleep 60\n",
            args = args_file.display(),
            state = state_file.display(),
            pid = helper_pid_file.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&wl_copy, fs::Permissions::from_mode(0o700)).unwrap();

    let wl_paste = dir.join("wl-paste");
    fs::write(
        &wl_paste,
        format!(
            "#!/bin/sh\n\
             if [ ! -f {state} ]; then exit 1; fi\n\
             cat {state}\n",
            state = state_file.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&wl_paste, fs::Permissions::from_mode(0o700)).unwrap();

    // Probe whether /dev/shm permits executables
    match Command::new(&wl_paste).output() {
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!("SKIPPED system_clipboard_shims_and_pdeathsig_cleanup: /dev/shm is noexec");
            return;
        }
        Err(err) => panic!("failed running shim: {err}"),
        Ok(_) => {}
    }

    let mut clip = SystemClipboard::detect(
        Some(OsStr::new("wayland-0")),
        None,
        Some(dir.path().as_os_str()),
    );
    let secret = format!("{MARKER}-clipboard-val");
    clip.copy(&secret).unwrap();
    assert!(clip.holds(&secret).unwrap());
    assert!(!clip.holds("other").unwrap());

    // Secret must never appear on the helper's command line
    let args = fs::read_to_string(&args_file).unwrap();
    assert!(!args.contains(MARKER), "secret on argv: {args}");

    // Another app overwrites the clipboard
    fs::write(&state_file, "external-text-longer-than-secret").unwrap();
    assert!(!clip.holds(&secret).unwrap());

    // Restore and clear
    fs::write(&state_file, &secret).unwrap();
    assert!(clip.holds(&secret).unwrap());
    clip.clear().unwrap();
    assert!(!state_file.exists());
    clip.release();

    // Hanging wl-paste hits ToolTimeout
    fs::write(&wl_paste, "#!/bin/sh\nexec sleep 60\n").unwrap();
    fs::set_permissions(&wl_paste, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(
        clip.holds("x"),
        Err(UiError::Clipboard(ClipboardFailure::ToolTimeout))
    ));

    // Restore wl-paste and verify PR_SET_PDEATHSIG kills the helper when the UI child gets SIGKILL
    fs::write(
        &wl_paste,
        format!(
            "#!/bin/sh\n\
             if [ ! -f {state} ]; then exit 1; fi\n\
             cat {state}\n",
            state = state_file.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&wl_paste, fs::Permissions::from_mode(0o700)).unwrap();
    let _ = fs::remove_file(&helper_pid_file);

    let mut child = Command::new(env::current_exe().unwrap())
        .args(["child_entry", "--exact", "--nocapture"])
        .env(CHILD_DIR_ENV, dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    eventually("clipboard helper pid file", || helper_pid_file.exists());
    let helper_pid: u32 = fs::read_to_string(&helper_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(is_running(helper_pid));
    let _ = child.kill();
    let _ = child.wait();
    eventually("clipboard helper to die with parent", || {
        !is_running(helper_pid)
    });
}
