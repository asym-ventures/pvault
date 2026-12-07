//! End-to-end V1.0 acceptance tests for tampering, malformed vaults, interrupted-save
//! recovery, zero plaintext temp files, and log secrecy (`ACC-TAMPER-01`, `ACC-MALFORM-01`,
//! `ACC-RECOV-01`, `ACC-TEMP-01`, `ACC-LOG-01`).

mod common;

use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};

use common::{
    daemon_binary, eventually, install_wl_shims, require_strace, ui_binary, E2eDirs, PtyUi,
    TempDir, CTRL_D, CTRL_E, CTRL_L, CTRL_N, CTRL_Q, CTRL_S, CTRL_Y, ENTER, MARKER, PASSPHRASE,
};
use vault_crypto::{KdfParams, SecretBytes};
use vault_storage::fault::{self, FaultPoint};
use vault_storage::{VaultStorage, BACKUP_FILE, BACKUP_TEMP_FILE, TEMP_FILE, VAULT_FILE};

const CRASH_CHILD_ENV: &str = "PVAULT_E2E_CRASH_POINT";
const CRASH_DIR_ENV: &str = "PVAULT_E2E_CRASH_DIR";

/// Child entrypoint used by `acc_recov_01_interrupted_save_recovery_with_real_binaries` to
/// execute a real `vault-core` + `vault-storage` save parked at a `FaultPoint` and killed with
/// `SIGKILL` mid-write (`kill -9`).
#[test]
fn crash_child_entry() {
    let Ok(point_name) = std::env::var(CRASH_CHILD_ENV) else {
        return;
    };
    let dir = std::env::var_os(CRASH_DIR_ENV).expect("crash dir env");
    let point = match point_name.as_str() {
        "BeforeSwap" => FaultPoint::BeforeSwap,
        "BeforeBackupReplace" => FaultPoint::BeforeBackupReplace,
        other => panic!("unexpected fault point {other}"),
    };

    let storage = VaultStorage::open(&dir).expect("open vault storage in crash child");
    let kdf = KdfParams::new(KdfParams::MIN_MEMORY_KIB, 1, 1).unwrap();
    let clock = common::SharedClock::new(std::time::Duration::from_secs(10));
    let mem = common::SharedMemInfo::new(Some(8 * 1024 * 1024));
    let mut session = vault_core::Session::new(storage, clock, mem, kdf);
    session
        .unlock(&SecretBytes::from_slice(PASSPHRASE.as_bytes()), None)
        .expect("unlock in crash child");

    fault::set_hook(move |at| {
        if at == point {
            println!("PARKED:{at:?}");
            let _ = std::io::Write::flush(&mut std::io::stdout());
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
        Ok(())
    });

    let _ = session.create_record(common::sample_contents().swap_remove(0));
}

#[test]
fn acc_tamper_01_bit_flip_in_header_ciphertext_and_tag_rejected_on_pty() {
    let Some(dirs) =
        E2eDirs::new("acc_tamper_01_bit_flip_in_header_ciphertext_and_tag_rejected_on_pty")
    else {
        return;
    };
    dirs.seed();
    let vault_path = dirs.vault.join(VAULT_FILE);
    let original = fs::read(&vault_path).unwrap();
    assert!(original.len() > 73 + 16);

    // Flip 1 bit in: ADR-0004 header (revision), ciphertext body, and Poly1305 tag.
    for (label, offset) in [
        ("header", 37usize),
        ("ciphertext", 73usize),
        ("tag", original.len() - 1),
    ] {
        let mut tampered = original.clone();
        tampered[offset] ^= 0x01;
        fs::write(&vault_path, &tampered).unwrap();

        let mut ui = PtyUi::spawn(&dirs.ui_args(), 100, 32);
        let mark = ui.wait_for(0, "Unlock the vault");
        ui.send(PASSPHRASE.as_bytes());
        ui.send(ENTER);
        let mark = ui.wait_for(mark, "Could not unlock");
        assert!(
            !ui.since(0).contains(MARKER),
            "{label}: leaked vault content"
        );
        assert!(!ui.since(mark).contains("Auto-lock in"));
        ui.send(CTRL_Q);
        let (status, _, stderr) = ui.finish();
        assert_eq!(status.code(), Some(0), "{label} stderr: {stderr}");
        assert!(!stderr.contains("panicked"), "{label} panicked: {stderr}");
    }

    // Restoring original vault unlocks cleanly.
    fs::write(&vault_path, &original).unwrap();
    let mut ui = PtyUi::spawn(&dirs.ui_args(), 100, 32);
    let mark = ui.wait_for(0, "Unlock the vault");
    ui.send(PASSPHRASE.as_bytes());
    ui.send(ENTER);
    ui.wait_for(mark, "s3cr3t bank");
    ui.send(CTRL_Q);
    let (status, _, stderr) = ui.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
}

#[test]
fn acc_malform_01_empty_truncated_and_noise_vaults_rejected_without_panic() {
    let Some(dirs) =
        E2eDirs::new("acc_malform_01_empty_truncated_and_noise_vaults_rejected_without_panic")
    else {
        return;
    };
    dirs.seed();
    let vault_path = dirs.vault.join(VAULT_FILE);
    let original = fs::read(&vault_path).unwrap();
    let noise: Vec<u8> = (0u32..256)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();

    let cases: [(&str, Vec<u8>); 4] = [
        ("empty", Vec::new()),
        ("truncated-10", original[..10].to_vec()),
        ("header-only", original[..73].to_vec()),
        ("random-noise", noise),
    ];

    for (label, bytes) in cases {
        fs::write(&vault_path, &bytes).unwrap();
        let mut ui = PtyUi::spawn(&dirs.ui_args(), 100, 32);
        let mark = ui.wait_for(0, "Unlock the vault");
        ui.send(PASSPHRASE.as_bytes());
        ui.send(ENTER);
        let mark = ui.wait_for(mark, "Could not unlock");
        assert!(!ui.since(mark).contains("Auto-lock in"), "{label}");
        ui.send(CTRL_Q);
        let (status, _, stderr) = ui.finish();
        assert_eq!(status.code(), Some(0), "{label} stderr: {stderr}");
        assert!(!stderr.contains("panicked"), "{label} panicked: {stderr}");
        assert!(!stderr.contains(MARKER), "{label} leaked secret");
    }
}

#[test]
fn acc_recov_01_interrupted_save_recovery_with_real_binaries() {
    for point_name in ["BeforeBackupReplace", "BeforeSwap"] {
        let Some(dirs) = E2eDirs::new("acc_recov_01_interrupted_save_recovery_with_real_binaries")
        else {
            return;
        };
        dirs.seed();

        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["crash_child_entry", "--exact", "--nocapture"])
            .env(CRASH_CHILD_ENV, point_name)
            .env(CRASH_DIR_ENV, dirs.vault.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn crash child");

        let mut stdout = child.stdout.take().unwrap();
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while stdout.read(&mut byte).unwrap_or(0) == 1 {
            line.push(byte[0]);
            if byte[0] == b'\n' {
                if String::from_utf8_lossy(&line).contains("PARKED:") {
                    break;
                }
                line.clear();
            }
        }
        assert!(
            String::from_utf8_lossy(&line).contains(point_name),
            "crash child did not park at {point_name}"
        );
        let _ = child.kill();
        let wait_status = child.wait().unwrap();
        assert_eq!(wait_status.signal(), Some(libc::SIGKILL));

        // Leftover temp artifact exists prior to relaunch.
        let expected_orphan = match point_name {
            "BeforeBackupReplace" => BACKUP_TEMP_FILE,
            "BeforeSwap" => TEMP_FILE,
            _ => unreachable!(),
        };
        assert!(
            dirs.vault.join(expected_orphan).exists(),
            "expected orphan {expected_orphan} after kill at {point_name}"
        );

        // Relaunch real pvault-ui + pvaultd on PTY: loads prior 5 records cleanly & discards orphans.
        let mut ui = PtyUi::spawn(&dirs.ui_args(), 100, 32);
        let mark = ui.wait_for(0, "Unlock the vault");
        ui.send(PASSPHRASE.as_bytes());
        ui.send(ENTER);
        let mark = ui.wait_for(mark, "s3cr3t bank");
        assert!(!dirs.vault.join(TEMP_FILE).exists());
        assert!(!dirs.vault.join(BACKUP_TEMP_FILE).exists());

        // Subsequent edit & save works cleanly.
        ui.send(CTRL_E);
        let mark = ui.wait_for(mark, "Edit Login: s3cr3t bank");
        ui.send(b" recovered");
        ui.send(CTRL_S);
        ui.wait_for(mark, "Saved");
        ui.send(CTRL_Q);
        let (status, _, stderr) = ui.finish();
        assert_eq!(status.code(), Some(0), "{stderr}");
    }

    // Also verify planted partial .vault.tmp and dangling .vault.bak.tmp symlink never block unlock.
    let Some(dirs) = E2eDirs::new("acc_recov_01_planted_orphans") else {
        return;
    };
    dirs.seed();
    fs::write(dirs.vault.join(TEMP_FILE), b"partial-garbage").unwrap();
    symlink(
        dirs.vault.join("nonexistent"),
        dirs.vault.join(BACKUP_TEMP_FILE),
    )
    .unwrap();

    let mut ui = PtyUi::spawn(&dirs.ui_args(), 100, 32);
    let mark = ui.wait_for(0, "Unlock the vault");
    ui.send(PASSPHRASE.as_bytes());
    ui.send(ENTER);
    ui.wait_for(mark, "s3cr3t bank");
    assert!(!dirs.vault.join(TEMP_FILE).exists());
    assert!(!dirs.vault.join(BACKUP_TEMP_FILE).exists());
    ui.send(CTRL_Q);
    let (status, _, stderr) = ui.finish();
    assert_eq!(status.code(), Some(0), "{stderr}");
}

#[test]
fn acc_temp_01_and_acc_log_01_strace_file_and_disk_audit() {
    let Some(dirs) = E2eDirs::new("acc_temp_01_and_acc_log_01_strace_file_and_disk_audit") else {
        return;
    };
    if !require_strace("acc_temp_01_and_acc_log_01_strace_file_and_disk_audit") {
        return;
    }
    let Some(shims) = install_wl_shims(dirs.bin.path()) else {
        return;
    };
    let Some(trace_dir) = TempDir::ram_backed() else {
        return;
    };
    let trace_file = trace_dir.join("files.trace");
    let daemon_stderr_log = trace_dir.join("pvaultd.stderr");

    // Thin wrapper around real pvaultd to capture daemon stderr for ACC-LOG-01 inspection.
    // `exec` preserves the wrapper's PID so `--peer-pid` / `SO_PEERCRED` matches.
    let daemon_wrapper = dirs.bin.join("pvaultd-tee");
    let fifo = trace_dir.join("daemon.fifo");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    fs::write(
        &daemon_wrapper,
        format!(
            "#!/bin/sh\n\
             tee -a {log} < {fifo} >&2 &\n\
             exec {daemon} --kdf-memory-kib 19456 --kdf-time-cost 1 \"$@\" 2> {fifo}\n",
            log = daemon_stderr_log.display(),
            fifo = fifo.display(),
            daemon = daemon_binary().display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&daemon_wrapper, fs::Permissions::from_mode(0o700)).unwrap();

    let scratch = TempDir::ram_backed().unwrap();
    let path_env = format!("{}:/usr/bin:/bin", dirs.bin.path().display());
    let env_overrides = [
        ("PATH", OsString::from(path_env)),
        ("WAYLAND_DISPLAY", OsString::from("wayland-0")),
        ("HOME", dirs.home.path().as_os_str().to_os_string()),
        ("TMPDIR", scratch.path().as_os_str().to_os_string()),
        ("TEMP", scratch.path().as_os_str().to_os_string()),
        ("TMP", scratch.path().as_os_str().to_os_string()),
        ("XDG_CONFIG_HOME", scratch.path().as_os_str().to_os_string()),
        ("XDG_DATA_HOME", scratch.path().as_os_str().to_os_string()),
        ("XDG_CACHE_HOME", scratch.path().as_os_str().to_os_string()),
    ];
    let env_refs: Vec<(&str, &std::ffi::OsStr)> = env_overrides
        .iter()
        .map(|(k, v)| (*k, v.as_os_str()))
        .collect();

    let strace_args: Vec<OsString> = vec![
        "-f".into(),
        "-qq".into(),
        "-e".into(),
        "trace=openat,creat,rename,renameat,renameat2".into(),
        "-o".into(),
        trace_file.as_os_str().into(),
        ui_binary().as_os_str().into(),
        "--vault-dir".into(),
        dirs.vault.path().into(),
        "--runtime-dir-base".into(),
        dirs.base.path().into(),
        "--pvaultd".into(),
        daemon_wrapper.as_os_str().into(),
    ];
    let mut ui = PtyUi::spawn_cmd(
        std::path::Path::new("strace"),
        &strace_args,
        &env_refs,
        false,
        100,
        32,
    );

    // Intensive create + edit + copy + delete + lock cycle.
    let mark = ui.wait_for(0, "No vault yet: create one");
    ui.send(PASSPHRASE.as_bytes());
    ui.send(b"\t");
    ui.send(PASSPHRASE.as_bytes());
    ui.send(ENTER);
    let mut mark = ui.wait_for(mark, "Auto-lock in");

    for suffix in ["one", "two"] {
        ui.send(CTRL_N);
        mark = ui.wait_for(mark, "New record: choose its category");
        ui.send(ENTER);
        mark = ui.wait_for(mark, "New Login");
        ui.send(format!("s3cr3t item {suffix}").as_bytes());
        ui.send(b"\t");
        ui.send(b"svc.example");
        ui.send(b"\t");
        ui.send(b"s3cr3t-user");
        ui.send(b"\t");
        ui.send(format!("s3cr3t-pw-{suffix}").as_bytes());
        ui.send(CTRL_S);
        mark = ui.wait_for(mark, "Saved");
    }

    // Copy password via Ctrl+Y, then edit, then delete, then lock & quit.
    ui.send(CTRL_Y);
    mark = ui.wait_for(mark, "Copied on clipboard!");
    assert!(shims.state_file.exists());
    ui.send(CTRL_E);
    mark = ui.wait_for(mark, "Edit Login:");
    ui.send(b" edited");
    ui.send(CTRL_S);
    mark = ui.wait_for(mark, "Saved");
    ui.send(CTRL_E);
    mark = ui.wait_for(mark, "Edit Login:");
    ui.send(CTRL_D);
    mark = ui.wait_for(mark, "Confirm Delete?");
    ui.send(CTRL_D);
    mark = ui.wait_for(mark, "Deleted");
    ui.send(CTRL_L);
    ui.wait_for(mark, "Unlock the vault");
    ui.send(CTRL_Q);
    let (status, _, ui_stderr) = ui.finish();
    assert_eq!(status.code(), Some(0), "ui stderr: {ui_stderr}");

    // ACC-TEMP-01: Audit vault directory contents, magic bytes, permissions, and absence of plaintext.
    let mut vault_entries: Vec<String> = fs::read_dir(dirs.vault.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    vault_entries.sort();
    assert_eq!(vault_entries, vec![VAULT_FILE, BACKUP_FILE]);

    for name in &vault_entries {
        let path = dirs.vault.join(name);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{name} mode {mode:o} != 0600");
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.starts_with(b"PVAULT"), "{name} missing PVAULT magic");
        assert!(
            !bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()),
            "{name} contains plaintext marker!"
        );
    }

    // Audit file-creation syscalls from strace trace and verify zero host disk artifacts.
    // Note: `PR_SET_DUMPABLE=0` masks pointer strings inside hardened processes as `0x...`;
    // any decoded path must stay inside the allowed dirs, and isolated TMPDIR/HOME/XDG_* must
    // remain completely empty.
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
    assert_eq!(fs::read_dir(dirs.home.path()).unwrap().count(), 0);
    let trace = fs::read_to_string(&trace_file).unwrap();
    let vault_str = dirs.vault.path().to_string_lossy();
    let base_str = dirs.base.path().to_string_lossy();
    let bin_str = dirs.bin.path().to_string_lossy();
    let trace_str = trace_file.parent().unwrap().to_string_lossy();
    for line in trace.lines() {
        let is_write_create = line.contains("O_WRONLY")
            || line.contains("O_RDWR")
            || line.contains("O_CREAT")
            || line.contains("creat(");
        if !is_write_create || line.contains("= -1 ") || !line.contains('"') {
            continue;
        }
        let allowed = line.contains(&*vault_str)
            || line.contains(&*base_str)
            || line.contains(&*bin_str)
            || line.contains(&*trace_str)
            || line.contains("/dev/pts/")
            || line.contains("/dev/ptmx")
            || line.contains("/dev/tty")
            || line.contains("/dev/null");
        assert!(allowed, "unexpected writable open outside sandbox: {line}");
    }

    // ACC-LOG-01: Neither pvault-ui stderr nor pvaultd stderr contains any secret.
    eventually("daemon stderr log flush", || {
        fs::read_to_string(&daemon_stderr_log).is_ok_and(|s| s.contains("pvaultd: stopping"))
    });
    let daemon_stderr = fs::read_to_string(&daemon_stderr_log).unwrap();
    assert!(!daemon_stderr.is_empty());
    for secret in [
        MARKER,
        "correct horse",
        "s3cr3t-pw-one",
        "s3cr3t-pw-two",
        "s3cr3t-user",
    ] {
        assert!(!ui_stderr.contains(secret), "ui stderr leaked {secret:?}");
        assert!(
            !daemon_stderr.contains(secret),
            "daemon stderr leaked {secret:?}"
        );
    }
}
