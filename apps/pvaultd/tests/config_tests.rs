//! The command line: required and optional options, KDF defaults and bounds for new vaults
//! (`PERF-KDF-001`, ADR-0004), and errors that never echo an argument (`SEC-AUDIT-001`). There
//! is no configuration file to read or write (`PORT-CLEAN-001`)

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

use pvaultd::config::{DEFAULT_KDF_MEMORY_KIB, DEFAULT_KDF_PARALLELISM, DEFAULT_KDF_TIME_COST};
use pvaultd::{parse_args, Command, Config, DaemonError};
use vault_crypto::KdfParams;

fn parse(args: &[&str]) -> Result<Command, DaemonError> {
    parse_args(args.iter().map(OsString::from))
}

fn usage_error(args: &[&str]) -> &'static str {
    match parse(args) {
        Err(DaemonError::Usage(reason)) => reason,
        other => panic!("{args:?} gave {other:?}"),
    }
}

#[test]
fn only_the_vault_dir_is_required_and_kdf_costs_default() {
    assert_eq!(
        parse(&["--vault-dir", "/media/usb/vault"]).unwrap(),
        Command::Run(Config {
            vault_dir: PathBuf::from("/media/usb/vault"),
            runtime_dir_base: None,
            peer_pid: None,
            kdf: KdfParams::new(
                DEFAULT_KDF_MEMORY_KIB,
                DEFAULT_KDF_TIME_COST,
                DEFAULT_KDF_PARALLELISM
            )
            .unwrap(),
        })
    );
    assert_eq!(DEFAULT_KDF_MEMORY_KIB, 256 * 1024);
    assert_eq!((DEFAULT_KDF_TIME_COST, DEFAULT_KDF_PARALLELISM), (3, 1));
}

#[test]
fn every_option_is_read() {
    let command = parse(&[
        "--kdf-parallelism",
        "2",
        "--peer-pid",
        "4242",
        "--runtime-dir-base",
        "/dev/shm/base",
        "--kdf-time-cost",
        "4",
        "--vault-dir",
        "vault",
        "--kdf-memory-kib",
        "65536",
    ])
    .unwrap();
    assert_eq!(
        command,
        Command::Run(Config {
            vault_dir: PathBuf::from("vault"),
            runtime_dir_base: Some(PathBuf::from("/dev/shm/base")),
            peer_pid: Some(4242),
            kdf: KdfParams::new(65536, 4, 2).unwrap(),
        })
    );
}

#[test]
fn paths_need_not_be_utf8() {
    let vault = OsString::from_vec(b"/media/usb/v\xFFult".to_vec());
    let command = parse_args([OsString::from("--vault-dir"), vault.clone()]).unwrap();
    match command {
        Command::Run(config) => assert_eq!(config.vault_dir, PathBuf::from(vault)),
        Command::Help => panic!("expected a run"),
    }
}

#[test]
fn help_wins_anywhere() {
    for args in [
        &["--help"][..],
        &["-h"],
        &["--vault-dir", "v", "--help"],
        &["--help", "--unknown"],
    ] {
        assert_eq!(parse(args).unwrap(), Command::Help, "{args:?}");
    }
}

#[test]
fn bad_command_lines_are_refused_without_echoing_them() {
    let cases: [(&[&str], &str); 10] = [
        (&[], "--vault-dir is required"),
        (&["--peer-pid", "1"], "--vault-dir is required"),
        (&["--vault-dir"], "an option is missing its value"),
        (
            &["--vault-dir", "a", "--vault-dir", "b"],
            "an option is given twice",
        ),
        (&["--vault-dir", "a", "--s3cr3t"], "unknown option"),
        (&["s3cr3t"], "unexpected argument"),
        (
            &["--vault-dir", "a", "--peer-pid", "0"],
            "--peer-pid must be a positive number",
        ),
        (
            &["--vault-dir", "a", "--peer-pid", "-5"],
            "--peer-pid must be a positive number",
        ),
        (
            &["--vault-dir", "a", "--kdf-time-cost", "x"],
            "KDF costs must be numbers",
        ),
        (
            &["--vault-dir", "a", "--kdf-memory-kib", "1024"],
            "KDF costs are outside the ADR-0004 bounds",
        ),
    ];
    for (args, reason) in cases {
        assert_eq!(usage_error(args), reason, "{args:?}");
        let shown = DaemonError::Usage(usage_error(args)).to_string();
        assert!(shown.starts_with("Daemon-error: Invalid arguments: "));
        assert!(!shown.contains("s3cr3t"));
    }
}

#[test]
fn kdf_bounds_are_the_adr_0004_bounds() {
    for (memory, time, lanes, ok) in [
        (KdfParams::MIN_MEMORY_KIB, 1, 1, true),
        (KdfParams::MAX_MEMORY_KIB, 64, 16, true),
        (KdfParams::MIN_MEMORY_KIB - 1, 1, 1, false),
        (KdfParams::MAX_MEMORY_KIB + 1, 1, 1, false),
        (KdfParams::MIN_MEMORY_KIB, 0, 1, false),
        (KdfParams::MIN_MEMORY_KIB, 65, 1, false),
        (KdfParams::MIN_MEMORY_KIB, 1, 0, false),
        (KdfParams::MIN_MEMORY_KIB, 1, 17, false),
    ] {
        let (memory, time, lanes) = (memory.to_string(), time.to_string(), lanes.to_string());
        let result = parse(&[
            "--vault-dir",
            "v",
            "--kdf-memory-kib",
            &memory,
            "--kdf-time-cost",
            &time,
            "--kdf-parallelism",
            &lanes,
        ]);
        assert_eq!(result.is_ok(), ok, "{memory} {time} {lanes}");
    }
}
