//! The optional keyfile (`FR-AUTH-001`, `FR-AUTH-004`, `OD-SEC-04`, Threat Model Scenario 12):
//! pvaultd reads it itself, only as a regular 32-byte file, never through a final symlink and
//! never blocking. A keyfile that is missing, the wrong size, a FIFO, a directory, a device or
//! a symlink fails exactly like a wrong passphrase: the same response and the same log line.
//! It fails before key derivation, so the RAM pre-flight never runs. A keyfile on the vault's
//! filesystem unlocks with a warning in the log

mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::{create_vault, create_vault_with, unlock_with, Harness, TempDir, MARKER, PASSPHRASE};
use pvaultd::keyfile::{read_keyfile, shares_vault_filesystem};
use vault_ipc::{ErrorKind, Request, Response};

const KEY: [u8; 32] = [0xA5; 32];

const SAME_FS_WARNING: &str = "warning: the keyfile is on the vault's filesystem";

fn write_key(dir: &TempDir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    path
}

/// Every unusable keyfile next to a valid one in `dir`
fn unusable_keyfiles(dir: &TempDir) -> Vec<(&'static str, PathBuf)> {
    let valid = write_key(dir, "valid.bin", &KEY);
    let fifo = dir.join("fifo.bin");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let subdir = dir.join("dir.bin");
    fs::create_dir(&subdir).unwrap();
    let link = dir.join("link.bin");
    symlink(&valid, &link).unwrap();
    vec![
        ("missing", dir.join("missing.bin")),
        ("empty", write_key(dir, "empty.bin", &[])),
        ("short", write_key(dir, "short.bin", &KEY[..31])),
        ("long", write_key(dir, "long.bin", &[0xA5; 33])),
        ("huge", write_key(dir, "huge.bin", &[0xA5; 4096])),
        ("fifo", fifo),
        ("directory", subdir),
        ("symlink", link),
        ("char device", PathBuf::from("/dev/zero")),
        ("dangling symlink", {
            let dangling = dir.join("dangling.bin");
            symlink(dir.join("nowhere"), &dangling).unwrap();
            dangling
        }),
    ]
}

#[test]
fn only_a_regular_32_byte_file_is_read() {
    let Some(dir) = TempDir::ram_backed() else {
        return;
    };
    let valid = write_key(&dir, "key.bin", &KEY);
    assert_eq!(read_keyfile(&valid).unwrap().as_bytes(), &KEY);
    for (kind, path) in unusable_keyfiles(&dir) {
        assert!(read_keyfile(&path).is_none(), "{kind} was accepted");
    }
}

#[test]
fn every_unusable_keyfile_fails_like_a_wrong_passphrase_before_derivation() {
    let Some(mut h) =
        Harness::new("every_unusable_keyfile_fails_like_a_wrong_passphrase_before_derivation")
    else {
        return;
    };
    let keys = TempDir::ram_backed().unwrap();
    let mut ui = h.connect();
    assert_eq!(h.call(&mut ui, &create_vault()), Response::Unlocked);
    assert_eq!(h.call(&mut ui, &Request::Lock), Response::Done);

    // The reference: a wrong passphrase, which does derive a key
    assert_eq!(
        h.call(&mut ui, &unlock_with("s3cr3t wrong", None)),
        Response::Error(ErrorKind::AuthenticationFailed)
    );
    let reference = h.log.lines().last().unwrap().clone();
    assert_eq!(reference, "pvaultd: unlock refused: authentication failed");

    for (kind, path) in unusable_keyfiles(&keys) {
        let reads = h.mem.reads();
        assert_eq!(
            h.call(&mut ui, &unlock_with(PASSPHRASE, Some(&path))),
            Response::Error(ErrorKind::AuthenticationFailed),
            "{kind}"
        );
        assert_eq!(h.log.lines().last().unwrap(), &reference, "{kind}");
        assert_eq!(h.mem.reads(), reads, "{kind}: the pre-flight ran");
    }
    assert!(!h.log.text().contains(MARKER));
}

#[test]
fn creating_with_an_unusable_keyfile_creates_nothing() {
    let Some(mut h) = Harness::new("creating_with_an_unusable_keyfile_creates_nothing") else {
        return;
    };
    let keys = TempDir::ram_backed().unwrap();
    let mut ui = h.connect();
    for (kind, path) in unusable_keyfiles(&keys) {
        assert_eq!(
            h.call(&mut ui, &create_vault_with(&path)),
            Response::Error(ErrorKind::AuthenticationFailed),
            "{kind}"
        );
        assert_eq!(
            h.log.lines().last().unwrap(),
            "pvaultd: vault creation refused: authentication failed",
            "{kind}"
        );
    }
    assert_eq!(h.mem.reads(), 0, "the pre-flight ran");
    assert_eq!(fs::read_dir(h.vault.path()).unwrap().count(), 0);
}

#[test]
fn the_right_keyfile_is_both_factors() {
    let Some(mut h) = Harness::new("the_right_keyfile_is_both_factors") else {
        return;
    };
    let keys = TempDir::ram_backed().unwrap();
    let key = write_key(&keys, "key.bin", &KEY);
    let other = write_key(&keys, "other.bin", &[0x5A; 32]);
    let mut ui = h.connect();
    assert_eq!(
        h.call(&mut ui, &create_vault_with(&key)),
        Response::Unlocked
    );
    assert_eq!(h.call(&mut ui, &Request::Lock), Response::Done);

    for (attempt, keyfile) in [("no keyfile", None), ("another keyfile", Some(&other))] {
        assert_eq!(
            h.call(
                &mut ui,
                &unlock_with(PASSPHRASE, keyfile.map(PathBuf::as_path))
            ),
            Response::Error(ErrorKind::AuthenticationFailed),
            "{attempt}"
        );
    }
    assert_eq!(
        h.call(&mut ui, &unlock_with("s3cr3t wrong", Some(&key))),
        Response::Error(ErrorKind::AuthenticationFailed)
    );
    assert_eq!(
        h.call(&mut ui, &unlock_with(PASSPHRASE, Some(&key))),
        Response::Unlocked
    );
}

#[test]
fn a_keyfile_beside_the_vault_warns_and_still_unlocks() {
    let Some(mut h) = Harness::new("a_keyfile_beside_the_vault_warns_and_still_unlocks") else {
        return;
    };
    // `/dev/shm`, the vault's filesystem
    let keys = TempDir::ram_backed().unwrap();
    let key = write_key(&keys, "key.bin", &KEY);
    assert!(shares_vault_filesystem(h.vault.path(), &key));

    let mut ui = h.connect();
    assert_eq!(
        h.call(&mut ui, &create_vault_with(&key)),
        Response::Unlocked
    );
    assert_eq!(h.log.count(SAME_FS_WARNING), 1);
    assert_eq!(h.call(&mut ui, &Request::Lock), Response::Done);
    assert_eq!(
        h.call(&mut ui, &unlock_with(PASSPHRASE, Some(&key))),
        Response::Unlocked
    );
    assert_eq!(h.log.count(SAME_FS_WARNING), 2);
    // The warning names no path
    let log = h.log.text();
    assert!(!log.contains(&*keys.path().to_string_lossy()));
    assert!(!log.contains("key.bin"));
}

#[test]
fn a_keyfile_on_another_filesystem_does_not_warn() {
    let Some(mut h) = Harness::new("a_keyfile_on_another_filesystem_does_not_warn") else {
        return;
    };
    let Some(keys) = TempDir::second_ram_backed() else {
        eprintln!(
            "SKIPPED a_keyfile_on_another_filesystem_does_not_warn: no second RAM-backed filesystem"
        );
        return;
    };
    let key = write_key(&keys, "key.bin", &KEY);
    assert!(!shares_vault_filesystem(h.vault.path(), &key));

    let mut ui = h.connect();
    assert_eq!(
        h.call(&mut ui, &create_vault_with(&key)),
        Response::Unlocked
    );
    assert_eq!(h.log.count(SAME_FS_WARNING), 0);
}

#[test]
fn a_keyfile_is_not_opened_while_the_vault_is_open() {
    let Some(mut h) = Harness::new("a_keyfile_is_not_opened_while_the_vault_is_open") else {
        return;
    };
    let mut ui = h.connect();
    assert_eq!(h.call(&mut ui, &create_vault()), Response::Unlocked);
    // The session refuses the state change itself, so an unusable keyfile is not even read
    let fifo_dir = TempDir::ram_backed().unwrap();
    let fifo = fifo_dir.join("fifo.bin");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    assert_eq!(
        h.call(&mut ui, &unlock_with(PASSPHRASE, Some(Path::new(&fifo)))),
        Response::Error(ErrorKind::InvalidRequest)
    );
    assert_eq!(h.daemon.state(), vault_core::SessionState::ReadOnly);
}
