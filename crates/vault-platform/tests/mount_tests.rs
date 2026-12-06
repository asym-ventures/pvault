//! AC-3 (mount check): a keyfile on the vault's filesystem is reported as colocated, one on
//! another filesystem as separate, with symlinks resolved to where the keyfile's bytes live
//! (`OD-SEC-04`, Threat Model Scenario 12). The second filesystem is tmpfs against the
//! repository's own; the repository is only ever `stat`ed

mod common;

use std::fs::{self, File};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;

use common::{fs_type, is_ram_fs, ram_backed_or_skip, repo_dir, TempDir};
use vault_platform::{keyfile_location, KeyfileLocation, PlatformError};

/// The repository file standing in for a vault on the disk
fn repo_file() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
}

/// A tmpfs scratch dir that is provably another filesystem than the repository, or `None`
/// after saying why the calling test is skipped
fn second_filesystem(test: &str) -> Option<TempDir> {
    let dir = ram_backed_or_skip(test)?;
    if is_ram_fs(repo_dir()) {
        eprintln!(
            "SKIPPED {test}: no second mount, the repository is on {} like the scratch dir",
            fs_type(repo_dir())
        );
        return None;
    }
    Some(dir)
}

fn keyfile_in(dir: &TempDir) -> std::path::PathBuf {
    let path = dir.join("keyfile.bin");
    fs::write(&path, [0x5A; 32]).unwrap();
    path
}

#[test]
fn keyfile_beside_the_vault_is_same_filesystem() {
    let dir = TempDir::scratch();
    let vault = dir.join("vault.enc");
    File::create(&vault).unwrap();
    let keyfile = keyfile_in(&dir);

    assert_eq!(
        keyfile_location(&vault, &keyfile).unwrap(),
        KeyfileLocation::SameFilesystem
    );
    // Before the first save the vault directory stands in for `vault.enc`
    assert_eq!(
        keyfile_location(dir.path(), &keyfile).unwrap(),
        KeyfileLocation::SameFilesystem
    );
}

#[test]
fn keyfile_in_a_subdirectory_of_the_same_filesystem_is_same_filesystem() {
    let dir = TempDir::scratch();
    let nested = dir.join("a/b/c");
    fs::create_dir_all(&nested).unwrap();
    let keyfile = nested.join("keyfile.bin");
    fs::write(&keyfile, [0x5A; 32]).unwrap();

    assert_eq!(
        keyfile_location(dir.path(), &keyfile).unwrap(),
        KeyfileLocation::SameFilesystem
    );
}

#[test]
fn keyfile_on_tmpfs_against_a_vault_on_the_repo_filesystem_is_separate() {
    let Some(dir) =
        second_filesystem("keyfile_on_tmpfs_against_a_vault_on_the_repo_filesystem_is_separate")
    else {
        return;
    };
    let keyfile = keyfile_in(&dir);

    assert_eq!(
        keyfile_location(repo_file(), &keyfile).unwrap(),
        KeyfileLocation::SeparateFilesystem
    );
    assert_eq!(
        keyfile_location(&keyfile, repo_file()).unwrap(),
        KeyfileLocation::SeparateFilesystem
    );
}

#[test]
fn symlinked_keyfile_is_judged_by_its_target() {
    let Some(dir) = second_filesystem("symlinked_keyfile_is_judged_by_its_target") else {
        return;
    };
    let vault = dir.join("vault.enc");
    File::create(&vault).unwrap();

    // The link sits beside the vault, but the keyfile's bytes are on the other filesystem
    let away = dir.join("away.bin");
    symlink(repo_file(), &away).unwrap();
    assert_eq!(
        keyfile_location(&vault, &away).unwrap(),
        KeyfileLocation::SeparateFilesystem
    );
    // And a link on tmpfs to a keyfile beside a repo-filesystem vault is colocated
    assert_eq!(
        keyfile_location(repo_dir(), &away).unwrap(),
        KeyfileLocation::SameFilesystem
    );
}

#[test]
fn symlinked_vault_path_is_judged_by_its_target() {
    let Some(dir) = second_filesystem("symlinked_vault_path_is_judged_by_its_target") else {
        return;
    };
    let keyfile = keyfile_in(&dir);
    let vault_link = dir.join("vault-link");
    symlink(repo_dir(), &vault_link).unwrap();

    assert_eq!(
        keyfile_location(&vault_link, &keyfile).unwrap(),
        KeyfileLocation::SeparateFilesystem
    );
}

#[test]
fn fifo_keyfile_is_inspected_without_blocking() {
    let dir = TempDir::scratch();
    let fifo = dir.join("keyfile.fifo");
    let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(status.success());

    // Opening a FIFO for reading would block forever with no writer
    assert_eq!(
        keyfile_location(dir.path(), &fifo).unwrap(),
        KeyfileLocation::SameFilesystem
    );
}

#[test]
fn missing_or_dangling_paths_are_stat_errors() {
    let dir = TempDir::scratch();
    let missing = dir.join("missing.bin");
    let dangling = dir.join("dangling.bin");
    symlink(&missing, &dangling).unwrap();

    for (vault, keyfile) in [
        (dir.path(), missing.as_path()),
        (dir.path(), dangling.as_path()),
        (missing.as_path(), dir.path()),
    ] {
        match keyfile_location(vault, keyfile) {
            Err(PlatformError::Stat(err)) => {
                assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
                assert!(!err.to_string().contains("missing.bin"));
            }
            other => panic!("expected Stat error, got {other:?}"),
        }
    }
}
