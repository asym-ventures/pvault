//! AC-3 (runtime dir): `pvault` is created or repaired as an owner-only `0700` directory inside a
//! private, RAM-backed base, and symlinks, foreign owners, shared or disk-backed bases are refused
//! without following or changing anything (ADR-0002, `PORT-CLEAN-001`). Every test injects its
//! own base: the real `/run/user` is never touched

mod common;

use std::fs::{self, DirBuilder, File};
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt};
use std::path::Path;

use common::{effective_ids, exists, is_ram_fs, mode, ram_backed_or_skip, repo_dir, set_mode};
use vault_platform::{
    PlatformError, RuntimeDir, RuntimeDirIssue, RUNTIME_DIR_MODE, RUNTIME_DIR_NAME,
};

fn assert_refused(result: Result<RuntimeDir, PlatformError>, expected: RuntimeDirIssue) {
    match result {
        Err(PlatformError::UnsafeRuntimeDir(issue)) => assert_eq!(issue, expected),
        other => panic!("expected {expected:?}, got {other:?}"),
    }
}

fn assert_private_dir(path: &Path) {
    let metadata = fs::symlink_metadata(path).unwrap();
    assert!(metadata.is_dir());
    assert_eq!(metadata.uid(), effective_ids().0);
    assert_eq!(mode(path), RUNTIME_DIR_MODE);
}

#[test]
fn default_base_is_run_user_uid_without_touching_it() {
    let (uid, _) = effective_ids();
    assert_eq!(
        RuntimeDir::default_base(),
        Path::new(&format!("/run/user/{uid}"))
    );
    assert_eq!(RUNTIME_DIR_NAME, "pvault");
    assert_eq!(RUNTIME_DIR_MODE, 0o700);
}

#[test]
fn creates_pvault_0700_in_a_private_tmpfs_base() {
    let Some(base) = ram_backed_or_skip("creates_pvault_0700_in_a_private_tmpfs_base") else {
        return;
    };
    let dir = RuntimeDir::open_in(base.path()).unwrap();
    assert_eq!(dir.path(), base.join("pvault"));
    assert_private_dir(dir.path());
    // The base is inspected, never changed
    assert_eq!(mode(base.path()), 0o700);
}

#[test]
fn reopening_is_idempotent_and_keeps_contents() {
    let Some(base) = ram_backed_or_skip("reopening_is_idempotent_and_keeps_contents") else {
        return;
    };
    let first = RuntimeDir::open_in(base.path()).unwrap();
    File::create(first.path().join("pvault.sock")).unwrap();
    let second = RuntimeDir::open_in(base.path()).unwrap();
    assert_eq!(first, second);
    assert_private_dir(second.path());
    assert!(second.path().join("pvault.sock").exists());
}

#[test]
fn existing_pvault_with_a_wrong_mode_is_repaired_to_0700() {
    let Some(base) = ram_backed_or_skip("existing_pvault_with_a_wrong_mode_is_repaired_to_0700")
    else {
        return;
    };
    let path = base.join("pvault");
    for wrong in [0o755, 0o777, 0o750, 0o600, 0o500, 0o1700, 0o2700] {
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        set_mode(&path, wrong);
        RuntimeDir::open_in(base.path()).unwrap();
        assert_private_dir(&path);
        fs::remove_dir(&path).unwrap();
    }
}

#[test]
fn unreadable_pvault_is_an_io_error_and_left_unchanged() {
    let Some(base) = ram_backed_or_skip("unreadable_pvault_is_an_io_error_and_left_unchanged")
    else {
        return;
    };
    if effective_ids().0 == 0 {
        eprintln!(
            "SKIPPED unreadable_pvault_is_an_io_error_and_left_unchanged: root reads anything"
        );
        return;
    }
    // Without owner read the directory cannot be opened for checking, so it is not repaired
    let path = base.join("pvault");
    DirBuilder::new().mode(0o700).create(&path).unwrap();
    set_mode(&path, 0o300);
    match RuntimeDir::open_in(base.path()) {
        Err(PlatformError::RuntimeDir(err)) => assert_eq!(err.raw_os_error(), Some(libc::EACCES)),
        other => panic!("expected EACCES, got {other:?}"),
    }
    assert_eq!(mode(&path), 0o300);
    set_mode(&path, 0o700);
}

#[test]
fn symlinked_pvault_is_refused_and_its_target_untouched() {
    let Some(base) = ram_backed_or_skip("symlinked_pvault_is_refused_and_its_target_untouched")
    else {
        return;
    };
    let target = base.join("elsewhere");
    DirBuilder::new().mode(0o755).create(&target).unwrap();
    set_mode(&target, 0o755);
    symlink(&target, base.join("pvault")).unwrap();

    assert_refused(RuntimeDir::open_in(base.path()), RuntimeDirIssue::Symlink);
    assert_eq!(mode(&target), 0o755);
    assert!(fs::symlink_metadata(base.join("pvault"))
        .unwrap()
        .file_type()
        .is_symlink());
}

#[test]
fn dangling_symlink_at_pvault_is_refused_and_nothing_created() {
    let Some(base) =
        ram_backed_or_skip("dangling_symlink_at_pvault_is_refused_and_nothing_created")
    else {
        return;
    };
    let target = base.join("missing");
    symlink(&target, base.join("pvault")).unwrap();

    assert_refused(RuntimeDir::open_in(base.path()), RuntimeDirIssue::Symlink);
    assert!(!exists(&target));
}

#[test]
fn file_at_pvault_is_refused() {
    let Some(base) = ram_backed_or_skip("file_at_pvault_is_refused") else {
        return;
    };
    File::create(base.join("pvault")).unwrap();
    assert_refused(
        RuntimeDir::open_in(base.path()),
        RuntimeDirIssue::NotDirectory,
    );
    assert!(fs::symlink_metadata(base.join("pvault")).unwrap().is_file());
}

#[test]
fn missing_base_is_refused_not_created() {
    let Some(root) = ram_backed_or_skip("missing_base_is_refused_not_created") else {
        return;
    };
    let base = root.join("1000");
    assert_refused(RuntimeDir::open_in(&base), RuntimeDirIssue::BaseMissing);
    assert!(!exists(&base));
}

#[test]
fn symlinked_base_is_refused() {
    let Some(root) = ram_backed_or_skip("symlinked_base_is_refused") else {
        return;
    };
    let real = root.join("real");
    DirBuilder::new().mode(0o700).create(&real).unwrap();
    set_mode(&real, 0o700);
    let base = root.join("link");
    symlink(&real, &base).unwrap();

    assert_refused(RuntimeDir::open_in(&base), RuntimeDirIssue::Symlink);
    assert!(!exists(&real.join("pvault")));
}

#[test]
fn file_as_base_is_refused() {
    let Some(root) = ram_backed_or_skip("file_as_base_is_refused") else {
        return;
    };
    let base = root.join("file");
    File::create(&base).unwrap();
    assert_refused(RuntimeDir::open_in(&base), RuntimeDirIssue::NotDirectory);
}

#[test]
fn base_with_group_or_other_access_is_refused_unchanged() {
    let Some(base) = ram_backed_or_skip("base_with_group_or_other_access_is_refused_unchanged")
    else {
        return;
    };
    for shared in [0o701, 0o710, 0o750, 0o755, 0o777] {
        set_mode(base.path(), shared);
        assert_refused(
            RuntimeDir::open_in(base.path()),
            RuntimeDirIssue::BaseNotPrivate,
        );
        assert_eq!(mode(base.path()), shared);
        assert!(!exists(&base.join("pvault")));
    }
    set_mode(base.path(), 0o700);
}

#[test]
fn base_owned_by_another_user_is_refused() {
    let (uid, _) = effective_ids();
    if uid == 0 {
        eprintln!("SKIPPED base_owned_by_another_user_is_refused: running as root owns /");
        return;
    }
    // `/` belongs to root; the owner check runs before anything is created
    assert_refused(RuntimeDir::open_in("/"), RuntimeDirIssue::ForeignOwner);
}

#[test]
fn disk_backed_base_is_refused() {
    let base = repo_dir();
    if is_ram_fs(base) {
        eprintln!("SKIPPED disk_backed_base_is_refused: the repository itself is on tmpfs");
        return;
    }
    // The filesystem check runs before the mode check and before anything is created, so the
    // repository is only inspected, never written
    assert_refused(RuntimeDir::open_in(base), RuntimeDirIssue::NotRamBacked);
    assert!(!exists(&base.join("pvault")));
}

#[test]
fn errors_name_no_paths() {
    let Some(root) = ram_backed_or_skip("errors_name_no_paths") else {
        return;
    };
    let err = RuntimeDir::open_in(root.join("absent")).unwrap_err();
    let text = err.to_string();
    assert!(!text.contains(&*root.path().to_string_lossy()), "{text}");
    assert!(text.contains("does not exist"), "{text}");
}
