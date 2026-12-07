//! AC-1, AC-3: every credential and vault-file failure is one indistinguishable
//! `AuthenticationFailed` that leaves the session `Locked` with nothing decrypted. The RAM
//! pre-flight is reported apart, without figures, and checks the exact KDF and decode budget
//! before derivation (`FR-AUTH-003`, `FR-AUTH-004`, `SEC-TAMPER-001`, `REL-SAFE-001`,
//! `ACC-TAMPER-01`, `ACC-MALFORM-01`, `ACC-RAM-01`)

mod common;

use std::fs;
use std::os::unix::fs::symlink;

use common::{keyfile, note, passphrase, Fixture, TestSession, MARKER, PASSPHRASE};
use vault_core::{unlock_requirement, CoreError, SessionState};
use vault_crypto::{Keyfile, SecretBytes};
use vault_format::VaultHeader;
use vault_ipc::ErrorKind;
use vault_platform::HEADROOM_BYTES;
use vault_storage::VAULT_FILE;

/// Header offsets from ADR-0004
const MEMORY_AT: usize = 9;
const SALT_AT: usize = 21;
const REVISION_AT: usize = 37;
const NONCE_AT: usize = 45;
const CIPHERTEXT_LEN_AT: usize = 69;
const HEADER_LEN: usize = 73;

fn flipped(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes[at] ^= 0x01;
    bytes
}

fn assert_failed_closed(session: &mut TestSession, err: &CoreError) {
    assert!(matches!(err, CoreError::AuthenticationFailed), "{err:?}");
    assert_eq!(err.kind(), ErrorKind::AuthenticationFailed);
    assert_eq!(session.state(), SessionState::Locked);
    assert_eq!(session.watch().get(), SessionState::Locked);
    assert_eq!(session.revision(), None);
    assert!(matches!(session.catalog(), Err(CoreError::VaultLocked)));
}

#[test]
fn every_credential_and_file_failure_is_the_same_authentication_failure() {
    let Some(fx) =
        Fixture::new("every_credential_and_file_failure_is_the_same_authentication_failure")
    else {
        return;
    };
    let mut session = fx.session();
    session
        .create_vault(&passphrase(), Some(&keyfile(0x42)))
        .unwrap();
    session.create_record(note("s3cr3t t", "s3cr3t c")).unwrap();
    drop(session);
    let good = fx.vault_bytes();
    let tag_at = good.len() - 1;
    let wrong_passphrase = SecretBytes::from_slice(b"s3cr3t wrong passphrase");

    let mut header_out_of_bounds = good.clone();
    header_out_of_bounds[MEMORY_AT..MEMORY_AT + 4].copy_from_slice(&1u32.to_le_bytes());
    let mut bad_magic = good.clone();
    bad_magic[0] = b'X';
    let mut noise: Vec<u8> = (0..good.len() as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    noise[..6].copy_from_slice(b"PVAULT");

    type Credentials = (SecretBytes, Option<Keyfile>);
    let right = || -> Credentials { (passphrase(), Some(keyfile(0x42))) };
    let cases: Vec<(&str, Vec<u8>, Credentials)> = vec![
        (
            "wrong passphrase",
            good.clone(),
            (wrong_passphrase, Some(keyfile(0x42))),
        ),
        (
            "wrong keyfile",
            good.clone(),
            (passphrase(), Some(keyfile(0x43))),
        ),
        ("missing keyfile", good.clone(), (passphrase(), None)),
        ("flipped KDF cost", flipped(&good, MEMORY_AT + 1), right()),
        ("flipped salt", flipped(&good, SALT_AT), right()),
        ("flipped revision", flipped(&good, REVISION_AT), right()),
        ("flipped nonce", flipped(&good, NONCE_AT), right()),
        ("flipped length", flipped(&good, CIPHERTEXT_LEN_AT), right()),
        ("flipped ciphertext", flipped(&good, HEADER_LEN), right()),
        ("flipped tag", flipped(&good, tag_at), right()),
        ("truncated by one", good[..good.len() - 1].to_vec(), right()),
        ("header only", good[..HEADER_LEN].to_vec(), right()),
        ("ten bytes", good[..10].to_vec(), right()),
        ("empty file", Vec::new(), right()),
        ("padded by one", [good.as_slice(), &[0]].concat(), right()),
        ("KDF cost out of bounds", header_out_of_bounds, right()),
        ("bad magic", bad_magic, right()),
        ("noise", noise, right()),
    ];

    let mut reports = Vec::new();
    for (case, bytes, (passphrase, keyfile)) in cases {
        fx.write_vault(&bytes);
        let mut session = fx.session();
        let err = session.unlock(&passphrase, keyfile.as_ref()).unwrap_err();
        assert_failed_closed(&mut session, &err);
        reports.push((case, format!("{err}"), format!("{err:?}")));
    }

    // A vault created without a keyfile, unlocked with one
    fs::remove_file(fx.dir.join(VAULT_FILE)).unwrap();
    fs::remove_file(fx.dir.join(vault_storage::BACKUP_FILE)).unwrap();
    let mut session = fx.session();
    session.create_vault(&passphrase(), None).unwrap();
    session.lock();
    let err = session
        .unlock(&passphrase(), Some(&keyfile(0x42)))
        .unwrap_err();
    assert_failed_closed(&mut session, &err);
    reports.push(("unexpected keyfile", format!("{err}"), format!("{err:?}")));
    drop(session);

    // vault.enc as a symlink to a good vault, and as a directory: never followed or read
    let linked = fx.dir.join("elsewhere.enc");
    fs::rename(fx.dir.join(VAULT_FILE), &linked).unwrap();
    symlink(&linked, fx.dir.join(VAULT_FILE)).unwrap();
    let mut session = fx.session();
    let err = session.unlock(&passphrase(), None).unwrap_err();
    assert_failed_closed(&mut session, &err);
    reports.push(("symlink", format!("{err}"), format!("{err:?}")));
    drop(session);
    fs::remove_file(fx.dir.join(VAULT_FILE)).unwrap();
    fs::create_dir(fx.dir.join(VAULT_FILE)).unwrap();
    let mut session = fx.session();
    let err = session.unlock(&passphrase(), None).unwrap_err();
    assert_failed_closed(&mut session, &err);
    reports.push(("directory", format!("{err}"), format!("{err:?}")));

    let (_, display, debug) = &reports[0];
    for (case, other_display, other_debug) in &reports {
        assert_eq!(other_display, display, "{case}");
        assert_eq!(other_debug, debug, "{case}");
        assert!(!other_display.contains(MARKER) && !other_debug.contains(MARKER));
        assert!(!other_display.contains(PASSPHRASE));
    }
}

#[test]
fn the_right_credentials_still_unlock_after_failures() {
    let Some(fx) = Fixture::new("the_right_credentials_still_unlock_after_failures") else {
        return;
    };
    let mut session = fx.created();
    session.lock();
    for _ in 0..3 {
        let wrong = SecretBytes::from_slice(b"s3cr3t nope");
        assert!(session.unlock(&wrong, None).is_err());
    }
    session.unlock(&passphrase(), None).unwrap();
    assert_eq!(session.state(), SessionState::ReadOnly);
}

#[test]
fn a_memory_shortfall_is_reported_apart_and_without_figures() {
    let Some(fx) = Fixture::new("a_memory_shortfall_is_reported_apart_and_without_figures") else {
        return;
    };
    let mut session = fx.created();
    session.lock();
    let wrong = SecretBytes::from_slice(b"s3cr3t wrong");

    fx.mem.set_available_kib(Some(1024));
    for passphrase in [passphrase(), wrong] {
        // The pre-flight runs before derivation, so even a wrong passphrase gets this answer
        let err = session.unlock(&passphrase, None).unwrap_err();
        assert!(matches!(err, CoreError::InsufficientMemory), "{err:?}");
        assert_eq!(err.kind(), ErrorKind::InsufficientMemory);
        assert_eq!(session.state(), SessionState::Locked);
        let shown = format!("{err} {}", err.kind());
        assert!(!shown.chars().any(|c| c.is_ascii_digit()), "{shown}");
    }

    fx.mem.set_available_kib(None);
    let err = session.unlock(&passphrase(), None).unwrap_err();
    assert!(matches!(err, CoreError::MemoryUnverifiable), "{err:?}");
    assert_eq!(err.kind(), ErrorKind::MemoryUnverifiable);
    assert_eq!(session.state(), SessionState::Locked);
    let shown = format!("{err} {}", err.kind());
    assert!(!shown.chars().any(|c| c.is_ascii_digit()), "{shown}");

    // A malformed file fails as authentication before any memory is asked for
    let reads = fx.mem.reads();
    fx.write_vault(b"PVAULT");
    let err = session.unlock(&passphrase(), None).unwrap_err();
    assert!(matches!(err, CoreError::AuthenticationFailed), "{err:?}");
    assert_eq!(fx.mem.reads(), reads);
}

#[test]
fn the_pre_flight_asks_for_the_kdf_matrix_plus_sixteen_times_the_ciphertext() {
    let Some(fx) =
        Fixture::new("the_pre_flight_asks_for_the_kdf_matrix_plus_sixteen_times_the_ciphertext")
    else {
        return;
    };
    let mut session = fx.created();
    // A payload large enough that the decode budget moves the threshold by many KiB
    session
        .create_record(note("s3cr3t", &"s3cr3t ".repeat(16 * 1024)))
        .unwrap();
    session.lock();
    let header = VaultHeader::parse(&fx.vault_bytes()).unwrap();
    assert!(header.ciphertext_len() > 100 * 1024);
    let needed = u64::from(header.kdf_params().memory_kib()) * 1024
        + 16 * u64::from(header.ciphertext_len())
        + HEADROOM_BYTES;
    assert_eq!(
        unlock_requirement(header.kdf_params(), header.ciphertext_len()) + HEADROOM_BYTES,
        needed
    );

    fx.mem.set_available_kib(Some((needed - 1) / 1024));
    let err = session.unlock(&passphrase(), None).unwrap_err();
    assert!(matches!(err, CoreError::InsufficientMemory), "{err:?}");

    fx.mem.set_available_kib(Some(needed.div_ceil(1024)));
    session.unlock(&passphrase(), None).unwrap();
    assert_eq!(session.state(), SessionState::ReadOnly);
}

#[test]
fn create_checks_memory_for_its_own_costs_and_writes_nothing_when_short() {
    let Some(fx) =
        Fixture::new("create_checks_memory_for_its_own_costs_and_writes_nothing_when_short")
    else {
        return;
    };
    let mut session = fx.session();
    let needed = unlock_requirement(&common::params(), 0) + HEADROOM_BYTES;
    fx.mem.set_available_kib(Some((needed - 1) / 1024));
    let err = session.create_vault(&passphrase(), None).unwrap_err();
    assert!(matches!(err, CoreError::InsufficientMemory), "{err:?}");
    assert_eq!(session.state(), SessionState::Locked);
    assert!(!fx.dir.join(VAULT_FILE).exists());
    assert_eq!(session.status().vault, vault_ipc::VaultState::Missing);

    fx.mem.set_available_kib(Some(needed.div_ceil(1024)));
    session.create_vault(&passphrase(), None).unwrap();
    assert_eq!(session.state(), SessionState::ReadOnly);
}
