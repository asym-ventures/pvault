//! AC-3: secret buffers are pinned, wiped and never printed

use vault_crypto::{CryptoError, Keyfile, MasterKey, Salt, SecretBytes};
use zeroize::{Zeroize, ZeroizeOnDrop};

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

/// Pinning is only asserted when `RLIMIT_MEMLOCK` leaves headroom for parallel tests
fn memlock_headroom() -> bool {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid out-pointer for the duration of the call
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) };
    rc == 0 && (limit.rlim_cur == libc::RLIM_INFINITY || limit.rlim_cur >= 1024 * 1024)
}

#[test]
fn secret_types_zeroize_on_drop() {
    assert_zeroize_on_drop::<MasterKey>();
    assert_zeroize_on_drop::<Keyfile>();
    assert_zeroize_on_drop::<SecretBytes>();
    assert_zeroize_on_drop::<Salt>();
}

#[test]
fn explicit_zeroize_wipes_contents() {
    let mut key = MasterKey::from_slice(&[0xA5; MasterKey::LEN]).unwrap();
    key.zeroize();
    assert_eq!(key.as_bytes(), &[0; MasterKey::LEN]);

    let mut keyfile = Keyfile::from_slice(&[0xA5; Keyfile::LEN]).unwrap();
    keyfile.zeroize();
    assert_eq!(keyfile.as_bytes(), &[0; Keyfile::LEN]);

    let mut passphrase = SecretBytes::from_slice(b"hunter2");
    passphrase.zeroize();
    assert!(passphrase.as_bytes().iter().all(|&byte| byte == 0));
}

#[test]
fn debug_output_is_redacted() {
    let key = MasterKey::from_slice(&[0x41; MasterKey::LEN]).unwrap();
    let keyfile = Keyfile::from_slice(&[0x41; Keyfile::LEN]).unwrap();
    let passphrase = SecretBytes::from_slice(b"hunter2");

    assert_eq!(format!("{key:?}"), "MasterKey([REDACTED])");
    assert_eq!(format!("{keyfile:?}"), "Keyfile([REDACTED])");
    assert_eq!(format!("{passphrase:?}"), "SecretBytes([REDACTED])");
}

#[test]
fn fixed_size_secrets_reject_wrong_lengths() {
    for len in [0, 31, 33, 64] {
        let bytes = vec![0u8; len];
        let expected = CryptoError::InvalidLengthFailure {
            expected: 32,
            actual: len,
        };
        assert_eq!(MasterKey::from_slice(&bytes).unwrap_err(), expected);
        assert_eq!(Keyfile::from_slice(&bytes).unwrap_err(), expected);
    }
}

#[test]
fn inputs_can_be_filled_in_place() {
    let mut passphrase = SecretBytes::zeroed(7);
    passphrase.as_mut_bytes().copy_from_slice(b"hunter2");
    assert_eq!(passphrase.as_bytes(), b"hunter2");

    let mut keyfile = Keyfile::zeroed();
    keyfile.as_mut_bytes().fill(0x5C);
    assert_eq!(keyfile.as_bytes(), &[0x5C; Keyfile::LEN]);
}

#[test]
fn secrets_are_pinned_when_rlimit_allows() {
    if !memlock_headroom() {
        eprintln!("RLIMIT_MEMLOCK below 1 MiB: skipping pin assertions");
        return;
    }
    assert!(MasterKey::from_slice(&[1; MasterKey::LEN])
        .unwrap()
        .is_locked());
    assert!(Keyfile::from_slice(&[1; Keyfile::LEN]).unwrap().is_locked());
    assert!(SecretBytes::from_slice(b"hunter2").is_locked());
    assert!(SecretBytes::from_slice(b"").is_locked());
}
