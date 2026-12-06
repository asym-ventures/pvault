//! AC-1: Argon2id bounds validation, keyfile mixing and known-answer vectors

use serde::Deserialize;
use vault_crypto::{derive_key, CryptoError, KdfParams, Keyfile, Salt, SecretBytes};

const MIN_M: u32 = KdfParams::MIN_MEMORY_KIB;
const MAX_M: u32 = KdfParams::MAX_MEMORY_KIB;

#[derive(Deserialize)]
struct Vectors {
    argon2id: Vec<Argon2idVector>,
}

#[derive(Deserialize)]
struct Argon2idVector {
    name: String,
    passphrase_hex: String,
    salt_hex: String,
    keyfile_hex: Option<String>,
    memory_kib: u32,
    time_cost: u32,
    parallelism: u32,
    key_hex: String,
}

fn vectors() -> Vec<Argon2idVector> {
    serde_json::from_str::<Vectors>(include_str!("vectors/crypto_vectors.json"))
        .expect("crypto_vectors.json is valid")
        .argon2id
}

#[test]
fn bounds_match_adr_0004() {
    assert_eq!(MIN_M, 19 * 1024);
    assert_eq!(MAX_M, 2 * 1024 * 1024);
    assert_eq!(
        (KdfParams::MIN_TIME_COST, KdfParams::MAX_TIME_COST),
        (1, 64)
    );
    assert_eq!(
        (KdfParams::MIN_PARALLELISM, KdfParams::MAX_PARALLELISM),
        (1, 16)
    );
}

#[test]
fn params_accept_inclusive_bounds() {
    for (m, t, p) in [
        (MIN_M, 1, 1),
        (MAX_M, 64, 16),
        (MIN_M, 64, 1),
        (MAX_M, 1, 16),
    ] {
        let params = KdfParams::new(m, t, p).expect("in-bounds params");
        assert_eq!(
            (
                params.memory_kib(),
                params.time_cost(),
                params.parallelism()
            ),
            (m, t, p)
        );
    }
}

#[test]
fn params_reject_out_of_bounds_before_allocating() {
    // u32::MAX KiB is ~4 TiB: reaching an allocation would abort the test process
    let cases = [
        (MIN_M - 1, 1, 1),
        (MAX_M + 1, 1, 1),
        (0, 1, 1),
        (u32::MAX, 1, 1),
        (MIN_M, 0, 1),
        (MIN_M, 65, 1),
        (MIN_M, u32::MAX, 1),
        (MIN_M, 1, 0),
        (MIN_M, 1, 17),
        (MIN_M, 1, u32::MAX),
    ];
    for (m, t, p) in cases {
        assert_eq!(
            KdfParams::new(m, t, p),
            Err(CryptoError::KdfParamsFailure),
            "m={m} t={t} p={p} accepted"
        );
    }
}

#[test]
fn argon2id_known_answer_vectors() {
    let vectors = vectors();
    assert!(!vectors.is_empty());
    for vector in vectors {
        let passphrase = SecretBytes::from_slice(&hex::decode(&vector.passphrase_hex).unwrap());
        let keyfile = vector
            .keyfile_hex
            .as_deref()
            .map(|keyfile| Keyfile::from_slice(&hex::decode(keyfile).unwrap()).unwrap());
        let salt = Salt::from_bytes(hex::decode(&vector.salt_hex).unwrap().try_into().unwrap());
        let params = KdfParams::new(vector.memory_kib, vector.time_cost, vector.parallelism)
            .expect("vector params are in bounds");

        let key = derive_key(&passphrase, keyfile.as_ref(), &salt, &params).unwrap();
        assert_eq!(
            hex::encode(key.as_bytes()),
            vector.key_hex,
            "{}",
            vector.name
        );
    }
}
