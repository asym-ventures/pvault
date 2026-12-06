//! AC-2: XChaCha20-Poly1305 with authenticated header AAD and a generic failure mode

use std::collections::HashSet;

use serde::Deserialize;
use vault_crypto::{
    decrypt, encrypt, CryptoError, MasterKey, Nonce, Salt, MAX_PAYLOAD_LEN, TAG_LEN,
};

const AAD: &[u8] = b"PVAULT header stand-in";

#[derive(Deserialize)]
struct Vectors {
    xchacha20poly1305: Vec<AeadVector>,
}

#[derive(Deserialize)]
struct AeadVector {
    name: String,
    key_hex: String,
    nonce_hex: String,
    aad_hex: String,
    plaintext_hex: String,
    ciphertext_hex: String,
    tag_hex: String,
}

fn vectors() -> Vec<AeadVector> {
    serde_json::from_str::<Vectors>(include_str!("vectors/crypto_vectors.json"))
        .expect("crypto_vectors.json is valid")
        .xchacha20poly1305
}

fn fixture() -> (MasterKey, Nonce) {
    (
        MasterKey::from_slice(&[0x42; MasterKey::LEN]).unwrap(),
        Nonce::from_bytes([0x24; Nonce::LEN]),
    )
}

#[test]
fn xchacha20poly1305_known_answer_vectors() {
    let vectors = vectors();
    assert!(!vectors.is_empty());
    for vector in vectors {
        let key = MasterKey::from_slice(&hex::decode(&vector.key_hex).unwrap()).unwrap();
        let nonce = Nonce::from_bytes(hex::decode(&vector.nonce_hex).unwrap().try_into().unwrap());
        let aad = hex::decode(&vector.aad_hex).unwrap();
        let plaintext = hex::decode(&vector.plaintext_hex).unwrap();
        let expected = [vector.ciphertext_hex.as_str(), vector.tag_hex.as_str()].concat();

        let sealed = encrypt(&key, &nonce, &aad, &plaintext).unwrap();
        assert_eq!(hex::encode(&sealed), expected, "{}", vector.name);

        let opened = decrypt(&key, &nonce, &aad, &hex::decode(&expected).unwrap()).unwrap();
        assert_eq!(opened.as_bytes(), plaintext.as_slice(), "{}", vector.name);
    }
}

#[test]
fn roundtrip_appends_tag_and_supports_empty_payload() {
    let (key, nonce) = fixture();
    for plaintext in [&b""[..], b"x", &[0xAB; 4096][..]] {
        let sealed = encrypt(&key, &nonce, AAD, plaintext).unwrap();
        assert_eq!(sealed.len(), plaintext.len() + TAG_LEN);
        assert_eq!(
            decrypt(&key, &nonce, AAD, &sealed).unwrap().as_bytes(),
            plaintext
        );
    }
}

#[test]
fn header_aad_is_authenticated() {
    let (key, nonce) = fixture();
    let sealed = encrypt(&key, &nonce, AAD, b"secret").unwrap();
    for aad in [&b""[..], b"PVAULT header stand-ip", &[AAD, b"\0"].concat()] {
        assert_eq!(
            decrypt(&key, &nonce, aad, &sealed).unwrap_err(),
            CryptoError::DecryptionFailure
        );
    }
}

#[test]
fn wrong_key_or_nonce_fails_generically() {
    let (key, nonce) = fixture();
    let sealed = encrypt(&key, &nonce, AAD, b"secret").unwrap();
    let other_key = MasterKey::from_slice(&[0x43; MasterKey::LEN]).unwrap();
    let other_nonce = Nonce::from_bytes([0x25; Nonce::LEN]);

    assert_eq!(
        decrypt(&other_key, &nonce, AAD, &sealed).unwrap_err(),
        CryptoError::DecryptionFailure
    );
    assert_eq!(
        decrypt(&key, &other_nonce, AAD, &sealed).unwrap_err(),
        CryptoError::DecryptionFailure
    );
}

#[test]
fn truncated_or_extended_input_fails_generically() {
    let (key, nonce) = fixture();
    let sealed = encrypt(&key, &nonce, AAD, b"secret").unwrap();
    for len in 0..sealed.len() {
        assert_eq!(
            decrypt(&key, &nonce, AAD, &sealed[..len]).unwrap_err(),
            CryptoError::DecryptionFailure,
            "truncated to {len} bytes"
        );
    }
    let extended = [sealed.as_slice(), &[0]].concat();
    assert_eq!(
        decrypt(&key, &nonce, AAD, &extended).unwrap_err(),
        CryptoError::DecryptionFailure
    );
}

#[test]
fn payload_bound_is_enforced() {
    let (key, nonce) = fixture();
    let oversized = vec![0u8; MAX_PAYLOAD_LEN + 1];
    assert_eq!(
        encrypt(&key, &nonce, AAD, &oversized).unwrap_err(),
        CryptoError::PayloadLengthFailure
    );

    // Oversized input is indistinguishable from tampering (ADR-0004)
    let oversized_sealed = vec![0u8; MAX_PAYLOAD_LEN + 1 + TAG_LEN];
    assert_eq!(
        decrypt(&key, &nonce, AAD, &oversized_sealed).unwrap_err(),
        CryptoError::DecryptionFailure
    );
}

#[test]
fn generated_nonces_and_salts_are_unique() {
    let nonces: HashSet<[u8; Nonce::LEN]> = (0..256)
        .map(|_| *Nonce::generate().unwrap().as_bytes())
        .collect();
    let salts: HashSet<[u8; Salt::LEN]> = (0..256)
        .map(|_| *Salt::generate().unwrap().as_bytes())
        .collect();
    assert_eq!(nonces.len(), 256);
    assert_eq!(salts.len(), 256);
}
