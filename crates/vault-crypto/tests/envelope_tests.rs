//! ACC-TAMPER-01 (unit level): any single-bit flip anywhere in an ADR-0004 envelope is
//! rejected with the generic error, and no plaintext is produced

use vault_crypto::{
    decrypt, derive_key, encrypt, CryptoError, KdfParams, Keyfile, MasterKey, Nonce, Salt,
    SecretBytes,
};

const HEADER_LEN: usize = 73;
const PLAINTEXT: &[u8] = br#"{"records":[{"title":"root","password":"hunter2"}]}"#;

/// Test-local ADR-0004 v1 header; real serialization and parsing belong to vault-format
fn header(params: &KdfParams, salt: &Salt, nonce: &Nonce, ciphertext_len: usize) -> Vec<u8> {
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(b"PVAULT");
    header.extend_from_slice(&1u16.to_le_bytes());
    header.push(0); // Argon2id
    header.extend_from_slice(&params.memory_kib().to_le_bytes());
    header.extend_from_slice(&params.time_cost().to_le_bytes());
    header.extend_from_slice(&params.parallelism().to_le_bytes());
    header.extend_from_slice(salt.as_bytes());
    header.extend_from_slice(&7u64.to_le_bytes()); // revision counter
    header.extend_from_slice(nonce.as_bytes());
    header.extend_from_slice(&u32::try_from(ciphertext_len).unwrap().to_le_bytes());
    assert_eq!(header.len(), HEADER_LEN);
    header
}

fn u32_at(header: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap())
}

/// Derives a key with the cheapest allowed costs and seals `PLAINTEXT` into `header || body`
fn seal(passphrase: &SecretBytes, keyfile: Option<&Keyfile>) -> (MasterKey, Vec<u8>) {
    let params = KdfParams::new(KdfParams::MIN_MEMORY_KIB, 1, 1).unwrap();
    let salt = Salt::generate().unwrap();
    let nonce = Nonce::generate().unwrap();
    let key = derive_key(passphrase, keyfile, &salt, &params).unwrap();

    let mut envelope = header(&params, &salt, &nonce, PLAINTEXT.len());
    let body = encrypt(&key, &nonce, &envelope, PLAINTEXT).unwrap();
    envelope.extend_from_slice(&body);
    (key, envelope)
}

/// Opens with an already derived key: header bytes are the AAD, the nonce is read from them
fn open_with_key(key: &MasterKey, envelope: &[u8]) -> Result<SecretBytes, CryptoError> {
    if envelope.len() < HEADER_LEN {
        return Err(CryptoError::DecryptionFailure);
    }
    let (header, body) = envelope.split_at(HEADER_LEN);
    let nonce = Nonce::from_bytes(header[45..69].try_into().unwrap());
    decrypt(key, &nonce, header, body)
}

/// Opens the way the daemon will: costs and salt come from the (untrusted) header
fn open(
    passphrase: &SecretBytes,
    keyfile: Option<&Keyfile>,
    envelope: &[u8],
) -> Result<SecretBytes, CryptoError> {
    let header = &envelope[..HEADER_LEN];
    let params = KdfParams::new(u32_at(header, 9), u32_at(header, 13), u32_at(header, 17))?;
    let salt = Salt::from_bytes(header[21..37].try_into().unwrap());
    let key = derive_key(passphrase, keyfile, &salt, &params)?;
    open_with_key(&key, envelope)
}

fn credentials() -> (SecretBytes, Keyfile) {
    (
        SecretBytes::from_slice(b"correct horse battery staple"),
        Keyfile::from_slice(&[0x5C; Keyfile::LEN]).unwrap(),
    )
}

#[test]
fn every_single_bit_flip_is_rejected() {
    let (passphrase, keyfile) = credentials();
    let (key, envelope) = seal(&passphrase, Some(&keyfile));
    assert_eq!(
        open(&passphrase, Some(&keyfile), &envelope)
            .unwrap()
            .as_bytes(),
        PLAINTEXT
    );

    // Header, nonce, ciphertext and tag: every bit is covered by the AEAD tag
    for bit in 0..envelope.len() * 8 {
        let mut tampered = envelope.clone();
        tampered[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            open_with_key(&key, &tampered).unwrap_err(),
            CryptoError::DecryptionFailure,
            "flip of bit {bit} was accepted"
        );
    }
}

#[test]
fn tampered_kdf_header_fields_fail_closed() {
    let (passphrase, keyfile) = credentials();
    let (_, envelope) = seal(&passphrase, Some(&keyfile));
    assert!(open(&passphrase, Some(&keyfile), &envelope).is_ok());

    // A flipped salt bit re-derives a different key
    let mut tampered_salt = envelope.clone();
    tampered_salt[21] ^= 0x01;
    assert_eq!(
        open(&passphrase, Some(&keyfile), &tampered_salt).unwrap_err(),
        CryptoError::DecryptionFailure
    );

    // A flipped high memory-cost bit (+2^31 KiB) is rejected before any allocation
    let mut tampered_memory = envelope.clone();
    tampered_memory[12] ^= 0x80;
    assert_eq!(
        open(&passphrase, Some(&keyfile), &tampered_memory).unwrap_err(),
        CryptoError::KdfParamsFailure
    );
}

#[test]
fn wrong_passphrase_and_wrong_or_missing_keyfile_fail_identically() {
    let (passphrase, keyfile) = credentials();
    let (_, envelope) = seal(&passphrase, Some(&keyfile));
    assert_eq!(
        open(&passphrase, Some(&keyfile), &envelope)
            .unwrap()
            .as_bytes(),
        PLAINTEXT
    );

    let wrong_passphrase = SecretBytes::from_slice(b"correct horse battery stapler");
    let wrong_keyfile = Keyfile::from_slice(&[0x5D; Keyfile::LEN]).unwrap();
    let failures = [
        open(&wrong_passphrase, Some(&keyfile), &envelope),
        open(&passphrase, Some(&wrong_keyfile), &envelope),
        open(&passphrase, None, &envelope),
    ];
    for failure in failures {
        assert_eq!(failure.unwrap_err(), CryptoError::DecryptionFailure);
    }
}

#[test]
fn truncated_envelopes_are_rejected() {
    let key = MasterKey::from_slice(&[0x11; MasterKey::LEN]).unwrap();
    let params = KdfParams::new(KdfParams::MIN_MEMORY_KIB, 1, 1).unwrap();
    let nonce = Nonce::generate().unwrap();
    let mut envelope = header(&params, &Salt::generate().unwrap(), &nonce, PLAINTEXT.len());
    let body = encrypt(&key, &nonce, &envelope, PLAINTEXT).unwrap();
    envelope.extend_from_slice(&body);

    assert_eq!(
        open_with_key(&key, &envelope).unwrap().as_bytes(),
        PLAINTEXT
    );
    for len in 0..envelope.len() {
        assert_eq!(
            open_with_key(&key, &envelope[..len]).unwrap_err(),
            CryptoError::DecryptionFailure,
            "truncation to {len} bytes was accepted"
        );
    }
}
