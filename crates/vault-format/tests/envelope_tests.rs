//! AC-1 / AC-3: whole-file envelopes are length-exact, authenticated end to end, and every
//! truncated, padded, bit-flipped, noisy or forged file is rejected without a panic or a
//! partial container (`ACC-TAMPER-01`, `ACC-MALFORM-01` unit level, `SEC-TAMPER-001`)

mod common;

use common::{kdf_params, key, salt, sample_container, Wire, XorShift};
use vault_crypto::{encrypt, MasterKey, Nonce, TAG_LEN};
use vault_format::{encode, seal, Envelope, FormatError, VaultContainer, VaultHeader, HEADER_LEN};

fn open(file: &[u8], key: &MasterKey) -> Result<VaultContainer, FormatError> {
    Envelope::parse(file)?.open(key)
}

fn sealed_sample() -> Vec<u8> {
    seal(&key(), &kdf_params(), &salt(), 42, &sample_container()).unwrap()
}

/// Seals arbitrary plaintext under a valid header, as a writer holding the key could
fn seal_raw(plaintext: &[u8]) -> Vec<u8> {
    let nonce = Nonce::from_bytes([0x33; Nonce::LEN]);
    let header = VaultHeader::new(
        kdf_params(),
        salt(),
        1,
        nonce,
        u32::try_from(plaintext.len()).unwrap(),
    )
    .unwrap();
    let aad = header.to_bytes();
    let mut file = aad.to_vec();
    file.extend_from_slice(&encrypt(&key(), &nonce, &aad, plaintext).unwrap());
    file
}

#[test]
fn seal_then_open_round_trips() {
    let file = sealed_sample();
    assert_eq!(open(&file, &key()).unwrap(), sample_container());
}

#[test]
fn sealed_file_follows_adr_0004_layout() {
    let file = sealed_sample();
    let payload_len = encode(&sample_container()).unwrap().len();

    assert_eq!(file.len(), HEADER_LEN + payload_len + TAG_LEN);
    let header = VaultHeader::parse(&file).unwrap();
    assert_eq!(header.ciphertext_len() as usize, payload_len);
    assert_eq!(header.to_bytes().as_slice(), &file[..HEADER_LEN]);
}

#[test]
fn header_is_readable_without_the_key() {
    let file = sealed_sample();
    let envelope = Envelope::parse(&file).unwrap();
    let header = envelope.header();

    assert_eq!(header.revision(), 42);
    assert_eq!(header.kdf_params(), &kdf_params());
    assert_eq!(header.salt(), &salt());
}

#[test]
fn every_seal_uses_a_fresh_nonce() {
    let first = sealed_sample();
    let second = sealed_sample();
    assert_ne!(
        VaultHeader::parse(&first).unwrap().nonce(),
        VaultHeader::parse(&second).unwrap().nonce()
    );
    assert_ne!(first[HEADER_LEN..], second[HEADER_LEN..]);
}

#[test]
fn wrong_key_fails_authentication() {
    let file = sealed_sample();
    let wrong = MasterKey::from_slice(&[0xA4; MasterKey::LEN]).unwrap();
    assert_eq!(open(&file, &wrong), Err(FormatError::AuthenticationFailure));
}

#[test]
fn every_single_bit_flip_is_rejected() {
    let file = sealed_sample();
    let key = key();
    for bit in 0..file.len() * 8 {
        let mut tampered = file.clone();
        tampered[bit / 8] ^= 1 << (bit % 8);
        assert!(
            open(&tampered, &key).is_err(),
            "bit {bit} (byte {}) flip accepted",
            bit / 8
        );
    }
}

#[test]
fn header_field_flips_fail_with_the_expected_error() {
    let file = sealed_sample();
    let key = key();
    let flip = |byte: usize| {
        let mut tampered = file.clone();
        tampered[byte] ^= 0x01;
        open(&tampered, &key)
    };
    assert_eq!(flip(0), Err(FormatError::BadMagic));
    assert_eq!(flip(6), Err(FormatError::UnsupportedVersion));
    assert_eq!(flip(8), Err(FormatError::UnsupportedKdf));
    // In-bounds changes to authenticated fields are caught by the tag
    assert_eq!(flip(13), Err(FormatError::AuthenticationFailure));
    assert_eq!(flip(21), Err(FormatError::AuthenticationFailure));
    assert_eq!(flip(37), Err(FormatError::AuthenticationFailure));
    assert_eq!(flip(45), Err(FormatError::AuthenticationFailure));
    assert_eq!(flip(69), Err(FormatError::LengthMismatch));
}

#[test]
fn truncated_and_padded_files_are_rejected() {
    let file = sealed_sample();
    let key = key();
    for len in 0..file.len() {
        let expected = if len < HEADER_LEN {
            FormatError::Truncated
        } else {
            FormatError::LengthMismatch
        };
        assert_eq!(open(&file[..len], &key), Err(expected), "length {len}");
    }

    let mut padded = file.clone();
    padded.push(0);
    assert_eq!(open(&padded, &key), Err(FormatError::LengthMismatch));
}

#[test]
fn length_field_cannot_claim_more_than_the_file_holds() {
    let mut file = sealed_sample();
    file[69..73].copy_from_slice(&vault_format::MAX_CIPHERTEXT_LEN.to_le_bytes());
    assert_eq!(open(&file, &key()), Err(FormatError::LengthMismatch));
}

#[test]
fn random_noise_is_rejected() {
    let mut rng = XorShift::new(0x5EED_0001);
    let key = key();
    for _ in 0..2_000 {
        let len = rng.below(512);
        let noise = rng.bytes(len);
        assert!(
            open(&noise, &key).is_err(),
            "noise of length {len} accepted"
        );
    }
}

#[test]
fn random_header_fields_behind_a_valid_prefix_are_rejected() {
    // Magic, version and KDF ID fixed so the costs, length and body are what is fuzzed
    let mut rng = XorShift::new(0x5EED_0005);
    let key = key();
    let prefix = Wire::default().raw(b"PVAULT").u16(1).u8(0).0;
    for _ in 0..5_000 {
        let mut file = prefix.clone();
        let len = rng.below(256);
        file.extend_from_slice(&rng.bytes(len));
        assert!(
            open(&file, &key).is_err(),
            "fuzzed file of length {len} accepted"
        );
    }
}

#[test]
fn random_bodies_under_a_valid_header_fail_authentication() {
    let mut rng = XorShift::new(0x5EED_0002);
    let key = key();
    for _ in 0..500 {
        let ciphertext_len = rng.below(256);
        let header = VaultHeader::new(
            kdf_params(),
            salt(),
            rng.next_u64(),
            Nonce::from_bytes([0x44; Nonce::LEN]),
            u32::try_from(ciphertext_len).unwrap(),
        )
        .unwrap();
        let mut file = header.to_bytes().to_vec();
        file.extend_from_slice(&rng.bytes(ciphertext_len + TAG_LEN));
        assert_eq!(open(&file, &key), Err(FormatError::AuthenticationFailure));
    }
}

#[test]
fn authentic_but_malformed_payloads_are_rejected() {
    let key = key();
    // Empty ciphertext: in bounds for the header, but not a container
    assert_eq!(
        open(&seal_raw(b""), &key),
        Err(FormatError::MalformedPayload)
    );
    assert_eq!(
        open(
            &seal_raw(&Wire::default().u16(1).raw(b"not a vault payload").0),
            &key
        ),
        Err(FormatError::MalformedPayload)
    );
    assert_eq!(
        open(&seal_raw(&Wire::default().u16(2).u64(1).u32(0).0), &key),
        Err(FormatError::UnsupportedSchemaVersion)
    );
    // A valid record followed by a truncated one yields nothing, not the first record
    let partial = Wire::container(10, 2)
        .note(1, "kept?")
        .u64(2)
        .u64(10)
        .u64(20)
        .u32(1_000)
        .raw(&[b'x'; 40])
        .0;
    assert_eq!(
        open(&seal_raw(&partial), &key),
        Err(FormatError::MalformedPayload)
    );
}

#[test]
fn seal_rejects_containers_that_break_id_invariants() {
    let mut container = sample_container();
    container.next_id = 8;
    assert_eq!(
        seal(&key(), &kdf_params(), &salt(), 1, &container),
        Err(FormatError::InvalidContainer)
    );
}
