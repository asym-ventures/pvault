//! AC-2 / AC-3: the payload codec follows the ADR-0005 rev 0.2.0 wire layout, is
//! deterministic and canonical, and rejects truncated, forged, non-canonical, bit-flipped
//! and random input without panicking (`ACC-MALFORM-01` unit level)

mod common;

use common::{sample_container, zs, Wire, XorShift};
use vault_crypto::MAX_PAYLOAD_LEN;
use vault_format::{
    decode, encode, FormatError, HashAlgorithm, Hashes, Notes, Record, RecordPayload, SecretTag,
    Secrets, VaultContainer, SCHEMA_VERSION,
};
use zeroize::Zeroizing;

fn single(payload: RecordPayload) -> VaultContainer {
    VaultContainer {
        next_id: 2,
        records: vec![Record {
            id: 1,
            title: zs("t"),
            created_at: 10,
            updated_at: 20,
            payload,
        }],
    }
}

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// Anything `decode` accepts must be the unique encoding of what it decoded to
fn assert_canonical_if_accepted(bytes: &[u8]) -> bool {
    match decode(bytes) {
        Ok(container) => {
            assert_eq!(encode(&container).unwrap().as_bytes(), bytes);
            true
        }
        Err(_) => false,
    }
}

#[test]
fn schema_version_is_one() {
    assert_eq!(SCHEMA_VERSION, 1);
    assert_eq!(VaultContainer::new().next_id, 1);
    assert!(VaultContainer::new().records.is_empty());
}

#[test]
fn every_variant_round_trips() {
    let encoded = encode(&sample_container()).unwrap();
    assert_eq!(decode(encoded.as_bytes()).unwrap(), sample_container());
}

#[test]
fn empty_container_round_trips() {
    let container = VaultContainer {
        next_id: 0,
        records: Vec::new(),
    };
    let encoded = encode(&container).unwrap();
    assert_eq!(encoded.as_bytes(), Wire::container(0, 0).0);
    assert_eq!(decode(encoded.as_bytes()).unwrap(), container);
}

#[test]
fn golden_vector_is_stable() {
    let container = VaultContainer {
        next_id: 2,
        records: vec![Record {
            id: 1,
            title: zs("t"),
            created_at: 0x10,
            updated_at: 0x20,
            payload: RecordPayload::Notes(Notes { content: zs("hi") }),
        }],
    };
    let expected = hex("0100 0200000000000000 01000000
         0100000000000000 1000000000000000 2000000000000000
         01000000 74 04 02000000 6869");
    assert_eq!(encode(&container).unwrap().as_bytes(), expected);
    assert_eq!(decode(&expected).unwrap(), container);
}

#[test]
fn wire_layout_matches_specification() {
    let expected = Wire::container(9, 5)
        // Credentials: url present, notes absent
        .u64(1)
        .u64(1_700_000_000)
        .u64(1_700_000_100)
        .str("s3cr3t bank")
        .u8(1)
        .str("s3cr3t-service")
        .str("s3cr3t-user")
        .str("s3cr3t-pässwörd ✓")
        .some("s3cr3t.example.org")
        .none()
        // Secrets: tag ApiKey = 0
        .u64(2)
        .u64(1_700_000_200)
        .u64(1_700_000_200)
        .str("s3cr3t api")
        .u8(2)
        .str("s3cr3t-id")
        .str("s3cr3t-api-key")
        .u8(0)
        // Hashes: algorithm Other = 255 + name, salt present
        .u64(3)
        .u64(1_700_000_300)
        .u64(1_600_000_000)
        .str("s3cr3t iso")
        .u8(3)
        .str("s3cr3t.iso")
        .str("s3cr3t-digest")
        .u8(0xFF)
        .str("s3cr3t-algo")
        .some("s3cr3t-salt")
        // Notes
        .u64(5)
        .u64(0)
        .u64(u64::MAX)
        .str("s3cr3t note")
        .u8(4)
        .str("s3cr3t\nmulti-line note")
        // ItemSet: url absent, notes present, keys ascending
        .u64(8)
        .u64(1_700_000_500)
        .u64(1_700_000_600)
        .str("s3cr3t set")
        .u8(5)
        .str("s3cr3t-recovery")
        .none()
        .some("s3cr3t-notes")
        .u32(3)
        .u32(0)
        .str("s3cr3t-first")
        .u32(7)
        .str("s3cr3t")
        .u32(u32::MAX)
        .str("s3cr3t-last")
        .0;
    assert_eq!(encode(&sample_container()).unwrap().as_bytes(), expected);
}

#[test]
fn secret_tag_wire_ids_are_fixed() {
    let tags = [
        (SecretTag::ApiKey, 0),
        (SecretTag::PrivateKey, 1),
        (SecretTag::SeedPhrase, 2),
        (SecretTag::RecoveryCode, 3),
        (SecretTag::Custom, 4),
    ];
    for (tag, id) in tags {
        let container = single(RecordPayload::Secrets(Secrets {
            identifier: zs(""),
            secret_value: zs(""),
            tag,
        }));
        let encoded = encode(&container).unwrap();
        assert_eq!(encoded.as_bytes().last(), Some(&id), "{tag:?}");
        assert_eq!(decode(encoded.as_bytes()).unwrap(), container);
    }
}

#[test]
fn hash_algorithm_wire_ids_are_fixed() {
    let algorithms: [(HashAlgorithm, &[u8]); 10] = [
        (HashAlgorithm::Md5, &[0]),
        (HashAlgorithm::Sha1, &[1]),
        (HashAlgorithm::Sha256, &[2]),
        (HashAlgorithm::Sha384, &[3]),
        (HashAlgorithm::Sha512, &[4]),
        (HashAlgorithm::Sha3_256, &[5]),
        (HashAlgorithm::Sha3_512, &[6]),
        (HashAlgorithm::Blake2b, &[7]),
        (HashAlgorithm::Blake3, &[8]),
        (
            HashAlgorithm::Other(zs("K12")),
            &[0xFF, 3, 0, 0, 0, b'K', b'1', b'2'],
        ),
    ];
    for (algorithm, wire) in algorithms {
        let container = single(RecordPayload::Hashes(Hashes {
            target_name: zs(""),
            hash_value: zs(""),
            algorithm,
            salt: None,
        }));
        let encoded = encode(&container).unwrap();
        // Algorithm bytes, then the absent-salt byte
        let tail = &encoded.as_bytes()[encoded.len() - wire.len() - 1..];
        assert_eq!(&tail[..wire.len()], wire);
        assert_eq!(tail[wire.len()], 0);
        assert_eq!(decode(encoded.as_bytes()).unwrap(), container);
    }
}

#[test]
fn encoding_is_deterministic() {
    let first = encode(&sample_container()).unwrap();
    let second = encode(&sample_container()).unwrap();
    assert_eq!(first.as_bytes(), second.as_bytes());

    let reencoded = encode(&decode(first.as_bytes()).unwrap()).unwrap();
    assert_eq!(reencoded.as_bytes(), first.as_bytes());
}

#[test]
fn every_truncation_is_rejected() {
    let encoded = encode(&sample_container()).unwrap();
    let bytes = encoded.as_bytes();
    for len in 0..bytes.len() {
        assert!(
            decode(&bytes[..len]).is_err(),
            "prefix of length {len} accepted"
        );
    }
}

#[test]
fn trailing_bytes_are_rejected() {
    let mut bytes = encode(&sample_container()).unwrap().as_bytes().to_vec();
    bytes.push(0);
    assert_eq!(decode(&bytes), Err(FormatError::MalformedPayload));
}

#[test]
fn unsupported_schema_versions_are_rejected() {
    for version in [0u16, 2, 0x0100, u16::MAX] {
        let bytes = Wire::default().u16(version).u64(1).u32(0).0;
        assert_eq!(decode(&bytes), Err(FormatError::UnsupportedSchemaVersion));
    }
}

#[test]
fn canonical_controls_are_accepted() {
    let controls = [
        Wire::container(2, 1).note(1, "a").0,
        Wire::container(u64::MAX, 2)
            .note(0, "a")
            .note(u64::MAX - 1, "b")
            .0,
        Wire::container(2, 1)
            .record(1, "t", 1)
            .str("s")
            .str("u")
            .str("p")
            .some("url")
            .none()
            .0,
        Wire::container(2, 1)
            .record(1, "t", 5)
            .str("s")
            .none()
            .none()
            .u32(2)
            .u32(4)
            .str("a")
            .u32(5)
            .str("b")
            .0,
        Wire::container(2, 1).record(1, "ü", 4).str("✓").0,
    ];
    for bytes in controls {
        assert!(assert_canonical_if_accepted(&bytes), "{bytes:02x?}");
    }
}

#[test]
fn non_canonical_and_invalid_payloads_are_rejected() {
    let rejected = [
        ("empty input", Vec::new()),
        (
            "unknown kind 0",
            Wire::container(2, 1).record(1, "t", 0).str("x").0,
        ),
        (
            "unknown kind 6",
            Wire::container(2, 1).record(1, "t", 6).str("x").0,
        ),
        (
            "unknown kind 255",
            Wire::container(2, 1).record(1, "t", 255).str("x").0,
        ),
        (
            "presence byte 2",
            Wire::container(2, 1)
                .record(1, "t", 1)
                .str("s")
                .str("u")
                .str("p")
                .u8(2)
                .str("url")
                .none()
                .0,
        ),
        (
            "unknown secret tag",
            Wire::container(2, 1)
                .record(1, "t", 2)
                .str("i")
                .str("v")
                .u8(5)
                .0,
        ),
        (
            "unknown hash algorithm",
            Wire::container(2, 1)
                .record(1, "t", 3)
                .str("n")
                .str("h")
                .u8(9)
                .none()
                .0,
        ),
        (
            "invalid UTF-8",
            Wire::container(2, 1)
                .record(1, "t", 4)
                .u32(2)
                .raw(&[0xC3, 0x28])
                .0,
        ),
        (
            "UTF-16 surrogate",
            Wire::container(2, 1)
                .record(1, "t", 4)
                .u32(3)
                .raw(&[0xED, 0xA0, 0x80])
                .0,
        ),
        (
            "duplicate ids",
            Wire::container(5, 2).note(1, "a").note(1, "b").0,
        ),
        (
            "descending ids",
            Wire::container(5, 2).note(2, "a").note(1, "b").0,
        ),
        ("id equal to next_id", Wire::container(1, 1).note(1, "a").0),
        ("id above next_id", Wire::container(1, 1).note(3, "a").0),
        (
            "duplicate set keys",
            Wire::container(2, 1)
                .record(1, "t", 5)
                .str("s")
                .none()
                .none()
                .u32(2)
                .u32(4)
                .str("a")
                .u32(4)
                .str("b")
                .0,
        ),
        (
            "descending set keys",
            Wire::container(2, 1)
                .record(1, "t", 5)
                .str("s")
                .none()
                .none()
                .u32(2)
                .u32(5)
                .str("a")
                .u32(4)
                .str("b")
                .0,
        ),
        ("record beyond count", Wire::container(2, 0).note(1, "a").0),
        ("trailing byte", Wire::container(2, 1).note(1, "a").u8(0).0),
    ];
    for (case, bytes) in rejected {
        assert_eq!(decode(&bytes), Err(FormatError::MalformedPayload), "{case}");
    }
}

#[test]
fn forged_lengths_and_counts_are_rejected() {
    let rejected = [
        (
            "record count u32::MAX",
            Wire::container(2, u32::MAX).note(1, "a").0,
        ),
        (
            "record count beyond input",
            Wire::container(9, 3).note(1, "a").note(2, "b").0,
        ),
        (
            "title length u32::MAX",
            Wire::container(2, 1)
                .u64(1)
                .u64(0)
                .u64(0)
                .u32(u32::MAX)
                .raw(&[b'a'; 64])
                .0,
        ),
        (
            "string one byte past input",
            Wire::container(2, 1)
                .record(1, "t", 4)
                .u32(6)
                .raw(b"abcde")
                .0,
        ),
        (
            "set count u32::MAX",
            Wire::container(2, 1)
                .record(1, "t", 5)
                .str("s")
                .none()
                .none()
                .u32(u32::MAX)
                .u32(0)
                .str("a")
                .0,
        ),
    ];
    for (case, bytes) in rejected {
        assert_eq!(decode(&bytes), Err(FormatError::MalformedPayload), "{case}");
    }
}

#[test]
fn bit_flips_never_panic_and_accepted_flips_stay_canonical() {
    let encoded = encode(&sample_container()).unwrap();
    let bytes = encoded.as_bytes();
    let mut rejected = 0;
    for bit in 0..bytes.len() * 8 {
        let mut flipped = bytes.to_vec();
        flipped[bit / 8] ^= 1 << (bit % 8);
        if !assert_canonical_if_accepted(&flipped) {
            rejected += 1;
        }
    }
    // Inside the AEAD most flips are caught by the tag; here only structure is checked, and
    // flips in lengths, tags, kinds, presence bytes and ordering must all be rejected
    assert!(rejected > bytes.len(), "only {rejected} flips rejected");
}

#[test]
fn random_mutations_never_panic_and_accepted_inputs_stay_canonical() {
    let encoded = encode(&sample_container()).unwrap();
    let bytes = encoded.as_bytes();
    let mut rng = XorShift::new(0x5EED_0003);
    for _ in 0..3_000 {
        let mut mutated = bytes.to_vec();
        for _ in 0..=rng.below(4) {
            let index = rng.below(mutated.len());
            mutated[index] = rng.bytes(1)[0];
        }
        if rng.below(4) == 0 {
            mutated.truncate(mutated.len() - rng.below(8));
        }
        assert_canonical_if_accepted(&mutated);
    }
}

#[test]
fn random_noise_never_panics_and_accepted_noise_stays_canonical() {
    let mut rng = XorShift::new(0x5EED_0004);
    for _ in 0..3_000 {
        let len = rng.below(256);
        assert_canonical_if_accepted(&rng.bytes(len));

        // Valid preamble, random body, to reach the record decoder
        let count = u32::try_from(rng.below(4)).unwrap();
        let mut bytes = Wire::container(u64::MAX, count).0;
        bytes.extend_from_slice(&rng.bytes(len));
        assert_canonical_if_accepted(&bytes);
    }
}

#[test]
fn encode_rejects_id_invariant_violations() {
    let note = |id| Record {
        id,
        title: zs("t"),
        created_at: 0,
        updated_at: 0,
        payload: RecordPayload::Notes(Notes { content: zs("") }),
    };
    let invalid = [
        (5, vec![note(1), note(1)]),
        (5, vec![note(2), note(1)]),
        (1, vec![note(1)]),
        (0, vec![note(0)]),
    ];
    for (next_id, records) in invalid {
        let container = VaultContainer { next_id, records };
        assert!(matches!(
            encode(&container),
            Err(FormatError::InvalidContainer)
        ));
    }
}

#[test]
fn encode_enforces_the_64_mib_bound_exactly() {
    // Preamble (14) + id and timestamps (24) + title "t" (4 + 1) + kind (1) + note length (4)
    let overhead = 14 + 24 + 5 + 1 + 4;
    let note_of = |content_len: usize| {
        single(RecordPayload::Notes(Notes {
            content: Zeroizing::new("x".repeat(content_len)),
        }))
    };

    let fits = encode(&note_of(MAX_PAYLOAD_LEN - overhead)).unwrap();
    assert_eq!(fits.len(), MAX_PAYLOAD_LEN);
    drop(fits);

    assert!(matches!(
        encode(&note_of(MAX_PAYLOAD_LEN - overhead + 1)),
        Err(FormatError::PayloadTooLarge)
    ));
}

#[test]
fn decode_rejects_payloads_above_the_64_mib_bound() {
    let mut oversized = Wire::container(0, 0).0;
    oversized.resize(MAX_PAYLOAD_LEN + 1, 0);
    assert_eq!(decode(&oversized), Err(FormatError::PayloadTooLarge));
}
