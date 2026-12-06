//! AC-1: the 73-byte ADR-0004 header serializes at the documented offsets and rejects every
//! out-of-bounds field (Threat Model Scenario 3, `ACC-MALFORM-01` unit level)

mod common;

use vault_crypto::{KdfParams, Nonce, Salt, MAX_PAYLOAD_LEN};
use vault_format::{FormatError, VaultHeader, HEADER_LEN, MAX_CIPHERTEXT_LEN};

/// ADR-0004 table written out field by field, independent of `VaultHeader::to_bytes`
fn header_bytes(memory: u32, time: u32, parallelism: u32, ciphertext_len: u32) -> Vec<u8> {
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(b"PVAULT");
    header.extend_from_slice(&1u16.to_le_bytes());
    header.push(0);
    header.extend_from_slice(&memory.to_le_bytes());
    header.extend_from_slice(&time.to_le_bytes());
    header.extend_from_slice(&parallelism.to_le_bytes());
    header.extend_from_slice(&[0x11; 16]);
    header.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
    header.extend_from_slice(&[0x22; 24]);
    header.extend_from_slice(&ciphertext_len.to_le_bytes());
    assert_eq!(header.len(), HEADER_LEN);
    header
}

fn valid_header() -> Vec<u8> {
    header_bytes(KdfParams::MIN_MEMORY_KIB, 3, 4, 1234)
}

/// Reinterprets a negative 32-bit value the way a hostile writer would store it
fn negative(value: i32) -> u32 {
    u32::from_le_bytes(value.to_le_bytes())
}

#[test]
fn constants_match_adr_0004() {
    assert_eq!(HEADER_LEN, 73);
    assert_eq!(MAX_CIPHERTEXT_LEN, 64 * 1024 * 1024);
    assert_eq!(MAX_CIPHERTEXT_LEN as usize, MAX_PAYLOAD_LEN);
}

#[test]
fn serialization_matches_adr_0004_offsets() {
    let header = VaultHeader::new(
        KdfParams::new(0x0004_C000, 0x40, 0x10).unwrap(),
        Salt::from_bytes([0x11; 16]),
        0x0102_0304_0506_0708,
        Nonce::from_bytes([0x22; 24]),
        0x0400_0000,
    )
    .unwrap();
    let bytes = header.to_bytes();

    assert_eq!(&bytes[0..6], b"PVAULT");
    assert_eq!(&bytes[6..8], &[1, 0]);
    assert_eq!(bytes[8], 0);
    assert_eq!(&bytes[9..13], &[0x00, 0xC0, 0x04, 0x00]);
    assert_eq!(&bytes[13..17], &[0x40, 0, 0, 0]);
    assert_eq!(&bytes[17..21], &[0x10, 0, 0, 0]);
    assert_eq!(&bytes[21..37], &[0x11; 16]);
    assert_eq!(&bytes[37..45], &[8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(&bytes[45..69], &[0x22; 24]);
    assert_eq!(&bytes[69..73], &[0, 0, 0, 4]);
    assert_eq!(
        bytes.as_slice(),
        header_bytes(0x0004_C000, 0x40, 0x10, 0x0400_0000)
    );
}

#[test]
fn parse_reads_every_field_and_round_trips() {
    let bytes = valid_header();
    let header = VaultHeader::parse(&bytes).unwrap();

    assert_eq!(header.kdf_params().memory_kib(), KdfParams::MIN_MEMORY_KIB);
    assert_eq!(header.kdf_params().time_cost(), 3);
    assert_eq!(header.kdf_params().parallelism(), 4);
    assert_eq!(header.salt().as_bytes(), &[0x11; 16]);
    assert_eq!(header.revision(), 0x0102_0304_0506_0708);
    assert_eq!(header.nonce().as_bytes(), &[0x22; 24]);
    assert_eq!(header.ciphertext_len(), 1234);
    assert_eq!(header.to_bytes().as_slice(), bytes);
}

#[test]
fn parse_ignores_bytes_after_the_header() {
    let mut bytes = valid_header();
    let expected = VaultHeader::parse(&bytes).unwrap();
    bytes.extend_from_slice(&[0xEE; 40]);
    assert_eq!(VaultHeader::parse(&bytes).unwrap(), expected);
}

#[test]
fn truncated_headers_are_rejected() {
    let bytes = valid_header();
    for len in 0..HEADER_LEN {
        assert_eq!(
            VaultHeader::parse(&bytes[..len]),
            Err(FormatError::Truncated),
            "length {len}"
        );
    }
}

#[test]
fn wrong_magic_is_rejected() {
    for index in 0..6 {
        let mut bytes = valid_header();
        bytes[index] ^= 0x20;
        assert_eq!(VaultHeader::parse(&bytes), Err(FormatError::BadMagic));
    }
    let zeroed = [0u8; HEADER_LEN];
    assert_eq!(VaultHeader::parse(&zeroed), Err(FormatError::BadMagic));
}

#[test]
fn unsupported_format_versions_are_rejected() {
    for version in [0u16, 2, 0x0100, u16::MAX] {
        let mut bytes = valid_header();
        bytes[6..8].copy_from_slice(&version.to_le_bytes());
        assert_eq!(
            VaultHeader::parse(&bytes),
            Err(FormatError::UnsupportedVersion),
            "version {version:#06x}"
        );
    }
}

#[test]
fn unsupported_kdf_ids_are_rejected() {
    for kdf_id in [1u8, 2, 0x80, u8::MAX] {
        let mut bytes = valid_header();
        bytes[8] = kdf_id;
        assert_eq!(VaultHeader::parse(&bytes), Err(FormatError::UnsupportedKdf));
    }
}

#[test]
fn kdf_cost_bounds_are_inclusive() {
    let accepted = [
        (KdfParams::MIN_MEMORY_KIB, 1, 1),
        (KdfParams::MAX_MEMORY_KIB, 64, 16),
    ];
    for (memory, time, parallelism) in accepted {
        let bytes = header_bytes(memory, time, parallelism, 0);
        assert!(
            VaultHeader::parse(&bytes).is_ok(),
            "({memory}, {time}, {parallelism})"
        );
    }
}

#[test]
fn out_of_bounds_kdf_costs_are_rejected() {
    let (m, t, p) = (KdfParams::MIN_MEMORY_KIB, 1, 1);
    let rejected = [
        // Zero, below minimum, above maximum, extreme and negative memory cost
        (0, t, p),
        (KdfParams::MIN_MEMORY_KIB - 1, t, p),
        (KdfParams::MAX_MEMORY_KIB + 1, t, p),
        (u32::MAX, t, p),
        (negative(-1), t, p),
        (negative(i32::MIN), t, p),
        // Time cost
        (m, 0, p),
        (m, 65, p),
        (m, 1_000_000_000, p),
        (m, negative(-64), p),
        // Parallelism
        (m, t, 0),
        (m, t, 17),
        (m, t, u32::MAX),
        (m, t, negative(-1)),
    ];
    for (memory, time, parallelism) in rejected {
        let bytes = header_bytes(memory, time, parallelism, 0);
        assert_eq!(
            VaultHeader::parse(&bytes),
            Err(FormatError::KdfParamsOutOfBounds),
            "({memory}, {time}, {parallelism})"
        );
    }
}

#[test]
fn ciphertext_length_bound_is_enforced() {
    let (m, t, p) = (KdfParams::MIN_MEMORY_KIB, 1, 1);
    for len in [0, 1, MAX_CIPHERTEXT_LEN] {
        assert!(VaultHeader::parse(&header_bytes(m, t, p, len)).is_ok());
    }
    for len in [MAX_CIPHERTEXT_LEN + 1, u32::MAX, negative(-1)] {
        assert_eq!(
            VaultHeader::parse(&header_bytes(m, t, p, len)),
            Err(FormatError::CiphertextTooLarge),
            "length {len}"
        );
    }
}

#[test]
fn constructor_rejects_oversized_ciphertext_length() {
    let new = |len| {
        VaultHeader::new(
            common::kdf_params(),
            common::salt(),
            0,
            Nonce::from_bytes([0; 24]),
            len,
        )
    };
    assert!(new(MAX_CIPHERTEXT_LEN).is_ok());
    assert_eq!(
        new(MAX_CIPHERTEXT_LEN + 1),
        Err(FormatError::CiphertextTooLarge)
    );
}
