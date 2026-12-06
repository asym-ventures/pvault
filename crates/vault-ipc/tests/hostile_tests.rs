//! AC-1: hostile frames are rejected with the right error and never panic: oversize,
//! zero-length, truncated, garbage, unknown version or tag, trailing bytes, and every
//! non-canonical field. A deterministic xorshift mutation loop covers what the hand-written
//! cases miss, and checks that anything it gets accepted re-encodes byte for byte (ADV-05)

mod common;

use common::{all_requests, all_responses, frame_of, Wire, XorShift};
use vault_ipc::{read_message, IpcError, Message, Request, Response, MAX_FRAME_LEN};

fn read<M: Message>(mut bytes: &[u8]) -> Result<Option<M>, IpcError> {
    read_message(&mut bytes)
}

fn assert_malformed_request(bytes: &[u8]) {
    assert!(
        matches!(read::<Request>(bytes), Err(IpcError::Malformed)),
        "accepted or misjudged: {bytes:02x?}"
    );
}

fn assert_malformed_response(bytes: &[u8]) {
    assert!(
        matches!(read::<Response>(bytes), Err(IpcError::Malformed)),
        "accepted or misjudged: {bytes:02x?}"
    );
}

/// Every valid frame both ways, tagged with whether it is a request
fn valid_frames() -> Vec<(bool, Vec<u8>)> {
    let requests = all_requests().into_iter().map(|m| (true, frame_of(&m)));
    let responses = all_responses().into_iter().map(|m| (false, frame_of(&m)));
    requests.chain(responses).collect()
}

/// `frame` with its body extended by `extra`, the prefix adjusted to match
fn with_trailing(frame: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut body = frame[4..].to_vec();
    body.extend_from_slice(extra);
    Wire(body).frame()
}

#[test]
fn oversize_lengths_are_refused_before_reading_the_body() {
    let too_large = u32::try_from(MAX_FRAME_LEN + 1).unwrap();
    for len in [too_large, u32::MAX] {
        let mut bytes = len.to_le_bytes().to_vec();
        bytes.extend_from_slice(&[0xAB; 64]);
        let mut reader = bytes.as_slice();
        assert!(matches!(
            read_message::<Request>(&mut reader),
            Err(IpcError::FrameTooLarge)
        ));
        // Only the prefix was consumed; nothing is drained
        assert_eq!(reader.len(), 64);
        assert!(matches!(
            read::<Response>(&bytes),
            Err(IpcError::FrameTooLarge)
        ));
    }
}

#[test]
fn zero_length_frames_are_refused() {
    assert!(matches!(
        read::<Request>(&[0; 4]),
        Err(IpcError::EmptyFrame)
    ));
    assert!(matches!(
        read::<Response>(&[0; 8]),
        Err(IpcError::EmptyFrame)
    ));
}

#[test]
fn end_of_stream_is_clean_only_at_a_frame_boundary() {
    assert!(read::<Request>(&[]).unwrap().is_none());
    for partial_prefix in [&[1][..], &[1, 0], &[1, 0, 0]] {
        assert!(matches!(
            read::<Request>(partial_prefix),
            Err(IpcError::Truncated)
        ));
    }
    for (_, frame) in valid_frames() {
        for cut in 1..frame.len() {
            let result = read::<Request>(&frame[..cut]);
            assert!(
                matches!(result, Err(IpcError::Truncated)),
                "cut at {cut} of {}",
                frame.len()
            );
        }
    }
}

#[test]
fn unsupported_versions_are_refused() {
    for version in [0, 2, 0xFFFF] {
        let status = Wire::default().u16(version).u8(0x01).frame();
        assert!(matches!(
            read::<Request>(&status),
            Err(IpcError::UnsupportedVersion)
        ));
        let done = Wire::default().u16(version).u8(0x87).frame();
        assert!(matches!(
            read::<Response>(&done),
            Err(IpcError::UnsupportedVersion)
        ));
    }
    // A one-byte body cannot even hold the version
    assert_malformed_request(&Wire::default().u8(1).frame());
}

#[test]
fn unknown_tags_and_frames_sent_the_wrong_way_are_refused() {
    for tag in 0..=u8::MAX {
        let bare = Wire::body(tag).frame();
        if !(0x01..=0x0D).contains(&tag) {
            assert_malformed_request(&bare);
        }
        if !(0x81..=0x89).contains(&tag) {
            assert_malformed_response(&bare);
        }
    }
    for (is_request, frame) in valid_frames() {
        if is_request {
            assert_malformed_response(&frame);
        } else {
            assert_malformed_request(&frame);
        }
    }
}

#[test]
fn trailing_bytes_are_refused() {
    for (is_request, frame) in valid_frames() {
        for extra in [&[0][..], &[1], &[0xFF; 9]] {
            let padded = with_trailing(&frame, extra);
            if is_request {
                assert_malformed_request(&padded);
            } else {
                assert_malformed_response(&padded);
            }
        }
    }
}

#[test]
fn non_canonical_request_fields_are_refused() {
    let content = |kind: u8| Wire::body(0x08).str("t").u8(kind);
    let cases = [
        // Keyfile presence byte other than 0 or 1
        Wire::body(0x03).str("pw").u8(2).frame(),
        // Keyfile paths: relative, empty, NUL inside, longer than PATH_MAX
        Wire::body(0x03).str("pw").u8(1).bytes(b"key").frame(),
        Wire::body(0x03).str("pw").u8(1).bytes(b"").frame(),
        Wire::body(0x02).str("pw").u8(1).bytes(b"/k\0y").frame(),
        Wire::body(0x02)
            .str("pw")
            .u8(1)
            .bytes(&[b'/'; 4096])
            .frame(),
        // Invalid UTF-8 passphrase and title
        Wire::body(0x03).bytes(&[0xFF, 0xFE]).none().frame(),
        content(4).bytes(&[0xC3]).frame(),
        Wire::body(0x08).bytes(&[0x80]).u8(4).str("c").frame(),
        // Unknown field ids
        Wire::body(0x05).u64(1).u8(7).frame(),
        Wire::body(0x06).u64(1).u8(0xFF).frame(),
        // Unknown record kinds
        content(0).frame(),
        content(6).frame(),
        // Unknown secret tag, unknown hash algorithms, bad salt presence byte
        content(2).str("i").str("v").u8(5).frame(),
        content(3).str("t").str("h").u8(9).none().frame(),
        content(3).str("t").str("h").u8(254).none().frame(),
        content(3).str("t").str("h").u8(0).u8(2).frame(),
        // Credentials: bad url presence byte
        content(1).str("s").str("u").str("p").u8(7).none().frame(),
        // ItemSet keys duplicated or descending
        content(5)
            .str("s")
            .none()
            .none()
            .u32(2)
            .u32(4)
            .str("a")
            .u32(4)
            .str("b")
            .frame(),
        content(5)
            .str("s")
            .none()
            .none()
            .u32(2)
            .u32(9)
            .str("a")
            .u32(3)
            .str("b")
            .frame(),
        // Missing fields
        Wire::body(0x05).u64(1).frame(),
        Wire::body(0x07).u32(1).frame(),
    ];
    for bytes in cases {
        assert_malformed_request(&bytes);
    }
}

#[test]
fn non_canonical_response_fields_are_refused() {
    let catalog = |count: u32| Wire::body(0x83).u32(count);
    let cases = [
        // Unknown vault state, memory state and error kind
        Wire::body(0x81).u8(3).u8(0).frame(),
        Wire::body(0x81).u8(0).u8(3).frame(),
        Wire::body(0x89).u8(8).frame(),
        // Catalog ids duplicated or descending
        catalog(2).entry(4, "a", 4).entry(4, "b", 4).frame(),
        catalog(2).entry(9, "a", 4).entry(3, "b", 4).frame(),
        // Summary booleans other than 0 or 1
        catalog(1)
            .entry(1, "a", 1)
            .str("s")
            .str("u")
            .none()
            .u8(2)
            .frame(),
        catalog(1).entry(1, "a", 3).str("t").u8(0).u8(0xFF).frame(),
        // Unknown summary kind and secret tag
        catalog(1).entry(1, "a", 0).frame(),
        catalog(1).entry(1, "a", 6).frame(),
        catalog(1).entry(1, "a", 2).str("i").u8(5).frame(),
        // Item-set summary keys duplicated or descending
        catalog(1)
            .entry(1, "a", 5)
            .str("s")
            .none()
            .u8(0)
            .u32(2)
            .u32(5)
            .u32(5)
            .frame(),
        catalog(1)
            .entry(1, "a", 5)
            .str("s")
            .none()
            .u8(0)
            .u32(2)
            .u32(6)
            .u32(5)
            .frame(),
        // Invalid UTF-8 field value (an encoded surrogate) and catalog title
        Wire::body(0x84).bytes(&[0xED, 0xA0, 0x80]).frame(),
        catalog(1)
            .u64(1)
            .u64(10)
            .u64(20)
            .bytes(&[0x80])
            .u8(4)
            .frame(),
    ];
    for bytes in cases {
        assert_malformed_response(&bytes);
    }
}

#[test]
fn forged_counts_and_lengths_past_the_body_are_refused() {
    let cases = [
        Wire::body(0x84).u32(u32::MAX).raw(b"abc").frame(),
        Wire::body(0x84).u32(4).raw(b"abc").frame(),
        Wire::body(0x83).u32(u32::MAX).frame(),
        Wire::body(0x83).u32(2).entry(1, "a", 4).frame(),
        Wire::body(0x85)
            .str("t")
            .u8(5)
            .str("s")
            .none()
            .none()
            .u32(u32::MAX)
            .frame(),
        Wire::body(0x83)
            .u32(1)
            .entry(1, "a", 5)
            .str("s")
            .none()
            .u8(0)
            .u32(u32::MAX)
            .frame(),
    ];
    for bytes in cases {
        assert_malformed_response(&bytes);
    }
    assert_malformed_request(&Wire::body(0x03).str("pw").u8(1).u32(u32::MAX).frame());
    assert_malformed_request(&Wire::body(0x03).u32(u32::MAX).frame());
}

/// Feeds `bytes` to both decoders. Anything accepted must be exactly the canonical encoding
/// of what was decoded; returns whether either decoder accepted a frame
fn decode_both(bytes: &[u8]) -> bool {
    let mut accepted = false;
    let mut reader = bytes;
    if let Ok(Some(request)) = read_message::<Request>(&mut reader) {
        let consumed = bytes.len() - reader.len();
        assert_eq!(
            frame_of(&request),
            bytes[..consumed],
            "non-canonical request"
        );
        accepted = true;
    }
    let mut reader = bytes;
    if let Ok(Some(response)) = read_message::<Response>(&mut reader) {
        let consumed = bytes.len() - reader.len();
        assert_eq!(
            frame_of(&response),
            bytes[..consumed],
            "non-canonical response"
        );
        accepted = true;
    }
    accepted
}

fn mutate(rng: &mut XorShift, frame: &[u8], other: &[u8]) -> Vec<u8> {
    let mut bytes = frame.to_vec();
    match rng.below(8) {
        // Flip one bit
        0 => {
            let at = rng.below(bytes.len());
            bytes[at] ^= 1 << rng.below(8);
        }
        // Overwrite one byte
        1 => {
            let at = rng.below(bytes.len());
            bytes[at] = rng.byte();
        }
        // Overwrite one body byte with a boundary value
        2 => {
            let at = 4 + rng.below(bytes.len() - 4);
            bytes[at] = [0, 1, 2, 0x7F, 0x80, 0xFF][rng.below(6)];
        }
        // Cut short
        3 => bytes.truncate(rng.below(bytes.len())),
        // Insert a byte, prefix left alone
        4 => {
            let at = rng.below(bytes.len() + 1);
            bytes.insert(at, rng.byte());
        }
        // Append noise, prefix left alone
        5 => {
            let len = rng.below(16) + 1;
            bytes.extend(rng.bytes(len));
        }
        // Random length prefix
        6 => bytes[..4].copy_from_slice(&rng.next_u64().to_le_bytes()[..4]),
        // Splice the head of this frame onto the tail of another, prefix kept
        _ => {
            let keep = rng.below(bytes.len());
            bytes.truncate(keep);
            bytes.extend_from_slice(&other[rng.below(other.len())..]);
        }
    }
    bytes
}

#[test]
fn mutated_and_random_frames_never_panic_and_never_decode_non_canonically() {
    let frames: Vec<Vec<u8>> = valid_frames().into_iter().map(|(_, f)| f).collect();
    let mut rng = XorShift::new(0x5EED_1DC0_DEC0_0001);
    let (mut accepted, mut rejected) = (0, 0);

    for round in 0..40 {
        for (n, frame) in frames.iter().enumerate() {
            let other = &frames[(n + round + 1) % frames.len()];
            let mutated = mutate(&mut rng, frame, other);
            if decode_both(&mutated) {
                accepted += 1;
            } else {
                rejected += 1;
            }
        }
    }
    for _ in 0..4_000 {
        let len = rng.below(48);
        let mut noise = rng.bytes(len);
        // Half the noise gets a plausible prefix and version, so it reaches the decoders
        if len >= 6 && rng.below(2) == 0 {
            noise[..4].copy_from_slice(&u32::try_from(len - 4).unwrap().to_le_bytes());
            noise[4..6].copy_from_slice(&1u16.to_le_bytes());
        }
        if decode_both(&noise) {
            accepted += 1;
        } else {
            rejected += 1;
        }
    }
    // Both outcomes must be exercised for the canonical check to mean anything
    assert!(accepted > 100, "only {accepted} mutants accepted");
    assert!(rejected > 1_000, "only {rejected} mutants rejected");
}
