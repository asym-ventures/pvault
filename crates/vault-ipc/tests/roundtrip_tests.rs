//! AC-1 / AC-2: every request and response variant survives a framed round trip over a Unix
//! stream, byte for byte as the documented layout says. Local `AF_UNIX` sockets only:
//! socketpairs, plus one listener in a RAM-backed temp dir

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use common::{
    all_requests, all_responses, frame_of, keyfile, notes_catalog, ram_backed_or_skip, zs, Wire,
};
use vault_ipc::{
    read_message, write_message, CatalogEntry, Credentials, ErrorKind, HashAlgorithm, Hashes,
    IpcError, KeyfilePath, MemoryState, RecordContent, RecordPayload, RecordSummary, Request,
    Response, SecretField, SecretTag, Secrets, StatusReport, VaultState, MAX_FRAME_LEN,
    MAX_KEYFILE_PATH_LEN, PROTOCOL_VERSION, SOCKET_FILE_NAME,
};
use zeroize::Zeroizing;

#[test]
fn every_request_round_trips_over_a_socketpair() {
    let (mut ui, mut daemon) = UnixStream::pair().unwrap();
    for request in all_requests() {
        write_message(&mut ui, &request).unwrap();
        let received: Request = read_message(&mut daemon).unwrap().unwrap();
        assert_eq!(received, request);
    }
}

#[test]
fn every_response_round_trips_over_a_socketpair() {
    let (mut ui, mut daemon) = UnixStream::pair().unwrap();
    for response in all_responses() {
        write_message(&mut daemon, &response).unwrap();
        let received: Response = read_message(&mut ui).unwrap().unwrap();
        assert_eq!(received, response);
    }
}

#[test]
fn back_to_back_frames_keep_their_boundaries() {
    let (mut ui, mut daemon) = UnixStream::pair().unwrap();
    let requests = all_requests();
    for request in &requests {
        write_message(&mut ui, request).unwrap();
    }
    drop(ui);
    for request in &requests {
        assert_eq!(
            &read_message::<Request>(&mut daemon).unwrap().unwrap(),
            request
        );
    }
    assert!(read_message::<Request>(&mut daemon).unwrap().is_none());
}

#[test]
fn messages_round_trip_through_the_named_socket() {
    let Some(dir) = ram_backed_or_skip("messages_round_trip_through_the_named_socket") else {
        return;
    };
    let path = dir.join(SOCKET_FILE_NAME);
    let listener = UnixListener::bind(&path).unwrap();
    // The connection is queued in the backlog, so one thread can play both ends
    let mut ui = UnixStream::connect(&path).unwrap();
    let (mut daemon, _) = listener.accept().unwrap();

    for request in all_requests() {
        write_message(&mut ui, &request).unwrap();
        assert_eq!(
            read_message::<Request>(&mut daemon).unwrap().unwrap(),
            request
        );
    }
    for response in all_responses() {
        write_message(&mut daemon, &response).unwrap();
        assert_eq!(
            read_message::<Response>(&mut ui).unwrap().unwrap(),
            response
        );
    }
}

#[test]
fn encoding_matches_the_documented_layout() {
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(SOCKET_FILE_NAME, "pvault.sock");
    assert_eq!(frame_of(&Request::Status), [3, 0, 0, 0, 1, 0, 0x01]);

    let cases: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (
            frame_of(&Request::Unlock {
                passphrase: zs("pw"),
                keyfile: Some(KeyfilePath::new("/k").unwrap()),
            }),
            Wire::body(0x03).str("pw").u8(1).bytes(b"/k").frame(),
        ),
        (
            frame_of(&Request::CreateVault {
                passphrase: zs("pw"),
                keyfile: None,
            }),
            Wire::body(0x02).str("pw").none().frame(),
        ),
        (
            frame_of(&Request::RevealField {
                id: 5,
                field: SecretField::Entry(9),
            }),
            Wire::body(0x05).u64(5).u8(6).u32(9).frame(),
        ),
        (
            frame_of(&Request::CopyField {
                id: 5,
                field: SecretField::Salt,
            }),
            Wire::body(0x06).u64(5).u8(4).frame(),
        ),
        (
            frame_of(&Request::CreateRecord(RecordContent {
                title: zs("t"),
                payload: RecordPayload::Secrets(Secrets {
                    identifier: zs("id"),
                    secret_value: zs("v"),
                    tag: SecretTag::SeedPhrase,
                }),
            })),
            Wire::body(0x08)
                .str("t")
                .u8(2)
                .str("id")
                .str("v")
                .u8(2)
                .frame(),
        ),
        (
            frame_of(&Request::UpdateRecord {
                id: 2,
                content: RecordContent {
                    title: zs("t"),
                    payload: RecordPayload::Hashes(Hashes {
                        target_name: zs("target"),
                        hash_value: zs("digest"),
                        algorithm: HashAlgorithm::Other(zs("algo")),
                        salt: Some(zs("salt")),
                    }),
                },
            }),
            Wire::body(0x09)
                .u64(2)
                .str("t")
                .u8(3)
                .str("target")
                .str("digest")
                .u8(255)
                .str("algo")
                .some("salt")
                .frame(),
        ),
        (frame_of(&Request::Activity), Wire::body(0x0D).frame()),
        (
            frame_of(&Response::Status(StatusReport {
                vault: VaultState::Unlocked,
                memory: MemoryState::Unverifiable,
            })),
            Wire::body(0x81).u8(2).u8(2).frame(),
        ),
        (
            frame_of(&Response::Catalog(vec![
                CatalogEntry {
                    id: 1,
                    title: zs("a"),
                    created_at: 10,
                    updated_at: 20,
                    summary: RecordSummary::ItemSet {
                        service: zs("svc"),
                        url: None,
                        has_notes: true,
                        keys: BTreeSet::from([3, 9]),
                    },
                },
                CatalogEntry {
                    id: 2,
                    title: zs("b"),
                    created_at: 10,
                    updated_at: 20,
                    summary: RecordSummary::Credentials {
                        service: zs("s"),
                        username: zs("u"),
                        url: Some(zs("url")),
                        has_notes: false,
                    },
                },
            ])),
            Wire::body(0x83)
                .u32(2)
                .entry(1, "a", 5)
                .str("svc")
                .none()
                .u8(1)
                .u32(2)
                .u32(3)
                .u32(9)
                .entry(2, "b", 1)
                .str("s")
                .str("u")
                .some("url")
                .u8(0)
                .frame(),
        ),
        (
            frame_of(&Response::Record(RecordContent {
                title: zs("t"),
                payload: RecordPayload::Credentials(Credentials {
                    service: zs("s"),
                    username: zs("u"),
                    password: zs("p"),
                    url: None,
                    notes: Some(zs("n")),
                }),
            })),
            Wire::body(0x85)
                .str("t")
                .u8(1)
                .str("s")
                .str("u")
                .str("p")
                .none()
                .some("n")
                .frame(),
        ),
        (
            frame_of(&Response::FieldValue(zs("v"))),
            Wire::body(0x84).str("v").frame(),
        ),
        (
            frame_of(&Response::IdleRemaining { seconds: 300 }),
            Wire::body(0x88).u32(300).frame(),
        ),
        (
            frame_of(&Response::Error(ErrorKind::SaveFailed)),
            Wire::body(0x89).u8(6).frame(),
        ),
    ];
    for (encoded, expected) in cases {
        assert_eq!(encoded, expected);
    }
}

#[test]
fn item_set_payloads_encode_keys_in_ascending_order() {
    let content = RecordContent {
        title: zs("t"),
        payload: RecordPayload::ItemSet(vault_ipc::ItemSet {
            service: zs("s"),
            url: None,
            notes: None,
            set: BTreeMap::from([(9, zs("b")), (3, zs("a"))]),
        }),
    };
    assert_eq!(
        frame_of(&Response::Record(content)),
        Wire::body(0x85)
            .str("t")
            .u8(5)
            .str("s")
            .none()
            .none()
            .u32(2)
            .u32(3)
            .str("a")
            .u32(9)
            .str("b")
            .frame()
    );
}

#[test]
fn largest_frame_round_trips_and_one_byte_more_is_refused() {
    // Version, tag and string length take 7 of the body's bytes
    let largest = Response::FieldValue(Zeroizing::new("a".repeat(MAX_FRAME_LEN - 7)));
    let mut frame = Vec::new();
    write_message(&mut frame, &largest).unwrap();
    assert_eq!(frame.len(), 4 + MAX_FRAME_LEN);
    assert_eq!(
        frame[..4],
        u32::try_from(MAX_FRAME_LEN).unwrap().to_le_bytes()
    );
    let mut reader = frame.as_slice();
    assert!(read_message::<Response>(&mut reader).unwrap().unwrap() == largest);
    assert!(reader.is_empty());
    drop((frame, largest));

    let too_large = Response::FieldValue(Zeroizing::new("a".repeat(MAX_FRAME_LEN - 6)));
    let mut sink = Vec::new();
    assert!(matches!(
        write_message(&mut sink, &too_large),
        Err(IpcError::FrameTooLarge)
    ));
    assert!(
        sink.is_empty(),
        "a refused frame must not be partly written"
    );
}

#[test]
fn catalog_ids_out_of_order_are_refused_before_writing() {
    for ids in [[2, 1], [5, 5]] {
        let catalog = Response::Catalog(
            ids.iter()
                .map(|&id| CatalogEntry {
                    id,
                    title: zs("t"),
                    created_at: 0,
                    updated_at: 0,
                    summary: RecordSummary::Notes,
                })
                .collect(),
        );
        let mut sink = Vec::new();
        assert!(matches!(
            write_message(&mut sink, &catalog),
            Err(IpcError::InvalidMessage)
        ));
        assert!(sink.is_empty());
    }
}

#[test]
fn catalogs_larger_than_the_initial_reservation_round_trip() {
    let (mut ui, mut daemon) = UnixStream::pair().unwrap();
    let response = Response::Catalog(notes_catalog(1_000));
    write_message(&mut daemon, &response).unwrap();
    assert_eq!(
        read_message::<Response>(&mut ui).unwrap().unwrap(),
        response
    );
}

#[test]
fn keyfile_paths_must_be_absolute_without_nul_and_bounded() {
    let longest = format!("/{}", "k".repeat(MAX_KEYFILE_PATH_LEN - 1));
    let path = KeyfilePath::new(&longest).unwrap();
    assert_eq!(path.as_path(), Path::new(&longest));

    let too_long = format!("/{}", "k".repeat(MAX_KEYFILE_PATH_LEN));
    let refused = [
        OsStr::new(""),
        OsStr::new("relative/key"),
        OsStr::new("./key"),
        OsStr::from_bytes(b"/media/k\0ey"),
        OsStr::new(&too_long),
    ];
    for path in refused {
        assert!(
            matches!(KeyfilePath::new(path), Err(IpcError::InvalidKeyfilePath)),
            "{path:?} accepted"
        );
    }

    // Linux paths need not be UTF-8; the bytes come back exactly
    assert_eq!(
        keyfile().as_path().as_os_str().as_bytes(),
        b"/media/s3cr3t-usb/key\xFF.bin"
    );
}

#[test]
fn only_the_two_polls_leave_the_inactivity_countdown_alone() {
    for request in all_requests() {
        let poll = matches!(request, Request::Status | Request::IdleRemaining);
        assert_eq!(request.is_user_activity(), !poll, "{request:?}");
    }
}
