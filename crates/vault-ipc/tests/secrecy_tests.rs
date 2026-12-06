//! AC-2 / AC-3: secret-bearing DTOs wipe on drop or `zeroize()`, never print secrets, and
//! failures read as plain language without parameters (`SEC-MEM-003`, `SEC-AUDIT-001`,
//! `FR-AUTH-003`, `FR-AUTH-004`)

mod common;

use std::io;

use common::{all_requests, all_responses, catalog, contents, keyfile, MARKER};
use vault_ipc::{
    CatalogEntry, Credentials, HashAlgorithm, Hashes, IpcError, ItemSet, KeyfilePath, Notes,
    RecordContent, RecordPayload, RecordSummary, Secrets,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

fn wipes_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn every_secret_bearing_type_wipes_on_drop() {
    // Passphrases, revealed values and every record string
    wipes_on_drop::<Zeroizing<String>>();
    wipes_on_drop::<Option<KeyfilePath>>();
    wipes_on_drop::<KeyfilePath>();
    wipes_on_drop::<RecordContent>();
    wipes_on_drop::<RecordPayload>();
    wipes_on_drop::<Credentials>();
    wipes_on_drop::<Secrets>();
    wipes_on_drop::<Hashes>();
    wipes_on_drop::<Notes>();
    wipes_on_drop::<ItemSet>();
    wipes_on_drop::<HashAlgorithm>();
    wipes_on_drop::<Vec<CatalogEntry>>();
    wipes_on_drop::<CatalogEntry>();
    wipes_on_drop::<RecordSummary>();
}

#[test]
fn debug_output_never_reveals_secrets() {
    let requests = all_requests();
    let responses = all_responses();
    let outputs = requests
        .iter()
        .flat_map(|m| [format!("{m:?}"), format!("{m:#?}")])
        .chain(
            responses
                .iter()
                .flat_map(|m| [format!("{m:?}"), format!("{m:#?}")]),
        )
        .chain([format!("{:?}", keyfile())]);
    for output in outputs {
        assert!(!output.contains(MARKER), "secret leaked: {output}");
    }
    assert_eq!(format!("{:?}", keyfile()), "KeyfilePath(..)");

    // Ids, fields, kinds and states stay visible for diagnostics
    let catalog = format!("{:?}", vault_ipc::Response::Catalog(catalog()));
    for visible in ["Catalog", "id: 4", "Credentials", "ItemSet", "Hashes"] {
        assert!(
            catalog.contains(visible),
            "{visible} missing from {catalog}"
        );
    }
    let reveal = format!(
        "{:?}",
        vault_ipc::Request::RevealField {
            id: 9,
            field: vault_ipc::SecretField::Entry(3)
        }
    );
    assert_eq!(reveal, "RevealField { id: 9, field: Entry(3) }");
}

#[test]
fn zeroize_wipes_every_field_of_every_record_variant() {
    for mut content in contents() {
        content.zeroize();
        assert!(content.title.is_empty());
        match &content.payload {
            RecordPayload::Credentials(p) => {
                assert!(p.service.is_empty() && p.username.is_empty() && p.password.is_empty());
                assert!(p.url.is_none() && p.notes.is_none());
            }
            RecordPayload::Secrets(p) => {
                assert!(p.identifier.is_empty() && p.secret_value.is_empty());
            }
            RecordPayload::Hashes(p) => {
                assert!(p.target_name.is_empty() && p.hash_value.is_empty());
                assert!(p.salt.is_none());
                if let HashAlgorithm::Other(name) = &p.algorithm {
                    assert!(name.is_empty());
                }
            }
            RecordPayload::Notes(p) => assert!(p.content.is_empty()),
            RecordPayload::ItemSet(p) => {
                assert!(p.service.is_empty() && p.url.is_none() && p.notes.is_none());
                assert!(p.set.is_empty());
            }
        }
    }
}

#[test]
fn zeroize_wipes_every_catalog_string() {
    for mut entry in catalog() {
        entry.zeroize();
        assert_eq!((entry.id, entry.created_at, entry.updated_at), (0, 0, 0));
        assert!(entry.title.is_empty());
        match &entry.summary {
            RecordSummary::Credentials {
                service,
                username,
                url,
                has_notes,
            } => {
                assert!(service.is_empty() && username.is_empty() && url.is_none());
                assert!(!has_notes);
            }
            RecordSummary::Secrets { identifier, .. } => assert!(identifier.is_empty()),
            RecordSummary::Hashes {
                target_name,
                algorithm,
                has_salt,
            } => {
                assert!(target_name.is_empty() && !has_salt);
                if let HashAlgorithm::Other(name) = algorithm {
                    assert!(name.is_empty());
                }
            }
            RecordSummary::Notes => {}
            RecordSummary::ItemSet {
                service,
                url,
                has_notes,
                ..
            } => assert!(service.is_empty() && url.is_none() && !has_notes),
        }
    }
}

#[test]
fn errors_are_prefixed_and_carry_no_data() {
    let errors = [
        IpcError::EmptyFrame,
        IpcError::FrameTooLarge,
        IpcError::Truncated,
        IpcError::IdleTimeout,
        IpcError::Stalled,
        IpcError::UnsupportedVersion,
        IpcError::Malformed,
        IpcError::InvalidMessage,
        IpcError::InvalidKeyfilePath,
        IpcError::Io(io::Error::from(io::ErrorKind::BrokenPipe)),
    ];
    for err in errors {
        let display = err.to_string();
        assert!(display.starts_with("Ipc-error: "), "{display}");
        assert!(!display.contains(MARKER) && !format!("{err:?}").contains(MARKER));
    }
    // A rejected keyfile path is not echoed back
    let err = KeyfilePath::new("s3cr3t/relative").unwrap_err();
    assert!(!err.to_string().contains(MARKER) && !format!("{err:?}").contains(MARKER));
}

#[test]
fn failure_reasons_are_plain_language_without_parameters() {
    for kind in common::ALL_ERROR_KINDS {
        let reason = kind.to_string();
        assert!(!reason.is_empty());
        assert!(
            !reason.chars().any(|c| c.is_ascii_digit()),
            "figures in {reason:?}"
        );
        for term in [
            "argon", "kdf", "kib", "mib", "cost", "nonce", "tag", "header",
        ] {
            assert!(
                !reason.to_lowercase().contains(term),
                "{term} in {reason:?}"
            );
        }
    }
    // One reason for every unlock failure: it names both factors, so it betrays neither
    let auth = vault_ipc::ErrorKind::AuthenticationFailed.to_string();
    assert!(auth.contains("passphrase") && auth.contains("keyfile"));
}
