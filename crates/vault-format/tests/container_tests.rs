//! AC-2: `VaultContainer` records never print their contents and wipe every field on drop or
//! `zeroize()` (`SEC-AUDIT-001`, `SEC-MEM-003`)

mod common;

use common::{sample_container, MARKER};
use vault_format::{
    Credentials, HashAlgorithm, Hashes, ItemSet, Notes, Record, RecordPayload, Secrets,
    VaultContainer,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

fn wipes_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn every_record_type_wipes_on_drop() {
    wipes_on_drop::<VaultContainer>();
    wipes_on_drop::<Record>();
    wipes_on_drop::<RecordPayload>();
    wipes_on_drop::<Credentials>();
    wipes_on_drop::<Secrets>();
    wipes_on_drop::<Hashes>();
    wipes_on_drop::<Notes>();
    wipes_on_drop::<ItemSet>();
    wipes_on_drop::<HashAlgorithm>();
}

#[test]
fn debug_output_never_reveals_record_contents() {
    let container = sample_container();
    for output in [format!("{container:?}"), format!("{container:#?}")] {
        assert!(!output.contains(MARKER), "record contents leaked: {output}");
        for name in ["Credentials", "Secrets", "Hashes", "Notes", "ItemSet"] {
            assert!(output.contains(name), "{name} missing from {output}");
        }
        assert!(output.contains("id: 8"));
    }
}

#[test]
fn zeroize_wipes_every_field_of_every_variant() {
    let mut container = sample_container();
    while let Some(mut record) = container.records.pop() {
        record.zeroize();
        assert_eq!((record.id, record.created_at, record.updated_at), (0, 0, 0));
        assert!(record.title.is_empty());
        match &record.payload {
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
                assert!(matches!(&p.algorithm, HashAlgorithm::Other(name) if name.is_empty()));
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
fn zeroize_empties_the_container() {
    let mut container = sample_container();
    container.zeroize();
    assert_eq!(container.next_id, 0);
    assert!(container.records.is_empty());
}
