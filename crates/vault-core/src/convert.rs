//! Mapping between the vault-ipc DTOs and the vault-format records they mirror (ADR-0005)
//!
//! Incoming content is moved, never copied: each string's allocation passes from the DTO into
//! the record, and the DTO is left holding empty strings. Outgoing content is copied into
//! exact-capacity `Zeroizing` strings. Catalog summaries copy only the fields vault-ipc shows
//! in clear; masked values leave one at a time through [`field_value`] (`FR-UI-002`,
//! `FR-UI-003`)

use std::mem;

use vault_format as format;
use vault_ipc as ipc;
use vault_ipc::SecretField;
use zeroize::Zeroizing;

/// Moves the title and payload out of `content`
pub(crate) fn take_content(
    content: &mut ipc::RecordContent,
) -> (Zeroizing<String>, format::RecordPayload) {
    let title = mem::take(&mut content.title);
    let payload = match &mut content.payload {
        ipc::RecordPayload::Credentials(p) => {
            format::RecordPayload::Credentials(format::Credentials {
                service: mem::take(&mut p.service),
                username: mem::take(&mut p.username),
                password: mem::take(&mut p.password),
                url: p.url.take(),
                notes: p.notes.take(),
            })
        }
        ipc::RecordPayload::Secrets(p) => format::RecordPayload::Secrets(format::Secrets {
            identifier: mem::take(&mut p.identifier),
            secret_value: mem::take(&mut p.secret_value),
            tag: tag_to_format(p.tag),
        }),
        ipc::RecordPayload::Hashes(p) => format::RecordPayload::Hashes(format::Hashes {
            target_name: mem::take(&mut p.target_name),
            hash_value: mem::take(&mut p.hash_value),
            algorithm: take_algorithm(&mut p.algorithm),
            salt: p.salt.take(),
        }),
        ipc::RecordPayload::Notes(p) => format::RecordPayload::Notes(format::Notes {
            content: mem::take(&mut p.content),
        }),
        ipc::RecordPayload::ItemSet(p) => format::RecordPayload::ItemSet(format::ItemSet {
            service: mem::take(&mut p.service),
            url: p.url.take(),
            notes: p.notes.take(),
            set: mem::take(&mut p.set),
        }),
    };
    (title, payload)
}

/// A copy of a record's title and payload, for the edit form
pub(crate) fn record_content(record: &format::Record) -> ipc::RecordContent {
    let payload = match &record.payload {
        format::RecordPayload::Credentials(p) => {
            ipc::RecordPayload::Credentials(ipc::Credentials {
                service: p.service.clone(),
                username: p.username.clone(),
                password: p.password.clone(),
                url: p.url.clone(),
                notes: p.notes.clone(),
            })
        }
        format::RecordPayload::Secrets(p) => ipc::RecordPayload::Secrets(ipc::Secrets {
            identifier: p.identifier.clone(),
            secret_value: p.secret_value.clone(),
            tag: tag_to_ipc(p.tag),
        }),
        format::RecordPayload::Hashes(p) => ipc::RecordPayload::Hashes(ipc::Hashes {
            target_name: p.target_name.clone(),
            hash_value: p.hash_value.clone(),
            algorithm: algorithm_to_ipc(&p.algorithm),
            salt: p.salt.clone(),
        }),
        format::RecordPayload::Notes(p) => ipc::RecordPayload::Notes(ipc::Notes {
            content: p.content.clone(),
        }),
        format::RecordPayload::ItemSet(p) => ipc::RecordPayload::ItemSet(ipc::ItemSet {
            service: p.service.clone(),
            url: p.url.clone(),
            notes: p.notes.clone(),
            set: p.set.clone(),
        }),
    };
    ipc::RecordContent {
        title: record.title.clone(),
        payload,
    }
}

/// A masked catalog row: no password, secret value, hash, salt, note or item-set value
pub(crate) fn catalog_entry(record: &format::Record) -> ipc::CatalogEntry {
    let summary = match &record.payload {
        format::RecordPayload::Credentials(p) => ipc::RecordSummary::Credentials {
            service: p.service.clone(),
            username: p.username.clone(),
            url: p.url.clone(),
            has_notes: p.notes.is_some(),
        },
        format::RecordPayload::Secrets(p) => ipc::RecordSummary::Secrets {
            identifier: p.identifier.clone(),
            tag: tag_to_ipc(p.tag),
        },
        format::RecordPayload::Hashes(p) => ipc::RecordSummary::Hashes {
            target_name: p.target_name.clone(),
            algorithm: algorithm_to_ipc(&p.algorithm),
            has_salt: p.salt.is_some(),
        },
        format::RecordPayload::Notes(_) => ipc::RecordSummary::Notes,
        format::RecordPayload::ItemSet(p) => ipc::RecordSummary::ItemSet {
            service: p.service.clone(),
            url: p.url.clone(),
            has_notes: p.notes.is_some(),
            keys: p.set.keys().copied().collect(),
        },
    };
    ipc::CatalogEntry {
        id: record.id,
        title: record.title.clone(),
        created_at: record.created_at,
        updated_at: record.updated_at,
        summary,
    }
}

/// The one masked value `field` names, or `None` when this payload has no such field
pub(crate) fn field_value(
    payload: &format::RecordPayload,
    field: SecretField,
) -> Option<&Zeroizing<String>> {
    match (payload, field) {
        (format::RecordPayload::Credentials(p), SecretField::Password) => Some(&p.password),
        (format::RecordPayload::Credentials(p), SecretField::Notes) => p.notes.as_ref(),
        (format::RecordPayload::Secrets(p), SecretField::SecretValue) => Some(&p.secret_value),
        (format::RecordPayload::Hashes(p), SecretField::HashValue) => Some(&p.hash_value),
        (format::RecordPayload::Hashes(p), SecretField::Salt) => p.salt.as_ref(),
        (format::RecordPayload::Notes(p), SecretField::Content) => Some(&p.content),
        (format::RecordPayload::ItemSet(p), SecretField::Notes) => p.notes.as_ref(),
        (format::RecordPayload::ItemSet(p), SecretField::Entry(key)) => p.set.get(&key),
        _ => None,
    }
}

fn tag_to_format(tag: ipc::SecretTag) -> format::SecretTag {
    match tag {
        ipc::SecretTag::ApiKey => format::SecretTag::ApiKey,
        ipc::SecretTag::PrivateKey => format::SecretTag::PrivateKey,
        ipc::SecretTag::SeedPhrase => format::SecretTag::SeedPhrase,
        ipc::SecretTag::RecoveryCode => format::SecretTag::RecoveryCode,
        ipc::SecretTag::Custom => format::SecretTag::Custom,
    }
}

fn tag_to_ipc(tag: format::SecretTag) -> ipc::SecretTag {
    match tag {
        format::SecretTag::ApiKey => ipc::SecretTag::ApiKey,
        format::SecretTag::PrivateKey => ipc::SecretTag::PrivateKey,
        format::SecretTag::SeedPhrase => ipc::SecretTag::SeedPhrase,
        format::SecretTag::RecoveryCode => ipc::SecretTag::RecoveryCode,
        format::SecretTag::Custom => ipc::SecretTag::Custom,
    }
}

fn take_algorithm(algorithm: &mut ipc::HashAlgorithm) -> format::HashAlgorithm {
    match algorithm {
        ipc::HashAlgorithm::Md5 => format::HashAlgorithm::Md5,
        ipc::HashAlgorithm::Sha1 => format::HashAlgorithm::Sha1,
        ipc::HashAlgorithm::Sha256 => format::HashAlgorithm::Sha256,
        ipc::HashAlgorithm::Sha384 => format::HashAlgorithm::Sha384,
        ipc::HashAlgorithm::Sha512 => format::HashAlgorithm::Sha512,
        ipc::HashAlgorithm::Sha3_256 => format::HashAlgorithm::Sha3_256,
        ipc::HashAlgorithm::Sha3_512 => format::HashAlgorithm::Sha3_512,
        ipc::HashAlgorithm::Blake2b => format::HashAlgorithm::Blake2b,
        ipc::HashAlgorithm::Blake3 => format::HashAlgorithm::Blake3,
        ipc::HashAlgorithm::Other(name) => format::HashAlgorithm::Other(mem::take(name)),
    }
}

fn algorithm_to_ipc(algorithm: &format::HashAlgorithm) -> ipc::HashAlgorithm {
    match algorithm {
        format::HashAlgorithm::Md5 => ipc::HashAlgorithm::Md5,
        format::HashAlgorithm::Sha1 => ipc::HashAlgorithm::Sha1,
        format::HashAlgorithm::Sha256 => ipc::HashAlgorithm::Sha256,
        format::HashAlgorithm::Sha384 => ipc::HashAlgorithm::Sha384,
        format::HashAlgorithm::Sha512 => ipc::HashAlgorithm::Sha512,
        format::HashAlgorithm::Sha3_256 => ipc::HashAlgorithm::Sha3_256,
        format::HashAlgorithm::Sha3_512 => ipc::HashAlgorithm::Sha3_512,
        format::HashAlgorithm::Blake2b => ipc::HashAlgorithm::Blake2b,
        format::HashAlgorithm::Blake3 => ipc::HashAlgorithm::Blake3,
        format::HashAlgorithm::Other(name) => ipc::HashAlgorithm::Other(name.clone()),
    }
}
