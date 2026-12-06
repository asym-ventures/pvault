//! Canonical binary encoding of a frame body, protocol version 1, in the ADR-0005 style
//!
//! All integers are fixed-width little-endian. A string is a `u32` byte length followed by
//! UTF-8; an optional string is a presence byte (`0` absent, `1` present) and the string; a
//! boolean is one byte, `0` or `1`; a list is a `u32` count followed by its items.
//!
//! ```text
//! body     = version:u16 (=1)  tag:u8  fields
//! keyfile  = 0 | 1 len:u32 path-bytes       absolute, no NUL, len <= 4095
//! field    = id:u8 [key:u32 if 6]           0 Password 1 Notes 2 SecretValue 3 HashValue
//!                                           4 Salt 5 Content 6 Entry
//! content  = title:str  kind:u8  body       kinds 1-5 and bodies exactly as ADR-0005
//! entry    = id:u64  created_at:u64  updated_at:u64  title:str  kind:u8  summary
//! summary  kind 1  service:str username:str url:opt has_notes:bool
//!          kind 2  identifier:str tag:u8
//!          kind 3  target_name:str algorithm:u8 [name:str if 255] has_salt:bool
//!          kind 4  (nothing)
//!          kind 5  service:str url:opt has_notes:bool key_count:u32 key:u32*
//!
//! Requests                                  Responses
//! 0x01 Status                               0x81 Status         vault:u8 memory:u8
//! 0x02 CreateVault  passphrase:str keyfile  0x82 Unlocked
//! 0x03 Unlock       passphrase:str keyfile  0x83 Catalog        count:u32 entry*
//! 0x04 ListCatalog                          0x84 FieldValue     value:str
//! 0x05 RevealField  id:u64 field            0x85 Record         content
//! 0x06 CopyField    id:u64 field            0x86 RecordCreated  id:u64
//! 0x07 GetRecord    id:u64                  0x87 Done
//! 0x08 CreateRecord content                 0x88 IdleRemaining  seconds:u32
//! 0x09 UpdateRecord id:u64 content          0x89 Error          kind:u8
//! 0x0A DeleteRecord id:u64
//! 0x0B Lock                                 vault  0 Missing 1 Locked 2 Unlocked
//! 0x0C IdleRemaining                        memory 0 Sufficient 1 Insufficient 2 Unverifiable
//! 0x0D Activity                             kind   0 AuthenticationFailed 1 InsufficientMemory
//!                                                  2 MemoryUnverifiable 3 VaultLocked
//!                                                  4 NotFound 5 InvalidRequest 6 SaveFailed
//!                                                  7 Internal
//! ```
//!
//! Request and response tags are disjoint, so a frame sent the wrong way is rejected.
//! `SecretTag` and `HashAlgorithm` keep their ADR-0005 wire IDs.
//!
//! Every value has exactly one encoding, and decoding accepts nothing else: unknown tags and
//! IDs, presence and boolean bytes other than 0 or 1, invalid UTF-8 or keyfile paths, catalog
//! ids and item-set keys that do not ascend strictly, and trailing bytes are all rejected.
//! Re-encoding anything accepted reproduces it byte for byte. Every length and count is
//! checked against the remaining body before anything is allocated for it

use std::collections::{BTreeMap, BTreeSet};

use zeroize::Zeroizing;

use crate::catalog::{CatalogEntry, RecordSummary, SecretField};
use crate::error::IpcError;
use crate::message::{
    ErrorKind, KeyfilePath, MemoryState, Request, Response, StatusReport, VaultState,
};
use crate::record::{
    Credentials, HashAlgorithm, Hashes, ItemSet, Notes, RecordContent, RecordPayload, SecretTag,
    Secrets,
};

/// First field of every frame body
pub const PROTOCOL_VERSION: u16 = 1;

const REQ_STATUS: u8 = 0x01;
const REQ_CREATE_VAULT: u8 = 0x02;
const REQ_UNLOCK: u8 = 0x03;
const REQ_LIST_CATALOG: u8 = 0x04;
const REQ_REVEAL_FIELD: u8 = 0x05;
const REQ_COPY_FIELD: u8 = 0x06;
const REQ_GET_RECORD: u8 = 0x07;
const REQ_CREATE_RECORD: u8 = 0x08;
const REQ_UPDATE_RECORD: u8 = 0x09;
const REQ_DELETE_RECORD: u8 = 0x0A;
const REQ_LOCK: u8 = 0x0B;
const REQ_IDLE_REMAINING: u8 = 0x0C;
const REQ_ACTIVITY: u8 = 0x0D;

const RESP_STATUS: u8 = 0x81;
const RESP_UNLOCKED: u8 = 0x82;
const RESP_CATALOG: u8 = 0x83;
const RESP_FIELD_VALUE: u8 = 0x84;
const RESP_RECORD: u8 = 0x85;
const RESP_RECORD_CREATED: u8 = 0x86;
const RESP_DONE: u8 = 0x87;
const RESP_IDLE_REMAINING: u8 = 0x88;
const RESP_ERROR: u8 = 0x89;

const KIND_CREDENTIALS: u8 = 1;
const KIND_SECRETS: u8 = 2;
const KIND_HASHES: u8 = 3;
const KIND_NOTES: u8 = 4;
const KIND_ITEM_SET: u8 = 5;

const FIELD_ENTRY: u8 = 6;

const ABSENT: u8 = 0;
const PRESENT: u8 = 1;

const HASH_OTHER: u8 = 0xFF;

/// Smallest catalog entry: id, timestamps, empty title and the `Notes` kind
const MIN_CATALOG_ENTRY_LEN: usize = 8 + 8 + 8 + 4 + 1;
/// Smallest `ItemSet` entry: key and empty value
const MIN_SET_ENTRY_LEN: usize = 4 + 4;
const KEY_LEN: usize = 4;

/// Catalog entries reserved up front, whatever the declared count; enough for a typical vault
const INITIAL_CATALOG_CAPACITY: usize = 256;

/// A message that crosses the socket: a [`Request`] from `pvault-ui` or a [`Response`] from
/// `pvaultd`
///
/// Sealed: its encoding lives in a private trait, so the wire format stays closed to this
/// crate's two message types
pub trait Message: Wire {}

impl Message for Request {}
impl Message for Response {}

/// Body encoding of a [`Message`] after the protocol version; not nameable outside this crate
pub trait Wire: Sized {
    fn encode(&self, out: &mut impl Sink);

    fn decode(input: &mut Reader<'_>) -> Result<Self, IpcError>;

    /// Invariants the types alone cannot express, checked before anything is encoded
    fn validate(&self) -> Result<(), IpcError> {
        Ok(())
    }
}

/// Exact body length of `message`, version and tag included
pub fn body_len<M: Message>(message: &M) -> usize {
    let mut counter = Counter(0);
    write_body(&mut counter, message);
    counter.0
}

pub fn write_body<M: Message>(out: &mut impl Sink, message: &M) {
    out.put_u16(PROTOCOL_VERSION);
    message.encode(out);
}

/// Decodes one body, accepting only its canonical encoding. On error, everything decoded so
/// far is dropped and wiped: no partial message is ever returned
pub fn decode_body<M: Message>(body: &[u8]) -> Result<M, IpcError> {
    let mut input = Reader { bytes: body };
    if input.u16()? != PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion);
    }
    let message = M::decode(&mut input)?;
    if !input.bytes.is_empty() {
        return Err(IpcError::Malformed);
    }
    Ok(message)
}

impl Wire for Request {
    fn encode(&self, out: &mut impl Sink) {
        match self {
            Request::Status => out.put_u8(REQ_STATUS),
            Request::CreateVault {
                passphrase,
                keyfile,
            } => {
                out.put_u8(REQ_CREATE_VAULT);
                out.put_str(passphrase);
                write_keyfile(out, keyfile.as_ref());
            }
            Request::Unlock {
                passphrase,
                keyfile,
            } => {
                out.put_u8(REQ_UNLOCK);
                out.put_str(passphrase);
                write_keyfile(out, keyfile.as_ref());
            }
            Request::ListCatalog => out.put_u8(REQ_LIST_CATALOG),
            Request::RevealField { id, field } => {
                out.put_u8(REQ_REVEAL_FIELD);
                out.put_u64(*id);
                write_field(out, *field);
            }
            Request::CopyField { id, field } => {
                out.put_u8(REQ_COPY_FIELD);
                out.put_u64(*id);
                write_field(out, *field);
            }
            Request::GetRecord { id } => {
                out.put_u8(REQ_GET_RECORD);
                out.put_u64(*id);
            }
            Request::CreateRecord(content) => {
                out.put_u8(REQ_CREATE_RECORD);
                write_content(out, content);
            }
            Request::UpdateRecord { id, content } => {
                out.put_u8(REQ_UPDATE_RECORD);
                out.put_u64(*id);
                write_content(out, content);
            }
            Request::DeleteRecord { id } => {
                out.put_u8(REQ_DELETE_RECORD);
                out.put_u64(*id);
            }
            Request::Lock => out.put_u8(REQ_LOCK),
            Request::IdleRemaining => out.put_u8(REQ_IDLE_REMAINING),
            Request::Activity => out.put_u8(REQ_ACTIVITY),
        }
    }

    fn decode(input: &mut Reader<'_>) -> Result<Self, IpcError> {
        // Struct fields are evaluated in source order, matching the wire order
        Ok(match input.u8()? {
            REQ_STATUS => Request::Status,
            REQ_CREATE_VAULT => Request::CreateVault {
                passphrase: input.str()?,
                keyfile: read_keyfile(input)?,
            },
            REQ_UNLOCK => Request::Unlock {
                passphrase: input.str()?,
                keyfile: read_keyfile(input)?,
            },
            REQ_LIST_CATALOG => Request::ListCatalog,
            REQ_REVEAL_FIELD => Request::RevealField {
                id: input.u64()?,
                field: read_field(input)?,
            },
            REQ_COPY_FIELD => Request::CopyField {
                id: input.u64()?,
                field: read_field(input)?,
            },
            REQ_GET_RECORD => Request::GetRecord { id: input.u64()? },
            REQ_CREATE_RECORD => Request::CreateRecord(read_content(input)?),
            REQ_UPDATE_RECORD => Request::UpdateRecord {
                id: input.u64()?,
                content: read_content(input)?,
            },
            REQ_DELETE_RECORD => Request::DeleteRecord { id: input.u64()? },
            REQ_LOCK => Request::Lock,
            REQ_IDLE_REMAINING => Request::IdleRemaining,
            REQ_ACTIVITY => Request::Activity,
            _ => return Err(IpcError::Malformed),
        })
    }
}

impl Wire for Response {
    fn encode(&self, out: &mut impl Sink) {
        match self {
            Response::Status(report) => {
                out.put_u8(RESP_STATUS);
                out.put_u8(vault_state_id(report.vault));
                out.put_u8(memory_state_id(report.memory));
            }
            Response::Unlocked => out.put_u8(RESP_UNLOCKED),
            Response::Catalog(entries) => {
                out.put_u8(RESP_CATALOG);
                out.put_len(entries.len());
                for entry in entries {
                    write_entry(out, entry);
                }
            }
            Response::FieldValue(value) => {
                out.put_u8(RESP_FIELD_VALUE);
                out.put_str(value);
            }
            Response::Record(content) => {
                out.put_u8(RESP_RECORD);
                write_content(out, content);
            }
            Response::RecordCreated { id } => {
                out.put_u8(RESP_RECORD_CREATED);
                out.put_u64(*id);
            }
            Response::Done => out.put_u8(RESP_DONE),
            Response::IdleRemaining { seconds } => {
                out.put_u8(RESP_IDLE_REMAINING);
                out.put_u32(*seconds);
            }
            Response::Error(kind) => {
                out.put_u8(RESP_ERROR);
                out.put_u8(error_kind_id(*kind));
            }
        }
    }

    fn decode(input: &mut Reader<'_>) -> Result<Self, IpcError> {
        Ok(match input.u8()? {
            RESP_STATUS => Response::Status(StatusReport {
                vault: read_vault_state(input)?,
                memory: read_memory_state(input)?,
            }),
            RESP_UNLOCKED => Response::Unlocked,
            RESP_CATALOG => Response::Catalog(read_catalog(input)?),
            RESP_FIELD_VALUE => Response::FieldValue(input.str()?),
            RESP_RECORD => Response::Record(read_content(input)?),
            RESP_RECORD_CREATED => Response::RecordCreated { id: input.u64()? },
            RESP_DONE => Response::Done,
            RESP_IDLE_REMAINING => Response::IdleRemaining {
                seconds: input.u32()?,
            },
            RESP_ERROR => Response::Error(read_error_kind(input)?),
            _ => return Err(IpcError::Malformed),
        })
    }

    fn validate(&self) -> Result<(), IpcError> {
        match self {
            Response::Catalog(entries) if !entries.windows(2).all(|w| w[0].id < w[1].id) => {
                Err(IpcError::InvalidMessage)
            }
            _ => Ok(()),
        }
    }
}

fn write_keyfile(out: &mut impl Sink, keyfile: Option<&KeyfilePath>) {
    match keyfile {
        Some(path) => {
            out.put_u8(PRESENT);
            out.put_bytes(path.as_bytes());
        }
        None => out.put_u8(ABSENT),
    }
}

fn read_keyfile(input: &mut Reader<'_>) -> Result<Option<KeyfilePath>, IpcError> {
    match input.u8()? {
        ABSENT => Ok(None),
        PRESENT => {
            // The length is checked against the body by `take`, and against the path bound
            // by `from_bytes`, both before anything is allocated
            let len = input.length()?;
            KeyfilePath::from_bytes(input.take(len)?)
                .map(Some)
                .map_err(|_| IpcError::Malformed)
        }
        _ => Err(IpcError::Malformed),
    }
}

fn write_field(out: &mut impl Sink, field: SecretField) {
    let id = match field {
        SecretField::Password => 0,
        SecretField::Notes => 1,
        SecretField::SecretValue => 2,
        SecretField::HashValue => 3,
        SecretField::Salt => 4,
        SecretField::Content => 5,
        SecretField::Entry(key) => {
            out.put_u8(FIELD_ENTRY);
            out.put_u32(key);
            return;
        }
    };
    out.put_u8(id);
}

fn read_field(input: &mut Reader<'_>) -> Result<SecretField, IpcError> {
    Ok(match input.u8()? {
        0 => SecretField::Password,
        1 => SecretField::Notes,
        2 => SecretField::SecretValue,
        3 => SecretField::HashValue,
        4 => SecretField::Salt,
        5 => SecretField::Content,
        FIELD_ENTRY => SecretField::Entry(input.u32()?),
        _ => return Err(IpcError::Malformed),
    })
}

fn write_content(out: &mut impl Sink, content: &RecordContent) {
    out.put_str(&content.title);
    match &content.payload {
        RecordPayload::Credentials(p) => {
            out.put_u8(KIND_CREDENTIALS);
            out.put_str(&p.service);
            out.put_str(&p.username);
            out.put_str(&p.password);
            out.put_opt_str(p.url.as_ref());
            out.put_opt_str(p.notes.as_ref());
        }
        RecordPayload::Secrets(p) => {
            out.put_u8(KIND_SECRETS);
            out.put_str(&p.identifier);
            out.put_str(&p.secret_value);
            out.put_u8(secret_tag_id(p.tag));
        }
        RecordPayload::Hashes(p) => {
            out.put_u8(KIND_HASHES);
            out.put_str(&p.target_name);
            out.put_str(&p.hash_value);
            write_hash_algorithm(out, &p.algorithm);
            out.put_opt_str(p.salt.as_ref());
        }
        RecordPayload::Notes(p) => {
            out.put_u8(KIND_NOTES);
            out.put_str(&p.content);
        }
        RecordPayload::ItemSet(p) => {
            out.put_u8(KIND_ITEM_SET);
            out.put_str(&p.service);
            out.put_opt_str(p.url.as_ref());
            out.put_opt_str(p.notes.as_ref());
            out.put_len(p.set.len());
            for (key, value) in &p.set {
                out.put_u32(*key);
                out.put_str(value);
            }
        }
    }
}

fn read_content(input: &mut Reader<'_>) -> Result<RecordContent, IpcError> {
    let title = input.str()?;
    let payload = match input.u8()? {
        KIND_CREDENTIALS => RecordPayload::Credentials(Credentials {
            service: input.str()?,
            username: input.str()?,
            password: input.str()?,
            url: input.opt_str()?,
            notes: input.opt_str()?,
        }),
        KIND_SECRETS => RecordPayload::Secrets(Secrets {
            identifier: input.str()?,
            secret_value: input.str()?,
            tag: read_secret_tag(input)?,
        }),
        KIND_HASHES => RecordPayload::Hashes(Hashes {
            target_name: input.str()?,
            hash_value: input.str()?,
            algorithm: read_hash_algorithm(input)?,
            salt: input.opt_str()?,
        }),
        KIND_NOTES => RecordPayload::Notes(Notes {
            content: input.str()?,
        }),
        KIND_ITEM_SET => RecordPayload::ItemSet(ItemSet {
            service: input.str()?,
            url: input.opt_str()?,
            notes: input.opt_str()?,
            set: read_set(input)?,
        }),
        _ => return Err(IpcError::Malformed),
    };
    Ok(RecordContent { title, payload })
}

fn read_set(input: &mut Reader<'_>) -> Result<BTreeMap<u32, Zeroizing<String>>, IpcError> {
    let count = input.count(MIN_SET_ENTRY_LEN)?;
    let mut set = BTreeMap::new();
    for _ in 0..count {
        let key = input.u32()?;
        if set.last_key_value().is_some_and(|(&prev, _)| prev >= key) {
            return Err(IpcError::Malformed);
        }
        set.insert(key, input.str()?);
    }
    Ok(set)
}

fn write_entry(out: &mut impl Sink, entry: &CatalogEntry) {
    out.put_u64(entry.id);
    out.put_u64(entry.created_at);
    out.put_u64(entry.updated_at);
    out.put_str(&entry.title);
    match &entry.summary {
        RecordSummary::Credentials {
            service,
            username,
            url,
            has_notes,
        } => {
            out.put_u8(KIND_CREDENTIALS);
            out.put_str(service);
            out.put_str(username);
            out.put_opt_str(url.as_ref());
            out.put_bool(*has_notes);
        }
        RecordSummary::Secrets { identifier, tag } => {
            out.put_u8(KIND_SECRETS);
            out.put_str(identifier);
            out.put_u8(secret_tag_id(*tag));
        }
        RecordSummary::Hashes {
            target_name,
            algorithm,
            has_salt,
        } => {
            out.put_u8(KIND_HASHES);
            out.put_str(target_name);
            write_hash_algorithm(out, algorithm);
            out.put_bool(*has_salt);
        }
        RecordSummary::Notes => out.put_u8(KIND_NOTES),
        RecordSummary::ItemSet {
            service,
            url,
            has_notes,
            keys,
        } => {
            out.put_u8(KIND_ITEM_SET);
            out.put_str(service);
            out.put_opt_str(url.as_ref());
            out.put_bool(*has_notes);
            out.put_len(keys.len());
            for key in keys {
                out.put_u32(*key);
            }
        }
    }
}

fn read_catalog(input: &mut Reader<'_>) -> Result<Vec<CatalogEntry>, IpcError> {
    let count = input.count(MIN_CATALOG_ENTRY_LEN)?;
    // Past the initial reservation, allocation follows entries actually decoded, never the
    // declared count. Growth moves entry shells (ids, timestamps and string pointers), never
    // string contents, which live in their own wiped allocations
    let mut entries: Vec<CatalogEntry> = Vec::with_capacity(count.min(INITIAL_CATALOG_CAPACITY));
    for _ in 0..count {
        let entry = read_entry(input)?;
        if entries.last().is_some_and(|prev| prev.id >= entry.id) {
            return Err(IpcError::Malformed);
        }
        entries.push(entry);
    }
    Ok(entries)
}

fn read_entry(input: &mut Reader<'_>) -> Result<CatalogEntry, IpcError> {
    let id = input.u64()?;
    let created_at = input.u64()?;
    let updated_at = input.u64()?;
    let title = input.str()?;
    let summary = match input.u8()? {
        KIND_CREDENTIALS => RecordSummary::Credentials {
            service: input.str()?,
            username: input.str()?,
            url: input.opt_str()?,
            has_notes: input.bool()?,
        },
        KIND_SECRETS => RecordSummary::Secrets {
            identifier: input.str()?,
            tag: read_secret_tag(input)?,
        },
        KIND_HASHES => RecordSummary::Hashes {
            target_name: input.str()?,
            algorithm: read_hash_algorithm(input)?,
            has_salt: input.bool()?,
        },
        KIND_NOTES => RecordSummary::Notes,
        KIND_ITEM_SET => RecordSummary::ItemSet {
            service: input.str()?,
            url: input.opt_str()?,
            has_notes: input.bool()?,
            keys: read_keys(input)?,
        },
        _ => return Err(IpcError::Malformed),
    };
    Ok(CatalogEntry {
        id,
        title,
        created_at,
        updated_at,
        summary,
    })
}

fn read_keys(input: &mut Reader<'_>) -> Result<BTreeSet<u32>, IpcError> {
    let count = input.count(KEY_LEN)?;
    let mut keys = BTreeSet::new();
    for _ in 0..count {
        let key = input.u32()?;
        if keys.last().is_some_and(|&prev| prev >= key) {
            return Err(IpcError::Malformed);
        }
        keys.insert(key);
    }
    Ok(keys)
}

fn secret_tag_id(tag: SecretTag) -> u8 {
    match tag {
        SecretTag::ApiKey => 0,
        SecretTag::PrivateKey => 1,
        SecretTag::SeedPhrase => 2,
        SecretTag::RecoveryCode => 3,
        SecretTag::Custom => 4,
    }
}

fn read_secret_tag(input: &mut Reader<'_>) -> Result<SecretTag, IpcError> {
    Ok(match input.u8()? {
        0 => SecretTag::ApiKey,
        1 => SecretTag::PrivateKey,
        2 => SecretTag::SeedPhrase,
        3 => SecretTag::RecoveryCode,
        4 => SecretTag::Custom,
        _ => return Err(IpcError::Malformed),
    })
}

fn write_hash_algorithm(out: &mut impl Sink, algorithm: &HashAlgorithm) {
    let id = match algorithm {
        HashAlgorithm::Md5 => 0,
        HashAlgorithm::Sha1 => 1,
        HashAlgorithm::Sha256 => 2,
        HashAlgorithm::Sha384 => 3,
        HashAlgorithm::Sha512 => 4,
        HashAlgorithm::Sha3_256 => 5,
        HashAlgorithm::Sha3_512 => 6,
        HashAlgorithm::Blake2b => 7,
        HashAlgorithm::Blake3 => 8,
        HashAlgorithm::Other(name) => {
            out.put_u8(HASH_OTHER);
            out.put_str(name);
            return;
        }
    };
    out.put_u8(id);
}

fn read_hash_algorithm(input: &mut Reader<'_>) -> Result<HashAlgorithm, IpcError> {
    Ok(match input.u8()? {
        0 => HashAlgorithm::Md5,
        1 => HashAlgorithm::Sha1,
        2 => HashAlgorithm::Sha256,
        3 => HashAlgorithm::Sha384,
        4 => HashAlgorithm::Sha512,
        5 => HashAlgorithm::Sha3_256,
        6 => HashAlgorithm::Sha3_512,
        7 => HashAlgorithm::Blake2b,
        8 => HashAlgorithm::Blake3,
        HASH_OTHER => HashAlgorithm::Other(input.str()?),
        _ => return Err(IpcError::Malformed),
    })
}

fn vault_state_id(state: VaultState) -> u8 {
    match state {
        VaultState::Missing => 0,
        VaultState::Locked => 1,
        VaultState::Unlocked => 2,
    }
}

fn read_vault_state(input: &mut Reader<'_>) -> Result<VaultState, IpcError> {
    Ok(match input.u8()? {
        0 => VaultState::Missing,
        1 => VaultState::Locked,
        2 => VaultState::Unlocked,
        _ => return Err(IpcError::Malformed),
    })
}

fn memory_state_id(state: MemoryState) -> u8 {
    match state {
        MemoryState::Sufficient => 0,
        MemoryState::Insufficient => 1,
        MemoryState::Unverifiable => 2,
    }
}

fn read_memory_state(input: &mut Reader<'_>) -> Result<MemoryState, IpcError> {
    Ok(match input.u8()? {
        0 => MemoryState::Sufficient,
        1 => MemoryState::Insufficient,
        2 => MemoryState::Unverifiable,
        _ => return Err(IpcError::Malformed),
    })
}

fn error_kind_id(kind: ErrorKind) -> u8 {
    match kind {
        ErrorKind::AuthenticationFailed => 0,
        ErrorKind::InsufficientMemory => 1,
        ErrorKind::MemoryUnverifiable => 2,
        ErrorKind::VaultLocked => 3,
        ErrorKind::NotFound => 4,
        ErrorKind::InvalidRequest => 5,
        ErrorKind::SaveFailed => 6,
        ErrorKind::Internal => 7,
    }
}

fn read_error_kind(input: &mut Reader<'_>) -> Result<ErrorKind, IpcError> {
    Ok(match input.u8()? {
        0 => ErrorKind::AuthenticationFailed,
        1 => ErrorKind::InsufficientMemory,
        2 => ErrorKind::MemoryUnverifiable,
        3 => ErrorKind::VaultLocked,
        4 => ErrorKind::NotFound,
        5 => ErrorKind::InvalidRequest,
        6 => ErrorKind::SaveFailed,
        7 => ErrorKind::Internal,
        _ => return Err(IpcError::Malformed),
    })
}

/// Encoding target; a message is encoded once into a `Counter` to size the frame, then once
/// into a `SliceWriter` over the frame buffer
pub trait Sink {
    fn put(&mut self, bytes: &[u8]);

    fn put_u8(&mut self, value: u8) {
        self.put(&[value]);
    }

    fn put_u16(&mut self, value: u16) {
        self.put(&value.to_le_bytes());
    }

    fn put_u32(&mut self, value: u32) {
        self.put(&value.to_le_bytes());
    }

    fn put_u64(&mut self, value: u64) {
        self.put(&value.to_le_bytes());
    }

    fn put_bool(&mut self, value: bool) {
        self.put_u8(u8::from(value));
    }

    /// Lengths and counts fit `u32` whenever the body passed the 64 MiB bound, which is
    /// checked before anything is written; the counting pass needs only the width
    fn put_len(&mut self, len: usize) {
        self.put_u32(u32::try_from(len).unwrap_or(u32::MAX));
    }

    fn put_bytes(&mut self, bytes: &[u8]) {
        self.put_len(bytes.len());
        self.put(bytes);
    }

    fn put_str(&mut self, value: &str) {
        self.put_bytes(value.as_bytes());
    }

    fn put_opt_str(&mut self, value: Option<&Zeroizing<String>>) {
        match value {
            Some(value) => {
                self.put_u8(PRESENT);
                self.put_str(value);
            }
            None => self.put_u8(ABSENT),
        }
    }
}

pub struct Counter(usize);

impl Sink for Counter {
    fn put(&mut self, bytes: &[u8]) {
        self.0 = self.0.saturating_add(bytes.len());
    }
}

/// Writes into a buffer sized by a `Counter` pass over the same message, so it never runs
/// out of room
pub struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn position(&self) -> usize {
        self.pos
    }
}

impl Sink for SliceWriter<'_> {
    fn put(&mut self, bytes: &[u8]) {
        let end = self.pos + bytes.len();
        self.buf[self.pos..end].copy_from_slice(bytes);
        self.pos = end;
    }
}

/// Bounds-checked cursor over a frame body; running out of input is malformed
pub struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], IpcError> {
        let (head, tail) = self
            .bytes
            .split_at_checked(len)
            .ok_or(IpcError::Malformed)?;
        self.bytes = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], IpcError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, IpcError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, IpcError> {
        self.array().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Result<u32, IpcError> {
        self.array().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Result<u64, IpcError> {
        self.array().map(u64::from_le_bytes)
    }

    fn bool(&mut self) -> Result<bool, IpcError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(IpcError::Malformed),
        }
    }

    fn length(&mut self) -> Result<usize, IpcError> {
        usize::try_from(self.u32()?).map_err(|_| IpcError::Malformed)
    }

    /// Element count, rejected unless the remaining body could hold that many elements of
    /// at least `min_len` bytes, so a forged count cannot drive allocation or a long loop
    fn count(&mut self, min_len: usize) -> Result<usize, IpcError> {
        let count = self.length()?;
        if count > self.bytes.len() / min_len {
            return Err(IpcError::Malformed);
        }
        Ok(count)
    }

    /// The length is checked against the remaining body before the string is allocated
    fn str(&mut self) -> Result<Zeroizing<String>, IpcError> {
        let len = self.length()?;
        let text = std::str::from_utf8(self.take(len)?).map_err(|_| IpcError::Malformed)?;
        // Exact-capacity copy that is never reallocated, so no unwiped copy is left behind
        Ok(Zeroizing::new(text.to_owned()))
    }

    fn opt_str(&mut self) -> Result<Option<Zeroizing<String>>, IpcError> {
        match self.u8()? {
            ABSENT => Ok(None),
            PRESENT => self.str().map(Some),
            _ => Err(IpcError::Malformed),
        }
    }
}
