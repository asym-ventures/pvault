//! Canonical binary serialization of the decrypted payload, schema v1 (ADR-0005 rev 0.2.0)
//!
//! All integers are fixed-width little-endian. A string is a `u32` byte length followed by
//! UTF-8; an optional string is a presence byte (`0` absent, `1` present) and the string.
//!
//! ```text
//! payload  = schema_version:u16 (=1)  next_id:u64  record_count:u32  record*
//! record   = id:u64  created_at:u64  updated_at:u64  title:str  kind:u8  body
//! kind 1   Credentials  service:str username:str password:str url:opt notes:opt
//! kind 2   Secrets      identifier:str secret_value:str tag:u8
//! kind 3   Hashes       target_name:str hash_value:str algorithm:u8 [name:str if 255] salt:opt
//! kind 4   Notes        content:str
//! kind 5   ItemSet      service:str url:opt notes:opt entry_count:u32 (key:u32 value:str)*
//! ```
//!
//! Every value has exactly one encoding: record ids and `ItemSet` keys ascend strictly,
//! every id is below `next_id`, tags and presence bytes take only their listed values, and
//! no bytes may trail the last record. `decode` accepts only canonical input, so re-encoding
//! anything it accepts reproduces the input byte for byte

use std::collections::BTreeMap;

use vault_crypto::{SecretBytes, MAX_PAYLOAD_LEN};
use zeroize::Zeroizing;

use crate::container::{
    Credentials, HashAlgorithm, Hashes, ItemSet, Notes, Record, RecordPayload, SecretTag, Secrets,
    VaultContainer,
};
use crate::error::FormatError;

pub const SCHEMA_VERSION: u16 = 1;

const KIND_CREDENTIALS: u8 = 1;
const KIND_SECRETS: u8 = 2;
const KIND_HASHES: u8 = 3;
const KIND_NOTES: u8 = 4;
const KIND_ITEM_SET: u8 = 5;

const ABSENT: u8 = 0;
const PRESENT: u8 = 1;

const HASH_OTHER: u8 = 0xFF;

/// Smallest possible record: id, timestamps, empty title, kind and empty `Notes` content
const MIN_RECORD_LEN: usize = 8 + 8 + 8 + 4 + 1 + 4;
/// Smallest possible `ItemSet` entry: key and empty value
const MIN_ENTRY_LEN: usize = 4 + 4;

/// Serializes `container` into pinned memory that is wiped on drop
///
/// The exact length is computed first, so the 64 MiB bound is enforced before allocating
/// and the buffer is never reallocated, which would leave an unwiped plaintext copy
pub fn encode(container: &VaultContainer) -> Result<SecretBytes, FormatError> {
    let ascending = container.records.windows(2).all(|w| w[0].id < w[1].id);
    let below_next_id = container
        .records
        .last()
        .is_none_or(|last| last.id < container.next_id);
    if !ascending || !below_next_id {
        return Err(FormatError::InvalidContainer);
    }

    let mut counter = Counter(0);
    write_container(&mut counter, container);
    if counter.0 > MAX_PAYLOAD_LEN {
        return Err(FormatError::PayloadTooLarge);
    }

    let mut payload = SecretBytes::zeroed(counter.0);
    let mut writer = SliceWriter {
        buf: payload.as_mut_bytes(),
        pos: 0,
    };
    write_container(&mut writer, container);
    debug_assert_eq!(writer.pos, counter.0);
    Ok(payload)
}

/// Deserializes a decrypted payload, accepting only its canonical encoding
///
/// Input above the 64 MiB bound is rejected outright, so everything `decode` accepts can be
/// re-encoded. Every length and count is checked against the remaining input before
/// anything is allocated. On error, everything decoded so far is dropped and wiped: no
/// partial container or record is ever returned (`SEC-TAMPER-001`)
pub fn decode(bytes: &[u8]) -> Result<VaultContainer, FormatError> {
    if bytes.len() > MAX_PAYLOAD_LEN {
        return Err(FormatError::PayloadTooLarge);
    }
    let mut input = Reader { bytes };
    if input.u16()? != SCHEMA_VERSION {
        return Err(FormatError::UnsupportedSchemaVersion);
    }
    let next_id = input.u64()?;
    let count = input.count(MIN_RECORD_LEN)?;

    let mut records: Vec<Record> = Vec::with_capacity(count);
    for _ in 0..count {
        let record = read_record(&mut input)?;
        let ascending = records.last().is_none_or(|prev| prev.id < record.id);
        if !ascending || record.id >= next_id {
            return Err(FormatError::MalformedPayload);
        }
        records.push(record);
    }
    if !input.bytes.is_empty() {
        return Err(FormatError::MalformedPayload);
    }
    Ok(VaultContainer { next_id, records })
}

fn write_container(out: &mut impl Sink, container: &VaultContainer) {
    out.put_u16(SCHEMA_VERSION);
    out.put_u64(container.next_id);
    out.put_len(container.records.len());
    for record in &container.records {
        write_record(out, record);
    }
}

fn write_record(out: &mut impl Sink, record: &Record) {
    out.put_u64(record.id);
    out.put_u64(record.created_at);
    out.put_u64(record.updated_at);
    out.put_str(&record.title);
    match &record.payload {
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

fn read_record(input: &mut Reader<'_>) -> Result<Record, FormatError> {
    let id = input.u64()?;
    let created_at = input.u64()?;
    let updated_at = input.u64()?;
    let title = input.str()?;
    // Struct fields are evaluated in source order, matching the wire order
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
        _ => return Err(FormatError::MalformedPayload),
    };
    Ok(Record {
        id,
        title,
        created_at,
        updated_at,
        payload,
    })
}

fn read_set(input: &mut Reader<'_>) -> Result<BTreeMap<u32, Zeroizing<String>>, FormatError> {
    let count = input.count(MIN_ENTRY_LEN)?;
    let mut set = BTreeMap::new();
    for _ in 0..count {
        let key = input.u32()?;
        if set.last_key_value().is_some_and(|(&prev, _)| prev >= key) {
            return Err(FormatError::MalformedPayload);
        }
        set.insert(key, input.str()?);
    }
    Ok(set)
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

fn read_secret_tag(input: &mut Reader<'_>) -> Result<SecretTag, FormatError> {
    Ok(match input.u8()? {
        0 => SecretTag::ApiKey,
        1 => SecretTag::PrivateKey,
        2 => SecretTag::SeedPhrase,
        3 => SecretTag::RecoveryCode,
        4 => SecretTag::Custom,
        _ => return Err(FormatError::MalformedPayload),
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

fn read_hash_algorithm(input: &mut Reader<'_>) -> Result<HashAlgorithm, FormatError> {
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
        _ => return Err(FormatError::MalformedPayload),
    })
}

/// Encoding target; `encode` runs the same traversal into a `Counter`, then a `SliceWriter`
trait Sink {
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

    /// Lengths and counts fit `u32` whenever the total passed the 64 MiB bound, which is
    /// checked before anything is written; the counting pass needs only the width
    fn put_len(&mut self, len: usize) {
        self.put_u32(u32::try_from(len).unwrap_or(u32::MAX));
    }

    fn put_str(&mut self, value: &str) {
        self.put_len(value.len());
        self.put(value.as_bytes());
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

struct Counter(usize);

impl Sink for Counter {
    fn put(&mut self, bytes: &[u8]) {
        self.0 = self.0.saturating_add(bytes.len());
    }
}

/// Writes into a buffer sized by a `Counter` pass over the same container, so it never
/// runs out of room
struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl Sink for SliceWriter<'_> {
    fn put(&mut self, bytes: &[u8]) {
        let end = self.pos + bytes.len();
        self.buf[self.pos..end].copy_from_slice(bytes);
        self.pos = end;
    }
}

/// Bounds-checked cursor over a decrypted payload; running out of input is malformed
struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], FormatError> {
        let (head, tail) = self
            .bytes
            .split_at_checked(len)
            .ok_or(FormatError::MalformedPayload)?;
        self.bytes = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], FormatError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, FormatError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, FormatError> {
        self.array().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Result<u32, FormatError> {
        self.array().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Result<u64, FormatError> {
        self.array().map(u64::from_le_bytes)
    }

    /// Element count, rejected unless the remaining input could hold that many elements of
    /// at least `min_len` bytes, so a forged count cannot drive an oversized allocation
    fn count(&mut self, min_len: usize) -> Result<usize, FormatError> {
        let count = usize::try_from(self.u32()?).map_err(|_| FormatError::MalformedPayload)?;
        if count > self.bytes.len() / min_len {
            return Err(FormatError::MalformedPayload);
        }
        Ok(count)
    }

    /// The length is checked against the remaining input before the string is allocated
    fn str(&mut self) -> Result<Zeroizing<String>, FormatError> {
        let len = usize::try_from(self.u32()?).map_err(|_| FormatError::MalformedPayload)?;
        let text =
            std::str::from_utf8(self.take(len)?).map_err(|_| FormatError::MalformedPayload)?;
        // Exact-capacity copy that is never reallocated, so no unwiped copy is left behind
        Ok(Zeroizing::new(text.to_owned()))
    }

    fn opt_str(&mut self) -> Result<Option<Zeroizing<String>>, FormatError> {
        match self.u8()? {
            ABSENT => Ok(None),
            PRESENT => self.str().map(Some),
            _ => Err(FormatError::MalformedPayload),
        }
    }
}
