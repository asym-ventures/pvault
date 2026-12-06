//! Canonical decrypted data model: `VaultContainer` and the five ADR-0005 record variants
//!
//! Every string decoded from the payload is a `Zeroizing<String>`, including `title`
//! (ADR-0005 rev 0.2.0), and every type wipes itself on drop or on `zeroize()`
//! (`SEC-MEM-003`). `Debug` never prints record contents (`SEC-AUDIT-001`)

use std::collections::BTreeMap;
use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Decrypted vault contents
///
/// Invariants, checked by `encode` and `decode`: record ids ascend strictly and every id is
/// below `next_id`, the high-water mark that keeps ids monotonic across deletions (ADR-0005)
#[derive(Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct VaultContainer {
    pub next_id: u64,
    pub records: Vec<Record>,
}

impl VaultContainer {
    /// Empty container; ids are assigned from 1
    pub fn new() -> Self {
        Self {
            next_id: 1,
            records: Vec::new(),
        }
    }
}

impl Default for VaultContainer {
    fn default() -> Self {
        Self::new()
    }
}

/// One vault entry: uniform metadata plus a typed payload (ADR-0005 §1)
#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Record {
    pub id: u64,
    pub title: Zeroizing<String>,
    /// Unix seconds
    pub created_at: u64,
    /// Unix seconds; not required to be `>= created_at`, host clocks differ
    pub updated_at: u64,
    pub payload: RecordPayload,
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("id", &self.id)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("payload", &self.payload)
            .finish_non_exhaustive()
    }
}

/// The five record categories (ADR-0005 §2)
#[derive(Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub enum RecordPayload {
    Credentials(Credentials),
    Secrets(Secrets),
    Hashes(Hashes),
    Notes(Notes),
    ItemSet(ItemSet),
}

#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Credentials {
    pub service: Zeroizing<String>,
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub url: Option<Zeroizing<String>>,
    pub notes: Option<Zeroizing<String>>,
}

#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Secrets {
    pub identifier: Zeroizing<String>,
    pub secret_value: Zeroizing<String>,
    #[zeroize(skip)]
    pub tag: SecretTag,
}

#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Hashes {
    pub target_name: Zeroizing<String>,
    pub hash_value: Zeroizing<String>,
    pub algorithm: HashAlgorithm,
    pub salt: Option<Zeroizing<String>>,
}

#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Notes {
    pub content: Zeroizing<String>,
}

#[derive(PartialEq, Eq, ZeroizeOnDrop)]
pub struct ItemSet {
    pub service: Zeroizing<String>,
    pub url: Option<Zeroizing<String>>,
    pub notes: Option<Zeroizing<String>>,
    /// `BTreeMap` has no `Zeroize` impl; its values are `Zeroizing` and wipe on drop
    #[zeroize(skip)]
    pub set: BTreeMap<u32, Zeroizing<String>>,
}

impl Zeroize for ItemSet {
    fn zeroize(&mut self) {
        self.service.zeroize();
        self.url.zeroize();
        self.notes.zeroize();
        // Each value wipes itself as it is dropped
        self.set.clear();
    }
}

/// Classification of a `Secrets` record; wire IDs are fixed by ADR-0005 rev 0.2.0
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretTag {
    ApiKey,
    PrivateKey,
    SeedPhrase,
    RecoveryCode,
    Custom,
}

/// Digest algorithm of a `Hashes` record; `Other` names anything not listed
#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub enum HashAlgorithm {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_512,
    Blake2b,
    Blake3,
    Other(Zeroizing<String>),
}

impl fmt::Debug for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            HashAlgorithm::Md5 => "Md5",
            HashAlgorithm::Sha1 => "Sha1",
            HashAlgorithm::Sha256 => "Sha256",
            HashAlgorithm::Sha384 => "Sha384",
            HashAlgorithm::Sha512 => "Sha512",
            HashAlgorithm::Sha3_256 => "Sha3_256",
            HashAlgorithm::Sha3_512 => "Sha3_512",
            HashAlgorithm::Blake2b => "Blake2b",
            HashAlgorithm::Blake3 => "Blake3",
            HashAlgorithm::Other(_) => "Other(..)",
        };
        f.write_str(name)
    }
}

/// Payload structs show only their type name: every field is record content
macro_rules! redacted_debug {
    ($($ty:ident),+) => {$(
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($ty)).finish_non_exhaustive()
            }
        }
    )+};
}

redacted_debug!(Credentials, Secrets, Hashes, Notes, ItemSet);
