//! Editable record content as it crosses the socket, mirroring the ADR-0005 variants
//!
//! `vault-format` holds the canonical types, but `pvault-ui` must never link it (ADR-0003), so
//! this crate keeps its own copy. The id and timestamps are left out: `pvaultd` assigns them.
//!
//! Every string is a `Zeroizing<String>`, the title included (ADR-0005 rev 0.2.0), and every
//! type wipes itself on drop or on `zeroize()` (`SEC-MEM-003`). `Debug` never prints record
//! contents (`SEC-AUDIT-001`)

use std::collections::BTreeMap;
use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A record's title and typed payload: what [`Request::CreateRecord`] and
/// [`Request::UpdateRecord`] send and [`Response::Record`] returns for the edit form
///
/// [`Request::CreateRecord`]: crate::message::Request::CreateRecord
/// [`Request::UpdateRecord`]: crate::message::Request::UpdateRecord
/// [`Response::Record`]: crate::message::Response::Record
#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RecordContent {
    pub title: Zeroizing<String>,
    pub payload: RecordPayload,
}

impl fmt::Debug for RecordContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordContent")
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
