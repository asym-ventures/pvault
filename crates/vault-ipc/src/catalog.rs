//! Masked catalog summaries and single-field references (`FR-UI-002`, `FR-UI-003`,
//! `FR-CLIP-001`)
//!
//! A summary carries a record's non-sensitive fields in clear and says only whether each
//! optional sensitive field is present. Passwords, secret values, hashes, salts, notes, note
//! content and item-set values never appear in a summary, not even as a length: the UI masks
//! them and fetches one at a time with [`Request::RevealField`] or [`Request::CopyField`].
//!
//! Strings are still record content, so they are `Zeroizing<String>` and wipe on drop
//! (`SEC-MEM-003`); `Debug` prints none of them (`SEC-AUDIT-001`)
//!
//! [`Request::RevealField`]: crate::message::Request::RevealField
//! [`Request::CopyField`]: crate::message::Request::CopyField

use std::collections::BTreeSet;
use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::record::{HashAlgorithm, SecretTag};

/// One row of the masked catalog
#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CatalogEntry {
    pub id: u64,
    pub title: Zeroizing<String>,
    /// Unix seconds
    pub created_at: u64,
    /// Unix seconds; not required to be `>= created_at`, host clocks differ
    pub updated_at: u64,
    pub summary: RecordSummary,
}

impl fmt::Debug for CatalogEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CatalogEntry")
            .field("id", &self.id)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

/// The non-sensitive part of a record, one variant per ADR-0005 category
#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub enum RecordSummary {
    /// `password` is masked
    Credentials {
        service: Zeroizing<String>,
        username: Zeroizing<String>,
        url: Option<Zeroizing<String>>,
        has_notes: bool,
    },

    /// `secret_value` is masked
    Secrets {
        identifier: Zeroizing<String>,
        #[zeroize(skip)]
        tag: SecretTag,
    },

    /// `hash_value` is masked
    Hashes {
        target_name: Zeroizing<String>,
        algorithm: HashAlgorithm,
        has_salt: bool,
    },

    /// `content` is masked
    Notes,

    /// Every value is masked; `keys` lists which entries exist
    ItemSet {
        service: Zeroizing<String>,
        url: Option<Zeroizing<String>>,
        has_notes: bool,
        /// Entry keys are positions, not content
        #[zeroize(skip)]
        keys: BTreeSet<u32>,
    },
}

impl fmt::Debug for RecordSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            RecordSummary::Credentials { .. } => "Credentials",
            RecordSummary::Secrets { .. } => "Secrets",
            RecordSummary::Hashes { .. } => "Hashes",
            RecordSummary::Notes => "Notes",
            RecordSummary::ItemSet { .. } => "ItemSet",
        };
        f.debug_struct(kind).finish_non_exhaustive()
    }
}

/// A masked field, revealed or copied on its own; revealing one never reveals another
/// (`FR-UI-003`). `pvaultd` answers [`ErrorKind::NotFound`] when the record has no such field
///
/// [`ErrorKind::NotFound`]: crate::message::ErrorKind::NotFound
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretField {
    /// `Credentials.password`
    Password,

    /// `Credentials.notes` or `ItemSet.notes`
    Notes,

    /// `Secrets.secret_value`
    SecretValue,

    /// `Hashes.hash_value`
    HashValue,

    /// `Hashes.salt`
    Salt,

    /// `Notes.content`
    Content,

    /// The `ItemSet` value under this key
    Entry(u32),
}
