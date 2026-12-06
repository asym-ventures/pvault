//! Shared fixtures; not every test binary uses every helper
#![allow(dead_code)]

use std::collections::BTreeMap;

use vault_crypto::{KdfParams, MasterKey, Salt};
use vault_format::{
    Credentials, HashAlgorithm, Hashes, ItemSet, Notes, Record, RecordPayload, SecretTag, Secrets,
    VaultContainer,
};
use zeroize::Zeroizing;

/// Every string in `sample_container` contains this, so log output can be scanned for it
pub const MARKER: &str = "s3cr3t";

pub fn zs(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

/// Fixed test key: no Argon2id run needed to exercise sealing and opening
pub fn key() -> MasterKey {
    MasterKey::from_slice(&[0xA5; MasterKey::LEN]).unwrap()
}

pub fn kdf_params() -> KdfParams {
    KdfParams::new(KdfParams::MIN_MEMORY_KIB, 3, 4).unwrap()
}

pub fn salt() -> Salt {
    Salt::from_bytes([0x5A; Salt::LEN])
}

/// One record of every ADR-0005 variant, both option states, and non-ASCII text
pub fn sample_container() -> VaultContainer {
    VaultContainer {
        next_id: 9,
        records: vec![
            Record {
                id: 1,
                title: zs("s3cr3t bank"),
                created_at: 1_700_000_000,
                updated_at: 1_700_000_100,
                payload: RecordPayload::Credentials(Credentials {
                    service: zs("s3cr3t-service"),
                    username: zs("s3cr3t-user"),
                    password: zs("s3cr3t-pässwörd ✓"),
                    url: Some(zs("s3cr3t.example.org")),
                    notes: None,
                }),
            },
            Record {
                id: 2,
                title: zs("s3cr3t api"),
                created_at: 1_700_000_200,
                updated_at: 1_700_000_200,
                payload: RecordPayload::Secrets(Secrets {
                    identifier: zs("s3cr3t-id"),
                    secret_value: zs("s3cr3t-api-key"),
                    tag: SecretTag::ApiKey,
                }),
            },
            Record {
                id: 3,
                title: zs("s3cr3t iso"),
                created_at: 1_700_000_300,
                // Earlier than created_at: host clocks differ, must still round-trip
                updated_at: 1_600_000_000,
                payload: RecordPayload::Hashes(Hashes {
                    target_name: zs("s3cr3t.iso"),
                    hash_value: zs("s3cr3t-digest"),
                    algorithm: HashAlgorithm::Other(zs("s3cr3t-algo")),
                    salt: Some(zs("s3cr3t-salt")),
                }),
            },
            Record {
                id: 5,
                title: zs("s3cr3t note"),
                created_at: 0,
                updated_at: u64::MAX,
                payload: RecordPayload::Notes(Notes {
                    content: zs("s3cr3t\nmulti-line note"),
                }),
            },
            Record {
                id: 8,
                title: zs("s3cr3t set"),
                created_at: 1_700_000_500,
                updated_at: 1_700_000_600,
                payload: RecordPayload::ItemSet(ItemSet {
                    service: zs("s3cr3t-recovery"),
                    url: None,
                    notes: Some(zs("s3cr3t-notes")),
                    set: BTreeMap::from([
                        (0, zs("s3cr3t-first")),
                        (7, zs("s3cr3t")),
                        (u32::MAX, zs("s3cr3t-last")),
                    ]),
                }),
            },
        ],
    }
}

/// Spec-side encoder written from the ADR-0005 rev 0.2.0 wire layout, independent of the
/// crate's codec, so tests compare against the specification rather than the implementation
#[derive(Default)]
pub struct Wire(pub Vec<u8>);

impl Wire {
    pub fn u8(mut self, value: u8) -> Self {
        self.0.push(value);
        self
    }

    pub fn u16(mut self, value: u16) -> Self {
        self.0.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn u32(mut self, value: u32) -> Self {
        self.0.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn u64(mut self, value: u64) -> Self {
        self.0.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn raw(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self
    }

    pub fn str(self, text: &str) -> Self {
        self.u32(u32::try_from(text.len()).unwrap())
            .raw(text.as_bytes())
    }

    pub fn none(self) -> Self {
        self.u8(0)
    }

    pub fn some(self, text: &str) -> Self {
        self.u8(1).str(text)
    }

    /// `schema_version`, `next_id` and `record_count`
    pub fn container(next_id: u64, record_count: u32) -> Self {
        Self::default().u16(1).u64(next_id).u32(record_count)
    }

    /// Record metadata up to and including the kind byte
    pub fn record(self, id: u64, title: &str, kind: u8) -> Self {
        self.u64(id).u64(10).u64(20).str(title).u8(kind)
    }

    pub fn note(self, id: u64, content: &str) -> Self {
        self.record(id, "t", 4).str(content)
    }
}

/// Deterministic xorshift64* so noise tests are reproducible without a dependency
pub struct XorShift(u64);

impl XorShift {
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(bound).unwrap()).unwrap()
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64().to_le_bytes()[0]).collect()
    }
}
