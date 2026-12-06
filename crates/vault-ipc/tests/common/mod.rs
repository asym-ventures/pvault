//! Shared fixtures and spec-side oracles; not every test binary uses every helper
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, DirBuilder};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use vault_ipc::{
    write_message, CatalogEntry, Credentials, ErrorKind, HashAlgorithm, Hashes, ItemSet,
    KeyfilePath, MemoryState, Message, Notes, RecordContent, RecordPayload, RecordSummary, Request,
    Response, SecretField, SecretTag, Secrets, StatusReport, VaultState,
};
use zeroize::Zeroizing;

/// Every secret string in the samples contains this, so freed memory and log output can be
/// scanned for it
pub const MARKER: &str = "s3cr3t";

/// Wiped copy of a static string; only ever called on literals, so no unwiped source is freed
pub fn zs(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

/// `MARKER-<n>`, written straight into a wiped buffer large enough never to reallocate
pub fn marked(n: u64) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(32));
    write!(text, "{MARKER}-{n}").unwrap();
    text
}

pub const ALL_TAGS: [SecretTag; 5] = [
    SecretTag::ApiKey,
    SecretTag::PrivateKey,
    SecretTag::SeedPhrase,
    SecretTag::RecoveryCode,
    SecretTag::Custom,
];

pub const ALL_FIELDS: [SecretField; 7] = [
    SecretField::Password,
    SecretField::Notes,
    SecretField::SecretValue,
    SecretField::HashValue,
    SecretField::Salt,
    SecretField::Content,
    SecretField::Entry(u32::MAX),
];

pub const ALL_ERROR_KINDS: [ErrorKind; 8] = [
    ErrorKind::AuthenticationFailed,
    ErrorKind::InsufficientMemory,
    ErrorKind::MemoryUnverifiable,
    ErrorKind::VaultLocked,
    ErrorKind::NotFound,
    ErrorKind::InvalidRequest,
    ErrorKind::SaveFailed,
    ErrorKind::Internal,
];

pub const ALL_VAULT_STATES: [VaultState; 3] = [
    VaultState::Missing,
    VaultState::Locked,
    VaultState::Unlocked,
];

pub const ALL_MEMORY_STATES: [MemoryState; 3] = [
    MemoryState::Sufficient,
    MemoryState::Insufficient,
    MemoryState::Unverifiable,
];

/// Every `HashAlgorithm`, `Other` last
pub fn all_algorithms() -> Vec<HashAlgorithm> {
    vec![
        HashAlgorithm::Md5,
        HashAlgorithm::Sha1,
        HashAlgorithm::Sha256,
        HashAlgorithm::Sha384,
        HashAlgorithm::Sha512,
        HashAlgorithm::Sha3_256,
        HashAlgorithm::Sha3_512,
        HashAlgorithm::Blake2b,
        HashAlgorithm::Blake3,
        HashAlgorithm::Other(zs("s3cr3t-algo")),
    ]
}

/// Absolute keyfile path that is not UTF-8
pub fn keyfile() -> KeyfilePath {
    KeyfilePath::new(OsStr::from_bytes(b"/media/s3cr3t-usb/key\xFF.bin")).unwrap()
}

/// One record of every ADR-0005 variant, every tag and algorithm, both option states, empty
/// and non-ASCII text
pub fn contents() -> Vec<RecordContent> {
    let mut contents = vec![
        RecordContent {
            title: zs("s3cr3t bank"),
            payload: RecordPayload::Credentials(Credentials {
                service: zs("s3cr3t-service"),
                username: zs("s3cr3t-user"),
                password: zs("s3cr3t-pässwörd ✓"),
                url: Some(zs("s3cr3t.example.org")),
                notes: None,
            }),
        },
        RecordContent {
            title: zs(""),
            payload: RecordPayload::Credentials(Credentials {
                service: zs(""),
                username: zs(""),
                password: zs(""),
                url: None,
                notes: Some(zs("s3cr3t-notes")),
            }),
        },
        RecordContent {
            title: zs("s3cr3t note"),
            payload: RecordPayload::Notes(Notes {
                content: zs("s3cr3t\nmulti-line note"),
            }),
        },
        RecordContent {
            title: zs("s3cr3t set"),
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
        RecordContent {
            title: zs("s3cr3t empty set"),
            payload: RecordPayload::ItemSet(ItemSet {
                service: zs("s3cr3t-svc"),
                url: Some(zs("s3cr3t.example.net")),
                notes: None,
                set: BTreeMap::new(),
            }),
        },
    ];
    for tag in ALL_TAGS {
        contents.push(RecordContent {
            title: zs("s3cr3t api"),
            payload: RecordPayload::Secrets(Secrets {
                identifier: zs("s3cr3t-id"),
                secret_value: zs("s3cr3t-api-key"),
                tag,
            }),
        });
    }
    for (n, algorithm) in all_algorithms().into_iter().enumerate() {
        contents.push(RecordContent {
            title: zs("s3cr3t iso"),
            payload: RecordPayload::Hashes(Hashes {
                target_name: zs("s3cr3t.iso"),
                hash_value: zs("s3cr3t-digest"),
                algorithm,
                salt: (n % 2 == 0).then(|| zs("s3cr3t-salt")),
            }),
        });
    }
    contents
}

/// A catalog with every summary variant, tag and algorithm, ids strictly ascending
pub fn catalog() -> Vec<CatalogEntry> {
    let mut summaries = vec![
        RecordSummary::Credentials {
            service: zs("s3cr3t-service"),
            username: zs("s3cr3t-user ✓"),
            url: Some(zs("s3cr3t.example.org")),
            has_notes: false,
        },
        RecordSummary::Credentials {
            service: zs(""),
            username: zs(""),
            url: None,
            has_notes: true,
        },
        RecordSummary::Notes,
        RecordSummary::ItemSet {
            service: zs("s3cr3t-recovery"),
            url: None,
            has_notes: true,
            keys: BTreeSet::from([0, 7, u32::MAX]),
        },
        RecordSummary::ItemSet {
            service: zs("s3cr3t-svc"),
            url: Some(zs("s3cr3t.example.net")),
            has_notes: false,
            keys: BTreeSet::new(),
        },
    ];
    for tag in ALL_TAGS {
        summaries.push(RecordSummary::Secrets {
            identifier: zs("s3cr3t-id"),
            tag,
        });
    }
    for (n, algorithm) in all_algorithms().into_iter().enumerate() {
        summaries.push(RecordSummary::Hashes {
            target_name: zs("s3cr3t.iso"),
            algorithm,
            has_salt: n % 2 == 0,
        });
    }
    summaries
        .into_iter()
        .zip(0u64..)
        .map(|(summary, n)| CatalogEntry {
            // Gaps and the extremes: ids need only ascend
            id: if n == 0 { 0 } else { n * 3 + 1 },
            title: marked(n),
            created_at: 1_700_000_000 + n,
            // Earlier than created_at: host clocks differ, must still round-trip
            updated_at: if n % 2 == 0 { u64::MAX } else { 0 },
            summary,
        })
        .chain([CatalogEntry {
            id: u64::MAX,
            title: zs("s3cr3t last"),
            created_at: 0,
            updated_at: 0,
            summary: RecordSummary::Notes,
        }])
        .collect()
}

/// `count` notes entries with marked titles and ids 1..=count
pub fn notes_catalog(count: u64) -> Vec<CatalogEntry> {
    (1..=count)
        .map(|id| CatalogEntry {
            id,
            title: marked(id),
            created_at: id,
            updated_at: id,
            summary: RecordSummary::Notes,
        })
        .collect()
}

/// Every request variant, every field, record kind, tag and algorithm
pub fn all_requests() -> Vec<Request> {
    let mut requests = vec![
        Request::Status,
        Request::CreateVault {
            passphrase: zs("s3cr3t correct horse ✓"),
            keyfile: Some(keyfile()),
        },
        Request::CreateVault {
            passphrase: zs(""),
            keyfile: None,
        },
        Request::Unlock {
            passphrase: zs("s3cr3t battery staple"),
            keyfile: None,
        },
        Request::Unlock {
            passphrase: zs("s3cr3t"),
            keyfile: Some(KeyfilePath::new("/s3cr3t").unwrap()),
        },
        Request::ListCatalog,
        Request::GetRecord { id: 0 },
        Request::GetRecord { id: u64::MAX },
        Request::DeleteRecord { id: 42 },
        Request::Lock,
        Request::IdleRemaining,
        Request::Activity,
    ];
    for field in ALL_FIELDS {
        requests.push(Request::RevealField { id: 7, field });
        requests.push(Request::CopyField {
            id: u64::MAX,
            field,
        });
    }
    requests.push(Request::RevealField {
        id: 1,
        field: SecretField::Entry(0),
    });
    requests.extend(contents().into_iter().map(Request::CreateRecord));
    requests.extend(
        contents()
            .into_iter()
            .zip(1u64..)
            .map(|(content, id)| Request::UpdateRecord { id, content }),
    );
    requests
}

/// Every response variant, every state, error kind, record kind and summary kind
pub fn all_responses() -> Vec<Response> {
    let mut responses = vec![
        Response::Unlocked,
        Response::Catalog(Vec::new()),
        Response::Catalog(catalog()),
        Response::FieldValue(zs("s3cr3t-pässwörd ✓")),
        Response::FieldValue(zs("")),
        Response::RecordCreated { id: 1 },
        Response::RecordCreated { id: u64::MAX },
        Response::Done,
        Response::IdleRemaining { seconds: 0 },
        Response::IdleRemaining { seconds: 300 },
        Response::IdleRemaining { seconds: u32::MAX },
    ];
    for vault in ALL_VAULT_STATES {
        for memory in ALL_MEMORY_STATES {
            responses.push(Response::Status(StatusReport { vault, memory }));
        }
    }
    responses.extend(ALL_ERROR_KINDS.map(Response::Error));
    responses.extend(contents().into_iter().map(Response::Record));
    responses
}

/// The complete frame `write_message` sends for `message`
pub fn frame_of<M: Message>(message: &M) -> Vec<u8> {
    let mut frame = Vec::new();
    write_message(&mut frame, message).unwrap();
    frame
}

/// Spec-side encoder written from the documented wire layout, independent of the crate's
/// codec, so tests compare against the specification rather than the implementation
#[derive(Default)]
pub struct Wire(pub Vec<u8>);

impl Wire {
    /// Version 1 and the message tag
    pub fn body(tag: u8) -> Self {
        Self::default().u16(1).u8(tag)
    }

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

    pub fn bytes(self, bytes: &[u8]) -> Self {
        self.u32(u32::try_from(bytes.len()).unwrap()).raw(bytes)
    }

    pub fn str(self, text: &str) -> Self {
        self.bytes(text.as_bytes())
    }

    pub fn none(self) -> Self {
        self.u8(0)
    }

    pub fn some(self, text: &str) -> Self {
        self.u8(1).str(text)
    }

    /// Catalog entry metadata up to and including the kind byte
    pub fn entry(self, id: u64, title: &str, kind: u8) -> Self {
        self.u64(id).u64(10).u64(20).str(title).u8(kind)
    }

    /// The body with its `u32` little-endian length prefix
    pub fn frame(&self) -> Vec<u8> {
        let mut frame = u32::try_from(self.0.len()).unwrap().to_le_bytes().to_vec();
        frame.extend_from_slice(&self.0);
        frame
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

    pub fn byte(&mut self) -> u8 {
        self.next_u64().to_le_bytes()[0]
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }
}

/// Owner-only scratch directory on tmpfs or ramfs, removed on drop
pub struct TempDir(PathBuf);

impl TempDir {
    /// A new `0700` directory on tmpfs or ramfs, or `None` when the host offers neither, so
    /// socket files never touch a disk (`PORT-CLEAN-001`)
    pub fn ram_backed() -> Option<Self> {
        let root = ["/dev/shm".into(), env::temp_dir()]
            .into_iter()
            .find(|root: &PathBuf| root.is_dir() && is_ram_fs(root))?;
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let path = root.join(format!(
            "pvault-ipc-{}-{}-{nanos}",
            process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        // `create` fails rather than reuse an existing path; the umask may narrow the mode
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Some(Self(path))
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A RAM-backed scratch directory, or `None` after saying why the calling test is skipped
pub fn ram_backed_or_skip(test: &str) -> Option<TempDir> {
    let dir = TempDir::ram_backed();
    if dir.is_none() {
        eprintln!("SKIPPED {test}: neither /dev/shm nor the temp dir is on tmpfs or ramfs");
    }
    dir
}

/// Filesystem type as `stat -f` names it: an oracle that does not share code with the crate
fn is_ram_fs(path: &Path) -> bool {
    let output = Command::new("stat")
        .args(["-f", "-c", "%T"])
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success(), "stat -f failed for {path:?}");
    matches!(
        String::from_utf8(output.stdout).unwrap().trim(),
        "tmpfs" | "ramfs"
    )
}
