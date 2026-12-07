//! Shared fixtures: an in-process fake pvaultd speaking vault-ipc over a real Unix stream, the
//! real pvaultd built from this workspace, the UI as a child process or on a pseudo-terminal,
//! and RAM-backed scratch directories; not every test binary uses every helper
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::env;
use std::ffi::{CStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{self, Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pvault_ui::app::App;
use pvault_ui::render::render;
use pvault_ui::{
    AppClock, CatalogView, Clipboard, ClipboardFailure, Connect, Connection, Flow, Frame, Key,
    Launcher, LockScreen, Screen, UiError,
};
use vault_ipc::{
    read_message, write_message, CatalogEntry, Credentials, ErrorKind, HashAlgorithm, Hashes,
    ItemSet, MemoryState, Notes, RecordContent, RecordPayload, RecordSummary, Request, Response,
    SecretField, SecretTag, Secrets, StatusReport, VaultState, SOCKET_FILE_NAME,
};
use vault_platform::{Clock, RUNTIME_DIR_NAME};
use zeroize::Zeroizing;

/// Every string in the sample records contains this, titles included, so freed memory and log
/// output can be scanned for it
pub const MARKER: &str = "s3cr3t";

pub const PASSPHRASE: &str = "s3cr3t correct horse battery staple";

/// The daemon's full countdown, as pvaultd reports it right after user activity
pub const IDLE_LIMIT_SECS: u32 = 300;

/// Cheapest in-bounds Argon2id costs, as `--kdf-*` flags for the real pvaultd
pub const CHEAP_KDF_ARGS: [&str; 4] = ["--kdf-memory-kib", "19456", "--kdf-time-cost", "1"];

/// Wiped copy of a static string; only ever called on literals, so no unwiped source is freed
pub fn zs(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

/// Content of one record, as the fake daemon holds it and a real vault is seeded with it
pub enum Body {
    Credentials {
        service: &'static str,
        username: &'static str,
        password: &'static str,
        url: Option<&'static str>,
        notes: Option<&'static str>,
    },
    Secrets {
        identifier: &'static str,
        secret_value: &'static str,
        tag: SecretTag,
    },
    Hashes {
        target_name: &'static str,
        hash_value: &'static str,
        algorithm: &'static str,
        salt: Option<&'static str>,
    },
    Notes {
        content: &'static str,
    },
    ItemSet {
        service: &'static str,
        url: Option<&'static str>,
        notes: Option<&'static str>,
        set: Vec<(u32, &'static str)>,
    },
}

/// One record: its title in a wiped buffer, so a generated catalog frees nothing unwiped
pub struct Sample {
    pub title: Zeroizing<String>,
    pub body: Body,
}

impl Sample {
    pub fn new(title: &str, body: Body) -> Self {
        Self {
            title: zs(title),
            body,
        }
    }

    /// The masked catalog row pvaultd would send
    pub fn entry(&self, id: u64) -> CatalogEntry {
        let summary = match &self.body {
            Body::Credentials {
                service,
                username,
                url,
                notes,
                ..
            } => RecordSummary::Credentials {
                service: zs(service),
                username: zs(username),
                url: url.map(zs),
                has_notes: notes.is_some(),
            },
            Body::Secrets {
                identifier, tag, ..
            } => RecordSummary::Secrets {
                identifier: zs(identifier),
                tag: *tag,
            },
            Body::Hashes {
                target_name,
                algorithm,
                salt,
                ..
            } => RecordSummary::Hashes {
                target_name: zs(target_name),
                algorithm: HashAlgorithm::Other(zs(algorithm)),
                has_salt: salt.is_some(),
            },
            Body::Notes { .. } => RecordSummary::Notes,
            Body::ItemSet {
                service,
                url,
                notes,
                set,
            } => RecordSummary::ItemSet {
                service: zs(service),
                url: url.map(zs),
                has_notes: notes.is_some(),
                keys: set.iter().map(|(key, _)| *key).collect::<BTreeSet<u32>>(),
            },
        };
        CatalogEntry {
            id,
            title: Zeroizing::new(self.title.as_str().to_owned()),
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            summary,
        }
    }

    /// A masked field's plaintext, if the record has that field
    pub fn field(&self, field: SecretField) -> Option<&'static str> {
        match (&self.body, field) {
            (Body::Credentials { password, .. }, SecretField::Password) => Some(password),
            (Body::Credentials { notes, .. }, SecretField::Notes) => *notes,
            (Body::Secrets { secret_value, .. }, SecretField::SecretValue) => Some(secret_value),
            (Body::Hashes { hash_value, .. }, SecretField::HashValue) => Some(hash_value),
            (Body::Hashes { salt, .. }, SecretField::Salt) => *salt,
            (Body::Notes { content }, SecretField::Content) => Some(content),
            (Body::ItemSet { notes, .. }, SecretField::Notes) => *notes,
            (Body::ItemSet { set, .. }, SecretField::Entry(key)) => set
                .iter()
                .find(|(entry, _)| *entry == key)
                .map(|(_, value)| *value),
            _ => None,
        }
    }

    /// The record as `CreateRecord` content, to seed a real vault
    pub fn content(&self) -> RecordContent {
        let payload = match &self.body {
            Body::Credentials {
                service,
                username,
                password,
                url,
                notes,
            } => RecordPayload::Credentials(Credentials {
                service: zs(service),
                username: zs(username),
                password: zs(password),
                url: url.map(zs),
                notes: notes.map(zs),
            }),
            Body::Secrets {
                identifier,
                secret_value,
                tag,
            } => RecordPayload::Secrets(Secrets {
                identifier: zs(identifier),
                secret_value: zs(secret_value),
                tag: *tag,
            }),
            Body::Hashes {
                target_name,
                hash_value,
                algorithm,
                salt,
            } => RecordPayload::Hashes(Hashes {
                target_name: zs(target_name),
                hash_value: zs(hash_value),
                algorithm: HashAlgorithm::Other(zs(algorithm)),
                salt: salt.map(zs),
            }),
            Body::Notes { content } => RecordPayload::Notes(Notes {
                content: zs(content),
            }),
            Body::ItemSet {
                service,
                url,
                notes,
                set,
            } => RecordPayload::ItemSet(ItemSet {
                service: zs(service),
                url: url.map(zs),
                notes: notes.map(zs),
                set: set.iter().map(|(key, value)| (*key, zs(value))).collect(),
            }),
        };
        RecordContent {
            title: Zeroizing::new(self.title.as_str().to_owned()),
            payload,
        }
    }
}

/// One record of every ADR-0005 variant with both option states and non-ASCII text; every
/// string contains [`MARKER`]. Ids are 1 to 5 in this order
pub fn samples() -> Vec<Sample> {
    vec![
        Sample::new(
            "s3cr3t bank",
            Body::Credentials {
                service: "s3cr3t-service",
                username: "s3cr3t-user",
                password: "s3cr3t-pässwörd ✓",
                url: Some("s3cr3t.example.org"),
                notes: Some("s3cr3t-credential-notes"),
            },
        ),
        Sample::new(
            "s3cr3t api",
            Body::Secrets {
                identifier: "s3cr3t-id",
                secret_value: "s3cr3t-api-key",
                tag: SecretTag::PrivateKey,
            },
        ),
        Sample::new(
            "s3cr3t iso",
            Body::Hashes {
                target_name: "s3cr3t.iso",
                hash_value: "s3cr3t-digest",
                algorithm: "s3cr3t-algo",
                salt: Some("s3cr3t-salt"),
            },
        ),
        Sample::new(
            "s3cr3t note",
            Body::Notes {
                content: "s3cr3t-note-line\nsecond line",
            },
        ),
        Sample::new(
            "s3cr3t set",
            Body::ItemSet {
                service: "s3cr3t-recovery",
                url: None,
                notes: Some("s3cr3t-set-notes"),
                set: vec![(0, "s3cr3t-first"), (7, "s3cr3t-seventh")],
            },
        ),
    ]
}

/// Every masked field of the samples with its plaintext's first line, by record id
pub fn sample_fields() -> Vec<(u64, SecretField, &'static str)> {
    vec![
        (1, SecretField::Password, "s3cr3t-pässwörd ✓"),
        (1, SecretField::Notes, "s3cr3t-credential-notes"),
        (2, SecretField::SecretValue, "s3cr3t-api-key"),
        (3, SecretField::HashValue, "s3cr3t-digest"),
        (3, SecretField::Salt, "s3cr3t-salt"),
        (4, SecretField::Content, "s3cr3t-note-line"),
        (5, SecretField::Notes, "s3cr3t-set-notes"),
        (5, SecretField::Entry(0), "s3cr3t-first"),
        (5, SecretField::Entry(7), "s3cr3t-seventh"),
    ]
}

/// `count` note records titled `record-<n>`; every tenth also contains [`MARKER`]
pub fn many_samples(count: usize) -> Vec<Sample> {
    (0..count)
        .map(|n| {
            let title = if n % 10 == 0 {
                format!("record-{n:04} {MARKER}")
            } else {
                format!("record-{n:04}")
            };
            Sample {
                title: Zeroizing::new(title),
                body: Body::Credentials {
                    service: "service.example",
                    username: "someone",
                    password: "pw-value",
                    url: None,
                    notes: None,
                },
            }
        })
        .collect()
}

/// One stored record in the fake daemon
pub struct StoredRecord {
    pub id: u64,
    pub content: RecordContent,
}

impl StoredRecord {
    pub fn entry(&self) -> CatalogEntry {
        let summary = match &self.content.payload {
            RecordPayload::Credentials(record) => RecordSummary::Credentials {
                service: Zeroizing::new(record.service.as_str().to_owned()),
                username: Zeroizing::new(record.username.as_str().to_owned()),
                url: record
                    .url
                    .as_ref()
                    .map(|url| Zeroizing::new(url.as_str().to_owned())),
                has_notes: record.notes.is_some(),
            },
            RecordPayload::Secrets(record) => RecordSummary::Secrets {
                identifier: Zeroizing::new(record.identifier.as_str().to_owned()),
                tag: record.tag,
            },
            RecordPayload::Hashes(record) => RecordSummary::Hashes {
                target_name: Zeroizing::new(record.target_name.as_str().to_owned()),
                algorithm: clone_algorithm(&record.algorithm),
                has_salt: record.salt.is_some(),
            },
            RecordPayload::Notes(_) => RecordSummary::Notes,
            RecordPayload::ItemSet(record) => RecordSummary::ItemSet {
                service: Zeroizing::new(record.service.as_str().to_owned()),
                url: record
                    .url
                    .as_ref()
                    .map(|url| Zeroizing::new(url.as_str().to_owned())),
                has_notes: record.notes.is_some(),
                keys: record.set.keys().copied().collect(),
            },
        };
        CatalogEntry {
            id: self.id,
            title: Zeroizing::new(self.content.title.as_str().to_owned()),
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            summary,
        }
    }

    pub fn field(&self, field: SecretField) -> Option<Zeroizing<String>> {
        let value = match (&self.content.payload, field) {
            (RecordPayload::Credentials(record), SecretField::Password) => {
                Some(record.password.as_str())
            }
            (RecordPayload::Credentials(record), SecretField::Notes) => {
                record.notes.as_deref().map(String::as_str)
            }
            (RecordPayload::Secrets(record), SecretField::SecretValue) => {
                Some(record.secret_value.as_str())
            }
            (RecordPayload::Hashes(record), SecretField::HashValue) => {
                Some(record.hash_value.as_str())
            }
            (RecordPayload::Hashes(record), SecretField::Salt) => {
                record.salt.as_deref().map(String::as_str)
            }
            (RecordPayload::Notes(record), SecretField::Content) => Some(record.content.as_str()),
            (RecordPayload::ItemSet(record), SecretField::Notes) => {
                record.notes.as_deref().map(String::as_str)
            }
            (RecordPayload::ItemSet(record), SecretField::Entry(key)) => {
                record.set.get(&key).map(|value| value.as_str())
            }
            _ => None,
        }?;
        Some(Zeroizing::new(value.to_owned()))
    }
}

fn clone_algorithm(algorithm: &HashAlgorithm) -> HashAlgorithm {
    match algorithm {
        HashAlgorithm::Md5 => HashAlgorithm::Md5,
        HashAlgorithm::Sha1 => HashAlgorithm::Sha1,
        HashAlgorithm::Sha256 => HashAlgorithm::Sha256,
        HashAlgorithm::Sha384 => HashAlgorithm::Sha384,
        HashAlgorithm::Sha512 => HashAlgorithm::Sha512,
        HashAlgorithm::Sha3_256 => HashAlgorithm::Sha3_256,
        HashAlgorithm::Sha3_512 => HashAlgorithm::Sha3_512,
        HashAlgorithm::Blake2b => HashAlgorithm::Blake2b,
        HashAlgorithm::Blake3 => HashAlgorithm::Blake3,
        HashAlgorithm::Other(name) => {
            HashAlgorithm::Other(Zeroizing::new(name.as_str().to_owned()))
        }
    }
}

pub fn clone_content(content: &RecordContent) -> RecordContent {
    let payload = match &content.payload {
        RecordPayload::Credentials(record) => RecordPayload::Credentials(Credentials {
            service: Zeroizing::new(record.service.as_str().to_owned()),
            username: Zeroizing::new(record.username.as_str().to_owned()),
            password: Zeroizing::new(record.password.as_str().to_owned()),
            url: record
                .url
                .as_ref()
                .map(|url| Zeroizing::new(url.as_str().to_owned())),
            notes: record
                .notes
                .as_ref()
                .map(|notes| Zeroizing::new(notes.as_str().to_owned())),
        }),
        RecordPayload::Secrets(record) => RecordPayload::Secrets(Secrets {
            identifier: Zeroizing::new(record.identifier.as_str().to_owned()),
            secret_value: Zeroizing::new(record.secret_value.as_str().to_owned()),
            tag: record.tag,
        }),
        RecordPayload::Hashes(record) => RecordPayload::Hashes(Hashes {
            target_name: Zeroizing::new(record.target_name.as_str().to_owned()),
            hash_value: Zeroizing::new(record.hash_value.as_str().to_owned()),
            algorithm: clone_algorithm(&record.algorithm),
            salt: record
                .salt
                .as_ref()
                .map(|salt| Zeroizing::new(salt.as_str().to_owned())),
        }),
        RecordPayload::Notes(record) => RecordPayload::Notes(Notes {
            content: Zeroizing::new(record.content.as_str().to_owned()),
        }),
        RecordPayload::ItemSet(record) => RecordPayload::ItemSet(ItemSet {
            service: Zeroizing::new(record.service.as_str().to_owned()),
            url: record
                .url
                .as_ref()
                .map(|url| Zeroizing::new(url.as_str().to_owned())),
            notes: record
                .notes
                .as_ref()
                .map(|notes| Zeroizing::new(notes.as_str().to_owned())),
            set: record
                .set
                .iter()
                .map(|(k, v)| (*k, Zeroizing::new(v.as_str().to_owned())))
                .collect(),
        }),
    };
    RecordContent {
        title: Zeroizing::new(content.title.as_str().to_owned()),
        payload,
    }
}

/// What the fake daemon holds and has seen
pub struct FakeState {
    pub vault: VaultState,
    pub memory: MemoryState,
    pub records: Vec<StoredRecord>,
    pub next_id: u64,
    pub passphrase: Zeroizing<String>,
    pub keyfile: Option<PathBuf>,
    pub idle_seconds: u32,
    /// The watchdog fired: the next request finds the vault locked
    pub watchdog_fired: bool,
    /// Every request as its secret-free `Debug`, in order
    pub requests: Vec<String>,
    /// The keyfile path of the last unlock or creation
    pub last_keyfile: Option<PathBuf>,
    /// How long an unlock takes, as key derivation would
    pub unlock_delay: Duration,
    /// Next mutating commit fails with this error
    pub fail_next_commit: Option<ErrorKind>,
    /// If true with `fail_next_commit`, applies the change before returning the error
    pub commit_before_fail: bool,
}

impl FakeState {
    /// A locked vault holding the samples, with plenty of memory
    pub fn locked() -> Self {
        Self::with_records(samples())
    }

    pub fn with_records(samples: Vec<Sample>) -> Self {
        let records: Vec<StoredRecord> = samples
            .into_iter()
            .zip(1..)
            .map(|(sample, id)| StoredRecord {
                id,
                content: sample.content(),
            })
            .collect();
        let next_id = records.len() as u64 + 1;
        Self {
            vault: VaultState::Locked,
            memory: MemoryState::Sufficient,
            records,
            next_id,
            passphrase: zs(PASSPHRASE),
            keyfile: None,
            idle_seconds: IDLE_LIMIT_SECS,
            watchdog_fired: false,
            requests: Vec::new(),
            last_keyfile: None,
            unlock_delay: Duration::ZERO,
            fail_next_commit: None,
            commit_before_fail: false,
        }
    }

    /// No vault yet
    pub fn missing() -> Self {
        Self {
            vault: VaultState::Missing,
            ..Self::with_records(Vec::new())
        }
    }

    fn respond(&mut self, request: Request) -> Response {
        self.requests.push(format!("{request:?}"));
        if self.vault == VaultState::Unlocked {
            if self.watchdog_fired {
                self.vault = VaultState::Locked;
                self.watchdog_fired = false;
            } else if request.is_user_activity() {
                self.idle_seconds = IDLE_LIMIT_SECS;
            }
        }
        let unlocked = self.vault == VaultState::Unlocked;
        match request {
            Request::Lock => {
                self.vault = VaultState::Locked;
                Response::Done
            }
            Request::Status => Response::Status(StatusReport {
                vault: self.vault,
                memory: self.memory,
            }),
            Request::CreateVault {
                passphrase,
                keyfile,
            } => {
                self.last_keyfile = keyfile.as_ref().map(|path| path.as_path().to_owned());
                if self.vault != VaultState::Missing {
                    return Response::Error(ErrorKind::InvalidRequest);
                }
                if let Some(refused) = self.memory_refusal() {
                    return refused;
                }
                self.passphrase = passphrase;
                self.keyfile = self.last_keyfile.clone();
                self.open()
            }
            Request::Unlock {
                passphrase,
                keyfile,
            } => {
                self.last_keyfile = keyfile.as_ref().map(|path| path.as_path().to_owned());
                if self.vault != VaultState::Locked {
                    return Response::Error(ErrorKind::InvalidRequest);
                }
                if let Some(refused) = self.memory_refusal() {
                    return refused;
                }
                thread::sleep(self.unlock_delay);
                if *passphrase != *self.passphrase || self.last_keyfile != self.keyfile {
                    return Response::Error(ErrorKind::AuthenticationFailed);
                }
                self.open()
            }
            _ if !unlocked => Response::Error(ErrorKind::VaultLocked),
            Request::ListCatalog => {
                Response::Catalog(self.records.iter().map(StoredRecord::entry).collect())
            }
            Request::RevealField { id, field } | Request::CopyField { id, field } => self
                .records
                .iter()
                .find(|record| record.id == id)
                .and_then(|record| record.field(field))
                .map_or(Response::Error(ErrorKind::NotFound), Response::FieldValue),
            Request::GetRecord { id } => self
                .records
                .iter()
                .find(|record| record.id == id)
                .map_or(Response::Error(ErrorKind::NotFound), |record| {
                    Response::Record(clone_content(&record.content))
                }),
            Request::CreateRecord(content) => {
                let fail = self.fail_next_commit.take();
                let commit_anyway = std::mem::take(&mut self.commit_before_fail);
                match fail {
                    None => {
                        let id = self.next_id;
                        self.next_id += 1;
                        self.records.push(StoredRecord { id, content });
                        Response::RecordCreated { id }
                    }
                    Some(err) if commit_anyway => {
                        let id = self.next_id;
                        self.next_id += 1;
                        self.records.push(StoredRecord { id, content });
                        Response::Error(err)
                    }
                    Some(err) => Response::Error(err),
                }
            }
            Request::UpdateRecord { id, content } => {
                let fail = self.fail_next_commit.take();
                let commit_anyway = std::mem::take(&mut self.commit_before_fail);
                if let Some(err) = fail {
                    if commit_anyway {
                        if let Some(record) = self.records.iter_mut().find(|r| r.id == id) {
                            record.content = content;
                        }
                    }
                    return Response::Error(err);
                }
                match self.records.iter_mut().find(|record| record.id == id) {
                    Some(record) => {
                        record.content = content;
                        Response::Done
                    }
                    None => Response::Error(ErrorKind::NotFound),
                }
            }
            Request::DeleteRecord { id } => {
                let fail = self.fail_next_commit.take();
                let commit_anyway = std::mem::take(&mut self.commit_before_fail);
                if let Some(err) = fail {
                    if commit_anyway {
                        self.records.retain(|record| record.id != id);
                    }
                    return Response::Error(err);
                }
                let before = self.records.len();
                self.records.retain(|record| record.id != id);
                if self.records.len() < before {
                    Response::Done
                } else {
                    Response::Error(ErrorKind::NotFound)
                }
            }
            Request::IdleRemaining | Request::Activity => Response::IdleRemaining {
                seconds: self.idle_seconds,
            },
        }
    }

    fn memory_refusal(&self) -> Option<Response> {
        match self.memory {
            MemoryState::Sufficient => None,
            MemoryState::Insufficient => Some(Response::Error(ErrorKind::InsufficientMemory)),
            MemoryState::Unverifiable => Some(Response::Error(ErrorKind::MemoryUnverifiable)),
        }
    }

    fn open(&mut self) -> Response {
        self.vault = VaultState::Unlocked;
        self.idle_seconds = IDLE_LIMIT_SECS;
        self.watchdog_fired = false;
        Response::Unlocked
    }
}

/// The test's handle on the fake daemon: its state and the daemon ends of every connection
#[derive(Clone)]
pub struct FakeDaemon {
    state: Arc<Mutex<FakeState>>,
    servers: Arc<Mutex<Vec<UnixStream>>>,
}

impl FakeDaemon {
    pub fn state(&self) -> MutexGuard<'_, FakeState> {
        self.state.lock().unwrap()
    }

    /// Requests seen since the last call, as their `Debug`
    pub fn take_requests(&self) -> Vec<String> {
        std::mem::take(&mut self.state().requests)
    }

    /// Closes every connection from the daemon's side, as a daemon that exits or is killed
    pub fn hang_up(&self) {
        for server in self.servers.lock().unwrap().drain(..) {
            let _ = server.shutdown(std::net::Shutdown::Both);
        }
    }

    pub fn connections(&self) -> usize {
        self.servers.lock().unwrap().len()
    }
}

/// Starts a fake daemon thread per connection; like a new pvaultd, each starts locked
pub struct FakeConnector(FakeDaemon);

impl FakeConnector {
    pub fn new(state: FakeState) -> (Self, FakeDaemon) {
        let daemon = FakeDaemon {
            state: Arc::new(Mutex::new(state)),
            servers: Arc::new(Mutex::new(Vec::new())),
        };
        (Self(daemon.clone()), daemon)
    }
}

impl Connect for FakeConnector {
    fn connect(&mut self) -> Result<Connection, UiError> {
        let (ui, server) = UnixStream::pair().map_err(UiError::Connect)?;
        self.0
            .servers
            .lock()
            .unwrap()
            .push(server.try_clone().map_err(UiError::Connect)?);
        {
            let mut state = self.0.state();
            if state.vault == VaultState::Unlocked {
                state.vault = VaultState::Locked;
            }
        }
        let state = Arc::clone(&self.0.state);
        thread::spawn(move || serve(server, &state));
        Ok(Connection::from_stream(ui))
    }
}

fn serve(mut stream: UnixStream, state: &Mutex<FakeState>) {
    while let Ok(Some(request)) = read_message::<Request>(&mut stream) {
        let response = state.lock().unwrap().respond(request);
        if write_message(&mut stream, &response).is_err() {
            return;
        }
    }
}

/// Controllable clock for testing clipboard lifetimes and armed windows
#[derive(Clone)]
pub struct FakeClock {
    now: Arc<Mutex<Result<Duration, io::ErrorKind>>>,
}

impl FakeClock {
    pub fn new(start: Duration) -> Self {
        Self {
            now: Arc::new(Mutex::new(Ok(start))),
        }
    }

    pub fn unreadable() -> Self {
        Self {
            now: Arc::new(Mutex::new(Err(io::ErrorKind::Unsupported))),
        }
    }

    pub fn advance(&self, delta: Duration) {
        let mut guard = self.now.lock().unwrap();
        if let Ok(now) = &mut *guard {
            *now += delta;
        }
    }

    pub fn set_unreadable(&self) {
        *self.now.lock().unwrap() = Err(io::ErrorKind::Unsupported);
    }

    pub fn app_clock(&self) -> AppClock {
        AppClock::new(self.clone())
    }
}

impl Clock for FakeClock {
    fn now(&self) -> io::Result<Duration> {
        self.now.lock().unwrap().map_err(io::Error::from)
    }
}

/// Controllable clipboard backend for testing `FR-CLIP-001` and `FR-CLIP-002`
#[derive(Default)]
pub struct FakeClipboardState {
    pub value: Option<Zeroizing<String>>,
    pub serving: bool,
    pub copy_err: Option<ClipboardFailure>,
    pub holds_err: Option<ClipboardFailure>,
    pub clear_err: Option<ClipboardFailure>,
    pub ops: Vec<&'static str>,
}

#[derive(Clone, Default)]
pub struct FakeClipboard(pub Arc<Mutex<FakeClipboardState>>);

impl FakeClipboard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn current(&self) -> Option<String> {
        self.0
            .lock()
            .unwrap()
            .value
            .as_ref()
            .map(|value| value.as_str().to_owned())
    }

    pub fn is_serving(&self) -> bool {
        self.0.lock().unwrap().serving
    }

    pub fn replace(&self, text: &str) {
        let mut state = self.0.lock().unwrap();
        state.value = Some(Zeroizing::new(text.to_owned()));
        state.serving = false;
    }

    pub fn ops(&self) -> Vec<&'static str> {
        std::mem::take(&mut self.0.lock().unwrap().ops)
    }
}

impl Clipboard for FakeClipboard {
    fn copy(&mut self, value: &str) -> Result<(), UiError> {
        let mut state = self.0.lock().unwrap();
        state.ops.push("copy");
        if let Some(err) = state.copy_err {
            return Err(UiError::Clipboard(err));
        }
        state.value = Some(Zeroizing::new(value.to_owned()));
        state.serving = true;
        Ok(())
    }

    fn holds(&mut self, value: &str) -> Result<bool, UiError> {
        let mut state = self.0.lock().unwrap();
        state.ops.push("holds");
        if let Some(err) = state.holds_err {
            return Err(UiError::Clipboard(err));
        }
        Ok(state
            .value
            .as_ref()
            .is_some_and(|current| current.as_str() == value))
    }

    fn clear(&mut self) -> Result<(), UiError> {
        let mut state = self.0.lock().unwrap();
        state.ops.push("clear");
        if let Some(err) = state.clear_err {
            return Err(UiError::Clipboard(err));
        }
        state.value = Some(Zeroizing::new(String::new()));
        Ok(())
    }

    fn release(&mut self) {
        let mut state = self.0.lock().unwrap();
        state.ops.push("release");
        state.serving = false;
    }
}

/// An app on a fake daemon, drawn into an in-memory 120 x 40 frame
pub struct Harness {
    pub app: App,
    pub daemon: FakeDaemon,
    pub frame: Frame,
    pub out: Zeroizing<Vec<u8>>,
}

impl Harness {
    /// Started: the lock screen is up and the daemon's status fetched
    pub fn new(state: FakeState) -> Self {
        Self::with_vault_dir(state, None)
    }

    pub fn with_vault_dir(state: FakeState, vault_dir: Option<PathBuf>) -> Self {
        let (connector, daemon) = FakeConnector::new(state);
        let mut app = App::new(Box::new(connector), vault_dir);
        app.start();
        Self {
            app,
            daemon,
            frame: Frame::new(120, 40),
            out: Zeroizing::new(Vec::new()),
        }
    }

    pub fn with_clipboard_and_clock(
        state: FakeState,
        clipboard: FakeClipboard,
        clock: &FakeClock,
    ) -> Self {
        let (connector, daemon) = FakeConnector::new(state);
        let mut app = App::new(Box::new(connector), None)
            .with_clipboard(Box::new(clipboard))
            .with_clock(clock.app_clock());
        app.start();
        Self {
            app,
            daemon,
            frame: Frame::new(120, 40),
            out: Zeroizing::new(Vec::new()),
        }
    }

    pub fn press(&mut self, key: Key) -> Flow {
        self.app.key(key)
    }

    pub fn type_text(&mut self, text: &str) {
        for ch in text.chars() {
            assert_eq!(self.press(Key::Char(ch)), Flow::Continue);
        }
    }

    /// Enter on the lock screen, the "Decrypting..." frame, then the queued request
    pub fn submit(&mut self) {
        self.press(Key::Enter);
        assert!(self.app.is_pending(), "nothing was queued: {:?}", self.app);
        self.render();
        assert_eq!(self.app.complete(None), Flow::Continue);
    }

    /// Draws the pending "Encrypting..." frame and completes the queued commit
    pub fn commit(&mut self) {
        assert!(self.app.is_pending(), "no commit queued: {:?}", self.app);
        let frame = self.render();
        assert!(frame.contains("Encrypting..."));
        assert_eq!(self.app.complete(None), Flow::Continue);
    }

    /// Types the passphrase and unlocks
    pub fn unlock(&mut self) {
        self.type_text(PASSPHRASE);
        self.submit();
        assert!(self.app.holds_vault_data(), "not unlocked: {:?}", self.app);
    }

    /// Draws the app and encodes the frame, as the event loop does
    pub fn render(&mut self) -> &Frame {
        render(&self.app, &mut self.frame);
        self.frame.encode(&mut self.out);
        &self.frame
    }

    pub fn lock_screen(&self) -> &LockScreen {
        match self.app.screen() {
            Screen::Locked(lock) => lock,
            other => panic!("not on the lock screen: {other:?}"),
        }
    }

    pub fn view(&self) -> &CatalogView {
        match self.app.screen() {
            Screen::Unlocked(view) => view,
            other => panic!("not unlocked: {other:?}"),
        }
    }

    pub fn requests(&self) -> Vec<String> {
        self.daemon.take_requests()
    }
}

/// The pvaultd executable built from this workspace, next to pvault-ui, where pvault-ui looks
/// for it by default; built once per test binary
pub fn pvaultd() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let mut command = Command::new(env!("CARGO"));
        command
            .args([
                "build",
                "--quiet",
                "--package",
                "pvaultd",
                "--bin",
                "pvaultd",
            ])
            .current_dir(env!("CARGO_MANIFEST_DIR"));
        // The same profile as pvault-ui, so it lands next to it
        if ui_binary()
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|profile| profile == "release")
        {
            command.arg("--release");
        }
        let status = command.status().unwrap();
        assert!(status.success(), "building pvaultd failed");
        let path = ui_binary().with_file_name("pvaultd");
        assert!(path.is_file(), "no pvaultd at {}", path.display());
        path
    })
}

pub fn ui_binary() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_pvault-ui"))
}

pub fn create_vault() -> Request {
    Request::CreateVault {
        passphrase: zs(PASSPHRASE),
        keyfile: None,
    }
}

/// Where a real daemon keeps its vault and runtime directory
pub struct Dirs {
    pub vault: TempDir,
    pub base: TempDir,
}

impl Dirs {
    pub fn new(test: &str) -> Option<Self> {
        Some(Self {
            vault: ram_backed_or_skip(test)?,
            base: TempDir::ram_backed().unwrap(),
        })
    }

    /// `<base>/pvault/pvault.sock`
    pub fn socket(&self) -> PathBuf {
        self.base.join(RUNTIME_DIR_NAME).join(SOCKET_FILE_NAME)
    }

    /// Starts the real pvaultd on these directories, with cheap KDF costs for a new vault
    pub fn launcher(&self) -> Launcher {
        CHEAP_KDF_ARGS.iter().fold(
            Launcher::new(pvaultd(), self.vault.path()).runtime_dir_base(self.base.path()),
            |launcher, arg| launcher.arg(arg),
        )
    }

    /// The pvault-ui command line for these directories
    pub fn ui_args(&self) -> Vec<OsString> {
        vec![
            "--vault-dir".into(),
            self.vault.path().into(),
            "--runtime-dir-base".into(),
            self.base.path().into(),
            "--pvaultd".into(),
            pvaultd().into(),
        ]
    }

    /// Creates a vault holding the samples through a real pvaultd, which then exits again
    pub fn seed(&self) {
        let mut conn = self.launcher().start().unwrap();
        assert_eq!(conn.call(&create_vault()).unwrap(), Response::Unlocked);
        for (sample, id) in samples().iter().zip(1..) {
            assert_eq!(
                conn.call(&Request::CreateRecord(sample.content())).unwrap(),
                Response::RecordCreated { id }
            );
        }
        conn.close();
        assert!(
            !self.socket().exists(),
            "the seeding daemon left its socket"
        );
    }
}

/// PIDs of the live child processes of `parent`, from `/proc/*/stat`: an oracle independent
/// of the crate
pub fn children_of(parent: u32) -> Vec<u32> {
    fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
                return false;
            };
            // The command name may hold spaces; the fields after its closing ')' do not
            let fields: Vec<&str> = stat
                .rsplit_once(')')
                .map_or("", |(_, rest)| rest)
                .split_whitespace()
                .collect();
            fields.first().is_some_and(|state| *state != "Z")
                && fields.get(1).and_then(|ppid| ppid.parse::<u32>().ok()) == Some(parent)
        })
        .collect()
}

/// Whether `pid` still runs (a zombie counts as gone)
pub fn is_running(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .is_some_and(|state| state != "Z")
    })
}

/// Waits up to 30 s for `condition`
pub fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Environment variables that turn a copy of a test binary into a UI child
pub const CHILD_DIRS: &str = "PVAULT_UI_TEST_DIRS";
pub const CHILD_ROLE: &str = "PVAULT_UI_TEST_ROLE";

/// Printed by a child once it has done its part
pub const READY: &str = "PVAULT-UI-CHILD-READY";

/// Child role: start a real daemon, unlock, list, reveal every field, lock, unlock again and
/// quit
pub const SESSION: &str = "session";

/// Child role: as [`SESSION`] up to the reveals, then wait unlocked to be killed
pub const UNLOCKED: &str = "unlocked";

/// Body run when a test binary is spawned as the UI child; a no-op in a normal test run. The
/// child is the UI process: its daemon is pinned to its PID
pub fn child_entry() {
    let (Some(dirs), Ok(role)) = (env::var_os(CHILD_DIRS), env::var(CHILD_ROLE)) else {
        return;
    };
    let dirs: Vec<PathBuf> = env::split_paths(&dirs).collect();
    let [vault, base, pvaultd] = &dirs[..] else {
        panic!("{CHILD_DIRS} needs three paths");
    };
    let launcher = Launcher::new(pvaultd, vault).runtime_dir_base(base);
    let mut harness = Harness::on(launcher, Some(vault.clone()));
    harness.unlock();
    for (id, field, value) in sample_fields() {
        while harness.view().focused() != Some((id, field)) {
            if harness.view().selected().map(|entry| entry.id) != Some(id) {
                harness.press(Key::Down);
            } else {
                harness.press(Key::Tab);
            }
        }
        harness.press(Key::Enter);
        assert!(harness.render().contains(value));
    }
    match role.as_str() {
        SESSION => {
            harness.press(Key::Ctrl('l'));
            assert!(!harness.app.holds_vault_data());
            harness.unlock();
            assert_eq!(harness.press(Key::Ctrl('q')), Flow::Quit);
            report(READY);
        }
        UNLOCKED => {
            report(READY);
            io::stdin().read_to_end(&mut Vec::new()).unwrap();
        }
        other => panic!("unknown child role {other}"),
    }
}

impl Harness {
    /// An app on a real connector, such as a [`Launcher`]
    pub fn on(connector: impl Connect + 'static, vault_dir: Option<PathBuf>) -> Self {
        let (_, daemon) = FakeConnector::new(FakeState::missing());
        let mut app = App::new(Box::new(connector), vault_dir);
        app.start();
        Self {
            app,
            daemon,
            frame: Frame::new(120, 40),
            out: Zeroizing::new(Vec::new()),
        }
    }

    pub fn on_with(
        connector: impl Connect + 'static,
        vault_dir: Option<PathBuf>,
        clipboard: FakeClipboard,
        clock: &FakeClock,
    ) -> Self {
        let (_, daemon) = FakeConnector::new(FakeState::missing());
        let mut app = App::new(Box::new(connector), vault_dir)
            .with_clipboard(Box::new(clipboard))
            .with_clock(clock.app_clock());
        app.start();
        Self {
            app,
            daemon,
            frame: Frame::new(120, 40),
            out: Zeroizing::new(Vec::new()),
        }
    }
}

fn report(line: &str) {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}").unwrap();
    stdout.flush().unwrap();
}

/// A copy of the calling test binary running only `child_entry` in `role`; killed on drop
pub struct UiChild {
    pub child: Child,
    stdout: BufReader<ChildStdout>,
}

impl UiChild {
    pub fn spawn(role: &str, dirs: &Dirs) -> Self {
        Self::spawn_with(Command::new(env::current_exe().unwrap()), role, dirs)
    }

    /// Runs `command`, which must end up running this test binary, as the child
    pub fn spawn_with(mut command: Command, role: &str, dirs: &Dirs) -> Self {
        let paths = env::join_paths([dirs.vault.path(), dirs.base.path(), pvaultd()]).unwrap();
        let mut child = command
            .args(["child_entry", "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_DIRS, paths)
            .env(CHILD_ROLE, role)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdout }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Blocks until the child prints a line containing `tag`
    pub fn wait_for(&mut self, tag: &str) {
        loop {
            let mut line = String::new();
            assert_ne!(
                self.stdout.read_line(&mut line).unwrap(),
                0,
                "child exited early"
            );
            if line.contains(tag) {
                return;
            }
        }
    }

    /// Waits for the exit, at most 60 s
    pub fn wait(&mut self) -> ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "child did not exit");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for UiChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The real pvault-ui on a pseudo-terminal; killed on drop
pub struct PtyUi {
    child: Child,
    master: File,
    output: Arc<Mutex<Vec<u8>>>,
    reader: Option<JoinHandle<()>>,
    stderr: Option<ChildStderr>,
}

impl PtyUi {
    /// Starts pvault-ui with `args` on a new `cols` x `rows` pseudo-terminal, as its standard
    /// input and output; stderr is piped
    pub fn spawn(args: &[OsString], cols: u16, rows: u16) -> Self {
        let (master, slave) = open_pty(cols, rows);
        let mut child = Command::new(ui_binary())
            .args(args)
            .stdin(slave.try_clone().unwrap())
            .stdout(slave)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take();
        let output = Arc::new(Mutex::new(Vec::new()));
        let reader = {
            let mut master = master.try_clone().unwrap();
            let output = Arc::clone(&output);
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                // Ends with EIO once no process holds the terminal any more
                while let Ok(read @ 1..) = master.read(&mut buf) {
                    output.lock().unwrap().extend_from_slice(&buf[..read]);
                }
            })
        };
        Self {
            child,
            master,
            output,
            reader: Some(reader),
            stderr,
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Types `bytes` on the terminal
    pub fn send(&mut self, bytes: &[u8]) {
        self.master.write_all(bytes).unwrap();
        self.master.flush().unwrap();
    }

    /// Bytes drawn so far
    pub fn mark(&self) -> usize {
        self.output.lock().unwrap().len()
    }

    /// Everything drawn since `mark`
    pub fn since(&self, mark: usize) -> String {
        String::from_utf8_lossy(&self.output.lock().unwrap()[mark..]).into_owned()
    }

    /// Waits up to 30 s until the output after `mark` contains `text`; returns the mark just
    /// past it
    pub fn wait_for(&self, mark: usize, text: &str) -> usize {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            {
                let output = self.output.lock().unwrap();
                let found = output[mark..]
                    .windows(text.len())
                    .position(|window| window == text.as_bytes());
                if let Some(at) = found {
                    return mark + at + text.len();
                }
            }
            assert!(
                Instant::now() < deadline,
                "the UI never drew {text:?}; it drew {:?}",
                self.since(mark)
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn signal(&self, signal: libc::c_int) {
        send_signal(self.pid(), signal);
    }

    /// Waits for the exit, at most 30 s, and returns the status, everything drawn and stderr
    pub fn finish(mut self) -> (ExitStatus, String, String) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "pvault-ui did not exit");
            thread::sleep(Duration::from_millis(10));
        };
        if let Some(reader) = self.reader.take() {
            reader.join().unwrap();
        }
        let mut stderr = String::new();
        if let Some(mut pipe) = self.stderr.take() {
            pipe.read_to_string(&mut stderr).unwrap();
        }
        (status, self.since(0), stderr)
    }
}

impl Drop for PtyUi {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A new pseudo-terminal of `cols` x `rows`: the master and the slave, both close-on-exec
pub fn open_pty(cols: u16, rows: u16) -> (File, File) {
    let master = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open("/dev/ptmx")
        .unwrap();
    let fd = master.as_raw_fd();
    let mut name = [0 as libc::c_char; 128];
    // SAFETY: each call only acts on the master descriptor, which `master` owns and keeps open;
    // `name` is a writable buffer of the length passed, and `size` a valid `winsize`
    let path = unsafe {
        assert_eq!(libc::grantpt(fd), 0, "grantpt failed");
        assert_eq!(libc::unlockpt(fd), 0, "unlockpt failed");
        assert_eq!(libc::ptsname_r(fd, name.as_mut_ptr(), name.len()), 0);
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        assert_eq!(libc::ioctl(fd, libc::TIOCSWINSZ, &size), 0);
        CStr::from_ptr(name.as_ptr()).to_str().unwrap().to_owned()
    };
    let slave = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(path)
        .unwrap();
    (master, slave)
}

pub fn send_signal(pid: u32, signal: libc::c_int) {
    let pid = libc::pid_t::try_from(pid).unwrap();
    // SAFETY: `kill` only sends a signal to a process this test spawned
    let rc = unsafe { libc::kill(pid, signal) };
    assert_eq!(rc, 0, "kill failed");
}

/// Owner-only scratch directory on tmpfs or ramfs, removed on drop, so vault files and sockets
/// never touch a disk (`PORT-CLEAN-001`)
pub struct TempDir(PathBuf);

impl TempDir {
    /// A new `0700` directory on `/dev/shm`, or `None` when it is not RAM-backed
    pub fn ram_backed() -> Option<Self> {
        let root = PathBuf::from("/dev/shm");
        if !root.is_dir() || !is_ram_fs(&root) {
            return None;
        }
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let path = root.join(format!(
            "pvault-ui-test-{}-{}-{nanos}",
            process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        // `create` fails rather than reuse an existing path; the umask may narrow the mode
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Some(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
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
        eprintln!("SKIPPED {test}: /dev/shm is not on tmpfs or ramfs");
    }
    dir
}

/// Filesystem type as `stat -f` names it: an oracle that does not share code with the crate
pub fn is_ram_fs(path: &Path) -> bool {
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

/// Effective UID of this process, from `id`: an oracle independent of the crate
pub fn effective_uid() -> u32 {
    let output = Command::new("id").arg("-u").output().unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// Whether `strace` can be run
pub fn strace_available() -> bool {
    Command::new("strace")
        .arg("-V")
        .output()
        .is_ok_and(|output| output.status.success())
}
