//! The edit form: one record's draft, held apart from the vault until Save (PRD §6.1 state 4,
//! `FR-UI-005`, ADR-0007 rev 0.2.0)
//!
//! A draft is filled from one `GetRecord`, or starts empty for a new record of a chosen
//! category. Every field is a [`TextInput`] allocated once: [`SHORT_FIELD_CHARS`] for names and
//! addresses, [`SECRET_FIELD_CHARS`] for secrets and [`NOTE_FIELD_CHARS`] for notes, or more when
//! a stored value is longer. A stored value is loaded as it is, so saving an unchanged field
//! never alters it. Notes, note content and secret values are multi-line.
//!
//! Sensitive fields are drawn masked and can be edited while hidden; only the focused one can
//! be shown, and moving the focus hides it again (`FR-UI-002`, `FR-UI-003`). Nothing here
//! talks to the daemon: [`EditForm::content`] builds the one record Save sends. The draft wipes
//! itself when dropped, on Save, Cancel and every lock (`SEC-MEM-003`)

use std::collections::BTreeMap;
use std::fmt;

use vault_ipc::{
    Credentials, HashAlgorithm, Hashes, ItemSet, Notes, RecordContent, RecordPayload,
    RecordSummary, SecretTag, Secrets,
};
use zeroize::Zeroizing;

use crate::input::TextInput;

/// Longest name, address or identifier, in characters
pub const SHORT_FIELD_CHARS: usize = 1_024;

/// Longest password, secret value, hash, salt or item-set entry, in characters
pub const SECRET_FIELD_CHARS: usize = 16_384;

/// Longest note, in characters
pub const NOTE_FIELD_CHARS: usize = 65_536;

/// A record category (ADR-0005 §2)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Credentials,
    Secrets,
    Hashes,
    Notes,
    ItemSet,
}

impl Category {
    /// In the order the new-record list shows them
    pub const ALL: [Category; 5] = [
        Category::Credentials,
        Category::Secrets,
        Category::Hashes,
        Category::Notes,
        Category::ItemSet,
    ];

    /// The category of a catalog row
    pub fn of(summary: &RecordSummary) -> Self {
        match summary {
            RecordSummary::Credentials { .. } => Category::Credentials,
            RecordSummary::Secrets { .. } => Category::Secrets,
            RecordSummary::Hashes { .. } => Category::Hashes,
            RecordSummary::Notes => Category::Notes,
            RecordSummary::ItemSet { .. } => Category::ItemSet,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Category::Credentials => "Login",
            Category::Secrets => "Secret",
            Category::Hashes => "Hash",
            Category::Notes => "Note",
            Category::ItemSet => "Item set",
        }
    }

    fn of_payload(payload: &RecordPayload) -> Self {
        match payload {
            RecordPayload::Credentials(_) => Category::Credentials,
            RecordPayload::Secrets(_) => Category::Secrets,
            RecordPayload::Hashes(_) => Category::Hashes,
            RecordPayload::Notes(_) => Category::Notes,
            RecordPayload::ItemSet(_) => Category::ItemSet,
        }
    }
}

/// A field of the form
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    Title,
    Service,
    Username,
    Password,
    Url,
    Notes,
    Identifier,
    SecretValue,
    /// A choice among the [`SecretTag`]s, cycled with ←/→
    Tag,
    Target,
    HashValue,
    /// A choice among the hash algorithms, cycled with ←/→
    Algorithm,
    /// The algorithm's name, shown only when the choice is "Other"
    AlgorithmName,
    Salt,
    Content,
    /// The item-set value under this key
    Entry(u32),
}

impl FieldKind {
    /// Drawn masked unless shown (`FR-UI-002`): the fields the catalog masks
    pub fn is_sensitive(self) -> bool {
        matches!(
            self,
            FieldKind::Password
                | FieldKind::Notes
                | FieldKind::SecretValue
                | FieldKind::HashValue
                | FieldKind::Salt
                | FieldKind::Content
                | FieldKind::Entry(_)
        )
    }

    /// Takes '\n'; Enter starts a new line instead of moving on
    pub fn is_multiline(self) -> bool {
        matches!(
            self,
            FieldKind::Notes | FieldKind::SecretValue | FieldKind::Content
        )
    }

    /// Cycled with ←/→ instead of typed
    pub fn is_choice(self) -> bool {
        matches!(self, FieldKind::Tag | FieldKind::Algorithm)
    }

    /// Left empty, saved as absent
    pub fn is_optional(self) -> bool {
        matches!(self, FieldKind::Url | FieldKind::Notes | FieldKind::Salt)
    }

    /// Characters the field takes, unless a stored value is longer
    pub fn capacity(self) -> usize {
        match self {
            FieldKind::Title
            | FieldKind::Service
            | FieldKind::Username
            | FieldKind::Url
            | FieldKind::Identifier
            | FieldKind::Target
            | FieldKind::AlgorithmName => SHORT_FIELD_CHARS,
            FieldKind::Password
            | FieldKind::SecretValue
            | FieldKind::HashValue
            | FieldKind::Salt
            | FieldKind::Entry(_) => SECRET_FIELD_CHARS,
            FieldKind::Notes | FieldKind::Content => NOTE_FIELD_CHARS,
            FieldKind::Tag | FieldKind::Algorithm => 0,
        }
    }

    fn input(self, text: &str) -> TextInput {
        TextInput::with_text(self.capacity(), self.is_multiline(), text)
    }
}

impl fmt::Display for FieldKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            FieldKind::Title => "Title",
            FieldKind::Service => "Service",
            FieldKind::Username => "Username",
            FieldKind::Password => "Password",
            FieldKind::Url => "URL",
            FieldKind::Notes => "Notes",
            FieldKind::Identifier => "Identifier",
            FieldKind::SecretValue => "Secret",
            FieldKind::Tag => "Kind",
            FieldKind::Target => "Target",
            FieldKind::HashValue => "Hash",
            FieldKind::Algorithm => "Algorithm",
            FieldKind::AlgorithmName => "Name",
            FieldKind::Salt => "Salt",
            FieldKind::Content => "Note",
            FieldKind::Entry(key) => return write!(f, "Entry {key}"),
        };
        f.write_str(label)
    }
}

/// The secret tags, in the order ←/→ cycles them
pub const TAGS: [SecretTag; 5] = [
    SecretTag::ApiKey,
    SecretTag::PrivateKey,
    SecretTag::SeedPhrase,
    SecretTag::RecoveryCode,
    SecretTag::Custom,
];

/// The hash algorithms' names, in the order ←/→ cycles them; the last is "Other", which takes a
/// name of its own
pub const ALGORITHMS: [&str; 10] = [
    "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-512", "BLAKE2b", "BLAKE3",
    "Other",
];

const OTHER: usize = ALGORITHMS.len() - 1;

fn algorithm_index(algorithm: &HashAlgorithm) -> usize {
    match algorithm {
        HashAlgorithm::Md5 => 0,
        HashAlgorithm::Sha1 => 1,
        HashAlgorithm::Sha256 => 2,
        HashAlgorithm::Sha384 => 3,
        HashAlgorithm::Sha512 => 4,
        HashAlgorithm::Sha3_256 => 5,
        HashAlgorithm::Sha3_512 => 6,
        HashAlgorithm::Blake2b => 7,
        HashAlgorithm::Blake3 => 8,
        HashAlgorithm::Other(_) => OTHER,
    }
}

fn algorithm_at(index: usize, name: &TextInput) -> HashAlgorithm {
    match index {
        0 => HashAlgorithm::Md5,
        1 => HashAlgorithm::Sha1,
        2 => HashAlgorithm::Sha256,
        3 => HashAlgorithm::Sha384,
        4 => HashAlgorithm::Sha512,
        5 => HashAlgorithm::Sha3_256,
        6 => HashAlgorithm::Sha3_512,
        7 => HashAlgorithm::Blake2b,
        8 => HashAlgorithm::Blake3,
        _ => HashAlgorithm::Other(name.to_secret()),
    }
}

/// Why a draft cannot be saved
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// The title is empty or blank: it is how the record is found
    TitleRequired,

    /// The algorithm is "Other" and has no name
    AlgorithmNameRequired,
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Invalid::TitleRequired => "A title is required",
            Invalid::AlgorithmNameRequired => "Name the algorithm, or choose one from the list",
        })
    }
}

/// One field of the draft
pub struct EditField {
    kind: FieldKind,
    input: TextInput,
}

impl EditField {
    fn new(kind: FieldKind, text: &str) -> Self {
        Self {
            kind,
            input: kind.input(text),
        }
    }

    pub fn kind(&self) -> FieldKind {
        self.kind
    }

    pub fn input(&self) -> &TextInput {
        &self.input
    }
}

impl fmt::Debug for EditField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EditField")
            .field("kind", &self.kind)
            .field("input", &self.input)
            .finish()
    }
}

/// The draft of one record: a new one, or a copy of a stored one
pub struct EditForm {
    /// The record the draft replaces; `None` for a new record
    id: Option<u64>,
    category: Category,
    fields: Vec<EditField>,
    tag: SecretTag,
    /// Index into [`ALGORITHMS`]
    algorithm: usize,
    /// Index into `fields` of the focused one, always a visible field
    focus: usize,
    /// Whether the focused field is drawn in clear
    shown: bool,
    /// Whether anything was changed since the draft was opened
    dirty: bool,
}

impl EditForm {
    /// An empty draft of a new record
    pub fn new(category: Category) -> Self {
        let kinds: &[FieldKind] = match category {
            Category::Credentials => &[
                FieldKind::Title,
                FieldKind::Service,
                FieldKind::Username,
                FieldKind::Password,
                FieldKind::Url,
                FieldKind::Notes,
            ],
            Category::Secrets => &[
                FieldKind::Title,
                FieldKind::Identifier,
                FieldKind::SecretValue,
                FieldKind::Tag,
            ],
            Category::Hashes => &[
                FieldKind::Title,
                FieldKind::Target,
                FieldKind::HashValue,
                FieldKind::Algorithm,
                FieldKind::AlgorithmName,
                FieldKind::Salt,
            ],
            Category::Notes => &[FieldKind::Title, FieldKind::Content],
            Category::ItemSet => &[
                FieldKind::Title,
                FieldKind::Service,
                FieldKind::Url,
                FieldKind::Notes,
                FieldKind::Entry(0),
            ],
        };
        Self {
            id: None,
            category,
            fields: kinds.iter().map(|kind| EditField::new(*kind, "")).collect(),
            tag: SecretTag::ApiKey,
            algorithm: 2,
            focus: 0,
            shown: false,
            dirty: false,
        }
    }

    /// A draft of stored record `id`, from its `GetRecord` content. `content` is only read;
    /// the caller drops it, and with it the daemon's copy, at once
    pub fn existing(id: u64, content: &RecordContent) -> Self {
        let mut tag = SecretTag::ApiKey;
        let mut algorithm = 2;
        let mut fields = vec![EditField::new(FieldKind::Title, &content.title)];
        match &content.payload {
            RecordPayload::Credentials(record) => fields.extend([
                EditField::new(FieldKind::Service, text(&record.service)),
                EditField::new(FieldKind::Username, text(&record.username)),
                EditField::new(FieldKind::Password, text(&record.password)),
                EditField::new(FieldKind::Url, optional(&record.url)),
                EditField::new(FieldKind::Notes, optional(&record.notes)),
            ]),
            RecordPayload::Secrets(record) => {
                tag = record.tag;
                fields.extend([
                    EditField::new(FieldKind::Identifier, text(&record.identifier)),
                    EditField::new(FieldKind::SecretValue, text(&record.secret_value)),
                    EditField::new(FieldKind::Tag, ""),
                ]);
            }
            RecordPayload::Hashes(record) => {
                algorithm = algorithm_index(&record.algorithm);
                let name = match &record.algorithm {
                    HashAlgorithm::Other(name) => name.as_str(),
                    _ => "",
                };
                fields.extend([
                    EditField::new(FieldKind::Target, text(&record.target_name)),
                    EditField::new(FieldKind::HashValue, text(&record.hash_value)),
                    EditField::new(FieldKind::Algorithm, ""),
                    EditField::new(FieldKind::AlgorithmName, name),
                    EditField::new(FieldKind::Salt, optional(&record.salt)),
                ]);
            }
            RecordPayload::Notes(record) => {
                fields.push(EditField::new(FieldKind::Content, text(&record.content)));
            }
            RecordPayload::ItemSet(record) => {
                fields.extend([
                    EditField::new(FieldKind::Service, text(&record.service)),
                    EditField::new(FieldKind::Url, optional(&record.url)),
                    EditField::new(FieldKind::Notes, optional(&record.notes)),
                ]);
                fields.extend(
                    record
                        .set
                        .iter()
                        .map(|(key, value)| EditField::new(FieldKind::Entry(*key), value)),
                );
            }
        }
        Self {
            id: Some(id),
            category: Category::of_payload(&content.payload),
            fields,
            tag,
            algorithm,
            focus: 0,
            shown: false,
            dirty: false,
        }
    }

    /// The stored record this draft replaces; `None` for a new record
    pub fn id(&self) -> Option<u64> {
        self.id
    }

    pub fn category(&self) -> Category {
        self.category
    }

    /// Whether anything was changed since the draft was opened
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// The fields shown, in order: the algorithm's name only when the choice is "Other"
    pub fn fields(&self) -> impl Iterator<Item = &EditField> + '_ {
        self.fields
            .iter()
            .filter(move |field| self.is_visible(field.kind))
    }

    pub fn focused(&self) -> FieldKind {
        self.fields[self.focus].kind
    }

    /// Whether the focused field is drawn in clear
    pub fn is_shown(&self) -> bool {
        self.shown
    }

    /// The text of the first field of `kind`
    pub fn text(&self, kind: FieldKind) -> Option<&TextInput> {
        self.fields
            .iter()
            .find(|field| field.kind == kind)
            .map(|field| &field.input)
    }

    pub fn tag(&self) -> SecretTag {
        self.tag
    }

    /// The chosen algorithm's name in [`ALGORITHMS`]
    pub fn algorithm(&self) -> &'static str {
        ALGORITHMS[self.algorithm]
    }

    /// Makes the draft one of stored record `id`: a create that the daemon reported failed was
    /// stored anyway, so saving again must replace it, not add a second record
    pub(crate) fn became(&mut self, id: u64) {
        self.id = Some(id);
    }

    /// Moves the focus to the next or previous visible field, wrapping, and hides what was
    /// shown
    pub fn move_focus(&mut self, forward: bool) {
        let count = self.fields.len();
        let mut at = self.focus;
        for _ in 0..count {
            at = if forward {
                (at + 1) % count
            } else {
                (at + count - 1) % count
            };
            if self.is_visible(self.fields[at].kind) {
                break;
            }
        }
        self.focus = at;
        self.shown = false;
    }

    /// Shows the focused field in clear, or hides it; only sensitive fields are ever hidden
    pub fn toggle_shown(&mut self) {
        self.shown = !self.shown && self.focused().is_sensitive();
    }

    /// Types `ch` at the cursor of the focused field; a choice takes no text
    pub fn type_char(&mut self, ch: char) {
        if !self.focused().is_choice() && self.fields[self.focus].input.push(ch) {
            self.dirty = true;
        }
    }

    /// Enter: a new line in a multi-line field, the next choice in a choice field, else the
    /// next field
    pub fn enter(&mut self) {
        let kind = self.focused();
        if kind.is_multiline() {
            self.type_char('\n');
        } else if kind.is_choice() {
            self.cycle(true);
        } else {
            self.move_focus(true);
        }
    }

    pub fn backspace(&mut self) {
        let input = &mut self.fields[self.focus].input;
        if input.cursor() > 0 {
            input.pop();
            self.dirty = true;
        }
    }

    /// ←/→: the cursor in a text field, the previous or next value in a choice field
    pub fn arrow(&mut self, forward: bool) {
        if self.focused().is_choice() {
            self.cycle(forward);
        } else if forward {
            self.fields[self.focus].input.right();
        } else {
            self.fields[self.focus].input.left();
        }
    }

    pub fn home(&mut self) {
        self.fields[self.focus].input.home();
    }

    pub fn end(&mut self) {
        self.fields[self.focus].input.end();
    }

    /// Adds an empty item-set entry after the last and focuses it; false when this is no item
    /// set or no key is left
    pub fn add_entry(&mut self) -> bool {
        if self.category != Category::ItemSet {
            return false;
        }
        let next = self
            .fields
            .iter()
            .filter_map(|field| match field.kind {
                FieldKind::Entry(key) => Some(key.checked_add(1)),
                _ => None,
            })
            .next_back()
            .unwrap_or(Some(0));
        let Some(key) = next else {
            return false;
        };
        self.fields.push(EditField::new(FieldKind::Entry(key), ""));
        self.focus = self.fields.len() - 1;
        self.shown = false;
        self.dirty = true;
        true
    }

    /// The record Save sends: the title and the category's payload. Empty optional fields are
    /// absent, empty item-set entries are dropped. Every string is a wiped copy
    pub fn content(&self) -> Result<RecordContent, Invalid> {
        let title = self.input(FieldKind::Title);
        if title.chars().iter().all(|ch| ch.is_whitespace()) {
            return Err(Invalid::TitleRequired);
        }
        let payload = match self.category {
            Category::Credentials => RecordPayload::Credentials(Credentials {
                service: self.secret(FieldKind::Service),
                username: self.secret(FieldKind::Username),
                password: self.secret(FieldKind::Password),
                url: self.optional(FieldKind::Url),
                notes: self.optional(FieldKind::Notes),
            }),
            Category::Secrets => RecordPayload::Secrets(Secrets {
                identifier: self.secret(FieldKind::Identifier),
                secret_value: self.secret(FieldKind::SecretValue),
                tag: self.tag,
            }),
            Category::Hashes => {
                let name = self.input(FieldKind::AlgorithmName);
                if self.algorithm == OTHER && name.chars().iter().all(|ch| ch.is_whitespace()) {
                    return Err(Invalid::AlgorithmNameRequired);
                }
                RecordPayload::Hashes(Hashes {
                    target_name: self.secret(FieldKind::Target),
                    hash_value: self.secret(FieldKind::HashValue),
                    algorithm: algorithm_at(self.algorithm, name),
                    salt: self.optional(FieldKind::Salt),
                })
            }
            Category::Notes => RecordPayload::Notes(Notes {
                content: self.secret(FieldKind::Content),
            }),
            Category::ItemSet => RecordPayload::ItemSet(ItemSet {
                service: self.secret(FieldKind::Service),
                url: self.optional(FieldKind::Url),
                notes: self.optional(FieldKind::Notes),
                set: self
                    .fields
                    .iter()
                    .filter(|field| !field.input.is_empty())
                    .filter_map(|field| match field.kind {
                        FieldKind::Entry(key) => Some((key, field.input.to_secret())),
                        _ => None,
                    })
                    .collect::<BTreeMap<u32, Zeroizing<String>>>(),
            }),
        };
        Ok(RecordContent {
            title: title.to_secret(),
            payload,
        })
    }

    fn is_visible(&self, kind: FieldKind) -> bool {
        kind != FieldKind::AlgorithmName || self.algorithm == OTHER
    }

    fn cycle(&mut self, forward: bool) {
        match self.focused() {
            FieldKind::Tag => {
                let at = TAGS.iter().position(|tag| *tag == self.tag).unwrap_or(0);
                let next = if forward {
                    (at + 1) % TAGS.len()
                } else {
                    (at + TAGS.len() - 1) % TAGS.len()
                };
                self.tag = TAGS[next];
            }
            FieldKind::Algorithm => {
                self.algorithm = if forward {
                    (self.algorithm + 1) % ALGORITHMS.len()
                } else {
                    (self.algorithm + ALGORITHMS.len() - 1) % ALGORITHMS.len()
                };
            }
            _ => return,
        }
        self.dirty = true;
    }

    /// The first field of `kind`; every category's form has the fields its payload reads
    fn input(&self, kind: FieldKind) -> &TextInput {
        self.text(kind).unwrap_or(&self.fields[0].input)
    }

    fn secret(&self, kind: FieldKind) -> Zeroizing<String> {
        self.input(kind).to_secret()
    }

    fn optional(&self, kind: FieldKind) -> Option<Zeroizing<String>> {
        let input = self.input(kind);
        (!input.is_empty()).then(|| input.to_secret())
    }
}

fn text(value: &Zeroizing<String>) -> &str {
    value.as_str()
}

/// An absent optional field loads as empty
fn optional(value: &Option<Zeroizing<String>>) -> &str {
    value.as_ref().map_or("", |value| value.as_str())
}

impl fmt::Debug for EditForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EditForm")
            .field("id", &self.id)
            .field("category", &self.category)
            .field("fields", &self.fields.len())
            .field("focused", &self.focused())
            .field("shown", &self.shown)
            .field("dirty", &self.dirty)
            .finish_non_exhaustive()
    }
}
