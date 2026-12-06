# ADR-0005: Canonical Data Model & Record Schema

## Status
Accepted

## Context
ADR-0004 specifies the outer 73-byte authenticated envelope and encrypted payload boundary of `vault.enc`. Once the payload is decrypted with the authenticated session key, the inner plaintext requires a deterministic, strongly typed data model capable of storing diverse secrets without unstructured data leaks.

## Decision
We define a canonical container structure (`VaultContainer`) containing a collection of typed records, ordered by strictly ascending `id`, and a `next_id` (`u64`) high-water mark that every `id` stays below. `next_id` only ever grows, so ids remain monotonic and are never reused after a deletion.

### 1. Uniform Instance Metadata
Every record, regardless of category, contains standard metadata:
- `id`: Monotonic 64-bit unique identifier (`u64`).
- `title`: Human-readable identifier for indexing, searching, and presentation (`Zeroizing<String>`). Titles are decrypted record content too, so they are wiped like every other field (`SEC-MEM-003`).
- `created_at`: Unix timestamp in seconds (`u64`).
- `updated_at`: Unix timestamp in seconds (`u64`). Not required to be `>= created_at`, since host clocks differ between machines.
- `payload`: Strongly typed instance variant defining per usage type structures (`RecordPayload`)

### 2. Instance Categories
Records are categorized into five distinct variants:

1. **Credentials**:
   - `service`: Service or application name (`Zeroizing<String>`)
   - `username`: Account or login identifier (`Zeroizing<String>`)
   - `password`: Secret passphrase/password string (`Zeroizing<String>`)
   - `url`: Optional domain or access endpoint (`Option<Zeroizing<String>>`)
   - `notes`: Optional plaintext context or remarks (`Option<Zeroizing<String>>`)

2. **Secrets**:
   - `identifier`: Key name or reference label (`Zeroizing<String>`)
   - `secret_value`: Raw secret content (e.g. API key, SSH/PGP private key, seed phrase, 2FA backup code) (`Zeroizing<String>`)
   - `tag`: Classification tag (`SecretTag` enum: `ApiKey`, `PrivateKey`, `SeedPhrase`, `RecoveryCode`, `Custom`)

3. **Hashes**:
   - `target_name`: Subject identifier (`Zeroizing<String>`)
   - `hash_value`: Cryptographic digest string (`Zeroizing<String>`)
   - `algorithm`: Digest algorithm (`HashAlgorithm` enum: `Md5`, `Sha1`, `Sha256`, `Sha384`, `Sha512`, `Sha3_256`, `Sha3_512`, `Blake2b`, `Blake3`, `Other(Zeroizing<String>)`)
   - `salt`: Optional salt value (`Option<Zeroizing<String>>`)

4. **Notes**:
   - `content`: Free-form secure text (`Zeroizing<String>`)

5. **ItemSet**:
   - `service`: Service or application name (`Zeroizing<String>`)
   - `url`: Optional domain or access endpoint (`Option<Zeroizing<String>>`)
   - `notes`: Optional plain text context (`Option<Zeroizing<String>>`)
   - `set`: Key value pairs (`BTreeMap<u32, Zeroizing<String>>`)

### 3. Payload Serialization (schema v1)
This section decides the inner payload format that ADR-0004 deferred. The payload uses a hand-rolled canonical binary encoding, in the same style as the ADR-0004 header. It does not use CBOR, Bincode or postcard.

All integers are fixed-width little-endian. `str` is a `u32` byte length followed by UTF-8. `opt` is a presence byte (`0` absent, `1` present), followed by a `str` when present.

| Element | Layout |
| :--- | :--- |
| Payload | `schema_version: u16` (= 1), `next_id: u64`, `record_count: u32`, records |
| Record | `id: u64`, `created_at: u64`, `updated_at: u64`, `title: str`, `kind: u8`, body |
| Credentials (kind 1) | `service: str`, `username: str`, `password: str`, `url: opt`, `notes: opt` |
| Secrets (kind 2) | `identifier: str`, `secret_value: str`, `tag: u8` |
| Hashes (kind 3) | `target_name: str`, `hash_value: str`, `algorithm: u8` (`name: str` follows when 255), `salt: opt` |
| Notes (kind 4) | `content: str` |
| ItemSet (kind 5) | `service: str`, `url: opt`, `notes: opt`, `entry_count: u32`, then `key: u32`, `value: str` per entry |

Fixed wire IDs:
- `SecretTag`: `ApiKey` 0, `PrivateKey` 1, `SeedPhrase` 2, `RecoveryCode` 3, `Custom` 4.
- `HashAlgorithm`: `Md5` 0, `Sha1` 1, `Sha256` 2, `Sha384` 3, `Sha512` 4, `Sha3_256` 5, `Sha3_512` 6, `Blake2b` 7, `Blake3` 8, `Other` 255.

Canonical form means every value has exactly one valid encoding. The decoder rejects anything else, so re-encoding any accepted payload reproduces it byte for byte. Rejected input includes:
- record ids that do not ascend strictly, or that reach `next_id`
- `ItemSet` keys that do not ascend strictly
- unknown kind, tag or algorithm IDs
- presence bytes other than 0 or 1
- invalid UTF-8
- bytes after the last record

Bounds:
- The decoder rejects any payload over the ADR-0004 64 MiB bound before reading it.
- Every length and count is checked against the remaining input before anything is allocated.
- Decoded records take several times their encoded size in memory, because each one carries fixed `String`, `Vec` and `BTreeMap` overhead. This stays well under 1 GiB at the 64 MiB maximum. The host RAM pre-flight check (`REL-SAFE-001`) must budget for it alongside the KDF matrix.
- The encoder computes the exact payload size first. It rejects anything over the ADR-0004 64 MiB bound, then writes into one pinned buffer that is never reallocated.
- A decoding error drops and wipes everything decoded so far, so no partial container is ever returned.

Rationale:
- The format adds no dependencies, and its parser surface against hostile input (`ADV-05`) is small.
- Determinism comes from the format itself, not from encoder configuration.
- Strings decode directly into exact-capacity `Zeroizing<String>`, with no intermediate unwiped buffers.

## Consequences
- **Positive**: Strict typing prevents field ambiguity (e.g. confusing an API key for a login password).
- **Positive**: Uniform metadata enables consistent sorting, filtering, and indexing in both daemon and UI layers.
- **Positive**: The payload is deterministic and canonical, so identical vault contents always serialize to identical plaintext.
- **Negative**: Schema changes to record variants require container versioning or migration logic in `vault-format`. Any layout change bumps `schema_version`.
- **Negative**: The codec is maintained in-house rather than inherited from a serialization library.

## Revision History
### 0.1.0 - 2026-10-18
Extracted into standalone ADR from System Architecture.

### 0.2.0 - 2026-12-06
Decided the payload serialization (schema v1) that ADR-0004 deferred. Added the `next_id` high-water mark and record ordering, changed `title` to `Zeroizing<String>`, and fixed the `HashAlgorithm` variants.