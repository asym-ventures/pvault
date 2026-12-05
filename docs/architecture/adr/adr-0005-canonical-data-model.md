# ADR-0005: Canonical Data Model & Record Schema

## Status
Accepted

## Context
ADR-0004 specifies the outer 73-byte authenticated envelope and encrypted payload boundary of `vault.enc`. Once the payload is decrypted with the authenticated session key, the inner plaintext requires a deterministic, strongly typed data model capable of storing diverse secrets without unstructured data leaks.

## Decision
We define a canonical container structure (`VaultContainer`) containing a collection of typed records:

### 1. Uniform Instance Metadata
Every record, regardless of category, contains standard metadata:
- `id`: Monotonic 64-bit unique identifier (`u64`).
- `title`: Human-readable identifier for indexing, searching, and presentation (`String`).
- `created_at`: Unix timestamp in seconds (`u64`).
- `updated_at`: Unix timestamp in seconds (`u64`)
- `payload`: Strongly typed instance variant defining per usage type structures (``)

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
   - `algorithm`: Digest algorithm (e.g., SHA-256, BLAKE3) (`HashAlgorithm` enum or `String`)
   - `salt`: Optional salt value (`Option<Zeroizing<String>>`)

4. **Notes**:
   - `content`: Free-form secure text (`Zeroizing<String>`)

5. **ItemSet**:
   - `service`: Service or application name (`Zeroizing<String>`)
   - `url`: Optional domain or access endpoint (`Option<Zeroizing<String>>`)
   - `notes`: Optional plain text context (`Option<Zeroizing<String>>`)
   - `set`: Key value pairs (`BTreeMap<u32, Zeroizing<String>>`)

## Consequences
- **Positive**: Strict typing prevents field ambiguity (e.g. confusing an API key for a login password).
- **Positive**: Uniform metadata enables consistent sorting, filtering, and indexing in both daemon and UI layers.
- **Negative**: Schema changes to record variants require container versioning or migration logic in `vault-format`.

## Revision History
### 0.1.0 - 2026-10-18
Extracted into standalone ADR from System Architecture.