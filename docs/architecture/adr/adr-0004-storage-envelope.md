# ADR-0004: Cryptographic Storage Format & Envelope

## Status
Proposed

## Context
`pvaultd` persists exactly one file, `vault.enc` - an encrypted envelope. Nothing in the System Architecture or Threat Model fixes its byte layout, cipher choice, KDF bounds, or rollback handling. This ADR decides those, for the **envelope only** (the outer authenticated container). How records serialize *inside* the decrypted payload is a separate, deferred decision (the planned Storage Format Specification).

Constraints already established elsewhere that shape this decision:
- Everything read from `vault.enc` before the AEAD tag verifies is untrusted input (Threat Model Scenario 3), so parsing must bound every size before allocating anything (`INV-08-SEC`).
- Full offline rollback prevention is physically impossible - only detection is achievable (`OD-SEC-01`).
- The vault must run correctly on arbitrary, possibly old, Linux x86-64 hardware (`C-ENV-001`) - AES-NI can't be assumed.
- An optional 256-bit keyfile combines with the passphrase (`FR-AUTH-001`) without ever revealing which one failed (`FR-AUTH-004`).

## Decision

### Cipher: XChaCha20-Poly1305 (over AES-256-GCM)
Its 192-bit nonce is safe to generate randomly forever; AES-GCM's 96-bit nonce needs counter discipline to avoid its catastrophic reuse failure (tag forgery for arbitrary future messages). It's also constant-time in pure software, with no dependency on AES-NI hardware a borrowed machine might lack.

### Envelope layout - format version 1
All multi-byte integers little-endian.

| Offset | Size | Field |
| ---: | ---: | :--- |
| 0 | 6 | Magic `"PVAULT"` |
| 6 | 2 | Format version (`u16`) = 1 |
| 8 | 1 | KDF algorithm ID (`u8`) = 0 (Argon2id) |
| 9 | 4 | KDF memory cost, KiB (`u32`) |
| 13 | 4 | KDF time cost (`u32`) |
| 17 | 4 | KDF parallelism (`u32`) |
| 21 | 16 | KDF salt |
| 37 | 8 | Monotonic revision counter (`u64`) |
| 45 | 24 | AEAD nonce (192-bit) |
| 69 | 4 | Ciphertext length (`u32`) |
| 73 | *N* | Ciphertext |
| 73+*N* | 16 | Poly1305 tag |

Salt and nonce are fixed-width, not length-prefixed. There is no length field to falsify. Bytes `[0, 73)` are authenticated as AEAD associated data but not encrypted: this cryptographically binds the header to the ciphertext while keeping it readable without unlocking.

The keyfile, when used, is never written to `vault.enc` - it's supplied externally at unlock time.

### KDF parameter bounds
Cost parameters are stored (not fixed by version) because `PERF-KDF-001` requires per-hardware calibration. Enforced before any allocation:

| Field | Bound |
| :--- | :--- |
| Memory cost | 19 MiB - 2 GiB |
| Time cost | 1 - 64 |
| Parallelism | 1 - 16 |
| Ciphertext length | <= 64 MiB |

Any file outside these bounds, or failing tag verification, produces the same generic failure (`FR-AUTH-004`) - malformed, tampered, and wrong-passphrase are indistinguishable to the user.

### Rollback counter
A `u64` monotonic counter, incremented on every commit, stored unencrypted-but-authenticated in the header - so it's readable without unlocking and can be manually checked against a previously recorded value. This does not prevent rollback (impossible fully offline, `OD-SEC-01`); it only makes a rollback checkable.

### Keyfile mixing
The keyfile's 32 bytes are passed as Argon2id's native secret parameter, not concatenated with the passphrase - the algorithm's own mechanism for a second independent secret. A wrong passphrase and a wrong keyfile fail identically as a result.

## Consequences
- No attacker-controlled length field exists anywhere in the envelope.
- Header tampering is caught by AEAD verification even when individual fields are in-bounds.
- Format version 1 isn't forward-extensible; any change to field widths, cipher, or KDF needs a version bump.
- The revision counter is detection-only - a determined offline attacker can still overwrite `vault.enc` with a genuine older snapshot (accepted residual risk, `RR-01`).
- Record schema serialization inside the ciphertext (Credential/Secret/Hash/Note layout, CBOR vs. Bincode) is intentionally not decided here.

## Revision History
### 0.1.0 - 2026-09-27
Initial proposal.
