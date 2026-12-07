# ADR-0001: Multi-Process Isolation & Privilege Separation

## Status
Accepted

## Context
A primary risk to offline secrets management on desktop Linux is memory exposure. Monolithic vault applications that combine UI presentation, clipboard operations, network/IPC, and cryptographic master keys into a single process address space present several vulnerabilities:
- UI toolkits (whether GTK, Qt, terminal renderers, or webviews) allocate large, complex object graphs with nondeterministic memory layouts, making reliable zeroization difficult.
- Third-party UI dependencies increase the attack surface for memory-safety flaws or rogue crates.
- System suspend, crashes, or unhandled UI panics can leave master keys lingering in unpinned heap memory or swapped to persistent storage.

## Decision
We enforce a strict physical process boundary between presentation and cryptography:

### 1. `pvaultd` (Security Daemon)
- Holds the Vault Master Key (VMK) in memory pinned via `mlock()` to prevent paging to disk. Decrypted records are pinned too when `RLIMIT_MEMLOCK` is unlimited: `pvaultd` then locks every present and future page with `mlockall(MCL_CURRENT | MCL_FUTURE)`. Under a finite limit, such as the usual 8 MiB, `MCL_FUTURE` would make the Argon2id allocation (19 MiB or more) fail, so `pvaultd` skips it and logs a warning. Records are then wiped on lock but not pinned, and could reach swap (residual risk).
- Disables core dumps and same-user `ptrace` and `/proc` memory access (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`) and sets `PR_SET_NO_NEW_PRIVS` before it reads anything. It refuses to start if any of these fails.
- Executes memory-hard key derivation (Argon2id) and authenticated encryption (XChaCha20-Poly1305).
- Enforces an authoritative 300-second inactivity watchdog on `CLOCK_BOOTTIME`, which keeps counting while the host is suspended (Threat Model Scenario 7). `CLOCK_MONOTONIC`, and with it Rust's `Instant`, stops during suspend on Linux, so it is never used, not even as a fallback. If `CLOCK_BOOTTIME` cannot be read (kernels before 2.6.39), `pvaultd` refuses to unlock. A read that fails later in a session counts as the limit reached, so the vault locks. Socket I/O deadlines, such as how long one request frame may take to arrive, use `Instant`, but they never decide the inactivity lock.
- Manages local filesystem storage and crash-resilient atomic commits.
- Completely headless: zero GUI, terminal-drawing, or webview dependencies.

### 2. `pvault-ui` (Presentation Client)
- Collects user keystrokes, renders the interactive secret catalog, and handles clipboard transfers with a strict 15-second self-purge.
- Displays sensitive fields masked by default (`••••••••`) with deliberate reveal toggles.
- **Never receives, requests, or caches encryption keys.** All decrypted fields are requested on-demand over IPC.

## Consequences
- **Positive**: UI compromise, terminal crash, or frontend memory corruption cannot expose master cryptographic keys or persist unencrypted data to swap.
- **Positive**: `pvaultd` has a tiny, auditable dependency tree consisting purely of cryptographic and systems primitives.
- **Negative**: Introduces the complexity of an IPC communication layer, message serialization, and process lifecycle management (resolved in ADR-0002).

## Revision History
### 0.1.0 - 2026-10-18
Extracted into standalone ADR from System Architecture.

### 0.2.0 - 2026-12-06
The inactivity watchdog runs on `CLOCK_BOOTTIME` only. `CLOCK_MONOTONIC` is excluded because it stops during suspend, and the watchdog fails closed when the clock is unavailable or unreadable. The Threat Model allowed either clock for Scenario 7.

### 0.3.0 - 2026-12-07
Decrypted records are pinned only when `RLIMIT_MEMLOCK` is unlimited, through `mlockall`. Under a finite limit they are wiped on lock but not pinned, because `MCL_FUTURE` would make key derivation fail. Core dumps, same-user `ptrace` and privilege gain are always disabled before `pvaultd` reads anything. Socket I/O deadlines may use `Instant`, since the watchdog alone decides the lock.
