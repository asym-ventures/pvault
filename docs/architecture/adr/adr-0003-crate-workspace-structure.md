# ADR-0003: Crate Workspace Structure & Dependency Invariants

## Status
Accepted

## Context
A monolithic codebase risks architectural degradation where UI code unintentionally imports cryptographic keys, file access routines, or raw memory pointers. To maintain strict security boundaries and enable independent unit testing, the codebase requires a modular Cargo workspace structure with enforced dependency directions.

## Decision
We organize the project into two binary applications and modular internal library crates:

### 1. Application Crates (`apps/`)
- `apps/pvaultd`: Headless security daemon binary.
- `apps/pvault-ui`: Presentation client binary.

### 2. Library Crates (`crates/`)
- `crates/vault-crypto`: Cryptographic primitives (Argon2id, XChaCha20-Poly1305, CSPRNG), memory pinning wrappers (`mlock`), and memory zeroization (`ZeroizeOnDrop`). Zero file I/O or networking dependencies.
- `crates/vault-format`: 73-byte envelope header parsing, parameter bounds checking, and binary record serialization/deserialization.
- `crates/vault-storage`: Low-level filesystem operations, directory locking (`flock`), and crash-resilient atomic write-replace routines.
- `crates/vault-platform`: Linux system hooks (`/proc/meminfo` RAM checks, monotonic timers, `SO_PEERCRED` checks).
- `crates/vault-ipc`: Stream framing, socket communication, and typed request/response DTOs.
- `crates/vault-core`: In-memory decrypted record state machine, session management, and inactivity watchdog.

### 3. Strict Dependency Rules
- **UI Boundary Rule**: `pvault-ui` depends strictly on `vault-ipc`, `vault-platform` and the terminal stack ADR-0007 selects (`termion` and `unicode-width`). It also takes `libc`, for process hardening and signal handling, and `zeroize` directly; both are already linked through `vault-platform` and `vault-ipc`, so they add no crate. It must never depend on, import, or link `vault-crypto`, `vault-format`, `vault-storage`, or `vault-core`, not even as a dev-dependency.
- **Crypto Purity Rule**: `vault-crypto` sits at the root of the dependency graph with zero platform, storage, or IPC dependencies.

## Consequences
- **Positive**: Architectural isolation is verified at compile-time by Cargo's dependency graph.
- **Positive**: Crypto and format crates can be unit-tested in isolation without mocking the filesystem or IPC.
- **Negative**: Adds workspace boilerplate and crate configuration overhead.

## Revision History
### 0.1.0 - 2026-10-18
Extracted into standalone ADR from System Architecture.

### 0.2.0 - 2026-12-07
The UI Boundary Rule names the ADR-0007 terminal stack and lets `pvault-ui` take `libc` and `zeroize` directly, since both are already linked through `vault-platform` and `vault-ipc`. It previously named only `vault-ipc` and `vault-platform`. The key-holding crates are now excluded from dev-dependencies too, so a plain `cargo tree -p pvault-ui` shows none of them.
