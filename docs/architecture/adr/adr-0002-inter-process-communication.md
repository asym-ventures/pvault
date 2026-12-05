# ADR-0002: Inter-Process Communication (IPC)

## Status
Accepted

## Context
Following ADR-0001, `pvaultd` (daemon) and `pvault-ui` (client) run as distinct processes. They require an IPC mechanism that satisfies strict operational security requirements:
- Zero network exposure (no TCP/IP sockets, loopback bindings, or port scanning vulnerabilities).
- Host-enforced permission and identity boundaries.
- Immediate fail-safe destruction of decrypted memory if the client terminates unexpectedly.

## Decision
We mandate local Unix Domain Stream Sockets with kernel credential checks and an EOF-driven kill-switch:

### 1. Socket Path & Permissions
- Path: `/run/user/<UID>/pvault/pvault.sock` (`mode 0600`), created within a user-owned runtime directory (`mode 0700`).
- Located in `tmpfs` (RAM-backed), guaranteeing socket paths never write metadata to persistent disks.

### 2. Peer Credential Verification
- On connection acceptance, `pvaultd` inspects `SO_PEERCRED` from the Linux kernel.
- Any connection originating from a mismatched UID, GID, or unauthorized process is closed immediately without response.

### 3. Single-Client Exclusivity
- `pvaultd` binds to exactly one active client connection at a time. Concurrent or secondary connection requests are rejected.

### 4. Kernel Disconnect Kill-Switch
- When `pvault-ui` terminates, crashes, or receives `SIGKILL`, the kernel immediately closes the socket descriptor.
- `pvaultd` receives `EOF` on the stream, instantly zeroizes all sensitive keys and in-memory records via `ZeroizeOnDrop`, and either locks the database or exits according to configured daemon policy.

## Consequences
- **Positive**: Complete absence of network exposure; zero port binding conflicts.
- **Positive**: Native Linux kernel credential guarantees prevent other non-root local users from interacting with the daemon.
- **Positive**: UI crash or termination automatically and deterministically triggers key destruction.
- **Negative**: Non-portable outside of POSIX/Linux platforms (consistent with the explicit Linux-only scope of `pvault`).

## Revision History
### 0.1.0 - 2026-10-18
Extracted into standalone ADR from System Architecture.
