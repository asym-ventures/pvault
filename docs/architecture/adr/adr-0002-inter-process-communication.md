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
- `pvaultd` holds an exclusive `flock` on the runtime directory for its lifetime, so one daemon serves it. With the lock held, a socket left at the path by a daemon that died is stale and is replaced. Anything else at the path is refused and left alone.
- The socket is unlinked on every orderly exit, but only while the path still names the socket this daemon bound.

### 2. Peer Credential Verification
- On connection acceptance, `pvaultd` inspects `SO_PEERCRED` from the Linux kernel.
- Any connection originating from a mismatched UID, GID, or unauthorized process is closed immediately without response.
- The expected UID and GID are the daemon's own effective IDs. A peer whose PID the kernel reports as 0, because it sits in a PID namespace the daemon cannot see, is always refused. When the launcher passes the UI's PID (`--peer-pid`), only that process is served; otherwise any process of the same user and group is.
- The ephemeral session handshake token of Threat Model Scenario 6 is deferred: it needs a protocol message that `vault-ipc` does not have yet.

### 3. Single-Client Exclusivity
- `pvaultd` binds to exactly one active client connection at a time. Concurrent or secondary connection requests are rejected.
- The listener stays bound while the UI is connected. Every further connection is accepted and closed at once without a response, and logged with its PID.

### 4. Kernel Disconnect Kill-Switch
- When `pvault-ui` terminates, crashes, or receives `SIGKILL`, the kernel immediately closes the socket descriptor.
- `pvaultd` receives `EOF` on the stream, instantly zeroizes all sensitive keys and in-memory records via `ZeroizeOnDrop`, unlinks the socket and exits. One daemon serves one UI session; there is no lock-and-keep-listening mode.
- A frame cut short or stalled past its deadline, a malformed message and a socket error end the connection the same way. `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` do too: they are read through a `signalfd`, so the lock, wipe and unlink run in normal code. A signal that arrives during key derivation is handled right after it.

## Consequences
- **Positive**: Complete absence of network exposure; zero port binding conflicts.
- **Positive**: Native Linux kernel credential guarantees prevent other non-root local users from interacting with the daemon.
- **Positive**: UI crash or termination automatically and deterministically triggers key destruction.
- **Negative**: Non-portable outside of POSIX/Linux platforms (consistent with the explicit Linux-only scope of `pvault`).

## Revision History
### 0.1.0 - 2026-10-18
Extracted into standalone ADR from System Architecture.

### 0.2.0 - 2026-12-07
Fixed the disconnect policy to lock, wipe, unlink and exit; the ADR had left it to configuration. Defined how `pvaultd` owns the runtime directory (`flock`, stale socket replacement, unlink only its own socket) and refuses extra clients (accept and close). Peer checks use the daemon's effective UID and GID, refuse PID 0, and pin the UI's PID when the launcher passes it. The Scenario 6 handshake token is deferred until `vault-ipc` has a message for it.
