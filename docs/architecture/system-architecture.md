# System Architecture: `pvault`

`pvault` is an offline, portable password and secrets vault designed for Linux systems running from encrypted removable storage.

---

## Architectural Decision Records (ADRs)

The technical architecture is specified through modular, self-contained Architecture Decision Records:

| ADR | Title | Scope |
| :--- | :--- | :--- |
| [ADR-0001](file:///mnt/usb/personal/pvault/docs/architecture/adr/adr-0001-multi-process-isolation.md) | Multi-Process Isolation & Privilege Separation | Separation of headless daemon (`pvaultd`) and presentation UI (`pvault-ui`). |
| [ADR-0002](file:///mnt/usb/personal/pvault/docs/architecture/adr/adr-0002-inter-process-communication.md) | Inter-Process Communication (IPC) | Local Unix domain sockets, `SO_PEERCRED` verification, and kernel EOF kill-switch. |
| [ADR-0003](file:///mnt/usb/personal/pvault/docs/architecture/adr/adr-0003-crate-workspace-structure.md) | Crate Workspace Structure & Dependency Invariants | Cargo workspace organization and compile-time privilege boundaries. |
| [ADR-0004](file:///mnt/usb/personal/pvault/docs/architecture/adr/adr-0004-storage-envelope.md) | Cryptographic Storage Format & Envelope | 73-byte authenticated header, XChaCha20-Poly1305 cipher, Argon2id bounds. |
| [ADR-0005](file:///mnt/usb/personal/pvault/docs/architecture/adr/adr-0005-canonical-data-model.md) | Canonical Data Model & Record Schema | `VaultContainer` schema, record variants (Credentials, Secrets, Hashes, Notes). |
| [ADR-0006](file:///mnt/usb/personal/pvault/docs/architecture/adr/adr-0006-atomic-storage-engine.md) | Crash-Resilient Atomic Storage Engine | Flash-safe write-replace cycle (`.tmp` $\to$ `fsync` $\to$ `rename` $\to$ dir `fsync`). |

---

## System Overview & Component Diagram

*(Note: High-level architectural explanations and final Mermaid component diagrams will be synthesized here upon completion of the implementation phase.)*
