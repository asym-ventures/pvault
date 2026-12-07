# System Architecture: `pvault`

`pvault` is an offline, portable password and secrets vault for Linux x86-64 designed to execute directly from removable storage with zero host installation, zero network activity, and strict process-level key isolation.

---

## Architectural Decision Records (ADRs)

The technical architecture is specified through modular, self-contained Architecture Decision Records:

| ADR | Title | Scope |
| :--- | :--- | :--- |
| [ADR-0001](./adr/adr-0001-multi-process-isolation.md) | Multi-Process Isolation & Privilege Separation | Separation of headless security daemon (`pvaultd`) and presentation UI (`pvault-ui`), `mlock`/`mlockall`, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, `PR_SET_NO_NEW_PRIVS`, and `CLOCK_BOOTTIME` watchdog. |
| [ADR-0002](./adr/adr-0002-inter-process-communication.md) | Inter-Process Communication (IPC) | Local Unix domain stream sockets in `tmpfs` (`/run/user/<UID>/pvault/pvault.sock`, `0600`), `SO_PEERCRED` + `--peer-pid` verification, single-client exclusivity, and kernel EOF kill-switch. |
| [ADR-0003](./adr/adr-0003-crate-workspace-structure.md) | Crate Workspace Structure & Dependency Invariants | Cargo workspace organization and compile-time UI isolation (`pvault-ui` never links `vault-crypto`, `vault-format`, `vault-storage`, or `vault-core`). |
| [ADR-0004](./adr/adr-0004-storage-envelope.md) | Cryptographic Storage Format & Envelope | 73-byte authenticated header (`PVAULT` v1), XChaCha20-Poly1305 AEAD, Argon2id bounds (`19 MiB–2 GiB`), optional 32-byte keyfile mixing, and monotonic revision counter. |
| [ADR-0005](./adr/adr-0005-canonical-data-model.md) | Canonical Data Model & Record Schema | Deterministic `VaultContainer` binary schema v1 with 5 typed record variants (`Credentials`, `Secrets`, `Hashes`, `Notes`, `ItemSet`) and `Zeroizing<String>` fields. |
| [ADR-0006](./adr/adr-0006-atomic-storage-engine.md) | Crash-Resilient Atomic Storage Engine | Flash-safe write-replace cycle (`.vault.tmp` → `fsync` → `.vault.bak.tmp`/`vault.enc.bak` → `rename` → dir `fsync`), `flock`, and orphan recovery. |
| [ADR-0007](./adr/adr-0007-terminal-presentation-layer.md) | Terminal Presentation Layer | Custom-rendered `termion` + `unicode-width` TUI on alternate screen, `Zeroizing` input/frame buffers, explicit Edit mode, two-step arming, and 15 s clipboard helper lifecycle. |

---

## V1.0 System Overview

`pvault` splits responsibilities across two hardened Linux processes communicating over a single local Unix domain stream socket:

1. **`pvault-ui` (Unprivileged Presentation Client)**
   - Verifies both `stdin` and `stdout` are terminals (`INV-01`), hardens itself (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`), and installs `signalfd` handlers before reading any input.
   - Spawns its own dedicated `pvaultd` instance (`--peer-pid <ui_pid>`), verifies the listening socket's `SO_PEERCRED` matches the spawned daemon PID, and renders a custom alternate-screen TUI (`termion` + `unicode-width`).
   - Never owns, stores, or caches encryption keys (`SEC-ISOL-001`). Sensitive fields stay masked (`••••••••••••`) by default, are fetched on-demand per field (`RevealField` / `CopyField`), and are held in `Zeroizing` buffers wiped on hide, edit discard, lock, daemon disconnect, or exit.
   - Manages local clipboard transfers via `wl-copy`/`wl-paste` (Wayland) or local `xclip` (X11 `:0`/`unix:...`), pinning helper processes with `PR_SET_PDEATHSIG=SIGKILL` and verifying ownership before purging after 15 s on `CLOCK_BOOTTIME`.

2. **`pvaultd` (Headless Security Daemon)**
   - Hardens itself (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, `PR_SET_NO_NEW_PRIVS`, `umask 077`, and `mlockall(MCL_CURRENT | MCL_FUTURE)` when `RLIMIT_MEMLOCK` is unlimited) and blocks shutdown signals into a `signalfd`.
   - Acquires an exclusive `flock` on the vault directory and runtime directory (`/run/user/<UID>/pvault`, `0700` on `tmpfs`), binds `pvault.sock` (`0600`), and enforces single-client `SO_PEERCRED` exclusivity.
   - Evaluates `/proc/meminfo` (`MemAvailable`) against KDF cost + ADR-0005 decode budget + 768 MiB headroom before running Argon2id (`REL-SAFE-001`).
   - Holds the pinned `MasterKey` and decrypted `VaultContainer` inside `vault-core`, tracks inactivity strictly via `CLOCK_BOOTTIME` (300 s auto-lock including suspend time), commits updates atomically via `vault-storage`, and immediately locks, zeroizes memory, unlinks the socket, and exits on client `EOF`, protocol fault, or shutdown signal (`FR-LOCK-004`).

---

## Component & Crate Dependency Architecture

Compile-time workspace boundaries (enforced by `dependency_tests` in CI) prevent `pvault-ui` from linking any key-holding or storage crate:

```mermaid
flowchart LR
    subgraph Apps["Runtime Processes (apps/)"]
        UI["pvault-ui\n(Terminal UI + Clipboard)"]
        Daemon["pvaultd\n(Headless Security Daemon)"]
    end

    subgraph Shared["Shared Boundary Crates"]
        IPC["vault-ipc\n(Length-bounded framing & Zeroizing DTOs)"]
        Platform["vault-platform\n(/proc/meminfo, CLOCK_BOOTTIME,\nSO_PEERCRED, RuntimeDir, fstatfs)"]
    end

    subgraph KeyHolding["Key-Holding & Storage Crates (Isolated from UI)"]
        Core["vault-core\n(5-state FSM, 300 s watchdog, CRUD)"]
        Format["vault-format\n(73 B PVAULT v1 header, schema v1)"]
        Storage["vault-storage\n(flock, .tmp -> fsync -> .bak -> rename)"]
        Crypto["vault-crypto\n(Argon2id, XChaCha20-Poly1305,\nmlock, ZeroizeOnDrop)"]
    end

    subgraph UIStack["ADR-0007 Terminal Stack"]
        Term["termion + unicode-width"]
    end

    subgraph Host["Linux Host & Removable Media"]
        TTY["PTY / Terminal\n(stdin/stdout)"]
        Sock["Unix Domain Stream Socket\n/run/user/UID/pvault/pvault.sock (0600)"]
        Clip["wl-copy / wl-paste or local xclip\n(PR_SET_PDEATHSIG=SIGKILL)"]
        Disk["Removable USB Storage\nvault.enc + vault.enc.bak (0600)"]
        Kernel["Linux Kernel\n/proc/meminfo, CLOCK_BOOTTIME,\nsignalfd, SO_PEERCRED"]
    end

    UI --> IPC
    UI --> Platform
    UI --> Term
    UI -. "spawns (--peer-pid) & connects" .-> Sock
    UI <--> TTY
    UI --> Clip

    Daemon --> Core
    Daemon --> IPC
    Daemon --> Platform
    Daemon --> Storage
    Daemon --> Crypto
    Daemon <--> Sock

    Core --> Crypto
    Core --> Format
    Core --> Storage
    Core --> Platform
    Core --> IPC
    Format --> Crypto

    Storage --> Disk
    Platform --> Kernel
```

---

## Trust Boundaries & Secret Lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant UI as pvault-ui (TB-01 / TB-05)
    participant Sock as Unix Socket + SO_PEERCRED (TB-02)
    participant Daemon as pvaultd + vault-core (High Trust)
    participant Store as vault-storage -> USB (TB-03 / TB-04)

    User->>UI: Launch ./pvault-ui --vault-dir DIR
    UI->>Daemon: Spawn pvaultd --peer-pid <ui_pid>
    Daemon->>Store: flock(vault_dir), discard orphan .tmp/.bak.tmp
    Daemon->>Sock: Bind 0600 socket in 0700 tmpfs dir
    UI->>Sock: Connect once & verify SO_PEERCRED == daemon_pid
    UI->>Daemon: Status
    Daemon->>Daemon: Check /proc/meminfo MemAvailable (REL-SAFE-001)
    Daemon-->>UI: StatusReport(VaultState, MemoryState)

    User->>UI: Type passphrase (+ optional keyfile path)
    UI->>Daemon: Unlock(passphrase, keyfile_path)
    Note over UI: UI wipes passphrase buffer immediately after send
    Daemon->>Daemon: Verify RAM pre-flight, read 32 B keyfile (O_NOFOLLOW)
    Daemon->>Store: Load vault.enc (bounded, no symlinks)
    Daemon->>Daemon: Parse 73 B header, Argon2id -> mlock(VMK), AEAD open
    Daemon-->>UI: Unlocked
    UI->>Daemon: ListCatalog
    Daemon-->>UI: Masked CatalogEntry summaries (no passwords/secrets)

    User->>UI: Enter (Reveal) or Ctrl+Y (Copy) on focused field
    UI->>Daemon: RevealField / CopyField(id, field)
    Daemon-->>UI: Zeroizing FieldValue (single field only)
    Note over UI: Ctrl+Y pipes secret via stdin to wl-copy/xclip (15 s CLOCK_BOOTTIME purge)

    User->>UI: Ctrl+E / Ctrl+N -> Edit -> Ctrl+S (Save)
    UI->>Daemon: CreateRecord / UpdateRecord / DeleteRecord
    Daemon->>Daemon: Increment revision, seal XChaCha20-Poly1305
    Daemon->>Store: .vault.tmp -> fsync -> .vault.bak.tmp -> rename -> dir fsync
    Daemon-->>UI: RecordCreated / Done

    alt Manual Lock (Ctrl+L) / 300 s CLOCK_BOOTTIME Watchdog / UI SIGKILL (EOF)
        UI--xSock: Close or SIGKILL
        Sock-->>Daemon: EOF / Lock request
        Daemon->>Daemon: Zeroize VMK & records (ZeroizeOnDrop), unlink socket, exit
        UI->>UI: Purge clipboard, wipe screen & Zeroizing buffers
    end
```

---

## V1.0 Acceptance Verification Mapping

All 13 PRD §10 V1.0 acceptance criteria are verified end-to-end in [`tests/e2e/`](../../tests/e2e/tests/) alongside crate and app unit/integration suites and enforced by [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml):

| Acceptance ID | Target Capability | E2E & Supporting Verification |
| :--- | :--- | :--- |
| **`ACC-NET-01`** | Zero runtime network activity | `tests/e2e/tests/acc_network.rs` (`strace -f -e trace=network` over full PTY session + `/proc/self/net/*` fd audit) & `dependency_tests` |
| **`ACC-STATE-01`** | Locked/unlocked separation | `tests/e2e/tests/acc_workflows.rs`, `apps/pvault-ui/tests/memory_tests.rs`, `crates/vault-core/tests/drop_wipe_tests.rs` |
| **`ACC-EDIT-01`** | Explicit Edit mode & discard | `tests/e2e/tests/acc_workflows.rs` (PTY read-only rejection, `Ctrl+N`/`Ctrl+E`, `Esc`×2 discard, `Ctrl+S` save, `Ctrl+D`×2 delete) & `apps/pvault-ui/tests/edit_tests.rs` |
| **`ACC-LOCK-01`** | 300 s inactivity auto-lock | `tests/e2e/tests/acc_timers_and_ram.rs` (`LiveDaemon` + `App` over `UnixStream` at `299 s` vs `300 s`, plus `#[ignore]` real-time 300 s PTY test) |
| **`ACC-DISC-01`** | UI disconnect / `SIGKILL` lockdown | `tests/e2e/tests/acc_workflows.rs` (`SIGKILL` mid-edit), `apps/pvault-ui/tests/binary_tests.rs`, `apps/pvaultd/tests/killswitch_tests.rs` |
| **`ACC-CLIP-01`** | 15 s clipboard expiry & ownership | `tests/e2e/tests/acc_timers_and_ram.rs` (PTY `Ctrl+Y` with `wl-copy`/`wl-paste` shims, `14 s` kept vs `15 s` cleared, external paste preserved, lock purge, plus `#[ignore]` real-time 15 s test) |
| **`ACC-TAMPER-01`** | Bit-flip tamper rejection | `tests/e2e/tests/acc_security_storage.rs` (1-bit flips in header, ciphertext, Poly1305 tag via real PTY) & `crates/vault-core/tests/unlock_tests.rs` |
| **`ACC-MALFORM-01`** | Malformed vault rejection | `tests/e2e/tests/acc_security_storage.rs` (empty, truncated, header-only, random noise via real PTY) & `crates/vault-format/tests/` |
| **`ACC-RECOV-01`** | Interrupted-save recovery | `tests/e2e/tests/acc_security_storage.rs` (`SIGKILL` at `BeforeBackupReplace` / `BeforeSwap` + planted orphans followed by PTY unlock & save) & `crates/vault-storage/tests/crash_tests.rs` |
| **`ACC-PORT-01`** | Portable non-root execution | `tests/e2e/tests/acc_workflows.rs` (standalone binary bundle, sibling `pvaultd` discovery, clean `HOME`/`XDG_*`, `ldd` hygiene) & CI `release-portability` gate |
| **`ACC-TEMP-01`** | Zero plaintext temp files | `tests/e2e/tests/acc_security_storage.rs` (`strace -f -e trace=openat,creat,rename*` + `vault.enc`/`vault.enc.bak` `PVAULT` magic & `0600` check) |
| **`ACC-LOG-01`** | Zero secret leakage in logs | `tests/e2e/tests/acc_workflows.rs` & `acc_security_storage.rs` (auditing both `pvault-ui` and `pvaultd` stderr) |
| **`ACC-RAM-01`** | Pre-flight RAM safety guardrail | `tests/e2e/tests/acc_timers_and_ram.rs` (`LiveDaemon` + `App` with constrained `MemAvailable` blocking unlock & recovering) & `crates/vault-platform/tests/ram_tests.rs` |
