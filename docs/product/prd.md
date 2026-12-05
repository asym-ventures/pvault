
# Product Requirements Document (PRD): pvault

- **Document Version:** 0.1.0

- **Status:** Draft

* **Purpose:** Capture desired product-features and map them
cleanly into ADRs with dedicated codes.

- **Authors:** JJ

- **Last Updated:** 2026-09-27

## 1. Status and Scope

### 1.1 Document Status

This PRD is a living, controlled specification. Its normative requirements may change through reviewed revisions until the pvault 1.0 baseline is approved.

The current document body always represents the latest authoritative product requirements. Every material change is recorded in the append-only Revision History and the repository's Git history.

After a baseline is approved, it is preserved through a Git tag. Subsequent changes require a new document version and must not rewrite the tagged baseline.

### 1.2 Product Scope

This PRD defines the functional, security, reliability, and operational requirements for **Version 1.0 (MVP)** of `pvault`. The scope encompasses a single-user, offline, portable secrets vault executing from removable USB storage on standard Linux x86-64 platforms.

---

## 2. Product Summary and Problem

### 2.1 Product Summary

`pvault` is a self-contained, offline password and secrets vault designed to execute directly from removable USB media on Linux x86-64 systems. It requires no installation, administrator privileges, network connectivity, browser integration, or background system services to operate in portable mode.

### 2.2 Problem Statement

Conventional password management solutions routinely fail to meet the requirements of air-gapped or high-security operational workflows due to several fundamental architectural choices:

- **Network & Cloud Exposure:** Cloud synchronization, telemetry collection, and automated network updates expand the attack surface and introduce external trust dependencies.

- **Browser Runtime Hazards:** Browser extensions and web-based vaults expose secret values to Document Object Model (DOM) injection, browser process memory scraping, and malicious web extensions.

- **Host Contamination & Persistence:** Installed vault applications scatter runtime configuration, unencrypted cache files, temporary snapshots, and log files across host operating system disks.

- **Accidental Data Loss:** Generic CLI scripts and text-based credential stores frequently lack safety guardrails against unintended field edits, accidental deletions, or storage corruption caused by premature drive removal.

`pvault` addresses these failure modes by providing an isolated, portable, and verifiable storage environment that enforces strict read-only default views, explicit destructive-action confirmation, deterministic memory clearing upon lock, crash-resilient storage writes, and total network isolation.

---

## 3. Target Users and Primary Use Cases

### 3.1 Target Users

- **Systems Administrators & DevOps Engineers:** Managing privileged credentials, recovery tokens, root passwords, and server keys across disparate machines without leaving traces on target hosts.

- **Security Practitioners & Analysts:** Operating in sensitive, air-gapped, or forensic lab environments requiring absolute guarantees of zero network egress.

- **Privacy-Conscious Individuals:** Seeking long-term, portable custody of personal credentials and recovery keys completely disconnected from cloud providers.

### 3.2 Primary Use Cases

- **UC-01 (Retrieve Credential):** User inserts the removable drive, launches the vault, authenticates, locates a record via search, copies a masked password to the clipboard, and pastes it into an application. The clipboard clears automatically after 15 seconds.

- **UC-02 (Add or Modify Secret):** User enters an explicit Edit mode to create a new credential, private key, or hash entry, confirms the save operation, and the vault commits the change atomically to storage.

- **UC-03 (Cross-Host Execution):** User moves the removable drive between different Linux machines and executes the vault immediately without invoking package managers, root privileges (`sudo`), or host installation routines.

- **UC-04 (Unattended Inactivity Lockdown):** User leaves the workstation unattended while the vault is unlocked. After 300 seconds of inactivity, the vault locks autonomously, purging all decrypted plaintext records from memory.

- **UC-05 (Abrupt Disconnection Resilience):** User or environmental event causes the removable drive to be disconnected during an active session or during a write operation. The existing vault database remains uncorrupted and recoverable.

---

## 4. Physical and Environmental Constraints

- **C-ENV-001 (Host Platform):** The target system is standard Linux running on the x86-64 architecture.

- **C-ENV-002 (Storage Medium):** The primary storage medium is removable USB flash storage (USB 3.0), characterized by constrained random-write endurance, burst write latency, and vulnerability to sudden physical disconnection.

- **C-ENV-003 (Host Memory Baseline):** The reference host environment features at least 8 GB of physical RAM, calibrated for optimal operation on 16 GB systems. Derivation must evaluate real-time memory availability before allocation to prevent triggering host kernel out-of-memory (OOM) termination.

- **C-ENV-004 (Display & Interaction):** The host provides a local display and keyboard (graphical display server or terminal environment). No remote desktop or network display protocols are assumed secure.

- **C-ENV-005 (Network Status):** The vault operates under an enforced physical or logical air-gap; network interfaces may be entirely absent or unconfigured.

---

## 5. Goals and Non-Goals

### 5.1 Goals

* Guarantee zero inbound or outbound network transmission under all operational conditions.

* Enforce strict, unmistakable separation between locked and unlocked runtime states.

* Prevent accidental data destruction through mandatory two-step confirmation flows.

* Guarantee that interrupted or incomplete write operations leave the last valid vault snapshot intact and loadable.

* Ensure sensitive secrets exist in volatile memory only while actively displayed or copied, and are cleared deterministically upon session termination.

* Isolate vault encryption keys such that the presentation layer does not possess key material.

* Deliver true zero-installation execution from removable media without administrator privileges.

### 5.2 Non-Goals

* Cloud storage integration, remote backup synchronization, or network replication.

* Browser integration, autofill extensions, or web-based administrative interfaces.

* Multi-user concurrent editing or role-based access control.

* Defending against an adversary who holds root, kernel-level execution, or physical bus-interception capabilities on the host machine while the vault is actively unlocked.

* Compatibility with non-Linux operating systems (Windows, macOS, Android, iOS) in Version 1.0.

---

## 6. Product Concepts and Workflows

### 6.1 State Model

The vault operates under a strict finite-state model:

```text
┌────────────────────────────────────────────────────────┐
│ 1. LOCKED                                              │
│ • Presentation displays authentication prompt only    │
│ • Zero keys, salts, or plaintext records in memory    │
│ • Hardware memory safety telemetry displayed          │
└──────────────────────────┬─────────────────────────────┘
                           │ Valid Authentication Trigger
                           ▼
┌────────────────────────────────────────────────────────┐
│ 2. AUTHENTICATING                                      │
│ • Evaluates available host memory                      │
│ • Executes memory-hard key derivation                  │
│ • Verifies cryptographic payload authenticity         │
│ • User interaction disabled; discreet status shown    │
└──────────┬─────────────────────────────┬───────────────┘
           │ Success                     │ Failure /
           │                             │ Insufficient RAM
           ▼                             ▼
┌────────────────────────────┐   ┌───────────────────────────┐
│ 3. UNLOCKED: READ-ONLY     │   │ Return to LOCKED          │
│ • Records browsable        │   │ Display non-technical     │
│ • Fields masked (•••)      │   │ failure reason            │
│ • Inactivity watchdog      │   └───────────────────────────┘
│   armed (300s)             │
└──────────┬─────────────────┘
           │ User triggers Edit / Add
           ▼
┌────────────────────────────────────────────────────────┐
│ 4. UNLOCKED: EDITING                                   │
│ • Form fields editable in draft buffer                │
│ • Inactivity watchdog paused or reset on keystroke    │
│ • Requires explicit Save or Cancel                    │
│ • Destructive action requires 2-click arming          │
└──────────┬─────────────────────────────────────────────┘
           │ User commits Save
           ▼
┌────────────────────────────────────────────────────────┐
│ 5. COMMITTING                                          │
│ • Validates record schema                             │
│ • Encrypts payload with fresh authenticated nonce     │
│ • Writes to temporary snapshot and forces disk sync   │
│ • Atomically renames over primary vault file          │
└──────────┬─────────────────────────────────────────────┘
           │ Success
           ▼
Return to UNLOCKED: READ-ONLY
```

### 6.2 Data Model Classifications

The vault manages four distinct, strongly typed record categories:

1.  **Credentials (Triples):** Structured authentication records containing `[Service/Application Name, Username/Identifier, Password]` with optional URL and contextual notes.

2.  **Secrets (Key-Value Pairs):** Arbitrary sensitive text records containing `[Identifier/Name, Secret Value]` with an optional classification tag (API Token, Private Key, Recovery Code, Passphrase).

3.  **Hashes (Integrity Records):** Cryptographic verification records containing `[Target Name/File Path, Hash/Checksum Value, Algorithm Identifier]` with an optional reference salt or signature string.

4.  **Secure Notes:** Free-form encrypted text notes associated with credentials or standalone.

---

## 7. Functional Requirements

### 7.1 Authentication and Session Management

- **`FR-AUTH-001` (Authentication Factors):** The vault MUST support authentication via a master passphrase. The vault MUST support an optional external keyfile as a secondary factor combined with the passphrase.

- **`FR-AUTH-002` (Locked State Isolation):** When in the Locked state, the vault MUST NOT expose or retain any decrypted records, plaintexts, or derived keys in memory.

- **`FR-AUTH-003` (Discreet Operational Feedback):** During authentication and derivation, the interface MUST present discreet operational feedback indicating progress (e.g., "Decrypting...") and MUST NOT disclose internal parameters, memory allocation dimensions, iteration counts, or algorithmic identifiers.

- **`FR-AUTH-004` (Authentication Failure Handling):** Upon an invalid passphrase or corrupted keyfile, the vault MUST deny access, maintain the Locked state, and report an authentication failure without disclosing whether the passphrase or the keyfile was incorrect.

### 7.2 Interface and Presentation Controls

- **`FR-UI-001` (Native Interface):** The presentation interface MUST be a standalone local native interface. It MUST NOT employ a web browser, webview container, or local HTTP/WebSocket server.

- **`FR-UI-002` (Default Masking):** All sensitive fields (passwords, secret values, private keys, hashes) MUST be masked by default (`••••••••••••`) upon display, only once eye icon is clicked is

request send to daemon to provide associated value.

- **`FR-UI-003` (Selective Individual Reveal):** Each sensitive field MUST provide an independent reveal control (such as an Eye icon or keyboard toggle) that reveals the specific field's plaintext on demand. Revealing one field MUST NOT reveal any other masked field.

- **`FR-UI-004` (Read-Only Default View):** Records displayed in the unlocked catalog MUST be strictly read-only by default. Clicking or navigating records MUST NOT alter record contents.

- **`FR-UI-005` (Explicit Edit Mode):** Modifying an existing record or creating a new record MUST require entering an explicit Edit mode. Changes MUST NOT be committed until the user explicitly executes a Save action. Canceling Edit mode MUST discard all draft modifications without altering stored data.

- **`FR-UI-006` (Two-Click Destructive Action Flow):** Initiating a record deletion or permanent discard MUST require a two-step confirmation flow:

1. The initial action trigger MUST visually arm the control (e.g., transitioning to "Confirm Delete?") and start an armed timer window (5 seconds).

2. The action MUST execute ONLY if confirmed via a second click or keypress within the armed window.

3. If unconfirmed within the window, the control MUST disarm automatically and return to its neutral state.

- **`FR-UI-007` (Live Inactivity Countdown):** The interface MUST display a real-time visual indicator showing the remaining seconds before the automatic inactivity lock takes effect.

### 7.3 Clipboard Integration

- **`FR-CLIP-001` (Direct Copy Action):** The interface MUST provide a copy control for sensitive fields allowing direct transfer to the system clipboard without requiring the field to be unmasked. Click creates call and stores returned value clipboard, and UI displays

message about process output status ("Copied on clipboard!", "Copy failed!")

- **`FR-CLIP-002` (Clipboard Lifetime Limit):** The vault MUST monitor copied sensitive values and purge the clipboard content after exactly 15 seconds, provided the clipboard still contains the exact value placed there by `pvault`. If another application or user action replaces the clipboard content before 15 seconds elapse, `pvault` MUST NOT overwrite the subsequent external content.

### 7.4 Inactivity and Lockdown Watchdog

- **`FR-LOCK-001` (Inactivity Auto-Lock):** The vault MUST automatically transition from the Unlocked state to the Locked state after 300 seconds (5 minutes) of continuous user inactivity.

- **`FR-LOCK-002` (Inactivity Reset on Input):** Any authenticated user interaction (keypress, mouse movement, navigation, copy action) MUST immediately reset the inactivity countdown to 300 seconds.

- **`FR-LOCK-003` (Immediate Manual Lock):** The interface MUST provide an immediate, accessible manual lock control allowing the user to lock the vault in a single action at any time.

- **`FR-LOCK-004` (Presentation Disconnect Lockdown):** If the user interface process disconnects, crashes, or is killed, the vault MUST immediately transition to the Locked state and execute memory zeroization. This feature provides user *Kill*-switch type feature, as user can unpluck USB or simply close UI and know that safety measures are performed.

---

## 8. Security and Privacy Outcomes

- **`SEC-OFFLINE-001` (Zero Network Activity):** The application MUST NOT initiate, listen on, or accept any network connections (TCP, UDP, UNIX domain network sockets, DNS queries, or IPC across network namespaces) at any point during its lifecycle.

- **`SEC-MEM-001` (Memory Lifetime Minimization):** Plaintext secrets and derived encryption keys MUST reside in memory only during active operational use.

- **`SEC-MEM-002` (Anti-Swap Memory Pinning):** The vault MUST instruct the host kernel to pin volatile memory pages containing derived keys and plaintext records, prohibiting the operating system from paging sensitive memory to swap space or disk hibernation files.

- **`SEC-MEM-003` (Deterministic Memory Erasure):** Upon manual lock, inactivity lock, application exit, or abnormal error termination, the vault MUST overwrite all memory buffers holding master keys, intermediate derivation states, salts, and plaintext records with zeroes (`0x00`) before deallocating memory.

- **`SEC-ISOL-001` (UI Key Isolation):** The user interface presentation layer MUST NOT own, store, or manage vault encryption keys. Cryptographic operations MUST be isolated such that a vulnerability in the UI rendering stack cannot directly read the master key.

- **`SEC-TAMPER-001` (Tamper and Malformed Vault Rejection):** If an encrypted vault file has been modified, truncated, bit-flipped, or replaced with malformed data, the vault MUST reject the file during authentication and refuse to open. No partial or corrupted records may be presented to the user.

- **`SEC-AUDIT-001` (Zero Secret Leakage in Logs):** Diagnostic messages, standard error streams, crash dumps, and operational logs MUST NEVER contain master passphrases, keyfile contents, derived keys, or decrypted record contents.

- **`SEC-BOUND-001` (Protection Boundary Definition):** The vault does not claim protection against an adversary possessing administrative root access, kernel-level execution rights, hardware memory bus interception, or active physical memory dumping on the host machine while the vault is in the unlocked state.

---

## 9. Reliability, Recovery, Performance, and Portability

### 9.1 Storage Reliability and Recovery

- **`REL-SAVE-001` (Atomic Persistence):** Writing updates to storage MUST follow an atomic write-replace pattern: the new state is written to a temporary snapshot, flushed to physical storage media, and atomically renamed over the active vault file.

- **`REL-SAVE-002` (Interrupted Save Recovery):** If a write operation is abruptly interrupted (e.g., power failure or USB removal), the previous valid vault file MUST remain intact, uncorrupted, and fully accessible upon next launch. Leftover temporary snapshot files MUST NOT prevent normal vault opening.

- **`REL-SAFE-001` (Pre-Flight RAM Safety Guardrail):** Prior to initiating memory-hard key derivation, the vault MUST verify real-time host available memory.

* If available host memory is insufficient to safely accommodate the derivation allocation without risking host instability or swap thrashing, the vault MUST abort derivation and display a non-technical notification informing the user that insufficient memory is available.

### 9.2 Performance Boundaries

- **`PERF-RESP-001` (UI Interactive Latency):** UI interactions (filtering, record selection, tab switching, and reveal toggles) MUST respond within 500 milliseconds under standard catalog loads (up to 2,000 records).

- **`PERF-KDF-001` (Derivation Calibration):** Key derivation MUST be calibrated on the baseline target hardware (Intel Core i5 Evo, 16 GB RAM) to execute within an observable duration of 1.0 to 5 seconds, establishing strong computational resistance while maintaining acceptable user interactive latency.

### 9.3 Portability Requirements

- **`PORT-ZERO-001` (Zero-Installation Execution):** The vault MUST execute directly from the removable USB filesystem on standard Linux distributions without requiring pre-installation, administrative rights (`sudo`), or modification of host system directories.

- **`PORT-DEPS-001` (Self-Contained Dependencies):** The portable application package MUST NOT rely on external package managers or host runtime interpreters not guaranteed by the standard Linux base environment.

- **`PORT-CLEAN-001` (Zero Host Disk Footprint):** Standard portable execution MUST NOT write temporary cache files, plaintext state, or configuration records to the host hard drive (`/tmp`, `/var`, or user home directories).

---

## 10. Version 1 Acceptance Criteria

Version 1.0 of `pvault` is complete when observable, repeatable evidence validates every acceptance test below:

| Acceptance Test ID | Target Capability | Observable Verification Evidence | Pass / Fail Criteria |
| --- | --- | --- | --- |
| **`ACC-NET-01`** | No Runtime Network Activity | Execute application under system call and packet monitoring (`strace`, `tcpdump`). | PASS if zero socket creations, zero DNS queries, and zero packets occur across all states. |
| **`ACC-STATE-01`** | Locked/Unlocked Separation | Inspect memory and interface widgets while in Locked state. | PASS if no record titles, usernames, or secrets exist in the UI or process memory before authentication. |
| **`ACC-EDIT-01`** | Explicit Edit Mode | Attempt direct editing of displayed catalog records without entering Edit mode. | PASS if input is rejected until Edit mode is toggled, and canceling reverts all draft edits. |
| **`ACC-LOCK-01`** | Inactivity Locking | Leave the unlocked vault untouched for 300 seconds. | PASS if the vault transitions to Locked state at `t = 300 s` and all decrypted records are erased from memory. |
| **`ACC-DISC-01`** | UI Disconnect Lockdown | Terminate or kill (`SIGKILL`) the user interface process while unlocked. | PASS if the key-holding backend transitions immediately to Locked state and zeroizes memory. |
| **`ACC-CLIP-01`** | Clipboard Expiration | Copy a secret to the clipboard; monitor clipboard contents across time. | PASS if clipboard contains the secret at `t = 14 s` and is replaced with empty content at `t = 15 s`. |
| **`ACC-TAMPER-01`** | Tamper Detection | Flip one bit in the encrypted vault file; attempt unlock with correct passphrase. | PASS if authentication fails cleanly, an integrity error is reported, and zero records are decrypted. |
| **`ACC-MALFORM-01`** | Malformed Vault Handling | Replace vault file with truncated bytes, empty file, and random noise; attempt unlock. | PASS if all cases are rejected without application panics, crashes, or unhandled exceptions. |
| **`ACC-RECOV-01`** | Interrupted-Save Recovery | Interrupt a save operation mid-write (`kill -9`); relaunch vault. | PASS if the prior valid vault state loads cleanly without corruption, ignoring the partial temporary file. |
| **`ACC-PORT-01`** | Portable Execution | Run the executable from removable media on a standard Linux user account without `sudo`. | PASS if application launches and authenticates with zero package installations or privilege escalation. |
| **`ACC-TEMP-01`** | Absence of Plaintext Temp Files | Monitor storage media via filesystem auditing during intensive save and edit cycles. | PASS if zero unencrypted temporary files or plaintext artifacts ever touch the storage volume. |
| **`ACC-LOG-01`** | Absence of Secret-Bearing Logs | Inspect all standard output, standard error, and crash traces after extensive operations. | PASS if passphrases, keys, and secret values are completely absent from all log streams. |
| **`ACC-RAM-01`** | RAM Pre-Flight Safety | Simulate constrained host memory below safety threshold; attempt unlock. | PASS if derivation is blocked, host does not freeze or thrash, and an informative warning is displayed. |

---

## 11. Assumptions, Dependencies

### 11.1 Assumptions

- **A-001:** The host Linux kernel is not actively compromised by malicious keyloggers or memory scrapers during the active unlocked session.

- **A-002:** The user selects a master passphrase of sufficient cryptographic entropy.

- **A-003:** The removable storage filesystem correctly implements POSIX file replacement semantics (`rename`) and write barrier flushing.

### 11.2 Dependencies

- **D-001 (Linux Kernel):** Modern Linux kernel (x86-64) providing memory locking capabilities and available memory telemetry via `/proc/meminfo`.