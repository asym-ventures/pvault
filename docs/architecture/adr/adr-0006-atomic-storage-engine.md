# ADR-0006: Crash-Resilient Atomic Storage Engine

## Status
Accepted

## Context
`pvault` is designed to run from removable flash storage (USB sticks, micro-SD cards, external SSDs) on Linux. Removable flash media presents distinct integrity risks:
- Sudden unplugging or user removal during a write operation.
- System kernel panic, power failure, or abrupt shutdown.
- Underlying flash wear leveling and non-atomic sector writes leading to partial or torn blocks.

A corrupt `vault.enc` file would result in total loss of secrets.

## Decision
We enforce a crash-resilient write-replace cycle executed exclusively by `vault-storage` for all persistent commits:

### 1. Write-Replace Execution Cycle
1. **Write Snapshot**: The newly encrypted binary payload is written to a temporary sibling file: `.vault.tmp` on the target volume.
2. **Data Flush**: `fsync()` is explicitly executed on `.vault.tmp` to force all buffered blocks from OS memory cache onto physical flash storage.
3. **Backup Snapshot**: The current `vault.enc` (if it exists) is copied to `vault.enc.bak`.
4. **Atomic Swap**: POSIX `rename(".vault.tmp", "vault.enc")` is called. In POSIX filesystems, `rename` is an atomic directory metadata update.
5. **Directory Flush**: `fsync()` is called on the parent directory containing `vault.enc` to commit the updated directory entry to non-volatile flash.

### 2. Interruption Semantics
- **Interruption before Step 4**: The old `vault.enc` remains completely intact and unaffected. Any leftover `.vault.tmp` is cleanly discarded on the next startup.
- **Interruption during/after Step 4**: `vault.enc` points unambiguously to either the old valid version or the new valid version. Partial writes never overwrite the live vault file.

## Consequences
- **Positive**: Guarantees zero data loss from torn writes or abrupt USB disconnection.
- **Positive**: Eliminates database corruption risks without needing complex transactional database engines (SQLite, etc.).
- **Negative**: Requires temporary additional flash space equal to the size of `vault.enc` during write operations.

## Revision History
### 0.1.0 - 2026-10-18
Extracted into standalone ADR from System Architecture.
