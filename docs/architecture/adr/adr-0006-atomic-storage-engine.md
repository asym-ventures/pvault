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
3. **Backup Snapshot**: If `vault.enc` exists, it is copied to a temporary sibling file, `.vault.bak.tmp`. That copy is `fsync()`ed and renamed over `vault.enc.bak`, then the parent directory is `fsync()`ed. The previous backup stays intact until the new one is complete, and the new backup is durable before Step 4 replaces `vault.enc`. On the first save there is nothing to copy, and an existing `vault.enc.bak` is left as it is.
4. **Atomic Swap**: POSIX `rename(".vault.tmp", "vault.enc")` is called. In POSIX filesystems, `rename` is an atomic directory metadata update.
5. **Directory Flush**: `fsync()` is called on the parent directory containing `vault.enc` to commit the updated directory entry to non-volatile flash.

Temporary files are created new with mode `0600` and never through an existing file or symlink.

An `fsync()` failure in Steps 2-3 aborts the save without a retry. After a failed `fsync()` the kernel may already have dropped the dirty pages, so a retry could report success for data that never reached the medium. The temporary files are removed and `vault.enc` is unchanged. If the Step 5 `fsync()` fails, `vault.enc` already holds the new version but the rename may not survive power loss. The save reports this as a distinct error, not as a failure that left the old vault in place.

### 2. Interruption Semantics
- **Interruption before Step 4**: The old `vault.enc` remains completely intact and unaffected. Any leftover `.vault.tmp` or `.vault.bak.tmp` is cleanly discarded on the next startup. `vault.enc.bak` holds either the previous backup or the new one, never a partial copy.
- **Interruption during/after Step 4**: `vault.enc` points unambiguously to either the old valid version or the new valid version. Partial writes never overwrite the live vault file.

## Consequences
- **Positive**: Guarantees zero data loss from torn writes or abrupt USB disconnection.
- **Positive**: Eliminates database corruption risks without needing complex transactional database engines (SQLite, etc.).
- **Negative**: Requires temporary additional flash space during write operations: `.vault.tmp`, and `.vault.bak.tmp` alongside the previous backup.
- **Negative**: Each save that replaces a vault performs two directory `fsync()` calls, one for the backup and one for the swap.

## Revision History
### 0.1.0 - 2026-10-18
Extracted into standalone ADR from System Architecture.

### 0.2.0 - 2026-12-06
The backup step now writes `.vault.bak.tmp`, `fsync()`s it, renames it over `vault.enc.bak` and `fsync()`s the directory before the swap. Copying straight into `vault.enc.bak` could leave a torn backup. Defined `fsync()` failure handling: no retries, and a distinct error when only the final directory flush fails. Startup recovery also discards `.vault.bak.tmp`.
