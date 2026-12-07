# ADR-0007: Terminal Presentation Layer

## Status
Accepted

## Context
`OD-SEC-03` left the presentation modality open: a terminal UI or a graphical window. ADR-0001 puts `pvault-ui` in its own process without keys, and ADR-0003 limits what it may link. The UI still holds secrets for short periods: the passphrase while it is typed, and a revealed field while it is shown. Whichever toolkit draws them decides whether that text can be wiped, and whether copies of it survive somewhere the UI cannot reach.

Candidate stacks, measured with `cargo tree` on Linux x86-64 (normal and build edges):

| Stack | Crates | Notes |
| :--- | ---: | :--- |
| termion + unicode-width, own renderer | 4 | `libc` is already linked through `vault-platform` |
| ratatui + termion | 43 | Proc-macro tree. Revealed text sits in ratatui's double buffer, one `CompactString` per cell, and is never wiped on drop or resize |
| ratatui + crossterm | 70 | As above; crossterm also pulls `mio` with its `net` feature, `signal-hook` and `parking_lot` |
| egui/eframe, iced, slint | 268, 222, 332 | All pull `async-io`, `async-executor` and `zbus`; eframe and slint pull `url`. GPU textures and the compositor retain frames, text-layout caches and widget strings are not zeroized, and a display server is required |

## Decision

### 1. Modality: a terminal UI with its own renderer (`FR-UI-001`, resolves `OD-SEC-03`)
- `termion` provides raw mode, the terminal size and escape-sequence decoding; `unicode-width` gives column widths. Layout and drawing are `pvault-ui`'s own: the app is drawn into a grid of cells, and the grid into terminal bytes.
- The UI draws on the alternate screen of the terminal on its standard input and output. Unless both are terminals it refuses to start before spawning anything, so a frame can never land in a file or pipe (`INV-01`).
- Every frame rewrites the whole screen, so text the app stops showing is gone from the screen at the next frame. The cell grid and the byte buffer are allocated once per terminal size and wiped before they are freed or reused. Frames go out in one unbuffered write, bypassing std's `Stdout` buffer.
- Input is read unbuffered into a stack buffer that is wiped after decoding. Printable text is decoded without termion's parser, which allocates for multibyte characters; only control bytes and escape sequences go through it.
- Record text never steers the terminal: control characters are drawn as U+FFFD and zero-width characters are dropped.
- Keyboard only, no mouse capture. The Eye control of `FR-UI-002`/`FR-UI-003` is Enter on the focused field, the keyboard toggle `FR-UI-003` allows.
- On every exit, by key, signal or panic, the alternate screen is cleared before the terminal returns to the main screen.

### 2. Process model: the UI starts its own daemon (ADR-0002 rev 0.2.0)
- `pvault-ui --vault-dir DIR [--runtime-dir-base DIR] [--pvaultd PATH]`. pvaultd defaults to the executable next to `pvault-ui`. No configuration file is read or written (`PORT-CLEAN-001`).
- The UI spawns pvaultd with `--peer-pid` set to its own PID, stdin and stdout closed and stderr piped. It waits for the `pvaultd: listening` line and connects exactly once, never probing, since the first connection becomes the one client. It then checks with `SO_PEERCRED` that the socket is served by the PID it spawned, so Threat Model Scenario 6 is checked in both directions.
- A thread drains the daemon's stderr for its whole life and keeps only the last line, to explain a stop. pvaultd logs no secrets.
- When the daemon exits or the connection breaks, the UI wipes everything and shows a stopped screen; R starts a new daemon and Q quits. Quitting closes the socket, so the daemon locks and exits (`FR-LOCK-004`); the UI waits up to 10 s for that, then kills it.

### 3. Requests
- One thread and blocking calls, with one in-order response per request. Unlock and vault creation draw "Decrypting..." (or "Creating the vault...") first, then wait as long as key derivation takes. Only a shutdown signal ends that wait. Keys typed meanwhile are discarded, as PRD §6.1 disables input while authenticating. Any other call gives up after 30 s and drops the connection.
- Countdown (`FR-UI-007`): `IdleRemaining` once a second while unlocked; it never resets the countdown. `Status` every 5 s on the lock screen, since pvaultd reads the vault header for each, and at once when Enter meets a disabled unlock.
- Activity (`FR-LOCK-002`): every key while unlocked that sends no request of its own sends `Activity` before it takes effect, without throttling. `RevealField` and `Lock` count on their own.
- `VaultLocked` in any answer means the daemon's watchdog locked the vault: the UI wipes everything and says the vault locked after 5 minutes without activity.

### 4. Secrets inside the UI (`SEC-MEM-003`, `ACC-STATE-01`)
- The passphrase, its confirmation, the keyfile path and the filter are typed into fixed-capacity, `Zeroizing` buffers of `char`s that never reallocate. They are wiped once sent, on Esc and on every lock. The passphrase is drawn only as bullets.
- Catalog entries are vault-ipc's `Zeroizing` types and are dropped on every lock.
- At most one value is revealed at a time, in one `Zeroizing<String>`. It is wiped on hide, on another reveal, on a record or filter change, on manual lock, on `VaultLocked`, on disconnect and on quit. Revealing fetches only the focused field.
- The UI sends only `Status`, `Unlock`, `CreateVault`, `ListCatalog`, `RevealField`, `IdleRemaining`, `Activity` and `Lock`. Nothing that changes records is sent (`FR-UI-004`); editing belongs to a later envelope.

### 5. Process hardening
- `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0` before anything is typed, so no core file or same-user debugger can read the passphrase or a revealed value. A failure refuses to start.
- `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT`, and `SIGWINCH` for resizes, are read through a `signalfd`, so the screen is wiped and the connection closed in normal code.
- Both need `libc` directly; ADR-0003 rev 0.2.0 allows it. All `unsafe` code lives in one module under `#![deny(unsafe_code)]`.

### 6. Lock screen (`REL-SAFE-001`, `FR-AUTH-003`, `FR-AUTH-004`, `OD-SEC-04`)
- While `Status` reports memory as insufficient or unverifiable, a banner shows the daemon's plain-language reason and unlocking is disabled; no unlock is sent.
- Every refusal shows the daemon's fixed reason. All credential and vault file failures are the same `AuthenticationFailed` text, so nothing tells whether the passphrase or the keyfile was wrong.
- `VaultState::Missing` turns the form into vault creation, with the passphrase entered twice. A mismatch sends nothing.
- The keyfile is an optional path field. A relative path is made absolute against the UI's working directory. When `keyfile_location` reports the vault's filesystem, the UI warns but does not refuse.

### 7. Verification
- The screen state machine runs headless, driven by keys and ticks. Tests run it against a fake pvaultd on a real Unix stream and against the real pvaultd, and drive the real executable on a pseudo-terminal.
- `PERF-RESP-001` is measured headless: a fake daemon serves 2,000 records, and each filter key, selection, field switch and reveal toggle is timed from the key to a fully drawn and encoded 200 x 60 frame, in the unoptimised test build, against 500 ms.

## Consequences
- **Positive**: Four crates on top of `vault-ipc` and `vault-platform`. No display server, GPU, compositor, async runtime or network code (`SEC-OFFLINE-001`).
- **Positive**: Every byte the UI draws or reads passes through buffers it wipes, which tests check with heap scans.
- **Positive**: The UI process cannot be dumped or traced by same-user processes, and it clears the screen on shutdown signals.
- **Negative**: The layout code is `pvault-ui`'s to maintain, and the UI is keyboard only.
- **Negative**: Restarting the UI needs a new daemon and a new unlock.
- **Residual risk**: The terminal emulator keeps its own copy of what was drawn and typed, and the kernel's tty buffers hold typed bytes briefly; both are outside the UI's reach. A terminal without an alternate screen keeps drawn frames in its scrollback.
- **Residual risk**: The UI does not pin memory, so a typed passphrase or revealed value is wiped but could reach swap while held. Single characters pass through stack buffers during decoding and encoding.

## Revision History
### 0.1.0 - 2026-12-07
Initial decision, resolving `OD-SEC-03`: a terminal UI on termion with its own renderer, started with its own pvaultd. Also decides the UI side of `OD-SEC-04`: warn, do not refuse.
