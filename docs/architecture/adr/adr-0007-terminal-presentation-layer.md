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
- One thread and blocking calls, with one in-order response per request. Unlock and vault creation draw "Decrypting..." (or "Creating the vault...") first, then wait as long as key derivation takes. Only a shutdown signal ends that wait. Keys typed meanwhile are discarded, as PRD §6.1 disables input while authenticating. Any other call gives up after 30 s and drops the connection; commits (`CreateRecord`, `UpdateRecord`, `DeleteRecord`) draw "Encrypting..." first and remain interruptible by a shutdown signal within that 30 s limit.
- Countdown (`FR-UI-007`): `IdleRemaining` once a second while unlocked; it never resets the countdown. `Status` every 5 s on the lock screen, since pvaultd reads the vault header for each, and at once when Enter meets a disabled unlock.
- Activity (`FR-LOCK-002`): every key while unlocked that sends no request of its own sends `Activity` before it takes effect, without throttling. `RevealField`, `CopyField`, `GetRecord`, `CreateRecord`, `UpdateRecord`, `DeleteRecord` and `Lock` count on their own.
- `VaultLocked` in any answer means the daemon's watchdog locked the vault: the UI wipes everything (draft and clipboard included) and says the vault locked after 5 minutes without activity.

### 4. Secrets inside the UI (`SEC-MEM-003`, `ACC-STATE-01`)
- The passphrase, its confirmation, the keyfile path, the filter and every edit field are typed into fixed-capacity, `Zeroizing` buffers of `char`s that never reallocate. Lock-screen fields are wiped once sent, on Esc and on every lock. The passphrase is drawn only as bullets.
- Catalog entries are vault-ipc's `Zeroizing` types and are dropped on every lock.
- At most one value is revealed at a time, in one `Zeroizing<String>`. It is wiped on hide, on another reveal, on a record or filter change, on entering Edit mode, on manual lock, on `VaultLocked`, on disconnect and on quit. Revealing fetches only the focused field.
- At most one copied value is held at a time, in one `Zeroizing<String>`, never drawn on screen (`FR-CLIP-001`), and wiped once purged on expiry, on the next copy, on every lock, on disconnect and on quit.
- Outside Edit mode, the UI sends no mutating request (`FR-UI-004`, `ACC-EDIT-01`): edit keys (`Ctrl+D`, `Ctrl+S`, `Ctrl+R`, `Ctrl+A`) show a read-only notice. Only explicit Edit mode sends `GetRecord`, `CreateRecord`, `UpdateRecord` or `DeleteRecord`.

### 5. Process hardening
- `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0` before anything is typed, so no core file or same-user debugger can read the passphrase, a revealed value, a draft or a copied secret. A failure refuses to start.
- `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT`, and `SIGWINCH` for resizes, are read through a `signalfd`, so the screen is wiped, the clipboard purged and the connection closed in normal code.
- Clipboard helper subprocesses set `PR_SET_PDEATHSIG=SIGKILL` in `pre_exec` (followed by a `getppid` check), so even a `SIGKILL`ed UI takes its clipboard helper down with it.
- These need `libc` directly; ADR-0003 rev 0.2.0 allows it. All `unsafe` code lives in one module (`sys`) under `#![deny(unsafe_code)]`.

### 6. Lock screen (`REL-SAFE-001`, `FR-AUTH-003`, `FR-AUTH-004`, `OD-SEC-04`)
- While `Status` reports memory as insufficient or unverifiable, a banner shows the daemon's plain-language reason and unlocking is disabled; no unlock is sent.
- Every refusal shows the daemon's fixed reason. All credential and vault file failures are the same `AuthenticationFailed` text, so nothing tells whether the passphrase or the keyfile was wrong.
- `VaultState::Missing` turns the form into vault creation, with the passphrase entered twice. A mismatch sends nothing.
- The keyfile is an optional path field. A relative path is made absolute against the UI's working directory. When `keyfile_location` reports the vault's filesystem, the UI warns as soon as focus leaves the field or on submit, but does not refuse.

### 7. Clipboard integration (`FR-CLIP-001`, `FR-CLIP-002`, Threat Model Scenario 10)
- `pvault-ui` opens no X11 or Wayland display connection of its own (keeping zero network or display-protocol libraries in the crate graph). Instead it drives the display's clipboard tools, resolved once from absolute `PATH` directories only: `wl-copy`/`wl-paste` when `WAYLAND_DISPLAY` is set, else `xclip` when `DISPLAY` names a local X display (`:...` or `unix:...`). Remote X displays are never used (`SEC-OFFLINE-001`).
- `Ctrl+Y` fetches only the focused field via `CopyField` without unmasking it, pipes it on stdin (never on the command line) to `wl-copy --foreground` or `xclip -selection clipboard -in -quiet` (both pinned via `PR_SET_PDEATHSIG=SIGKILL`), and waits up to 2 s for read-back verification before showing `"Copied on clipboard!"`.
- The 15 s purge timer (`CLIPBOARD_LIFETIME`) and the 5 s arming window (`ARM_WINDOW`) run on `CLOCK_BOOTTIME`, so suspended time counts. If `CLOCK_BOOTTIME` cannot be read, copying refuses (`NoClock`) and nothing is placed on the clipboard.
- The event loop wakes at the earliest of the 1 s tick and the app's own next deadline (`until_deadline`). When 15 s elapse, `pvault-ui` reads back at most `len + 1` bytes with a 2 s timeout into a `Zeroizing` buffer: if it still matches the copied value, it clears the clipboard (`wl-copy --clear` / empty `xclip`) and stops the helper; if another app replaced it, the new content is left alone; if read-back fails, the helper is stopped without overwriting the clipboard. Manual lock, watchdog lock, disconnect and `Drop` purge immediately.

### 8. Edit mode (`FR-UI-005`, `FR-UI-006`, `ACC-EDIT-01`)
- `Ctrl+N` opens a category chooser (`Login`, `Secret`, `Hash`, `Note`, `Item set`) and `Enter` opens an empty `EditForm`. `Ctrl+E` hides any revealed value, fetches one record via `GetRecord` and opens an `EditForm` draft kept apart from the vault until Save.
- Sensitive draft fields remain masked (`••••••••••••`) until `Ctrl+R` toggles visibility for the focused field only; moving focus hides it again (`FR-UI-002`, `FR-UI-003`). Multi-line fields (`Notes`, `SecretValue`, `Content`) accept `\n` on `Enter`; `Tag` and `Algorithm` cycle with `←`/`→`, showing `AlgorithmName` only when `Other` is selected; `Ctrl+A` adds an `ItemSet` entry.
- Save (`Ctrl+S`) validates a non-blank title (and algorithm name for `Other`), omits empty optional fields (`URL`, `Notes`, `Salt`) and empty `ItemSet` entries, draws `"Encrypting..."` and sends one `CreateRecord` or `UpdateRecord`. On `SaveFailed` (or other daemon error), the catalog is refreshed: if a `CreateRecord` landed on disk before the error, the draft adopts the new id so retrying updates instead of duplicating; if a `DeleteRecord` landed, Edit mode closes.
- Two-step destructive confirmation (`FR-UI-006`): `Ctrl+D` on a stored record arms `"Confirm Delete?"` for 5 s (second `Ctrl+D` queues `DeleteRecord` under `"Encrypting..."`), and `Esc` on a modified draft arms `"Discard changes?"` for 5 s (second `Esc` discards); any other key disarms. An open draft displays a header alert during the last 30 s before inactivity auto-lock.

### 9. Verification
- The screen state machine runs headless, driven by keys, ticks and deadlines (with fake daemon, fake clipboard and fake clock). Integration tests also drive real `pvaultd`, clipboard tool shims, `PR_SET_PDEATHSIG` child-kill checks, heap allocation scanning (`memory_tests`), dependency/source checks (`dependency_tests`) and the real executable on a pseudo-terminal (`binary_tests`).
- `PERF-RESP-001` is measured headless: a fake daemon serves 2,000 records, and each filter key, selection, field switch and reveal toggle is timed from the key to a fully drawn and encoded 200 x 60 frame, in the unoptimised test build, against 500 ms.

## Consequences
- **Positive**: Four crates on top of `vault-ipc` and `vault-platform`. No display server, GPU, compositor, async runtime or network code (`SEC-OFFLINE-001`).
- **Positive**: Every byte the UI draws, reads, edits or copies passes through buffers it wipes, which tests check with heap scans.
- **Positive**: The UI process cannot be dumped or traced by same-user processes, clears the screen on shutdown signals, and takes both `pvaultd` and any active clipboard helper down even on `SIGKILL`.
- **Negative**: The layout code is `pvault-ui`'s to maintain, and the UI is keyboard only.
- **Negative**: Clipboard integration depends on `wl-clipboard` (Wayland) or `xclip` (local X11) being installed on `PATH`; `wl-copy`/`xclip` brief process lifetime or external clipboard managers are outside `pvault-ui`'s control.
- **Negative**: Restarting the UI needs a new daemon and a new unlock.
- **Residual risk**: The terminal emulator keeps its own copy of what was drawn and typed, and the kernel's tty buffers hold typed bytes briefly; both are outside the UI's reach. A terminal without an alternate screen keeps drawn frames in its scrollback.
- **Residual risk**: The UI does not pin memory, so a typed passphrase, draft field, copied value or revealed value is wiped but could reach swap while held. Single characters pass through stack buffers during decoding and encoding.
- **Residual risk**: Same-user processes or desktop clipboard history daemons can read a copied secret during the 15 s window before purge (`RR-03`).

## Revision History
### 0.1.0 - 2026-12-07
Initial decision, resolving `OD-SEC-03`: a terminal UI on termion with its own renderer, started with its own pvaultd. Also decides the UI side of `OD-SEC-04`: warn, do not refuse.

### 0.2.0 - 2026-12-07
Added Edit mode (`FR-UI-005`, `FR-UI-006`, `ACC-EDIT-01`) and local-tool clipboard integration with 15 s `CLOCK_BOOTTIME` ownership-checked purge and `PR_SET_PDEATHSIG` helper cleanup (`FR-CLIP-001`, `FR-CLIP-002`, `ACC-CLIP-01`, `ENV-10`).
