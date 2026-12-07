//! The system clipboard, for copying a masked field without unmasking it (`FR-CLIP-001`,
//! `FR-CLIP-002`, ADR-0007 rev 0.2.0)
//!
//! pvault-ui opens no display connection of its own. It drives the display's clipboard tools:
//! wl-copy and wl-paste under Wayland, xclip under a local X display. A remote X display is
//! never used, since reaching it opens a network connection (`SEC-OFFLINE-001`). The tools are
//! looked up once, in the absolute directories on `PATH` only, so a relative entry such as `.`
//! can never pick one.
//!
//! - Copying starts a helper that takes the clipboard and serves the value until another
//!   program takes it over: `wl-copy --foreground` or `xclip -quiet`. The value goes in on the
//!   helper's standard input, never on its command line, where any process could read it. The
//!   helper gets `SIGKILL` as soon as the UI dies, so even a UI killed with `SIGKILL` takes its
//!   copy off the clipboard with it. A copy counts once the clipboard reads back the value.
//! - Checking ownership reads the clipboard back, at most one byte more than the value and with
//!   a time limit, and compares (`FR-CLIP-002`). The bytes read are wiped.
//! - Clearing replaces the clipboard with empty content: `wl-copy --clear`, or an xclip that
//!   serves nothing.
//!
//! [`App`] holds the copied value and decides when to check and clear; this module only moves
//! bytes. Every tool runs on the event loop's thread and is waited for, with a time limit
//!
//! [`App`]: crate::app::App

use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::error::{ClipboardFailure, UiError};
use crate::sys;

/// Longest wait for a clipboard tool to read back, clear or take a value
pub const TOOL_TIMEOUT: Duration = Duration::from_secs(2);

/// Pause between read-backs while a new copy settles
const SETTLE_STEP: Duration = Duration::from_millis(10);

/// Pause between checks whether a tool has exited
const EXIT_STEP: Duration = Duration::from_millis(2);

/// Where copied values go: the display's clipboard in production, a fake in tests
pub trait Clipboard {
    /// Puts `value` on the clipboard and returns once the clipboard holds it
    fn copy(&mut self, value: &str) -> Result<(), UiError>;

    /// Whether the clipboard holds exactly `value`; an error when it cannot be read
    fn holds(&mut self, value: &str) -> Result<bool, UiError>;

    /// Replaces whatever the clipboard holds with empty content
    fn clear(&mut self) -> Result<(), UiError>;

    /// Stops serving the last copy. If it is still on the clipboard the display drops it;
    /// anything copied since is left alone
    fn release(&mut self);
}

/// No clipboard: every copy fails. What an app has until it is given one
#[derive(Debug, Clone, Copy, Default)]
pub struct NoClipboard;

impl Clipboard for NoClipboard {
    fn copy(&mut self, _value: &str) -> Result<(), UiError> {
        Err(UiError::Clipboard(ClipboardFailure::NoDisplay))
    }

    fn holds(&mut self, _value: &str) -> Result<bool, UiError> {
        Err(UiError::Clipboard(ClipboardFailure::NoDisplay))
    }

    fn clear(&mut self) -> Result<(), UiError> {
        Err(UiError::Clipboard(ClipboardFailure::NoDisplay))
    }

    fn release(&mut self) {}
}

/// The clipboard tools of the display pvault-ui runs on
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tools {
    /// `wl-copy` and `wl-paste` from wl-clipboard
    Wayland { copy: PathBuf, paste: PathBuf },

    /// `xclip`, on a local X display
    X11 { xclip: PathBuf },
}

/// The display's clipboard, through its command-line tools
pub struct SystemClipboard {
    tools: Result<Tools, ClipboardFailure>,
    /// The helper serving the last copy
    helper: Option<Child>,
}

impl SystemClipboard {
    /// From `WAYLAND_DISPLAY`, `DISPLAY` and `PATH`
    pub fn from_env() -> Self {
        Self::detect(
            env::var_os("WAYLAND_DISPLAY").as_deref(),
            env::var_os("DISPLAY").as_deref(),
            env::var_os("PATH").as_deref(),
        )
    }

    /// Picks the tools for these environment values: Wayland's when `wayland_display` is set
    /// and both are found, else xclip when `display` names a local X display and it is found
    pub fn detect(
        wayland_display: Option<&OsStr>,
        display: Option<&OsStr>,
        path: Option<&OsStr>,
    ) -> Self {
        let wayland = wayland_display.is_some_and(|name| !name.is_empty());
        let x11 = display.is_some_and(is_local_display);
        let tools = if !wayland && !x11 {
            Err(ClipboardFailure::NoDisplay)
        } else {
            let wayland_tools = wayland
                .then(|| Some((find_tool(path, "wl-copy")?, find_tool(path, "wl-paste")?)))
                .flatten()
                .map(|(copy, paste)| Tools::Wayland { copy, paste });
            wayland_tools
                .or_else(|| {
                    x11.then(|| find_tool(path, "xclip"))
                        .flatten()
                        .map(|xclip| Tools::X11 { xclip })
                })
                .ok_or(ClipboardFailure::NoTool)
        };
        Self {
            tools,
            helper: None,
        }
    }

    /// The tools in use, or why there are none
    pub fn tools(&self) -> Result<&Tools, ClipboardFailure> {
        self.tools.as_ref().map_err(|failure| *failure)
    }

    fn tools_or_fail(&self) -> Result<Tools, UiError> {
        self.tools.clone().map_err(UiError::Clipboard)
    }
}

impl Clipboard for SystemClipboard {
    fn copy(&mut self, value: &str) -> Result<(), UiError> {
        self.release();
        let mut command = match self.tools_or_fail()? {
            Tools::Wayland { copy, .. } => {
                let mut command = Command::new(copy);
                command.args(["--foreground", "--type", "text/plain;charset=utf-8"]);
                command
            }
            Tools::X11 { xclip } => {
                let mut command = Command::new(xclip);
                command.args(["-selection", "clipboard", "-in", "-quiet"]);
                command
            }
        };
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        sys::die_with_parent(&mut command);
        let mut helper = command.spawn().map_err(|_| tool_failed())?;
        // Closing standard input once the value is written tells the helper it has all of it
        let written = helper
            .stdin
            .take()
            .is_some_and(|mut stdin| stdin.write_all(value.as_bytes()).is_ok());
        self.helper = Some(helper);
        if !written {
            self.release();
            return Err(tool_failed());
        }

        // The helper takes the clipboard once it has read the value: wait for the read-back
        let deadline = Instant::now() + TOOL_TIMEOUT;
        loop {
            let exited = self
                .helper
                .as_mut()
                .is_none_or(|helper| !matches!(helper.try_wait(), Ok(None)));
            if exited {
                self.release();
                return Err(UiError::Clipboard(ClipboardFailure::NotTaken));
            }
            if matches!(self.holds(value), Ok(true)) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                self.release();
                return Err(UiError::Clipboard(ClipboardFailure::NotTaken));
            }
            thread::sleep(SETTLE_STEP);
        }
    }

    fn holds(&mut self, value: &str) -> Result<bool, UiError> {
        let mut command = match self.tools_or_fail()? {
            Tools::Wayland { paste, .. } => {
                let mut command = Command::new(paste);
                command.args(["--no-newline", "--type", "text"]);
                command
            }
            Tools::X11 { xclip } => {
                let mut command = Command::new(xclip);
                command.args(["-selection", "clipboard", "-out", "-target", "UTF8_STRING"]);
                command
            }
        };
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        sys::die_with_parent(&mut command);
        let mut reader = command.spawn().map_err(|_| tool_failed())?;
        let deadline = Instant::now() + TOOL_TIMEOUT;
        let read = match reader.stdout.take() {
            Some(mut stdout) => read_back(&mut stdout, value.len(), deadline),
            None => Err(tool_failed()),
        };
        let status = finish(&mut reader, deadline);
        let (buf, len) = read?;
        match status {
            // A tool that finds nothing to paste fails: the clipboard is not ours
            Some(status) if !status.success() => Ok(false),
            Some(_) => Ok(&buf[..len] == value.as_bytes()),
            None => Err(UiError::Clipboard(ClipboardFailure::ToolTimeout)),
        }
    }

    fn clear(&mut self) -> Result<(), UiError> {
        let mut command = match self.tools_or_fail()? {
            Tools::Wayland { copy, .. } => {
                let mut command = Command::new(copy);
                command.arg("--clear").stdin(Stdio::null());
                command
            }
            // xclip with nothing on standard input takes the clipboard with empty content; it
            // forks to serve it and the parent exits
            Tools::X11 { xclip } => {
                let mut command = Command::new(xclip);
                command
                    .args(["-selection", "clipboard", "-in"])
                    .stdin(Stdio::null());
                command
            }
        };
        command.stdout(Stdio::null()).stderr(Stdio::null());
        let mut clearer = command.spawn().map_err(|_| tool_failed())?;
        match finish(&mut clearer, Instant::now() + TOOL_TIMEOUT) {
            Some(status) if status.success() => Ok(()),
            Some(_) => Err(tool_failed()),
            None => Err(UiError::Clipboard(ClipboardFailure::ToolTimeout)),
        }
    }

    fn release(&mut self) {
        if let Some(mut helper) = self.helper.take() {
            let _ = helper.kill();
            let _ = helper.wait();
        }
    }
}

impl Drop for SystemClipboard {
    fn drop(&mut self) {
        self.release();
    }
}

impl fmt::Debug for SystemClipboard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemClipboard")
            .field("tools", &self.tools)
            .field("serving", &self.helper.is_some())
            .finish()
    }
}

fn tool_failed() -> UiError {
    UiError::Clipboard(ClipboardFailure::ToolFailed)
}

/// Whether `DISPLAY` names an X display on this host, reached through a Unix socket: `:N` or
/// `unix:N`. Any host name or address would be reached over the network
fn is_local_display(display: &OsStr) -> bool {
    let bytes = display.as_bytes();
    bytes.starts_with(b":") || bytes.starts_with(b"unix:")
}

/// The first executable `name` in an absolute `PATH` directory
fn find_tool(path: Option<&OsStr>, name: &str) -> Option<PathBuf> {
    env::split_paths(path?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable(candidate))
}

fn is_executable(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// Reads at most `limit + 1` bytes from `stdout` into a wiped buffer until end of stream or
/// `deadline`; returns the buffer and how much was read. One byte past `limit` is enough to
/// tell a longer value apart, so nothing more is read
fn read_back(
    stdout: &mut ChildStdout,
    limit: usize,
    deadline: Instant,
) -> Result<(Zeroizing<Vec<u8>>, usize), UiError> {
    let mut buf = Zeroizing::new(vec![0u8; limit + 1]);
    let mut len = 0;
    while len < buf.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(UiError::Clipboard(ClipboardFailure::ToolTimeout));
        }
        let [ready] =
            sys::poll_readable([Some(stdout.as_fd())], Some(left)).map_err(|_| tool_failed())?;
        if !ready {
            continue;
        }
        match stdout.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(read) => len += read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(tool_failed()),
        }
    }
    Ok((buf, len))
}

/// Waits for `child` to exit until `deadline`, then kills it; `None` when it had to be killed
fn finish(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(EXIT_STEP),
            _ => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}
