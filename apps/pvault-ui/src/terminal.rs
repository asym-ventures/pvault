//! The event loop on the terminal (ADR-0007)
//!
//! One thread polls three descriptors: the terminal's input, the signal descriptor and the
//! daemon socket. Keys go to the app, a tick goes out once a second, and the frame is redrawn
//! after every event. The wait also ends at the app's own next deadline, so the clipboard is
//! purged at 15 s and an armed delete disarms at 5 s, not at the next tick. An unlock is sent
//! only after "Decrypting..." is drawn and a commit only after "Encrypting...", and keys typed
//! meanwhile are discarded, as the PRD's Authenticating and Committing states disable input.
//!
//! The terminal is used through standard input and output, which must both be terminals.
//! Input is read straight from the descriptor, not through std's buffered `Stdin`, so typed
//! text only ever lands in a stack buffer that is wiped after decoding. Frames are written
//! with one unbuffered `write_all`, not through std's `Stdout` buffer. pvault-ui draws on the
//! alternate screen in raw mode; on exit, by key, signal or panic, the screen is cleared before
//! the main screen and the terminal's mode come back

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use termion::raw::{IntoRawMode, RawTerminal};
use zeroize::{Zeroize, Zeroizing};

use crate::app::{App, Flow, TICK};
use crate::error::UiError;
use crate::harden::{Signal, Signals};
use crate::input::decode_keys;
use crate::render::{render, Frame};
use crate::sys;

/// Alternate screen, hidden cursor, blank screen
const ENTER: &[u8] = b"\x1b[?1049h\x1b[?25l\x1b[0m\x1b[2J";

/// Blank screen, visible cursor, main screen
const LEAVE: &[u8] = b"\x1b[0m\x1b[2J\x1b[H\x1b[?25h\x1b[?1049l";

/// Terminal size assumed when the terminal cannot report one
const FALLBACK_SIZE: (u16, u16) = (80, 24);

/// Bytes read from the terminal at once
const READ_CHUNK: usize = 256;

/// Fails unless standard input and output are both terminals, so no frame is ever written to a
/// file or pipe (`INV-01`, `PORT-CLEAN-001`)
pub fn require_terminal() -> Result<(), UiError> {
    if termion::is_tty(&io::stdin()) && termion::is_tty(&io::stdout()) {
        Ok(())
    } else {
        Err(UiError::NotATerminal)
    }
}

/// Raw mode and the alternate screen on standard output, undone on drop
struct Tty {
    output: RawTerminal<File>,
}

impl Tty {
    fn open() -> Result<Self, UiError> {
        let fd = io::stdout()
            .as_fd()
            .try_clone_to_owned()
            .map_err(UiError::Terminal)?;
        let mut output = File::from(fd).into_raw_mode().map_err(UiError::Terminal)?;
        output.write_all(ENTER).map_err(UiError::Terminal)?;
        Ok(Self { output })
    }

    fn size(&self) -> (u16, u16) {
        termion::terminal_size_fd(&*self.output)
            .ok()
            .filter(|(width, height)| *width > 0 && *height > 0)
            .unwrap_or(FALLBACK_SIZE)
    }

    fn draw(
        &mut self,
        app: &App,
        frame: &mut Frame,
        out: &mut Zeroizing<Vec<u8>>,
    ) -> Result<(), UiError> {
        render(app, frame);
        frame.encode(out);
        self.output.write_all(out).map_err(UiError::Terminal)
    }
}

impl Drop for Tty {
    /// Clears the alternate screen before leaving it, so nothing drawn stays in the terminal;
    /// raw mode is undone as `output` drops
    fn drop(&mut self) {
        let _ = self.output.write_all(LEAVE);
    }
}

/// Runs `app` on the terminal until the user quits, a shutdown signal arrives or the terminal
/// goes away. The app's daemon is started here, after the first frame is drawn
pub fn run(app: &mut App, signals: &mut Signals) -> Result<(), UiError> {
    require_terminal()?;
    let mut input = File::from(
        io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(UiError::Terminal)?,
    );
    let mut tty = Tty::open()?;
    let (width, height) = tty.size();
    let mut frame = Frame::new(width, height);
    let mut out = Zeroizing::new(Vec::new());

    tty.draw(app, &mut frame, &mut out)?;
    app.start();
    let mut next_tick = Instant::now() + TICK;
    loop {
        tty.draw(app, &mut frame, &mut out)?;
        if app.is_pending() {
            let flow = app.complete(Some(signals.as_fd()));
            sys::discard_input(input.as_fd()).map_err(UiError::Terminal)?;
            next_tick = Instant::now() + TICK;
            if flow == Flow::Quit {
                return Ok(());
            }
            continue;
        }

        let mut timeout = next_tick.saturating_duration_since(Instant::now());
        if let Some(deadline) = app.until_deadline() {
            timeout = timeout.min(deadline);
        }
        let daemon = app.connection().map(AsFd::as_fd);
        let [typed, signalled, daemon_ready] = sys::poll_readable(
            [Some(input.as_fd()), Some(signals.as_fd()), daemon],
            Some(timeout),
        )
        .map_err(UiError::Poll)?;

        if signalled {
            while let Some(signal) = signals.pending() {
                match signal {
                    Signal::Resize => {
                        let (width, height) = tty.size();
                        frame.resize(width, height);
                    }
                    Signal::Shutdown(_) => return Ok(()),
                }
            }
        }
        if typed && read_keys(&mut input, app)? == Flow::Quit {
            return Ok(());
        }
        // Readable between requests means the daemon closed the socket. Checked again, since
        // a key may already have noticed and started a new daemon
        if daemon_ready && hung_up(app)? {
            app.hang_up();
        }
        app.expire();
        if Instant::now() >= next_tick {
            app.tick();
            next_tick = Instant::now() + TICK;
        }
    }
}

/// Reads what the terminal has and feeds each key to the app; the read buffer is wiped
/// afterwards. End of input means the terminal is gone, which quits
fn read_keys(input: &mut File, app: &mut App) -> Result<Flow, UiError> {
    let mut buf = [0u8; READ_CHUNK];
    let read = match input.read(&mut buf) {
        Ok(0) => return Ok(Flow::Quit),
        Ok(read) => read,
        Err(err) if err.kind() == io::ErrorKind::Interrupted => 0,
        Err(err) => return Err(UiError::Terminal(err)),
    };
    let mut flow = Flow::Continue;
    decode_keys(&buf[..read], |key| {
        if flow == Flow::Continue {
            flow = app.key(key);
        }
    });
    buf.zeroize();
    Ok(flow)
}

fn hung_up(app: &App) -> Result<bool, UiError> {
    let Some(conn) = app.connection() else {
        return Ok(false);
    };
    let [ready] =
        sys::poll_readable([Some(conn.as_fd())], Some(Duration::ZERO)).map_err(UiError::Poll)?;
    Ok(ready)
}
