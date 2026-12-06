//! Length-prefixed frames over a blocking byte stream (ADR-0002)
//!
//! ```text
//! frame = body_len:u32 LE  body       1 <= body_len <= MAX_FRAME_LEN
//! ```
//!
//! The declared length is checked before anything is allocated. The body buffer then starts
//! small and grows only as bytes actually arrive, so a forged length cannot make the reader
//! reserve memory the peer never sends. Every buffer that held frame bytes is wiped before it
//! is freed, the ones vacated by growth included (`SEC-MEM-003`).
//!
//! End of stream before a frame's first byte is the peer closing cleanly and reads as
//! `Ok(None)`; end of stream anywhere inside a frame is [`IpcError::Truncated`]. Both mean the
//! UI is gone, and `pvaultd` locks and zeroizes on either (ADR-0002 kill-switch,
//! `FR-LOCK-004`).
//!
//! I/O is blocking `std`, with no async runtime. A caller that must wake up periodically, like
//! `pvaultd` ticking its inactivity watchdog, sets a read timeout on the socket
//! (`SO_RCVTIMEO`). A timeout before a frame's first byte is [`IpcError::IdleTimeout`] and
//! leaves the stream in step; a timeout after it is [`IpcError::Stalled`] and fatal, so a peer
//! that sends half a frame cannot hold the daemon past the watchdog (`INV-05`). Every other
//! error, writes included, must close the connection

use std::io::{self, Read, Write};

use zeroize::Zeroizing;

use crate::codec::{self, Message, SliceWriter};
use crate::error::IpcError;

/// Largest frame body: the ADR-0004 64 MiB ciphertext bound, so anything the vault can hold,
/// a full catalog or a single record included, fits in one frame
pub const MAX_FRAME_LEN: usize = 64 * 1024 * 1024;

/// Name of the daemon socket inside the runtime directory: `/run/user/<UID>/pvault/pvault.sock`
/// (ADR-0002)
pub const SOCKET_FILE_NAME: &str = "pvault.sock";

const LEN_PREFIX: usize = 4;

/// Body bytes allocated before any arrive; doubled as they do, up to the declared length
const INITIAL_BODY_CAPACITY: usize = 64 * 1024;

const _: () = assert!(MAX_FRAME_LEN <= u32::MAX as usize);

/// Reads one frame and decodes it as `M`
///
/// Returns `Ok(None)` on end of stream before the frame's first byte. The frame buffer is
/// wiped once decoded, whether decoding succeeded or not
pub fn read_message<M: Message>(reader: &mut impl Read) -> Result<Option<M>, IpcError> {
    match read_body(reader)? {
        Some(body) => codec::decode_body(&body).map(Some),
        None => Ok(None),
    }
}

/// Encodes `message` into one frame and writes it with a single `write_all`
///
/// A message over [`MAX_FRAME_LEN`] or breaking an encoding invariant is refused before
/// anything is allocated or written. The frame buffer is sized exactly, never reallocated,
/// and wiped once written
pub fn write_message<M: Message>(writer: &mut impl Write, message: &M) -> Result<(), IpcError> {
    message.validate()?;
    let body_len = codec::body_len(message);
    if body_len > MAX_FRAME_LEN {
        return Err(IpcError::FrameTooLarge);
    }
    let prefix = u32::try_from(body_len).map_err(|_| IpcError::FrameTooLarge)?;

    let mut frame = Zeroizing::new(vec![0u8; LEN_PREFIX + body_len]);
    frame[..LEN_PREFIX].copy_from_slice(&prefix.to_le_bytes());
    let mut body = SliceWriter::new(&mut frame[LEN_PREFIX..]);
    codec::write_body(&mut body, message);
    debug_assert_eq!(body.position(), body_len);

    writer.write_all(&frame).map_err(IpcError::Io)?;
    writer.flush().map_err(IpcError::Io)
}

/// Reads one frame body, or `None` on end of stream before the frame's first byte
fn read_body(reader: &mut impl Read) -> Result<Option<Zeroizing<Vec<u8>>>, IpcError> {
    let mut prefix = [0u8; LEN_PREFIX];
    match fill(reader, &mut prefix, false)? {
        0 => return Ok(None),
        LEN_PREFIX => {}
        _ => return Err(IpcError::Truncated),
    }
    let len = usize::try_from(u32::from_le_bytes(prefix)).map_err(|_| IpcError::FrameTooLarge)?;
    if len == 0 {
        return Err(IpcError::EmptyFrame);
    }
    if len > MAX_FRAME_LEN {
        return Err(IpcError::FrameTooLarge);
    }

    let mut body = Zeroizing::new(vec![0u8; len.min(INITIAL_BODY_CAPACITY)]);
    let mut filled = 0;
    loop {
        let read = fill(reader, &mut body[filled..], true)?;
        filled += read;
        if filled < body.len() {
            return Err(IpcError::Truncated);
        }
        if filled == len {
            return Ok(Some(body));
        }
        let mut bigger = Zeroizing::new(vec![0u8; len.min(body.len().saturating_mul(2))]);
        bigger[..filled].copy_from_slice(&body[..filled]);
        // The vacated buffer is wiped as it drops
        body = bigger;
    }
}

/// Reads until `buf` is full or the stream ends, and returns how many bytes were read
///
/// `in_frame` says whether earlier bytes of this frame were already consumed, which decides
/// whether a read timeout is a harmless [`IpcError::IdleTimeout`] or a fatal
/// [`IpcError::Stalled`]. Interrupted reads are retried
fn fill(reader: &mut impl Read, buf: &mut [u8], in_frame: bool) -> Result<usize, IpcError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            // `SO_RCVTIMEO` expiry reads as `EAGAIN`, which std maps to `WouldBlock`
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(if in_frame || filled > 0 {
                    IpcError::Stalled
                } else {
                    IpcError::IdleTimeout
                });
            }
            Err(err) => return Err(IpcError::Io(err)),
        }
    }
    Ok(filled)
}
