use std::error::Error;
use std::fmt;
use std::io;

/// Errors produced while framing, encoding or decoding messages
///
/// No variant carries message contents, passphrases or paths: a wrapped `io::Error` holds an
/// OS error code only, so `Debug` and `Display` output is safe to log (`SEC-AUDIT-001`).
///
/// Every variant met while reading, except [`IpcError::IdleTimeout`], leaves the stream out of
/// step with the peer or shows the peer is broken or hostile. The caller must close the
/// connection; in `pvaultd` that is the same lock-and-zeroize path as end of stream
/// (ADR-0002 kill-switch, `FR-LOCK-004`)
#[derive(Debug)]
pub enum IpcError {
    /// A frame declares a zero-length body: every message has at least a version and a tag
    EmptyFrame,

    /// A frame declares, or a message would need, a body over [`MAX_FRAME_LEN`]. Nothing was
    /// allocated for it, and nothing was written
    ///
    /// [`MAX_FRAME_LEN`]: crate::frame::MAX_FRAME_LEN
    FrameTooLarge,

    /// The stream ended inside a frame's length prefix or body: the peer closed or died
    /// mid-send
    Truncated,

    /// The read timeout passed before any byte of a new frame arrived. Nothing was consumed,
    /// so the stream is still in step and the caller may read again
    IdleTimeout,

    /// The read timeout passed after part of a frame arrived. The partial frame is lost
    Stalled,

    /// The body's protocol version is not [`PROTOCOL_VERSION`]
    ///
    /// [`PROTOCOL_VERSION`]: crate::PROTOCOL_VERSION
    UnsupportedVersion,

    /// The body is not the canonical encoding of a known message: unknown tag or ID, presence
    /// or boolean byte other than 0 or 1, invalid UTF-8 or keyfile path, ids or keys that do
    /// not ascend strictly, a length or count past the end of the body, or trailing bytes
    Malformed,

    /// A message to send breaks an invariant its types cannot express: catalog ids must
    /// ascend strictly. Nothing was written
    InvalidMessage,

    /// A keyfile path is empty, relative, contains a NUL byte or is longer than
    /// [`MAX_KEYFILE_PATH_LEN`]
    ///
    /// [`MAX_KEYFILE_PATH_LEN`]: crate::message::MAX_KEYFILE_PATH_LEN
    InvalidKeyfilePath,

    /// Reading from or writing to the stream failed. A failed write may have sent part of a
    /// frame
    Io(io::Error),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpcError::EmptyFrame => write!(f, "Ipc-error: Empty frame"),
            IpcError::FrameTooLarge => write!(f, "Ipc-error: Frame exceeds maximum length"),
            IpcError::Truncated => write!(f, "Ipc-error: Connection closed inside a frame"),
            IpcError::IdleTimeout => {
                write!(f, "Ipc-error: No message arrived before the read timeout")
            }
            IpcError::Stalled => write!(f, "Ipc-error: Read timed out inside a frame"),
            IpcError::UnsupportedVersion => {
                write!(f, "Ipc-error: Unsupported protocol version")
            }
            IpcError::Malformed => write!(f, "Ipc-error: Malformed message"),
            IpcError::InvalidMessage => {
                write!(f, "Ipc-error: Message breaks an encoding invariant")
            }
            IpcError::InvalidKeyfilePath => write!(
                f,
                "Ipc-error: Keyfile path must be absolute, free of NUL bytes and within the path length limit"
            ),
            IpcError::Io(err) => write!(f, "Ipc-error: Socket I/O failed: {err}"),
        }
    }
}

impl Error for IpcError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            IpcError::Io(err) => Some(err),
            _ => None,
        }
    }
}
