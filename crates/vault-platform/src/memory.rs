//! `/proc/meminfo` `MemAvailable` parser and the pre-flight RAM guard (`REL-SAFE-001`,
//! Threat Model Scenario 3)
//!
//! The text is read through [`MemInfoSource`], so tests can simulate any host, including a
//! hostile or broken one. Reads and lines are bounded, parsing never panics, and anything other
//! than exactly one well-formed `MemAvailable` line fails closed

use std::fs::File;
use std::io::{self, Read};

use crate::error::PlatformError;

/// Free memory demanded on top of the caller's requirement, so derivation leaves the host room
/// to keep running without swap thrashing or the OOM killer: 768 MiB
pub const HEADROOM_BYTES: u64 = 768 * 1024 * 1024;

/// Most meminfo bytes read; the real file is about 1.5 KiB. Longer input fails closed
pub const MAX_MEMINFO_LEN: usize = 16 * 1024;

/// Longest meminfo line accepted; real lines are under 32 bytes. A longer line anywhere fails
/// closed
pub const MAX_MEMINFO_LINE_LEN: usize = 128;

const MEMINFO_PATH: &str = "/proc/meminfo";

const KEY: &[u8] = b"MemAvailable:";

/// The kernel prints the value in KiB, labelled `kB`
const UNIT: &[u8] = b" kB";

/// Digits in `u64::MAX`
const MAX_DIGITS: usize = 20;

/// Where meminfo text comes from: the real `/proc/meminfo`, or a stand-in under test
pub trait MemInfoSource {
    type Reader: Read;

    /// Opens the meminfo text; at most [`MAX_MEMINFO_LEN`] + 1 bytes are ever read from it
    fn open(&self) -> io::Result<Self::Reader>;
}

/// The host's `/proc/meminfo`
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcMemInfo;

impl MemInfoSource for ProcMemInfo {
    type Reader = File;

    fn open(&self) -> io::Result<File> {
        File::open(MEMINFO_PATH)
    }
}

/// Pre-flight check run before memory-hard key derivation (`REL-SAFE-001`, `ACC-RAM-01`)
///
/// Passes only when `MemAvailable >= required_bytes + HEADROOM_BYTES`. `required_bytes` is what
/// unlocking will allocate: the caller sums the KDF memory cost and the ADR-0005 decode budget,
/// which this crate cannot see (ADR-0003). A sum that overflows can never be met.
///
/// Fails with [`PlatformError::InsufficientMemory`] when memory is short, and with
/// [`PlatformError::MemoryUnverifiable`] when it cannot be measured, for example on kernels
/// before 3.14 that lack `MemAvailable`. Either way derivation must not start, and the error's
/// `Display` text can be shown to the user as is
pub fn check_available_ram<S: MemInfoSource>(
    source: &S,
    required_bytes: u64,
) -> Result<(), PlatformError> {
    let available = mem_available(source)?;
    let needed = required_bytes
        .checked_add(HEADROOM_BYTES)
        .ok_or(PlatformError::InsufficientMemory)?;
    if available >= needed {
        Ok(())
    } else {
        Err(PlatformError::InsufficientMemory)
    }
}

/// `MemAvailable` in bytes, read from `source`
///
/// Every read, size or format failure is [`PlatformError::MemoryUnverifiable`]
pub fn mem_available<S: MemInfoSource>(source: &S) -> Result<u64, PlatformError> {
    let reader = source
        .open()
        .map_err(|_| PlatformError::MemoryUnverifiable)?;
    let mut text = Vec::new();
    // `take` bounds the read even when the source never ends
    reader
        .take(MAX_MEMINFO_LEN as u64 + 1)
        .read_to_end(&mut text)
        .map_err(|_| PlatformError::MemoryUnverifiable)?;
    parse_mem_available(&text).ok_or(PlatformError::MemoryUnverifiable)
}

/// Parses `MemAvailable` from meminfo text, in bytes
///
/// Returns `None` unless the text is at most [`MAX_MEMINFO_LEN`] bytes, every line is at most
/// [`MAX_MEMINFO_LINE_LEN`] bytes, and exactly one line reads `MemAvailable:`, one or more
/// spaces, 1 to 20 ASCII digits and ` kB`, with a value whose byte count fits in `u64`. A
/// duplicate line is refused rather than resolved, so appended text cannot override the real
/// value. Other lines are ignored, and need not be UTF-8
pub fn parse_mem_available(text: &[u8]) -> Option<u64> {
    if text.len() > MAX_MEMINFO_LEN {
        return None;
    }
    let mut found = None;
    for line in text.split(|byte| *byte == b'\n') {
        if line.len() > MAX_MEMINFO_LINE_LEN {
            return None;
        }
        let Some(field) = line.strip_prefix(KEY) else {
            continue;
        };
        if found.is_some() {
            return None;
        }
        found = Some(parse_kib(field)?);
    }
    found
}

/// Parses `<spaces><digits> kB` into bytes
fn parse_kib(field: &[u8]) -> Option<u64> {
    let spaces = field.iter().take_while(|byte| **byte == b' ').count();
    if spaces == 0 {
        return None;
    }
    let rest = &field[spaces..];
    let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
    if digits == 0 || digits > MAX_DIGITS || &rest[digits..] != UNIT {
        return None;
    }
    let kib = rest[..digits].iter().try_fold(0u64, |acc, digit| {
        acc.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
    })?;
    kib.checked_mul(1024)
}
