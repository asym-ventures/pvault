//! Reading the optional keyfile the UI names by path (`FR-AUTH-001`, `FR-AUTH-004`, Threat
//! Model §3.2)
//!
//! The keyfile's bytes never cross the socket: pvaultd opens the path itself. Only a regular
//! file of exactly 32 bytes is accepted. A symlink at the final component is refused, not
//! followed, and the open never blocks on a FIFO or device. Nothing past byte 33 is ever read,
//! and the bytes go straight into a pinned [`Keyfile`]. Every failure is the same `None`, which
//! the caller reports as the one `AuthenticationFailed` a wrong passphrase also gets
//!
//! Whether the keyfile shares the vault's filesystem (`OD-SEC-04`, Scenario 12) is reported
//! for a warning only; the unlock goes ahead

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use vault_crypto::Keyfile;
use vault_platform::{keyfile_location, KeyfileLocation};
use zeroize::Zeroize;

/// Reads the keyfile at `path`, or `None` if it is missing, unreadable, not a regular file, a
/// symlink, or not exactly [`Keyfile::LEN`] bytes long
pub fn read_keyfile(path: &Path) -> Option<Keyfile> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    let expected = u64::try_from(Keyfile::LEN).ok()?;
    if !meta.file_type().is_file() || meta.len() != expected {
        return None;
    }
    let mut keyfile = Keyfile::zeroed();
    read_exactly(&file, keyfile.as_mut_bytes())?;
    Some(keyfile)
}

/// Whether the keyfile at `path` sits on the same filesystem as the vault directory. `false`
/// when either cannot be inspected: the check only ever adds a warning
pub fn shares_vault_filesystem(vault_dir: &Path, path: &Path) -> bool {
    keyfile_location(vault_dir, path).is_ok_and(|loc| loc == KeyfileLocation::SameFilesystem)
}

/// Fills `buf` and then requires end of file, so a file that grew after `fstat` is refused
fn read_exactly(mut file: &File, buf: &mut [u8]) -> Option<()> {
    file.read_exact(buf).ok()?;
    let mut extra = [0u8; 1];
    let more = file.read(&mut extra);
    extra.zeroize();
    match more {
        Ok(0) => Some(()),
        _ => None,
    }
}
