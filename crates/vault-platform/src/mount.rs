//! Whether a keyfile sits on the same filesystem as the vault (`OD-SEC-04`, Threat Model
//! Scenario 12, `RR-02`)
//!
//! Both paths are `stat`ed with symlinks followed, since a keyfile's bytes live where its link
//! points, and their device IDs (`st_dev`) compared. A device ID names a filesystem, not a mount,
//! so two bind mounts of one filesystem count as the same, which is what matters for a stolen
//! drive. The check only reports: whether to warn or refuse is left to the caller while
//! `OD-SEC-04` is open.
//!
//! Known misses, where colocated factors read as separate: two partitions of one physical drive,
//! and btrfs subvolumes, which report distinct device IDs on one filesystem

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::error::PlatformError;

/// Where a keyfile sits relative to the vault
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyfileLocation {
    /// Same filesystem as the vault: whoever takes the vault's medium takes the keyfile too,
    /// collapsing two factors into one
    SameFilesystem,

    /// A different filesystem from the vault
    SeparateFilesystem,
}

/// Compares the filesystems holding `vault` and `keyfile`
///
/// `vault` may be `vault.enc` or, before the first save, its directory. Neither file is opened
/// or read, so a FIFO cannot block the check and no keyfile byte is touched
pub fn keyfile_location(
    vault: impl AsRef<Path>,
    keyfile: impl AsRef<Path>,
) -> Result<KeyfileLocation, PlatformError> {
    let vault = fs::metadata(vault).map_err(PlatformError::Stat)?;
    let keyfile = fs::metadata(keyfile).map_err(PlatformError::Stat)?;
    Ok(if vault.dev() == keyfile.dev() {
        KeyfileLocation::SameFilesystem
    } else {
        KeyfileLocation::SeparateFilesystem
    })
}
