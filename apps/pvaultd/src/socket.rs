//! The daemon socket `pvault.sock` in the runtime directory (ADR-0002 rev 0.2.0)
//!
//! An exclusive `flock` on the runtime directory, held for the daemon's lifetime, makes this
//! the only pvaultd serving it. With the lock held, a socket already at the path can only be
//! left by a daemon that died without cleaning up, typically by `SIGKILL`, and is replaced.
//! Anything else at the path is refused and left alone. The socket is created owner-only and
//! set to exactly `0600`, and it is unlinked on every orderly exit, but only while the path
//! still names the inode this daemon bound

use std::fs::{self, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use vault_ipc::SOCKET_FILE_NAME;
use vault_platform::RuntimeDir;

use crate::error::DaemonError;
use crate::sys;

/// Exact permission bits of the socket: owner-only
pub const SOCKET_MODE: u32 = 0o600;

/// The bound, listening socket and the runtime directory lock
#[derive(Debug)]
pub struct Endpoint {
    listener: UnixListener,
    path: PathBuf,
    /// Device and inode of the bound socket, so a later replacement is never unlinked
    identity: (u64, u64),
    unlinked: bool,
    /// Holds the runtime directory `flock` until drop
    _lock: File,
}

impl Endpoint {
    /// Locks `runtime`, clears a stale socket and binds `pvault.sock` with mode `0600`
    ///
    /// Fails with [`DaemonError::AlreadyRunning`] while another daemon holds the lock and
    /// with [`DaemonError::SocketPathOccupied`] when something other than a socket is in the
    /// way; neither touches the path
    pub fn bind(runtime: &RuntimeDir) -> Result<Self, DaemonError> {
        let lock = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(runtime.path())
            .map_err(DaemonError::Socket)?;
        sys::try_lock_exclusive(&lock).map_err(|err| {
            if err.kind() == io::ErrorKind::WouldBlock {
                DaemonError::AlreadyRunning
            } else {
                DaemonError::Socket(err)
            }
        })?;

        let path = runtime.path().join(SOCKET_FILE_NAME);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_socket() => {
                fs::remove_file(&path).map_err(DaemonError::Socket)?;
            }
            Ok(_) => return Err(DaemonError::SocketPathOccupied),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(DaemonError::Socket(err)),
        }

        let listener = UnixListener::bind(&path).map_err(DaemonError::Socket)?;
        let mut endpoint = Self {
            listener,
            path,
            identity: (0, 0),
            unlinked: false,
            _lock: lock,
        };
        // From here on, drop unlinks whatever was bound, even if a check below fails
        let meta = fs::symlink_metadata(&endpoint.path).map_err(DaemonError::Socket)?;
        endpoint.identity = (meta.dev(), meta.ino());
        if !meta.file_type().is_socket() {
            return Err(DaemonError::SocketPathOccupied);
        }
        // The umask may leave group or other bits; the runtime directory is `0700` either way
        fs::set_permissions(&endpoint.path, Permissions::from_mode(SOCKET_MODE))
            .map_err(DaemonError::Socket)?;
        endpoint
            .listener
            .set_nonblocking(true)
            .map_err(DaemonError::Socket)?;
        Ok(endpoint)
    }

    pub fn listener(&self) -> &UnixListener {
        &self.listener
    }

    /// `<runtime dir>/pvault.sock`
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Removes the socket from the filesystem, once, if the path still names it. New
    /// connections then fail, while the descriptors already open keep working
    pub fn unlink(&mut self) {
        if self.unlinked {
            return;
        }
        self.unlinked = true;
        let ours = fs::symlink_metadata(&self.path)
            .is_ok_and(|meta| (meta.dev(), meta.ino()) == self.identity);
        if ours {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.unlink();
    }
}
