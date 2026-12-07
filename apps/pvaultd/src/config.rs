//! Command-line options. pvaultd reads no configuration file and writes none, so nothing about
//! it lands on the host disk (`PORT-CLEAN-001`)

use std::ffi::OsString;
use std::path::PathBuf;

use vault_crypto::KdfParams;

use crate::error::DaemonError;

/// Argon2id memory cost for new vaults: 256 MiB
pub const DEFAULT_KDF_MEMORY_KIB: u32 = 256 * 1024;

/// Argon2id passes for new vaults; with 256 MiB about 1-2 s on the baseline host
/// (`PERF-KDF-001`)
pub const DEFAULT_KDF_TIME_COST: u32 = 3;

/// Argon2id lanes for new vaults. vault-crypto runs lanes on one thread, so more only cost time
pub const DEFAULT_KDF_PARALLELISM: u32 = 1;

pub const USAGE: &str = "\
Usage: pvaultd --vault-dir DIR [OPTIONS]

Serves one pvault-ui over /run/user/<UID>/pvault/pvault.sock, then locks and exits.

Options:
  --vault-dir DIR          Directory holding vault.enc (required)
  --runtime-dir-base DIR   Private tmpfs directory to create pvault/ in, instead of
                           /run/user/<UID>
  --peer-pid PID           Serve only the UI process with this PID
  --kdf-memory-kib KIB     Argon2id memory cost for a new vault (default 262144)
  --kdf-time-cost N        Argon2id passes for a new vault (default 3)
  --kdf-parallelism N      Argon2id lanes for a new vault (default 1)
  -h, --help               Show this help
";

/// What the command line asks for
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Run(Config),
    Help,
}

/// Validated options for one daemon run
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub vault_dir: PathBuf,

    /// Base directory for the runtime directory; `/run/user/<UID>` when `None` (ADR-0002)
    pub runtime_dir_base: Option<PathBuf>,

    /// The only UI process to serve, when the launcher knows it
    pub peer_pid: Option<u32>,

    /// Argon2id costs for a vault created by this run; an existing vault keeps its own
    pub kdf: KdfParams,
}

/// Parses the arguments after the program name. Error reasons never echo an argument, which
/// could be a mistyped secret
pub fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Command, DaemonError> {
    let mut vault_dir = None;
    let mut runtime_dir_base = None;
    let mut peer_pid = None;
    let mut memory_kib = None;
    let mut time_cost = None;
    let mut parallelism = None;

    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        let flag = arg.to_str().unwrap_or_default();
        if !flag.starts_with("--") {
            return Err(DaemonError::Usage("unexpected argument"));
        }
        match flag {
            "--vault-dir" => set(&mut vault_dir, PathBuf::from(value(&mut args)?))?,
            "--runtime-dir-base" => {
                set(&mut runtime_dir_base, PathBuf::from(value(&mut args)?))?;
            }
            "--peer-pid" => set(
                &mut peer_pid,
                number(value(&mut args)?).filter(|pid| *pid > 0),
            )?,
            "--kdf-memory-kib" => set(&mut memory_kib, number(value(&mut args)?))?,
            "--kdf-time-cost" => set(&mut time_cost, number(value(&mut args)?))?,
            "--kdf-parallelism" => set(&mut parallelism, number(value(&mut args)?))?,
            _ => return Err(DaemonError::Usage("unknown option")),
        }
    }

    let vault_dir = vault_dir.ok_or(DaemonError::Usage("--vault-dir is required"))?;
    let peer_pid = match peer_pid {
        None => None,
        Some(Some(pid)) => Some(pid),
        Some(None) => return Err(DaemonError::Usage("--peer-pid must be a positive number")),
    };
    let kdf = KdfParams::new(
        kdf_value(memory_kib, DEFAULT_KDF_MEMORY_KIB)?,
        kdf_value(time_cost, DEFAULT_KDF_TIME_COST)?,
        kdf_value(parallelism, DEFAULT_KDF_PARALLELISM)?,
    )
    .map_err(|_| DaemonError::Usage("KDF costs are outside the ADR-0004 bounds"))?;
    Ok(Command::Run(Config {
        vault_dir,
        runtime_dir_base,
        peer_pid,
        kdf,
    }))
}

fn set<T>(slot: &mut Option<T>, value: T) -> Result<(), DaemonError> {
    if slot.replace(value).is_some() {
        return Err(DaemonError::Usage("an option is given twice"));
    }
    Ok(())
}

/// The value after an option
fn value(args: &mut impl Iterator<Item = OsString>) -> Result<OsString, DaemonError> {
    args.next()
        .ok_or(DaemonError::Usage("an option is missing its value"))
}

/// A decimal `u32`, or `None` when the value is not one
fn number(value: OsString) -> Option<u32> {
    value.to_str().and_then(|text| text.parse().ok())
}

fn kdf_value(value: Option<Option<u32>>, default: u32) -> Result<u32, DaemonError> {
    match value {
        None => Ok(default),
        Some(Some(value)) => Ok(value),
        Some(None) => Err(DaemonError::Usage("KDF costs must be numbers")),
    }
}
