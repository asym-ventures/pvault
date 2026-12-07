//! Command-line options. pvault-ui reads no configuration file and writes none, so nothing about
//! it lands on the host disk (`PORT-CLEAN-001`)

use std::ffi::OsString;
use std::path::PathBuf;

use crate::error::UiError;

pub const USAGE: &str = "\
Usage: pvault-ui --vault-dir DIR [OPTIONS]

Starts a pvaultd for DIR and shows the vault in this terminal. Quitting pvault-ui locks the
vault and stops that pvaultd.

Options:
  --vault-dir DIR          Directory holding vault.enc (required)
  --runtime-dir-base DIR   Private tmpfs directory for the daemon socket, instead of
                           /run/user/<UID>
  --pvaultd PATH           pvaultd executable (default: the one next to pvault-ui)
  -h, --help               Show this help

Keys: Tab next field, Enter unlock or show/hide, arrows select, type to filter,
Ctrl+Y copy (cleared after 15 s), Ctrl+E edit, Ctrl+N new, Ctrl+L lock, Ctrl+Q quit.
In Edit: Ctrl+S save, Esc cancel, Ctrl+R show/hide, Ctrl+D twice delete,
Ctrl+A add an item-set entry.
";

/// What the command line asks for
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Run(Config),
    Help,
}

/// Validated options for one UI run
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub vault_dir: PathBuf,

    /// Base directory for the daemon's runtime directory; `/run/user/<UID>` when `None`
    /// (ADR-0002)
    pub runtime_dir_base: Option<PathBuf>,

    /// The pvaultd executable; the one next to pvault-ui when `None`
    pub pvaultd: Option<PathBuf>,
}

/// Parses the arguments after the program name. Error reasons never echo an argument, which
/// could be a mistyped secret
pub fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Command, UiError> {
    let mut vault_dir = None;
    let mut runtime_dir_base = None;
    let mut pvaultd = None;

    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        let flag = arg.to_str().unwrap_or_default();
        if !flag.starts_with("--") {
            return Err(UiError::Usage("unexpected argument"));
        }
        let slot = match flag {
            "--vault-dir" => &mut vault_dir,
            "--runtime-dir-base" => &mut runtime_dir_base,
            "--pvaultd" => &mut pvaultd,
            _ => return Err(UiError::Usage("unknown option")),
        };
        let value = args
            .next()
            .ok_or(UiError::Usage("an option is missing its value"))?;
        if slot.replace(PathBuf::from(value)).is_some() {
            return Err(UiError::Usage("an option is given twice"));
        }
    }

    Ok(Command::Run(Config {
        vault_dir: vault_dir.ok_or(UiError::Usage("--vault-dir is required"))?,
        runtime_dir_base,
        pvaultd,
    }))
}
