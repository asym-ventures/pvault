//! pvaultd: hardens the process, opens the vault directory, binds the socket and serves one UI
//! (ADR-0001, ADR-0002)
//!
//! Exit status: 0 after the UI disconnected or a shutdown signal, 2 after the UI's connection
//! broke, 1 when the daemon could not start or keep running. The vault is locked and wiped
//! before any of them

use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

use pvaultd::config::USAGE;
use pvaultd::{
    harden_process, parse_args, Command, Daemon, DaemonError, DaemonSetup, Exit, Logger, Signals,
    Tuning,
};
use vault_core::Session;
use vault_platform::{BootClock, ExpectedPeer, ProcMemInfo, RuntimeDir};
use vault_storage::VaultStorage;

fn main() -> ExitCode {
    let mut log = Logger::stderr();
    match run(&mut log) {
        Ok(None) | Ok(Some(Exit::Disconnected | Exit::Stopped(_))) => ExitCode::SUCCESS,
        Ok(Some(Exit::ConnectionLost(_))) => ExitCode::from(2),
        Err(err) => {
            log.line(format_args!("{err}"));
            ExitCode::FAILURE
        }
    }
}

/// `None` when only the help was asked for
fn run(log: &mut Logger) -> Result<Option<Exit>, DaemonError> {
    // Before anything is read, so no later secret can reach a dump or a group-readable file
    let hardening = harden_process()?;
    // Before any thread could start, so every thread has the signals blocked
    let signals = Signals::install()?;

    let config = match parse_args(env::args_os().skip(1))? {
        Command::Help => {
            let _ = io::stdout().write_all(USAGE.as_bytes());
            return Ok(None);
        }
        Command::Run(config) => config,
    };
    if !hardening.memory_locked {
        log.line(format_args!(
            "warning: RLIMIT_MEMLOCK is limited, so decrypted records are wiped but not pinned and could reach swap"
        ));
    }

    // ADR-0001: without CLOCK_BOOTTIME the watchdog cannot run, so the vault never opens
    let clock = BootClock::new().map_err(DaemonError::Clock)?;
    let storage = VaultStorage::open(&config.vault_dir).map_err(DaemonError::Storage)?;
    let runtime_dir = match &config.runtime_dir_base {
        Some(base) => RuntimeDir::open_in(base),
        None => RuntimeDir::open_default(),
    }
    .map_err(DaemonError::RuntimeDir)?;
    let peer = match config.peer_pid {
        Some(pid) => ExpectedPeer::current_user().with_pid(pid),
        None => ExpectedPeer::current_user(),
    };

    let mut daemon = Daemon::bind(DaemonSetup {
        session: Session::new(storage, clock, ProcMemInfo, config.kdf),
        vault_dir: config.vault_dir,
        runtime_dir,
        peer,
        shutdown: Box::new(signals),
        tuning: Tuning::default(),
        log: Logger::stderr(),
    })?;
    daemon.run().map(Some)
}
