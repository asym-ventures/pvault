//! pvault-ui: hardens the process, starts its own pvaultd and shows the vault in the terminal
//! (ADR-0001, ADR-0007)
//!
//! Exit status: 0 after the user quit, a shutdown signal or the terminal closing, 1 when the UI
//! could not start or keep running. The daemon connection is closed and the daemon waited for
//! before either

use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

use pvault_ui::app::App;
use pvault_ui::config::USAGE;
use pvault_ui::{
    harden_process, parse_args, terminal, Command, Launcher, Signals, SystemClipboard, UiError,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "pvault-ui: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), UiError> {
    // Before anything is typed, so no later secret can reach a dump or a debugger
    harden_process()?;
    // Before any thread starts, so every thread has the signals blocked
    let mut signals = Signals::install()?;

    let config = match parse_args(env::args_os().skip(1))? {
        Command::Help => {
            let _ = io::stdout().write_all(USAGE.as_bytes());
            return Ok(());
        }
        Command::Run(config) => config,
    };
    // Before a daemon starts, so redirected output never receives a frame
    terminal::require_terminal()?;
    let launcher = Launcher::from_config(&config)?;
    let clipboard = SystemClipboard::from_env();
    let mut app =
        App::new(Box::new(launcher), Some(config.vault_dir)).with_clipboard(Box::new(clipboard));
    terminal::run(&mut app, &mut signals)
}
