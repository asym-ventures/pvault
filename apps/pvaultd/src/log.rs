//! Lifecycle log lines on stderr (`SEC-AUDIT-001`, `ACC-LOG-01`, `PORT-CLEAN-001`)
//!
//! Only lifecycle events are logged: listening, peers accepted, rejected or refused, the vault
//! created or unlocked, refusals, locks with their reason, save failures and exit. Requests,
//! record ids, paths and secrets never are. Every line is built from fixed text, numbers and the
//! secret-free `Display` of pvault error types. There is no log file, and nothing goes to the
//! system logger

use std::fmt;
use std::io::{self, Write};

/// Writes one `pvaultd: ...` line per event; write failures are ignored
pub struct Logger(Box<dyn Write + Send>);

impl Logger {
    pub fn stderr() -> Self {
        Self(Box::new(io::stderr()))
    }

    /// Logs into `writer` instead, for embedding and tests
    pub fn to(writer: impl Write + Send + 'static) -> Self {
        Self(Box::new(writer))
    }

    pub fn line(&mut self, args: fmt::Arguments<'_>) {
        let _ = writeln!(self.0, "pvaultd: {args}");
        let _ = self.0.flush();
    }
}

impl fmt::Debug for Logger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Logger")
    }
}
