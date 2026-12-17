//! `netpulse tui`: hands control to the terminal user interface.

use std::io::IsTerminal;

use netpulse_core::Result;
use netpulse_core::error::CoreError;

use crate::commands::Context;

/// Runs the terminal interface and returns its exit code.
pub fn run(context: &Context) -> Result<u8> {
    if !std::io::stdout().is_terminal() {
        return Err(CoreError::Unavailable(
            "the terminal interface needs an interactive terminal; use `netpulse status` or `netpulse report` for scripts"
                .to_string(),
        ));
    }
    crate::tui::run(context)
}
