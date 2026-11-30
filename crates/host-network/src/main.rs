//! Command-line interface of the library for this computer's network connections.

mod cli;

use std::io::Write;
use std::process::ExitCode;

use clap::Parser;
use cli::OutputError;

#[tokio::main]
async fn main() -> ExitCode {
    match cli::run(cli::Cli::parse()).await {
        Ok(code) => code,
        // Such as `head`, which had enough.
        Err(error) if matches!(error.downcast_ref(), Some(OutputError::NoReader)) => {
            ExitCode::SUCCESS
        }
        Err(error) => {
            // The terminal may be gone.
            let _ = writeln!(std::io::stderr(), "Error: {}", cli::chain(&error));
            ExitCode::FAILURE
        }
    }
}
