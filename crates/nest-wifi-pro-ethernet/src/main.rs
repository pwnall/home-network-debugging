//! Command-line interface of the Nest WiFi Pro library.

mod cli;

use std::io::Write;
use std::process::ExitCode;

use clap::Parser;
use tokio::runtime::Builder;

fn main() -> ExitCode {
    let cli = cli::Cli::parse();
    let runtime = match Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            // The terminal may be gone.
            let _ = writeln!(std::io::stderr(), "Error: cannot start: {error}");
            return ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(cli::run(cli));
    // Looking up a name cannot be stopped, and takes long if the router is down.
    runtime.shutdown_background();
    code
}
