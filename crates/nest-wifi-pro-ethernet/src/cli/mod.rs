//! Arguments and commands.

mod commands;
mod config;
mod output;
mod print;
mod signal;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;

/// Watches what Nest WiFi Pro units send on Ethernet, and reads their status.
#[derive(Debug, Parser)]
#[command(
    name = "nest-check",
    version,
    after_help = "Nothing is ever changed on a device. `capture` needs the capability CAP_NET_RAW, so use \
                  `just nest-check`. The other commands need no privileges."
)]
pub struct Cli {
    /// The network configuration file. Only read for what is not on the command line.
    #[arg(short, long, global = true, default_value = "data/network.json")]
    config: PathBuf,

    /// Prints one JSON document instead of text, and one per line for `monitor`.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Captures from a network interface, and sums up what was seen.
    #[cfg(target_os = "linux")]
    Capture(CaptureArgs),
    /// Sums up what is in a pcap or pcapng file.
    Read {
        /// The file.
        file: PathBuf,
        #[command(flatten)]
        show: ShowArgs,
    },
    /// Shows and judges the status of units.
    Units {
        #[command(flatten)]
        units: UnitArgs,
        /// Also lists what is good.
        #[arg(long)]
        all: bool,
    },
    /// Reads the status of units repeatedly, and shows what happens in between.
    Monitor(MonitorArgs),
    /// Saves the status of units as it is, for testing the parser. The files are private.
    SaveStatus {
        /// The directory. Created if needed. Existing files are kept.
        #[arg(long, default_value = "data/nest-status")]
        directory: PathBuf,
        #[command(flatten)]
        units: UnitArgs,
    },
}

#[cfg(target_os = "linux")]
#[derive(Debug, Args)]
struct CaptureArgs {
    /// The network interface. `primary.eth-main.interface` of the configuration if left out.
    interface: Option<String>,
    /// How long to capture. Some messages only come every 60 seconds.
    #[arg(long, default_value_t = 65, value_parser = clap::value_parser!(u64).range(1..))]
    seconds: u64,
    /// Also writes the frames to this file, in the pcap format. It must not exist. Captures are private.
    #[arg(long, value_name = "FILE")]
    write: Option<PathBuf>,
    /// Also captures frames for single devices, and what this computer sends. Otherwise, only what others send
    /// to several devices is captured, and their ARP messages.
    #[arg(long)]
    everything: bool,
    /// Has the network adapter pass on all frames, and not only those for several devices and for this
    /// computer.
    #[arg(long)]
    promiscuous: bool,
    #[command(flatten)]
    show: ShowArgs,
}

/// What a report shows.
#[derive(Debug, Args)]
struct ShowArgs {
    /// Lists all senders.
    #[arg(long)]
    senders: bool,
    /// Lists what happened, such as a change of the root bridge.
    #[arg(long)]
    events: bool,
    /// Also lists what is good.
    #[arg(long)]
    all: bool,
    /// The network that the findings are for. By default, the gateway's on the interface
    /// `primary.eth-gateway.interface` of the configuration, and otherwise the home network.
    #[arg(long, value_enum)]
    network: Option<NetworkArg>,
}

/// A network, which decides what is right in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
enum NetworkArg {
    /// The home network, behind the Nest router.
    Home,
    /// The network between the Internet gateway and the Nest router.
    Gateway,
}

#[derive(Debug, Args)]
struct UnitArgs {
    /// The units' addresses. `router.ip` and `router.leaves` of the configuration if left out.
    addresses: Vec<String>,
}

#[derive(Debug, Args)]
struct MonitorArgs {
    #[command(flatten)]
    units: UnitArgs,
    /// Seconds between readings. At least 10, except for units on this computer, which are tests.
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..))]
    every: u64,
    /// Stops after this many readings.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    count: Option<u64>,
    /// Appends each reading to this file, as a line of JSON.
    #[arg(long)]
    log: Option<PathBuf>,
    /// Only shows readings with events.
    #[arg(long)]
    quiet: bool,
}

/// Runs a command, and shows its errors.
pub async fn run(cli: Cli) -> ExitCode {
    output::start();
    let code = run_command(cli).await.unwrap_or_else(|error| {
        output::note!("Error: {}", print::printable(&format!("{error:#}")));
        ExitCode::FAILURE
    });
    output::finish().await;
    code
}

async fn run_command(cli: Cli) -> Result<ExitCode> {
    let (path, json) = (&cli.config, cli.json);
    match cli.command {
        #[cfg(target_os = "linux")]
        Command::Capture(args) => commands::capture(&args, path, json).await,
        Command::Read { file, show } => commands::read(&file, &show, path, json),
        Command::Units { units, all } => commands::units(&units, all, path, json).await,
        Command::Monitor(args) => commands::monitor(&args, path, json).await,
        Command::SaveStatus { directory, units } => {
            commands::save_status(&directory, &units, path, json).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn arguments_are_consistent() {
        Cli::command().debug_assert();
    }
}
