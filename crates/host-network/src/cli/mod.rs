//! The command line.

mod changes;
mod commands;
mod print;

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};
use host_network::{Error, Layout};

/// Monitors and configures this Linux computer's Ethernet and WiFi connections
///
/// Reading needs no privileges. Changes go through NetworkManager, which lets users who are logged in at the
/// computer make them. They are watched, and undone if they cut the connection.
#[derive(Debug, Parser)]
#[command(version)]
pub struct Cli {
    /// The network configuration file
    #[arg(short, long, global = true, default_value = "data/network.json")]
    config: PathBuf,
    /// Prints one JSON document instead of text, and one per line for `ping`, `counters --every` and `watch`
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Shows all adapters, and where traffic goes
    Status,
    /// Judges how this computer is connected. Exits with 2 if there is a problem
    Health {
        /// Also lists what is good
        #[arg(long)]
        all: bool,
    },
    /// Shows everything about an adapter
    Show {
        /// The adapter, or its role in the configuration file
        adapter: String,
    },
    /// Shows an adapter's counters
    Counters {
        /// The adapter, or its role in the configuration file
        adapter: String,
        /// Repeats this every so many seconds, with the differences
        #[arg(long, value_name = "SECONDS")]
        every: Option<u64>,
    },
    /// Lists the routes
    Routes {
        /// Also lists the tables that the kernel fills by itself, and the rules
        #[arg(long)]
        all: bool,
    },
    /// Shows how an address is reached
    Path {
        /// The address
        address: IpAddr,
        /// The adapter that a program chooses
        #[arg(short, long)]
        interface: Option<String>,
        /// The source address that a program chooses
        #[arg(long)]
        from: Option<IpAddr>,
    },
    /// Lists other devices that this computer knows
    Neighbors,
    /// Shows DNS servers
    Dns,
    /// Looks up a name
    Lookup {
        /// The name
        name: String,
        /// The adapter to use
        #[arg(short, long)]
        interface: Option<String>,
        /// Asks the devices on the local network, through Avahi. Names that end in .local always do that
        #[arg(long)]
        mdns: bool,
        /// Does not use earlier answers
        #[arg(long, conflicts_with = "mdns")]
        fresh: bool,
    },
    /// Lists services that devices on the local networks announce
    Services {
        /// How long to listen
        #[arg(long, value_name = "SECONDS", default_value_t = 10)]
        seconds: u64,
    },
    /// Measures loss and delay
    Ping(PingArgs),
    /// Finds the routers on the way to an address
    Trace {
        /// The address
        address: IpAddr,
        /// The adapter to use
        #[arg(short, long)]
        interface: Option<String>,
    },
    /// Shows when parts of the connection go down and come back, and what changes on this computer
    Watch {
        /// How long to watch. Otherwise until it is stopped
        #[arg(long, value_name = "SECONDS")]
        seconds: Option<u64>,
        /// Does not show changes of adapters, addresses and routes
        #[arg(long)]
        no_events: bool,
    },
    /// Shows and changes WiFi
    #[command(subcommand)]
    Wifi(WifiCommand),
    /// Shows, stores and restores profiles
    #[command(subcommand)]
    Profiles(ProfilesCommand),
    /// Sets up adapters as the configuration file says: one static address each, and nothing else
    Apply {
        /// The roles to set up. All of them by default
        roles: Vec<String>,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Changes settings of a profile
    Set {
        /// The profile, by name or UUID, or the adapter or role that uses it
        profile: String,
        /// The settings. An empty value removes one. `properties` lists them
        #[arg(required = true, value_name = "NAME=VALUE")]
        settings: Vec<String>,
        /// Only changes the adapter, until its profile is used again
        #[arg(long)]
        temporary: bool,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Lists the settings that `set` knows
    Properties,
    /// Uses a profile
    Use {
        /// The profile, by name or UUID
        profile: String,
        /// The adapter. Otherwise the one that the profile is for
        #[arg(short, long)]
        interface: Option<String>,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Takes an adapter down, until a profile is used on it again
    Disconnect {
        /// The adapter, or its role in the configuration file
        adapter: String,
        #[command(flatten)]
        change: ChangeArgs,
    },
}

#[derive(Debug, Subcommand)]
enum WifiCommand {
    /// Shows the connection
    Status,
    /// Lists access points
    List {
        /// Looks for them first. Interrupts WiFi for moments
        #[arg(long)]
        scan: bool,
        /// Only lists a network, by name or role in the configuration file
        #[arg(long)]
        network: Option<String>,
    },
    /// Uses a network of the configuration file
    Use {
        /// The network, by name or role, such as `wifi` or `backup-wifi`
        network: String,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Turns WiFi on
    On,
    /// Turns WiFi off. This is not undone by itself
    Off {
        /// Really does it
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ProfilesCommand {
    /// Lists the profiles
    List,
    /// Shows a profile's settings
    Show {
        /// The profile, by name or UUID, or the adapter or role that uses it
        profile: String,
    },
    /// Stores all profiles in a file. Without passwords
    Save {
        /// The file
        file: PathBuf,
    },
    /// Compares the profiles with a file, or two files
    Diff {
        /// The older file
        before: PathBuf,
        /// The newer file. Otherwise the present profiles
        after: Option<PathBuf>,
    },
    /// Goes back to the profiles in a file
    Restore {
        /// The file. Every change stores the profiles before it, and `--last` names the newest of these files
        #[arg(required_unless_present = "last")]
        file: Option<PathBuf>,
        /// Uses the file that the last change stored
        #[arg(long, conflicts_with = "file")]
        last: bool,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Deletes a profile. An adapter that uses it goes down
    Delete {
        /// The profile, by name or UUID
        profile: String,
        /// Really does it
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
struct PingArgs {
    /// The address
    address: IpAddr,
    /// The adapter to use
    #[arg(short, long)]
    interface: Option<String>,
    /// How many pings to send. Otherwise until it is stopped
    #[arg(short = 'n', long)]
    count: Option<u32>,
    /// The time between pings, in milliseconds
    #[arg(long, value_name = "MS", default_value_t = 200)]
    every: u64,
    /// How long an answer can take, in milliseconds
    #[arg(long, value_name = "MS", default_value_t = 2000)]
    timeout: u64,
    /// The size of the contents, in bytes
    #[arg(long, default_value_t = 56)]
    size: usize,
    /// Does not let the network split packets, to find the largest size that gets through
    #[arg(long)]
    whole: bool,
    /// Shows every answer, and not only what is lost
    #[arg(long)]
    verbose: bool,
}

/// How a change is made.
#[derive(Debug, Args)]
struct ChangeArgs {
    /// Only shows what would change
    #[arg(long)]
    dry_run: bool,
    /// Does not watch the connection, and does not undo the change if it fails
    #[arg(long)]
    no_guard: bool,
    /// How long the connection has to survive the change
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 30,
        conflicts_with = "no_guard"
    )]
    hold: u64,
    /// How long the connection can fail before the change is undone
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 30,
        conflicts_with = "no_guard"
    )]
    grace: u64,
    /// How long the change can take to have its effect, such as an address
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 30,
        conflicts_with = "no_guard"
    )]
    settle: u64,
}

/// What commands work with.
struct Context {
    layout: Layout,
    json: bool,
}

impl Context {
    /// The adapter for a role, or the adapter itself.
    fn interface(&self, name: &str) -> String {
        self.layout
            .port(name)
            .map_or(name, |port| port.interface.as_str())
            .to_owned()
    }
}

/// Runs a command.
pub async fn run(cli: Cli) -> Result<ExitCode> {
    if matches!(cli.command, Command::Properties) {
        print::properties(cli.json)?;
        return Ok(ExitCode::SUCCESS);
    }
    let context = Context {
        layout: read_layout(&cli.config, &cli.command)?,
        json: cli.json,
    };
    commands::run(&context, cli.command).await
}

/// Reads the configuration file. Commands that can do without it do so if it is missing.
fn read_layout(path: &Path, command: &Command) -> Result<Layout> {
    let needed = matches!(
        command,
        Command::Health { .. } | Command::Apply { .. } | Command::Wifi(WifiCommand::Use { .. })
    );
    match Layout::read(path) {
        Err(Error::Io { source, .. })
            if !needed && source.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(Layout::default())
        }
        layout => Ok(layout?),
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

    #[test]
    fn roles_are_names_of_adapters() {
        let layout = r#"{"primary":{"eth-main":{"interface":"eth1","ip":"192.0.2.2"}}}"#;
        let context = Context {
            layout: Layout::parse(layout).unwrap(),
            json: false,
        };
        assert_eq!(context.interface("eth-main"), "eth1");
        assert_eq!(context.interface("eth9"), "eth9");
    }

    #[test]
    fn only_some_commands_need_the_file() {
        let path = Path::new("/nonexistent/network.json");
        let read = |line: &[&str]| {
            let cli = Cli::try_parse_from(line).unwrap();
            read_layout(path, &cli.command)
        };
        assert!(read(&["tool", "status"]).is_ok());
        assert!(read(&["tool", "health"]).is_err());
        assert!(read(&["tool", "apply", "--dry-run"]).is_err());
    }
}
