//! The command line.

mod changes;
mod commands;
mod counters;
mod events;
mod output;
mod print;
mod session;

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context as _, Result};
use clap::{Args, Parser, Subcommand, value_parser};
use host_network::{Error, Layout};

pub use output::OutputError;
pub use session::chain;

/// The network configuration file, unless another one is named.
const CONFIG: &str = "data/network.json";
/// The longest time that a guard waits for something, in seconds.
const LONGEST: u64 = 24 * 60 * 60;
/// The exit code if `health` finds a problem. 1 is for failures, and 2 for a wrong command line.
const PROBLEM: u8 = 3;

const EXIT_CODES: &str = "\
Exit codes: 0 is success, 1 is a failure, and 2 is a wrong command line. Commands whose codes say more explain \
that in their own help. Commands that only read also end with 0 when nobody reads their output any more.";
const CHANGE_EXIT_CODES: &str = "\
Exit codes: 0 if everything is as it was wanted, also if nothing had to be changed, or with --dry-run. 1 if \
something could not be done or was undone.";

/// Monitors and configures this Linux computer's Ethernet and WiFi connections
///
/// Reading needs no privileges. Changes go through NetworkManager, which lets users who are logged in at the
/// computer make them. They are watched, and undone if they cut the connection.
#[derive(Debug, Parser)]
#[command(version, after_help = EXIT_CODES)]
pub struct Cli {
    /// The network configuration file. `data/network.json` by default
    #[arg(short, long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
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
    /// Judges how this computer is connected, and asks its devices whether they are there
    #[command(
        after_help = "Exit codes: 0 if there is no problem, 3 if there is one, and 1 if this failed."
    )]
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
    #[command(after_help = "Exit codes: 1 if there is no way, or this failed.")]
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
    #[command(
        after_help = "Exit codes: 0 if there was an answer, 1 if there was none, or this failed."
    )]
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
    Watch(WatchArgs),
    /// Shows and changes WiFi
    #[command(subcommand)]
    Wifi(WifiCommand),
    /// Shows, stores and restores profiles
    #[command(subcommand)]
    Profiles(ProfilesCommand),
    /// Sets up adapters as the configuration file says: one static address each, and nothing else
    #[command(after_help = CHANGE_EXIT_CODES)]
    Apply {
        /// The roles to set up. All of them by default
        roles: Vec<String>,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Changes settings of a profile, and stores it on disk if it only was in memory
    #[command(after_help = CHANGE_EXIT_CODES)]
    Set {
        /// The profile, by the role or adapter that uses it, or by name or UUID
        profile: String,
        /// The settings. An empty value removes one. `properties` lists them
        #[arg(required = true, value_name = "NAME=VALUE")]
        settings: Vec<String>,
        /// Only changes the adapter, until its profile is used again. Not for passwords
        #[arg(long)]
        temporary: bool,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Lists the settings that `set` knows
    Properties,
    /// Uses a profile
    #[command(after_help = CHANGE_EXIT_CODES)]
    Use {
        /// The profile, by name or UUID. Not by the name of a role if it is for another adapter
        profile: String,
        /// The adapter. Otherwise the one that the profile is for
        #[arg(short, long)]
        interface: Option<String>,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Takes an adapter down, until a profile is used on it again
    #[command(after_help = CHANGE_EXIT_CODES)]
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
    #[command(after_help = "Exit codes: 1 if it is not known whether there is one.")]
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
    /// Uses a network of the configuration file, also after a restart
    #[command(after_help = CHANGE_EXIT_CODES)]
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
        /// The profile, by the role or adapter that uses it, or by name or UUID
        profile: String,
    },
    /// Stores all Ethernet and WiFi profiles in a file. Without passwords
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
    /// Goes back to the profiles in a file. Passwords are not in it
    #[command(after_help = CHANGE_EXIT_CODES)]
    Restore {
        /// The file. Every command that changes something stores the profiles before it, and `--last` names the
        /// newest of these files
        #[arg(required_unless_present = "last")]
        file: Option<PathBuf>,
        /// Uses the file that the last command stored, apart from `profiles restore` itself
        #[arg(long, conflicts_with = "file")]
        last: bool,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Deletes a profile. An adapter that uses it goes down
    #[command(after_help = CHANGE_EXIT_CODES)]
    Delete {
        /// The profile, by name or UUID. Not by the name of a role whose adapter uses another one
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

#[derive(Debug, Args)]
struct WatchArgs {
    /// How long to watch. Otherwise until it is stopped
    #[arg(long, value_name = "SECONDS")]
    seconds: Option<u64>,
    /// Does not show changes of adapters, addresses and routes
    #[arg(long)]
    no_events: bool,
    /// Only watches whether this accepts TCP connections. Can be repeated
    #[arg(long, value_name = "ADDRESS:PORT")]
    check: Vec<SocketAddr>,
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
        conflicts_with = "no_guard",
        value_parser = value_parser!(u64).range(..=LONGEST)
    )]
    hold: u64,
    /// How long the connection can fail before the change is undone
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 30,
        conflicts_with = "no_guard",
        value_parser = value_parser!(u64).range(..=LONGEST)
    )]
    grace: u64,
    /// How long the change can take to have its effect, such as an address
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 30,
        conflicts_with = "no_guard",
        value_parser = value_parser!(u64).range(..=LONGEST)
    )]
    settle: u64,
    /// The pause between attempts to undo the change
    #[arg(long, hide = true, value_name = "SECONDS", default_value_t = 5)]
    retry: u64,
    /// Does not watch this, such as `router`. Can be repeated
    #[arg(long, value_name = "NAME", conflicts_with = "no_guard")]
    ignore: Vec<String>,
    /// Only watches whether this accepts TCP connections. Can be repeated
    #[arg(long, value_name = "ADDRESS:PORT", conflicts_with = "no_guard")]
    check: Vec<SocketAddr>,
}

/// For commands that cannot be watched.
static UNWATCHED: ChangeArgs = ChangeArgs {
    dry_run: false,
    no_guard: true,
    hold: 0,
    grace: 0,
    settle: 0,
    retry: 0,
    ignore: Vec::new(),
    check: Vec::new(),
};

impl ChangeArgs {
    /// Whether a guard watches the change.
    const fn is_guarded(&self) -> bool {
        !self.dry_run && !self.no_guard
    }
}

impl Command {
    /// Whether the command is of no use without the configuration file. A guard is of little use, as it does not
    /// know what to watch.
    fn needs_layout(&self) -> bool {
        let watches = |change: &ChangeArgs| change.is_guarded() && change.check.is_empty();
        match self {
            Self::Health { .. } | Self::Apply { .. } | Self::Wifi(WifiCommand::Use { .. }) => true,
            other => other.change().is_some_and(watches),
        }
    }

    /// How the command makes changes. `None` if it only reads.
    fn change(&self) -> Option<&ChangeArgs> {
        match self {
            Self::Apply { change, .. }
            | Self::Set { change, .. }
            | Self::Use { change, .. }
            | Self::Disconnect { change, .. }
            | Self::Wifi(WifiCommand::Use { change, .. })
            | Self::Profiles(ProfilesCommand::Restore { change, .. }) => Some(change),
            Self::Wifi(WifiCommand::On | WifiCommand::Off { .. })
            | Self::Profiles(ProfilesCommand::Delete { .. }) => Some(&UNWATCHED),
            _ => None,
        }
    }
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

/// Runs a command. If it changes something, there is a document about that even if it could not begin.
pub async fn run(cli: Cli) -> Result<ExitCode> {
    let change = cli.command.change().filter(|_| cli.json);
    let dry_run = change.map(|change| change.dry_run);
    match (run_command(cli).await, dry_run) {
        (Err(error), Some(dry_run)) => {
            session::print_failure(&error, dry_run)?;
            Ok(ExitCode::FAILURE)
        }
        (result, _) => result,
    }
}

async fn run_command(cli: Cli) -> Result<ExitCode> {
    if matches!(cli.command, Command::Properties) {
        print::properties(cli.json)?;
        return Ok(ExitCode::SUCCESS);
    }
    let context = Context {
        layout: read_layout(cli.config.as_deref(), &cli.command)?,
        json: cli.json,
    };
    commands::run(&context, cli.command).await
}

/// Reads the configuration file. Commands that can do without it do so if it is missing, and nobody named it.
fn read_layout(config: Option<&Path>, command: &Command) -> Result<Layout> {
    let path = config.unwrap_or(Path::new(CONFIG));
    let error = match Layout::read(path) {
        Err(error @ Error::Io { .. }) if is_missing(&error) => error,
        layout => return Ok(layout?),
    };
    if config.is_some() {
        return Err(error.into());
    }
    if command.needs_layout() {
        let why = "this needs the network configuration file. --config can name it";
        return Err(error).context(why);
    }
    output::note!("There is no {CONFIG}, so that roles and devices are not known.");
    Ok(Layout::default())
}

fn is_missing(error: &Error) -> bool {
    let Error::Io { source, .. } = error else {
        return false;
    };
    source.kind() == std::io::ErrorKind::NotFound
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
        // Tests run in the directory of the crate, where there is none.
        assert!(!Path::new(CONFIG).exists());
        let set = ["tool", "set", "a", "ipv4.method=auto"];
        let with = |more: &[&'static str]| [&set[..], more].concat();
        for (line, works) in [
            (vec!["tool", "status"], true),
            (vec!["tool", "health"], false),
            (vec!["tool", "apply", "--dry-run"], false),
            (with(&[]), false),
            (with(&["--no-guard"]), true),
            (with(&["--dry-run"]), true),
            (with(&["--check", "127.0.0.1:80"]), true),
            (vec!["tool", "use", "a"], false),
            (vec!["tool", "disconnect", "a"], false),
            (vec!["tool", "wifi", "use", "a"], false),
            (vec!["tool", "profiles", "restore", "--last"], false),
            (vec!["tool", "profiles", "list"], true),
        ] {
            let cli = Cli::try_parse_from(&line).unwrap();
            assert_eq!(read_layout(None, &cli.command).is_ok(), works, "{line:?}");
            // One that was named has to be there.
            let named = Path::new("/nonexistent/network.json");
            assert!(read_layout(Some(named), &cli.command).is_err(), "{line:?}");
        }
    }

    #[test]
    fn times_are_limited() {
        for (seconds, good) in [("86400", true), ("86401", false), ("-1", false)] {
            for option in ["--hold", "--grace", "--settle"] {
                let line = ["tool", "apply", option, seconds];
                assert_eq!(Cli::try_parse_from(line).is_ok(), good, "{line:?}");
            }
        }
    }
}
