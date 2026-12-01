//! Arguments and commands.

mod change;
mod commands;
mod firmware;
mod print;

use std::ffi::OsString;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use clap::error::ErrorKind;
use clap::{Args, CommandFactory, Parser, Subcommand};
use trendnet_teg3102ws_config::{Area, Config, PortId, Store, Switch, Timing};

use firmware::FirmwareCommand;

/// Exit codes other than 0 and 1. A wrong use of the command line is 2.
const HEALTH_PROBLEM: u8 = 3;

/// The shortest `--hold` and `--grace`, in seconds. A reset of a link loses packets for up to 40 seconds.
const SHORTEST_WATCH: u64 = 60;

/// Monitors and configures the TRENDnet TEG-3102WS switch.
///
/// Nothing is changed without --yes. Changes are not saved to flash, so a power cycle of the switch undoes them,
/// until `flash save --yes`.
#[derive(Debug, Parser)]
#[command(
    version,
    after_help = "Exit codes: 0 is success, 1 a failure or a change that was not confirmed, 2 a wrong use, and \
                  3 a problem that `health` found."
)]
pub struct Cli {
    /// The network configuration file, with `ip`, `username` and `password` under the switch's key.
    #[arg(short, long, global = true, default_value = "data/network.json")]
    config: PathBuf,

    /// The switch's key in the configuration file. `status`, `health` and `monitor` take several.
    #[arg(
        short,
        long,
        global = true,
        value_name = "KEY",
        default_value = "switch"
    )]
    switch_key: Vec<String>,

    /// Whether the switch's key was given, and is not only the default.
    #[arg(skip)]
    switch_is_given: bool,

    /// The network adapter that leads to the switch. Otherwise, the one in the configuration file.
    #[arg(long, global = true)]
    interface: Option<String>,

    /// Prints one JSON document instead of text, and one per line for `monitor`.
    #[arg(long, global = true)]
    json: bool,

    /// Tries the password even if the switch rejected it before, or if logins were locked.
    #[arg(long, global = true)]
    retry_password: bool,

    /// Sends the password even if the device does not say that it is this model.
    #[arg(long, global = true)]
    any_model: bool,

    /// Forgets which switch there was, as after it was replaced.
    #[arg(long, global = true)]
    new_switch: bool,

    /// Ends the session at the end. It is not known whether this also ends other sessions of the user.
    #[arg(long, global = true)]
    logout: bool,

    /// Shortens all waits, and does not look at the Internet. For fake switches on this computer.
    #[arg(long, global = true, hide = true)]
    fake: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Shows the most important values.
    Status,
    /// Judges the status and settings, and suggests changes.
    Health {
        /// Also lists what is good.
        #[arg(long)]
        all: bool,
    },
    /// Shows the model, firmware, uptime and load.
    System,
    /// Lists the ports.
    Ports,
    /// Shows the counters of the ports.
    Counters {
        /// Shows what was counted in this many seconds, instead of since the start.
        #[arg(long, value_name = "SECONDS")]
        every: Option<u64>,
    },
    /// Lists the addresses that were seen on the ports.
    MacTable {
        /// Only lists these ports, such as 1-4,9.
        #[arg(long, value_name = "PORTS")]
        port: Option<String>,
    },
    /// Shows spanning tree: the root, and each port's role and state.
    Stp,
    /// Shows what loopback detection says about each port.
    Loops,
    /// Shows the modules in the fiber ports, and their readings.
    Sfp,
    /// Shows multicast groups and their members.
    Igmp,
    /// Lists neighbors that use LLDP.
    Lldp,
    /// Shows the switch's log.
    Logs {
        /// The log that survives restarts.
        #[arg(long)]
        flash: bool,
        /// Only shows the last entries.
        #[arg(long, value_name = "COUNT")]
        last: Option<usize>,
    },
    /// Shows the switch's clock, and how far it is off from this computer's. `clock set` sets it.
    Clock {
        #[command(subcommand)]
        command: Option<ClockCommand>,
    },
    /// Takes readings repeatedly, and shows what happens in between.
    Monitor(MonitorArgs),

    /// Lists what can be read and changed.
    Areas,
    /// Shows everything in an area, as the switch gives it.
    Show {
        /// The area. `areas` lists them.
        area: Area,
    },
    /// Reads, stores, compares and restores settings.
    #[command(subcommand)]
    Settings(SettingsCommand),
    /// Changes settings, verifies them, and undoes them if they do harm. Needs --yes.
    Set(SetArgs),
    /// Turns Energy Efficient Ethernet off. The same as `set eee.PORTS enable=off`. Needs --yes.
    Eee {
        /// What to do.
        #[arg(value_parser = ["off"])]
        state: String,
        /// The ports, such as 1-4,8.
        ports: String,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Shows or undoes what a run left that was ended in the middle of a change, as with SIGKILL.
    #[command(subcommand)]
    Unfinished(UnfinishedCommand),
    /// Saves to the switch's flash.
    #[command(subcommand)]
    Flash(FlashCommand),
    /// Looks at files with firmware, and installs one. Only tried with 1.00.14 and 1.00.16 so far, see the README.
    #[command(subcommand)]
    Firmware(FirmwareCommand),

    /// Has the switch ping a host. It may only reach its own network.
    Ping {
        /// An IPv4 address, or a full name.
        host: String,
    },
    /// Has the switch find the route to a host.
    Trace {
        /// An IPv4 address, or a full name.
        host: String,
    },
    /// Tests the cable at a port. Can crash the switch, which cuts off everything at its ports for a minute. Needs --yes
    /// and --i-know.
    CableTest {
        /// The port.
        port: PortId,
        /// Confirms the disturbance.
        #[arg(long)]
        yes: bool,
        /// Confirms that the switch may restart.
        #[arg(long)]
        i_know: bool,
        /// Confirms that this computer may be cut off for a moment.
        #[arg(long)]
        force_own_port: bool,
    },
    /// Clears counters of ports. Needs --yes.
    ClearCounters {
        /// The ports, such as 1-4,9. All, if left out.
        ports: Option<String>,
        /// Confirms the loss of the counts.
        #[arg(long)]
        yes: bool,
    },
    /// Restarts the switch, which cuts off everything at its ports for a minute or two. Needs --yes.
    Restart {
        /// Confirms the interruption, and the loss of what was not saved to flash.
        #[arg(long)]
        yes: bool,
    },
    /// Checks or changes the password.
    #[command(subcommand)]
    Password(PasswordCommand),
    /// Changes the switch's own address.
    #[command(subcommand)]
    Address(AddressCommand),
    /// Stores the answers of all areas as they are, for testing the parsers. The files are private.
    Capture {
        /// The directory. Created if needed. Each switch gets one in it.
        #[arg(default_value = "data/switch-answers")]
        directory: PathBuf,
    },
}

#[derive(Debug, Args)]
struct MonitorArgs {
    /// Seconds between readings.
    #[arg(long, default_value_t = 60)]
    every: u64,
    /// Stops after this many readings of each switch.
    #[arg(long)]
    count: Option<u64>,
    /// Appends each reading to this file, as a line of JSON.
    #[arg(long)]
    log: Option<PathBuf>,
    /// Only shows readings with events or losses.
    #[arg(long)]
    quiet: bool,
}

#[derive(Debug, Subcommand)]
enum SettingsCommand {
    /// Shows the settings of an area, with the values that they can have.
    Get {
        /// The area, such as stp, or with ports, such as rstp.1-3.
        target: String,
    },
    /// Writes all settings to a file. Secrets are left out. This does not save to the switch's flash.
    Save {
        /// The file. It must not exist.
        file: PathBuf,
    },
    /// Compares two stored files, or a stored file with the switch.
    Diff {
        /// The earlier file.
        before: PathBuf,
        /// The later file. The switch's current settings if left out.
        after: Option<PathBuf>,
    },
    /// Changes settings back to what a stored file has. Only for the same switch. Needs --yes.
    Restore {
        /// The file.
        file: PathBuf,
        /// Only restores this area. Can be given several times.
        #[arg(long, value_name = "AREA")]
        area: Vec<Area>,
        #[command(flatten)]
        change: ChangeArgs,
    },
}

#[derive(Debug, Args)]
struct SetArgs {
    /// What to change: an area such as stp, or ports of one, such as rstp.1-3. `areas` lists them.
    target: String,
    /// Settings as NAME=VALUE. `settings get` lists them.
    #[arg(required = true)]
    assignments: Vec<String>,
    #[command(flatten)]
    change: ChangeArgs,
}

#[derive(Debug, Args)]
struct ChangeArgs {
    /// Confirms the change. Without this, it is only shown.
    #[arg(long, conflicts_with = "dry_run")]
    yes: bool,
    /// Shows the change without making it, and without calling that a failure.
    #[arg(long)]
    dry_run: bool,
    /// Does not watch the network after the change, even if it can do harm.
    #[arg(long)]
    no_guard: bool,
    /// Watches the network after any change.
    #[arg(long, conflicts_with = "no_guard")]
    guard: bool,
    /// Seconds that everything has to work after the change, 60 at least.
    #[arg(long, value_name = "SECONDS")]
    hold: Option<u64>,
    /// Seconds that something can fail before the change is undone, 60 at least.
    #[arg(long, value_name = "SECONDS")]
    grace: Option<u64>,
    /// Confirms that this computer may be cut off from the switch.
    #[arg(long)]
    force_own_port: bool,
    /// Confirms changes whose damage cannot be undone from here.
    #[arg(long)]
    i_know: bool,
}

#[derive(Debug, Subcommand)]
enum ClockCommand {
    /// The same as `clock` alone.
    Show,
    /// Sets the clock to this computer's time, in UTC, and turns time servers (SNTP) off. Needs --yes.
    Set {
        /// Confirms the change.
        #[arg(long, conflicts_with = "dry_run")]
        yes: bool,
        /// Shows the change without making it, and without calling that a failure.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
enum FlashCommand {
    /// Shows what is not saved, as far as this tool knows.
    Status,
    /// Saves the running settings to flash, also what others changed. Needs --yes.
    Save {
        /// Confirms that the running settings survive a power cycle from now on.
        #[arg(long)]
        yes: bool,
        /// Also downloads the contents of the flash before and after, to see whether they changed.
        #[arg(long)]
        compare: bool,
        /// Also saves if settings may have got lost in a start with other firmware, and `firmware verify` did not find all to
        /// be good since then, or if an older version runs than the one that saved last.
        #[arg(long)]
        unverified: bool,
    },
    /// Downloads the contents of the flash. They have the password. Needs --yes, as the switch writes a file.
    Backup {
        /// The file. It must not exist.
        file: PathBuf,
        /// Confirms that the file with the password is wanted.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum UnfinishedCommand {
    /// Shows the changes.
    Show,
    /// Puts the old values back. Needs --yes.
    Undo {
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Takes the settings as they are now for what is meant. Needs --yes.
    Accept {
        /// Confirms that the settings are as they should be.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PasswordCommand {
    /// Checks that the switch accepts the configured password.
    Check,
    /// Changes the password to one that is read from the standard input. Does not update the configuration file,
    /// and does not save to flash. Needs --yes.
    Change {
        /// Confirms the change.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AddressCommand {
    /// Changes the address, checks that the switch answers there, and does not save it to flash. Needs --yes.
    Set {
        /// The address and the length of its network's prefix, such as 192.168.10.201/24.
        address: String,
        /// The router. The one that there is stays if left out.
        #[arg(long)]
        gateway: Option<Ipv4Addr>,
        /// Confirms the change.
        #[arg(long)]
        yes: bool,
        /// Shows the change without making it, and without calling that a failure.
        #[arg(long, conflicts_with = "yes")]
        dry_run: bool,
    },
}

impl Command {
    /// Whether the user confirmed a change. Without that, nothing that changes anything can be sent.
    const fn is_confirmed(&self) -> bool {
        match self {
            Self::Set(SetArgs { change, .. })
            | Self::Eee { change, .. }
            | Self::Unfinished(UnfinishedCommand::Undo { change })
            | Self::Settings(SettingsCommand::Restore { change, .. }) => change.yes,
            Self::Firmware(command) => command.is_confirmed(),
            Self::Flash(FlashCommand::Save { yes, .. } | FlashCommand::Backup { yes, .. })
            | Self::CableTest { yes, .. }
            | Self::ClearCounters { yes, .. }
            | Self::Restart { yes }
            | Self::Unfinished(UnfinishedCommand::Accept { yes })
            | Self::Clock {
                command: Some(ClockCommand::Set { yes, .. }),
            }
            | Self::Password(PasswordCommand::Change { yes })
            | Self::Address(AddressCommand::Set { yes, .. }) => *yes,
            Self::Status
            | Self::Health { .. }
            | Self::System
            | Self::Ports
            | Self::Counters { .. }
            | Self::MacTable { .. }
            | Self::Stp
            | Self::Loops
            | Self::Sfp
            | Self::Igmp
            | Self::Lldp
            | Self::Logs { .. }
            | Self::Clock { .. }
            | Self::Monitor(_)
            | Self::Areas
            | Self::Show { .. }
            | Self::Settings(_)
            | Self::Unfinished(UnfinishedCommand::Show)
            | Self::Flash(FlashCommand::Status)
            | Self::Ping { .. }
            | Self::Trace { .. }
            | Self::Password(PasswordCommand::Check)
            | Self::Capture { .. } => false,
        }
    }

    const fn takes_several_switches(&self) -> bool {
        matches!(
            self,
            Self::Status | Self::Health { .. } | Self::Monitor(_) | Self::Capture { .. }
        )
    }
}

/// Parses the command line.
///
/// Arguments that go before as well as after the command can be given twice, and clap keeps the second one only. So
/// `-s switch2 set ... -s switch` would change `switch`. A shell alias makes that easy to do by mistake.
///
/// # Errors
///
/// When the arguments are not right.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Cli, clap::Error> {
    let args: Vec<_> = args.into_iter().collect();
    let mut cli = Cli::try_parse_from(&args)?;
    let given = |short: Option<char>, long: &str| -> usize {
        args.iter()
            .skip(1)
            .filter_map(|arg| arg.to_str())
            .take_while(|arg| *arg != "--")
            .filter(|arg| match arg.strip_prefix("--") {
                Some(name) => name.split('=').next() == Some(long),
                None => {
                    let letter = arg.strip_prefix('-').and_then(|rest| rest.chars().next());
                    letter.is_some() && letter == short
                }
            })
            .count()
    };
    let keys = given(Some('s'), "switch-key");
    let lost = if keys > 0 && keys != cli.switch_key.len() {
        "--switch-key"
    } else if given(Some('c'), "config") > 1 {
        "--config"
    } else if given(None, "interface") > 1 {
        "--interface"
    } else {
        cli.switch_is_given = keys > 0;
        return Ok(cli);
    };
    Err(Cli::command().error(
        ErrorKind::ArgumentConflict,
        format!("{lost} is given before and after the command. Give it in one place"),
    ))
}

/// What commands need.
struct Session {
    switches: Vec<Switch>,
    config: Config,
    config_path: PathBuf,
    json: bool,
    /// Whether the switches are fakes, so that the Internet is none of their business.
    fake: bool,
}

/// Runs a command.
///
/// # Errors
///
/// When the command fails.
pub async fn run(cli: Cli) -> Result<ExitCode> {
    // These need no switch.
    match &cli.command {
        Command::Areas => {
            print::areas(cli.json)?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::Settings(SettingsCommand::Diff {
            before,
            after: Some(after),
        }) => {
            let before = commands::load_snapshot(before)?;
            let diffs = before.compare(&commands::load_snapshot(after)?);
            print::differences(&diffs, cli.json)?;
            return Ok(commands::compared(&diffs));
        }
        Command::Firmware(command) if command.is_offline() => {
            return firmware::check_offline(command, cli.json, cli.fake);
        }
        _ => {}
    }
    let config = Config::read(&cli.config)?;
    ensure!(
        cli.switch_key.len() == 1 || cli.command.takes_several_switches(),
        "this command is for one switch. Choose it with --switch-key"
    );
    if let Command::Firmware(command) = &cli.command {
        ensure!(
            cli.switch_is_given || !command.is_about_one(),
            "which switch is this about? Nothing was done. Say it with --switch-key, also if it is the first one"
        );
    }
    if let Command::Restart { yes: true } = &cli.command
        && !cli.switch_is_given
        && let [key] = &cli.switch_key[..]
    {
        firmware::refuse_unnamed_restart(&config, key)?;
    }
    ensure!(
        cli.switch_key.len() == 1 || cli.interface.is_none(),
        "--interface is for one switch"
    );
    let switches = cli
        .switch_key
        .iter()
        .map(|key| connect(&cli, &config, key))
        .collect::<Result<Vec<_>>>()?;
    let mut session = Session {
        switches,
        config,
        config_path: cli.config,
        json: cli.json,
        fake: cli.fake,
    };
    let result = commands::run(&mut session, cli.command).await;
    if cli.logout {
        for switch in &mut session.switches {
            if let Err(error) = switch.logout().await {
                print::note!("The session was not ended: {}.", error.chain());
            }
        }
    }
    result
}

fn connect(cli: &Cli, config: &Config, key: &str) -> Result<Switch> {
    let entry = config.switch(key)?;
    let route = config.route(&entry, cli.interface.as_deref())?;
    let timing = if cli.fake {
        ensure!(
            route.ip().is_loopback(),
            "--fake is for switches on this computer"
        );
        Timing::for_tests()
    } else {
        Timing::default()
    };
    let directory =
        Store::default_directory().context("there is no home directory to remember things in")?;
    let store = Store::open(&directory, key)?;
    let mut switch = Switch::with_timing(key, route, entry.login, timing)?
        .with_store(store)
        .expecting(entry.mac);
    if cli.any_model {
        switch = switch.accept_any_model();
    }
    if cli.command.is_confirmed() {
        switch = switch.allow_changes();
    }
    // First, as this also replaces a memory that is damaged.
    if cli.new_switch {
        switch.forget_mac()?;
    }
    if cli.retry_password {
        switch.forget_rejection()?;
    }
    Ok(switch)
}

/// Prints an error.
pub fn report(error: &anyhow::Error) {
    print::note!("Error: {error:#}");
}

/// Parses an address with the length of its prefix.
fn parse_network(text: &str) -> Result<(Ipv4Addr, u8)> {
    let parsed = text
        .split_once('/')
        .and_then(|(ip, prefix)| Some((ip.parse().ok()?, prefix.parse().ok()?)));
    match parsed {
        Some(parsed) => Ok(parsed),
        None => bail!("{text:?} is not of the form 192.168.10.201/24"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        super::parse([&["tool"], args].concat().into_iter().map(OsString::from))
    }

    #[test]
    fn arguments_are_consistent() {
        Cli::command().debug_assert();
    }

    /// Never run a command against a device just to see whether its arguments parse.
    #[test]
    fn documented_commands_parse() {
        for line in [
            "status -s switch -s switch2",
            "health --all",
            "system",
            "ports -s switch2",
            "counters --every 10",
            "mac-table --port 1-4",
            "stp",
            "loops",
            "sfp",
            "igmp",
            "lldp",
            "logs --flash --last 20",
            "clock",
            "clock show --json",
            "clock set --dry-run",
            "clock set --yes -s switch2",
            "monitor --every 60 --log data/switch-monitor.jsonl --quiet -s switch -s switch2",
            "areas --json",
            "show vlans",
            "settings get rstp.1-3",
            "settings save data/switch-before.json",
            "settings diff data/switch-before.json",
            "settings restore data/switch-before.json --dry-run --area eee --area stp",
            "set system systemContact=somebody --yes",
            "set rstp.1-3 edgePortConf=Yes pathCost=1 --dry-run",
            "set stp priority=4096 --yes --hold 600 --grace 120",
            "set stp enable=off --yes --i-know",
            "set ports.3 enable=off --yes --force-own-port --no-guard",
            "eee off 1-8 --yes",
            "unfinished show",
            "unfinished undo --yes",
            "unfinished accept --yes",
            "flash status",
            "flash save --yes --compare",
            "flash save --yes --unverified",
            "flash backup data/switch-flash.bin --yes",
            "firmware check fw.zip --sha1 643CF5346C276044C36A3A4EF059B41D232C605D",
            "firmware check fw.imag --with-switch --json --accept 00 --accept 11",
            "firmware check fw.zip --with-switch --same-version",
            "firmware check fw.zip --with-switch --older-version",
            "firmware status",
            "firmware install fw.zip --sha1 00 --dry-run",
            "firmware install fw.zip --sha1 00 --upload-only --same-version --yes --i-know",
            "firmware install fw.zip --sha1 00 --backup data/x --yes --i-know -s switch2",
            "firmware install fw.zip --sha1 00 --older-version --dry-run",
            "firmware install fw.zip --sha1 00 --older-version --same-version --yes --i-know",
            "firmware watch",
            "firmware activate 2 --yes --i-know",
            "firmware activate 1 --dry-run",
            "firmware trust 1 --yes --i-know",
            "firmware trust 2 --dry-run",
            "firmware verify --settings data/x/settings.json",
            "ping 192.168.10.2",
            "trace 192.168.10.2",
            "cable-test 3 --yes --i-know",
            "clear-counters 1-4 --yes",
            "clear-counters --yes",
            "restart --yes",
            "password check --retry-password",
            "password change --yes",
            "address set 192.168.10.201/24 --gateway 192.168.10.1 --yes",
            "capture",
            "--interface eth1 --any-model --new-switch --logout status",
        ] {
            let words: Vec<_> = line.split(' ').collect();
            let parsed = parse(&words);
            assert!(parsed.is_ok(), "{line}: {}", parsed.unwrap_err());
        }
    }

    #[test]
    fn the_commands_in_the_readme_parse() {
        let readme = include_str!("../../README.md");
        let block = readme.split("```").nth(1).unwrap();
        let commands: Vec<_> = block
            .lines()
            .map(|line| line.split('#').next().unwrap_or_default())
            .flat_map(|line| line.split(';'))
            .map(|command| command.split('<').next().unwrap_or_default().trim())
            .filter_map(|command| command.strip_prefix("sw "))
            .collect();
        assert!(commands.len() > 30, "{commands:?}");
        for command in commands {
            let words: Vec<_> = command.split_whitespace().collect();
            let parsed = parse(&words);
            assert!(parsed.is_ok(), "{command}: {}", parsed.unwrap_err());
        }
    }

    /// The commands of earlier versions that wrote at once. They must fail to parse, rather than act.
    #[test]
    fn old_commands_that_wrote_do_not_parse() {
        for line in [
            "set-eee --port 3 --enable false",
            "set-stp --enable true",
            "set-rstp-port --id 1 --edge true",
            "set-port --id 2 --enable false",
            "set-ip --ip 192.168.10.201",
            "set-password --password x",
            "set-dhcp-snooping --enable true",
            "system-settings --location x",
            "reboot",
            "save",
            "eee on 1",
            "set stp priority=4096 --yes --dry-run",
            "clock set --yes --dry-run",
            "clock --yes",
            "clock show --yes",
            "firmware",
            "firmware check fw.zip --same-version",
            "firmware check fw.zip --older-version",
            "firmware activate 2 --older-version --yes --i-know",
            "firmware install",
            "firmware install fw.zip --yes --dry-run",
            "firmware install fw.zip --partition 1 --yes --i-know",
            "firmware activate",
            "firmware activate 0 --yes --i-know",
            "firmware activate 3 --yes --i-know",
            "firmware activate both --yes --i-know",
            "firmware trust",
            "firmware trust 0 --yes --i-know",
            "firmware upload fw.zip",
            "firmware watch --yes",
        ] {
            let words: Vec<_> = line.split(' ').collect();
            assert!(parse(&words).is_err(), "{line}");
        }
    }

    /// With an alias that has one of these, the other one would be forgotten without a word.
    #[test]
    fn arguments_that_would_get_lost_are_refused() {
        for line in [
            "-s switch2 set system systemContact=x --yes -s switch",
            "-sswitch2 restart --yes --switch-key switch",
            "--switch-key=switch2 restart --yes --switch-key=switch",
            "-s switch restart -s switch",
            "-c a.json status -c b.json",
            "--config a.json status --config=b.json",
            "--interface eth1 status --interface=eth2",
        ] {
            let words: Vec<_> = line.split(' ').collect();
            let error = parse(&words).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict, "{line}");
        }
        for (line, keys) in [
            ("status", &["switch"][..]),
            ("status -s switch2", &["switch2"]),
            ("-s switch2 status", &["switch2"]),
            ("-sswitch2 status", &["switch2"]),
            ("status -s switch -s switch2", &["switch", "switch2"]),
            ("-s switch -s switch2 status", &["switch", "switch2"]),
            ("monitor --count 1 -s switch2", &["switch2"]),
        ] {
            let words: Vec<_> = line.split(' ').collect();
            let cli = parse(&words).unwrap();
            assert_eq!(cli.switch_key, keys, "{line}");
            assert_eq!(cli.switch_is_given, line.contains("-s"), "{line}");
        }
    }

    #[test]
    fn only_confirmed_commands_can_change_anything() {
        for (line, confirmed) in [
            ("status", false),
            ("set stp priority=4096", false),
            ("set stp priority=4096 --dry-run", false),
            ("set stp priority=4096 --yes", true),
            ("eee off 1", false),
            ("eee off 1 --yes", true),
            ("settings restore x", false),
            ("settings restore x --yes", true),
            ("unfinished show", false),
            ("unfinished undo", false),
            ("unfinished undo --yes", true),
            ("unfinished accept", false),
            ("unfinished accept --yes", true),
            ("flash save", false),
            ("flash save --yes", true),
            ("flash backup x", false),
            ("restart", false),
            ("restart --yes", true),
            ("cable-test 1", false),
            ("clear-counters", false),
            ("password change", false),
            ("password check", false),
            ("address set 192.0.2.1/24", false),
            ("ping 192.0.2.1", false),
            ("clock", false),
            ("clock show", false),
            ("clock set", false),
            ("clock set --dry-run", false),
            ("clock set --yes", true),
            ("firmware check x", false),
            ("firmware status", false),
            ("firmware watch", false),
            ("firmware verify", false),
            ("firmware install x", false),
            ("firmware install x --yes", false),
            ("firmware install x --i-know", false),
            ("firmware install x --i-know --dry-run", false),
            ("firmware install x --older-version", false),
            ("firmware install x --older-version --yes", false),
            ("firmware install x --older-version --i-know", false),
            ("firmware install x --yes --i-know", true),
            ("firmware activate 1", false),
            ("firmware activate 1 --yes", false),
            ("firmware activate 1 --i-know", false),
            ("firmware activate 1 --yes --i-know", true),
            ("firmware trust 1", false),
            ("firmware trust 1 --yes", false),
            ("firmware trust 1 --i-know", false),
            ("firmware trust 1 --yes --i-know", true),
        ] {
            let words: Vec<_> = line.split(' ').collect();
            let cli = parse(&words).unwrap();
            assert_eq!(cli.command.is_confirmed(), confirmed, "{line}");
        }
    }

    #[test]
    fn networks_are_parsed() {
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(parse_network("192.0.2.1/24").unwrap(), (ip, 24));
        for bad in [
            "192.0.2.1",
            "192.0.2.1/",
            "x/24",
            "192.0.2.1/999",
            "192.0.2.1/24/1",
        ] {
            assert!(parse_network(bad).is_err(), "{bad}");
        }
    }
}
