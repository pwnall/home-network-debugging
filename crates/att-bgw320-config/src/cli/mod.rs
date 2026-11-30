//! Arguments and commands.

mod commands;
mod print;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use att_bgw320_config::actions::Step;
use att_bgw320_config::{AccessCode, Change, Gateway, Page, SessionStore};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Deserialize;

/// Monitors and configures the AT&T BGW320-500 fiber gateway.
#[derive(Debug, Parser)]
#[command(
    version,
    after_help = "Status commands need no access code, except for `nat` and `speed`."
)]
pub struct Cli {
    /// The network configuration file, with `ip` and `access-code` under `gateway`.
    #[arg(short, long, global = true, default_value = "data/network.json")]
    config: PathBuf,

    /// The gateway's key in the configuration file.
    #[arg(long, global = true, default_value = "gateway")]
    gateway_key: String,

    /// Prints one JSON document instead of text, and one per line for `monitor` and `connection`.
    #[arg(long, global = true)]
    json: bool,

    /// Does not use the saved session. Each run then takes one of the gateway's few sessions.
    #[arg(long, global = true)]
    no_saved_session: bool,

    /// Tries the access code even if the gateway rejected it before.
    #[arg(long, global = true)]
    retry_code: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Shows the most important values of all status pages.
    Status,
    /// Judges the status and settings, and suggests changes.
    Health {
        /// Also lists what is good.
        #[arg(long)]
        all: bool,
    },
    /// Shows the gateway's model, software and uptime.
    System,
    /// Shows the Internet connection and its counters.
    Broadband,
    /// Shows the optical module's readings.
    Fiber,
    /// Shows the home network and the Ethernet ports.
    Lan,
    /// Lists the devices that the gateway has seen.
    Devices,
    /// Summarizes the connections that the gateway tracks.
    Nat {
        /// Lists all connections.
        #[arg(long)]
        all: bool,
    },
    /// Summarizes the firewall log.
    Logs {
        /// Lists the last entries.
        #[arg(long, value_name = "COUNT")]
        last: Option<usize>,
    },
    /// Shows the results of earlier speed tests.
    Speed,
    /// Takes readings repeatedly, and shows what happens in between.
    Monitor(MonitorArgs),

    /// Watches the gateway, IPv4, IPv6 and DNS once a second, and shows when they go down and come back.
    /// Needs no access code and no session.
    Connection {
        /// Stops after this many seconds.
        #[arg(long)]
        seconds: Option<u64>,
    },

    /// Lists the gateway's pages.
    Pages,
    /// Shows everything on a page.
    Show {
        /// The page. `pages` lists them.
        page: Page,
    },
    /// Reads, compares and restores settings.
    #[command(subcommand)]
    Settings(SettingsCommand),
    /// Changes settings of a page, verifies them, and undoes them if they cut the connection.
    Set(SetArgs),
    /// Fills in and submits a page's forms step by step, without verification. For lists and actions.
    Form(FormArgs),

    /// Has the gateway ping a host.
    Ping(TestArgs),
    /// Has the gateway find the route to a host.
    Trace(TestArgs),
    /// Has the gateway look up a name.
    Lookup(TestArgs),
    /// Runs the gateway's own diagnostics.
    Diagnose,
    /// Runs a speed test between the gateway and AT&T. Fills the connection for about 20 seconds.
    SpeedTest {
        /// Confirms that the Internet connection may be slow for a moment.
        #[arg(long)]
        yes: bool,
    },

    /// Restarts parts of the gateway, or sets them back to the factory's settings.
    Reset {
        /// What to reset.
        what: ResetTarget,
        /// Confirms the interruption, and the loss of settings if there is one.
        #[arg(long)]
        yes: bool,
    },
    /// Checks, changes or resets the access code.
    #[command(subcommand)]
    AccessCode(AccessCodeCommand),
    /// Saves all pages as they are, for testing the parsers. The files contain secrets.
    Capture {
        /// The directory. Created if needed.
        #[arg(default_value = "data/gateway-pages")]
        directory: PathBuf,
    },
}

#[derive(Debug, Args)]
struct MonitorArgs {
    /// Seconds between readings. A reading takes about 6 seconds.
    #[arg(long, default_value_t = 60)]
    every: u64,
    /// Stops after this many readings.
    #[arg(long)]
    count: Option<u64>,
    /// Appends each reading to this file, as a line of JSON.
    #[arg(long)]
    log: Option<PathBuf>,
    /// Also counts the connections that the gateway tracks. Needs the access code.
    #[arg(long)]
    nat: bool,
    /// Only shows readings with events or losses.
    #[arg(long)]
    quiet: bool,
}

#[derive(Debug, Subcommand)]
enum SettingsCommand {
    /// Shows the settings of a page, with the values that they can have.
    Get {
        /// The page. `pages` lists them.
        page: Page,
    },
    /// Writes the settings of all pages to a file. Secrets are left out.
    Save {
        /// The file. It must not exist.
        file: PathBuf,
    },
    /// Compares two saved files, or a saved file with the gateway.
    Diff {
        /// The earlier file.
        before: PathBuf,
        /// The later file. The gateway's current settings if left out.
        after: Option<PathBuf>,
    },
    /// Changes settings back to what a saved file has. Does not restore lists and secrets.
    Restore {
        /// The file.
        file: PathBuf,
        /// Only restores this page.
        #[arg(long)]
        page: Option<Page>,
        /// Shows the changes without making them.
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        guard: GuardArgs,
    },
}

#[derive(Debug, Args)]
struct SetArgs {
    /// The page. `pages` lists them.
    page: Page,
    /// Settings as NAME=VALUE. `settings get` lists them.
    #[arg(required = true)]
    changes: Vec<String>,
    /// Shows the changes without making them.
    #[arg(long)]
    dry_run: bool,
    #[command(flatten)]
    guard: GuardArgs,
}

#[derive(Debug, Args)]
struct GuardArgs {
    /// Makes changes without watching the connection, even on pages that can cut it.
    #[arg(long)]
    no_guard: bool,
    /// Watches the connection after changes to any page.
    #[arg(long, conflicts_with = "no_guard")]
    guard: bool,
    /// Seconds that the connection has to survive a change.
    #[arg(long, value_name = "SECONDS")]
    hold: Option<u64>,
    /// Seconds that the connection can fail before a change is undone.
    #[arg(long, value_name = "SECONDS")]
    grace: Option<u64>,
}

#[derive(Debug, Args)]
struct FormArgs {
    /// The page. `pages` lists them.
    page: Page,
    /// Steps in order: NAME=VALUE fills in a field, and @NAME presses a button.
    #[arg(required = true)]
    steps: Vec<String>,
    /// Confirms buttons that do more than save settings.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Args)]
struct TestArgs {
    /// A name or an address.
    host: String,
    /// Prefers IPv6 for names. The gateway was seen to ignore this.
    #[arg(short = '6', long)]
    ipv6: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ResetTarget {
    /// Renews the public address. The Internet is gone for a moment.
    Address,
    /// Reconnects to the Internet. The Internet is gone for a moment.
    Connection,
    /// Restarts the gateway. The Internet is gone for some minutes.
    Restart,
    /// Sets the Wi-Fi settings back to the factory's, which turns the gateway's Wi-Fi on.
    WifiSettings,
    /// Sets the firewall settings back to the factory's, which turns IP Passthrough off.
    FirewallSettings,
    /// Sets everything back to the factory's, and restarts.
    Factory,
}

#[derive(Debug, Subcommand)]
enum AccessCodeCommand {
    /// Checks that the gateway accepts the configured code.
    Check,
    /// Changes the code to one that is read from the standard input. Does not update the configuration
    /// file.
    Change {
        /// Confirms the change.
        #[arg(long)]
        yes: bool,
    },
    /// Sets the code back to `default-access-code` of the configuration file. Does not need the current
    /// code.
    Reset {
        /// Confirms the change.
        #[arg(long)]
        yes: bool,
    },
}

/// The gateway's part of the network configuration file.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct GatewayConfig {
    ip: String,
    access_code: Option<String>,
    default_access_code: Option<String>,
}

impl GatewayConfig {
    fn read(path: &Path, key: &str) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("cannot read the configuration file {}", path.display()))?;
        let mut json: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("{} is not valid JSON", path.display()))?;
        let Some(value) = json.get_mut(key) else {
            bail!("{} has no key {key:?}", path.display());
        };
        // The error must not quote the code.
        serde_json::from_value(value.take())
            .ok()
            .with_context(|| format!("{key:?} in {} needs `ip` and `access-code`", path.display()))
    }
}

/// What commands need.
struct Session {
    gateway: Gateway,
    config: GatewayConfig,
    json: bool,
}

/// Runs a command.
///
/// # Errors
///
/// When the command fails.
pub async fn run(cli: Cli) -> Result<ExitCode> {
    // These need no gateway.
    match &cli.command {
        Command::Pages => {
            print::pages(cli.json)?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::Settings(SettingsCommand::Diff {
            before,
            after: Some(after),
        }) => {
            let diffs = commands::load_snapshot(before)?.diff(&commands::load_snapshot(after)?);
            print::snapshot_diffs(&diffs, cli.json)?;
            return Ok(ExitCode::SUCCESS);
        }
        _ => {}
    }

    let config = GatewayConfig::read(&cli.config, &cli.gateway_key)?;
    if let Command::Connection { seconds } = &cli.command {
        commands::connection(&config.ip, *seconds, cli.json).await?;
        return Ok(ExitCode::SUCCESS);
    }
    let code = config.access_code.clone().map(AccessCode::new);
    let mut gateway = Gateway::new(&config.ip, code)?;
    if !cli.no_saved_session {
        // Monitors run for long, and so do guarded changes. They would keep other commands waiting.
        let name = match &cli.command {
            Command::Monitor(_) => "monitor",
            Command::Set(SetArgs { dry_run: false, .. })
            | Command::Settings(SettingsCommand::Restore { dry_run: false, .. }) => "change",
            _ => "cli",
        };
        if let Some(path) = SessionStore::default_path(&config.ip, name) {
            let store = SessionStore::open(&path, || {
                print::note!(
                    "Waiting for another run of this tool to end, such as a guarded change or a monitor. \
                     --no-saved-session does not wait."
                );
            })?;
            gateway = gateway.with_session(store);
        }
    }
    if cli.retry_code {
        gateway.forget_rejection()?;
    }
    let context = Session {
        gateway,
        config,
        json: cli.json,
    };
    commands::run(context, cli.command).await
}

fn parse_change(text: &str) -> Result<Change> {
    let Some((name, value)) = text.split_once('=') else {
        bail!("{text:?} is not of the form NAME=VALUE");
    };
    Ok(Change::new(name.trim(), value))
}

fn parse_step(text: &str) -> Result<Step> {
    match text.strip_prefix('@') {
        Some(button) => Ok(Step::Press(button.to_owned())),
        None => parse_change(text)
            .map(Step::Set)
            .with_context(|| format!("{text:?} is neither NAME=VALUE nor @BUTTON")),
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
    fn changes_and_steps_are_parsed() {
        assert_eq!(parse_change("a=b=c").unwrap(), Change::new("a", "b=c"));
        assert_eq!(parse_change("a=").unwrap(), Change::new("a", ""));
        assert!(parse_change("a").is_err());
        assert_eq!(parse_step("@Save").unwrap(), Step::Press("Save".into()));
        assert!(parse_step("Save").is_err());
    }

    #[test]
    fn configuration_errors_do_not_quote_the_code() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("network.json");
        fs::write(&path, r#"{"gateway": {"ip": 1, "access-code": "s3cret"}}"#).unwrap();
        let error = format!("{:#}", GatewayConfig::read(&path, "gateway").unwrap_err());
        assert!(!error.contains("s3cret"), "{error}");
        assert!(GatewayConfig::read(&path, "other").is_err());
        fs::write(&path, r#"{"gateway": {"ip": "192.0.2.1"}}"#).unwrap();
        assert!(
            GatewayConfig::read(&path, "gateway")
                .unwrap()
                .access_code
                .is_none()
        );
    }
}
