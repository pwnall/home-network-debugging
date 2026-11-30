//! Command-line interface of the CM3000 library.

mod print;

use std::cell::Cell;
use std::fs::{File, TryLockError};
use std::io::{BufRead, IsTerminal, Read, stdin};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::builder::{PossibleValuesParser, TypedValueParser};
use clap::{Args, Parser, Subcommand, ValueEnum};
use netgear_cm3000_config::{Action, Credentials, Error, Modem, Page, Password};
use serde_json::Value;

/// Reads and configures the Netgear CM3000 cable modem, which is retired.
#[derive(Debug, Parser)]
#[command(
    version,
    after_help = "\
Nothing was verified on hardware since the tool was rewritten, as the modem is not in use any more. No record \
says that any of the changes ever worked. The modem does not show whether it made a change, so the tool cannot \
tell either.

Exit status: 0 when a page was read. 1 when that failed, or when a change failed and was not sent. 2 for wrong \
arguments. 3 when a change was sent, and the modem did not answer as expected. 4 when a change was sent, and the \
modem answered, which does not mean that it made it."
)]
struct Cli {
    /// The network configuration file, with `ip`, `username` and `password` under `modem`.
    #[arg(short, long, global = true, default_value = "data/network.json")]
    config: PathBuf,

    /// Prints one JSON document instead of text, also when a change was sent. Errors stay text.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Shows the state of the connection, and the modem's address.
    Status,
    /// Shows signal levels and channels.
    Docsis,
    /// Shows the event log.
    Logs,
    /// Shows a page as the modem sent it. Can have secrets. Does not log in to show the login page.
    Show {
        /// The page.
        #[arg(value_parser = pages(), ignore_case = true)]
        page: Page,
    },

    /// Restarts the modem.
    Reboot(Confirmation),
    /// Erases all settings of the modem, and restarts it.
    FactoryReset(Confirmation),
    /// Sets where the modem starts to look for a channel. Only for values that the provider asks for.
    SetFrequency {
        /// The frequency in Hz.
        hz: u32,
        #[command(flatten)]
        confirmation: Confirmation,
    },
    /// Switches port aggregation (LACP) on LAN ports 1 and 2. Port 2 can stop passing traffic.
    SetLacp {
        /// The new state.
        state: OnOff,
        #[command(flatten)]
        confirmation: Confirmation,
    },
    /// Changes the password to one of 6 to 32 ASCII characters that is read from the standard input. Switches
    /// password recovery off. Does not update the configuration file.
    SetPassword(Confirmation),
}

fn pages() -> impl TypedValueParser<Value = Page> {
    PossibleValuesParser::new(Page::ALL.iter().map(|page| page.name()))
        .try_map(|name| name.parse::<Page>())
}

#[derive(Debug, Args)]
struct Confirmation {
    /// Confirms the change.
    #[arg(long)]
    yes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OnOff {
    On,
    Off,
}

impl Command {
    /// What a change can do, and whether it is confirmed. `None` if this is not a change.
    const fn risk(&self) -> Option<(&Confirmation, &'static str)> {
        Some(match self {
            Self::Status | Self::Docsis | Self::Logs | Self::Show { .. } => return None,
            Self::Reboot(confirmation) => (
                confirmation,
                "interrupts the Internet connection and the modem's Ethernet ports",
            ),
            Self::FactoryReset(confirmation) => (
                confirmation,
                "erases all settings, and interrupts the Internet connection",
            ),
            Self::SetFrequency { confirmation, .. } => (
                confirmation,
                "can keep the modem from connecting to the provider",
            ),
            Self::SetLacp { confirmation, .. } => (
                confirmation,
                "can cut off what is plugged into the modem's LAN port 2, or into both ports",
            ),
            Self::SetPassword(confirmation) => (
                confirmation,
                "changes the password, and switches password recovery off",
            ),
        })
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    run(Cli::parse()).await.unwrap_or_else(|error| {
        print::note(&format!("Error: {error:#}"));
        ExitCode::FAILURE
    })
}

async fn run(cli: Cli) -> Result<ExitCode> {
    if let Some((confirmation, risk)) = cli.command.risk() {
        ensure!(confirmation.yes, "this {risk}. Confirm with --yes");
    }
    let mut config = open_config(&cli.config)?;
    let (host, credentials) = read_config(&mut config, &cli.config)?;
    let mut modem = Modem::new(&host, credentials)?;
    let action = match cli.command {
        Command::Status => return view(modem.dashboard().await, cli.json, print::dashboard),
        Command::Docsis => return view(modem.docsis().await, cli.json, print::docsis),
        Command::Logs => {
            return view(modem.event_log().await, cli.json, |entries, json| {
                print::event_log(entries, json)
            });
        }
        Command::Show { page } => {
            let shown = modem.read(page).await?;
            print::page(&shown, page, cli.json)?;
            ensure!(
                (200..300).contains(&shown.http_status),
                "the modem answered with HTTP status {}",
                shown.http_status
            );
            return Ok(ExitCode::SUCCESS);
        }
        Command::Reboot(_) => Action::Reboot,
        Command::FactoryReset(_) => Action::FactoryReset,
        Command::SetFrequency { hz, .. } => Action::SetStartFrequency { hz },
        Command::SetLacp { state, .. } => Action::SetLacp {
            on: state == OnOff::On,
        },
        Command::SetPassword(_) => Action::SetPassword {
            new: new_password()?,
        },
    };
    change(&mut modem, &action, cli.json).await
}

fn view<T>(
    view: netgear_cm3000_config::Result<T>,
    json: bool,
    print: fn(&T, bool) -> Result<()>,
) -> Result<ExitCode> {
    let view = view?;
    print::note(
        "Note: how this tool reads the modem's pages could not be verified since it was rewritten. Compare \
         with the web pages.",
    );
    print(&view, json)?;
    Ok(ExitCode::SUCCESS)
}

async fn change(modem: &mut Modem, action: &Action, json: bool) -> Result<ExitCode> {
    let sending = Cell::new(false);
    let stop = stop_signal()?;
    let submit = modem.submit(action, || {
        sending.set(true);
        print::sending(action);
    });
    let error = tokio::select! {
        biased;
        result = submit => match result {
            Ok(sent) => {
                print::sent(action, sent, json);
                return Ok(ExitCode::from(4));
            }
            Err(error @ Error::Unclear { .. }) => error.into(),
            Err(error) => return Err(error).context("this was not sent"),
        },
        () = stop => {
            ensure!(sending.get(), "stopped before the change was sent");
            anyhow!("stopped before the modem answered, so it is not known whether it did it")
        }
    };
    print::unclear(action, &error, json);
    Ok(ExitCode::from(3))
}

/// Ends when the program is told to stop. Signals count from the time of the call.
fn stop_signal() -> Result<impl Future<Output = ()>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let mut hangup = signal(SignalKind::hangup())?;
        Ok(async move {
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = terminate.recv() => {}
                _ = hangup.recv() => {}
            }
        })
    }
    #[cfg(not(unix))]
    Ok(async {
        let _ = tokio::signal::ctrl_c().await;
    })
}

/// Opens the configuration file, and waits for other runs that use it. The modem gives out new form numbers and
/// cookies with each page, so a run must not request one while another is about to submit a form.
fn open_config(path: &Path) -> Result<File> {
    let file = File::open(path)
        .with_context(|| format!("cannot read the configuration file {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => return Ok(file),
        Err(TryLockError::WouldBlock) => {
            print::note("Waiting for another run of this tool.");
            file.lock()
        }
        Err(TryLockError::Error(error)) => Err(error),
    }
    .with_context(|| format!("cannot lock the configuration file {}", path.display()))?;
    Ok(file)
}

/// The modem's address and credentials. Errors must not quote them.
fn read_config(file: &mut File, path: &Path) -> Result<(String, Credentials)> {
    let mut text = String::new();
    file.read_to_string(&mut text)
        .with_context(|| format!("cannot read the configuration file {}", path.display()))?;
    let json: Value = serde_json::from_str(&text)
        .with_context(|| format!("{} is not valid JSON", path.display()))?;
    let Some(modem) = json.get("modem") else {
        bail!("{} has no key \"modem\"", path.display());
    };
    let value = |name| match modem.get(name) {
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => bail!(
            "\"{name}\" under \"modem\" in {} is not text",
            path.display()
        ),
        None => bail!("\"modem\" in {} has no \"{name}\"", path.display()),
    };
    Ok((
        value("ip")?,
        Credentials::new(value("username")?, Password::new(value("password")?)),
    ))
}

fn new_password() -> Result<Password> {
    let input = stdin().lock();
    if !input.is_terminal() {
        return piped_password(input);
    }
    print::note("Type the new password twice, each time with Enter. The terminal shows it.");
    typed_password(input)
}

/// Far more than a password needs.
const MAX_INPUT_BYTES: u64 = 1000;

fn piped_password(input: impl BufRead) -> Result<Password> {
    let mut text = String::new();
    input
        .take(MAX_INPUT_BYTES + 1)
        .read_to_string(&mut text)
        .context("cannot read the new password from the standard input")?;
    ensure!(
        text.len() as u64 <= MAX_INPUT_BYTES,
        "the standard input has more than a password"
    );
    Ok(Password::new(text.trim_end_matches(['\r', '\n'])))
}

/// The password of somebody who can mistype it.
fn typed_password(mut input: impl BufRead) -> Result<Password> {
    let mut line = || {
        let mut line = String::new();
        (&mut input)
            .take(MAX_INPUT_BYTES)
            .read_line(&mut line)
            .context("cannot read the new password from the terminal")?;
        anyhow::Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    };
    let (first, second) = (line()?, line()?);
    ensure!(first == second, "the two passwords are not the same");
    Ok(Password::new(first))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn arguments_are_consistent() {
        Cli::command().debug_assert();
    }

    fn parse(args: &str) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(["tool"].into_iter().chain(args.split_whitespace()))
    }

    #[test]
    fn states_are_explicit() {
        for (args, expected) in [("on", OnOff::On), ("off --yes", OnOff::Off)] {
            match parse(&format!("set-lacp {args}")).unwrap().command {
                Command::SetLacp { state, .. } => assert_eq!(state, expected),
                other => panic!("{other:?}"),
            }
        }
        for args in ["", "true", "1", "--yes"] {
            assert!(parse(&format!("set-lacp {args}")).is_err(), "{args}");
        }
    }

    #[test]
    fn options_can_follow_the_command() {
        let cli = parse("status -c other.json --json").unwrap();
        assert!(cli.json);
        assert_eq!(cli.config, Path::new("other.json"));
    }

    #[test]
    fn every_page_can_be_named() {
        let help = Cli::command()
            .find_subcommand_mut("show")
            .unwrap()
            .render_long_help()
            .to_string();
        for page in Page::ALL {
            assert!(parse(&format!("show {page}")).is_ok(), "{page}");
            assert!(help.contains(page.name()), "{page}");
        }
        assert!(parse("show http://192.0.2.1/").is_err());
    }

    #[test]
    fn passwords_are_read_in_full() {
        let long = "x".repeat(1000);
        for (input, expected) in [
            ("made-up", "made-up"),
            ("made-up\r\n", "made-up"),
            (" made-up \n\n", " made-up "),
            ("two\nlines\n", "two\nlines"),
            (&long, &long),
        ] {
            let password = piped_password(input.as_bytes()).unwrap();
            assert_eq!(password, Password::new(expected));
        }
        // The end is not cut off, which would hide the second line.
        let long = format!("made-up{}other", "\n".repeat(1200));
        assert!(piped_password(long.as_bytes()).is_err());
        assert!(piped_password(&b"made-up\xff"[..]).is_err());
    }

    #[test]
    fn typed_passwords_are_compared() {
        let typed = |input: &'static str| typed_password(input.as_bytes());
        assert_eq!(
            typed("made-up\nmade-up\n").unwrap(),
            Password::new("made-up")
        );
        for input in ["made-up\nmade-uq\n", "made-up\n", "made-up\n\n"] {
            let error = typed(input).unwrap_err().to_string();
            assert!(
                error.contains("not the same") && !error.contains("made"),
                "{error}"
            );
        }
    }

    #[test]
    fn every_change_needs_a_confirmation() {
        for args in [
            "reboot",
            "factory-reset",
            "set-frequency 525000000",
            "set-lacp on",
            "set-password",
        ] {
            let command = parse(args).unwrap().command;
            assert!(matches!(command.risk(), Some((confirmation, _)) if !confirmation.yes));
            let command = parse(&format!("{args} --yes")).unwrap().command;
            assert!(matches!(command.risk(), Some((confirmation, _)) if confirmation.yes));
        }
    }
}
