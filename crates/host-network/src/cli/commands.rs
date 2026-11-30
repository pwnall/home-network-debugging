//! Commands that only read.

use std::future::{Future, pending, poll_fn};
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result, bail};
use connection_check::ConnectionCheck;
use host_network::ethernet::Ethernet;
use host_network::facts::Facts;
use host_network::health::{Severity, judge};
use host_network::kernel::{EventOptions, Kernel};
use host_network::ping::{PingOptions, ping};
use host_network::resolver::Resolver;
use host_network::trace::{TraceOptions, trace};
use host_network::wifi::{InterfaceKind, Wifi};
use host_network::{Error, Layout, Manager};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::Notify;

use super::counters::{Follower, Reader};
use super::{Command, Context, PROBLEM, PingArgs, WatchArgs, WifiCommand, changes, events};
use super::{output, print};

/// How often the parts of the connection are checked.
const WATCH_POLL: Duration = Duration::from_secs(1);

pub async fn run(context: &Context, command: Command) -> Result<ExitCode> {
    let json = context.json;
    match command {
        Command::Status => print::status(&read(context).await, json)?,
        Command::Health { all } => return health(context, all).await,
        Command::Show { adapter } => show(context, &adapter).await?,
        Command::Counters { adapter, every } => counters(context, &adapter, every).await?,
        Command::Routes { all } => {
            let kernel = Kernel::open()?;
            print::routes(&kernel.routes().await?, &kernel.rules().await?, all, json)?;
        }
        Command::Path {
            address,
            interface,
            from,
        } => {
            let interface = interface.map(|name| context.interface(&name));
            let path = Kernel::open()?
                .path_to(address, interface.as_deref(), from)
                .await?;
            print::path(&path, json)?;
            return Ok(success(path.path().is_some()));
        }
        Command::Neighbors => print::neighbors(&Kernel::open()?.neighbors().await?, json)?,
        Command::Dns => print::dns(&Resolver::connect().await?.state().await?, json)?,
        Command::Lookup {
            name,
            interface,
            mdns,
            fresh,
        } => {
            lookup(context, &name, interface.as_deref(), mdns, fresh).await?;
        }
        Command::Services { seconds } => {
            let resolver = Resolver::connect().await?;
            let found = resolver.browse_mdns(Duration::from_secs(seconds)).await?;
            print::services(&found, json)?;
        }
        Command::Ping(args) => return run_ping(context, &args).await,
        Command::Trace { address, interface } => {
            let options = TraceOptions {
                interface: interface.map(|name| context.interface(&name)),
                ..TraceOptions::default()
            };
            print::trace(&trace(address, &options).await?, json)?;
        }
        Command::Watch(args) => watch(context, &args).await?,
        Command::Wifi(WifiCommand::Status) => {
            return Ok(success(print::wifi_status(&read(context).await, json)?));
        }
        Command::Wifi(WifiCommand::List { scan, network }) => {
            wifi_list(context, scan, network.as_deref()).await?;
        }
        changing => return changes::run(context, changing).await,
    }
    Ok(ExitCode::SUCCESS)
}

fn success(good: bool) -> ExitCode {
    if good {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

async fn read(context: &Context) -> Facts {
    Facts::read(context.layout.clone()).await
}

async fn health(context: &Context, all: bool) -> Result<ExitCode> {
    let mut facts = read(context).await;
    facts.ask().await;
    let findings = judge(&facts);
    print::findings(&findings, all, context.json)?;
    let mut severities = findings.iter().map(|finding| finding.severity);
    Ok(match severities.any(|one| one == Severity::Problem) {
        true => ExitCode::from(PROBLEM),
        false => ExitCode::SUCCESS,
    })
}

async fn show(context: &Context, adapter: &str) -> Result<()> {
    let interface = context.interface(adapter);
    let mut facts = read(context).await;
    ensure_there(&facts, &interface)?;
    let driver = Ethernet::open().and_then(|ethernet| ethernet.driver(&interface));
    let driver = driver
        .map_err(|error| facts.unread.push(error.chain()))
        .ok();
    print::adapter(&facts, &interface, driver.as_ref(), context.json)
}

/// Fails if there is no such adapter, or if that is not known.
fn ensure_there(facts: &Facts, interface: &str) -> Result<()> {
    if facts.adapter(interface).is_some() || facts.device(interface).is_some() {
        return Ok(());
    }
    if facts.adapters.is_none() {
        bail!("cannot list the adapters: {}", facts.unread.join(". "));
    }
    bail!(Error::NoSuchAdapter(interface.to_owned()))
}

async fn counters(context: &Context, adapter: &str, every: Option<u64>) -> Result<()> {
    let interface = context.interface(adapter);
    let reader = Reader::open(&interface)?;
    let first = reader.read().await?;
    let Some(every) = every else {
        return print::counters(&first.values, first.unread.as_deref(), context.json);
    };
    let every = Duration::from_secs(every.max(1));
    let mut follower = Follower::new(first, Instant::now());
    let mut end = std::pin::pin!(end()?);
    loop {
        tokio::select! {
            () = tokio::time::sleep(every) => {}
            () = &mut end => return Ok(()),
        }
        let reading = reader.read().await;
        let time = SystemTime::now();
        if let Some(event) = follower.next(reading, Instant::now()) {
            events::counters(&interface, &event, time, context.json)?;
        }
    }
}

async fn lookup(
    context: &Context,
    name: &str,
    interface: Option<&str>,
    mdns: bool,
    fresh: bool,
) -> Result<()> {
    let index = match interface {
        None => None,
        Some(interface) => {
            let interface = context.interface(interface);
            Some(Kernel::open()?.adapter(&interface).await?.index)
        }
    };
    let resolver = Resolver::connect().await?;
    let local = name
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .ends_with(".local");
    let found = if mdns || local {
        resolver.lookup_mdns(name, index, None).await?
    } else if fresh {
        resolver.lookup_uncached(name, index, None).await?
    } else {
        resolver.lookup(name, index, None).await?
    };
    print::lookup(&found, context.json)
}

async fn run_ping(context: &Context, args: &PingArgs) -> Result<ExitCode> {
    let options = PingOptions {
        count: args.count,
        interval: Duration::from_millis(args.every),
        timeout: Duration::from_millis(args.timeout),
        size: args.size,
        interface: args
            .interface
            .as_deref()
            .map(|name| context.interface(name)),
        dont_fragment: args.whole,
        ..PingOptions::default()
    };
    let (end, not_written) = (end()?, Notify::new());
    let stop = async {
        tokio::select! {
            () = end => {}
            () = not_written.notified() => {}
        }
    };
    let mut problem = None;
    let running = ping(args.address, &options, stop, |event| {
        if let Err(error) = events::ping(event, args.verbose, context.json) {
            problem.get_or_insert(error);
            not_written.notify_one();
        }
    });
    let summary = running.await?;
    if let Some(error) = problem {
        return Err(error);
    }
    events::ping_summary(&summary, context.json)?;
    Ok(success(summary.received > 0 || summary.sent == 0))
}

async fn wifi_list(context: &Context, scan: bool, network: Option<&str>) -> Result<()> {
    let wifi = Wifi::open()?;
    let mut all = Vec::new();
    for interface in wifi.interfaces().await? {
        if interface.kind != InterfaceKind::Station || interface.name.is_empty() {
            continue;
        }
        if scan {
            Manager::connect().await?.scan(&interface.name).await?;
        }
        all.extend(wifi.scan_results(interface.index).await?);
    }
    if let Some(network) = network {
        let ssid = context
            .layout
            .network(network)
            .map_or(network, |known| known.ssid.as_str());
        all.retain(|point| point.ssid.as_deref() == Some(ssid));
    }
    print::access_points(&all, context.json)
}

/// What has to work, in the order in which it fails: the devices that this computer is connected to, the
/// router, and the Internet.
pub fn connection_checks(layout: &Layout) -> Vec<ConnectionCheck> {
    let http = |address: IpAddr| SocketAddr::new(address, 80);
    let mut checks: Vec<_> = layout
        .ports
        .iter()
        .filter_map(|port| {
            let name = port.leads_to.as_deref()?;
            let address = http(port.device?);
            Some(ConnectionCheck::device(
                name,
                address,
                Some(&port.interface),
            ))
        })
        .collect();
    if let Some(router) = layout.router {
        checks.push(ConnectionCheck::device("router", http(router), None));
    }
    checks.extend(ConnectionCheck::internet());
    checks
}

/// Whether something accepts TCP connections, for each of them.
pub fn tcp_checks(addresses: &[SocketAddr]) -> Vec<ConnectionCheck> {
    let checks = addresses.iter();
    checks
        .map(|address| ConnectionCheck::device(address.to_string(), *address, None))
        .collect()
}

async fn watch(context: &Context, args: &WatchArgs) -> Result<()> {
    let checks = match &args.check[..] {
        [] => connection_checks(&context.layout),
        addresses => tcp_checks(addresses),
    };
    let mut changes = connection_check::follow(checks, WATCH_POLL);
    let mut kernel_events = if args.no_events {
        None
    } else {
        Some(Kernel::open()?.events(EventOptions::default()).await?)
    };
    let mut end = std::pin::pin!(end()?);
    let mut limit = std::pin::pin!(async {
        match args.seconds {
            Some(seconds) => tokio::time::sleep(Duration::from_secs(seconds)).await,
            None => pending().await,
        }
    });
    loop {
        let next_event = async {
            match &mut kernel_events {
                Some(events) => events.next().await,
                None => pending().await,
            }
        };
        tokio::select! {
            () = &mut end => return Ok(()),
            () = &mut limit => return Ok(()),
            Some(change) = changes.recv() => events::connection(&change, context.json)?,
            event = next_event => {
                let event = event.context("cannot follow the kernel's changes")?;
                events::kernel(&event, context.json)?;
            }
        }
    }
}

/// Completes when somebody wants the program to end, or nobody reads its output any more.
fn end() -> Result<impl Future<Output = ()>> {
    let signal = stop_signal()?;
    Ok(async {
        tokio::select! {
            () = signal => {}
            () = output::no_reader() => {}
        }
    })
}

/// Completes when somebody wants the program to end.
pub fn stop_signal() -> Result<impl Future<Output = ()>> {
    let mut signals = vec![
        signal(SignalKind::interrupt())?,
        signal(SignalKind::terminate())?,
        signal(SignalKind::quit())?,
    ];
    // `nohup` starts programs like this, so that they outlive their terminal.
    if !is_ignored(SignalKind::hangup()) {
        signals.push(signal(SignalKind::hangup())?);
    }
    Ok(poll_fn(move |context| {
        let mut signals = signals.iter_mut();
        match signals.any(|signal| signal.poll_recv(context).is_ready()) {
            true => Poll::Ready(()),
            false => Poll::Pending,
        }
    }))
}

/// Keeps Ctrl-Z from stopping the program. A guard has work to do.
pub fn no_pause() -> Result<()> {
    // It has no other effect as soon as somebody asked for it once.
    let _ = signal(SignalKind::from_raw(libc::SIGTSTP))?;
    Ok(())
}

/// Whether the program was started so that a signal has no effect.
fn is_ignored(signal: SignalKind) -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut lines = status.lines();
    let ignored = lines.find_map(|line| line.strip_prefix("SigIgn:"));
    let ignored = ignored.and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok());
    let bit = signal.as_raw_value() - 1;
    ignored.is_some_and(|mask| mask >> bit & 1 == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapters_are_only_missing_if_that_is_known() {
        let mut facts = Facts::default();
        facts.unread.push("the kernel is silent".to_owned());
        let error = ensure_there(&facts, "eth1").unwrap_err();
        let wanted = "cannot list the adapters: the kernel is silent";
        assert_eq!(error.to_string(), wanted);
        facts.adapters = Some(Vec::new());
        let error = ensure_there(&facts, "eth1").unwrap_err();
        assert!(matches!(
            error.downcast_ref(),
            Some(Error::NoSuchAdapter(_))
        ));
    }

    #[test]
    fn everything_in_the_layout_is_watched() {
        let layout = Layout::parse(
            r#"{
                "primary": {
                    "eth-main": { "interface": "eth1", "ip": "192.0.2.2" },
                    "eth-spare": { "interface": "eth2", "ip": "198.51.100.2" }
                },
                "switch": { "ip": "192.0.2.1" },
                "router": { "ip": "203.0.113.1" }
            }"#,
        );
        let checks = connection_checks(&layout.unwrap());
        let names: Vec<_> = checks.iter().map(|check| check.name.as_str()).collect();
        assert_eq!(names, ["switch", "router", "IPv4", "IPv6", "DNS"]);
    }
}
