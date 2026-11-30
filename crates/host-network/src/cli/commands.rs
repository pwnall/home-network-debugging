//! Commands that only read.

use std::collections::BTreeMap;
use std::future::{Future, pending};
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use connection_check::ConnectionCheck;
use host_network::ethernet::Ethernet;
use host_network::facts::Facts;
use host_network::health::{Severity, judge};
use host_network::kernel::{Counters, EventOptions, Kernel};
use host_network::ping::{PingOptions, ping};
use host_network::resolver::Resolver;
use host_network::trace::{TraceOptions, trace};
use host_network::wifi::Wifi;
use host_network::{Error, Layout, Manager};

use super::{Command, Context, PingArgs, WifiCommand, changes, print};

/// How often the parts of the connection are checked.
const WATCH_POLL: Duration = Duration::from_secs(1);

pub async fn run(context: &Context, command: Command) -> Result<ExitCode> {
    let json = context.json;
    match command {
        Command::Properties => print::properties(json)?,
        Command::Status => {
            let facts = Facts::read(context.layout.clone()).await;
            print::status(&facts, json)?;
        }
        Command::Health { all } => {
            let findings = judge(&Facts::read(context.layout.clone()).await);
            print::findings(&findings, all, json)?;
            if findings
                .iter()
                .any(|finding| finding.severity == Severity::Problem)
            {
                return Ok(ExitCode::from(2));
            }
        }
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
            if path.path().is_none() {
                return Ok(ExitCode::FAILURE);
            }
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
        Command::Watch { seconds, no_events } => watch(context, seconds, !no_events).await?,
        Command::Wifi(WifiCommand::Status) => {
            let facts = Facts::read(context.layout.clone()).await;
            print::wifi_status(&facts, json)?;
        }
        Command::Wifi(WifiCommand::List { scan, network }) => {
            wifi_list(context, scan, network.as_deref()).await?;
        }
        changing => return changes::run(context, changing).await,
    }
    Ok(ExitCode::SUCCESS)
}

async fn show(context: &Context, adapter: &str) -> Result<()> {
    let interface = context.interface(adapter);
    let facts = Facts::read(context.layout.clone()).await;
    if facts.adapter(&interface).is_none() && facts.device(&interface).is_none() {
        bail!(Error::NoSuchAdapter(interface));
    }
    let ethernet = Ethernet::open()?;
    let driver = ethernet.driver(&interface).ok();
    print::adapter(&facts, &interface, driver.as_ref(), context.json)
}

async fn counters(context: &Context, adapter: &str, every: Option<u64>) -> Result<()> {
    let interface = context.interface(adapter);
    let kernel = Kernel::open()?;
    let ethernet = Ethernet::open()?;
    let read = async || -> Result<BTreeMap<String, u64>> {
        let adapter = kernel.adapter(&interface).await?;
        let mut all = named(adapter.counters.as_ref())?;
        // Drivers have more, some with the same names.
        for (name, value) in ethernet.counters(&adapter.name).unwrap_or_default() {
            all.insert(format!("driver.{name}"), value);
        }
        Ok(all)
    };
    let mut before = read().await?;
    let Some(every) = every else {
        return print::counters(&before, context.json);
    };
    let mut stop = std::pin::pin!(stop_signal()?);
    loop {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(every.max(1))) => {}
            () = &mut stop => return Ok(()),
        }
        let now = read().await?;
        let changed: BTreeMap<_, _> = now
            .iter()
            .filter_map(|(name, value)| {
                let more = value.saturating_sub(before.get(name).copied().unwrap_or_default());
                (more > 0).then(|| (name.clone(), more))
            })
            .collect();
        print::counter_changes(&changed, context.json)?;
        before = now;
    }
}

fn named(counters: Option<&Counters>) -> Result<BTreeMap<String, u64>> {
    let Some(counters) = counters else {
        return Ok(BTreeMap::new());
    };
    Ok(serde_json::from_value(serde_json::to_value(counters)?)?)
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
    let stop = stop_signal()?;
    let summary = ping(args.address, &options, stop, |event| {
        print::ping_event(event, args.verbose, context.json);
    });
    let summary = summary.await?;
    print::ping_summary(&summary, context.json)?;
    Ok(if summary.received == 0 && summary.sent > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

async fn wifi_list(context: &Context, scan: bool, network: Option<&str>) -> Result<()> {
    let wifi = Wifi::open()?;
    let mut all = Vec::new();
    for interface in wifi.interfaces().await? {
        let station = interface.kind == host_network::wifi::InterfaceKind::Station;
        if !station || interface.name.is_empty() {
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

async fn watch(context: &Context, seconds: Option<u64>, events: bool) -> Result<()> {
    let checks = connection_checks(&context.layout);
    let mut changes = connection_check::follow(checks, WATCH_POLL);
    let mut kernel_events = if events {
        Some(Kernel::open()?.events(EventOptions::default()).await?)
    } else {
        None
    };
    let mut stop = std::pin::pin!(stop_signal()?);
    let mut limit = std::pin::pin!(async {
        match seconds {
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
            () = &mut stop => return Ok(()),
            () = &mut limit => return Ok(()),
            Some(change) = changes.recv() => print::connection_change(&change, context.json),
            event = next_event => {
                print::event(&event.context("cannot follow the kernel's changes")?, context.json);
            }
        }
    }
}

/// Ends when somebody wants the program to end.
pub fn stop_signal() -> Result<impl Future<Output = ()>> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
