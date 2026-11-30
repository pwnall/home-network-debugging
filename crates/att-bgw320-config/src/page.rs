//! The pages of the gateway's web interface.
//!
//! Only these pages are ever requested. Some other addresses act on a plain `GET`, such as
//! `crestart.ha`, `wrestart.ha` and `vrestart.ha` (restart the WAN, Wi-Fi and voice lines), so the
//! library does not follow arbitrary links.

use std::fmt;
use std::str::FromStr;

/// Whether reading a page needs a login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Anybody on the LAN can read the page.
    Open,
    /// Reading the page needs the access code.
    Protected,
}

/// What a page is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Shows the state of the gateway.
    Status,
    /// Changes settings.
    Settings,
    /// Runs actions.
    Actions,
}

macro_rules! pages {
    ($($variant:ident, $name:literal, $access:ident, $purpose:ident, $title:literal;)*) => {
        /// A page of the gateway's web interface.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Page {
            $(#[doc = $title] $variant,)*
        }

        impl Page {
            /// Every page.
            pub const ALL: &[Page] = &[$(Page::$variant),*];

            /// The name in the page's address, without the `.ha` suffix.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Page::$variant => $name),* }
            }

            /// The title in the gateway's menus.
            #[must_use]
            pub const fn title(self) -> &'static str {
                match self { $(Page::$variant => $title),* }
            }

            /// Whether reading the page needs a login.
            #[must_use]
            pub const fn access(self) -> Access {
                match self { $(Page::$variant => Access::$access),* }
            }

            /// What the page is for.
            #[must_use]
            pub const fn purpose(self) -> Purpose {
                match self { $(Page::$variant => Purpose::$purpose),* }
            }
        }
    };
}

pages! {
    Home, "home", Open, Status, "Device Status";
    SysInfo, "sysinfo", Open, Status, "System Information";
    Devices, "devices", Open, Status, "Device List";
    AccessCode, "routerpasswd", Protected, Actions, "Access Code";
    RemoteAccess, "remoteaccess", Protected, Actions, "Remote Access";
    Restart, "restart", Protected, Actions, "Restart Device";
    BroadbandStatus, "broadbandstatistics", Open, Status, "Broadband Status";
    BroadbandConfig, "broadbandconfig", Protected, Settings, "Broadband Configure";
    Fiber, "fiberstat", Open, Status, "Fiber Status";
    LanStatus, "lanstatistics", Open, Status, "Home Network Status";
    EthernetConfig, "etherlan", Protected, Settings, "Home Network Configure";
    Ipv6, "ip6lan", Protected, Settings, "IPv6";
    WifiBasic, "wconfig_unified", Protected, Settings, "Wi-Fi, basic options";
    WifiAdvanced, "wconfig", Protected, Settings, "Wi-Fi, advanced options";
    WifiMacFilter, "wmacauth", Protected, Settings, "Wi-Fi MAC Filtering";
    Dhcp, "dhcpserver", Protected, Settings, "Subnets & DHCP";
    IpAllocation, "ipalloc", Protected, Settings, "IP Allocation";
    Voice, "voice", Open, Status, "Voice Status";
    VoiceConfig, "voiceconfig", Protected, Actions, "Voice Line Details";
    VoiceStatistics, "voicestat", Open, Status, "Voice Call Statistics";
    Firewall, "firewall", Open, Status, "Firewall Status";
    PacketFilter, "packetfilter", Protected, Settings, "Packet Filter";
    AppHosting, "apphosting", Protected, Settings, "NAT/Gaming";
    CustomServices, "services", Protected, Settings, "Custom Services";
    PublicSubnetHosts, "pshosts", Protected, Settings, "Public Subnet Hosts";
    IpPassthrough, "ippass", Protected, Settings, "IP Passthrough";
    FirewallAdvanced, "dosprotect", Protected, Settings, "Firewall Advanced";
    Diagnostics, "diag", Open, Actions, "Troubleshoot";
    DiagEthernet, "etherdiag", Open, Status, "Ethernet Diagnostics";
    DiagAuthentication, "authdiag", Open, Status, "Authentication Diagnostics";
    DiagIp, "ipdiag", Open, Status, "IP Diagnostics";
    DiagDns, "dnsdiag", Open, Status, "DNS Diagnostics";
    SpeedTest, "speed", Protected, Actions, "Speed Test";
    Logs, "logs", Open, Status, "Logs";
    Update, "update", Protected, Actions, "Update";
    Resets, "reset", Protected, Actions, "Resets";
    Syslog, "syslog", Protected, Settings, "Syslog";
    EventNotifications, "events", Protected, Settings, "Event Notifications";
    NatTable, "nattable", Protected, Status, "NAT Table";
    SiteMap, "sitemap", Open, Status, "Site Map";
    Login, "login", Open, Actions, "Login";
}

impl Page {
    /// The page's address on the gateway.
    #[must_use]
    pub fn path(self) -> String {
        format!("/cgi-bin/{}.ha", self.name())
    }

    /// The page that an address on the gateway leads to. Addresses with a query are not pages.
    #[must_use]
    pub fn from_path(path: &str) -> Option<Page> {
        path.strip_prefix("/cgi-bin/")?
            .strip_suffix(".ha")?
            .parse()
            .ok()
    }

    /// Pages with settings worth saving in a snapshot.
    pub fn settings() -> impl Iterator<Item = Page> {
        Page::ALL
            .iter()
            .copied()
            .filter(|page| page.purpose() == Purpose::Settings)
    }

    /// Whether a wrong setting on this page can cut this computer off from the gateway or the
    /// Internet. Changes to these pages are made under a [`Guard`](crate::guard::Guard).
    #[must_use]
    pub const fn can_cut_connection(self) -> bool {
        matches!(
            self,
            Page::BroadbandConfig
                | Page::EthernetConfig
                | Page::Ipv6
                | Page::Dhcp
                | Page::IpAllocation
                | Page::PacketFilter
                | Page::PublicSubnetHosts
                | Page::IpPassthrough
                | Page::FirewallAdvanced
        )
    }
}

impl fmt::Display for Page {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl serde::Serialize for Page {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

/// The error for a name that is not a page.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a page of the gateway. `pages` lists them")]
pub struct NoSuchPage(pub String);

impl FromStr for Page {
    type Err = NoSuchPage;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        let name = name.trim().trim_end_matches(".ha");
        Page::ALL
            .iter()
            .copied()
            .find(|page| page.name().eq_ignore_ascii_case(name))
            .ok_or_else(|| NoSuchPage(name.to_owned()))
    }
}

/// What pressing a button can do to the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    /// Only reads, or only changes what the gateway displays.
    Harmless,
    /// Saves settings.
    Changes,
    /// Discards counters, logs or sessions, which cannot be brought back.
    Discards,
    /// Interrupts the Internet connection or restarts something.
    Disrupts,
    /// Erases settings, opens the gateway to others, or replaces its software.
    Dangerous,
}

/// What pressing `button` on `page` can do. Unknown buttons count as [`Risk::Changes`].
#[must_use]
pub fn button_risk(page: Page, button: &str) -> Risk {
    use Page as P;
    match (page, button) {
        (_, "Cancel" | "Return" | "Details")
        | (
            P::Diagnostics,
            "Ping" | "Trace" | "Lookup" | "RunFullDiagnostics" | "EthDetails" | "AuthDetails"
            | "IPDetails" | "DNSDetails",
        )
        | (P::Home, "Sysinfo")
        | (P::NatTable | P::Logs, "Update")
        | (P::Logs, "Save") => Risk::Harmless,

        (P::BroadbandStatus | P::LanStatus | P::Logs | P::Devices, "Clear") => Risk::Discards,

        (P::Home, _)
        | (P::NatTable, "Reset")
        | (P::SpeedTest, "run")
        | (P::Restart, "Restart")
        | (P::Resets, "ResetIP" | "ResetConn" | "Restart")
        | (P::VoiceConfig, _) => Risk::Disrupts,

        (P::Resets | P::Update, _)
        | (P::RemoteAccess, "Enable")
        | (P::AccessCode, "Default" | "UseNew")
        | (P::FirewallAdvanced | P::WifiBasic | P::WifiAdvanced, "Restore")
        | (P::WifiBasic | P::WifiAdvanced, "pb1" | "Submit1")
        | (P::PacketFilter, "Enable") => Risk::Dangerous,

        _ => Risk::Changes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_parse_back() {
        for &page in Page::ALL {
            assert_eq!(page.name().parse(), Ok(page));
            assert_eq!(Page::from_path(&page.path()), Some(page));
        }
    }

    #[test]
    fn addresses_that_act_on_get_are_not_pages() {
        for path in [
            "/cgi-bin/crestart.ha?1",
            "/cgi-bin/wrestart.ha?2",
            "/cgi-bin/vrestart.ha",
            "/cgi-bin/routerpasswd.ha?999",
            "/elsewhere/home.ha",
            "http://example.com/cgi-bin/home.ha",
        ] {
            assert_eq!(Page::from_path(path), None, "{path}");
        }
    }

    #[test]
    fn risky_buttons_are_flagged() {
        assert_eq!(button_risk(Page::Resets, "Reset"), Risk::Dangerous);
        assert_eq!(button_risk(Page::Resets, "ResetConn"), Risk::Disrupts);
        assert_eq!(button_risk(Page::Update, "Update"), Risk::Dangerous);
        assert_eq!(button_risk(Page::Home, "Broadband"), Risk::Disrupts);
        assert_eq!(button_risk(Page::Home, "Sysinfo"), Risk::Harmless);
        assert_eq!(button_risk(Page::Syslog, "Save"), Risk::Changes);
        assert_eq!(button_risk(Page::Logs, "Clear"), Risk::Discards);
        assert_eq!(button_risk(Page::Syslog, "SomethingNew"), Risk::Changes);
    }
}
