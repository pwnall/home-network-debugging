//! Rules for which table of routes is used.

use std::fmt;

use netlink_packet_core::Nla;
use rtnetlink::packet_route::rule::{RuleAttribute, RuleFlags, RuleMessage};
use serde::Serialize;

use super::names::named_numbers;
use super::route::{Family, MAIN_TABLE, RouteProtocol};
use crate::address::Cidr;

/// The kernel's number for "no limit".
const NO_LIMIT: u32 = u32::MAX;
/// The rules that the kernel starts with: their priorities and tables.
const USUAL: [(u32, u32); 3] = [(0, 255), (32_766, MAIN_TABLE), (32_767, 253)];

named_numbers! {
    /// What a rule does with packets.
    pub enum RuleAction: u8 {
        /// Looks for a route in a table. If there is none, the next rule is tried.
        Lookup = 1, "lookup";
        /// Goes on with another rule.
        Goto = 2, "goto";
        /// Nothing.
        Nop = 3, "nop";
        /// Lets them vanish.
        Blackhole = 6, "blackhole";
        /// Refuses them, as the destination cannot be reached.
        Unreachable = 7, "unreachable";
        /// Refuses them, as they are not allowed.
        Prohibit = 8, "prohibit";
    }
}

/// A rule for which table of routes is used.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Rule {
    /// The version of IP.
    pub family: Family,
    /// Rules with smaller numbers are tried first.
    pub priority: u32,
    /// Whether it is for the packets that the conditions do not hold for.
    pub inverted: bool,
    /// The condition on the source.
    pub from: Option<Cidr>,
    /// The condition on the destination.
    pub to: Option<Cidr>,
    /// The adapter that the packet came in through. `lo` for packets of this computer.
    pub incoming_interface: Option<String>,
    /// The adapter that a program chose.
    pub outgoing_interface: Option<String>,
    /// The mark that a firewall or a program put on the packet.
    pub mark: Option<u32>,
    /// Which bits of the mark are compared.
    pub mark_mask: Option<u32>,
    /// Conditions and options that have no field here.
    pub other: Vec<String>,
    /// What the rule does.
    pub action: RuleAction,
    /// The table, for [`RuleAction::Lookup`].
    pub table: Option<u32>,
    /// The priority of the rule to go on with, for [`RuleAction::Goto`].
    pub goto: Option<u32>,
    /// Routes with prefixes that are not longer than this are ignored. Zero ignores default routes.
    pub suppress_prefix_length: Option<u32>,
    /// Who added it.
    pub protocol: Option<RouteProtocol>,
}

impl Rule {
    /// Reads a rule. `None` if it is not for IP.
    pub(super) fn read(message: &RuleMessage) -> Option<Self> {
        let header = &message.header;
        let family = Family::read(header.family)?;
        let (mut source, mut destination) = (None, None);
        let mut rule = Self {
            family,
            priority: 0,
            inverted: header.flags.contains(RuleFlags::Invert),
            from: None,
            to: None,
            incoming_interface: None,
            outgoing_interface: None,
            mark: None,
            mark_mask: None,
            other: Vec::new(),
            action: u8::from(header.action).into(),
            table: Some(header.table.into()),
            goto: None,
            suppress_prefix_length: None,
            protocol: None,
        };
        if header.tos != 0 {
            rule.other.push(format!("tos {:#04x}", header.tos));
        }
        for attribute in &message.attributes {
            match attribute {
                RuleAttribute::Source(address) => source = Some(*address),
                RuleAttribute::Destination(address) => destination = Some(*address),
                RuleAttribute::Priority(priority) => rule.priority = *priority,
                RuleAttribute::Iifname(name) => rule.incoming_interface = Some(name.clone()),
                RuleAttribute::Oifname(name) => rule.outgoing_interface = Some(name.clone()),
                RuleAttribute::FwMark(mark) => rule.mark = Some(*mark),
                RuleAttribute::FwMask(mask) => rule.mark_mask = Some(*mask),
                // Tables with larger numbers than fit into the header are only here.
                RuleAttribute::Table(table) => rule.table = Some(*table),
                RuleAttribute::Goto(priority) => rule.goto = Some(*priority),
                RuleAttribute::SuppressPrefixLen(length) => {
                    rule.suppress_prefix_length =
                        Some(*length).filter(|length| *length != NO_LIMIT);
                }
                RuleAttribute::Protocol(protocol) => {
                    rule.protocol = Some(u8::from(*protocol).into());
                }
                other => rule.other.extend(describe(other)),
            }
        }
        rule.from = family.network(source, header.src_len);
        rule.to = family.network(destination, header.dst_len);
        rule.table = rule.table.filter(|table| *table != 0);
        Some(rule)
    }

    /// Whether it is one of those that the kernel starts with. Others can send packets another way than the
    /// main table says.
    #[must_use]
    pub fn is_usual(&self) -> bool {
        let usual = USUAL
            .iter()
            .any(|(priority, table)| *priority == self.priority && Some(*table) == self.table);
        usual
            && self.action == RuleAction::Lookup
            && self.is_for_all()
            && self.suppress_prefix_length.is_none()
    }

    /// Whether it is for all packets.
    fn is_for_all(&self) -> bool {
        !self.inverted && self.conditions().is_empty()
    }

    fn conditions(&self) -> Vec<String> {
        let mut all = Vec::new();
        let mut add = |condition: Option<String>| all.extend(condition);
        add(self.from.map(|from| format!("from {from}")));
        add(self.to.map(|to| format!("to {to}")));
        // The kernel leaves a mark out that has to be zero, but not its mask.
        let mark = self.mark.unwrap_or(0);
        add(match self.mark_mask {
            Some(mask) if mask != u32::MAX => Some(format!("with the mark {mark:#x}/{mask:#x}")),
            mask => mask
                .or(self.mark)
                .map(|_| format!("with the mark {mark:#x}")),
        });
        let incoming = self.incoming_interface.as_ref();
        add(incoming.map(|name| format!("that came in through {name}")));
        let outgoing = self.outgoing_interface.as_ref();
        add(outgoing.map(|name| format!("of programs that chose {name}")));
        all.extend(self.other.iter().cloned());
        all
    }
}

impl fmt::Display for Rule {
    /// Which packets it is for, and what it does with them.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let family = self.family;
        let conditions = self.conditions().join(", ");
        match (self.inverted, conditions.as_str()) {
            (false, "") => write!(f, "all {family} packets: ")?,
            (false, conditions) => write!(f, "{family} packets {conditions}: ")?,
            (true, "") => write!(f, "no {family} packets: ")?,
            (true, conditions) => write!(f, "all {family} packets but those {conditions}: ")?,
        }
        match (self.action, self.table, self.goto) {
            (RuleAction::Lookup, Some(table), _) => write!(f, "table {table}")?,
            (RuleAction::Goto, _, Some(priority)) => write!(f, "go on with rule {priority}")?,
            (action, ..) => write!(f, "{action}")?,
        }
        match self.suppress_prefix_length {
            None => Ok(()),
            Some(0) => f.write_str(", but not its default routes"),
            Some(length) => write!(f, ", but not its routes with prefixes up to /{length}"),
        }
    }
}

/// Describes a condition or an option. `None` if it is not in use.
fn describe(attribute: &RuleAttribute) -> Option<String> {
    let range = |name, start, end| format!("{name} {start}-{end}");
    Some(match attribute {
        RuleAttribute::UidRange(uids) => range("uid", uids.start, uids.end),
        RuleAttribute::SourcePortRange(ports) => {
            range("source port", ports.start.into(), ports.end.into())
        }
        RuleAttribute::DestinationPortRange(ports) => {
            range("destination port", ports.start.into(), ports.end.into())
        }
        RuleAttribute::IpProtocol(protocol) => format!("IP protocol {}", u8::from(*protocol)),
        RuleAttribute::L3MDev(true) => "the adapter's own table".to_owned(),
        RuleAttribute::TunId(id) => format!("tunnel {id}"),
        RuleAttribute::SuppressIfGroup(NO_LIMIT) | RuleAttribute::L3MDev(false) => return None,
        RuleAttribute::SuppressIfGroup(group) => format!("not through adapter group {group}"),
        other => {
            let mut value = vec![0; other.value_len()];
            other.emit_value(&mut value);
            format!("attribute {} = {value:02x?}", other.kind())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::message::Body;
    use crate::kernel::message::tests::{attribute, read};
    use rtnetlink::packet_route::RouteNetlinkMessage;

    fn rule(fixed: [u8; 12], attributes: &[Vec<u8>]) -> Option<Rule> {
        let body = read(libc::RTM_NEWRULE, &[&fixed, &attributes.concat()]);
        let Body::Known(RouteNetlinkMessage::NewRule(message)) = body else {
            panic!("{body:?}");
        };
        Rule::read(&message)
    }

    fn number(kind: u16, number: u32) -> Vec<u8> {
        attribute(kind, &number.to_ne_bytes())
    }

    #[test]
    fn plain_rules_are_read() {
        let mut fixed = [0; 12];
        (fixed[0], fixed[4], fixed[7]) = (libc::AF_INET as u8, 254, 1);
        let rule = rule(
            fixed,
            &[number(6, 32_766), number(14, u32::MAX), attribute(21, &[2])],
        )
        .unwrap();
        assert_eq!(rule.family, Family::Ipv4);
        assert_eq!((rule.priority, rule.table), (32_766, Some(254)));
        assert_eq!(rule.action, RuleAction::Lookup);
        assert_eq!((rule.from, rule.to), (None, None));
        assert_eq!(rule.suppress_prefix_length, None);
        assert_eq!(rule.protocol, Some(RouteProtocol::Kernel));
        assert!(!rule.inverted && rule.other.is_empty(), "{rule:?}");
        assert!(rule.is_usual());
        assert_eq!(rule.to_string(), "all IPv4 packets: table 254");
    }

    #[test]
    fn unusual_rules_are_known() {
        let mut fixed = [0; 12];
        (fixed[0], fixed[4], fixed[7]) = (libc::AF_INET as u8, 254, 1);
        let usual = || rule(fixed, &[number(6, 32_766)]).unwrap();
        assert!(usual().is_usual());
        let changes: [fn(&mut Rule); 8] = [
            |rule| rule.priority = 32_765,
            |rule| rule.table = Some(51_820),
            |rule| rule.action = RuleAction::Prohibit,
            |rule| rule.inverted = true,
            |rule| rule.from = Some("192.0.2.0/24".parse().unwrap()),
            |rule| rule.mark = Some(1),
            |rule| rule.other.push("uid 0-9".to_owned()),
            |rule| rule.suppress_prefix_length = Some(0),
        ];
        for change in changes {
            let mut rule = usual();
            change(&mut rule);
            assert!(!rule.is_usual(), "{rule:?}");
        }
    }

    #[test]
    fn rules_are_shown_with_their_conditions() {
        let mut fixed = [0; 12];
        (fixed[0], fixed[7]) = (libc::AF_INET as u8, 1);
        let plain = rule(fixed, &[number(6, 5209), number(15, 51_820)]).unwrap();
        let with = |change: fn(&mut Rule)| {
            let mut rule = plain.clone();
            change(&mut rule);
            rule.to_string()
        };
        assert_eq!(
            with(|rule| (rule.inverted, rule.mark) = (true, Some(0xca6c))),
            "all IPv4 packets but those with the mark 0xca6c: table 51820"
        );
        assert_eq!(
            with(|rule| {
                rule.from = Some("192.0.2.0/24".parse().unwrap());
                rule.to = Some("198.51.100.0/24".parse().unwrap());
                (rule.mark, rule.mark_mask) = (Some(1), Some(0xff));
                rule.incoming_interface = Some("lo".to_owned());
                rule.outgoing_interface = Some("eth1".to_owned());
                rule.other.push("uid 0-9".to_owned());
                rule.suppress_prefix_length = Some(0);
            }),
            "IPv4 packets from 192.0.2.0/24, to 198.51.100.0/24, with the mark 0x1/0xff, that came in through \
             lo, of programs that chose eth1, uid 0-9: table 51820, but not its default routes"
        );
        assert_eq!(
            with(|rule| rule.mark_mask = Some(u32::MAX)),
            "IPv4 packets with the mark 0x0: table 51820"
        );
        assert_eq!(
            with(|rule| (rule.action, rule.goto) = (RuleAction::Goto, Some(7))),
            "all IPv4 packets: go on with rule 7"
        );
        assert_eq!(
            with(|rule| {
                rule.action = RuleAction::Prohibit;
                rule.suppress_prefix_length = Some(16);
            }),
            "all IPv4 packets: prohibit, but not its routes with prefixes up to /16"
        );
    }

    #[test]
    fn conditions_are_read() {
        let mut fixed = [0; 12];
        (fixed[0], fixed[2], fixed[3]) = (libc::AF_INET as u8, 24, 0x10);
        (fixed[4], fixed[7]) = (252, 1);
        fixed[8..].copy_from_slice(&2_u32.to_ne_bytes());
        let rule = rule(
            fixed,
            &[
                attribute(2, &[192, 0, 2, 0]),
                attribute(3, b"lan0\0"),
                attribute(17, b"lan1\0"),
                number(10, 0x100),
                number(16, 0xff00),
                number(15, 51_820),
                number(14, 0),
                attribute(20, &[0, 0, 0, 0, 9, 0, 0, 0]),
                attribute(22, &[17]),
                attribute(24, &[53, 0, 53, 0]),
                attribute(99, &[1, 2]),
            ],
        )
        .unwrap();
        assert!(rule.inverted);
        assert_eq!(rule.from.unwrap().to_string(), "192.0.2.0/24");
        assert_eq!(rule.incoming_interface.as_deref(), Some("lan0"));
        assert_eq!(rule.outgoing_interface.as_deref(), Some("lan1"));
        assert_eq!((rule.mark, rule.mark_mask), (Some(0x100), Some(0xff00)));
        assert_eq!(rule.table, Some(51_820));
        assert_eq!(rule.suppress_prefix_length, Some(0));
        assert_eq!(
            rule.other,
            [
                "tos 0x10",
                "uid 0-9",
                "IP protocol 17",
                "destination port 53-53",
                "attribute 99 = [01, 02]",
            ]
        );
    }

    #[test]
    fn rules_for_other_protocols_are_left_out() {
        assert_eq!(rule([0; 12], &[]), None);
    }
}
