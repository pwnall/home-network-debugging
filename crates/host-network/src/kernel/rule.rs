//! Rules for which table of routes is used.

use netlink_packet_core::Nla;
use rtnetlink::packet_route::rule::{RuleAttribute, RuleFlags, RuleMessage};
use serde::Serialize;

use super::names::named_numbers;
use super::route::{Family, RouteProtocol};
use crate::address::Cidr;

/// The kernel's number for "no limit".
const NO_LIMIT: u32 = u32::MAX;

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
