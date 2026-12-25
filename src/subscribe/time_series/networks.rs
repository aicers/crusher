//! Looking up one IP in the networks of a grouped policy: whether it is
//! internal, and which customer networks contain it.
//!
//! Both are asked for every event, so they are answered by a binary search over
//! an index built once per pair of lists, never by going through the entries of
//! the networks.

use std::collections::{BTreeMap, HashMap, btree_map::Entry};
use std::net::IpAddr;
use std::sync::Arc;

use review_protocol::types::{HostNetworkGroup, encode_network_series};

use crate::policy::PolicyNetworks;

/// The IDs of the series an event is counted in, distinct and in ascending
/// byte order. The events of one place share them.
pub(super) type SeriesIds = Arc<[Arc<str>]>;

/// The internal network and the customer networks of a policy, as received and
/// prepared for lookups. The two always belong to the same policy message.
pub(super) struct NetworkLookup {
    lists: PolicyNetworks,
    internal: AddressIndex<bool>,
    owned: AddressIndex<SeriesIds>,
}

impl NetworkLookup {
    /// Prepares `lists` for the policy whose ID is `policy_id`.
    pub(super) fn new(policy_id: &str, lists: PolicyNetworks) -> Self {
        let internal = AddressIndex::new(&[&lists.internal], |groups| !groups.is_empty());
        let mut owned: Vec<(Arc<str>, &HostNetworkGroup)> = lists
            .owned
            .iter()
            .map(|network| {
                let series = encode_network_series(&network.name);
                (format!("{policy_id}/{series}").into(), &network.group)
            })
            .collect();
        // The index names groups in ascending order of position, so the series
        // IDs of an IP come out in ascending order as well.
        owned.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        let (ids, groups): (Vec<Arc<str>>, Vec<&HostNetworkGroup>) = owned.into_iter().unzip();
        // Most ranges of a network are in the same networks.
        let mut shared: HashMap<Vec<usize>, SeriesIds> = HashMap::new();
        let owned = AddressIndex::new(&groups, |groups| {
            if let Some(series) = shared.get(groups) {
                return Arc::clone(series);
            }
            let series: SeriesIds = groups
                .iter()
                .filter_map(|group| ids.get(*group).cloned())
                .collect();
            shared.insert(groups.to_vec(), Arc::clone(&series));
            series
        });
        Self {
            lists,
            internal,
            owned,
        }
    }

    /// Returns the lists as received.
    pub(super) fn lists(&self) -> &PolicyNetworks {
        &self.lists
    }

    /// Returns whether `ip` is in the internal network.
    pub(super) fn is_internal(&self, ip: IpAddr) -> bool {
        self.internal.get(ip).copied().unwrap_or_default()
    }

    /// Returns the series IDs of the customer networks that contain `ip`,
    /// whether or not it is internal, or `None` if none does.
    pub(super) fn network_series(&self, ip: IpAddr) -> Option<SeriesIds> {
        self.owned
            .get(ip)
            .filter(|series| !series.is_empty())
            .cloned()
    }
}

/// A value for every address, by which of some groups contain it.
///
/// Addresses are compared as they are: an IPv4 address is never in an IPv6
/// network or range, nor the reverse.
struct AddressIndex<T> {
    v4: Vec<Segment<T>>,
    v6: Vec<Segment<T>>,
}

/// The addresses from `first` up to the next segment, which are all in the same
/// groups.
struct Segment<T> {
    first: u128,
    value: T,
}

/// What happens to the coverage by a group from an address on.
#[derive(Clone, Copy)]
enum Edge {
    Enters,
    Leaves,
}

/// An address from which on one entry of the group at a position covers the
/// addresses, or no longer does.
type EntryEdge = (u128, usize, Edge);

impl<T> AddressIndex<T> {
    /// Builds the index of `groups`. `value` returns the value of the addresses
    /// that are in exactly the groups at the given positions, in ascending
    /// order.
    fn new(groups: &[&HostNetworkGroup], mut value: impl FnMut(&[usize]) -> T) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for (position, group) in groups.iter().enumerate() {
            let hosts = group.hosts.iter().map(|host| (*host, *host));
            let networks = group
                .networks
                .iter()
                .map(|network| (network.network(), network.broadcast()));
            let ranges = group
                .ip_ranges
                .iter()
                .map(|range| (*range.start(), *range.end()));
            for (first, last) in hosts.chain(networks).chain(ranges) {
                match (first, last) {
                    (IpAddr::V4(first), IpAddr::V4(last)) => push_edges(
                        &mut v4,
                        position,
                        u128::from(first.to_bits()),
                        u128::from(last.to_bits()),
                    ),
                    (IpAddr::V6(first), IpAddr::V6(last)) => {
                        push_edges(&mut v6, position, first.to_bits(), last.to_bits());
                    }
                    // A range between families contains no address.
                    _ => {}
                }
            }
        }
        Self {
            v4: segments(v4, &mut value),
            v6: segments(v6, &mut value),
        }
    }

    /// Returns the value of `ip`, or `None` if it is before every group.
    fn get(&self, ip: IpAddr) -> Option<&T> {
        let (segments, address) = match ip {
            IpAddr::V4(ip) => (&self.v4, u128::from(ip.to_bits())),
            IpAddr::V6(ip) => (&self.v6, ip.to_bits()),
        };
        let later = segments.partition_point(|segment| segment.first <= address);
        let segment = segments.get(later.checked_sub(1)?)?;
        Some(&segment.value)
    }
}

/// Adds the edges of an entry of the group at `position` that contains the
/// addresses from `first` to `last`, both included, to `edges`. A reversed
/// range contains none.
fn push_edges(edges: &mut Vec<EntryEdge>, position: usize, first: u128, last: u128) {
    if first > last {
        return;
    }
    edges.push((first, position, Edge::Enters));
    // An entry up to the last IPv6 address never ends.
    if let Some(end) = last.checked_add(1) {
        edges.push((end, position, Edge::Leaves));
    }
}

/// Returns the segments between `edges`, in ascending order, each with the
/// `value` of the groups that cover it.
fn segments<T>(
    mut edges: Vec<EntryEdge>,
    value: &mut impl FnMut(&[usize]) -> T,
) -> Vec<Segment<T>> {
    edges.sort_unstable_by_key(|(address, ..)| *address);
    let mut segments = Vec::new();
    // The number of entries that cover the current address, by group.
    let mut covering: BTreeMap<usize, usize> = BTreeMap::new();
    let mut previous: Vec<usize> = Vec::new();
    for edges in edges.chunk_by(|(a, ..), (b, ..)| a == b) {
        let Some((first, ..)) = edges.first() else {
            continue;
        };
        // An entry leaves after the address it entered at, so the order of the
        // edges at one address does not matter.
        for (_, position, edge) in edges {
            match (edge, covering.entry(*position)) {
                (Edge::Enters, entry) => *entry.or_default() += 1,
                (Edge::Leaves, Entry::Occupied(mut entry)) if *entry.get() > 1 => {
                    *entry.get_mut() -= 1;
                }
                (Edge::Leaves, Entry::Occupied(entry)) => {
                    entry.remove();
                }
                (Edge::Leaves, Entry::Vacant(_)) => {}
            }
        }
        let groups: Vec<usize> = covering.keys().copied().collect();
        if groups != previous {
            segments.push(Segment {
                first: *first,
                value: value(&groups),
            });
            previous = groups;
        }
    }
    segments
}

#[cfg(test)]
mod tests {
    use review_protocol::types::PolicyNetwork;

    use super::*;

    /// The entries of a group: hosts, networks and ranges.
    fn group(hosts: &[&str], networks: &[&str], ranges: &[(&str, &str)]) -> HostNetworkGroup {
        HostNetworkGroup {
            hosts: hosts.iter().map(|host| host.parse().unwrap()).collect(),
            networks: networks.iter().map(|net| net.parse().unwrap()).collect(),
            ip_ranges: ranges
                .iter()
                .map(|(first, last)| first.parse().unwrap()..=last.parse().unwrap())
                .collect(),
        }
    }

    /// Whether `ip` is in `group`, going through every entry.
    fn contains(group: &HostNetworkGroup, ip: IpAddr) -> bool {
        group.hosts.contains(&ip)
            || group.networks.iter().any(|net| net.contains(&ip))
            || group.ip_ranges.iter().any(|range| {
                range.start().is_ipv4() == ip.is_ipv4()
                    && range.end().is_ipv4() == ip.is_ipv4()
                    && range.contains(&ip)
            })
    }

    /// The index gives the groups that a scan of every entry gives, for each
    /// address next to a bound of an entry, at the ends of both families, and
    /// in either family.
    #[test]
    fn index_agrees_with_a_scan_of_every_entry() {
        let groups = [
            group(
                &["10.0.0.5", "10.0.0.5", "0.0.0.0", "2001:db8::5", "::"],
                &["10.0.0.0/29", "10.0.0.4/30", "2001:db8::/125"],
                &[("10.0.0.3", "10.0.0.12"), ("2001:db8::3", "2001:db8::c")],
            ),
            // Host bits set, adjacent entries, and one entry inside another.
            group(
                &["10.0.0.13"],
                &["10.0.0.9/30", "10.0.0.8/32", "2001:db8::9/126"],
                &[("10.0.0.14", "10.0.0.15"), ("10.0.0.12", "10.0.0.12")],
            ),
            // Up to the last address of each family.
            group(
                &["255.255.255.255"],
                &["255.255.255.252/30"],
                &[("ffff::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")],
            ),
            // Ranges that contain nothing.
            group(
                &[],
                &[],
                &[("10.0.0.9", "10.0.0.2"), ("10.0.0.1", "2001:db8::ffff")],
            ),
            group(&["::ffff:10.0.0.6"], &[], &[]),
            group(&[], &["0.0.0.0/0"], &[]),
            group(&[], &["::/0"], &[]),
        ];
        let mut ips: Vec<IpAddr> = (0..20_u8)
            .flat_map(|last| {
                [
                    format!("10.0.0.{last}").parse().unwrap(),
                    format!("2001:db8::{last:x}").parse().unwrap(),
                    format!("::ffff:10.0.0.{last}").parse().unwrap(),
                ]
            })
            .collect();
        ips.extend(
            [
                "0.0.0.0",
                "0.0.0.1",
                "255.255.255.251",
                "255.255.255.252",
                "255.255.255.255",
                "::",
                "::1",
                "fffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "ffff::",
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            ]
            .map(|ip| ip.parse::<IpAddr>().unwrap()),
        );
        // Every subset, so that each group is also looked up without the
        // others' bounds around it.
        for subset in 0..1_usize << groups.len() {
            let chosen: Vec<&HostNetworkGroup> = groups
                .iter()
                .enumerate()
                .filter(|(position, _)| subset >> position & 1 == 1)
                .map(|(_, group)| group)
                .collect();
            let index = AddressIndex::new(&chosen, <[usize]>::to_vec);
            for ip in &ips {
                let scanned: Vec<usize> = chosen
                    .iter()
                    .enumerate()
                    .filter(|(_, group)| contains(group, *ip))
                    .map(|(position, _)| position)
                    .collect();
                assert_eq!(
                    index.get(*ip).cloned().unwrap_or_default(),
                    scanned,
                    "{ip} in subset {subset:b}"
                );
            }
        }
    }

    /// Neighbouring addresses in the same groups are one segment, whatever the
    /// number of entries that say so.
    #[test]
    fn index_has_one_segment_per_change_of_the_groups() {
        let hosts: Vec<String> = (0..=255).map(|last| format!("10.0.0.{last}")).collect();
        let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
        let group = group(&hosts, &["10.0.0.0/25", "10.0.0.64/26"], &[]);
        let index = AddressIndex::new(&[&group], |groups| !groups.is_empty());
        assert_eq!(index.v4.len(), 2, "the hosts and what follows them");
        assert!(index.v6.is_empty());
    }

    #[test]
    fn series_of_an_ip_are_distinct_and_in_id_order() {
        let network = |name: &str, group| PolicyNetwork {
            name: name.to_string(),
            group,
        };
        let lookup = NetworkLookup::new(
            "7",
            PolicyNetworks {
                internal: group(&["10.0.0.1"], &[], &[]),
                owned: vec![
                    network("b", group(&["10.0.0.1"], &["10.0.0.0/24"], &[])),
                    network("a/a", group(&[], &["10.0.0.0/30"], &[])),
                    network("empty", HostNetworkGroup::default()),
                ],
            },
        );
        let series = |ip: &str| -> Vec<String> {
            lookup
                .network_series(ip.parse().unwrap())
                .map_or_else(Vec::new, |series| {
                    series.iter().map(ToString::to_string).collect()
                })
        };
        assert_eq!(series("10.0.0.1"), ["7/net:a%2Fa", "7/net:b"]);
        assert_eq!(series("10.0.0.9"), ["7/net:b"], "whether or not internal");
        for outside in ["9.255.255.255", "10.0.1.0", "2001:db8::1"] {
            assert!(
                lookup.network_series(outside.parse().unwrap()).is_none(),
                "{outside}"
            );
        }
        assert!(lookup.is_internal("10.0.0.1".parse().unwrap()));
        assert!(!lookup.is_internal("10.0.0.2".parse().unwrap()));
    }
}
