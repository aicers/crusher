//! Counting by customer network: which networks a record counts in, what the
//! rows, markers and corrections of a window are, and when changed networks
//! take effect.

use giganto_client::ingest::network::Conn;
use review_protocol::types::{
    PolicyNetwork, PolicySiteRow, SensorClosedPeriod, SensorSiteRow, SensorSites,
};

use super::*;

/// A record in both of [`overlapping`], in only `a`, and in only `b`.
const BOTH: &str = "10.0.0.20";
const ONLY_A: &str = "10.0.0.1";
const ONLY_B: &str = "10.0.0.40";
/// The internal network of most tests.
const INTERNAL: &str = "10.0.0.0/8";

/// The names of the networks that have a row and the value of its first slot.
type Counts<'a> = &'a [(&'a str, f64)];

/// Returns a group of `entries`: hosts, networks with a `/`, and ranges with a
/// `-`.
fn group(entries: &[&str]) -> HostNetworkGroup {
    let mut group = HostNetworkGroup::default();
    for entry in entries {
        if let Some((first, last)) = entry.split_once('-') {
            group
                .ip_ranges
                .push(first.parse().unwrap()..=last.parse().unwrap());
        } else if entry.contains('/') {
            group.networks.push(entry.parse().unwrap());
        } else {
            group.hosts.push(entry.parse().unwrap());
        }
    }
    group
}

fn network(name: &str, entries: &[&str]) -> PolicyNetwork {
    PolicyNetwork {
        name: name.to_string(),
        group: group(entries),
    }
}

fn pair_of(internal: &[&str], owned: &[PolicyNetwork]) -> PolicyNetworks {
    PolicyNetworks {
        internal: group(internal),
        owned: owned.to_vec(),
    }
}

/// `a` has 10.0.0.0 to 10.0.0.31 and `b` 10.0.0.16 to 10.0.0.63.
fn overlapping() -> Vec<PolicyNetwork> {
    vec![
        network("a", &["10.0.0.0/27"]),
        network("b", &["10.0.0.16-10.0.0.63"]),
    ]
}

/// An hourly policy with 15-minute slots that counts by `networks`.
fn by_networks(
    side: EndpointRole,
    scope: CounterpartScope,
    networks: PolicyNetworks,
) -> TimeSeriesGenerationPolicy {
    let mut policy = grouped(side, scope, networks.internal);
    policy.group_by_unit = GroupByUnit::OwnedNetwork;
    policy.owned_networks = networks.owned;
    policy
}

/// A policy by source over every counterpart that counts by [`overlapping`].
fn by_overlapping() -> TimeSeriesGenerationPolicy {
    by_networks(
        EndpointRole::Source,
        CounterpartScope::Any,
        pair_of(&[INTERNAL], &overlapping()),
    )
}

/// Returns the series IDs `policy` counts `event` in, without the policy ID.
fn counted_in(policy: &TimeSeriesGenerationPolicy, event: &Event) -> Vec<String> {
    let mut builder = pair(policy);
    let timestamp = nanos(datetime_from_utc("2024/1/15 00:05:00"));
    builder.feed_on(0, timestamp, event).unwrap();
    assert_eq!(builder.dropped, 0);
    builder
        .open
        .values()
        .flat_map(|window| &window.values)
        .map(|(id, values)| {
            assert_eq!(values.iter().sum::<f64>(), 1.0, "{id} counts it once");
            id.strip_prefix("42/")
                .expect("a policy's series")
                .to_owned()
        })
        .collect()
}

/// Delivers `events`, each a time of the test day and a source IP, in order on
/// stream 0 and returns the rows written.
fn deliver_all(
    builder: &mut WindowBuilder,
    events: &[(&str, &str)],
) -> Vec<(String, i64, Vec<f64>)> {
    let written: Vec<TimeSeries> = events
        .iter()
        .flat_map(|(time, ip)| from_ip(builder, &format!("2024/1/15 {time}:00"), ip))
        .collect();
    rows(&written)
}

/// Returns the row of the network `name`, which needs no encoding, in the
/// window starting at `time`.
fn net_row(name: &str, time: &str, values: [f64; 4]) -> (String, i64, Vec<f64>) {
    row(
        &format!("42/net:{name}"),
        &format!("2024/1/15 {time}:00"),
        values,
    )
}

fn net_marker(time: &str, rows: u32) -> (String, i64, Vec<f64>) {
    marker(&format!("2024/1/15 {time}:00"), rows)
}

#[test]
fn series_id_is_the_policy_and_the_encoded_name() {
    let mut policy = by_overlapping();
    policy.id = 7;
    policy.owned_networks = vec![network("본사 1층/A(동)", &[INTERNAL])];
    let mut builder = single(&policy, 0).unwrap();
    from_ip(&mut builder, "2024/1/15 00:05:00", BOTH);
    let written = from_ip(&mut builder, "2024/1/15 01:20:00", EXTERNAL);
    let ids: Vec<&str> = written.iter().map(|s| s.time_series_id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "7/net:%EB%B3%B8%EC%82%AC%201%EC%B8%B5%2FA%28%EB%8F%99%29",
            "7"
        ]
    );
    assert!(written.iter().all(|series| series.policy_id == 7));
}

/// A record counts once in each listed network that contains its IP on the
/// grouping side, by source and by destination, and in none if the internal
/// network does not contain that IP.
#[test]
fn record_counts_once_in_every_network_that_contains_its_ip() {
    let networks = pair_of(
        // A hole from 10.0.0.100 to 10.0.0.109, which `outer` covers.
        &[
            "10.0.0.0-10.0.0.99",
            "10.0.0.110-10.0.0.255",
            "2001:db8::/32",
        ],
        &[
            network("outer", &["10.0.0.0/24", "2001:db8::/48"]),
            network("inner", &["10.0.0.16/28", "2001:db8::/64"]),
            network("left", &["10.0.0.0-10.0.0.40", "2001:db8::-2001:db8::ff"]),
            network("many", &["10.0.0.20", "10.0.0.20/30", "10.0.0.8-10.0.0.31"]),
            network("elsewhere", &["10.0.0.50", "192.168.0.0/16"]),
        ],
    );
    let all: &[&str] = &["net:inner", "net:left", "net:many", "net:outer"];
    for (ip, expected) in [
        ("10.0.0.20", all),
        ("10.0.0.12", &["net:left", "net:many", "net:outer"]),
        ("10.0.0.40", &["net:left", "net:outer"]),
        ("10.0.0.50", &["net:elsewhere", "net:outer"]),
        ("10.0.0.99", &["net:outer"]),
        // In `outer`, but in the hole of the internal network.
        ("10.0.0.105", &[]),
        // In `elsewhere`, but not internal.
        ("192.168.0.1", &[]),
        ("2001:db8::1", &["net:inner", "net:left", "net:outer"]),
        ("2001:db8::1:0", &["net:inner", "net:outer"]),
        // Internal, but in no listed network.
        ("2001:db8:1::1", &[]),
        ("::ffff:10.0.0.20", &[]),
    ] {
        for (side, orig, resp) in [
            (EndpointRole::Source, ip, EXTERNAL),
            (EndpointRole::Destination, EXTERNAL, ip),
        ] {
            let policy = by_networks(side, CounterpartScope::Any, networks.clone());
            assert_eq!(
                counted_in(&policy, &conn_between(orig, resp)),
                expected,
                "{side:?} {ip}"
            );
            assert_eq!(
                counted_in(&policy, &conn_between(resp, orig)),
                Vec::<String>::new(),
                "{side:?}: {ip} on the other side"
            );
        }
    }
}

#[test]
fn sum_adds_the_whole_value_to_every_network() {
    let mut policy = by_overlapping();
    policy.measure = Measure::Sum(ConnField::OrigBytes);
    policy
        .owned_networks
        .push(network("twice", &[BOTH, "10.0.0.0/24"]));
    let mut builder = single(&policy, 0).unwrap();
    for (minute, bytes, orig) in [(5, 100, BOTH), (6, 20, BOTH), (7, 3, ONLY_A)] {
        let event = Event::Conn(Conn {
            orig_addr: orig.parse().unwrap(),
            ..create_conn_with_values(0, bytes, 0, 0, 0)
        });
        let time = datetime_from_utc(&format!("2024/1/15 00:{minute:02}:00"));
        builder.feed(nanos(time), &event).unwrap();
    }
    assert_eq!(
        deliver_all(&mut builder, &[("01:20", EXTERNAL)]),
        [
            net_row("a", "00:00", [123.0, 0.0, 0.0, 0.0]),
            net_row("b", "00:00", [120.0, 0.0, 0.0, 0.0]),
            net_row("twice", "00:00", [123.0, 0.0, 0.0, 0.0]),
            net_marker("00:00", 3),
        ]
    );
}

/// The address filters, the counterpart scope, the site and the closed periods
/// reject for a network policy what they reject for an IP policy.
#[test]
fn filters_reject_the_same_records_as_for_an_ip_policy() {
    const OTHER_INTERNAL: &str = "10.9.9.9";
    type Filter = (&'static str, fn(&mut TimeSeriesGenerationPolicy));
    let site_of_sensor = |policy: &mut TimeSeriesGenerationPolicy, site: &str| {
        policy.site_rows = vec![PolicySiteRow {
            from: i64::MIN,
            site: "here".into(),
        }];
        policy.site_map.sensors = vec![SensorSites {
            sensor: policy.sensors[0].clone(),
            rows: vec![SensorSiteRow {
                from: i64::MIN,
                site: site.into(),
                channels: Vec::new(),
            }],
        }];
    };
    let filters: [Filter; 7] = [
        ("source", |p| p.src_ip = Some(BOTH.parse().unwrap())),
        ("destination", |p| p.dst_ip = Some(BOTH.parse().unwrap())),
        ("both", |p| {
            p.src_ip = Some(BOTH.parse().unwrap());
            p.dst_ip = Some(OTHER_INTERNAL.parse().unwrap());
        }),
        ("any", |p| p.counterpart_scope = CounterpartScope::Any),
        ("internal", |p| {
            p.counterpart_scope = CounterpartScope::Internal;
        }),
        ("external", |p| {
            p.counterpart_scope = CounterpartScope::External;
        }),
        ("closed period", |p| {
            p.site_map.closed_periods = vec![SensorClosedPeriod {
                sensor: p.sensors[0].clone(),
                start: i64::MIN,
                end: i64::MAX,
            }];
        }),
    ];
    let ends = [BOTH, OTHER_INTERNAL, EXTERNAL];
    let mut taken = 0;
    for side in [EndpointRole::Source, EndpointRole::Destination] {
        for site in ["here", "there"] {
            for (what, filter) in filters {
                // One network that holds what the internal network does, so
                // that it counts a record exactly if an IP policy does.
                let mut by_network = by_networks(
                    side,
                    CounterpartScope::Any,
                    pair_of(&[INTERNAL], &[network("all", &[INTERNAL])]),
                );
                filter(&mut by_network);
                site_of_sensor(&mut by_network, site);
                let mut by_ip = by_network.clone();
                by_ip.group_by_unit = GroupByUnit::Ip;
                by_ip.owned_networks.clear();
                for (orig, resp) in ends.iter().flat_map(|o| ends.map(|r| (*o, r))) {
                    let event = conn_between(orig, resp);
                    let expected = counted_in(&by_ip, &event).len();
                    let counted = counted_in(&by_network, &event);
                    assert_eq!(
                        counted.len(),
                        expected,
                        "{side:?} {site} {what}: {orig} to {resp}"
                    );
                    assert!(expected == 0 || (site == "here" && what != "closed period"));
                    taken += expected;
                }
            }
        }
    }
    assert!(taken > 0, "some records pass");
}

/// The marker holds the number of network rows, not of IPs or records. An
/// event in no listed network moves its stream past a window without a row in
/// it, and a network without a counted record has no row.
#[test]
fn marker_holds_the_number_of_network_rows() {
    let mut builder = single(&by_overlapping(), 0).unwrap();
    assert_eq!(
        deliver_all(
            &mut builder,
            &[
                ("00:05", ONLY_A),
                ("00:06", "10.0.0.2"),
                ("00:07", "10.0.0.3"),
                ("00:20", BOTH),
                // Internal, in no network.
                ("01:30", "10.1.1.1"),
                ("02:05", ONLY_B),
                ("03:20", EXTERNAL),
            ]
        ),
        [
            net_row("a", "00:00", [3.0, 1.0, 0.0, 0.0]),
            net_row("b", "00:00", [0.0, 1.0, 0.0, 0.0]),
            net_marker("00:00", 2),
            net_marker("01:00", 0),
            net_row("b", "02:00", [1.0, 0.0, 0.0, 0.0]),
            net_marker("02:00", 1),
        ]
    );
}

/// Windows with and without network rows close by the idle rule, and one that
/// lies wholly in closed periods writes nothing.
#[test]
fn windows_close_by_the_idle_rule_and_a_closed_one_writes_nothing() {
    let mut policy = by_overlapping();
    policy.site_map.closed_periods = vec![SensorClosedPeriod {
        sensor: policy.sensors[0].clone(),
        start: nanos(datetime_from_utc("2024/1/15 02:00:00")),
        end: nanos(datetime_from_utc("2024/1/15 03:00:00")),
    }];
    let start = nanos(datetime_from_utc("2024/1/15 00:00:00"));
    let mut builder = single(&policy, start).unwrap();
    deliver_all(&mut builder, &[("00:05", EXTERNAL), ("01:05", BOTH)]);
    let origin = Instant::now();
    assert!(builder.replay_end(0, origin));
    let quiet = |after| {
        clock_at(
            origin,
            Duration::from_secs(after),
            datetime_from_utc("2024/1/15 04:15:00"),
        )
    };
    assert!(builder.close_rows(&quiet(29)).is_empty());
    assert_eq!(
        rows(&builder.close_rows(&quiet(30))),
        [
            net_marker("00:00", 0),
            net_row("a", "01:00", [1.0, 0.0, 0.0, 0.0]),
            net_row("b", "01:00", [1.0, 0.0, 0.0, 0.0]),
            net_marker("01:00", 2),
            net_marker("03:00", 0),
        ]
    );
}

/// Whatever part of the pair changes in the middle of a window, that window
/// keeps the pair it had and the next one takes the new pair, both lists
/// together.
#[test]
fn changed_networks_apply_as_a_pair_from_the_next_window() {
    let one = |name| vec![network(name, &["10.0.0.0/27"])];
    // The pairs received one after the other in 00:00, and the networks that
    // then count BOTH, ONLY_A, ONLY_B and 10.0.0.90 in 01:00.
    let cases: [(&str, Vec<PolicyNetworks>, Counts); 9] = [
        (
            "only the internal network",
            vec![pair_of(&[ONLY_A, ONLY_B], &overlapping())],
            &[("a", 1.0), ("b", 1.0)],
        ),
        (
            "only the customer networks: a widened range",
            vec![pair_of(
                &[INTERNAL],
                &[
                    network("a", &["10.0.0.0/24"]),
                    network("b", &["10.0.0.16-10.0.0.63"]),
                ],
            )],
            &[("a", 4.0), ("b", 2.0)],
        ),
        (
            "both",
            vec![pair_of(&[BOTH], &[network("c", &["10.0.0.0/24"])])],
            &[("c", 1.0)],
        ),
        (
            "two changes before one boundary",
            vec![
                pair_of(&[ONLY_A], &one("c")),
                pair_of(&[INTERNAL], &one("d")),
            ],
            &[("d", 2.0)],
        ),
        (
            "a rename",
            vec![pair_of(
                &[INTERNAL],
                &[
                    network("renamed", &["10.0.0.0/27"]),
                    network("b", &["10.0.0.16-10.0.0.63"]),
                ],
            )],
            &[("b", 2.0), ("renamed", 2.0)],
        ),
        (
            "a new network",
            vec![pair_of(
                &[INTERNAL],
                &[overlapping(), vec![network("new", &["10.0.0.90"])]].concat(),
            )],
            &[("a", 2.0), ("b", 2.0), ("new", 1.0)],
        ),
        (
            "one removed",
            vec![pair_of(&[INTERNAL], &overlapping()[1..])],
            &[("b", 2.0)],
        ),
        ("all removed", vec![pair_of(&[INTERNAL], &[])], &[]),
        (
            "changed and changed back",
            vec![
                pair_of(&[INTERNAL], &[]),
                pair_of(&[INTERNAL], &overlapping()),
            ],
            &[("a", 2.0), ("b", 2.0)],
        ),
    ];
    let ips = [BOTH, ONLY_A, ONLY_B, "10.0.0.90"];
    for (what, pairs, counts) in cases {
        let mut builder = single(&by_overlapping(), 0).unwrap();
        deliver_all(&mut builder, &ips.map(|ip| ("00:05", ip)));
        for changed in pairs {
            builder.change_networks(changed);
        }
        assert_eq!(builder.network_changes.len(), 1, "{what}: one boundary");
        deliver_all(&mut builder, &ips.map(|ip| ("00:50", ip)));
        deliver_all(&mut builder, &ips.map(|ip| ("01:05", ip)));
        let mut expected = vec![
            net_row("a", "00:00", [2.0, 0.0, 0.0, 2.0]),
            net_row("b", "00:00", [2.0, 0.0, 0.0, 2.0]),
            net_marker("00:00", 2),
        ];
        expected.extend(
            counts
                .iter()
                .map(|(name, count)| net_row(name, "01:00", [*count, 0.0, 0.0, 0.0])),
        );
        expected.push(net_marker("01:00", u32::try_from(counts.len()).unwrap()));
        assert_eq!(
            deliver_all(&mut builder, &[("02:20", EXTERNAL)]),
            expected,
            "{what}"
        );
    }
}

#[test]
fn change_before_the_first_event_applies_to_every_window() {
    let mut builder = single(&by_overlapping(), 0).unwrap();
    builder.change_networks(pair_of(&[ONLY_A], &[network("c", &["10.0.0.0/24"])]));
    assert!(builder.network_changes.is_empty());
    assert_eq!(
        deliver_all(
            &mut builder,
            &[("00:05", BOTH), ("00:06", ONLY_A), ("01:20", EXTERNAL)]
        ),
        [
            net_row("c", "00:00", [1.0, 0.0, 0.0, 0.0]),
            net_marker("00:00", 1),
        ]
    );
}

/// A held record counts in all of its networks once windows close. Networks
/// changed while it is held apply from the window after its own.
#[test]
fn held_record_counts_in_every_network_of_its_window() {
    let mut builder = pair(&by_overlapping());
    from_ip(&mut builder, "2024/1/15 00:05:00", ONLY_A);
    assert!(from_ip(&mut builder, "2024/1/15 03:05:00", BOTH).is_empty());
    assert!(builder.is_paused(0));
    builder.change_networks(pair_of(&[INTERNAL], &[network("c", &[INTERNAL])]));

    let mut written = Vec::new();
    for time in ["00:30", "02:20", "03:06", "04:05"] {
        let time = format!("2024/1/15 {time}:00");
        written.extend(conn_on(&mut builder, 1, &time, BOTH, EXTERNAL));
    }
    assert!(!builder.is_paused(0));
    assert!(builder.is_paused(1), "the record of 04:00 is held as well");
    for stream in [0, 1] {
        let time = "2024/1/15 05:20:00";
        written.extend(conn_on(&mut builder, stream, time, EXTERNAL, EXTERNAL));
    }
    assert_eq!(
        rows(&written),
        [
            net_row("a", "00:00", [1.0, 0.0, 1.0, 0.0]),
            net_row("b", "00:00", [0.0, 0.0, 1.0, 0.0]),
            net_marker("00:00", 2),
            net_marker("01:00", 0),
            net_row("a", "02:00", [0.0, 1.0, 0.0, 0.0]),
            net_row("b", "02:00", [0.0, 1.0, 0.0, 0.0]),
            net_marker("02:00", 2),
            net_row("a", "03:00", [2.0, 0.0, 0.0, 0.0]),
            net_row("b", "03:00", [2.0, 0.0, 0.0, 0.0]),
            net_marker("03:00", 2),
            net_row("c", "04:00", [1.0, 0.0, 0.0, 0.0]),
            net_marker("04:00", 1),
        ]
    );
}

/// A late record in the last closed window writes all of its rows in one
/// frame, ending with one marker if at least one of them is new there. It
/// counts by the networks of its own window, also after a change.
#[test]
fn late_record_writes_all_of_its_rows_in_one_frame() {
    let cases: [(&str, &[&str], Vec<_>); 4] = [
        (
            "both rows exist",
            &[ONLY_A, ONLY_B],
            vec![
                net_row("a", "00:00", [1.0, 0.0, 1.0, 0.0]),
                net_row("b", "00:00", [1.0, 0.0, 1.0, 0.0]),
            ],
        ),
        (
            "the first is new",
            &[ONLY_B],
            vec![
                net_row("a", "00:00", [0.0, 0.0, 1.0, 0.0]),
                net_row("b", "00:00", [1.0, 0.0, 1.0, 0.0]),
                net_marker("00:00", 2),
            ],
        ),
        (
            "the second is new",
            &[ONLY_A],
            vec![
                net_row("a", "00:00", [1.0, 0.0, 1.0, 0.0]),
                net_row("b", "00:00", [0.0, 0.0, 1.0, 0.0]),
                net_marker("00:00", 2),
            ],
        ),
        (
            "both are new",
            &[],
            vec![
                net_row("a", "00:00", [0.0, 0.0, 1.0, 0.0]),
                net_row("b", "00:00", [0.0, 0.0, 1.0, 0.0]),
                net_marker("00:00", 2),
            ],
        ),
    ];
    for changed in [false, true] {
        for (what, counted, expected) in &cases {
            let start = nanos(datetime_from_utc("2024/1/15 00:00:00"));
            let mut builder = single(&by_overlapping(), start).unwrap();
            for ip in *counted {
                from_ip(&mut builder, "2024/1/15 00:05:00", ip);
            }
            from_ip(&mut builder, "2024/1/15 00:06:00", EXTERNAL);
            if changed {
                builder.change_networks(pair_of(&[ONLY_B], &[network("c", &[INTERNAL])]));
            }
            from_ip(&mut builder, "2024/1/15 01:20:00", EXTERNAL);
            assert_eq!(
                frames_from_ip(&mut builder, "2024/1/15 00:40:00", BOTH),
                std::slice::from_ref(expected),
                "{what}, networks changed: {changed}"
            );
            // In no network of its window: no frame.
            let none = frames_from_ip(&mut builder, "2024/1/15 00:41:00", "10.0.0.90");
            assert!(none.is_empty(), "{none:?}");

            let (_, lines) = logged(|| from_ip(&mut builder, "2024/1/15 02:20:00", EXTERNAL));
            let warnings = containing(&lines, "after its marker");
            assert_eq!(warnings.len(), 1, "{lines:?}");
            assert!(
                warnings[0].contains("corrected or added 2 network rows"),
                "{warnings:?}"
            );
        }
    }
}

/// A policy resumed from its checkpoint writes the same values and the same
/// markers, apart from the generation, with the same networks, and counts
/// every window from there by the changed ones otherwise.
#[test]
fn restart_counts_the_stored_records_again_by_the_current_networks() {
    let stored = [
        ("00:05", BOTH),
        ("00:20", ONLY_A),
        ("01:05", ONLY_B),
        ("01:50", BOTH),
        ("02:05", "10.1.1.1"),
        ("03:20", EXTERNAL),
    ];
    let start = nanos(datetime_from_utc("2024/1/15 00:00:00"));
    let run = |policy: &TimeSeriesGenerationPolicy, generation| {
        let run = RunStart {
            start,
            resumed: true,
            generation: Some(generation),
        };
        let mut builder = WindowBuilder::try_new(policy, run, 1).unwrap();
        assert!(builder.open_stream(0));
        deliver_all(&mut builder, &stored)
            .into_iter()
            .map(|(id, start, mut values)| {
                assert_eq!(values.pop(), Some(generation as f64));
                (id, start, values)
            })
            .collect::<Vec<_>>()
    };
    let first = run(&by_overlapping(), GENERATION);
    assert_eq!(first.len(), 7, "{first:?}");
    assert_eq!(run(&by_overlapping(), GENERATION + 1), first);

    let mut changed = by_overlapping();
    changed.owned_networks = vec![
        network("b", &["10.0.0.16-10.0.0.63"]),
        network("c", &[INTERNAL]),
    ];
    let ids: Vec<String> = run(&changed, GENERATION + 1)
        .into_iter()
        .map(|(id, ..)| id)
        .collect();
    assert_eq!(
        ids,
        [
            "42/net:b", "42/net:c", "42", "42/net:b", "42/net:c", "42", "42/net:c", "42"
        ]
    );
}

/// The series cap is on the IPs of a policy grouped by IP: a network policy
/// counts every IP, more than [`MAX_SERIES_PER_POLICY`] of them, and reports
/// none as refused.
#[test]
fn cap_does_not_apply_to_a_network_policy() {
    let ips = u32::try_from(MAX_SERIES_PER_POLICY).unwrap() + 5;
    let time = nanos(datetime_from_utc("2024/1/15 00:05:00"));
    let mut by_network = by_overlapping();
    by_network.owned_networks = vec![network("all", &[INTERNAL])];
    let mut by_ip = by_network.clone();
    by_ip.group_by_unit = GroupByUnit::Ip;
    by_ip.owned_networks.clear();
    for (policy, refused) in [(by_network, 0), (by_ip, 1)] {
        let mut builder = single(&policy, 0).unwrap();
        for ip in 0..ips {
            let ip = std::net::Ipv4Addr::from_bits(0x0a00_0000 + ip).to_string();
            builder.feed(time, &conn_between(&ip, EXTERNAL)).unwrap();
        }
        let (written, lines) = logged(|| from_ip(&mut builder, "2024/1/15 01:20:00", EXTERNAL));
        assert_eq!(containing(&lines, "refused").len(), refused, "{lines:?}");
        if refused == 0 {
            assert_eq!(
                rows(&written),
                [
                    net_row("all", "00:00", [f64::from(ips), 0.0, 0.0, 0.0]),
                    net_marker("00:00", 1),
                ]
            );
        } else {
            assert_eq!(written.len(), MAX_SERIES_PER_POLICY + 1);
        }
    }
}

/// An empty internal network is warned about as for an IP policy, whatever
/// customer networks are listed. An empty list of customer networks alone is
/// not.
#[test]
fn empty_internal_network_is_warned_about() {
    for (internal, owned, warnings) in [
        (&[][..], overlapping(), 2),
        (&[INTERNAL][..], Vec::new(), 0),
    ] {
        let policy = by_networks(
            EndpointRole::Source,
            CounterpartScope::Any,
            pair_of(internal, &owned),
        );
        let mut builder = single(&policy, 0).unwrap();
        let (written, lines) =
            logged(|| deliver_all(&mut builder, &[("00:05", BOTH), ("02:20", BOTH)]));
        assert_eq!(written, [net_marker("00:00", 0), net_marker("01:00", 0)]);
        assert_eq!(
            containing(&lines, "Policy 42 has no internal network").len(),
            warnings,
            "{lines:?}"
        );
    }
}
