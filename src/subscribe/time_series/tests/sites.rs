//! Counting only the events of the policy's site: which events a policy takes
//! at each time, what an event of another site still does, and what a change
//! of the site rows and the site map changes.

use giganto_client::ingest::network::{CaptureOrigin, Conn};
use review_protocol::types::{ChannelSite, PolicySiteRow, SensorSiteRow, SensorSites, SiteMap};

use super::*;

const HERE: &str = "here";
const THERE: &str = "there";
const PORT: &str = "0000:3b:00.0";
const OTHER_PORT: &str = "0000:3b:00.1";
/// The sensors of the policies in these tests.
const S1: &str = "s1";
const S2: &str = "s2";
const BASE: i64 = i64::MIN;

fn policy_rows(rows: &[(i64, &str)]) -> Vec<PolicySiteRow> {
    rows.iter()
        .map(|(from, site)| PolicySiteRow {
            from: *from,
            site: (*site).to_string(),
        })
        .collect()
}

/// Returns a row of a sensor at `site` whose `channels` are assigned on their
/// own, in the order of the sender contract.
fn sensor_row(from: i64, site: &str, channels: &[(&str, Option<u16>, &str)]) -> SensorSiteRow {
    SensorSiteRow {
        from,
        site: site.to_string(),
        channels: channels
            .iter()
            .map(|(input_port, channel_vlan, site)| ChannelSite {
                input_port: (*input_port).to_string(),
                channel_vlan: *channel_vlan,
                site: (*site).to_string(),
            })
            .collect(),
    }
}

fn sensor(name: &str, rows: Vec<SensorSiteRow>) -> SensorSites {
    SensorSites {
        sensor: name.to_string(),
        rows,
    }
}

fn site_map(default_site: Option<&str>, sensors: Vec<SensorSites>) -> SiteMap {
    SiteMap {
        default_site: default_site.map(str::to_string),
        sensors,
        policies: Vec::new(),
        closed_periods: Vec::new(),
    }
}

/// `policy` over [`S1`] and [`S2`] at `HERE` for all time, with `map`.
fn at_here(mut policy: TimeSeriesGenerationPolicy, map: SiteMap) -> TimeSeriesGenerationPolicy {
    policy.sensors = vec![S1.to_string(), S2.to_string()];
    policy.site_rows = policy_rows(&[(BASE, HERE)]);
    policy.site_map = map;
    policy
}

/// `S1` at `HERE` and `S2` at `THERE`, for all time.
fn one_here_one_there() -> SiteMap {
    site_map(
        None,
        vec![
            sensor(S1, vec![sensor_row(BASE, HERE, &[])]),
            sensor(S2, vec![sensor_row(BASE, THERE, &[])]),
        ],
    )
}

fn sites_of(policy: &TimeSeriesGenerationPolicy) -> SiteAssignments {
    SiteAssignments {
        rows: policy.site_rows.clone(),
        map: policy.site_map.clone(),
    }
}

/// A Conn event from `orig` captured on the channel (`input_port`,
/// `channel_vlan`).
fn conn_from(orig: &str, input_port: &str, channel_vlan: Option<u16>) -> Event {
    Event::Conn(Conn {
        orig_addr: orig.parse().unwrap(),
        resp_addr: EXTERNAL.parse().unwrap(),
        origin: CaptureOrigin {
            input_port: input_port.to_string(),
            channel_vlan,
            // The original network's VLAN tells no channel apart.
            vlan: Some(100),
        },
        ..create_test_conn()
    })
}

fn at(datetime: &str) -> i64 {
    nanos(datetime_from_utc(datetime))
}

/// Delivers an event of 10.0.0.1 without an input port on `stream` at
/// `timestamp` (nanoseconds) and returns the rows written.
fn deliver_at(builder: &mut WindowBuilder, stream: usize, timestamp: i64) -> Vec<TimeSeries> {
    builder
        .feed_on(stream, timestamp, &conn_from("10.0.0.1", "", None))
        .expect("add should succeed")
}

fn deliver_on(builder: &mut WindowBuilder, stream: usize, datetime: &str) -> Vec<TimeSeries> {
    deliver_at(builder, stream, at(datetime))
}

/// Returns whether `policy` counts `event` of stream `stream` at `timestamp`.
fn counts(
    policy: &TimeSeriesGenerationPolicy,
    stream: usize,
    timestamp: i64,
    event: &Event,
) -> bool {
    let mut builder = pair(policy);
    builder.feed_on(stream, timestamp, event).unwrap();
    !builder.open.is_empty()
}

/// An ungrouped and a grouped hourly policy that count an event of 10.0.0.1.
fn ungrouped_and_grouped() -> [TimeSeriesGenerationPolicy; 2] {
    [hourly(), by_source(&["10.0.0.1"])]
}

#[test]
fn event_counts_when_its_site_and_the_policys_are_known_and_equal() {
    const TIME: &str = "2024/1/15 00:05:00";
    let sensor_at = |site| vec![sensor(S1, vec![sensor_row(BASE, site, &[])])];
    let later = at(TIME) + 1;
    let cases = [
        (
            "equal",
            policy_rows(&[(BASE, HERE)]),
            site_map(None, sensor_at(HERE)),
            true,
        ),
        (
            "different",
            policy_rows(&[(BASE, HERE)]),
            site_map(None, sensor_at(THERE)),
            false,
        ),
        (
            "the sensor's site comes before the default one",
            policy_rows(&[(BASE, HERE)]),
            site_map(Some(HERE), sensor_at(THERE)),
            false,
        ),
        (
            "a sensor not in the map at the default site",
            policy_rows(&[(BASE, HERE)]),
            site_map(Some(HERE), Vec::new()),
            true,
        ),
        (
            "a sensor not in the map at another default site",
            policy_rows(&[(BASE, HERE)]),
            site_map(Some(THERE), Vec::new()),
            false,
        ),
        (
            "a sensor not in the map without a default site",
            policy_rows(&[(BASE, HERE)]),
            site_map(None, Vec::new()),
            false,
        ),
        (
            "the policy's site is unknown yet, with a default site",
            policy_rows(&[(later, HERE)]),
            site_map(Some(HERE), sensor_at(HERE)),
            false,
        ),
        (
            "no site rows with a map: the sender gives no site",
            Vec::new(),
            site_map(Some(THERE), sensor_at(THERE)),
            true,
        ),
        (
            "no site rows and no map",
            Vec::new(),
            SiteMap::default(),
            true,
        ),
    ];
    for policy in ungrouped_and_grouped() {
        for (what, rows, map, expected) in &cases {
            let mut policy = at_here(policy.clone(), map.clone());
            policy.site_rows.clone_from(rows);
            assert_eq!(
                counts(&policy, 0, at(TIME), &conn_from("10.0.0.1", PORT, None)),
                *expected,
                "{what}, grouped by {:?}",
                policy.group_by
            );
        }
    }
}

/// One sensor whose channels are in two sites: the input port and the channel
/// VLAN together name the channel, the untagged one is a channel of its own,
/// and any other channel, also an empty input port, is at the sensor's site.
#[test]
fn channel_of_an_event_gives_its_site() {
    let channels = [
        (PORT, None, HERE),
        (PORT, Some(100), THERE),
        (PORT, Some(200), HERE),
        (OTHER_PORT, Some(100), HERE),
    ];
    let map = site_map(
        None,
        vec![sensor(S1, vec![sensor_row(BASE, THERE, &channels)])],
    );
    let cases = [
        (PORT, None, true),
        (PORT, Some(100), false),
        (PORT, Some(200), true),
        (OTHER_PORT, Some(100), true),
        // Not in the map: at the sensor's own site.
        (PORT, Some(300), false),
        (OTHER_PORT, None, false),
        ("0000:3b:00.2", None, false),
        ("", None, false),
        ("", Some(200), false),
    ];
    for policy in ungrouped_and_grouped() {
        let policy = at_here(policy, map.clone());
        for (input_port, channel_vlan, expected) in cases {
            assert_eq!(
                counts(
                    &policy,
                    0,
                    at("2024/1/15 00:05:00"),
                    &conn_from("10.0.0.1", input_port, channel_vlan)
                ),
                expected,
                "{input_port:?} {channel_vlan:?}, grouped by {:?}",
                policy.group_by
            );
        }
    }
}

/// The same address on two sensors in different sites is one host of the
/// policy's site and one of another.
#[test]
fn stream_index_gives_the_sensor_of_an_event() {
    let mut builder = pair(&at_here(by_source(&["10.0.0.1"]), one_here_one_there()));
    deliver_on(&mut builder, 1, "2024/1/15 00:05:00");
    assert!(builder.open.is_empty(), "{S2} is in another site");
    deliver_on(&mut builder, 0, "2024/1/15 00:20:00");
    deliver_on(&mut builder, 1, "2024/1/15 00:35:00");
    assert!(deliver_on(&mut builder, 1, "2024/1/15 01:20:00").is_empty());
    assert_eq!(
        rows(&deliver_on(&mut builder, 0, "2024/1/15 01:20:00")),
        [
            row("42/10.0.0.1", "2024/1/15 00:00:00", [0.0, 1.0, 0.0, 0.0]),
            marker("2024/1/15 00:00:00", 1),
        ]
    );
}

/// Events of another site on one stream and on both pass windows by event
/// time. A grouped policy writes `[0, generation]` for a window in which no
/// event was of its site, and an ungrouped one writes nothing.
#[test]
fn events_of_another_site_pass_windows_by_event_time() {
    let grouped_policy = at_here(by_source(&["10.0.0.1"]), one_here_one_there());
    let mut builder = pair(&grouped_policy);
    deliver_on(&mut builder, 0, "2024/1/15 00:05:00");
    deliver_on(&mut builder, 0, "2024/1/15 01:20:00");
    assert_eq!(
        rows(&deliver_on(&mut builder, 1, "2024/1/15 01:20:00")),
        [
            row("42/10.0.0.1", "2024/1/15 00:00:00", [1.0, 0.0, 0.0, 0.0]),
            marker("2024/1/15 00:00:00", 1),
        ]
    );

    for (policy, expected) in [
        (
            by_source(&["10.0.0.1"]),
            vec![marker("2024/1/15 00:00:00", 0)],
        ),
        (hourly(), Vec::new()),
    ] {
        let mut builder = pair(&at_here(policy, site_map(Some(THERE), Vec::new())));
        for datetime in ["2024/1/15 00:05:00", "2024/1/15 01:20:00"] {
            assert!(deliver_on(&mut builder, 0, datetime).is_empty());
        }
        let written = deliver_on(&mut builder, 1, "2024/1/15 01:20:00");
        assert_eq!(rows(&written), expected);
        assert_eq!(
            builder.current,
            datetime_from_utc("2024/1/15 01:00:00"),
            "00:00 closed"
        );
    }
}

/// With only events of another site on one stream or on both, windows close by
/// the idle rule after the replay ends.
#[test]
fn events_of_another_site_close_windows_by_the_idle_rule() {
    let start = "2024/1/15 00:00:00";
    let cases = [
        (
            one_here_one_there(),
            vec![
                row("42/10.0.0.1", start, [1.0, 0.0, 0.0, 0.0]),
                marker(start, 1),
            ],
        ),
        (site_map(Some(THERE), Vec::new()), vec![marker(start, 0)]),
    ];
    for (map, expected) in cases {
        let mut builder = pair(&at_here(by_source(&["10.0.0.1"]), map));
        let origin = Instant::now();
        for stream in [0, 1] {
            assert!(deliver_on(&mut builder, stream, "2024/1/15 00:05:00").is_empty());
            assert!(builder.replay_end(stream, origin));
        }
        let clock = |after_secs| {
            clock_at(
                origin,
                Duration::from_secs(after_secs),
                datetime_from_utc("2024/1/15 01:15:00"),
            )
        };
        assert!(builder.close_rows(&clock(29)).is_empty());
        assert_eq!(rows(&builder.close_rows(&clock(30))), expected);
    }
}

/// An event of another site is not reported as dropped when it is late,
/// corrects no closed window, pauses no stream when it is far ahead, and takes
/// no place among a grouped policy's IPs.
#[test]
fn event_of_another_site_is_ignored_like_one_the_address_filter_rejects() {
    let mut builder = pair(&at_here(
        by_source(&["10.0.0.1", "10.0.0.2"]),
        one_here_one_there(),
    ));
    builder.max_series = 1;
    let other = conn_from("10.0.0.2", PORT, None);
    builder
        .feed_on(1, at("2024/1/15 00:01:00"), &other)
        .unwrap();
    assert!(builder.accepted.is_empty());

    // Two windows ahead: an event that counts would pause its stream.
    builder
        .feed_on(1, at("2024/1/15 05:00:00"), &other)
        .unwrap();
    assert!(!builder.is_paused(1));

    deliver_on(&mut builder, 0, "2024/1/15 00:05:00");
    assert_eq!(
        builder.accepted.len(),
        1,
        "the IP of the site has the place"
    );
    deliver_on(&mut builder, 0, "2024/1/15 01:05:00");
    let written = deliver_on(&mut builder, 0, "2024/1/15 02:20:00");
    assert_eq!(rows(&written).len(), 4, "00:00 and 01:00 close");
    // 01:00 is the last closed window and 00:00 is older.
    for datetime in ["2024/1/15 01:10:00", "2024/1/15 00:10:00"] {
        assert!(
            builder.feed_on(1, at(datetime), &other).unwrap().is_empty(),
            "{datetime}"
        );
    }
    assert_eq!(builder.dropped, 0);
    assert!(builder.refused.is_empty());
    // The same late event on the stream of the policy's site is dropped.
    deliver_on(&mut builder, 0, "2024/1/15 00:10:00");
    assert_eq!(builder.dropped, 1);
}

/// In a window that spans a change of a channel's site, of the sensor's or of
/// the policy's, each event is judged at its own time, to the nanosecond.
#[test]
fn each_event_of_a_window_is_judged_at_its_own_time() {
    let change = at("2024/1/15 00:30:00");
    let moved = |before: &str, after: &str| {
        site_map(
            None,
            vec![sensor(
                S1,
                vec![
                    sensor_row(BASE, before, &[]),
                    sensor_row(change, after, &[]),
                ],
            )],
        )
    };
    let channel_moved = site_map(
        None,
        vec![sensor(
            S1,
            vec![
                sensor_row(BASE, THERE, &[]),
                sensor_row(change, THERE, &[(PORT, None, HERE)]),
            ],
        )],
    );
    let here = policy_rows(&[(BASE, HERE)]);
    let policy_moved = policy_rows(&[(BASE, THERE), (change, HERE)]);
    let cases = [
        ("into the site", &here, moved(THERE, HERE), [0.0, 0.0, 2.0]),
        (
            "out of the site",
            &here,
            moved(HERE, THERE),
            [0.0, 1.0, 0.0],
        ),
        ("a channel", &here, channel_moved, [0.0, 0.0, 2.0]),
        (
            "the policy",
            &policy_moved,
            site_map(Some(HERE), Vec::new()),
            [0.0, 0.0, 2.0],
        ),
        (
            "the sensor and the policy together",
            &policy_moved,
            moved(THERE, HERE),
            [0.0, 1.0, 2.0],
        ),
    ];
    for (what, policy_rows, map, [first, before, after]) in cases {
        let mut policy = at_here(hourly(), map);
        policy.site_rows.clone_from(policy_rows);
        let mut builder = pair(&policy);
        for timestamp in [change - 1, change, change + 1] {
            builder
                .feed_on(0, timestamp, &conn_from("10.0.0.1", PORT, None))
                .unwrap();
        }
        assert_eq!(open(&builder).series, [first, before, after, 0.0], "{what}");
    }
}

/// The first move of a sensor adds a row to a sensor that had only its base
/// row. The new map applies to every event judged after it arrives, by the
/// time of the event, and what was counted stays.
#[test]
fn changed_sites_apply_to_the_next_event_and_keep_what_was_counted() {
    let base = at_here(
        hourly(),
        site_map(None, vec![sensor(S1, vec![sensor_row(BASE, HERE, &[])])]),
    );
    let mut builder = pair(&base);
    deliver_on(&mut builder, 0, "2024/1/15 00:05:00");
    // After the change took effect but before the new map arrived: counted by
    // the old one.
    deliver_on(&mut builder, 0, "2024/1/15 00:31:00");

    let mut moved = base;
    moved.site_map = site_map(
        None,
        vec![sensor(
            S1,
            vec![
                sensor_row(BASE, HERE, &[]),
                sensor_row(at("2024/1/15 00:30:00"), THERE, &[]),
            ],
        )],
    );
    builder.change_sites(sites_of(&moved));
    assert_eq!(open(&builder).series, [1.0, 0.0, 1.0, 0.0], "counted stays");
    deliver_on(&mut builder, 0, "2024/1/15 00:32:00");
    // An event from before the change still counts.
    deliver_on(&mut builder, 0, "2024/1/15 00:20:00");
    assert_eq!(open(&builder).series, [1.0, 1.0, 1.0, 0.0]);

    // The policy follows its sensor: rows and map are replaced together.
    moved.site_rows = policy_rows(&[(BASE, HERE), (at("2024/1/15 00:30:00"), THERE)]);
    builder.change_sites(sites_of(&moved));
    deliver_on(&mut builder, 0, "2024/1/15 00:50:00");
    assert_eq!(open(&builder).series, [1.0, 1.0, 1.0, 1.0]);
}

/// The decision on an event a paused stream holds stays when the sites
/// change, in both directions: a held event counts, and an event ignored
/// before does not come back.
#[test]
fn held_event_keeps_its_decision_when_the_sites_change() {
    let policy = at_here(hourly(), site_map(Some(HERE), Vec::new()));
    let mut builder = pair(&policy);
    deliver_on(&mut builder, 0, "2024/1/15 00:05:00");
    deliver_on(&mut builder, 0, "2024/1/15 02:30:00");
    assert!(builder.is_paused(0));

    let away = at_here(hourly(), site_map(Some(THERE), Vec::new()));
    builder.change_sites(sites_of(&away));
    assert!(builder.is_paused(0));
    // Of another site now, but it still lets 00:00 close.
    let written = deliver_on(&mut builder, 1, "2024/1/15 01:20:00");
    assert_eq!(
        starts_and_values(&written),
        [(
            datetime_from_utc("2024/1/15 00:00:00"),
            vec![1.0, 0.0, 0.0, 0.0]
        )]
    );
    assert!(!builder.is_paused(0));
    assert_eq!(
        open_windows(&builder),
        [(
            datetime_from_utc("2024/1/15 02:00:00"),
            vec![0.0, 0.0, 1.0, 0.0]
        )],
        "only the held event"
    );
}

/// A change of the sites and of the internal network together: the sites
/// apply to the next event, the network from its window boundary.
#[test]
fn changed_network_still_waits_for_its_boundary_when_the_sites_change() {
    let policy = at_here(by_source(&["10.0.0.1"]), site_map(Some(THERE), Vec::new()));
    let mut builder = pair(&policy);
    let conn = |orig| conn_from(orig, PORT, None);
    builder
        .feed_on(0, at("2024/1/15 00:05:00"), &conn("10.0.0.1"))
        .unwrap();
    builder.change_networks(only_internal(of_hosts(&["10.0.0.2"])));
    builder.change_sites(SiteAssignments {
        rows: policy.site_rows,
        map: site_map(Some(HERE), Vec::new()),
    });
    let mut written = Vec::new();
    for (stream, datetime, orig) in [
        (0, "2024/1/15 00:20:00", "10.0.0.1"),
        (0, "2024/1/15 00:21:00", "10.0.0.2"),
        (0, "2024/1/15 01:20:00", "10.0.0.1"),
        (0, "2024/1/15 01:21:00", "10.0.0.2"),
        (0, "2024/1/15 02:20:00", EXTERNAL),
        (1, "2024/1/15 02:20:00", EXTERNAL),
    ] {
        written.extend(builder.feed_on(stream, at(datetime), &conn(orig)).unwrap());
    }
    assert_eq!(
        rows(&written),
        [
            row("42/10.0.0.1", "2024/1/15 00:00:00", [0.0, 1.0, 0.0, 0.0]),
            marker("2024/1/15 00:00:00", 1),
            row("42/10.0.0.2", "2024/1/15 01:00:00", [0.0, 1.0, 0.0, 0.0]),
            marker("2024/1/15 01:00:00", 1),
        ]
    );
}

/// Stored events: one every 15 minutes over three hours on both streams, then
/// one that passes them all.
fn replay(builder: &mut WindowBuilder, from: i64) -> Vec<TimeSeries> {
    let start = at("2024/1/15 00:00:00");
    let mut written = Vec::new();
    for timestamp in (0..12)
        .map(|quarter| start + nanos(quarter * 900))
        .chain([at("2024/1/15 03:20:00")])
        .filter(|timestamp| *timestamp >= from)
    {
        for stream in [0, 1] {
            written.extend(deliver_at(builder, stream, timestamp));
        }
    }
    written
}

/// Over the stored events from the beginning, a policy that followed its
/// sensor to another site counts those of the sensor before and after the
/// move, both while the change is in the history and once only the base rows
/// are left. A policy that stayed counts only those before the move, and a
/// new one at the sensor's later site only those after it.
#[test]
fn stored_events_are_judged_by_the_assignment_at_their_time() {
    let change = at("2024/1/15 01:30:00");
    let history = site_map(
        None,
        vec![
            sensor(
                S1,
                vec![sensor_row(BASE, HERE, &[]), sensor_row(change, THERE, &[])],
            ),
            sensor(S2, vec![sensor_row(BASE, "elsewhere", &[])]),
        ],
    );
    let base_only = site_map(
        None,
        vec![
            sensor(S1, vec![sensor_row(BASE, THERE, &[])]),
            sensor(S2, vec![sensor_row(BASE, "elsewhere", &[])]),
        ],
    );
    let all = vec![
        (0, vec![1.0, 1.0, 1.0, 1.0]),
        (1, vec![1.0, 1.0, 1.0, 1.0]),
        (2, vec![1.0, 1.0, 1.0, 1.0]),
    ];
    let cases = [
        (
            "followed, with the change in the history",
            policy_rows(&[(BASE, HERE), (change, THERE)]),
            &history,
            all.clone(),
        ),
        (
            "followed, with only the base rows left",
            policy_rows(&[(BASE, THERE)]),
            &base_only,
            all,
        ),
        (
            "stayed",
            policy_rows(&[(BASE, HERE)]),
            &history,
            vec![(0, vec![1.0, 1.0, 1.0, 1.0]), (1, vec![1.0, 1.0, 0.0, 0.0])],
        ),
        (
            "new at the sensor's later site",
            policy_rows(&[(BASE, THERE)]),
            &history,
            vec![(1, vec![0.0, 0.0, 1.0, 1.0]), (2, vec![1.0, 1.0, 1.0, 1.0])],
        ),
    ];
    let start = datetime_from_utc("2024/1/15 00:00:00");
    for (what, rows, map, expected) in cases {
        let mut policy = at_here(hourly(), map.clone());
        policy.site_rows = rows;
        let written = replay(&mut pair(&policy), 0);
        let expected: Vec<_> = expected
            .into_iter()
            .map(|(hour, values)| (start + hour * 3600, values))
            .collect();
        assert_eq!(starts_and_values(&written), expected, "{what}");
    }
}

/// Counting the same stored events again with the same rows and map gives the
/// same values, from the beginning and from a checkpoint.
#[test]
fn stored_events_counted_again_give_the_same_values() {
    let change = at("2024/1/15 01:30:00");
    let map = site_map(
        None,
        vec![sensor(
            S1,
            vec![sensor_row(BASE, THERE, &[]), sensor_row(change, HERE, &[])],
        )],
    );
    for policy in ungrouped_and_grouped() {
        let policy = at_here(policy, map.clone());
        let first = replay(&mut pair(&policy), 0);
        assert_eq!(
            starts_and_values(&first),
            starts_and_values(&replay(&mut pair(&policy), 0))
        );

        let checkpoint = at("2024/1/15 01:00:00");
        let mut resumed =
            WindowBuilder::try_new(&policy, run_from(&policy, checkpoint), 2).unwrap();
        assert!(resumed.open_stream(0) && resumed.open_stream(1));
        let again = replay(&mut resumed, checkpoint);
        let from_checkpoint: Vec<_> = starts_and_values(&first)
            .into_iter()
            .filter(|(window_start, _)| nanos(*window_start) >= checkpoint)
            .collect();
        assert_ne!(from_checkpoint, []);
        assert_eq!(starts_and_values(&again), from_checkpoint);
    }
}
