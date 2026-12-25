//! Leaving out the events of times in which a sensor belonged to another
//! customer: which events are closed, what a closed event still does, which
//! windows lie wholly in closed periods and are not written, and what a change
//! of the closed periods changes.

use giganto_client::ingest::network::Conn;
use review_protocol::types::{PolicySiteRow, SensorClosedPeriod, SensorSiteRow, SensorSites};

use super::*;

const S1: &str = "s1";
const S2: &str = "s2";
const IP: &str = "10.0.0.1";
const OTHER_IP: &str = "10.0.0.2";
const HOUR: i64 = 3600 * SECOND_TO_NANO;
const DAY: i64 = 24 * HOUR;
const EMPTY_NETWORK: &str = "has no internal network";

/// A closed period: the sensor, the start and the excluded end.
type Period<'a> = (&'a str, i64, i64);

/// Returns the start of the test day, in nanoseconds.
fn day() -> i64 {
    at("2024/1/15 00:00:00")
}

fn at(datetime: &str) -> i64 {
    nanos(datetime_from_utc(datetime))
}

/// Returns a map that holds only `periods`, in the order of the sender
/// contract.
fn closed(periods: &[Period]) -> SiteMap {
    let mut closed_periods: Vec<_> = periods
        .iter()
        .map(|(sensor, start, end)| SensorClosedPeriod {
            sensor: (*sensor).to_string(),
            start: *start,
            end: *end,
        })
        .collect();
    closed_periods.sort_unstable_by(|a, b| (&a.sensor, a.start).cmp(&(&b.sensor, b.start)));
    SiteMap {
        closed_periods,
        ..SiteMap::default()
    }
}

/// `policy` over `sensors` with `periods` and without site rows.
fn over(
    mut policy: TimeSeriesGenerationPolicy,
    sensors: &[&str],
    periods: &[Period],
) -> TimeSeriesGenerationPolicy {
    policy.sensors = sensors.iter().map(|sensor| (*sensor).to_string()).collect();
    policy.site_map = closed(periods);
    policy
}

/// `policy` with site rows and assignments that put it and its sensors in one
/// site for all time.
fn in_one_site(mut policy: TimeSeriesGenerationPolicy) -> TimeSeriesGenerationPolicy {
    policy.site_rows = vec![PolicySiteRow {
        from: i64::MIN,
        site: "site".to_string(),
    }];
    policy.site_map.sensors = policy
        .sensors
        .iter()
        .map(|sensor| SensorSites {
            sensor: sensor.clone(),
            rows: vec![SensorSiteRow {
                from: i64::MIN,
                site: "site".to_string(),
                channels: Vec::new(),
            }],
        })
        .collect();
    policy
}

/// An ungrouped and a grouped hourly policy that count an event of [`IP`].
fn ungrouped_and_grouped() -> [TimeSeriesGenerationPolicy; 2] {
    [hourly(), by_source(&[IP, OTHER_IP])]
}

/// Changes the closed periods of `builder` alone.
fn change(builder: &mut WindowBuilder, periods: &[Period]) {
    let rows = builder.policy.site_rows.clone();
    let map = SiteMap {
        closed_periods: closed(periods).closed_periods,
        ..builder.policy.site_map.clone()
    };
    builder.change_sites(SiteAssignments { rows, map });
}

/// A builder with every stream of `policy` open, requested from `start`:
/// a checkpoint, or 0 for a new policy.
fn builder_from(policy: &TimeSeriesGenerationPolicy, start: i64) -> WindowBuilder {
    let streams = policy.sensors.len();
    let mut builder = WindowBuilder::try_new(policy, run_from(policy, start), streams).unwrap();
    for stream in 0..streams {
        assert!(builder.open_stream(stream));
    }
    builder
}

fn session(orig: &str, began: i64) -> Event {
    Event::Conn(Conn {
        orig_addr: orig.parse().unwrap(),
        resp_addr: EXTERNAL.parse().unwrap(),
        start_time: began,
        ..create_test_conn()
    })
}

/// Delivers on `stream` an event of `orig` from `began` to `timestamp`.
fn deliver_session(
    builder: &mut WindowBuilder,
    stream: usize,
    orig: &str,
    began: i64,
    timestamp: i64,
) -> Vec<TimeSeries> {
    builder
        .feed_on(stream, timestamp, &session(orig, began))
        .expect("add should succeed")
}

/// Delivers on `stream` an event of [`IP`] that began when it ended.
fn deliver_at(builder: &mut WindowBuilder, stream: usize, timestamp: i64) -> Vec<TimeSeries> {
    deliver_session(builder, stream, IP, timestamp, timestamp)
}

/// Delivers an event of [`IP`] on every stream at each of `times`, in order.
fn replay(builder: &mut WindowBuilder, times: impl IntoIterator<Item = i64>) -> Vec<TimeSeries> {
    let mut written = Vec::new();
    for timestamp in times {
        for stream in 0..builder.streams.len() {
            written.extend(deliver_at(builder, stream, timestamp));
        }
    }
    written
}

/// Returns the hours after [`day`] whose markers are in `written`, in order.
fn marked_hours(written: &[TimeSeries]) -> Vec<i64> {
    written
        .iter()
        .filter(|series| series.time_series_id == GROUPED_ID.to_string())
        .map(|series| (nanos(series.start_secs) - day()) / HOUR)
        .collect()
}

/// Returns the hour after [`day`] and the slot values of each row of [`IP`].
fn ip_rows(written: &[TimeSeries]) -> Vec<(i64, Vec<f64>)> {
    written
        .iter()
        .filter(|series| series.time_series_id == format!("{GROUPED_ID}/{IP}"))
        .map(|series| {
            let (_, values) = series.series.split_last().unwrap();
            ((nanos(series.start_secs) - day()) / HOUR, values.to_vec())
        })
        .collect()
}

/// An event is judged from its start to its own time, both included, while a
/// period excludes its end. This holds with and without site rows, for an
/// ungrouped and a grouped policy.
#[test]
fn event_that_overlaps_a_closed_period_does_not_count() {
    let (from, to) = (day() + 1000, day() + 2000);
    let (again, again_to) = (day() + 5000, day() + 6000);
    let cases = [
        ("ends 1 ns before", from - 500, from - 1, true),
        ("ends exactly at the start", from - 500, from, false),
        ("begins 1 ns before the end", to - 1, to + 500, false),
        ("begins exactly at the end", to, to + 500, true),
        ("inside", from + 1, to - 1, false),
        ("open when the sensor moved", from - 500, from + 500, false),
        ("open when it came back", to - 500, to + 500, false),
        ("spans the whole period", from - 500, to + 500, false),
        ("between two periods", to, again - 1, true),
        ("reaches the second period", to, again, false),
        ("after the second period", again_to, again_to + 1, true),
    ];
    let periods = [
        (S1, from, to),
        (S1, again, again_to),
        // Neither another sensor of the policy nor one that is not.
        (S2, i64::MIN, i64::MAX),
        ("s0", i64::MIN, i64::MAX),
    ];
    for policy in ungrouped_and_grouped() {
        let policy = over(policy, &[S1, S2], &periods);
        for policy in [policy.clone(), in_one_site(policy)] {
            for (what, began, timestamp, expected) in cases {
                let mut builder = pair(&policy);
                deliver_session(&mut builder, 0, IP, began, timestamp);
                assert_eq!(
                    !builder.open.is_empty(),
                    expected,
                    "{what}, grouped by {:?}, {} site rows",
                    policy.group_by,
                    policy.site_rows.len()
                );
                assert_eq!(builder.dropped, 0, "{what}");
            }
        }
    }
}

/// A name in the closed periods alone changes nothing for the policy's own
/// sensors.
#[test]
fn periods_of_other_sensors_change_nothing() {
    let times = || [0, 1, 2, 4].map(|hour| day() + hour * HOUR + HOUR / 2);
    for policy in ungrouped_and_grouped() {
        let without = over(policy, &[S1], &[]);
        let mut with = without.clone();
        with.site_map = closed(&[("a", i64::MIN, i64::MAX), ("z", i64::MIN, i64::MAX)]);
        let expected = starts_and_values(&replay(&mut builder_from(&without, 0), times()));
        assert_ne!(expected, []);
        assert_eq!(
            starts_and_values(&replay(&mut builder_from(&with, 0), times())),
            expected
        );
    }
}

/// A new policy over the stored events of a sensor that belonged to another
/// customer first counts only those from the move on, and a grouped one writes
/// its first marker for the window of the first of them.
#[test]
fn new_policy_leaves_out_the_events_from_before_the_sensor_came() {
    let came = day() + 2 * HOUR + HOUR / 2;
    // One event every 15 minutes over five hours.
    let times = || (0..20).map(|quarter| day() + quarter * HOUR / 4);
    let expected = [(2, vec![0.0, 0.0, 1.0, 1.0]), (3, vec![1.0, 1.0, 1.0, 1.0])];
    for site_rows in [false, true] {
        let [ungrouped, grouped] = ungrouped_and_grouped().map(|policy| {
            let policy = over(policy, &[S1], &[(S1, i64::MIN, came)]);
            if site_rows {
                in_one_site(policy)
            } else {
                policy
            }
        });
        let written = replay(&mut builder_from(&ungrouped, 0), times());
        let hours: Vec<_> = starts_and_values(&written)
            .into_iter()
            .map(|(start, values)| ((nanos(start) - day()) / HOUR, values))
            .collect();
        assert_eq!(hours, expected);

        let written = replay(&mut builder_from(&grouped, 0), times());
        assert_eq!(ip_rows(&written), expected);
        assert_eq!(marked_hours(&written), [2, 3]);
    }
}

/// A sensor is away for 16 days and comes back. Neither a new policy nor one
/// that resumes from before writes a row or a marker for the windows wholly in
/// that time. The windows in which it begins and ends have their markers and
/// hold only what is not closed.
#[test]
fn windows_of_a_long_closed_time_have_neither_rows_nor_markers() {
    let left = day() + HOUR + HOUR / 2;
    let back = day() + 16 * DAY + HOUR / 4;
    // One event every 15 minutes, also while the sensor is away.
    let times = |from: i64| {
        (0..16 * 96 + 12)
            .map(|quarter| day() + quarter * HOUR / 4)
            .filter(move |timestamp| *timestamp >= from)
    };
    let policy = over(by_source(&[IP]), &[S1], &[(S1, left, back)]);
    let last = 16 * 24;
    for checkpoint in [0, day() + HOUR] {
        let written = replay(&mut builder_from(&policy, checkpoint), times(checkpoint));
        let mut hours = vec![1, last, last + 1];
        let mut rows = vec![
            (1, vec![1.0, 1.0, 0.0, 0.0]),
            (last, vec![0.0, 1.0, 1.0, 1.0]),
            (last + 1, vec![1.0; 4]),
        ];
        if checkpoint == 0 {
            hours.insert(0, 0);
            rows.insert(0, (0, vec![1.0; 4]));
        }
        assert_eq!(marked_hours(&written), hours, "from {checkpoint}");
        assert_eq!(ip_rows(&written), rows, "from {checkpoint}");
    }
}

/// Which hours of a two-sensor policy without any event get a marker.
#[test]
fn window_is_left_out_only_if_every_sensor_is_closed_throughout() {
    let hour = |hours: i64| day() + hours * HOUR;
    let cases: [(&str, Vec<Period>, Vec<i64>); 12] = [
        ("no period", vec![], vec![0, 1, 2, 3]),
        (
            "one sensor",
            vec![(S1, i64::MIN, i64::MAX)],
            vec![0, 1, 2, 3],
        ),
        (
            "both for exactly one window",
            vec![(S1, hour(1), hour(2)), (S2, hour(1), hour(2))],
            vec![0, 2, 3],
        ),
        (
            "one starts 1 ns late",
            vec![(S1, hour(1) + 1, hour(2)), (S2, hour(1), hour(2))],
            vec![0, 1, 2, 3],
        ),
        (
            "one ends 1 ns early",
            vec![(S1, hour(1), hour(2) - 1), (S2, hour(1), hour(2))],
            vec![0, 1, 2, 3],
        ),
        (
            "both 1 ns beyond the window on either side",
            vec![
                (S1, hour(1) - 1, hour(2) + 1),
                (S2, hour(1) - 1, hour(2) + 1),
            ],
            vec![0, 2, 3],
        ),
        (
            "one after the other, together over the window",
            vec![
                (S1, hour(1), hour(1) + HOUR / 2),
                (S2, hour(1) + HOUR / 2, hour(2)),
            ],
            vec![0, 1, 2, 3],
        ),
        (
            "each in two adjoining periods",
            vec![
                (S1, hour(1), hour(1) + 7),
                (S1, hour(1) + 7, hour(2)),
                (S2, i64::MIN, hour(1) + 9),
                (S2, hour(1) + 9, hour(3)),
            ],
            vec![0, 2, 3],
        ),
        (
            "1 ns between two periods of one sensor",
            vec![
                (S1, hour(1), hour(1) + 7),
                (S1, hour(1) + 8, hour(2)),
                (S2, i64::MIN, i64::MAX),
            ],
            vec![0, 1, 2, 3],
        ),
        (
            "both from the beginning",
            vec![(S1, i64::MIN, hour(2)), (S2, i64::MIN, hour(3))],
            vec![2, 3],
        ),
        (
            "both without an end",
            vec![(S1, hour(1), i64::MAX), (S2, hour(3), i64::MAX)],
            vec![0, 1, 2],
        ),
        (
            "one, and a name that is not the policy's",
            vec![(S1, i64::MIN, i64::MAX), ("s3", i64::MIN, i64::MAX)],
            vec![0, 1, 2, 3],
        ),
    ];
    for (what, periods, expected) in cases {
        let policy = over(by_source(&[IP]), &[S1, S2], &periods);
        let mut builder = builder_from(&policy, day());
        let origin = Instant::now();
        assert!(builder.replay_end(0, origin) && builder.replay_end(1, origin));
        let written = builder.close_rows(&clock_at(
            origin,
            Duration::from_secs(30),
            datetime_from_utc("2024/1/15 04:15:00"),
        ));
        assert_eq!(marked_hours(&written), expected, "{what}");
    }
}

/// While one of two sensors is closed, the events of the other count as
/// before, and every window gets its marker, also one whose events were all
/// closed.
#[test]
fn events_of_the_other_sensor_count_while_one_is_closed() {
    let policy = over(
        by_source(&[IP]),
        &[S1, S2],
        &[(S1, day() + HOUR, day() + 3 * HOUR)],
    );
    let mut builder = builder_from(&policy, 0);
    let mut written = Vec::new();
    for (stream, hour) in [(0, 0), (1, 0), (0, 1), (1, 1), (0, 2), (0, 3), (1, 3)] {
        written.extend(deliver_at(&mut builder, stream, day() + hour * HOUR + 1));
    }
    written.extend(replay(&mut builder, [day() + 5 * HOUR]));
    assert_eq!(
        ip_rows(&written),
        [(0, 2.0), (1, 1.0), (3, 2.0)].map(|(hour, count)| (hour, vec![count, 0.0, 0.0, 0.0]))
    );
    assert_eq!(marked_hours(&written), [0, 1, 2, 3], "02:00 is all closed");
}

/// Closed events let windows close exactly when events that the address filter
/// rejects do, by event time and by the idle rule, on one stream or on both.
#[test]
fn closed_events_close_windows_when_rejected_events_do() {
    // With both sensors closed, the windows from 01:00 on lie wholly in closed
    // periods; with one, none does.
    let one = [(S1, day() + 7, i64::MAX)];
    let both = [
        (S1, day() + 7, i64::MAX),
        (S2, day() + 7, day() + 100 * HOUR),
    ];
    for policy in ungrouped_and_grouped() {
        for periods in [&one[..], &both[..]] {
            let closing = over(policy.clone(), &[S1, S2], periods);
            let open = over(policy.clone(), &[S1, S2], &[]);
            let is_closed = |stream: usize| periods.iter().any(|(s, _, _)| *s == [S1, S2][stream]);
            let mut with_closed = builder_from(&closing, day());
            let mut with_rejected = builder_from(&open, day());
            with_rejected.policy.src_ip = Some(IP.parse().unwrap());
            for (stream, minute) in [
                (0, 5),
                (1, 10),
                (0, 70),
                (1, 74),
                (0, 76),
                (1, 76),
                (0, 400),
                (1, 130),
                (1, 200),
                (0, 401),
                (1, 330),
            ] {
                let timestamp = day() + minute * 60 * SECOND_TO_NANO;
                deliver_at(&mut with_closed, stream, timestamp);
                let orig = if is_closed(stream) { EXTERNAL } else { IP };
                deliver_session(&mut with_rejected, stream, orig, timestamp, timestamp);
                assert_eq!(
                    with_closed.current, with_rejected.current,
                    "stream {stream}, minute {minute}, {periods:?}"
                );
                assert_eq!(
                    with_closed.is_paused(stream),
                    with_rejected.is_paused(stream)
                );
            }
            let origin = Instant::now();
            for (seconds, wall) in [
                (29, "2024/1/15 09:15:00"),
                (30, "2024/1/15 09:14:59"),
                (30, "2024/1/15 09:15:00"),
            ] {
                for builder in [&mut with_closed, &mut with_rejected] {
                    for stream in [0, 1] {
                        builder.replay_end(stream, origin);
                    }
                    builder.close_rows(&clock_at(
                        origin,
                        Duration::from_secs(seconds),
                        datetime_from_utc(wall),
                    ));
                }
                assert_eq!(
                    with_closed.current, with_rejected.current,
                    "{seconds} {wall}"
                );
            }
            assert_eq!(nanos(with_closed.current), day() + 9 * HOUR);
        }
    }
}

/// A closed event is not reported as dropped when it is late, corrects no
/// written window, pauses no stream when it is far ahead, and takes no place
/// among a grouped policy's IPs, nor is its IP refused when none is left.
#[test]
fn closed_event_is_ignored_like_one_the_address_filter_rejects() {
    let policy = over(
        by_source(&[IP, OTHER_IP]),
        &[S1, S2],
        &[(S2, i64::MIN, i64::MAX)],
    );
    let mut builder = builder_from(&policy, day());
    builder.max_series = 1;
    let closed_at = |builder: &mut WindowBuilder, timestamp| {
        deliver_session(builder, 1, OTHER_IP, timestamp, timestamp)
    };
    closed_at(&mut builder, day() + 1);
    assert!(builder.accepted.is_empty());
    closed_at(&mut builder, day() + 5 * HOUR);
    assert!(!builder.is_paused(1), "far ahead");

    deliver_at(&mut builder, 0, day() + 2);
    assert_eq!(builder.accepted.len(), 1);
    closed_at(&mut builder, day() + 3);
    assert!(builder.refused.is_empty(), "the limit is reached");

    deliver_at(&mut builder, 0, day() + HOUR + 1);
    let written = deliver_at(&mut builder, 0, day() + 2 * HOUR + HOUR / 2);
    assert_eq!(marked_hours(&written), [0, 1]);
    for late in [day() + HOUR + 5, day() + 5] {
        assert!(closed_at(&mut builder, late).is_empty());
    }
    assert_eq!(builder.dropped, 0);
    assert!(builder.refused.is_empty() && builder.corrected.is_empty());
}

/// The markers of a new grouped policy start at the window of its first event
/// that is not closed, also if closed events came first, on the same stream or
/// on the other.
#[test]
fn markers_of_a_new_policy_start_at_the_first_event_that_is_not_closed() {
    let came = day() + 3 * HOUR;
    for closed_stream in [0, 1] {
        let policy = over(
            by_source(&[IP]),
            &[S1, S2],
            // Only one sensor is closed: no window lies in closed periods.
            &[([S1, S2][closed_stream], i64::MIN, came)],
        );
        for first_open in [0, 1] {
            let mut builder = builder_from(&policy, 0);
            for hour in 0..3 {
                deliver_at(&mut builder, closed_stream, day() + hour * HOUR + 1);
            }
            assert_eq!(builder.marked_from, None);
            let mut written = deliver_at(&mut builder, first_open, came + 1);
            written.extend(replay(&mut builder, [came + 2 * HOUR]));
            assert_eq!(
                marked_hours(&written),
                [3],
                "closed on {closed_stream}, first open on {first_open}"
            );
        }
    }
}

/// The first event that is not closed may be late: closed events have already
/// passed its window. The markers start there, and as only closed windows have
/// followed it, it is still the last written one, which takes the event.
#[test]
fn late_first_event_that_is_not_closed_still_starts_the_markers() {
    let came = day() + 3 * HOUR;
    let policy = over(
        by_source(&[IP]),
        &[S1],
        &[(S1, i64::MIN, came), (S1, came + HOUR, day() + 6 * HOUR)],
    );
    let mut builder = builder_from(&policy, 0);
    for hour in [0, 5] {
        assert!(deliver_at(&mut builder, 0, day() + hour * HOUR + HOUR / 2).is_empty());
    }
    assert_eq!(builder.marked_from, None);

    let mut written = deliver_at(&mut builder, 0, came + 1);
    assert_eq!(nanos(builder.current), day() + 5 * HOUR);
    assert_eq!(builder.dropped, 0);
    written.extend(replay(&mut builder, [day() + 7 * HOUR + HOUR / 2]));
    assert_eq!(ip_rows(&written), [(3, vec![1.0, 0.0, 0.0, 0.0])]);
    assert_eq!(
        marked_hours(&written),
        [3, 3, 6],
        "03:00 without rows, then with its row"
    );
}

/// With an empty internal network, a policy warns from the window of its first
/// event that is not closed on, and not for a window that lies in closed
/// periods.
#[test]
fn empty_network_warns_for_no_window_in_closed_periods() {
    let came = day() + HOUR;
    let periods = [
        (S1, i64::MIN, came),
        (S1, day() + 3 * HOUR, day() + 5 * HOUR),
    ];
    let policy = over(by_source(&[]), &[S1], &periods);
    let times = |from: i64| (from..8).map(|hour| day() + hour * HOUR + HOUR / 2);
    for (start, first) in [(0, 0), (day(), 0), (came, 1)] {
        let mut builder = builder_from(&policy, start);
        let (written, lines) = logged(|| replay(&mut builder, times(first)));
        assert_eq!(marked_hours(&written), [1, 2, 5, 6], "from {start}");
        let warned: Vec<_> = containing(&lines, EMPTY_NETWORK);
        assert_eq!(warned.len(), 4, "from {start}: {warned:?}");
        for (line, hour) in warned.iter().zip([1, 2, 5, 6]) {
            let window = (day() + hour * HOUR) / SECOND_TO_NANO;
            assert!(line.contains(&format!("window_start={window}")), "{line}");
        }
    }
}

/// A new list applies to every event judged after it arrives and keeps what
/// was counted. An event that a paused stream holds keeps its decision.
#[test]
fn changed_periods_apply_to_the_next_event_and_keep_what_was_counted() {
    let mut builder = pair(&over(hourly(), &[S1, S2], &[]));
    let quarter = |quarters: i64| day() + quarters * HOUR / 4;
    // After the sensor moved but before the list arrived: counted.
    deliver_at(&mut builder, 0, quarter(0));
    deliver_at(&mut builder, 0, quarter(1));
    // Two windows ahead: held.
    deliver_at(&mut builder, 0, quarter(9));
    assert!(builder.is_paused(0));

    change(&mut builder, &[(S1, quarter(1), i64::MAX)]);
    assert_eq!(open(&builder).series, [1.0, 1.0, 0.0, 0.0]);
    assert!(builder.is_paused(0), "the held event keeps its decision");
    let written = deliver_at(&mut builder, 1, quarter(6));
    assert_eq!(written.len(), 1);
    assert!(!builder.is_paused(0));
    deliver_at(&mut builder, 0, quarter(9) + 1);
    let held = |builder: &WindowBuilder| {
        let windows = open_windows(builder);
        windows.last().cloned().unwrap()
    };
    let start = quarter(8) / SECOND_TO_NANO;
    assert_eq!(held(&builder), (start, vec![0.0, 1.0, 0.0, 0.0]));

    // The sensor is back: its events count again.
    change(&mut builder, &[(S1, quarter(1), quarter(9))]);
    deliver_at(&mut builder, 0, quarter(9) + 2);
    assert_eq!(held(&builder), (start, vec![0.0, 2.0, 0.0, 0.0]));
}

/// Whether a window is written is decided by the list in effect when it is
/// due. One that has counted events is discarded if it lies in closed periods
/// by then; what was written earlier is not touched, and a discarded window
/// does not come back.
#[test]
fn window_that_a_new_list_closes_before_it_is_due_is_not_written() {
    for policy in ungrouped_and_grouped() {
        let grouped = policy.group_by.is_some();
        let mut builder = builder_from(&over(policy, &[S1], &[]), day());
        for hour in [0, 1] {
            deliver_at(&mut builder, 0, day() + hour * HOUR + 1);
        }
        let written = deliver_at(&mut builder, 0, day() + HOUR + HOUR / 2);
        assert_eq!(written.len(), if grouped { 2 } else { 1 }, "00:00");

        let back = day() + 3 * HOUR;
        change(&mut builder, &[(S1, day() + HOUR, back)]);
        assert_eq!(builder.open.len(), 1, "01:00 has counted events");
        assert!(deliver_at(&mut builder, 0, back + HOUR / 2).is_empty());
        assert_eq!(nanos(builder.current), back, "01:00 and 02:00 are past");

        // 00:00 is still the last window written, and takes a late event.
        let corrected = deliver_at(&mut builder, 0, day() + 2);
        assert_eq!(corrected.len(), 1);
        assert_eq!(corrected[0].series[0], 2.0);
        assert_eq!(nanos(corrected[0].start_secs), day());
        assert_eq!(builder.dropped, 0);

        change(&mut builder, &[]);
        assert!(deliver_at(&mut builder, 0, day() + HOUR + 2).is_empty());
        assert_eq!(builder.dropped, 1, "01:00 does not come back");
        let written = deliver_at(&mut builder, 0, back + HOUR + HOUR / 2);
        assert!(!written.is_empty());
        assert!(written.iter().all(|row| nanos(row.start_secs) == back));
    }
}

/// An event that a paused stream holds counts whatever a new list says, but its
/// window is not written if it lies in closed periods once it is due.
#[test]
fn window_of_a_held_event_that_a_new_list_closes_is_not_written() {
    let policy = over(by_source(&[IP]), &[S1, S2], &[]);
    let mut builder = builder_from(&policy, day());
    deliver_at(&mut builder, 0, day() + 1);
    deliver_at(&mut builder, 0, day() + 2 * HOUR + HOUR / 2);
    assert!(builder.is_paused(0));
    let (from, to) = (day() + 2 * HOUR, day() + 3 * HOUR);
    change(&mut builder, &[(S1, from, to), (S2, from, to)]);
    let mut written = deliver_at(&mut builder, 1, day() + HOUR + HOUR / 2);
    assert!(!builder.is_paused(0));
    assert_eq!(
        builder.open.keys().map(|start| nanos(*start)).max(),
        Some(from),
        "the held event is counted"
    );
    written.extend(replay(&mut builder, [day() + 4 * HOUR + HOUR / 2]));
    assert_eq!(marked_hours(&written), [0, 1, 3]);
    assert_eq!(ip_rows(&written).len(), 2, "00:00 and 01:00");
}

/// Counting the same stored events again with the same list gives the same
/// rows and markers, from the beginning and from a checkpoint in a window that
/// is open, partly closed or wholly closed.
#[test]
fn stored_events_counted_again_give_the_same_rows_and_markers() {
    let periods = [
        (S1, i64::MIN, day() + HOUR / 2),
        (S1, day() + 2 * HOUR + HOUR / 2, day() + 5 * HOUR),
        (S2, i64::MIN, day() + HOUR / 4),
        (S2, day() + 2 * HOUR, day() + 5 * HOUR + HOUR / 2),
    ];
    // 01:00 and 06:00 are open, 00:00, 02:00 and 05:00 partly closed, and
    // 03:00 and 04:00 wholly.
    let times = |from: i64| {
        (0..36)
            .map(|quarter| day() + quarter * HOUR / 4)
            .filter(move |timestamp| *timestamp >= from)
    };
    for policy in ungrouped_and_grouped() {
        let policy = over(policy, &[S1, S2], &periods);
        let first = starts_and_values(&replay(&mut builder_from(&policy, 0), times(0)));
        assert_eq!(
            starts_and_values(&replay(&mut builder_from(&policy, 0), times(0))),
            first
        );
        let mut hours: Vec<_> = first
            .iter()
            .map(|(start, _)| (nanos(*start) - day()) / HOUR)
            .collect();
        hours.dedup();
        assert_eq!(hours, [0, 1, 2, 5, 6, 7]);
        for hour in 0..=6 {
            let checkpoint = day() + hour * HOUR;
            let again = replay(&mut builder_from(&policy, checkpoint), times(checkpoint));
            let expected: Vec<_> = first
                .iter()
                .filter(|(start, _)| nanos(*start) >= checkpoint)
                .cloned()
                .collect();
            assert_eq!(starts_and_values(&again), expected, "from hour {hour}");
        }
    }
}
