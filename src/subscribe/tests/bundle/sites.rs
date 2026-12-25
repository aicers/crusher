//! The sensor of each stream, the site of its events and the times in which it
//! belonged to another customer, through the real Publish control loop.

use review_protocol::types::{
    PolicySiteRow, SensorClosedPeriod, SensorSiteRow, SensorSites, SiteMap,
};

use super::*;

const HERE: &str = "here";
const THERE: &str = "there";
const HOST_IP: &str = "10.0.0.1";

fn policy_at(site: &str) -> Vec<PolicySiteRow> {
    vec![PolicySiteRow {
        from: i64::MIN,
        site: site.to_string(),
    }]
}

/// Returns a map of `sensors`, sorted by name, each with its sites over time.
fn map(sensors: &[(&str, &[(i64, &str)])]) -> SiteMap {
    SiteMap {
        default_site: None,
        sensors: sensors
            .iter()
            .map(|(sensor, rows)| SensorSites {
                sensor: (*sensor).to_string(),
                rows: rows
                    .iter()
                    .map(|(from, site)| SensorSiteRow {
                        from: *from,
                        site: (*site).to_string(),
                        channels: Vec::new(),
                    })
                    .collect(),
            })
            .collect(),
        policies: Vec::new(),
        closed_periods: Vec::new(),
    }
}

/// The two-sensor policy grouped by source at `HERE`, with `s1` there too and
/// `s2` in another site.
fn two_sites() -> TimeSeriesGenerationPolicy {
    let mut policy = by_source(bundle_policy(), &[HOST_IP]);
    policy.site_rows = policy_at(HERE);
    policy.site_map = map(&[("s1", &[(i64::MIN, HERE)]), ("s2", &[(i64::MIN, THERE)])]);
    policy
}

async fn next_windows(bundle: &Bundle, count: usize) -> Vec<TimeSeries> {
    let mut written = Vec::with_capacity(count);
    for _ in 0..count {
        written.push(bundle.next_window().await);
    }
    written
}

/// The order in the start message, not the order of arrival, gives the sensor
/// of a stream: with the same address on both sensors, only the events of the
/// one in the policy's site count.
#[serial]
#[tokio::test]
async fn order_of_a_stream_gives_its_sensor_whatever_the_order_of_arrival() {
    for arrival in [[0, 1], [1, 0]] {
        let bundle = Bundle::start(two_sites(), None, event_time_only()).await;
        let (connection, _) = bundle.requests(2).await;
        let mut streams = Vec::new();
        for order in arrival {
            let mut stream = GigantoStream::open(&connection, order).await;
            // The sensor in the site has one event, the other has three.
            for event in 0..=2 * i64::try_from(order).unwrap() {
                stream
                    .conn(in_window(0, 5 + event), HOST_IP, EXTERNAL)
                    .await;
            }
            stream.conn(past_grace(0), HOST_IP, EXTERNAL).await;
            streams.push(stream);
        }
        let start = window_start_secs(0);
        assert_eq!(
            summary(&next_windows(&bundle, 2).await),
            [("1/10.0.0.1", start, 1.0), ("1", start, 1.0)],
            "arrival {arrival:?}"
        );
        bundle.finish().await;
    }
}

/// A stream of an order that was not requested and a second one of the same
/// order are stopped and count as no arrival, so the stream still to come
/// binds. The log names each dropped stream and each bound one.
#[serial]
#[tokio::test]
async fn unrequested_and_repeated_orders_are_dropped_and_the_rest_still_bind() {
    let log = LogCapture::start();
    let bundle = Bundle::start(bundle_policy(), None, event_time_only()).await;
    let (connection, _) = bundle.requests(2).await;
    let mut second = GigantoStream::open(&connection, 1).await;
    for order in [1, 2, usize::try_from(u32::MAX).unwrap()] {
        let mut dropped = GigantoStream::open(&connection, order).await;
        dropped.try_event(BASE_TS_NANOS).await;
        let stopped = timeout(TEST_TIMEOUT, dropped.0.stopped())
            .await
            .unwrap_or_else(|_| panic!("the stream of order {order} is stopped"));
        assert_eq!(stopped.unwrap(), Some(0u32.into()), "order {order}");
        assert_eq!(
            log.count(&format!(
                "Inbound stream {POLICY_ID}/{order} for an unknown"
            )),
            1,
            "order {order}"
        );
    }
    let mut first = GigantoStream::open(&connection, 0).await;
    for stream in [&mut first, &mut second] {
        stream.event(BASE_TS_NANOS).await;
        stream.event(past_grace(0)).await;
    }
    let window = bundle.next_window().await;
    assert_eq!(window.series.iter().sum::<f64>(), 2.0, "both streams bound");
    for position in [1, 2] {
        assert_eq!(
            log.count(&format!(
                "stream {position} of 2 of policy {POLICY_ID} has been connected"
            )),
            1,
            "position {position}"
        );
    }
    bundle.finish().await;
}

/// A start message with only a policy ID, the earlier form, names no sensor: it
/// is reported, and the policy is requested again on a new connection, whose
/// streams bind.
#[serial]
#[tokio::test]
async fn start_message_without_an_order_is_reported_and_requested_again() {
    let log = LogCapture::start();
    let bundle = Bundle::start(bundle_policy(), None, event_time_only()).await;
    let (connection, _) = bundle.requests(2).await;
    let mut unreadable = connection.open_uni().await.unwrap();
    send_raw(&mut unreadable, POLICY_ID.to_string().as_bytes())
        .await
        .unwrap();
    let (replaced, _) = timeout(RECONNECT_TEST_TIMEOUT, bundle.requests(2))
        .await
        .expect("the policy is requested again");
    assert_ne!(replaced.stable_id(), connection.stable_id());
    assert_eq!(log.count("Failed to receive stream start message"), 1);

    for order in 0..2 {
        let mut stream = GigantoStream::open(&replaced, order).await;
        stream.event(BASE_TS_NANOS).await;
        stream.event(past_grace(0)).await;
    }
    let window = bundle.next_window().await;
    assert_eq!(window.series.iter().sum::<f64>(), 2.0, "both streams bound");
    bundle.finish().await;
}

/// Dropped streams do not complete a request: a policy changed while one of
/// its streams is still to come is requested again on a new connection, even
/// if as many streams as requested have arrived.
#[serial]
#[tokio::test]
async fn dropped_stream_does_not_complete_its_request() {
    let mut bundle = Bundle::start(bundle_policy(), None, event_time_only()).await;
    let (connection, _) = bundle.requests(2).await;
    let _first = GigantoStream::open(&connection, 0).await;
    let repeated = GigantoStream::open(&connection, 0).await;
    timeout(TEST_TIMEOUT, repeated.0.stopped())
        .await
        .expect("the repeated stream is stopped")
        .unwrap();
    let mut changed = bundle_policy();
    changed.measure = Measure::Sum(ConnField::Duration);
    bundle
        .review
        .time_series_generation_policy_list(&[changed])
        .await
        .unwrap();
    let (replaced, _) = timeout(RECONNECT_TEST_TIMEOUT, bundle.requests(2))
        .await
        .expect("the policy is requested again");
    assert_ne!(replaced.stable_id(), connection.stable_id());
    bundle.finish().await;
}

/// A change of only the site rows and the site map keeps the running request
/// and applies to the events judged after it, in the window being built. A
/// changed internal network in the same list waits for its boundary, and a
/// list with the same rows and map changes nothing. The next request, after a
/// reconnect, uses the latest ones from its start.
#[serial]
#[tokio::test]
async fn changed_sites_apply_while_running_and_to_the_next_request() {
    const OTHER_IP: &str = "10.0.0.2";
    let mut policy = by_source(new_policy(POLICY_ID), &[HOST_IP]);
    policy.sensors = vec!["s1".to_string()];
    policy.site_rows = policy_at(HERE);
    policy.site_map = map(&[("s1", &[(i64::MIN, HERE)])]);
    let mut bundle = Bundle::start(
        policy.clone(),
        Some(BASE_WINDOW_START_NANOS),
        event_time_only(),
    )
    .await;
    let (connection, _) = bundle.requests(1).await;
    let mut stream = GigantoStream::open(&connection, 0).await;
    let token = bundle.handle.get_policy_token(POLICY_ID).await.unwrap();
    stream.conn(in_window(0, 5), HOST_IP, EXTERNAL).await;
    // Closing window 0 shows the runner took every event so far.
    stream.conn(past_grace(0), HOST_IP, EXTERNAL).await;
    let written = next_windows(&bundle, 2).await;
    let generation = generation_of(&written);

    // The first move of a sensor that had only a base row, within window 1,
    // together with a changed internal network.
    let change = in_window(1, 40_000);
    let mut changed = policy;
    changed.site_map = map(&[("s1", &[(i64::MIN, HERE), (change, THERE)])]);
    changed.internal_networks = of_hosts(&[HOST_IP, OTHER_IP]);
    // The second list is the same as the first.
    for _ in 0..2 {
        bundle
            .review
            .time_series_generation_policy_list(std::slice::from_ref(&changed))
            .await
            .unwrap();
    }
    assert!(!token.is_cancelled(), "the policy keeps running");

    stream.conn(change - 1, HOST_IP, EXTERNAL).await;
    stream.conn(change - 1, OTHER_IP, EXTERNAL).await;
    stream.conn(change, HOST_IP, EXTERNAL).await;
    stream.conn(change + 1, HOST_IP, EXTERNAL).await;
    stream.conn(past_grace(1), HOST_IP, EXTERNAL).await;
    let written = next_windows(&bundle, 2).await;
    assert_eq!(
        summary(&written),
        [
            // The event that closed window 0 and the one before the change.
            ("1/10.0.0.1", window_start_secs(1), 2.0),
            ("1", window_start_secs(1), 1.0),
        ]
    );
    assert_eq!(generation_of(&written), generation, "the same run");
    assert!(
        bundle.requests.try_recv().is_err(),
        "no new stream request is sent"
    );

    // The policy follows its sensor while no stream delivers anything.
    changed.site_rows.push(PolicySiteRow {
        from: change,
        site: THERE.to_string(),
    });
    bundle
        .review
        .time_series_generation_policy_list(std::slice::from_ref(&changed))
        .await
        .unwrap();
    connection.close(0u32.into(), b"simulate Giganto connection loss");
    let (reconnected, requests) = timeout(RECONNECT_TEST_TIMEOUT, bundle.requests(1))
        .await
        .expect("the policy is requested again after the connection loss");
    assert_ne!(reconnected.stable_id(), connection.stable_id());
    let [(_, _, request)] = requests.as_slice() else {
        panic!("one request");
    };
    assert_eq!(
        request.start, BASE_WINDOW_START_NANOS,
        "the checkpoint is kept"
    );
    let mut stream = GigantoStream::open(&reconnected, 0).await;
    stream.conn(change - 1, HOST_IP, EXTERNAL).await;
    stream.conn(change, HOST_IP, EXTERNAL).await;
    stream.conn(past_grace(1), EXTERNAL, EXTERNAL).await;
    let written = next_windows(&bundle, 3).await;
    assert_eq!(
        summary(&written),
        [
            ("1", window_start_secs(0), 0.0),
            // Both sides of the change, as the policy follows its sensor.
            ("1/10.0.0.1", window_start_secs(1), 2.0),
            ("1", window_start_secs(1), 1.0),
        ]
    );
    bundle.finish().await;
}

fn closed(sensor: &str, start: i64, end: i64) -> SensorClosedPeriod {
    SensorClosedPeriod {
        sensor: sensor.to_string(),
        start,
        end,
    }
}

/// Sends an event of [`HOST_IP`] that began at `began` on `stream`.
async fn send_session(stream: &mut GigantoStream, began: i64, timestamp: i64) {
    let conn = Conn {
        orig_addr: HOST_IP.parse().unwrap(),
        resp_addr: EXTERNAL.parse().unwrap(),
        start_time: began,
        ..gen_conn()
    };
    stream.send_conn(timestamp, &conn).await;
}

/// A change of only the closed periods, for a policy without site rows, sends
/// no new stream request, keeps the run and applies to the events judged after
/// it. The windows it closes are not written, and the next request resumes from
/// the kept checkpoint with the latest list.
#[serial]
#[tokio::test]
async fn changed_closed_periods_apply_while_running_and_to_the_next_request() {
    let mut policy = by_source(new_policy(POLICY_ID), &[HOST_IP]);
    policy.sensors = vec!["s1".to_string()];
    let mut bundle = Bundle::start(
        policy.clone(),
        Some(BASE_WINDOW_START_NANOS),
        event_time_only(),
    )
    .await;
    let (connection, _) = bundle.requests(1).await;
    let mut stream = GigantoStream::open(&connection, 0).await;
    let token = bundle.handle.get_policy_token(POLICY_ID).await.unwrap();
    send_session(&mut stream, in_window(0, 5), in_window(0, 5)).await;
    // Closing window 0 shows the runner took every event so far.
    send_session(&mut stream, past_grace(0), past_grace(0)).await;
    let written = next_windows(&bundle, 2).await;
    let generation = generation_of(&written);

    // Away from within window 1 until within window 4.
    let (left, back) = (in_window(1, 40_000), in_window(4, 40_000));
    let mut changed = policy;
    changed.site_map.closed_periods = vec![closed("s1", left, back)];
    // The second list is the same as the first.
    for _ in 0..2 {
        bundle
            .review
            .time_series_generation_policy_list(std::slice::from_ref(&changed))
            .await
            .unwrap();
    }
    assert!(!token.is_cancelled(), "the policy keeps running");

    let events = [
        (left - 2, left - 1),
        // Open when the sensor moved away.
        (left - 2, left),
        (in_window(2, 5), in_window(2, 5)),
        (in_window(3, 5), in_window(3, 5)),
        // Open when it came back.
        (back - 1, back + 1),
        (back, back + 1),
        (past_grace(4), past_grace(4)),
    ];
    for (began, timestamp) in events {
        send_session(&mut stream, began, timestamp).await;
    }
    let written = next_windows(&bundle, 4).await;
    assert_eq!(
        summary(&written),
        [
            // The event that closed window 0 and the one before the move.
            ("1/10.0.0.1", window_start_secs(1), 2.0),
            ("1", window_start_secs(1), 1.0),
            ("1/10.0.0.1", window_start_secs(4), 1.0),
            ("1", window_start_secs(4), 1.0),
        ]
    );
    assert_eq!(generation_of(&written), generation, "the same run");
    assert!(
        bundle.requests.try_recv().is_err(),
        "no new stream request is sent"
    );

    connection.close(0u32.into(), b"simulate Giganto connection loss");
    let (reconnected, requests) = timeout(RECONNECT_TEST_TIMEOUT, bundle.requests(1))
        .await
        .expect("the policy is requested again after the connection loss");
    let [(_, _, request)] = requests.as_slice() else {
        panic!("one request");
    };
    assert_eq!(
        request.start, BASE_WINDOW_START_NANOS,
        "the checkpoint is kept"
    );
    let mut stream = GigantoStream::open(&reconnected, 0).await;
    for (began, timestamp) in events {
        send_session(&mut stream, began, timestamp).await;
    }
    let written = next_windows(&bundle, 5).await;
    assert_eq!(
        summary(&written),
        [
            ("1", window_start_secs(0), 0.0),
            ("1/10.0.0.1", window_start_secs(1), 1.0),
            ("1", window_start_secs(1), 1.0),
            ("1/10.0.0.1", window_start_secs(4), 1.0),
            ("1", window_start_secs(4), 1.0),
        ]
    );
    bundle.finish().await;
}

/// A record that cannot be read tells no start time. It is taken to have begun
/// at its own time, so in a closed period it does not start the markers of a new
/// policy, and outside of one it does, as before.
#[serial]
#[tokio::test]
async fn unreadable_record_in_a_closed_period_is_not_the_first_event() {
    for (periods, first) in [
        (vec![closed("s1", i64::MIN, in_window(1, 0))], 2),
        (Vec::new(), 0),
    ] {
        let mut policy = by_source(new_policy(POLICY_ID), &[HOST_IP]);
        policy.sensors = vec!["s1".to_string()];
        policy.site_map.closed_periods = periods;
        let bundle = Bundle::start(policy, None, event_time_only()).await;
        let mut streams = bundle.open_streams(1).await;
        let [stream] = streams.as_mut_slice() else {
            panic!("one stream opens");
        };
        send_bytes(&mut stream.0, &in_window(0, 5).to_le_bytes())
            .await
            .unwrap();
        send_raw(&mut stream.0, b"unreadable").await.unwrap();
        send_session(stream, in_window(2, 5), in_window(2, 5)).await;
        send_session(stream, past_grace(2), past_grace(2)).await;
        let marker = bundle.next_window().await;
        if first == 0 {
            assert_eq!(summary(&[marker]), [("1", window_start_secs(0), 0.0)]);
        } else {
            assert_eq!(
                summary(&[marker]),
                [("1/10.0.0.1", window_start_secs(first), 1.0)]
            );
        }
        bundle.finish().await;
    }
}
