//! Later connection parts are filtered before series admission and drop accounting.

use super::*;
use crate::subscribe::stream_record;
use crate::subscribe::tests::records::multipart_record;

const FIRST_IP: &str = "10.0.0.1";
const SECOND_IP: &str = "10.0.0.2";

fn event(kind: RawEventKind, part: u32, side: EndpointRole, ip: &str) -> Event {
    let (orig, resp) = match side {
        EndpointRole::Source => (ip, EXTERNAL),
        EndpointRole::Destination => (EXTERNAL, ip),
    };
    Event::try_new(
        stream_record(kind).unwrap(),
        &multipart_record(kind, part, orig.parse().unwrap(), resp.parse().unwrap()),
    )
    .unwrap()
}

#[test]
fn later_parts_take_no_ip_capacity_or_rows_on_either_group_side() {
    for kind in [RawEventKind::Ftp, RawEventKind::Nfs] {
        for side in [EndpointRole::Source, EndpointRole::Destination] {
            let mut policy = grouped(
                side,
                CounterpartScope::Any,
                of_hosts(&[FIRST_IP, SECOND_IP]),
            );
            policy.raw_event_kind = kind;
            let mut builder = single(&policy, 0).unwrap();
            builder.max_series = 1;
            let time = nanos(datetime_from_utc("2024/1/15 00:05:00"));
            for part in [2, 3] {
                assert!(
                    builder
                        .feed_on(0, time, &event(kind, part, side, FIRST_IP))
                        .unwrap()
                        .is_empty()
                );
            }
            assert!(builder.accepted.is_empty());
            assert!(builder.open.is_empty());
            assert!(builder.refused.is_empty());
            builder
                .feed_on(0, time, &event(kind, 1, side, SECOND_IP))
                .unwrap();
            assert_eq!(
                builder.accepted,
                HashSet::from([SECOND_IP.parse().unwrap()])
            );
            let written = builder
                .feed_on(
                    0,
                    nanos(datetime_from_utc("2024/1/15 01:20:00")),
                    &event(kind, 3, side, FIRST_IP),
                )
                .unwrap();
            assert_eq!(
                rows(&written),
                [
                    row("42/10.0.0.2", "2024/1/15 00:00:00", [1.0, 0.0, 0.0, 0.0]),
                    marker("2024/1/15 00:00:00", 1),
                ],
                "{kind:?} {side:?}"
            );
            assert!(builder.refused.is_empty());
            assert_eq!(builder.dropped, 0);
        }
    }
}

#[test]
fn later_parts_alone_close_windows_like_address_rejections_without_drops() {
    for kind in [RawEventKind::Ftp, RawEventKind::Nfs] {
        for group_by in [
            None,
            Some(EndpointRole::Source),
            Some(EndpointRole::Destination),
        ] {
            let side = group_by.unwrap_or(EndpointRole::Source);
            let mut policy = grouped(side, CounterpartScope::Any, of_hosts(&[FIRST_IP]));
            policy.raw_event_kind = kind;
            policy.group_by = group_by;
            let start = nanos(datetime_from_utc("2024/1/15 00:00:00"));
            let mut actual = single(&policy, start).unwrap();
            let mut filtered = policy.clone();
            filtered.src_ip = Some(SECOND_IP.parse().unwrap());
            let mut expected = single(&filtered, start).unwrap();
            let mut written = Vec::new();
            for (datetime, part) in [
                ("2024/1/14 00:05:00", 2), // Before the request start.
                ("2024/1/15 00:05:00", 2),
                ("2024/1/15 01:05:00", 3),
                ("2024/1/15 02:20:00", u32::MAX),
                ("2024/1/15 00:05:00", 3), // Older than the last closed window.
            ] {
                let time = nanos(datetime_from_utc(datetime));
                let actual_rows = actual
                    .feed_on(0, time, &event(kind, part, side, FIRST_IP))
                    .unwrap();
                let expected_rows = expected
                    .feed_on(0, time, &event(kind, 1, side, FIRST_IP))
                    .unwrap();
                assert_eq!(
                    rows(&actual_rows),
                    rows(&expected_rows),
                    "{kind:?} {group_by:?}"
                );
                written.extend(actual_rows);
                assert_eq!(actual.current, expected.current);
                assert!(!actual.is_paused(0));
                assert_eq!(actual.dropped, 0);
            }
            if group_by.is_some() {
                assert_eq!(
                    rows(&written),
                    [
                        marker("2024/1/15 00:00:00", 0),
                        marker("2024/1/15 01:00:00", 0)
                    ]
                );
            } else {
                assert!(written.is_empty());
            }
            assert!(actual.open.is_empty());
            assert!(actual.accepted.is_empty());
            assert!(actual.refused.is_empty());
        }
    }
}
