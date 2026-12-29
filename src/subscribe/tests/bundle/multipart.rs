//! FTP and NFS parts through the real Publish control loop, live and replayed.

use review_protocol::types::RawEventKind;

use super::*;
use crate::subscribe::stream_record;
use crate::subscribe::tests::records::multipart_record;

const ORIG: &str = "10.0.0.1";
const RESP: &str = "10.0.0.2";
const LATER_ONLY: &str = "10.0.0.3";

async fn send_part(
    stream: &mut GigantoStream,
    kind: RawEventKind,
    day: i64,
    secs: i64,
    part: u32,
    later_only: bool,
) {
    let orig = if later_only { LATER_ONLY } else { ORIG };
    let resp = if later_only { LATER_ONLY } else { RESP };
    send_bytes(&mut stream.0, &in_window(day, secs).to_le_bytes())
        .await
        .unwrap();
    send_raw(
        &mut stream.0,
        &multipart_record(kind, part, orig.parse().unwrap(), resp.parse().unwrap()),
    )
    .await
    .unwrap();
}

#[rstest]
#[serial]
#[tokio::test]
async fn connections_count_at_the_first_part_live_and_replayed(
    #[values(RawEventKind::Ftp, RawEventKind::Nfs)] kind: RawEventKind,
    #[values(false, true)] live: bool,
    #[values(None, Some(EndpointRole::Source), Some(EndpointRole::Destination))] group_by: Option<
        EndpointRole,
    >,
) {
    let mut policy = new_policy(POLICY_ID);
    policy.raw_event_kind = kind;
    policy.group_by = group_by;
    policy.internal_networks.hosts = [ORIG, RESP, LATER_ONLY]
        .map(|ip| ip.parse().unwrap())
        .into();
    let bundle = Bundle::start(policy, Some(in_window(0, 0)), event_time_only()).await;
    let (connection, requests) = bundle.requests(1).await;
    assert_eq!(requests.first().unwrap().1, stream_record(kind).unwrap());
    let mut stream = GigantoStream::open(&connection, 0).await;
    if live {
        stream.replay_end().await;
    }
    for (day, secs, part, later_only) in [
        (0, 5, 1, false),
        (0, 6, 2, false),
        (0, 7, 3, false),
        (1, 5, 1, false),
        (2, 5, 2, false),
        (2, 901, 3, false),
        (3, 5, 2, true),
        (3, 901, 3, true),
        (4, 5, 0, false),
        (5, 901, 1, false),
        (6, 901, 2, true),
    ] {
        send_part(&mut stream, kind, day, secs, part, later_only).await;
    }
    if !live {
        stream.replay_end().await;
    }

    let id = match group_by {
        None => POLICY_ID.to_string(),
        Some(EndpointRole::Source) => format!("{POLICY_ID}/{ORIG}"),
        Some(EndpointRole::Destination) => format!("{POLICY_ID}/{RESP}"),
    };
    for (day, count) in [1.0, 1.0, 0.0, 0.0, 1.0, 1.0].into_iter().enumerate() {
        let start = window_start_secs(i64::try_from(day).unwrap());
        if count > 0.0 {
            let row = bundle.next_window().await;
            assert_eq!(row.time_series_id, id);
            assert_eq!(row.start_secs, start);
            let slots = if group_by.is_some() {
                row.series.split_last().unwrap().1
            } else {
                row.series.as_slice()
            };
            assert_eq!(slots.iter().sum::<f64>(), count);
            let slot = usize::from(day == 5);
            assert_eq!(slots.get(slot), Some(&count));
        }
        if group_by.is_some() {
            let marker = bundle.next_window().await;
            assert_eq!(marker.time_series_id, POLICY_ID.to_string());
            assert_eq!(marker.start_secs, start);
            assert_eq!(marker.series.first(), Some(&count));
            assert_eq!(marker.series.len(), 2);
        }
    }
    bundle.finish().await;
}
