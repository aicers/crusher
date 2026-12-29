//! Raw events of every network kind: decoding, the stream kind each policy
//! kind is requested as, and the value each measure takes from them.

use std::net::IpAddr;

use giganto_client::ingest::network::{
    CaptureOrigin, DnsRecordData, DnsResourceRecord, FtpCommand, FtpLogin,
};
use review_protocol::types::{
    ChannelSite, ConnField, Measure, PolicySiteRow, RawEventKind as PolicyRawEventKind,
    SensorClosedPeriod, SensorSiteRow, SensorSites, SiteMap,
};
use tokio::time::{Duration, Instant};

use super::{SECS_PER_MINUTE, new_policy};
use crate::subscribe::time_series::{
    IngestFrame, PassClock, RunStart, SECOND_TO_NANO, WindowBuilder,
};
use crate::subscribe::{
    Bootp, Conn, DceRpc, Dhcp, Dns, Event, Ftp, Http, Icmp, Kerberos, Ldap, MalformedDns, Mqtt,
    Nfs, Ntlm, Radius, Rdp, RequestStreamRecord, Smb, Smtp, Ssh, Tls, stream_record,
};

/// The 20 network kinds a time-series generation policy can count.
const NETWORK_KINDS: [PolicyRawEventKind; 20] = [
    PolicyRawEventKind::Bootp,
    PolicyRawEventKind::Conn,
    PolicyRawEventKind::DceRpc,
    PolicyRawEventKind::Dhcp,
    PolicyRawEventKind::Dns,
    PolicyRawEventKind::Ftp,
    PolicyRawEventKind::Http,
    PolicyRawEventKind::Icmp,
    PolicyRawEventKind::Kerberos,
    PolicyRawEventKind::Ldap,
    PolicyRawEventKind::MalformedDns,
    PolicyRawEventKind::Mqtt,
    PolicyRawEventKind::Nfs,
    PolicyRawEventKind::Ntlm,
    PolicyRawEventKind::Radius,
    PolicyRawEventKind::Rdp,
    PolicyRawEventKind::Smb,
    PolicyRawEventKind::Smtp,
    PolicyRawEventKind::Ssh,
    PolicyRawEventKind::Tls,
];

const ORIG: &str = "10.1.2.3";
const RESP: &str = "172.16.5.6";
const SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Builds one part of an FTP or NFS connection with all new fields filled.
pub(in crate::subscribe) fn multipart_record(
    kind: PolicyRawEventKind,
    part: u32,
    orig: IpAddr,
    resp: IpAddr,
) -> Vec<u8> {
    let raw = network_record(kind, orig, resp, NewFields::Filled).unwrap();
    match Event::try_new(stream_record(kind).unwrap(), &raw).unwrap() {
        Event::Ftp(mut record) => {
            record.part = part;
            bincode::serialize(&record).unwrap()
        }
        Event::Nfs(mut record) => {
            record.part = part;
            bincode::serialize(&record).unwrap()
        }
        _ => panic!("{kind:?} is not FTP or NFS"),
    }
}

/// What a test record carries in fields added through giganto-client 0.44.0.
#[derive(Clone, Copy, Debug, PartialEq)]
enum NewFields {
    Empty,
    Filled,
}

impl NewFields {
    const ALL: [Self; 2] = [Self::Empty, Self::Filled];

    /// Returns `value` if the fields are filled, and the empty value otherwise.
    fn or_empty<T: Default>(self, value: T) -> T {
        match self {
            Self::Empty => T::default(),
            Self::Filled => value,
        }
    }
}

fn capture_origin() -> CaptureOrigin {
    CaptureOrigin {
        input_port: "0000:3b:00.0".into(),
        channel_vlan: Some(100),
        vlan: Some(200),
    }
}

/// Builds a record of a network kind with the fields every such kind shares,
/// followed by the kind's own fields.
macro_rules! record {
    ($kind:ident, $orig:expr, $resp:expr, $origin:expr, { $($field:ident: $value:expr),* $(,)? }) => {
        bincode::serialize(&$kind {
            orig_addr: $orig,
            orig_port: 40_000,
            resp_addr: $resp,
            resp_port: 443,
            proto: 6,
            start_time: 1,
            duration: 2,
            orig_pkts: 3,
            resp_pkts: 4,
            orig_l2_bytes: 5,
            resp_l2_bytes: 6,
            $($field: $value,)*
            origin: $origin,
        })
        .expect("a record serializes")
    };
}

/// Returns a bincode-encoded giganto-client record of `kind` between `orig`
/// and `resp` with its new fields as `new` says, or `None` for a kind that is
/// not a network kind.
#[allow(clippy::too_many_lines)] // One literal per network kind.
fn network_record(
    kind: PolicyRawEventKind,
    orig: IpAddr,
    resp: IpAddr,
    new: NewFields,
) -> Option<Vec<u8>> {
    let any: IpAddr = "0.0.0.0".parse().expect("valid address");
    let ipv6 = "2001:db8::1".parse().expect("valid address");
    let origin = new.or_empty(capture_origin());
    Some(match kind {
        PolicyRawEventKind::Conn => record!(Conn, orig, resp, origin, {
            conn_state: "SF".into(),
            service: "-".into(),
            orig_bytes: 7,
            resp_bytes: 8,
            continued: new.or_empty(true),
            orig_missed_bytes: new.or_empty(3),
            resp_missed_bytes: new.or_empty(4),
        }),
        PolicyRawEventKind::Dns => record!(Dns, orig, resp, origin, {
            query: "example.com".into(),
            trans_id: 1,
            rtt: 1,
            qclass: 1,
            qtype: 1,
            rcode: 0,
            aa_flag: false,
            tc_flag: false,
            rd_flag: true,
            ra_flag: true,
            ad_flag: false,
            cd_flag: false,
            answers: vec![DnsResourceRecord {
                name: "example.com".into(),
                rtype: 1,
                class: 1,
                ttl: 60,
                data: DnsRecordData::Address("192.0.2.1".parse().expect("valid address")),
            }],
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        }),
        PolicyRawEventKind::MalformedDns => record!(MalformedDns, orig, resp, origin, {
            trans_id: 1,
            flags: 0,
            question_count: 1,
            answer_count: 0,
            authority_count: 0,
            additional_count: 0,
            query_count: 1,
            resp_count: 0,
            query_bytes: 10,
            resp_bytes: 0,
            query_body: vec![vec![1, 2]],
            resp_body: Vec::new(),
        }),
        PolicyRawEventKind::Http => record!(Http, orig, resp, origin, {
            method: "GET".into(),
            host: "example.com".into(),
            uri: "/".into(),
            referer: String::new(),
            version: "1.1".into(),
            user_agent: "test".into(),
            request_len: 0,
            response_len: 10,
            status_code: 200,
            status_msg: "OK".into(),
            username: String::new(),
            password: String::new(),
            cookie: String::new(),
            content_encoding: String::new(),
            content_type: "text/html".into(),
            cache_control: String::new(),
            filenames: new.or_empty(vec!["index.html".into()]),
            mime_types: new.or_empty(vec!["text/html".into()]),
            body: Vec::new(),
            state: String::new(),
            request_header_names: Vec::new(),
            accept: String::new(),
            connection: String::new(),
            accept_encoding: String::new(),
            accept_language: String::new(),
            pragma: String::new(),
            file_sha256: new.or_empty(vec![SHA256.into()]),
            omitted_files: new.or_empty(2),
        }),
        PolicyRawEventKind::Rdp => record!(Rdp, orig, resp, origin, { cookie: "c".into() }),
        PolicyRawEventKind::Smtp => record!(Smtp, orig, resp, origin, {
            mailfrom: "a@example.com".into(),
            date: String::new(),
            from: "a@example.com".into(),
            to: "b@example.com".into(),
            subject: "s".into(),
            agent: String::new(),
            state: String::new(),
            message_sha256: new.or_empty(SHA256.into()),
        }),
        PolicyRawEventKind::Ntlm => record!(Ntlm, orig, resp, origin, {
            protocol: "ntlm".into(),
            username: "u".into(),
            hostname: "h".into(),
            domainname: "d".into(),
            success: "true".into(),
        }),
        PolicyRawEventKind::Kerberos => record!(Kerberos, orig, resp, origin, {
            client_time: 1,
            server_time: 2,
            error_code: 0,
            client_realm: "R".into(),
            cname_type: 1,
            cname: vec!["c".into()],
            realm: "R".into(),
            sname_type: 2,
            sname: vec!["s".into()],
            msg_type: 0,
            preauth: 0,
            req_etypes: Vec::new(),
            enc_part_etype: None,
            ticket_etype: None,
        }),
        PolicyRawEventKind::Ssh => record!(Ssh, orig, resp, origin, {
            client: "c".into(),
            server: "s".into(),
            cipher_alg: String::new(),
            mac_alg: String::new(),
            compression_alg: String::new(),
            kex_alg: String::new(),
            host_key_alg: String::new(),
            hassh_algorithms: String::new(),
            hassh: String::new(),
            hassh_server_algorithms: String::new(),
            hassh_server: String::new(),
            client_shka: String::new(),
            server_shka: String::new(),
        }),
        PolicyRawEventKind::DceRpc => record!(DceRpc, orig, resp, origin, {
            context: Vec::new(),
            request: vec!["r".into()],
            omitted_contexts: new.or_empty(2),
            omitted_requests: new.or_empty(3),
            pipe: new.or_empty("srvsvc".into()),
            session_id: new.or_empty(4),
            fid: new.or_empty([1; 16]),
            server_guid: new.or_empty([2; 16]),
        }),
        PolicyRawEventKind::Ftp => record!(Ftp, orig, resp, origin, {
            part: new.or_empty(1),
            logins: new.or_empty(vec![FtpLogin {
                time: 1,
                user: "u".into(),
                reply_code: "230".into(),
            }]),
            omitted_logins: new.or_empty(2),
            user: "u".into(),
            password: String::new(),
            commands: vec![FtpCommand {
                command: "RETR".into(),
                reply_code: "226".into(),
                reply_msg: "done".into(),
                data_passive: true,
                data_orig_addr: orig,
                data_resp_addr: resp,
                data_resp_port: 50_000,
                file: "f".into(),
                file_size: 1,
                file_id: "1".into(),
                time: new.or_empty(1),
                file_sha256: new.or_empty(SHA256.into()),
                user: new.or_empty("u".into()),
            }],
        }),
        PolicyRawEventKind::Mqtt => record!(Mqtt, orig, resp, origin, {
            protocol: "mqtt".into(),
            version: 4,
            client_id: "c".into(),
            connack_reason: 0,
            subscribe: Vec::new(),
            suback_reason: Vec::new(),
            omitted_subscriptions: new.or_empty(2),
        }),
        PolicyRawEventKind::Ldap => record!(Ldap, orig, resp, origin, {
            message_id: 1,
            version: 3,
            opcode: new.or_empty(vec!["bind".into()]),
            result: Vec::new(),
            diagnostic_message: Vec::new(),
            object: Vec::new(),
            argument: Vec::new(),
            times: new.or_empty(vec![1]),
            omitted_operations: new.or_empty(2),
        }),
        PolicyRawEventKind::Tls => record!(Tls, orig, resp, origin, {
            server_name: "example.com".into(),
            alpn_protocol: String::new(),
            ja3: String::new(),
            version: "1.3".into(),
            client_cipher_suites: Vec::new(),
            client_extensions: Vec::new(),
            cipher: 0,
            extensions: Vec::new(),
            ja3s: String::new(),
            serial: String::new(),
            subject_country: String::new(),
            subject_org_name: String::new(),
            subject_common_name: String::new(),
            validity_not_before: 0,
            validity_not_after: 0,
            subject_alt_name: String::new(),
            issuer_country: String::new(),
            issuer_org_name: String::new(),
            issuer_org_unit_name: String::new(),
            issuer_common_name: String::new(),
            last_alert: 0,
            ja4: new.or_empty("t13d1516h2_8daaf6152771_e5627efa2ab1".into()),
        }),
        PolicyRawEventKind::Smb => record!(Smb, orig, resp, origin, {
            command: 5,
            path: String::new(),
            service: String::new(),
            file_name: "f".into(),
            file_size: 1,
            resource_type: 0,
            fid: new.or_empty([1; 16]),
            create_time: 0,
            access_time: 0,
            write_time: 0,
            change_time: 0,
            dialect: new.or_empty(0x0311),
            status: new.or_empty(0xc000_0022),
            session_id: new.or_empty(1),
            tree_id: new.or_empty(2),
            user: new.or_empty("u".into()),
            domain: new.or_empty("d".into()),
            desired_access: new.or_empty(1),
            create_disposition: new.or_empty(1),
            create_action: new.or_empty(1),
            read_bytes: new.or_empty(10),
            write_bytes: new.or_empty(20),
            new_file_name: new.or_empty("g".into()),
            deleted: new.or_empty(true),
            encrypted: new.or_empty(true),
            continued: new.or_empty(true),
            previous_session_id: new.or_empty(3),
            server_guid: new.or_empty([2; 16]),
            min_write_offset: match new {
                NewFields::Empty => u64::MAX,
                NewFields::Filled => 10,
            },
            set_file_size: match new {
                NewFields::Empty => u64::MAX,
                NewFields::Filled => 20,
            },
            rename_replaces: new.or_empty(true),
            create_options: new.or_empty(1),
            file_attributes: new.or_empty(2),
            server_flags: new.or_empty(3),
        }),
        PolicyRawEventKind::Nfs => record!(Nfs, orig, resp, origin, {
            part: new.or_empty(1),
            read_files: vec!["r".into()],
            write_files: Vec::new(),
        }),
        PolicyRawEventKind::Bootp => record!(Bootp, orig, resp, origin, {
            op: 1,
            htype: 1,
            hops: 0,
            xid: 1,
            ciaddr: any,
            yiaddr: any,
            siaddr: any,
            giaddr: any,
            chaddr: vec![0; 6],
            sname: String::new(),
            file: String::new(),
        }),
        PolicyRawEventKind::Dhcp => record!(Dhcp, orig, resp, origin, {
            msg_type: 1,
            ciaddr: any,
            yiaddr: any,
            siaddr: any,
            giaddr: any,
            subnet_mask: any,
            router: Vec::new(),
            domain_name_server: Vec::new(),
            req_ip_addr: any,
            lease_time: 0,
            server_id: any,
            param_req_list: Vec::new(),
            message: String::new(),
            renewal_time: 0,
            rebinding_time: 0,
            class_id: Vec::new(),
            client_id_type: 0,
            client_id: Vec::new(),
            options: Vec::new(),
            xid: 0,
            chaddr: Vec::new(),
            src_mac: None,
            op: 0,
            htype: 0,
            hops: 0,
            flags: 0,
            sname: String::new(),
            file: String::new(),
            ip_ttl: None,
            option_codes: new.or_empty(vec![53, 55]),
            max_msg_size: new.or_empty(Some(1500)),
        }),
        PolicyRawEventKind::Radius => record!(Radius, orig, resp, origin, {
            id: 1,
            code: 1,
            resp_code: 2,
            auth: String::new(),
            resp_auth: String::new(),
            user_name: Vec::new(),
            user_passwd: Vec::new(),
            chap_passwd: Vec::new(),
            nas_ip: any,
            nas_port: 0,
            state: Vec::new(),
            nas_id: Vec::new(),
            nas_port_type: 0,
            message: String::new(),
            acct_status_type: 0,
            framed_ip: any,
            calling_station_id: Vec::new(),
            called_station_id: Vec::new(),
            nas_port_id: Vec::new(),
            acct_session_id: Vec::new(),
            acct_session_time: new.or_empty(Some(60)),
            acct_terminate_cause: new.or_empty(Some(1)),
            framed_ipv6_addrs: new.or_empty(vec![ipv6]),
            framed_ipv6_prefixes: new.or_empty(vec![(ipv6, 64)]),
            framed_interface_id: new.or_empty(Some([1; 8])),
        }),
        PolicyRawEventKind::Icmp => bincode::serialize(&Icmp {
            orig_addr: orig,
            resp_addr: resp,
            proto: 1,
            start_time: 1,
            duration: 2,
            orig_pkts: 3,
            resp_pkts: 4,
            orig_l2_bytes: 5,
            resp_l2_bytes: 6,
            icmp_type: 8,
            icmp_code: 0,
            id: 1,
            seq_num: 1,
            data_len: 0,
            payload: Vec::new(),
            origin,
        })
        .expect("a record serializes"),
        _ => return None,
    })
}

fn conn(duration: i64, orig_bytes: u64, resp_bytes: u64, orig_pkts: u64, resp_pkts: u64) -> Conn {
    Conn {
        orig_addr: ORIG.parse().unwrap(),
        orig_port: 40_000,
        resp_addr: RESP.parse().unwrap(),
        resp_port: 443,
        proto: 6,
        conn_state: "SF".into(),
        start_time: 0,
        duration,
        service: "-".into(),
        orig_bytes,
        resp_bytes,
        orig_pkts,
        resp_pkts,
        orig_l2_bytes: 0,
        resp_l2_bytes: 0,
        continued: false,
        orig_missed_bytes: 0,
        resp_missed_bytes: 0,
        origin: CaptureOrigin::default(),
    }
}

/// Every policy kind. The kinds are not numbered in one block: `SysmonError` is
/// 285, past the others.
fn all_policy_kinds() -> Vec<PolicyRawEventKind> {
    (0..=u32::from(u16::MAX))
        .filter_map(|n| PolicyRawEventKind::try_from(n).ok())
        .collect()
}

#[test]
fn record_of_each_network_kind_decodes_with_its_addresses_and_origin() {
    let orig: IpAddr = ORIG.parse().unwrap();
    let resp: IpAddr = RESP.parse().unwrap();
    for kind in NETWORK_KINDS {
        for new in NewFields::ALL {
            let bytes = network_record(kind, orig, resp, new).expect("a network kind has a record");
            let event = Event::try_new(stream_record(kind).unwrap(), &bytes)
                .unwrap_or_else(|e| panic!("{kind:?} ({new:?}) decodes: {e:#}"));
            assert_eq!(event.orig_addr(), orig, "{kind:?} ({new:?})");
            assert_eq!(event.resp_addr(), resp, "{kind:?} ({new:?})");
            assert_eq!(event.start_time(), 1, "{kind:?} ({new:?})");
            assert_eq!(
                *event.origin(),
                new.or_empty(capture_origin()),
                "{kind:?} ({new:?})"
            );
        }
    }
}

#[test]
fn each_network_kind_maps_to_the_stream_kind_of_the_same_name() {
    let mut network = Vec::new();
    let kinds = all_policy_kinds();
    assert!(kinds.contains(&PolicyRawEventKind::SysmonError));
    for kind in kinds {
        match stream_record(kind) {
            Ok(record) => {
                assert_eq!(format!("{record:?}"), format!("{kind:?}"));
                network.push(kind);
            }
            Err(e) => {
                assert!(
                    network_record(
                        kind,
                        ORIG.parse().unwrap(),
                        RESP.parse().unwrap(),
                        NewFields::Empty,
                    )
                    .is_none()
                );
                assert_eq!(
                    e.to_string(),
                    if kind == PolicyRawEventKind::Arp {
                        "Arp is not supported for network event counting".to_owned()
                    } else {
                        format!("{kind:?} is not a network raw event kind")
                    }
                );
            }
        }
    }
    let mut expected = NETWORK_KINDS.to_vec();
    expected.sort_unstable_by_key(|kind| u32::from(*kind));
    assert_eq!(network, expected);
}

#[test]
fn non_network_kinds_are_not_converted() {
    for kind in [
        PolicyRawEventKind::ProcessCreate,
        PolicyRawEventKind::Netflow5,
        PolicyRawEventKind::Netflow9,
        PolicyRawEventKind::FileDelete,
        PolicyRawEventKind::Arp,
        PolicyRawEventKind::SysmonServiceStateChange,
        PolicyRawEventKind::SysmonConfigChange,
        PolicyRawEventKind::SysmonError,
        PolicyRawEventKind::Amsi,
        PolicyRawEventKind::Etw,
        PolicyRawEventKind::HostState,
        PolicyRawEventKind::EndpointVerdict,
    ] {
        assert!(stream_record(kind).is_err(), "{kind:?}");
    }
}

#[test]
fn non_network_stream_kinds_are_not_decoded() {
    let bytes = network_record(
        PolicyRawEventKind::Conn,
        ORIG.parse().unwrap(),
        RESP.parse().unwrap(),
        NewFields::Empty,
    )
    .unwrap();
    for record in [
        RequestStreamRecord::Log,
        RequestStreamRecord::Pcap,
        RequestStreamRecord::FileCreate,
        RequestStreamRecord::FileDelete,
    ] {
        assert!(Event::try_new(record, &bytes).is_err(), "{record:?}");
    }
}

/// Network stream kinds giganto-client can stream but crusher does not
/// subscribe to.
const UNSUBSCRIBED_STREAM_KINDS: [RequestStreamRecord; 9] = [
    RequestStreamRecord::Arp,
    RequestStreamRecord::EndpointHostState,
    RequestStreamRecord::TcpSyn,
    RequestStreamRecord::Mdns,
    RequestStreamRecord::Llmnr,
    RequestStreamRecord::Nbns,
    RequestStreamRecord::Ssdp,
    RequestStreamRecord::Dhcpv6,
    RequestStreamRecord::Ndp,
];

/// Stream kinds of the records a host reports, in the order of their numbers,
/// 40 to 64, then 66 to 70 (65 is Ndp).
const HOST_RECORD_STREAM_KINDS: [RequestStreamRecord; 30] = [
    RequestStreamRecord::ProcessCreate,
    RequestStreamRecord::FileCreateTime,
    RequestStreamRecord::NetworkConnect,
    RequestStreamRecord::ProcessTerminate,
    RequestStreamRecord::ImageLoad,
    RequestStreamRecord::RegistryValueSet,
    RequestStreamRecord::RegistryKeyRename,
    RequestStreamRecord::FileCreateStreamHash,
    RequestStreamRecord::PipeEvent,
    RequestStreamRecord::DnsQuery,
    RequestStreamRecord::ProcessTamper,
    RequestStreamRecord::FileDeleteDetected,
    RequestStreamRecord::DriverLoad,
    RequestStreamRecord::CreateRemoteThread,
    RequestStreamRecord::RawAccessRead,
    RequestStreamRecord::ProcessAccess,
    RequestStreamRecord::RegistryObjectAddDel,
    RequestStreamRecord::SysmonServiceStateChange,
    RequestStreamRecord::SysmonConfigChange,
    RequestStreamRecord::SysmonError,
    RequestStreamRecord::WindowsEventLog,
    RequestStreamRecord::Journald,
    RequestStreamRecord::Auditd,
    RequestStreamRecord::Amsi,
    RequestStreamRecord::EndpointVerdict,
    RequestStreamRecord::MacosProcessExec,
    RequestStreamRecord::MacosProcessExit,
    RequestStreamRecord::MacosFile,
    RequestStreamRecord::MacosNetwork,
    RequestStreamRecord::MacosEvent,
];

#[test]
fn unsubscribed_stream_kinds_are_rejected_without_decoding() {
    // Empty input fails to decode as any record, so an error that names the
    // kind rather than a decoding failure shows none was attempted.
    for record in UNSUBSCRIBED_STREAM_KINDS {
        let Err(e) = Event::try_new(record, &[]) else {
            panic!("{record:?} is rejected");
        };
        assert_eq!(
            e.to_string(),
            format!("{record:?} is not a raw event kind crusher subscribes to"),
        );
    }
}

#[test]
fn host_record_stream_kinds_are_rejected_without_decoding() {
    assert!(
        HOST_RECORD_STREAM_KINDS
            .into_iter()
            .map(u32::from)
            .eq((40..=64).chain(66..=70))
    );
    // Empty input, for the same reason as above.
    for record in HOST_RECORD_STREAM_KINDS {
        let Err(e) = Event::try_new(record, &[]) else {
            panic!("{record:?} is rejected");
        };
        assert_eq!(
            e.to_string(),
            format!("{record:?} is not a network raw event kind"),
        );
    }
}

#[test]
fn no_policy_kind_maps_to_an_unsubscribed_stream_kind() {
    for kind in all_policy_kinds() {
        if let Ok(record) = stream_record(kind) {
            assert!(
                !UNSUBSCRIBED_STREAM_KINDS.contains(&record)
                    && !HOST_RECORD_STREAM_KINDS.contains(&record),
                "{kind:?} maps to {record:?}"
            );
        }
    }
}

/// Feeds `events` (raw records within one 1-hour window) and an event past
/// the window's end plus its grace to a builder for `policy` over one stream,
/// and returns the closed window.
fn closed_window(
    policy: &review_protocol::types::TimeSeriesGenerationPolicy,
    events: &[Vec<u8>],
) -> Vec<f64> {
    let written = feed(policy, events);
    let [window] = written.as_slice() else {
        panic!("an event past the window's grace closes the window: {written:?}");
    };
    let [row] = window.rows() else {
        panic!("an ungrouped window is one row: {window:?}");
    };
    row.series.clone()
}

/// Feeds `events` as [`closed_window`] does and returns the frames the last
/// event writes.
fn feed(
    policy: &review_protocol::types::TimeSeriesGenerationPolicy,
    events: &[Vec<u8>],
) -> Vec<IngestFrame> {
    const WINDOW_START: i64 = 1_700_000_000 / 3600 * 3600;
    let record = stream_record(policy.raw_event_kind).unwrap();
    let run = RunStart {
        start: 0,
        resumed: false,
        generation: None,
    };
    let mut builder = WindowBuilder::try_new(policy, run, 1).unwrap();
    let stream = 0;
    assert!(builder.open_stream(stream));
    let clock = PassClock {
        wall_secs: i64::MIN,
        now: Instant::now(),
        idle: Duration::from_secs(30),
    };
    let at = |secs: i64| (WINDOW_START + secs) * SECOND_TO_NANO;
    let mut deliver = |timestamp: i64, event: &Event| {
        builder.receive(stream, event.start_time(), timestamp, Instant::now());
        let mut written = builder.close_due(&clock);
        written.extend(builder.add(stream, timestamp, event).unwrap());
        written
    };
    for (i, bytes) in events.iter().enumerate() {
        let event = Event::try_new(record, bytes).unwrap();
        let offset = i64::try_from(i).unwrap() * 60;
        assert!(deliver(at(offset), &event).is_empty());
    }
    let next = Event::try_new(record, events.last().unwrap()).unwrap();
    deliver(at(3600 + 901), &next)
}

fn hourly_policy(
    kind: PolicyRawEventKind,
    measure: Measure,
) -> review_protocol::types::TimeSeriesGenerationPolicy {
    let mut policy = new_policy(1);
    policy.raw_event_kind = kind;
    policy.measure = measure;
    policy.slot_size = std::time::Duration::from_secs(15 * SECS_PER_MINUTE);
    policy.window_size = std::time::Duration::from_secs(4 * 15 * SECS_PER_MINUTE);
    policy
}

#[test]
fn count_adds_one_per_raw_event_of_every_network_kind() {
    for kind in NETWORK_KINDS {
        for new in NewFields::ALL {
            let record =
                network_record(kind, ORIG.parse().unwrap(), RESP.parse().unwrap(), new).unwrap();
            let events = vec![record; 3];
            let series = closed_window(&hourly_policy(kind, Measure::Count), &events);
            assert_eq!(series, [3.0, 0.0, 0.0, 0.0], "{kind:?} ({new:?})");
        }
    }
}

#[test]
fn smb_records_of_one_file_each_count_regardless_of_metadata_and_flags() {
    for new in NewFields::ALL {
        let bytes = network_record(
            PolicyRawEventKind::Smb,
            ORIG.parse().unwrap(),
            RESP.parse().unwrap(),
            new,
        )
        .unwrap();
        let mut smb: Smb = bincode::deserialize(&bytes).unwrap();
        smb.fid = [7; 16];
        smb.origin = capture_origin();
        let mut events = Vec::new();
        for (continued, encrypted) in [(false, false), (true, false), (true, true), (false, true)] {
            smb.continued = continued;
            smb.encrypted = encrypted;
            let bytes = bincode::serialize(&smb).unwrap();
            let Event::Smb(decoded) = Event::try_new(RequestStreamRecord::Smb, &bytes).unwrap()
            else {
                panic!("an SMB stream decodes as SMB");
            };
            assert_eq!(decoded, smb);
            assert_eq!(
                (decoded.min_write_offset, decoded.set_file_size),
                match new {
                    NewFields::Empty => (u64::MAX, u64::MAX),
                    NewFields::Filled => (10, 20),
                }
            );
            assert_eq!(decoded.rename_replaces, new.or_empty(true));
            assert_eq!(
                (
                    decoded.create_options,
                    decoded.file_attributes,
                    decoded.server_flags
                ),
                (new.or_empty(1), new.or_empty(2), new.or_empty(3))
            );
            events.push(bytes);
        }
        assert_eq!(
            closed_window(
                &hourly_policy(PolicyRawEventKind::Smb, Measure::Count),
                &events
            ),
            [4.0, 0.0, 0.0, 0.0],
            "{new:?}"
        );
    }
}

#[test]
fn dce_rpc_records_of_one_pipe_each_count_with_filled_or_unknown_metadata() {
    for new in NewFields::ALL {
        let bytes = network_record(
            PolicyRawEventKind::DceRpc,
            ORIG.parse().unwrap(),
            RESP.parse().unwrap(),
            new,
        )
        .unwrap();
        let mut rpc: DceRpc = bincode::deserialize(&bytes).unwrap();
        rpc.origin = capture_origin();
        let mut events = Vec::new();
        // A nonzero file ID still identifies a pipe when its name is unknown.
        for fid in [new.or_empty([1; 16]), [1; 16]] {
            rpc.fid = fid;
            let bytes = bincode::serialize(&rpc).unwrap();
            let Event::DceRpc(decoded) =
                Event::try_new(RequestStreamRecord::DceRpc, &bytes).unwrap()
            else {
                panic!("a DCE/RPC stream decodes as DCE/RPC");
            };
            assert_eq!(decoded, rpc);
            assert_eq!(decoded.pipe, new.or_empty(String::from("srvsvc")));
            assert_eq!(decoded.session_id, new.or_empty(4));
            assert_eq!(decoded.fid, fid);
            assert_eq!(decoded.server_guid, new.or_empty([2; 16]));
            events.extend([bytes.clone(), bytes]);
        }
        assert_eq!(
            closed_window(
                &hourly_policy(PolicyRawEventKind::DceRpc, Measure::Count),
                &events
            ),
            [4.0, 0.0, 0.0, 0.0],
            "{new:?}"
        );
    }
}

#[test]
fn ftp_and_nfs_count_only_parts_zero_and_one() {
    for kind in [PolicyRawEventKind::Ftp, PolicyRawEventKind::Nfs] {
        let policy = hourly_policy(kind, Measure::Count);
        for parts in [&[1, 2, 3][..], &[0][..]] {
            let events: Vec<_> = parts
                .iter()
                .map(|part| {
                    multipart_record(kind, *part, ORIG.parse().unwrap(), RESP.parse().unwrap())
                })
                .collect();
            assert_eq!(
                closed_window(&policy, &events),
                [1.0, 0.0, 0.0, 0.0],
                "{kind:?} {parts:?}"
            );
        }
        let later: Vec<_> = [2, 3]
            .map(|part| multipart_record(kind, part, ORIG.parse().unwrap(), RESP.parse().unwrap()))
            .into();
        assert!(feed(&policy, &later).is_empty(), "{kind:?}");
    }
}

/// An event of every network kind is judged by the input port and the channel
/// VLAN it carries itself: with its own channel alone in the policy's site, the
/// filled record counts and the one without a channel does not.
#[test]
fn every_network_kind_is_judged_by_its_own_origin() {
    let origin = capture_origin();
    for kind in NETWORK_KINDS {
        let mut policy = hourly_policy(kind, Measure::Count);
        policy.site_rows = vec![PolicySiteRow {
            from: i64::MIN,
            site: "here".into(),
        }];
        policy.site_map = SiteMap {
            default_site: None,
            sensors: vec![SensorSites {
                sensor: policy.sensors[0].clone(),
                rows: vec![SensorSiteRow {
                    from: i64::MIN,
                    site: "there".into(),
                    channels: vec![ChannelSite {
                        input_port: origin.input_port.clone(),
                        channel_vlan: origin.channel_vlan,
                        site: "here".into(),
                    }],
                }],
            }],
            policies: Vec::new(),
            closed_periods: Vec::new(),
        };
        let [empty, filled] = NewFields::ALL.map(|new| {
            network_record(kind, ORIG.parse().unwrap(), RESP.parse().unwrap(), new).unwrap()
        });
        let events = [empty.clone(), filled.clone(), empty, filled];
        let series = closed_window(&policy, &events);
        assert_eq!(series, [2.0, 0.0, 0.0, 0.0], "{kind:?}");
    }
}

/// An event of every network kind is judged from the start time it carries
/// itself, 1 in these records: a period up to 1 does not overlap one that ends
/// much later, and a period from 1 does.
#[test]
fn every_network_kind_is_judged_by_its_own_start_time() {
    for kind in NETWORK_KINDS {
        let record = network_record(
            kind,
            ORIG.parse().unwrap(),
            RESP.parse().unwrap(),
            NewFields::Filled,
        )
        .unwrap();
        for (start, end, expected) in [(0, 1, true), (1, 2, false)] {
            let mut policy = hourly_policy(kind, Measure::Count);
            policy.site_map.closed_periods = vec![SensorClosedPeriod {
                sensor: policy.sensors[0].clone(),
                start,
                end,
            }];
            let written = feed(&policy, std::slice::from_ref(&record));
            assert_eq!(!written.is_empty(), expected, "{kind:?} [{start}, {end})");
        }
    }
}

/// Checks that `conns` count as `count` events and that the sum of each
/// [`ConnField`] over them is the one in `sums`.
fn assert_count_and_sums(conns: &[Conn], count: f64, sums: [(ConnField, f64); 5]) {
    let events: Vec<_> = conns
        .iter()
        .map(|conn| bincode::serialize(conn).unwrap())
        .collect();
    let measures = sums.map(|(field, sum)| (Measure::Sum(field), sum));
    for (measure, expected) in [(Measure::Count, count)].into_iter().chain(measures) {
        let policy = hourly_policy(PolicyRawEventKind::Conn, measure);
        let series = closed_window(&policy, &events);
        assert_eq!(series, [expected, 0.0, 0.0, 0.0], "{measure:?}: {conns:?}");
    }
}

#[test]
fn conn_count_and_sums_do_not_depend_on_the_new_fields() {
    let first = conn(1_000, 10, 100, 1_000_000, 10_000_000);
    let second = conn(2_000, 20, 200, 2_000_000, 20_000_000);
    let changes: [fn(Conn) -> Conn; 5] = [
        |conn| conn,
        |conn| Conn {
            continued: true,
            ..conn
        },
        |conn| Conn {
            orig_missed_bytes: 5,
            resp_missed_bytes: 50,
            ..conn
        },
        |conn| Conn {
            origin: capture_origin(),
            ..conn
        },
        |conn| Conn {
            continued: true,
            orig_missed_bytes: 5,
            resp_missed_bytes: 50,
            origin: capture_origin(),
            ..conn
        },
    ];
    for change in changes {
        assert_count_and_sums(
            &[first.clone(), change(second.clone())],
            2.0,
            [
                (ConnField::Duration, 3_000.0),
                (ConnField::OrigBytes, 30.0),
                (ConnField::RespBytes, 300.0),
                (ConnField::OrigPkts, 3_000_000.0),
                (ConnField::RespPkts, 30_000_000.0),
            ],
        );
    }
}
