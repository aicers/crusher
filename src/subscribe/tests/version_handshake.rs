//! The ingest and publish controls when the connection ends between the QUIC
//! handshake and Giganto's answer to the version handshake.

use bincode::ErrorKind;
use giganto_client::connection::HandshakeError;
use giganto_client::frame::send_handshake;
use quinn::{ApplicationClose, ConnectionClose, TransportErrorCode};
use rstest::rstest;

use super::*;

/// How much of an answer Giganto sends before it goes away: the length of the
/// answer and nothing of the answer itself.
const PARTIAL_ANSWER: [u8; 8] = 16_u64.to_le_bytes();

/// The TLS alert for a certificate of an unknown authority.
const UNKNOWN_CA_ALERT: u8 = 48;

/// Where Giganto goes away during the version handshake.
#[derive(Clone, Copy, Debug)]
enum Loss {
    /// Right after the QUIC handshake.
    BeforeAnswer,
    /// After crusher received [`PARTIAL_ANSWER`].
    InAnswer,
    /// After crusher received [`PARTIAL_ANSWER`] and the end of its stream.
    AfterStreamEnd,
}

impl Loss {
    async fn play(self, connection: &Connection) {
        if !matches!(self, Self::BeforeAnswer) {
            let (mut send, mut recv) = connection.accept_bi().await.expect("version stream");
            recv_version(&mut recv).await;
            send.write_all(&PARTIAL_ANSWER).await.expect("partial");
            if matches!(self, Self::InAnswer) {
                // The send window holds only the partial answer, so there is
                // room for another byte once crusher has acknowledged it.
                send.write_all(&[0]).await.expect("crusher is connected");
            } else {
                send.finish().expect("the stream is open");
                // Crusher waits for the connection to close, so it is still
                // there to acknowledge the end of the stream.
                send.stopped().await.expect("crusher is connected");
            }
        }
        connection.close(0u32.into(), b"restarting");
    }
}

/// Reads crusher's version, which it sends with an 8-byte length.
async fn recv_version(recv: &mut RecvStream) {
    let mut buf = Vec::new();
    giganto_client::frame::recv_handshake(recv, &mut buf)
        .await
        .expect("crusher sends its version");
    assert_eq!(buf, REQUIRED_GIGANTO_VERSION.as_bytes());
}

fn server_endpoint(config: ServerConfig) -> (Endpoint, SocketAddr) {
    let server = Endpoint::server(config, SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0))
        .expect("data store endpoint");
    let addr = server.local_addr().expect("data store address");
    (server, addr)
}

/// A server configuration that sends no more than [`PARTIAL_ANSWER`] on a
/// stream before crusher acknowledges it.
fn partial_answer_config() -> ServerConfig {
    let mut config = config_server();
    Arc::get_mut(&mut config.transport)
        .expect("the transport is not shared")
        .send_window(PARTIAL_ANSWER.len().try_into().expect("a small window"));
    config
}

async fn accept(server: &Endpoint) -> Connection {
    timeout(TEST_TIMEOUT, async {
        let incoming = server.accept().await.expect("the endpoint is open");
        incoming.await.expect("crusher finishes the QUIC handshake")
    })
    .await
    .expect("crusher connects")
}

fn retry_line(path: ConnectionPath, addr: SocketAddr) -> String {
    match path {
        ConnectionPath::Ingest => {
            format!("Retry connection to {addr} after {SERVER_RETRY_INTERVAL} seconds.")
        }
        ConnectionPath::Publish => {
            format!("Retry Publish connection to {addr} after {SERVER_RETRY_INTERVAL} seconds")
        }
    }
}

/// One control, run alone against a server of the test, with one active policy
/// and, for ingest, one window waiting to be stored.
struct ControlRun {
    control: tokio::task::JoinHandle<Result<()>>,
    connection_notify: Arc<Notify>,
    coordinator: CancellationCoordinator,
    policy_handle: PolicyHandle,
    actor_task: tokio::task::JoinHandle<Result<()>>,
    endpoint: Endpoint,
    logs: LogCapture,
    retry: String,
    _dir: TempDir,
}

impl ControlRun {
    async fn start(path: ConnectionPath, addr: SocketAddr) -> Self {
        INGEST_CHANNEL.write().await.clear();
        let endpoint = client::config(&cert_key()).expect("client endpoint");
        let coordinator = CancellationCoordinator::new();
        let dir = tempfile::tempdir().unwrap();
        let (policy_handle, actor_task) =
            spawn_policy_actor(dir.path().join("timestamps.json"), &coordinator)
                .await
                .unwrap();
        policy_handle
            .replace_policies(vec![new_policy(DEFAULT_POLICY_ID)])
            .await
            .unwrap();
        let logs = LogCapture::start();
        let connection_notify = Arc::new(Notify::new());
        let (series_send, series_recv) = async_channel::bounded(TIME_SERIES_CHANNEL_SIZE);
        let control = {
            let endpoint = endpoint.clone();
            let policies = policy_handle.clone();
            let notify = connection_notify.clone();
            let coordinator = coordinator.clone();
            match path {
                ConnectionPath::Ingest => {
                    // Dropping the sender closes the queue behind the window,
                    // as the end of the publish control does at a shutdown.
                    series_send
                        .try_send(IngestFrame::from(TimeSeries {
                            time_series_id: DEFAULT_POLICY_ID.to_string(),
                            policy_id: DEFAULT_POLICY_ID,
                            start_secs: BASE_WINDOW_START_NANOS / 1_000_000_000,
                            series: vec![1.0],
                        }))
                        .unwrap();
                    tokio::spawn(async move {
                        ingest_connection_control(
                            series_recv,
                            addr,
                            HOST,
                            &endpoint,
                            REQUIRED_GIGANTO_VERSION,
                            policies,
                            notify,
                            coordinator,
                        )
                        .await
                    })
                }
                ConnectionPath::Publish => tokio::spawn(async move {
                    publish_connection_control(
                        series_send,
                        addr,
                        HOST,
                        &endpoint,
                        REQUIRED_GIGANTO_VERSION,
                        policies,
                        notify,
                        coordinator,
                        CloseTimer::default(),
                    )
                    .await
                }),
            }
        };
        Self {
            control,
            connection_notify,
            coordinator,
            policy_handle,
            actor_task,
            endpoint,
            logs,
            retry: retry_line(path, addr),
            _dir: dir,
        }
    }

    /// Waits until the control has announced its next try. It starts its wait
    /// in the same poll that logs the line.
    async fn retry_announced(&self) {
        timeout(TEST_TIMEOUT, async {
            while self.logs.count(&self.retry) == 0 {
                assert!(!self.control.is_finished(), "the control goes on");
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("crusher announces the retry");
    }

    /// Stops what still runs and returns the result of the control.
    async fn finish(self) -> Result<()> {
        // A control that is to end by itself does so before this cancels it.
        let result = join_test_task("connection control", self.control).await;
        self.coordinator
            .request_cancellation("version handshake test");
        drop(self.policy_handle);
        assert!(self.coordinator.wait_for_drain(TEST_TIMEOUT).await);
        self.actor_task.await.unwrap().unwrap();
        self.endpoint.close(0u32.into(), &[]);
        INGEST_CHANNEL.write().await.clear();
        result
    }
}

/// Giganto goes away before its answer to the version handshake is complete.
/// The control waits [`SERVER_RETRY_INTERVAL`], connects again and goes on:
/// ingest stores the window that waited, publish requests its policy's stream.
///
/// The clock is paused only to jump over the wait, as in
/// `ingest_control_retries_after_a_close_during_the_handshake`.
#[rstest]
#[serial]
#[tokio::test(flavor = "current_thread")]
async fn control_retries_after_a_loss_during_the_version_handshake(
    #[values(ConnectionPath::Ingest, ConnectionPath::Publish)] path: ConnectionPath,
    #[values(Loss::BeforeAnswer, Loss::InAnswer, Loss::AfterStreamEnd)] loss: Loss,
) {
    let (server, addr) = server_endpoint(partial_answer_config());
    let run = ControlRun::start(path, addr).await;

    let first = accept(&server).await;
    timeout(TEST_TIMEOUT, loss.play(&first))
        .await
        .expect("the first connection is lost");
    run.retry_announced().await;
    assert!(
        timeout(Duration::from_millis(100), server.accept())
            .await
            .is_err(),
        "crusher waits before it tries again"
    );
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(SERVER_RETRY_INTERVAL)).await;
    tokio::time::resume();

    server.set_server_config(Some(config_server()));
    let second = accept(&server).await;
    let peer = match path {
        ConnectionPath::Ingest => {
            let (stored_send, stored) = async_channel::unbounded();
            let peer = tokio::spawn(handle_ingest_connection(
                second,
                None,
                IngestNotify {
                    series: Some(stored_send),
                    frames: None,
                },
                None,
                IngestBehavior::Default,
            ));
            let (_, series) = timeout(TEST_TIMEOUT, stored.recv())
                .await
                .expect("the window that waited is stored")
                .unwrap();
            assert_eq!(series.series, [1.0]);
            peer
        }
        ConnectionPath::Publish => {
            let (sender, requests) = async_channel::unbounded();
            let peer = tokio::spawn(async move {
                handle_publish_connection(
                    second,
                    &[],
                    Duration::ZERO,
                    false,
                    None,
                    PublishBehavior::RecordRequests { sender },
                )
                .await;
            });
            let (_, _, request) = timeout(TEST_TIMEOUT, requests.recv())
                .await
                .expect("the policy's stream is requested")
                .unwrap();
            assert_eq!(request.id, DEFAULT_POLICY_ID.to_string());
            peer
        }
    };
    assert_eq!(run.logs.count(&run.retry), 1, "one loss is one retry");
    assert!(
        timeout(Duration::ZERO, run.connection_notify.notified())
            .await
            .is_err(),
        "the retry does not make the other control reconnect"
    );

    run.coordinator
        .request_cancellation("version handshake retry test");
    run.finish().await.expect("the control exits cleanly");
    server.close(0u32.into(), &[]);
    join_test_task("data store connection", peer).await;
}

/// A cancellation ends the control while it waits for its next try, without
/// waiting for the rest of the interval.
#[rstest]
#[serial]
#[tokio::test(flavor = "current_thread")]
async fn cancellation_ends_the_wait_after_a_loss_during_the_version_handshake(
    #[values(ConnectionPath::Ingest, ConnectionPath::Publish)] path: ConnectionPath,
) {
    let (server, addr) = server_endpoint(partial_answer_config());
    let mut run = ControlRun::start(path, addr).await;
    let first = accept(&server).await;
    Loss::BeforeAnswer.play(&first).await;
    run.retry_announced().await;

    // With the clock paused, the timer of the wait cannot end it.
    tokio::time::pause();
    let cancelled_at = Instant::now();
    run.coordinator.request_cancellation("cancelled wait test");
    let result = (&mut run.control).await.expect("the control joins");
    assert!(cancelled_at.elapsed() < Duration::from_secs(SERVER_RETRY_INTERVAL));
    tokio::time::resume();
    result.expect("the control exits cleanly");

    run.control = tokio::spawn(async { Ok(()) });
    run.finish().await.unwrap();
    server.close(0u32.into(), &[]);
}

/// How a connection fails for a reason that another try does not remove.
#[derive(Clone, Copy, Debug)]
enum Refusal {
    /// Giganto requires another version.
    Version,
    /// Giganto's answer is complete but is no answer.
    UnreadableAnswer,
    /// Giganto ends its stream after [`PARTIAL_ANSWER`] and keeps the
    /// connection open.
    TruncatedAnswer,
    /// Crusher does not trust Giganto's certificate.
    ServerCertificate,
    /// Giganto does not trust crusher's certificate. Crusher learns it only
    /// after its side of the QUIC handshake is done.
    ClientCertificate,
}

impl Refusal {
    fn server_config(self) -> ServerConfig {
        match self {
            Self::Version | Self::UnreadableAnswer | Self::TruncatedAnswer => config_server(),
            Self::ServerCertificate => generate_rotated_tls_material().server_config,
            Self::ClientCertificate => server_config_from_material(
                &fs::read(CERT_PATH).unwrap(),
                &fs::read(KEY_PATH).unwrap(),
                &generate_rotated_tls_material().ca_cert_pem,
            ),
        }
    }

    async fn play(self, server: &Endpoint) {
        let incoming = server.accept().await.expect("the endpoint is open");
        let connection = incoming.await;
        match self {
            Self::Version => {
                let connection = connection.expect("the QUIC handshake completes");
                let refused = server_handshake(&connection, "=0.0.1").await;
                assert!(matches!(
                    refused,
                    Err(HandshakeError::IncompatibleProtocol(_))
                ));
                connection.closed().await;
            }
            Self::UnreadableAnswer => {
                let connection = connection.expect("the QUIC handshake completes");
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                recv_version(&mut recv).await;
                // An `Option` starts with 0 or 1.
                send_handshake(&mut send, &[2]).await.unwrap();
                connection.closed().await;
            }
            Self::TruncatedAnswer => {
                let connection = connection.expect("the QUIC handshake completes");
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                recv_version(&mut recv).await;
                send.write_all(&PARTIAL_ANSWER).await.unwrap();
                send.finish().unwrap();
                // Only crusher closes the connection.
                connection.closed().await;
            }
            Self::ServerCertificate | Self::ClientCertificate => {
                connection.expect_err("the certificate is refused");
            }
        }
    }

    /// What the control's error says after the address, if it names one.
    fn cause(self) -> Option<&'static str> {
        match self {
            Self::Version => Some("is not supported"),
            Self::UnreadableAnswer => Some("Invalid message"),
            Self::TruncatedAnswer => Some("Connection closed by peer"),
            Self::ServerCertificate => None,
            Self::ClientCertificate => Some("the cryptographic handshake failed: error 48"),
        }
    }
}

#[rstest]
#[serial]
#[tokio::test(flavor = "current_thread")]
async fn control_ends_without_a_retry_when_refused(
    #[values(ConnectionPath::Ingest, ConnectionPath::Publish)] path: ConnectionPath,
    #[values(
        Refusal::Version,
        Refusal::UnreadableAnswer,
        Refusal::TruncatedAnswer,
        Refusal::ServerCertificate,
        Refusal::ClientCertificate
    )]
    refusal: Refusal,
) {
    let (server, addr) = server_endpoint(refusal.server_config());
    let run = ControlRun::start(path, addr).await;
    timeout(TEST_TIMEOUT, refusal.play(&server))
        .await
        .expect("the connection is refused");

    timeout(TEST_TIMEOUT, async {
        while !run.control.is_finished() {
            assert_eq!(run.logs.count("Retry"), 0, "a refusal is not retried");
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the control ends");
    assert_eq!(run.logs.count("Retry"), 0, "a refusal is not retried");
    let error = run.finish().await.expect_err("the control fails");
    let message = format!("{error:#}");
    if let Some(cause) = refusal.cause() {
        assert!(
            message.starts_with(&format!("Fail to connect to {addr}: ")),
            "{message}"
        );
        assert!(message.contains(cause), "{message}");
    } else {
        assert_eq!(message, "Invalid peer certificate contents");
    }
    server.close(0u32.into(), &[]);
}

/// While one control retries a version handshake, the other one keeps its only
/// connection, and the window in progress is stored once.
#[rstest]
#[serial]
#[tokio::test]
async fn retry_of_one_control_leaves_the_other_connected(
    #[values(ConnectionPath::Ingest, ConnectionPath::Publish)] lost: ConnectionPath,
) {
    let (server, lost_addr) = server_endpoint(config_server());
    let (cert_send, certs) = async_channel::unbounded();
    let (stored_send, stored) = async_channel::unbounded();
    let shutdown = Arc::new(Notify::new());
    let (other_addr, other) = match lost {
        ConnectionPath::Ingest => FakeGigantoServer::new_publish()
            .with_peer_cert_notify(cert_send)
            .start_publish(shutdown.clone()),
        ConnectionPath::Publish => FakeGigantoServer::new_ingest()
            .with_peer_cert_notify(cert_send)
            .with_series_notify(stored_send.clone())
            .start_ingest(shutdown.clone()),
    };
    let (ingest_addr, publish_addr) = match lost {
        ConnectionPath::Ingest => (lost_addr, other_addr),
        ConnectionPath::Publish => (other_addr, lost_addr),
    };
    let coordinator = CancellationCoordinator::new();
    let (mut request_client, actor_task, _path, _dir, policy_handle) =
        setup_request_client(None, &coordinator).await;
    request_client
        .time_series_generation_policy_list(&[new_policy(DEFAULT_POLICY_ID)])
        .await
        .unwrap();
    let client_handle = spawn_subscribe_client(
        &cert_key(),
        actor_task,
        ingest_addr,
        publish_addr,
        policy_handle.clone(),
        coordinator.clone(),
    );

    let first = accept(&server).await;
    // The other control is connected before this one loses its connection.
    timeout(TEST_TIMEOUT, certs.recv())
        .await
        .expect("the other control connects")
        .unwrap();
    Loss::BeforeAnswer.play(&first).await;
    let second = accept(&server).await;
    let peer = tokio::spawn(async move {
        match lost {
            ConnectionPath::Ingest => {
                let notify = IngestNotify {
                    series: Some(stored_send),
                    frames: None,
                };
                handle_ingest_connection(second, None, notify, None, IngestBehavior::Default).await;
            }
            ConnectionPath::Publish => {
                handle_publish_connection(
                    second,
                    &one_window_then_next(),
                    Duration::ZERO,
                    false,
                    None,
                    PublishBehavior::Default,
                )
                .await;
            }
        }
    });

    let (timestamp, _) = timeout(TEST_TIMEOUT, stored.recv())
        .await
        .expect("the window is stored")
        .unwrap();
    assert_eq!(timestamp, BASE_WINDOW_START_NANOS);
    assert!(certs.is_empty(), "the other control did not reconnect");
    assert!(stored.is_empty(), "the window is stored once");

    coordinator.request_cancellation("other control test");
    drop(request_client);
    drop(policy_handle);
    join_test_task("subscribe client", client_handle).await;
    server.close(0u32.into(), &[]);
    shutdown.notify_one();
    join_test_task("data store connection", peer).await;
    join_test_task("other data store server", other).await;
    INGEST_CHANNEL.write().await.clear();
}

fn closed_with(error_code: TransportErrorCode) -> ConnectionError {
    ConnectionError::ConnectionClosed(ConnectionClose {
        error_code,
        frame_type: None,
        reason: Vec::new().into(),
    })
}

/// Every [`ConnectionError`], with whether it is worth another try in the QUIC
/// handshake and in the version handshake.
fn connection_errors() -> Vec<(ConnectionError, bool, bool)> {
    let application_close = ApplicationClose {
        error_code: 0u32.into(),
        reason: Vec::new().into(),
    };
    let alert = TransportErrorCode::crypto(UNKNOWN_CA_ALERT);
    vec![
        (closed_with(TransportErrorCode::NO_ERROR), true, true),
        (closed_with(TransportErrorCode::NO_VIABLE_PATH), true, true),
        (closed_with(TransportErrorCode::crypto(0)), true, false),
        (closed_with(alert), true, false),
        (
            closed_with(TransportErrorCode::crypto(u8::MAX)),
            true,
            false,
        ),
        (
            ConnectionError::ApplicationClosed(application_close),
            true,
            true,
        ),
        (ConnectionError::Reset, true, true),
        (ConnectionError::TimedOut, true, true),
        (ConnectionError::VersionMismatch, false, false),
        (ConnectionError::TransportError(alert.into()), false, false),
        (ConnectionError::LocallyClosed, false, false),
        (ConnectionError::CidsExhausted, false, false),
    ]
}

#[test]
fn a_lost_connection_is_worth_another_try() {
    for (error, in_quic, in_version) in connection_errors() {
        let name = format!("{error:?}");
        for handshake_error in [
            HandshakeError::ConnectionLost(error.clone()),
            HandshakeError::ReadError(ReadError::ConnectionLost(error.clone())),
            HandshakeError::WriteError(WriteError::ConnectionLost(error.clone())),
        ] {
            let error = anyhow::Error::from(handshake_error);
            assert_eq!(is_worth_another_try(&error), in_version, "{error:?}");
        }
        assert_eq!(is_worth_another_try(&error.into()), in_quic, "{name}");
    }
}

#[tokio::test]
async fn an_error_other_than_a_lost_connection_is_not_worth_another_try() {
    let (server, addr) = server_endpoint(config_server());
    let endpoint = client::config(&cert_key()).expect("client endpoint");
    let (connection, client_connection) = tokio::join!(accept(&server), async {
        endpoint.connect(addr, HOST).unwrap().await.unwrap()
    });
    let invalid_requirement = server_handshake(&connection, "no requirement")
        .await
        .expect_err("the requirement is invalid");
    assert!(matches!(
        invalid_requirement,
        HandshakeError::InvalidVersionRequirement(_)
    ));
    drop(client_connection);

    for error in [
        HandshakeError::ConnectionClosed,
        HandshakeError::ReadError(ReadError::Reset(0u32.into())),
        HandshakeError::ReadError(ReadError::ClosedStream),
        HandshakeError::ReadError(ReadError::IllegalOrderedRead),
        HandshakeError::ReadError(ReadError::ZeroRttRejected),
        HandshakeError::WriteError(WriteError::Stopped(0u32.into())),
        HandshakeError::WriteError(WriteError::ClosedStream),
        HandshakeError::WriteError(WriteError::ZeroRttRejected),
        HandshakeError::SerializationFailure(Box::new(ErrorKind::SizeLimit)),
        HandshakeError::MessageTooLarge,
        HandshakeError::InvalidMessage,
        invalid_requirement,
        HandshakeError::IncompatibleProtocol(REQUIRED_GIGANTO_VERSION.to_string()),
    ] {
        let error = anyhow::Error::from(error);
        assert!(!is_worth_another_try(&error), "{error:?}");
    }
    let configuration = endpoint
        .connect(addr, "not a server name")
        .expect_err("the server name is invalid");
    assert!(!is_worth_another_try(&configuration.into()));
}
