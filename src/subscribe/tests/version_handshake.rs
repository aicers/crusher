//! The ingest and publish controls when the connection ends between the QUIC
//! handshake and Giganto's answer to the version handshake.

use bincode::ErrorKind;
use giganto_client::connection::HandshakeError;
use giganto_client::frame::send_handshake;
use quinn::{ApplicationClose, ConnectionClose, TransportErrorCode};
use rstest::rstest;

use super::memory_network::MemoryNetwork;
use super::*;
use crate::client::MAX_IDLE_TIMEOUT;

/// How much of an answer Giganto sends before it goes away: the length of the
/// answer and nothing of the answer itself.
const PARTIAL_ANSWER: [u8; 8] = 16_u64.to_le_bytes();

/// The TLS alert for a certificate of an unknown authority.
const UNKNOWN_CA_ALERT: u8 = 48;

/// The address of crusher on a [`MemoryNetwork`].
const CRUSHER_ADDR: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1);

/// The address of Giganto on a [`MemoryNetwork`].
const GIGANTO_ADDR: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 2);

/// The one-way delay of a path whose round trip leaves the idle timeout as it
/// is configured.
const SHORT_DELAY: Duration = Duration::from_millis(1);

/// The one-way delay of a path on which three probe timeouts, each longer than
/// the round trip, exceed even [`PEER_LOSS_TIMEOUT`].
const LONG_DELAY: Duration = Duration::from_secs(6);

/// Shortly before QUIC would report the loss of a Giganto that disappeared as
/// it ended its answer, counted from the end of the answer.
const JUST_BEFORE_USUAL_REPORT: Duration = PEER_LOSS_TIMEOUT.saturating_sub(Duration::from_secs(1));

/// What only the warning about an answer that ended early says.
const EARLY_END: &str = "ended early";

/// How long a test on the paused clock waits for what must happen at some
/// point. It is longer than any wait for the loss of a connection.
const PAUSED_TEST_TIMEOUT: Duration = Duration::from_secs(3600);

/// Returns how long after the end of its answer Giganto can disappear at the
/// latest for the loss to be reported before the deadline, on a path whose round
/// trip leaves the idle timeout as it is configured.
fn latest_disappearance() -> Duration {
    let now = Instant::now();
    stream_end_deadline(now, now)
        .duration_since(now)
        .checked_sub(PEER_LOSS_TIMEOUT + Duration::from_secs(1))
        .expect("the deadline leaves time for the report")
}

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
        match self {
            Self::BeforeAnswer => {}
            Self::InAnswer => {
                let mut send = send_partial_answer(connection).await;
                // The send window holds only the partial answer, so there is
                // room for another byte once crusher has acknowledged it.
                send.write_all(&[0]).await.expect("crusher is connected");
            }
            Self::AfterStreamEnd => {
                truncate_answer(connection).await;
            }
        }
        connection.close(0u32.into(), b"restarting");
    }
}

async fn send_partial_answer(connection: &Connection) -> SendStream {
    let (mut send, mut recv) = connection.accept_bi().await.expect("version stream");
    recv_version(&mut recv).await;
    send.write_all(&PARTIAL_ANSWER).await.expect("partial");
    send
}

/// Ends the answer after [`PARTIAL_ANSWER`], waits until crusher has
/// acknowledged that, and returns when the stream was ended.
async fn truncate_answer(connection: &Connection) -> Instant {
    let mut send = send_partial_answer(connection).await;
    send.finish().expect("the stream is open");
    let ended_at = Instant::now();
    // Crusher waits for the connection to close, so it is still there to
    // acknowledge the end of the stream.
    send.stopped().await.expect("crusher is connected");
    ended_at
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
        let endpoint = client::config(&cert_key()).expect("client endpoint");
        Self::start_from(endpoint, path, addr).await
    }

    /// Runs the control on `network`, with the transport crusher configures,
    /// against [`GIGANTO_ADDR`].
    async fn start_on(network: &MemoryNetwork, path: ConnectionPath) -> Self {
        let mut endpoint = network.attach(CRUSHER_ADDR, Duration::ZERO, None);
        let config = client::client_config(&cert_key()).expect("client configuration");
        endpoint.set_default_client_config(config);
        Self::start_from(endpoint, path, GIGANTO_ADDR).await
    }

    async fn start_from(endpoint: Endpoint, path: ConnectionPath, addr: SocketAddr) -> Self {
        INGEST_CHANNEL.write().await.clear();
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

/// Serves `connection` as a Giganto that is back, and checks that the control
/// goes on where it was: ingest stores the window that waited, once, and
/// publish requests its policy's stream.
async fn serve_resumed(
    path: ConnectionPath,
    connection: Connection,
) -> tokio::task::JoinHandle<()> {
    match path {
        ConnectionPath::Ingest => {
            let (stored_send, stored) = async_channel::unbounded();
            let peer = tokio::spawn(handle_ingest_connection(
                connection,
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
            let again = timeout(Duration::from_millis(100), stored.recv()).await;
            assert!(!matches!(again, Ok(Ok(_))), "the window is stored once");
            peer
        }
        ConnectionPath::Publish => {
            let (sender, requests) = async_channel::unbounded();
            let peer = tokio::spawn(async move {
                handle_publish_connection(
                    connection,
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
            assert_eq!(request.id, format!("{DEFAULT_POLICY_ID}/0"));
            peer
        }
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
    let peer = serve_resumed(path, second).await;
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

/// Giganto ends its answer early and disappears, and no close of its
/// connection arrives, twice in a row. The control waits however long QUIC
/// takes to report each loss, connects again [`SERVER_RETRY_INTERVAL`] later,
/// and goes on once Giganto is back.
///
/// The loss is reported after `reported`, counted from the end of the stream:
///
/// - Giganto disappears at once, as a rule with the end of crusher's stream not
///   acknowledged. Sending it was what restarted the idle timeout last. Now and
///   then quinn, which skips a packet number at random, skips the one before it.
///   Giganto then acknowledges it without delay, and the loss is reported as in
///   the next case.
/// - Giganto acknowledges that too and then disappears. The keep-alive it does
///   not answer restarts the idle timeout.
/// - Giganto disappears at once on a slow path, where three probe timeouts
///   replace the idle timeout. A probe timeout is longer than the round trip.
/// - Giganto goes on answering keep-alives until just before QUIC would have
///   reported the loss.
/// - Giganto goes on answering them for as long as the loss can still be
///   reported before the control takes the connection for open.
///
/// Everything runs on the paused clock over a [`MemoryNetwork`], so time passes
/// only when no task has anything left to do.
#[rstest]
#[case::at_once(
    SHORT_DELAY,
    Duration::ZERO,
    MAX_IDLE_TIMEOUT..PEER_LOSS_TIMEOUT + Duration::from_secs(1)
)]
#[case::before_a_keep_alive(
    SHORT_DELAY,
    Duration::from_secs(1),
    PEER_LOSS_TIMEOUT..PEER_LOSS_TIMEOUT + Duration::from_secs(1)
)]
#[case::on_a_slow_path(LONG_DELAY, Duration::ZERO, LONG_DELAY * 2 * 3..PAUSED_TEST_TIMEOUT)]
#[case::just_before_the_usual_report(
    SHORT_DELAY,
    JUST_BEFORE_USUAL_REPORT,
    JUST_BEFORE_USUAL_REPORT + MAX_IDLE_TIMEOUT..PEER_LOSS_TIMEOUT * 2
)]
#[case::as_late_as_possible(
    SHORT_DELAY,
    latest_disappearance(),
    latest_disappearance() + KEEP_ALIVE_INTERVAL..latest_disappearance() + PEER_LOSS_TIMEOUT * 2
)]
#[serial]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn control_retries_when_giganto_disappears_without_a_close(
    #[values(ConnectionPath::Ingest, ConnectionPath::Publish)] path: ConnectionPath,
    #[case] delay: Duration,
    #[case] stays_for: Duration,
    #[case] reported: std::ops::Range<Duration>,
) {
    assert!(
        LONG_DELAY * 2 * 3 > PEER_LOSS_TIMEOUT,
        "the slow path delays the report beyond the usual time"
    );
    let network = MemoryNetwork::default();
    let mut giganto = network.attach(GIGANTO_ADDR, delay, Some(config_server()));
    let run = ControlRun::start_on(&network, path).await;
    let mut incoming = giganto.accept().await.expect("the endpoint is open");

    for (loss, next_delay) in [(1, delay), (2, SHORT_DELAY)] {
        let connection = incoming.await.expect("the QUIC handshake completes");
        let ended_at = truncate_answer(&connection).await + delay;
        if !stays_for.is_zero() {
            timeout(stays_for, connection.closed())
                .await
                .expect_err("crusher keeps the connection open");
        }
        network.detach(GIGANTO_ADDR);
        connection.close(0u32.into(), b"lost");
        assert_eq!(run.logs.count(&run.retry), loss - 1, "no loss is known yet");
        assert_eq!(run.logs.count(EARLY_END), loss, "one wait is one warning");

        // The Giganto that comes back knows nothing of the lost connection.
        giganto = network.attach(GIGANTO_ADDR, next_delay, Some(config_server()));
        incoming = timeout(PAUSED_TEST_TIMEOUT, giganto.accept())
            .await
            .expect("crusher connects again")
            .expect("the endpoint is open");
        assert_eq!(run.logs.count(&run.retry), loss, "one loss is one retry");
        let reported_after = ended_at
            .elapsed()
            .checked_sub(Duration::from_secs(SERVER_RETRY_INTERVAL) + next_delay)
            .expect("crusher waits before it tries again");
        assert!(reported.contains(&reported_after), "{reported_after:?}");
    }

    let connection = incoming.await.expect("the QUIC handshake completes");
    let peer = serve_resumed(path, connection).await;
    assert_eq!(
        run.logs.count("Retry"),
        2,
        "a connection made is not retried"
    );
    assert_eq!(
        run.logs.count(EARLY_END),
        2,
        "a complete answer is not warned about"
    );
    assert!(
        timeout(Duration::ZERO, run.connection_notify.notified())
            .await
            .is_err(),
        "the retry does not make the other control reconnect"
    );

    run.coordinator.request_cancellation("lost close test");
    run.finish().await.expect("the control exits cleanly");
    giganto.close(0u32.into(), &[]);
    join_test_task("data store connection", peer).await;
}

/// Giganto ends its answer early and disappears, and copies of the last datagram
/// it sent go on arriving. They say nothing about Giganto, so the control still
/// waits until QUIC reports the loss, and then connects again.
#[rstest]
#[serial]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn control_retries_a_loss_despite_late_duplicates(
    #[values(ConnectionPath::Ingest, ConnectionPath::Publish)] path: ConnectionPath,
) {
    let network = MemoryNetwork::default();
    let giganto = network.attach(GIGANTO_ADDR, SHORT_DELAY, Some(config_server()));
    let run = ControlRun::start_on(&network, path).await;
    let connection = accept(&giganto).await;
    let ended_at = truncate_answer(&connection).await;
    timeout(JUST_BEFORE_USUAL_REPORT, connection.closed())
        .await
        .expect_err("crusher keeps the connection open");
    let duplicate = network.last_datagram_to(CRUSHER_ADDR);
    network.detach(GIGANTO_ADDR);
    connection.close(0u32.into(), b"lost");

    let giganto = network.attach(GIGANTO_ADDR, SHORT_DELAY, Some(config_server()));
    let incoming = timeout(PAUSED_TEST_TIMEOUT, async {
        let mut repeat = interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                incoming = giganto.accept() => break incoming.expect("the endpoint is open"),
                _ = repeat.tick() => network.deliver(CRUSHER_ADDR, duplicate.clone()),
            }
        }
    })
    .await
    .expect("crusher connects again");
    let reported_after = ended_at
        .elapsed()
        .checked_sub(Duration::from_secs(SERVER_RETRY_INTERVAL))
        .expect("crusher waits before it tries again");
    assert!(
        (JUST_BEFORE_USUAL_REPORT + MAX_IDLE_TIMEOUT..PEER_LOSS_TIMEOUT * 2)
            .contains(&reported_after),
        "{reported_after:?}"
    );
    assert_eq!(run.logs.count(&run.retry), 1, "one loss is one retry");

    let connection = incoming.await.expect("the QUIC handshake completes");
    let peer = serve_resumed(path, connection).await;
    run.coordinator.request_cancellation("late duplicate test");
    run.finish().await.expect("the control exits cleanly");
    giganto.close(0u32.into(), &[]);
    join_test_task("data store connection", peer).await;
}

/// The path slows down after Giganto ended its answer early, and then Giganto
/// disappears. The round trip measured last extends the idle timeout beyond
/// what the end of the stream let expect, and the control still waits for QUIC
/// to report the loss.
#[rstest]
#[serial]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn control_retries_a_loss_on_a_path_that_slowed_down(
    #[values(ConnectionPath::Ingest, ConnectionPath::Publish)] path: ConnectionPath,
) {
    let network = MemoryNetwork::default();
    let giganto = network.attach(GIGANTO_ADDR, SHORT_DELAY, Some(config_server()));
    let run = ControlRun::start_on(&network, path).await;
    let connection = accept(&giganto).await;
    let ended_at = truncate_answer(&connection).await;
    network.set_delay(GIGANTO_ADDR, LONG_DELAY * 2);
    // Giganto answers the first keep-alive, and the answer is still on its way
    // when Giganto disappears.
    timeout(KEEP_ALIVE_INTERVAL + LONG_DELAY * 3, connection.closed())
        .await
        .expect_err("crusher keeps the connection open");
    network.detach(GIGANTO_ADDR);
    connection.close(0u32.into(), b"lost");

    let giganto = network.attach(GIGANTO_ADDR, SHORT_DELAY, Some(config_server()));
    let incoming = timeout(PAUSED_TEST_TIMEOUT, giganto.accept())
        .await
        .expect("crusher connects again")
        .expect("the endpoint is open");
    let reported_after = ended_at
        .elapsed()
        .checked_sub(Duration::from_secs(SERVER_RETRY_INTERVAL))
        .expect("crusher waits before it tries again");
    assert!(
        reported_after > PEER_LOSS_TIMEOUT * 2,
        "the slower path delays the report: {reported_after:?}"
    );
    assert_eq!(run.logs.count(&run.retry), 1, "one loss is one retry");

    let connection = incoming.await.expect("the QUIC handshake completes");
    let peer = serve_resumed(path, connection).await;
    run.coordinator.request_cancellation("slower path test");
    run.finish().await.expect("the control exits cleanly");
    giganto.close(0u32.into(), &[]);
    join_test_task("data store connection", peer).await;
}

/// Giganto ends its answer early, sends one more packet and disappears, and the
/// packet arrives only after the loss would have been reported without it. It is
/// authentic and no duplicate, but does not show that Giganto is still there, so
/// the control waits until QUIC reports the loss, and then connects again.
#[rstest]
#[serial]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn control_retries_a_loss_despite_a_late_packet(
    #[values(ConnectionPath::Ingest, ConnectionPath::Publish)] path: ConnectionPath,
    #[values(Duration::from_secs(2), Duration::from_secs(10))] late_by: Duration,
) {
    let network = MemoryNetwork::default();
    let giganto = network.attach(GIGANTO_ADDR, SHORT_DELAY, Some(config_server()));
    let run = ControlRun::start_on(&network, path).await;
    let connection = accept(&giganto).await;
    let ended_at = truncate_answer(&connection).await;
    timeout(JUST_BEFORE_USUAL_REPORT, connection.closed())
        .await
        .expect_err("crusher keeps the connection open");
    network.set_delay(GIGANTO_ADDR, late_by);
    let sent_before = connection.stats().udp_tx.datagrams;
    // Announcing more streams takes a packet.
    connection.set_max_concurrent_bi_streams(1000_u32.into());
    timeout(Duration::from_millis(1), connection.closed())
        .await
        .expect_err("crusher keeps the connection open");
    assert!(
        connection.stats().udp_tx.datagrams > sent_before,
        "Giganto sends a packet"
    );
    let arrives_after = ended_at.elapsed() + late_by;
    assert!(arrives_after > PEER_LOSS_TIMEOUT, "{arrives_after:?}");
    network.detach(GIGANTO_ADDR);
    connection.close(0u32.into(), b"lost");

    let giganto = network.attach(GIGANTO_ADDR, SHORT_DELAY, Some(config_server()));
    let incoming = timeout(PAUSED_TEST_TIMEOUT, giganto.accept())
        .await
        .expect("crusher connects again")
        .expect("the endpoint is open");
    let reported_after = ended_at
        .elapsed()
        .checked_sub(Duration::from_secs(SERVER_RETRY_INTERVAL))
        .expect("crusher waits before it tries again");
    // The late packet restarted the idle timeout.
    assert!(
        reported_after + Duration::from_millis(10) >= arrives_after + MAX_IDLE_TIMEOUT,
        "{reported_after:?}"
    );
    assert_eq!(run.logs.count(&run.retry), 1, "one loss is one retry");

    let connection = incoming.await.expect("the QUIC handshake completes");
    let peer = serve_resumed(path, connection).await;
    run.coordinator.request_cancellation("late packet test");
    run.finish().await.expect("the control exits cleanly");
    giganto.close(0u32.into(), &[]);
    join_test_task("data store connection", peer).await;
}

/// Giganto ends its answer early and keeps the connection open. The control
/// warns once, as its wait begins, how long that can take, and ends without a
/// retry at the deadline fixed when the stream ended, whether Giganto only
/// answers keep-alives or sends its own.
#[rstest]
#[serial]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn control_ends_after_a_truncated_answer_on_a_live_connection(
    #[values(ConnectionPath::Ingest, ConnectionPath::Publish)] path: ConnectionPath,
    #[values(None, Some(KEEP_ALIVE_INTERVAL / 2))] giganto_keep_alive: Option<Duration>,
    #[values(SHORT_DELAY, LONG_DELAY)] delay: Duration,
) {
    let mut config = config_server();
    Arc::get_mut(&mut config.transport)
        .expect("the transport is not shared")
        .keep_alive_interval(giganto_keep_alive);
    let network = MemoryNetwork::default();
    let giganto = network.attach(GIGANTO_ADDR, delay, Some(config));
    let started_at = Instant::now();
    let run = ControlRun::start_on(&network, path).await;
    let incoming = giganto.accept().await.expect("the endpoint is open");
    let connection = incoming.await.expect("the QUIC handshake completes");
    let ended_at = truncate_answer(&connection).await;
    let deadline = stream_end_deadline(started_at, ended_at + delay);

    assert!(!run.control.is_finished(), "the control waits");
    let warnings = run.logs.lines_with(EARLY_END);
    let [warning] = warnings.as_slice() else {
        panic!("one wait is one warning: {warnings:?}");
    };
    assert!(warning.contains(" WARN "), "{warning}");
    let connection_name = match path {
        ConnectionPath::Ingest => "ingest connection",
        ConnectionPath::Publish => "publish connection",
    };
    assert!(
        warning.contains(&format!(
            "Giganto's version answer on the {connection_name} to {GIGANTO_ADDR} ended early."
        )),
        "{warning}"
    );
    let max_wait: u64 = warning
        .split_once("Waiting up to ")
        .and_then(|(_, rest)| rest.strip_suffix(" seconds for the connection to end."))
        .and_then(|seconds| seconds.parse().ok())
        .unwrap_or_else(|| panic!("the warning gives whole seconds: {warning}"));
    // Rounding up adds less than a second.
    let expected_wait = deadline - (ended_at + delay);
    assert!(
        Duration::from_secs(max_wait).abs_diff(expected_wait) <= Duration::from_secs(1),
        "{warning}, not {expected_wait:?}"
    );

    // Only crusher closes the connection.
    timeout(PAUSED_TEST_TIMEOUT, connection.closed())
        .await
        .expect("the control gives the connection up");
    // The end of the stream and crusher's close each cross the path once.
    let expected = deadline + delay;
    let tolerance = Duration::from_secs(1);
    let now = Instant::now();
    assert!(
        (expected - tolerance..expected + tolerance).contains(&now),
        "kept for {:?} instead of {:?}",
        now - ended_at,
        expected - ended_at
    );
    assert_eq!(
        run.logs.count("Retry"),
        0,
        "a live connection is not retried"
    );
    assert_eq!(run.logs.count(EARLY_END), 1, "one wait is one warning");
    let error = run.finish().await.expect_err("the control fails");
    let message = format!("{error:#}");
    assert!(
        message.starts_with(&format!("Fail to connect to {GIGANTO_ADDR}: ")),
        "{message}"
    );
    assert!(message.contains("Connection closed by peer"), "{message}");
    giganto.close(0u32.into(), &[]);
}

/// A cancellation ends the control at once while it does not know yet whether
/// the connection of a truncated answer is lost: while Giganto is still there,
/// and after it has disappeared, before QUIC reports that.
#[rstest]
#[serial]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancellation_ends_the_wait_after_a_truncated_answer(
    #[values(ConnectionPath::Ingest, ConnectionPath::Publish)] path: ConnectionPath,
    #[values(false, true)] disappears: bool,
) {
    let network = MemoryNetwork::default();
    let giganto = network.attach(GIGANTO_ADDR, SHORT_DELAY, Some(config_server()));
    let mut run = ControlRun::start_on(&network, path).await;
    let connection = accept(&giganto).await;
    truncate_answer(&connection).await;
    timeout(JUST_BEFORE_USUAL_REPORT, &mut run.control)
        .await
        .expect_err("the control waits");
    if disappears {
        network.detach(GIGANTO_ADDR);
        timeout(MAX_IDLE_TIMEOUT / 2, &mut run.control)
            .await
            .expect_err("the control still waits");
    }

    let cancelled_at = Instant::now();
    run.coordinator.request_cancellation("cancelled wait test");
    let result = (&mut run.control).await.expect("the control joins");
    assert_eq!(cancelled_at.elapsed(), Duration::ZERO);
    result.expect("the control exits cleanly");
    assert_eq!(run.logs.count("Retry"), 0, "no loss was reported");

    run.control = tokio::spawn(async { Ok(()) });
    run.finish().await.unwrap();
    giganto.close(0u32.into(), &[]);
}

/// The connection has already ended when crusher reads the early end of the
/// answer. That is a lost connection at once, with no wait and no warning of one.
#[rstest]
#[serial]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_ended_connection_is_not_waited_for(
    #[values(ConnectionPath::Ingest, ConnectionPath::Publish)] path: ConnectionPath,
) {
    let network = MemoryNetwork::default();
    let giganto = network.attach(GIGANTO_ADDR, SHORT_DELAY, Some(config_server()));
    let mut endpoint = network.attach(CRUSHER_ADDR, Duration::ZERO, None);
    endpoint.set_default_client_config(
        client::client_config(&cert_key()).expect("client configuration"),
    );
    let logs = LogCapture::start();
    let connecting_since = Instant::now();
    let connecting = endpoint
        .connect(GIGANTO_ADDR, HOST)
        .expect("the server name is valid");
    let (connection, crusher) = tokio::join!(accept(&giganto), connecting);
    let crusher = crusher.expect("the QUIC handshake completes");

    let mut handshake = std::pin::pin!(version_handshake(
        &crusher,
        REQUIRED_GIGANTO_VERSION,
        path,
        connecting_since,
    ));
    // Crusher sends its version and then reads nothing until the connection has
    // ended.
    timeout(Duration::ZERO, &mut handshake)
        .await
        .expect_err("there is no answer yet");
    truncate_answer(&connection).await;
    connection.close(0u32.into(), b"restarting");
    crusher.closed().await;

    let ended_at = Instant::now();
    let error = handshake.await.expect_err("the answer is incomplete");
    assert!(
        matches!(
            error,
            HandshakeError::ConnectionLost(ConnectionError::ApplicationClosed(_))
        ),
        "{error:?}"
    );
    assert_eq!(ended_at.elapsed(), Duration::ZERO);
    assert_eq!(logs.count(EARLY_END), 0, "there is nothing to wait for");
    endpoint.close(0u32.into(), &[]);
    giganto.close(0u32.into(), &[]);
}

/// Giganto answers completely at the first try. The control goes on without a
/// warning about the answer.
#[rstest]
#[serial]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn control_does_not_warn_about_a_complete_answer(
    #[values(ConnectionPath::Ingest, ConnectionPath::Publish)] path: ConnectionPath,
) {
    let network = MemoryNetwork::default();
    let giganto = network.attach(GIGANTO_ADDR, SHORT_DELAY, Some(config_server()));
    let run = ControlRun::start_on(&network, path).await;
    let connection = accept(&giganto).await;
    let peer = serve_resumed(path, connection).await;

    run.coordinator.request_cancellation("complete answer test");
    let warnings = run.logs.lines_with(EARLY_END);
    assert!(warnings.is_empty(), "{warnings:?}");
    run.finish().await.expect("the control exits cleanly");
    giganto.close(0u32.into(), &[]);
    join_test_task("data store connection", peer).await;
}

/// How a connection fails for a reason that another try does not remove.
#[derive(Clone, Copy, Debug)]
enum Refusal {
    /// Giganto requires another version.
    Version,
    /// Giganto's answer is complete but is no answer.
    UnreadableAnswer,
    /// Crusher does not trust Giganto's certificate.
    ServerCertificate,
    /// Giganto does not trust crusher's certificate. Crusher learns it only
    /// after its side of the QUIC handshake is done.
    ClientCertificate,
}

impl Refusal {
    fn server_config(self) -> ServerConfig {
        match self {
            Self::Version | Self::UnreadableAnswer => config_server(),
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
                let refused = server_handshake(&connection, ">=0.45.0, <0.46.0").await;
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
    assert_eq!(run.logs.count(EARLY_END), 0, "no answer ended early");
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
