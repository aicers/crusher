//! A network in memory for QUIC endpoints, for tests on the paused clock.
//!
//! With real sockets, a paused runtime may skip to its next timer while a
//! datagram is still on its way. Here a datagram wakes its receiver as any other
//! message between tasks does, so time stands still until it is handled.

use std::{
    fmt, io,
    pin::Pin,
    task::{Context, Poll},
};

use quinn::{
    AsyncUdpSocket, EndpointConfig, TokioRuntime, UdpPoller,
    udp::{EcnCodepoint, RecvMeta, Transmit},
};
use tokio::time::{Sleep, sleep_until};

use super::*;

/// The endpoints attached to the network, by address.
#[derive(Clone, Default)]
pub(super) struct MemoryNetwork(Arc<Mutex<HashMap<SocketAddr, Host>>>);

/// Where to deliver the datagrams for an attached endpoint.
struct Host {
    inbox: mpsc::UnboundedSender<Datagram>,
    /// How long a datagram to or from the endpoint is on its way.
    delay: Duration,
    /// Cleared when the endpoint is detached.
    attached: Arc<AtomicBool>,
    /// The last datagram sent to the endpoint.
    last: Option<Datagram>,
}

#[derive(Clone)]
pub(super) struct Datagram {
    arrives_at: Instant,
    source: SocketAddr,
    ecn: Option<EcnCodepoint>,
    contents: Vec<u8>,
}

impl MemoryNetwork {
    /// Creates an endpoint reachable at `addr`, `delay` away from the others.
    pub(super) fn attach(
        &self,
        addr: SocketAddr,
        delay: Duration,
        server_config: Option<ServerConfig>,
    ) -> Endpoint {
        let (inbox, datagrams) = mpsc::unbounded_channel();
        let attached = Arc::new(AtomicBool::new(true));
        let host = Host {
            inbox,
            delay,
            attached: attached.clone(),
            last: None,
        };
        assert!(
            self.hosts().insert(addr, host).is_none(),
            "{addr} is in use"
        );
        let socket = MemorySocket {
            network: self.clone(),
            addr,
            attached,
            inbox: Mutex::new(Inbox {
                datagrams,
                next: None,
            }),
        };
        Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            server_config,
            Arc::new(socket),
            Arc::new(TokioRuntime),
        )
        .expect("an endpoint in memory")
    }

    /// Cuts the endpoint at `addr` off: nothing it sends from now on arrives,
    /// and nothing sent to it. The address can be attached again.
    pub(super) fn detach(&self, addr: SocketAddr) {
        let host = self.hosts().remove(&addr).expect("the address is in use");
        host.attached.store(false, Ordering::SeqCst);
    }

    /// Sets how far the endpoint at `addr` is away from now on.
    pub(super) fn set_delay(&self, addr: SocketAddr, delay: Duration) {
        let mut hosts = self.hosts();
        hosts.get_mut(&addr).expect("the address is in use").delay = delay;
    }

    /// Returns a copy of the last datagram sent to the endpoint at `addr`.
    pub(super) fn last_datagram_to(&self, addr: SocketAddr) -> Datagram {
        let hosts = self.hosts();
        let host = hosts.get(&addr).expect("the address is in use");
        host.last.clone().expect("a datagram was sent")
    }

    /// Delivers `datagram` to the endpoint at `addr` now.
    pub(super) fn deliver(&self, addr: SocketAddr, mut datagram: Datagram) {
        datagram.arrives_at = Instant::now();
        let hosts = self.hosts();
        let host = hosts.get(&addr).expect("the address is in use");
        let _ = host.inbox.send(datagram);
    }

    fn hosts(&self) -> std::sync::MutexGuard<'_, HashMap<SocketAddr, Host>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

struct MemorySocket {
    network: MemoryNetwork,
    addr: SocketAddr,
    attached: Arc<AtomicBool>,
    inbox: Mutex<Inbox>,
}

struct Inbox {
    datagrams: mpsc::UnboundedReceiver<Datagram>,
    /// The first datagram that has not arrived yet, with the timer for it.
    next: Option<(Datagram, Pin<Box<Sleep>>)>,
}

impl Inbox {
    /// Returns the next datagram once it has arrived. The inbox of a detached
    /// endpoint stays silent.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Datagram> {
        if self.next.is_none() {
            let Poll::Ready(Some(datagram)) = self.datagrams.poll_recv(cx) else {
                return Poll::Pending;
            };
            let arrival = Box::pin(sleep_until(datagram.arrives_at));
            self.next = Some((datagram, arrival));
        }
        if let Some((_, arrival)) = &mut self.next
            && arrival.as_mut().poll(cx).is_pending()
        {
            return Poll::Pending;
        }
        self.next
            .take()
            .map_or(Poll::Pending, |(datagram, _)| Poll::Ready(datagram))
    }
}

impl fmt::Debug for MemorySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemorySocket")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for MemorySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        // A datagram that cannot be delivered is lost without an error, as on
        // a real network.
        let mut hosts = self.network.hosts();
        if self.attached.load(Ordering::SeqCst)
            && let Some(delay) = hosts.get(&self.addr).map(|host| host.delay)
            && let Some(host) = hosts.get_mut(&transmit.destination)
        {
            let datagram = Datagram {
                arrives_at: Instant::now() + delay + host.delay,
                source: self.addr,
                ecn: transmit.ecn,
                contents: transmit.contents.to_vec(),
            };
            host.last = Some(datagram.clone());
            let _ = host.inbox.send(datagram);
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut inbox = self
            .inbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Poll::Ready(datagram) = inbox.poll(cx) else {
            return Poll::Pending;
        };
        let len = datagram.contents.len();
        bufs[0][..len].copy_from_slice(&datagram.contents);
        meta[0] = RecvMeta {
            addr: datagram.source,
            len,
            stride: len,
            ecn: datagram.ecn,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }
}

#[derive(Debug)]
struct AlwaysWritable;

impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
