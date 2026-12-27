use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    io,
    io::IoSliceMut,
    mem,
    net::{SocketAddr, SocketAddrV6},
    pin::Pin,
    str,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll, Waker},
};

#[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring")))]
use crate::runtime::default_runtime;
use crate::{
    runtime::{AsyncUdpSocket, Runtime},
    udp_transmit, Instant,
};
use bytes::Bytes;
use pin_project_lite::pin_project;
use proto::{
    self as proto, ClientConfig, ConnectError, ConnectionError, ConnectionHandle, DatagramEvent,
    EndpointEvent, ServerConfig,
};
use rustc_hash::FxHashMap;
#[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring"),))]
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::{futures::Notified, mpsc, Notify};
use tracing::{Instrument, Span};
use udp::{RecvMeta, BATCH_SIZE};

use crate::{
    connection::Connecting, incoming::Incoming, ConnectionEvent, EndpointConfig, VarInt,
    IO_LOOP_BOUND,
};

/// A QUIC endpoint.
///
/// An endpoint corresponds to a single UDP socket, may host many connections, and may act as both
/// client and server for different connections.
///
/// May be cloned to obtain another handle to the same endpoint.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub(crate) inner: EndpointRef,
    pub(crate) default_client_config: Option<ClientConfig>,
    runtime: Arc<dyn Runtime>,
}

impl Endpoint {
    /// Helper to construct an endpoint for use with outgoing connections only
    ///
    /// Note that `addr` is the *local* address to bind to, which should usually be a wildcard
    /// address like `0.0.0.0:0` or `[::]:0`, which allow communication with any reachable IPv4 or
    /// IPv6 address respectively from an OS-assigned port.
    ///
    /// If an IPv6 address is provided, attempts to make the socket dual-stack so as to allow
    /// communication with both IPv4 and IPv6 addresses. As such, calling `Endpoint::client` with
    /// the address `[::]:0` is a reasonable default to maximize the ability to connect to other
    /// address. For example:
    ///
    /// ```
    /// quinn::Endpoint::client((std::net::Ipv6Addr::UNSPECIFIED, 0).into());
    /// ```
    ///
    /// Some environments may not allow creation of dual-stack sockets, in which case an IPv6
    /// client will only be able to connect to IPv6 servers. An IPv4 client is never dual-stack.
    #[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring")))] // `EndpointConfig::default()` is only available with these
    pub fn client(addr: SocketAddr) -> io::Result<Self> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() {
            if let Err(e) = socket.set_only_v6(false) {
                tracing::debug!(%e, "unable to make socket dual-stack");
            }
        }
        socket.bind(&addr.into())?;
        let runtime =
            default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        Self::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            runtime.wrap_udp_socket(socket.into())?,
            runtime,
        )
    }

    /// Returns relevant stats from this Endpoint
    pub fn stats(&self) -> EndpointStats {
        self.inner.state.lock().unwrap().stats
    }

    /// Helper to construct an endpoint for use with both incoming and outgoing connections
    ///
    /// Platform defaults for dual-stack sockets vary. For example, any socket bound to a wildcard
    /// IPv6 address on Windows will not by default be able to communicate with IPv4
    /// addresses. Portable applications should bind an address that matches the family they wish to
    /// communicate within.
    #[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring")))] // `EndpointConfig::default()` is only available with these
    pub fn server(config: ServerConfig, addr: SocketAddr) -> io::Result<Self> {
        let socket = std::net::UdpSocket::bind(addr)?;
        let runtime =
            default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        Self::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(config),
            runtime.wrap_udp_socket(socket)?,
            runtime,
        )
    }

    /// Construct an endpoint with arbitrary configuration and socket
    #[cfg(not(wasm_browser))]
    pub fn new(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: std::net::UdpSocket,
        runtime: Arc<dyn Runtime>,
    ) -> io::Result<Self> {
        let socket = runtime.wrap_udp_socket(socket)?;
        Self::new_with_abstract_socket(config, server_config, socket, runtime)
    }

    /// Construct an endpoint with arbitrary configuration and pre-constructed abstract socket
    ///
    /// Useful when `socket` has additional state (e.g. sidechannels) attached for which shared
    /// ownership is needed.
    pub fn new_with_abstract_socket(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
    ) -> io::Result<Self> {
        let addr = socket.local_addr()?;
        let allow_mtud = !socket.may_fragment();
        let rc = EndpointRef::new(
            socket,
            proto::Endpoint::new(
                Arc::new(config),
                server_config.map(Arc::new),
                allow_mtud,
                None,
            ),
            addr.is_ipv6(),
            runtime.clone(),
        );
        let driver = EndpointDriver(rc.clone());
        runtime.spawn(Box::pin(
            async {
                if let Err(e) = driver.await {
                    tracing::error!("I/O error: {}", e);
                }
            }
            .instrument(Span::current()),
        ));
        Ok(Self {
            inner: rc,
            default_client_config: None,
            runtime,
        })
    }

    /// Get the next incoming connection attempt from a client
    ///
    /// Yields [`Incoming`]s, or `None` if the endpoint is [`close`](Self::close)d. [`Incoming`]
    /// can be `await`ed to obtain the final [`Connection`](crate::Connection), or used to e.g.
    /// filter connection attempts or force address validation, or converted into an intermediate
    /// `Connecting` future which can be used to e.g. send 0.5-RTT data.
    pub fn accept(&self) -> Accept<'_> {
        Accept {
            endpoint: self,
            notify: self.inner.shared.incoming.notified(),
        }
    }

    /// Set the client configuration used by `connect`
    pub fn set_default_client_config(&mut self, config: ClientConfig) {
        self.default_client_config = Some(config);
    }

    /// Connect to a remote endpoint
    ///
    /// `server_name` must be covered by the certificate presented by the server. This prevents a
    /// connection from being intercepted by an attacker with a valid certificate for some other
    /// server.
    ///
    /// May fail immediately due to configuration errors, or in the future if the connection could
    /// not be established.
    pub fn connect(&self, addr: SocketAddr, server_name: &str) -> Result<Connecting, ConnectError> {
        let config = match &self.default_client_config {
            Some(config) => config.clone(),
            None => return Err(ConnectError::NoDefaultClientConfig),
        };

        self.connect_with(config, addr, server_name)
    }

    /// Connect to a remote endpoint using a custom configuration.
    ///
    /// See [`connect()`] for details.
    ///
    /// [`connect()`]: Endpoint::connect
    pub fn connect_with(
        &self,
        config: ClientConfig,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<Connecting, ConnectError> {
        let mut endpoint = self.inner.state.lock().unwrap();
        if endpoint.driver_lost || endpoint.recv_state.connections.close.is_some() {
            return Err(ConnectError::EndpointStopping);
        }
        if addr.is_ipv6() && !endpoint.ipv6 {
            return Err(ConnectError::InvalidRemoteAddress(addr));
        }
        let addr = if endpoint.ipv6 {
            SocketAddr::V6(ensure_ipv6(addr))
        } else {
            addr
        };

        let (ch, conn) = endpoint
            .inner
            .connect(self.runtime.now(), config, addr, server_name)?;

        let socket = endpoint.socket.clone();
        endpoint.stats.outgoing_handshakes += 1;
        Ok(endpoint
            .recv_state
            .connections
            .insert(ch, conn, socket, self.runtime.clone()))
    }

    /// Switch to a new UDP socket
    ///
    /// See [`Endpoint::rebind_abstract()`] for details.
    #[cfg(not(wasm_browser))]
    pub fn rebind(&self, socket: std::net::UdpSocket) -> io::Result<()> {
        self.rebind_abstract(self.runtime.wrap_udp_socket(socket)?)
    }

    /// Switch to a new UDP socket
    ///
    /// Allows the endpoint's address to be updated live, affecting all active connections. Incoming
    /// connections and connections to servers unreachable from the new address will be lost.
    ///
    /// On error, the old UDP socket is retained.
    pub fn rebind_abstract(&self, socket: Arc<dyn AsyncUdpSocket>) -> io::Result<()> {
        let addr = socket.local_addr()?;
        let mut inner = self.inner.state.lock().unwrap();
        inner
            .prev_sockets
            .retain(|socket| Arc::strong_count(socket) > 1);
        let previous = mem::replace(&mut inner.socket, socket);
        inner.prev_sockets.push(previous);
        inner.ipv6 = addr.is_ipv6();

        // Update connection socket references
        for sender in inner.recv_state.connections.senders.values() {
            // Ignoring errors from dropped connections
            let _ = sender.send(ConnectionEvent::Rebind(inner.socket.clone()));
        }
        let driver = inner.driver.take();
        drop(inner);
        if let Some(driver) = driver {
            // Ensure the driver can register for wake-ups from the new socket
            driver.wake();
        }

        Ok(())
    }

    /// Replace the server configuration, affecting new incoming connections only
    ///
    /// Useful for e.g. refreshing TLS certificates without disrupting existing connections.
    pub fn set_server_config(&self, server_config: Option<ServerConfig>) {
        self.inner
            .state
            .lock()
            .unwrap()
            .inner
            .set_server_config(server_config.map(Arc::new))
    }

    /// Get the local `SocketAddr` the underlying socket is bound to
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.state.lock().unwrap().socket.local_addr()
    }

    /// Get the number of connections that are currently open
    pub fn open_connections(&self) -> usize {
        self.inner.state.lock().unwrap().inner.open_connections()
    }

    /// Whether this endpoint accepts incoming connections.
    pub fn has_server_config(&self) -> bool {
        self.inner.state.lock().unwrap().inner.has_server_config()
    }

    /// Close all of this endpoint's connections immediately and cease accepting new connections.
    ///
    /// See [`Connection::close()`] for details.
    ///
    /// [`Connection::close()`]: crate::Connection::close
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        let reason = Bytes::copy_from_slice(reason);
        let mut endpoint = self.inner.state.lock().unwrap();
        endpoint.recv_state.connections.close = Some((error_code, reason.clone()));
        for sender in endpoint.recv_state.connections.senders.values() {
            // Ignoring errors from dropped connections
            let _ = sender.send(ConnectionEvent::Close {
                error_code,
                reason: reason.clone(),
            });
        }
        self.inner.shared.incoming.notify_waiters();
    }

    /// Wait for all connections on the endpoint to be cleanly shut down
    ///
    /// Waiting for this condition before exiting ensures that a good-faith effort is made to notify
    /// peers of recent connection closes, whereas exiting immediately could force them to wait out
    /// the idle timeout period.
    ///
    /// Does not proactively close existing connections or cause incoming connections to be
    /// rejected. Consider calling [`close()`] if that is desired.
    ///
    /// [`close()`]: Endpoint::close
    pub async fn wait_idle(&self) {
        loop {
            {
                let endpoint = &mut *self.inner.state.lock().unwrap();
                if endpoint.recv_state.connections.is_empty() {
                    break;
                }
                // Construct future while lock is held to avoid race
                self.inner.shared.idle.notified()
            }
            .await;
        }
    }
}

/// Statistics on [Endpoint] activity
#[non_exhaustive]
#[derive(Debug, Default, Copy, Clone)]
pub struct EndpointStats {
    /// Cummulative number of Quic handshakes accepted by this [Endpoint]
    pub accepted_handshakes: u64,
    /// Cummulative number of Quic handshakees sent from this [Endpoint]
    pub outgoing_handshakes: u64,
    /// Cummulative number of Quic handshakes refused on this [Endpoint]
    pub refused_handshakes: u64,
    /// Cummulative number of Quic handshakes ignored on this [Endpoint]
    pub ignored_handshakes: u64,
}

/// A future that drives IO on an endpoint
///
/// This task functions as the switch point between the UDP socket object and the
/// `Endpoint` responsible for routing datagrams to their owning `Connection`.
/// In order to do so, it also facilitates the exchange of different types of events
/// flowing between the `Endpoint` and the tasks managing `Connection`s. As such,
/// running this task is necessary to keep the endpoint's connections running.
///
/// `EndpointDriver` futures terminate when all clones of the `Endpoint` have been dropped, or when
/// an I/O error occurs.
#[must_use = "endpoint drivers must be spawned for I/O to occur"]
#[derive(Debug)]
pub(crate) struct EndpointDriver(pub(crate) EndpointRef);

impl Future for EndpointDriver {
    type Output = Result<(), io::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        let mut endpoint = self.0.state.lock().unwrap();
        if endpoint.driver.is_none() {
            endpoint.driver = Some(cx.waker().clone());
        }

        let now = endpoint.runtime.now();
        let mut keep_going = false;
        keep_going |= endpoint.drive_recv(cx, now)?;
        keep_going |= endpoint.handle_events(cx, &self.0.shared);

        let notify_incoming = !endpoint.recv_state.incoming.is_empty();

        if self.0.shared.ref_count.load(Ordering::Relaxed) == 0
            && endpoint.recv_state.connections.is_empty()
        {
            drop(endpoint);
            if notify_incoming {
                self.0.shared.incoming.notify_waiters();
            }
            Poll::Ready(Ok(()))
        } else {
            drop(endpoint);
            if notify_incoming {
                self.0.shared.incoming.notify_waiters();
            }
            // If there is more work to do schedule the endpoint task again.
            // `wake_by_ref()` is called outside the lock to minimize
            // lock contention on a multithreaded runtime.
            if keep_going {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }
}

impl Drop for EndpointDriver {
    fn drop(&mut self) {
        let mut endpoint = self.0.state.lock().unwrap();
        endpoint.driver_lost = true;
        self.0.shared.incoming.notify_waiters();
        // Drop all outgoing channels, signaling the termination of the endpoint to the associated
        // connections.
        endpoint.recv_state.connections.senders.clear();
    }
}

#[derive(Debug)]
pub(crate) struct EndpointInner {
    pub(crate) state: Mutex<State>,
    pub(crate) shared: Shared,
}

impl EndpointInner {
    pub(crate) fn accept(
        &self,
        incoming: proto::Incoming,
        server_config: Option<Arc<ServerConfig>>,
    ) -> Result<Connecting, ConnectionError> {
        let mut state = self.state.lock().unwrap();
        let mut response_buffer = Vec::new();
        let now = state.runtime.now();
        match state
            .inner
            .accept(incoming, now, &mut response_buffer, server_config)
        {
            Ok((handle, conn)) => {
                state.stats.accepted_handshakes += 1;
                let socket = state.socket.clone();
                let runtime = state.runtime.clone();
                Ok(state
                    .recv_state
                    .connections
                    .insert(handle, conn, socket, runtime))
            }
            Err(error) => {
                if let Some(transmit) = error.response {
                    respond(transmit, &response_buffer, &*state.socket);
                }
                Err(error.cause)
            }
        }
    }

    pub(crate) fn refuse(&self, incoming: proto::Incoming) {
        let mut state = self.state.lock().unwrap();
        state.stats.refused_handshakes += 1;
        let mut response_buffer = Vec::new();
        let transmit = state.inner.refuse(incoming, &mut response_buffer);
        respond(transmit, &response_buffer, &*state.socket);
    }

    pub(crate) fn retry(&self, incoming: proto::Incoming) -> Result<(), proto::RetryError> {
        let mut state = self.state.lock().unwrap();
        let mut response_buffer = Vec::new();
        let transmit = state.inner.retry(incoming, &mut response_buffer)?;
        respond(transmit, &response_buffer, &*state.socket);
        Ok(())
    }

    pub(crate) fn ignore(&self, incoming: proto::Incoming) {
        let mut state = self.state.lock().unwrap();
        state.stats.ignored_handshakes += 1;
        state.inner.ignore(incoming);
    }
}

#[derive(Debug)]
pub(crate) struct State {
    socket: Arc<dyn AsyncUdpSocket>,
    /// Connections retain receive sockets until local validation succeeds or rollback completes.
    prev_sockets: Vec<Arc<dyn AsyncUdpSocket>>,
    inner: proto::Endpoint,
    recv_state: RecvState,
    driver: Option<Waker>,
    ipv6: bool,
    events: mpsc::UnboundedReceiver<(ConnectionHandle, EndpointEvent)>,
    driver_lost: bool,
    runtime: Arc<dyn Runtime>,
    stats: EndpointStats,
}

#[derive(Debug)]
pub(crate) struct Shared {
    incoming: Notify,
    idle: Notify,
    /// Number of live handles that can be used to initiate or handle I/O; excludes the driver
    ref_count: AtomicUsize,
}

impl State {
    fn drive_recv(&mut self, cx: &mut Context, now: Instant) -> Result<bool, io::Error> {
        let mut receive_work = 0;
        self.prev_sockets.retain(|socket| {
            self.recv_state
                .poll_socket(cx, &mut self.inner, &**socket, now, &mut receive_work)
                .is_ok()
        });
        let poll_res =
            self.recv_state
                .poll_socket(cx, &mut self.inner, &*self.socket, now, &mut receive_work);
        let poll_res = poll_res?;
        if poll_res.received_connection_packet {
            self.prev_sockets
                .retain(|socket| Arc::strong_count(socket) > 1);
        }
        Ok(poll_res.keep_going)
    }

    fn handle_events(&mut self, cx: &mut Context, shared: &Shared) -> bool {
        for _ in 0..IO_LOOP_BOUND {
            let (ch, event) = match self.events.poll_recv(cx) {
                Poll::Ready(Some(x)) => x,
                Poll::Ready(None) => unreachable!("EndpointInner owns one sender"),
                Poll::Pending => {
                    return false;
                }
            };

            if event.is_drained() {
                self.recv_state.connections.senders.remove(&ch);
                if self.recv_state.connections.is_empty() {
                    self.recv_state.recv_buf.reset();
                    shared.idle.notify_waiters();
                }
            }
            let Some(event) = self.inner.handle_event(ch, event) else {
                continue;
            };
            // Ignoring errors from dropped connections that haven't yet been cleaned up
            let _ = self
                .recv_state
                .connections
                .senders
                .get_mut(&ch)
                .unwrap()
                .send(ConnectionEvent::Proto(event));
        }

        true
    }
}

impl Drop for State {
    fn drop(&mut self) {
        for incoming in self.recv_state.incoming.drain(..) {
            self.inner.ignore(incoming);
        }
    }
}

fn respond(transmit: proto::Transmit, response_buffer: &[u8], socket: &dyn AsyncUdpSocket) {
    // Send if there's kernel buffer space; otherwise, drop it
    //
    // As an endpoint-generated packet, we know this is an
    // immediate, stateless response to an unconnected peer,
    // one of:
    //
    // - A version negotiation response due to an unknown version
    // - A `CLOSE` due to a malformed or unwanted connection attempt
    // - A stateless reset due to an unrecognized connection
    // - A `Retry` packet due to a connection attempt when
    //   `use_retry` is set
    //
    // In each case, a well-behaved peer can be trusted to retry a
    // few times, which is guaranteed to produce the same response
    // from us. Repeated failures might at worst cause a peer's new
    // connection attempt to time out, which is acceptable if we're
    // under such heavy load that there's never room for this code
    // to transmit. This is morally equivalent to the packet getting
    // lost due to congestion further along the link, which
    // similarly relies on peer retries for recovery.
    _ = socket.try_send(&udp_transmit(&transmit, &response_buffer[..transmit.size]));
}

#[inline]
fn proto_ecn(ecn: udp::EcnCodepoint) -> proto::EcnCodepoint {
    match ecn {
        udp::EcnCodepoint::Ect0 => proto::EcnCodepoint::Ect0,
        udp::EcnCodepoint::Ect1 => proto::EcnCodepoint::Ect1,
        udp::EcnCodepoint::Ce => proto::EcnCodepoint::Ce,
    }
}

#[derive(Debug)]
struct ConnectionSet {
    /// Senders for communicating with the endpoint's connections
    senders: FxHashMap<ConnectionHandle, mpsc::UnboundedSender<ConnectionEvent>>,
    /// Stored to give out clones to new ConnectionInners
    sender: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
    /// Set if the endpoint has been manually closed
    close: Option<(VarInt, Bytes)>,
}

impl ConnectionSet {
    fn insert(
        &mut self,
        handle: ConnectionHandle,
        conn: proto::Connection,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
    ) -> Connecting {
        let (send, recv) = mpsc::unbounded_channel();
        if let Some((error_code, ref reason)) = self.close {
            send.send(ConnectionEvent::Close {
                error_code,
                reason: reason.clone(),
            })
            .unwrap();
        }
        self.senders.insert(handle, send);
        Connecting::new(handle, conn, self.sender.clone(), recv, socket, runtime)
    }

    fn is_empty(&self) -> bool {
        self.senders.is_empty()
    }
}

fn ensure_ipv6(x: SocketAddr) -> SocketAddrV6 {
    match x {
        SocketAddr::V6(x) => x,
        SocketAddr::V4(x) => SocketAddrV6::new(x.ip().to_ipv6_mapped(), x.port(), 0, 0),
    }
}

pin_project! {
    /// Future produced by [`Endpoint::accept`]
    pub struct Accept<'a> {
        endpoint: &'a Endpoint,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for Accept<'_> {
    type Output = Option<Incoming>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let mut endpoint = this.endpoint.inner.state.lock().unwrap();
        if endpoint.driver_lost {
            return Poll::Ready(None);
        }
        if let Some(incoming) = endpoint.recv_state.incoming.pop_front() {
            // Release the mutex lock on endpoint so cloning it doesn't deadlock
            drop(endpoint);
            let incoming = Incoming::new(incoming, this.endpoint.inner.clone());
            return Poll::Ready(Some(incoming));
        }
        if endpoint.recv_state.connections.close.is_some() {
            return Poll::Ready(None);
        }
        loop {
            match this.notify.as_mut().poll(ctx) {
                // `state` lock ensures we didn't race with readiness
                Poll::Pending => return Poll::Pending,
                // Spurious wakeup, get a new future
                Poll::Ready(()) => this
                    .notify
                    .set(this.endpoint.inner.shared.incoming.notified()),
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct EndpointRef(Arc<EndpointInner>);

impl EndpointRef {
    pub(crate) fn new(
        socket: Arc<dyn AsyncUdpSocket>,
        inner: proto::Endpoint,
        ipv6: bool,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        let (sender, events) = mpsc::unbounded_channel();
        let recv_state = RecvState::new(sender, socket.max_receive_segments(), &inner);
        Self(Arc::new(EndpointInner {
            shared: Shared {
                incoming: Notify::new(),
                idle: Notify::new(),
                ref_count: AtomicUsize::new(0),
            },
            state: Mutex::new(State {
                socket,
                prev_sockets: Vec::new(),
                inner,
                ipv6,
                events,
                driver: None,
                driver_lost: false,
                recv_state,
                runtime,
                stats: EndpointStats::default(),
            }),
        }))
    }
}

impl Clone for EndpointRef {
    fn clone(&self) -> Self {
        self.0.shared.ref_count.fetch_add(1, Ordering::Relaxed);
        Self(self.0.clone())
    }
}

impl Drop for EndpointRef {
    fn drop(&mut self) {
        if self.shared.ref_count.fetch_sub(1, Ordering::Relaxed) > 1 {
            return;
        }

        let task = {
            let endpoint = &mut *self.0.state.lock().unwrap();
            // If the driver is about to be on its own, ensure it can shut down if the last
            // connection is gone.
            endpoint.driver.take()
        };
        if let Some(task) = task {
            task.wake();
        }
    }
}

impl std::ops::Deref for EndpointRef {
    type Target = EndpointInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Scratch memory follows receive demand independently of the advertised
/// datagram limit, connection flow-control windows and kernel socket buffers.
/// Every slot always fits the socket's full GRO segment count.
struct ReceiveBuffer {
    storage: Vec<proto::ReceiveSlot>,
    retired: VecDeque<proto::ReceiveSlot>,
    stride: usize,
    initial_slots: usize,
    low_usage_since: Option<Instant>,
}

/// Initial GRO slot count before dynamic growth; avoids immediate yield/grow churn
/// on multi-message bursts while keeping idle footprint small.
const INITIAL_GRO_SLOTS: usize = 4;

impl ReceiveBuffer {
    fn new(max_payload: usize, max_segments: usize) -> Self {
        let stride = max_payload
            .checked_mul(max_segments.max(1))
            .expect("UDP receive stride fits address space");
        assert!(stride > 0);
        // Ordinary datagrams already use a small batch. GRO multiplies each
        // slot, so begin with a modest GRO batch and grow under pressure.
        let initial_slots = if max_segments > 1 {
            INITIAL_GRO_SLOTS.min(BATCH_SIZE)
        } else {
            BATCH_SIZE
        };
        Self {
            storage: (0..initial_slots).map(|_| Self::slot(stride)).collect(),
            retired: VecDeque::new(),
            stride,
            initial_slots,
            low_usage_since: None,
        }
    }

    fn slot(stride: usize) -> proto::ReceiveSlot {
        // Keep several ordinary receives in the same allocation even on
        // GRO-capable sockets that rarely return a coalesced message.
        // A 1500 x 64 GRO slot stays below 128 KiB including rolling space.
        proto::ReceiveSlot::new(stride + stride.saturating_mul(8).min(32 * 1024))
    }

    // An ordinary packet can be followed immediately by a full GRO train.
    // Keep that entire writable suffix, amortizing its initialization over
    // three strides of ordinary traffic. Limit extra storage to eight hot
    // slots (active and retired combined), each at most 384 KiB.
    fn rolling_size(&self, len: usize, stride: usize) -> usize {
        if len > stride || len > 2048 || self.stride <= 32 * 1024 {
            return 0;
        }
        let target = self.stride.saturating_mul(4).min(384 * 1024);
        if target <= self.stride + 32 * 1024 {
            return 0;
        }
        let large = self
            .storage
            .iter()
            .chain(&self.retired)
            .filter(|slot| slot.allocation_size() >= target)
            .count();
        if large < 8 {
            target
        } else {
            0
        }
    }

    fn slots(&self) -> usize {
        self.storage.len()
    }

    fn segments(
        &mut self,
        index: usize,
        len: usize,
        stride: usize,
    ) -> impl Iterator<Item = proto::ReceiveSegment> + use<> {
        let slot = &mut self.storage[index];
        if slot.remaining() - len >= self.stride {
            return slot.segments(len, stride, false);
        }

        // Only probe a bounded number of retired allocations per message.
        // A slow application can pin at most one extra set of socket slots.
        let rolling = self.rolling_size(len, stride);
        let mut replacement = None;
        for _ in 0..self.retired.len().min(2) {
            let mut candidate = self.retired.pop_front().unwrap();
            if candidate.reclaim_for(rolling) {
                replacement = Some(candidate);
                break;
            }
            self.retired.push_back(candidate);
        }
        if replacement.is_none() && self.retired.len() < self.storage.len() {
            replacement = Some(if rolling == 0 {
                Self::slot(self.stride)
            } else {
                proto::ReceiveSlot::new(rolling)
            });
        }
        let Some(next) = replacement else {
            return self.storage[index].segments(len, stride, true);
        };
        let mut retired = mem::replace(&mut self.storage[index], next);
        let segments = retired.segments(len, stride, false);
        self.retired.push_back(retired);
        segments
    }

    fn grow(&mut self) {
        self.low_usage_since = None;
        let slots = self.slots().saturating_mul(2).min(BATCH_SIZE);
        self.storage.resize_with(slots, || Self::slot(self.stride));
    }

    fn reset(&mut self) {
        self.low_usage_since = None;
        self.storage.truncate(self.initial_slots);
        self.retired.clear();
    }

    fn observe_usage(&mut self, messages: usize, now: Instant) {
        let slots = self.slots();
        if slots <= self.initial_slots || messages > slots / 4 {
            self.low_usage_since = None;
            return;
        }
        let since = self.low_usage_since.get_or_insert(now);
        if now.saturating_duration_since(*since) >= std::time::Duration::from_secs(30) {
            self.storage.truncate((slots / 2).max(self.initial_slots));
            self.retired.clear();
            self.low_usage_since = Some(now);
        }
    }
}

/// State directly involved in handling incoming packets
struct RecvState {
    incoming: VecDeque<proto::Incoming>,
    connections: ConnectionSet,
    recv_buf: ReceiveBuffer,
    connection_events: FxHashMap<ConnectionHandle, crate::ConnectionEvents>,
}

impl RecvState {
    fn new(
        sender: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
        max_receive_segments: usize,
        endpoint: &proto::Endpoint,
    ) -> Self {
        let recv_buf = ReceiveBuffer::new(
            endpoint.config().get_max_udp_payload_size().min(64 * 1024) as usize,
            max_receive_segments,
        );
        Self {
            connections: ConnectionSet {
                senders: FxHashMap::default(),
                sender,
                close: None,
            },
            incoming: VecDeque::new(),
            recv_buf,
            connection_events: FxHashMap::default(),
        }
    }

    fn poll_socket(
        &mut self,
        cx: &mut Context,
        endpoint: &mut proto::Endpoint,
        socket: &dyn AsyncUdpSocket,
        now: Instant,
        receive_work: &mut usize,
    ) -> Result<PollProgress, io::Error> {
        if receive_cycle_complete(*receive_work) {
            return Ok(PollProgress {
                received_connection_packet: false,
                keep_going: true,
            });
        }
        let mut received_connection_packet = false;
        let mut peak_messages = 0;
        let mut metas = [RecvMeta::default(); BATCH_SIZE];
        let slots = self.recv_buf.slots();
        loop {
            let received = {
                let stride = self.recv_buf.stride;
                let mut slots_iter = self.recv_buf.storage.iter_mut();
                let mut iovs: [IoSliceMut; BATCH_SIZE] = std::array::from_fn(|_| {
                    IoSliceMut::new(
                        slots_iter
                            .next()
                            .map_or(&mut [][..], |slot| &mut slot.writable()[..stride]),
                    )
                });
                socket.poll_recv(cx, &mut iovs[..slots], &mut metas[..slots])
            };
            match received {
                Poll::Ready(Ok(msgs)) => {
                    peak_messages = peak_messages.max(msgs);
                    let logical_datagrams = metas
                        .iter()
                        .take(msgs)
                        .map(|meta| logical_datagram_count(meta.len, meta.stride))
                        .sum();
                    *receive_work = receive_work.saturating_add(logical_datagrams);
                    let connection_events = &mut self.connection_events;
                    let batch_hint = logical_datagrams.clamp(2, 64);
                    let mut response_buffer = Vec::new();
                    for (index, meta) in metas[..msgs].iter().enumerate() {
                        for buf in self.recv_buf.segments(index, meta.len, meta.stride) {
                            response_buffer.clear();
                            match endpoint.handle_mut(
                                now,
                                meta.addr,
                                meta.dst_ip,
                                meta.ecn.map(proto_ecn),
                                buf,
                                &mut response_buffer,
                            ) {
                                Some(DatagramEvent::NewConnection(incoming)) => {
                                    if self.connections.close.is_none() {
                                        self.incoming.push_back(incoming);
                                    } else {
                                        response_buffer.clear();
                                        let transmit =
                                            endpoint.refuse(incoming, &mut response_buffer);
                                        respond(transmit, &response_buffer, socket);
                                    }
                                }
                                Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                                    received_connection_packet = true;
                                    match connection_events.entry(handle) {
                                        std::collections::hash_map::Entry::Vacant(entry) => {
                                            entry.insert(crate::ConnectionEvents::One(event));
                                        }
                                        std::collections::hash_map::Entry::Occupied(mut entry) => {
                                            entry.get_mut().push_with_hint(event, batch_hint);
                                        }
                                    }
                                }
                                Some(DatagramEvent::Response(transmit)) => {
                                    respond(transmit, &response_buffer, socket);
                                }
                                None => {}
                            }
                        }
                    }
                    for (handle, events) in connection_events.drain() {
                        // Ignore events for a connection that closed during this receive call.
                        if let Some(sender) = self.connections.senders.get_mut(&handle) {
                            let socket_id =
                                socket as *const dyn AsyncUdpSocket as *const () as usize;
                            let _ = sender.send(ConnectionEvent::ProtoBatch { events, socket_id });
                        }
                    }
                    if msgs == slots && slots < BATCH_SIZE {
                        self.recv_buf.grow();
                        return Ok(PollProgress {
                            received_connection_packet,
                            keep_going: true,
                        });
                    }
                }
                Poll::Pending => {
                    self.recv_buf.observe_usage(peak_messages, now);
                    return Ok(PollProgress {
                        received_connection_packet,
                        keep_going: false,
                    });
                }
                // Ignore ECONNRESET as it's undefined in QUIC and may be injected by an
                // attacker
                Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionReset => {
                    continue;
                }
                Poll::Ready(Err(e)) => {
                    return Err(e);
                }
            }
            if receive_cycle_complete(*receive_work) {
                // A saturated cycle is not a quiet interval even if each syscall
                // returned few messages.
                self.recv_buf.low_usage_since = None;
                return Ok(PollProgress {
                    received_connection_packet,
                    keep_going: true,
                });
            }
        }
    }
}

fn logical_datagram_count(len: usize, stride: usize) -> usize {
    if len == 0 {
        0
    } else {
        len.div_ceil(if stride == 0 { len } else { stride })
    }
}

fn receive_cycle_complete(receive_work: usize) -> bool {
    receive_work >= IO_LOOP_BOUND
}

impl fmt::Debug for RecvState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("RecvState")
            .field("incoming", &self.incoming)
            .field("connections", &self.connections)
            // recv_buf too large
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct PollProgress {
    /// Whether a datagram was routed to an existing connection
    received_connection_packet: bool,
    /// Whether datagram handling was interrupted early by the work limiter for fairness
    keep_going: bool,
}

#[cfg(test)]
mod tests {
    use super::{logical_datagram_count, receive_cycle_complete, ReceiveBuffer};
    use crate::IO_LOOP_BOUND;
    use udp::BATCH_SIZE;

    #[test]
    fn single_messages_advance_without_replacing_the_gro_slot() {
        let mut buffer = ReceiveBuffer::new(1500, 64);
        let start = buffer.storage[0].writable().as_ptr() as usize;
        let mut held = Vec::new();
        for i in 1..=20 {
            held.push(buffer.segments(0, 1342, 1342).next().unwrap());
            assert_eq!(
                buffer.storage[0].writable().as_ptr() as usize,
                start + i * 1342
            );
            assert!(buffer.storage[0].remaining() >= buffer.stride);
        }
        assert!(buffer.retired.is_empty());
    }

    #[test]
    fn ordinary_traffic_amortizes_initialization_and_still_accepts_full_gro() {
        let mut buffer = ReceiveBuffer::new(1500, 64);
        let mut initialized = 0;
        for _ in 0..4096 {
            let before = buffer.storage[0].writable().as_ptr();
            drop(buffer.segments(0, 1342, 1342));
            let slot = &mut buffer.storage[0];
            if slot.writable().as_ptr() != before.wrapping_add(1342) {
                initialized += slot.remaining();
            }
            assert!(slot.remaining() >= buffer.stride);
        }
        assert!(initialized < 4096 * 1342 * 14 / 10);
        assert_eq!(buffer.segments(0, 96_000, 1500).count(), 64);
    }

    #[test]
    fn rolling_growth_is_bounded_even_under_batch_pressure() {
        let mut buffer = ReceiveBuffer::new(1500, 64);
        for _ in 0..4 {
            buffer.grow();
        }
        for _ in 0..500 {
            for i in 0..buffer.slots() {
                drop(buffer.segments(i, 1342, 1342));
            }
        }
        assert!(
            buffer
                .storage
                .iter()
                .chain(&buffer.retired)
                .filter(|slot| slot.allocation_size() > 128_768)
                .count()
                <= 8
        );
    }

    #[test]
    fn gro_slots_recycle_after_backpressure_and_preserve_short_tail() {
        let mut buffer = ReceiveBuffer::new(1500, 64);
        let slots = buffer.slots();
        let mut held = Vec::new();
        for i in 0..slots * 2 {
            let index = i % slots;
            let packets: Vec<_> = buffer.segments(index, 60_001, 1200).collect();
            assert_eq!(packets.len(), 51);
            held.push(packets);
            assert!(buffer.storage[index].remaining() >= buffer.stride);
            assert!(buffer.retired.len() <= slots);
        }
        assert_eq!(buffer.retired.len(), slots);
        drop(held);
        let previous = buffer.storage[0].writable().as_ptr();
        drop(buffer.segments(0, 60_001, 1200));
        assert_ne!(buffer.storage[0].writable().as_ptr(), previous);
        assert_eq!(buffer.retired.len(), slots);
    }

    #[test]
    fn gro_work_count_uses_logical_datagrams() {
        assert_eq!(logical_datagram_count(64 * 1350, 1350), 64);
        assert_eq!(logical_datagram_count(63 * 1350 + 700, 1350), 64);
        assert_eq!(logical_datagram_count(1350, 1350), 1);
        assert_eq!(logical_datagram_count(1350, 0), 1);
    }

    #[test]
    fn receive_cycle_uses_the_existing_io_bound() {
        assert!(!receive_cycle_complete(IO_LOOP_BOUND - 1));
        assert!(receive_cycle_complete(IO_LOOP_BOUND));
    }
    #[test]
    fn gro_scratch_starts_small_and_grows_to_the_existing_batch_ceiling() {
        let mut buffer = ReceiveBuffer::new(1500, 64);
        let initial_slots = super::INITIAL_GRO_SLOTS.min(BATCH_SIZE);
        assert_eq!(buffer.slots(), initial_slots);
        for slot in &mut buffer.storage {
            assert!(slot.remaining() >= 1500 * 64);
            slot.writable().fill(0xa5);
        }
        for _ in 0..16 {
            let previous = buffer.slots();
            buffer.grow();
            assert!(buffer.slots() <= BATCH_SIZE);
            for slot in &mut buffer.storage[..initial_slots] {
                assert!(slot.writable().iter().all(|&b| b == 0xa5));
            }
            for slot in &mut buffer.storage[previous..] {
                assert!(slot.writable().iter().all(|&b| b == 0));
            }
        }
        assert_eq!(buffer.slots(), BATCH_SIZE);
        buffer.reset();
        assert_eq!(buffer.slots(), initial_slots);
        assert!(buffer.retired.is_empty());
        buffer.grow();
        for slot in &mut buffer.storage[initial_slots..] {
            assert!(slot.writable().iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn ordinary_udp_scratch_preserves_the_full_batch_without_growth() {
        let mut buffer = ReceiveBuffer::new(1500, 1);
        assert_eq!(buffer.slots(), BATCH_SIZE);
        let allocation = buffer.storage.as_ptr();
        buffer.grow();
        buffer.reset();
        assert_eq!(buffer.storage.as_ptr(), allocation);
        assert!(buffer.storage.iter().all(|s| s.remaining() >= 1500));
    }

    #[test]
    fn scratch_shrinks_only_after_sustained_low_usage_and_regrows() {
        let mut buffer = ReceiveBuffer::new(1500, 64);
        for _ in 0..4 {
            buffer.grow();
        }
        let slots = buffer.slots();
        if slots <= buffer.initial_slots {
            return;
        }
        let now = crate::Instant::now();
        let quiet = std::time::Duration::from_secs(30);
        buffer.observe_usage(1, now);
        buffer.observe_usage(1, now + quiet / 2);
        assert_eq!(buffer.slots(), slots);
        buffer.observe_usage(slots, now + quiet);
        buffer.observe_usage(1, now + quiet * 2);
        assert_eq!(buffer.slots(), slots);
        buffer.observe_usage(1, now + quiet * 3);
        assert_eq!(buffer.slots(), (slots / 2).max(buffer.initial_slots));
        buffer.grow();
        assert_eq!(buffer.slots(), slots);
        for slot in &mut buffer.storage[(slots / 2).max(buffer.initial_slots)..] {
            assert!(slot.writable().iter().all(|&b| b == 0));
        }
    }
}
