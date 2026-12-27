use std::{
    any::Any,
    collections::VecDeque,
    fmt,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{ready, Context, Poll, Waker},
};

use bytes::{Bytes, BytesMut};
use pin_project_lite::pin_project;
use rustc_hash::FxHashMap;
use thiserror::Error;
use tokio::sync::{
    futures::{Notified, OwnedNotified},
    mpsc, oneshot, Notify,
};
use tracing::{debug_span, Instrument, Span};

use crate::{
    mutex::Mutex,
    recv_stream::RecvStream,
    runtime::{AsyncTimer, AsyncUdpSocket, Runtime, UdpPoller},
    send_stream::SendStream,
    udp_transmit, ConnectionEvent, Duration, Instant, VarInt,
};
use proto::{
    congestion::Controller, ConnectionError, ConnectionHandle, ConnectionStats, Dir, EndpointEvent,
    Side, StreamEvent, StreamId,
};

/// In-progress connection attempt future
#[derive(Debug)]
pub struct Connecting {
    conn: Option<ConnectionRef>,
    connected: oneshot::Receiver<bool>,
    handshake_data_ready: Option<oneshot::Receiver<()>>,
}

impl Connecting {
    pub(crate) fn new(
        handle: ConnectionHandle,
        conn: proto::Connection,
        endpoint_events: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
        conn_events: mpsc::UnboundedReceiver<ConnectionEvent>,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        let (on_handshake_data_send, on_handshake_data_recv) = oneshot::channel();
        let (on_connected_send, on_connected_recv) = oneshot::channel();
        let conn = ConnectionRef::new(
            handle,
            conn,
            endpoint_events,
            conn_events,
            on_handshake_data_send,
            on_connected_send,
            socket,
            runtime.clone(),
        );

        let driver = ConnectionDriver {
            conn: conn.clone(),
            tx_buf: Vec::new(),
            pending_transmit: None,
            #[cfg(target_os = "linux")]
            next: ReadyTransmit::default(),
        };
        runtime.spawn(Box::pin(
            async {
                if let Err(e) = driver.await {
                    tracing::error!("I/O error: {e}");
                }
            }
            .instrument(Span::current()),
        ));

        Self {
            conn: Some(conn),
            connected: on_connected_recv,
            handshake_data_ready: Some(on_handshake_data_recv),
        }
    }

    /// Convert into a 0-RTT or 0.5-RTT connection at the cost of weakened security
    ///
    /// Returns `Ok` immediately if the local endpoint is able to attempt sending 0/0.5-RTT data.
    /// If so, the returned [`Connection`] can be used to send application data without waiting for
    /// the rest of the handshake to complete, at the cost of weakened cryptographic security
    /// guarantees. The returned [`ZeroRttAccepted`] future resolves when the handshake does
    /// complete, at which point subsequently opened streams and written data will have full
    /// cryptographic protection.
    ///
    /// ## Outgoing
    ///
    /// For outgoing connections, the initial attempt to convert to a [`Connection`] which sends
    /// 0-RTT data will proceed if the [`crypto::ClientConfig`][crate::crypto::ClientConfig]
    /// attempts to resume a previous TLS session. However, **the remote endpoint may not actually
    /// _accept_ the 0-RTT data**--yet still accept the connection attempt in general. This
    /// possibility is conveyed through the [`ZeroRttAccepted`] future--when the handshake
    /// completes, it resolves to true if the 0-RTT data was accepted and false if it was rejected.
    /// If it was rejected, the existence of streams opened and other application data sent prior
    /// to the handshake completing will not be conveyed to the remote application, and local
    /// operations on them will return `ZeroRttRejected` errors.
    ///
    /// A server may reject 0-RTT data at its discretion, but accepting 0-RTT data requires the
    /// relevant resumption state to be stored in the server, which servers may limit or lose for
    /// various reasons including not persisting resumption state across server restarts.
    ///
    /// If manually providing a [`crypto::ClientConfig`][crate::crypto::ClientConfig], check your
    /// implementation's docs for 0-RTT pitfalls.
    ///
    /// ## Incoming
    ///
    /// For incoming connections, conversion to 0.5-RTT will always fully succeed. `into_0rtt` will
    /// always return `Ok` and the [`ZeroRttAccepted`] will always resolve to true.
    ///
    /// If manually providing a [`crypto::ServerConfig`][crate::crypto::ServerConfig], check your
    /// implementation's docs for 0-RTT pitfalls.
    ///
    /// ## Security
    ///
    /// On outgoing connections, this enables transmission of 0-RTT data, which is vulnerable to
    /// replay attacks, and should therefore never invoke non-idempotent operations.
    ///
    /// On incoming connections, this enables transmission of 0.5-RTT data, which may be sent
    /// before TLS client authentication has occurred, and should therefore not be used to send
    /// data for which client authentication is being used.
    pub fn into_0rtt(mut self) -> Result<(Connection, ZeroRttAccepted), Self> {
        // This lock borrows `self` and would normally be dropped at the end of this scope, so we'll
        // have to release it explicitly before returning `self` by value.
        let conn = (self.conn.as_mut().unwrap()).state.lock("into_0rtt");

        let is_ok = conn.inner.has_0rtt() || conn.inner.side().is_server();
        drop(conn);

        if is_ok {
            let conn = self.conn.take().unwrap();
            Ok((Connection(conn), ZeroRttAccepted(self.connected)))
        } else {
            Err(self)
        }
    }

    /// Parameters negotiated during the handshake
    ///
    /// The dynamic type returned is determined by the configured
    /// [`Session`](proto::crypto::Session). For the default `rustls` session, the return value can
    /// be [`downcast`](Box::downcast) to a
    /// [`crypto::rustls::HandshakeData`](crate::crypto::rustls::HandshakeData).
    pub async fn handshake_data(&mut self) -> Result<Box<dyn Any>, ConnectionError> {
        // Taking &mut self allows us to use a single oneshot channel rather than dealing with
        // potentially many tasks waiting on the same event. It's a bit of a hack, but keeps things
        // simple.
        if let Some(x) = self.handshake_data_ready.take() {
            let _ = x.await;
        }
        let conn = self.conn.as_ref().unwrap();
        let inner = conn.state.lock("handshake");
        inner
            .inner
            .crypto_session()
            .handshake_data()
            .ok_or_else(|| {
                inner
                    .error
                    .clone()
                    .expect("spurious handshake data ready notification")
            })
    }

    /// The local IP address which was used when the peer established
    /// the connection
    ///
    /// This can be different from the address the endpoint is bound to, in case
    /// the endpoint is bound to a wildcard address like `0.0.0.0` or `::`.
    ///
    /// This will return `None` for clients, or when the platform does not expose this
    /// information. See [`quinn_udp::RecvMeta::dst_ip`](udp::RecvMeta::dst_ip) for a list of
    /// supported platforms when using [`quinn_udp`](udp) for I/O, which is the default.
    ///
    /// Will panic if called after `poll` has returned `Ready`.
    pub fn local_ip(&self) -> Option<IpAddr> {
        let conn = self.conn.as_ref().unwrap();
        let inner = conn.state.lock("local_ip");

        inner.inner.local_ip()
    }

    /// The peer's UDP address
    ///
    /// Will panic if called after `poll` has returned `Ready`.
    pub fn remote_address(&self) -> SocketAddr {
        let conn_ref: &ConnectionRef = self.conn.as_ref().expect("used after yielding Ready");
        conn_ref.state.lock("remote_address").inner.remote_address()
    }
}

impl Future for Connecting {
    type Output = Result<Connection, ConnectionError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        Pin::new(&mut self.connected).poll(cx).map(|_| {
            let conn = self.conn.take().unwrap();
            let inner = conn.state.lock("connecting");
            if inner.connected {
                drop(inner);
                Ok(Connection(conn))
            } else {
                Err(inner
                    .error
                    .clone()
                    .expect("connected signaled without connection success or error"))
            }
        })
    }
}

/// Future that completes when a connection is fully established
///
/// For clients, the resulting value indicates if 0-RTT was accepted. For servers, the resulting
/// value is meaningless.
pub struct ZeroRttAccepted(oneshot::Receiver<bool>);

impl Future for ZeroRttAccepted {
    type Output = bool;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx).map(|x| x.unwrap_or(false))
    }
}

/// A future that drives protocol logic for a connection
///
/// This future handles the protocol logic for a single connection, routing events from the
/// `Connection` API object to the `Endpoint` task and the related stream-related interfaces.
/// It also keeps track of outstanding timeouts for the `Connection`.
///
/// If the connection encounters an error condition, this future will yield an error. It will
/// terminate (yielding `Ok(())`) if the connection was closed without error. Unlike other
/// connection-related futures, this waits for the draining period to complete to ensure that
/// packets still in flight from the peer are handled gracefully.
#[must_use = "connection drivers must be spawned for their connections to function"]
#[derive(Debug)]
struct ConnectionDriver {
    conn: ConnectionRef,
    /// Reusable payload buffer for lock-free UDP transmits outside `State`'s mutex.
    tx_buf: Vec<u8>,
    /// Overflow slot if a concurrent `drive_transmit_now` already populated
    /// `State::buffered_transmit` while `ConnectionDriver` was sending lock-free.
    pending_transmit: Option<proto::Transmit>,
    #[cfg(target_os = "linux")]
    next: ReadyTransmit,
}

/// One additional transmit for short Linux GSO trains. Never wait to fill it.
#[cfg(target_os = "linux")]
#[derive(Default, Debug)]
struct ReadyTransmit {
    bytes: Vec<u8>,
    transmit: Option<proto::Transmit>,
}

#[cfg(target_os = "linux")]
impl ReadyTransmit {
    fn send(
        &mut self,
        socket: &dyn AsyncUdpSocket,
        first: &mut proto::Transmit,
        bytes: &mut Vec<u8>,
    ) -> io::Result<SendStatus> {
        if let Some(second) = &self.transmit {
            // A pending pair may have moved to a different socket after a rebind.
            if socket.max_transmit_segments() > 1 && socket.max_batch_segments() > 1 {
                let a = udp_transmit(first, &bytes[..first.size]);
                let b = udp_transmit(second, &self.bytes[..second.size]);
                match socket.try_send_pair(&a, &b) {
                    Ok(2) => {
                        self.transmit = None;
                        return Ok(SendStatus::Complete);
                    }
                    Ok(1) => return Ok(SendStatus::Complete),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return Ok(SendStatus::WouldBlock)
                    }
                    Err(e) if e.kind() != io::ErrorKind::Interrupted => return Err(e),
                    _ => {} // Unsupported or interrupted before either transmit.
                }
            }
        }
        send_transmit_lock_free(socket, first, bytes)
    }
}

impl Future for ConnectionDriver {
    type Output = Result<(), io::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut wakeups = AppWakeups::default();
        let mut conn = this.conn.state.lock("poll");
        conn.driver = None;

        let span = debug_span!("drive", id = conn.handle.0);
        let _guard = span.enter();

        let mut keep_going = match conn.process_conn_events(&this.conn.shared, cx, &mut wakeups) {
            Ok(keep_going) => keep_going,
            Err(e) => {
                conn.terminate(e, &this.conn.shared, &mut wakeups);
                conn.sync_max_datagram_size(&this.conn.shared);
                drop(conn);
                wakeups.wake(&this.conn.shared);
                return Poll::Ready(Ok(()));
            }
        };
        // Process already-expired timers before transmitting so loss retransmissions,
        // PTO probes, max-ACK delays, and pacing expiries are sent in this poll and
        // cannot starve when `keep_going` stays true under sustained load.
        conn.handle_expired_timeout();
        conn.forward_endpoint_events();
        let _ = conn.forward_app_events(&this.conn.shared, &mut wakeups);
        conn.sync_max_datagram_size(&this.conn.shared);

        // Lock-free transmit loop: prepare one full GSO/`sendmsg_x` `Transmit` under
        // `state.lock()`, drop the mutex before `socket.try_send_partial()`, then
        // re-acquire `state.lock()` for the next burst or cleanup.
        let mut transmits = 0usize;
        loop {
            if conn.write_blocked {
                match conn.io_poller.as_mut().poll_writable(cx) {
                    Poll::Pending => break,
                    Poll::Ready(Ok(())) => conn.write_blocked = false,
                    Poll::Ready(Err(e)) => {
                        conn.sync_max_datagram_size(&this.conn.shared);
                        drop(conn);
                        wakeups.wake(&this.conn.shared);
                        return Poll::Ready(Err(e));
                    }
                }
            }

            let max_datagrams = transmit_segment_capacity(
                conn.socket
                    .max_transmit_segments()
                    .max(conn.socket.max_batch_segments()),
            );

            let mut t = if let Some(t) = this.pending_transmit.take() {
                t
            } else if let Some(t) = conn.buffered_transmit.take() {
                std::mem::swap(&mut this.tx_buf, &mut conn.send_buffer);
                t
            } else {
                this.tx_buf.clear();
                this.tx_buf.reserve(conn.inner.current_mtu() as usize);
                let now = conn.runtime.now();
                match conn
                    .inner
                    .poll_transmit(now, max_datagrams, &mut this.tx_buf)
                {
                    Some(t) => {
                        let count = t.segment_size.map_or(1, |s| t.size.div_ceil(s));
                        transmits += count;
                        #[cfg(target_os = "linux")]
                        if count < max_datagrams / 2
                            && transmits < MAX_TRANSMIT_DATAGRAMS
                            && conn.socket.max_transmit_segments() > 1
                            && conn.socket.max_batch_segments() > 1
                        {
                            // Only ask for work eligible at the *same* pacing instant.
                            // Bound the two trains together by the original burst cap.
                            let limit =
                                (max_datagrams - count).min(MAX_TRANSMIT_DATAGRAMS - transmits);
                            this.next.bytes.clear();
                            if let Some(next) =
                                conn.inner.poll_transmit(now, limit, &mut this.next.bytes)
                            {
                                transmits += next.segment_size.map_or(1, |s| next.size.div_ceil(s));
                                this.next.transmit = Some(next);
                            }
                        }
                        t
                    }
                    None => break,
                }
            };

            let socket = conn.socket.clone();
            conn.sync_max_datagram_size(&this.conn.shared);
            conn.forward_endpoint_events();
            keep_going |= conn.forward_app_events(&this.conn.shared, &mut wakeups);

            // Release `State` mutex before kernel UDP I/O so application threads never
            // stall behind `sendmsg_x` / `UDP_SEGMENT`, and fire data-plane wakeups so
            // app tasks can make progress concurrently with the syscall.
            drop(conn);
            wakeups.wake_data(&this.conn.shared);

            #[cfg(target_os = "linux")]
            let send_result = this.next.send(&*socket, &mut t, &mut this.tx_buf);
            #[cfg(not(target_os = "linux"))]
            let send_result = send_transmit_lock_free(&*socket, &mut t, &mut this.tx_buf);

            conn = this.conn.state.lock("poll");

            match send_result {
                Ok(SendStatus::Complete) => {
                    // A short sendmmsg consumed only the first train. Promote
                    // the sealed second train ahead of any newer work.
                    #[cfg(target_os = "linux")]
                    if let Some(next) = this.next.transmit.take() {
                        std::mem::swap(&mut this.tx_buf, &mut this.next.bytes);
                        this.pending_transmit = Some(next);
                    }
                }
                Ok(SendStatus::WouldBlock) => {
                    #[cfg(target_os = "linux")]
                    let paired = this.next.transmit.is_some();
                    #[cfg(not(target_os = "linux"))]
                    let paired = false;
                    if !paired && conn.buffered_transmit.is_none() {
                        std::mem::swap(&mut this.tx_buf, &mut conn.send_buffer);
                        conn.buffered_transmit = Some(t);
                    } else {
                        this.pending_transmit = Some(t);
                    }
                    conn.write_blocked = true;
                    match conn.io_poller.as_mut().poll_writable(cx) {
                        Poll::Pending => break,
                        Poll::Ready(Ok(())) => {
                            conn.write_blocked = false;
                            keep_going = true;
                            break;
                        }
                        Poll::Ready(Err(e)) => {
                            conn.sync_max_datagram_size(&this.conn.shared);
                            drop(conn);
                            wakeups.wake(&this.conn.shared);
                            return Poll::Ready(Err(e));
                        }
                    }
                }
                Err(e) => {
                    conn.sync_max_datagram_size(&this.conn.shared);
                    drop(conn);
                    wakeups.wake(&this.conn.shared);
                    return Poll::Ready(Err(e));
                }
            }

            if transmits >= MAX_TRANSMIT_DATAGRAMS {
                // TODO: What isn't ideal here yet is that if we don't poll all
                // datagrams that could be sent we don't go into the `app_limited`
                // state and CWND continues to grow until we get here the next time.
                // See https://github.com/quinn-rs/quinn/issues/1126
                keep_going = true;
                break;
            }
        }

        // Only arm/poll the async runtime timer when we are actually going to park.
        // When `keep_going` is already true we will self-wake immediately, so touching
        // the kernel/runtime timer here would only waste syscalls and timer-wheel work.
        if !keep_going {
            keep_going |= conn.drive_timer(cx);
        }
        conn.forward_endpoint_events();
        keep_going |= conn.forward_app_events(&this.conn.shared, &mut wakeups);
        conn.sync_max_datagram_size(&this.conn.shared);

        if !conn.inner.is_drained() {
            if !keep_going {
                conn.driver = Some(cx.waker().clone());
            }
            drop(conn);
            wakeups.wake(&this.conn.shared);
            if keep_going {
                // If the connection hasn't processed all tasks, schedule it again
                // outside the lock to minimize contention on a multithreaded runtime.
                cx.waker().wake_by_ref();
            }
            return Poll::Pending;
        }
        if conn.error.is_none() {
            unreachable!("drained connections always have an error");
        }
        drop(conn);
        wakeups.wake(&this.conn.shared);
        Poll::Ready(Ok(()))
    }
}

/// A QUIC connection.
///
/// If all references to a connection (including every clone of the `Connection` handle, streams of
/// incoming streams, and the various stream types) have been dropped, then the connection will be
/// automatically closed with an `error_code` of 0 and an empty `reason`. You can also close the
/// connection explicitly by calling [`Connection::close()`].
///
/// Closing the connection immediately abandons efforts to deliver data to the peer.  Upon
/// receiving CONNECTION_CLOSE the peer *may* drop any stream data not yet delivered to the
/// application. [`Connection::close()`] describes in more detail how to gracefully close a
/// connection without losing application data.
///
/// May be cloned to obtain another handle to the same connection.
///
/// [`Connection::close()`]: Connection::close
#[derive(Debug, Clone)]
pub struct Connection(ConnectionRef);

impl Connection {
    /// Initiate a new outgoing unidirectional stream.
    ///
    /// Streams are cheap and instantaneous to open unless blocked by flow control. As a
    /// consequence, the peer won't be notified that a stream has been opened until the stream is
    /// actually used.
    pub fn open_uni(&self) -> OpenUni<'_> {
        OpenUni {
            conn: &self.0,
            notify: self.0.shared.stream_budget_available[Dir::Uni as usize].notified(),
        }
    }

    /// Initiate a new outgoing bidirectional stream.
    ///
    /// Streams are cheap and instantaneous to open unless blocked by flow control. As a
    /// consequence, the peer won't be notified that a stream has been opened until the stream is
    /// actually used. Calling [`open_bi()`] then waiting on the [`RecvStream`] without writing
    /// anything to [`SendStream`] will never succeed.
    ///
    /// [`open_bi()`]: crate::Connection::open_bi
    /// [`SendStream`]: crate::SendStream
    /// [`RecvStream`]: crate::RecvStream
    pub fn open_bi(&self) -> OpenBi<'_> {
        OpenBi {
            conn: &self.0,
            notify: self.0.shared.stream_budget_available[Dir::Bi as usize].notified(),
        }
    }

    /// Accept the next incoming uni-directional stream
    pub fn accept_uni(&self) -> AcceptUni<'_> {
        AcceptUni {
            conn: &self.0,
            notify: self.0.shared.stream_incoming[Dir::Uni as usize].notified(),
        }
    }

    /// Accept the next incoming bidirectional stream
    ///
    /// **Important Note**: The `Connection` that calls [`open_bi()`] must write to its [`SendStream`]
    /// before the other `Connection` is able to `accept_bi()`. Calling [`open_bi()`] then
    /// waiting on the [`RecvStream`] without writing anything to [`SendStream`] will never succeed.
    ///
    /// [`accept_bi()`]: crate::Connection::accept_bi
    /// [`open_bi()`]: crate::Connection::open_bi
    /// [`SendStream`]: crate::SendStream
    /// [`RecvStream`]: crate::RecvStream
    pub fn accept_bi(&self) -> AcceptBi<'_> {
        AcceptBi {
            conn: &self.0,
            notify: self.0.shared.stream_incoming[Dir::Bi as usize].notified(),
        }
    }

    /// Receive an application datagram
    pub fn read_datagram(&self) -> ReadDatagram<'_> {
        ReadDatagram {
            conn: &self.0,
            notify: self.0.shared.datagram_received.notified(),
        }
    }

    /// Receive a bounded batch of application datagrams.
    ///
    /// This method reuses `datagrams` and waits until one datagram is ready.
    /// It moves at most `max_datagrams` entries under one connection lock.
    pub fn read_datagrams(&self, datagrams: Vec<Bytes>, max_datagrams: usize) -> ReadDatagrams {
        self.read_batch(datagrams, max_datagrams, |d| d.recv())
    }

    /// Receive a bounded batch of mutable payloads, preserving socket views.
    pub fn read_datagrams_mut(
        &self,
        datagrams: Vec<BytesMut>,
        max_datagrams: usize,
    ) -> ReadDatagrams<BytesMut> {
        self.read_batch(datagrams, max_datagrams, |d| d.recv_mut())
    }

    fn read_batch<T>(
        &self,
        mut datagrams: Vec<T>,
        max_datagrams: usize,
        read: fn(&mut proto::Datagrams<'_>) -> Option<T>,
    ) -> ReadDatagrams<T> {
        datagrams.clear();
        ReadDatagrams {
            read,
            conn: self.0.clone(),
            datagrams: Some(datagrams),
            max_datagrams: max_datagrams.max(1),
            notify: self.0.shared.datagram_received.clone().notified_owned(),
        }
    }

    /// Wait for the connection to be closed for any reason
    ///
    /// Despite the return type's name, closed connections are often not an error condition at the
    /// application layer. Cases that might be routine include [`ConnectionError::LocallyClosed`]
    /// and [`ConnectionError::ApplicationClosed`].
    pub async fn closed(&self) -> ConnectionError {
        {
            let conn = self.0.state.lock("closed");
            if let Some(error) = conn.error.as_ref() {
                return error.clone();
            }
            // Construct the future while the lock is held to ensure we can't miss a wakeup if
            // the `Notify` is signaled immediately after we release the lock. `await` it after
            // the lock guard is out of scope.
            self.0.shared.closed.notified()
        }
        .await;
        self.0
            .state
            .lock("closed")
            .error
            .as_ref()
            .expect("closed without an error")
            .clone()
    }

    /// If the connection is closed, the reason why.
    ///
    /// Returns `None` if the connection is still open.
    pub fn close_reason(&self) -> Option<ConnectionError> {
        self.0.state.lock("close_reason").error.clone()
    }

    /// Close the connection immediately.
    ///
    /// Pending operations will fail immediately with [`ConnectionError::LocallyClosed`]. No
    /// more data is sent to the peer and the peer may drop buffered data upon receiving
    /// the CONNECTION_CLOSE frame.
    ///
    /// `error_code` and `reason` are not interpreted, and are provided directly to the peer.
    ///
    /// `reason` will be truncated to fit in a single packet with overhead; to improve odds that it
    /// is preserved in full, it should be kept under 1KiB.
    ///
    /// # Gracefully closing a connection
    ///
    /// Only the peer last receiving application data can be certain that all data is
    /// delivered. The only reliable action it can then take is to close the connection,
    /// potentially with a custom error code. The delivery of the final CONNECTION_CLOSE
    /// frame is very likely if both endpoints stay online long enough, and
    /// [`Endpoint::wait_idle()`] can be used to provide sufficient time. Otherwise, the
    /// remote peer will time out the connection, provided that the idle timeout is not
    /// disabled.
    ///
    /// The sending side can not guarantee all stream data is delivered to the remote
    /// application. It only knows the data is delivered to the QUIC stack of the remote
    /// endpoint. Once the local side sends a CONNECTION_CLOSE frame in response to calling
    /// [`close()`] the remote endpoint may drop any data it received but is as yet
    /// undelivered to the application, including data that was acknowledged as received to
    /// the local endpoint.
    ///
    /// [`ConnectionError::LocallyClosed`]: crate::ConnectionError::LocallyClosed
    /// [`Endpoint::wait_idle()`]: crate::Endpoint::wait_idle
    /// [`close()`]: Connection::close
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        let mut wakeups = AppWakeups::default();
        let driver = {
            let conn = &mut *self.0.state.lock("close");
            conn.close(
                error_code,
                Bytes::copy_from_slice(reason),
                &self.0.shared,
                &mut wakeups,
            )
        };
        wakeups.wake(&self.0.shared);
        if let Some(waker) = driver {
            waker.wake();
        }
    }

    /// Transmit `data` as an unreliable, unordered application datagram
    ///
    /// Application datagrams are a low-level primitive. They may be lost or delivered out of order,
    /// and `data` must both fit inside a single QUIC packet and be smaller than the maximum
    /// dictated by the peer.
    ///
    /// Previously queued datagrams which are still unsent may be discarded to make space for this
    /// datagram, in order of oldest to newest.
    pub fn send_datagram(&self, data: Bytes) -> Result<(), SendDatagramError> {
        let driver = {
            let conn = &mut *self.0.state.lock("send_datagram");
            if let Some(ref x) = conn.error {
                return Err(SendDatagramError::ConnectionLost(x.clone()));
            }
            use proto::SendDatagramError::*;
            match conn.inner.datagrams().send(data, true) {
                Ok(()) => conn.take_driver_waker(),
                Err(e) => {
                    return Err(match e {
                        Blocked(..) => unreachable!(),
                        UnsupportedByPeer => SendDatagramError::UnsupportedByPeer,
                        Disabled => SendDatagramError::Disabled,
                        TooLarge => SendDatagramError::TooLarge,
                    });
                }
            }
        };
        if let Some(waker) = driver {
            waker.wake();
        }
        Ok(())
    }

    /// Queue `data` as an unreliable datagram without waking the connection driver.
    ///
    /// A tunnel dataplane that will call [`drive_transmit_now`](Self::drive_transmit_now)
    /// on the same thread should use this so send is not ACK-clocked.
    pub fn queue_datagram(&self, data: Bytes) -> Result<(), SendDatagramError> {
        let conn = &mut *self.0.state.lock("queue_datagram");
        if let Some(ref x) = conn.error {
            return Err(SendDatagramError::ConnectionLost(x.clone()));
        }
        use proto::SendDatagramError::*;
        match conn.inner.datagrams().send(data, true) {
            Ok(()) => Ok(()),
            Err(e) => Err(match e {
                Blocked(..) => unreachable!(),
                UnsupportedByPeer => SendDatagramError::UnsupportedByPeer,
                Disabled => SendDatagramError::Disabled,
                TooLarge => SendDatagramError::TooLarge,
            }),
        }
    }

    /// Pack queued DATAGRAMs into UDP datagrams and send them now.
    ///
    /// Returns after the send queue is empty, the socket would block, or a
    /// bounded number of packets have been sent. The connection driver still
    /// handles receive, ACK, and timers.
    pub fn drive_transmit_now(&self) -> io::Result<usize> {
        let (transmitted, driver) = {
            let conn = &mut *self.0.state.lock("drive_transmit_now");
            let transmitted = conn.drive_transmit_eager()?;
            conn.sync_max_datagram_size(&self.0.shared);
            (transmitted, conn.take_driver_waker())
        };
        if let Some(waker) = driver {
            waker.wake();
        }
        Ok(transmitted)
    }

    /// Seal application DATAGRAM payloads as 1-RTT short-header packets.
    ///
    /// Handshake, ACK, and receive stay on the connection driver. A tunnel
    /// dataplane can send the returned UDP payloads with `sendmmsg` / GSO.
    /// Payloads that cannot be sealed yet remain in `payloads`.
    pub fn seal_application_datagrams(&self, payloads: &mut VecDeque<Bytes>) -> Vec<Bytes> {
        let (packets, driver) = {
            let conn = &mut *self.0.state.lock("seal_application_datagrams");
            if conn.error.is_some() {
                return Vec::new();
            }
            let now = conn.runtime.now();
            let mut packets = Vec::new();
            let blocked = conn
                .inner
                .seal_application_datagrams(now, payloads, &mut packets);
            let driver = if blocked || !packets.is_empty() {
                conn.take_driver_waker()
            } else {
                None
            };
            (packets, driver)
        };
        if let Some(waker) = driver {
            waker.wake();
        }
        packets
    }

    /// Poll the fast DATAGRAM sealer, waiting for flight credit or its pacing timer.
    pub fn poll_seal_application_datagrams(
        &self,
        cx: &mut Context<'_>,
        payloads: &mut VecDeque<Bytes>,
    ) -> Poll<Vec<Bytes>> {
        let (result, driver) = {
            let conn = &mut *self.0.state.lock("poll_seal_application_datagrams");
            if conn.error.is_some() {
                return Poll::Ready(Vec::new());
            }
            let now = conn.runtime.now();
            let mut packets = Vec::new();
            let blocked = conn
                .inner
                .seal_application_datagrams(now, payloads, &mut packets);
            if !packets.is_empty() {
                (Poll::Ready(packets), conn.take_driver_waker())
            } else if !blocked {
                return Poll::Ready(packets);
            } else {
                *self.0.shared.fast_datagrams_unblocked.lock().unwrap() = Some(cx.waker().clone());
                // A new pacing deadline must reach the driver's runtime timer even if
                // no packet was produced by this poll.
                (Poll::Pending, conn.take_driver_waker())
            }
        };
        if let Some(waker) = driver {
            waker.wake();
        }
        result
    }

    /// Count UDP datagrams sent outside the connection driver.
    pub fn record_udp_send(&self, datagrams: u64, bytes: u64, ios: u64) {
        let conn = &mut *self.0.state.lock("record_udp_send");
        conn.inner.record_udp_transmit(datagrams, bytes, ios);
    }

    /// Return UDP payloads from [`Self::seal_application_datagrams`] to the
    /// connection buffer pool after the kernel has accepted them.
    pub fn recycle_sealed_buffers(&self, packets: Vec<Bytes>) {
        let conn = &mut *self.0.state.lock("recycle_sealed_buffers");
        conn.inner.recycle_sealed_buffers(packets);
    }

    /// Transmit `data` as an unreliable, unordered application datagram
    ///
    /// Unlike [`send_datagram()`], this method will wait for buffer space during congestion
    /// conditions, which effectively prioritizes old datagrams over new datagrams.
    ///
    /// See [`send_datagram()`] for details.
    ///
    /// [`send_datagram()`]: Connection::send_datagram
    pub fn send_datagram_wait(&self, data: Bytes) -> SendDatagram<'_> {
        SendDatagram {
            conn: &self.0,
            data: Some(data),
            notify: self.0.shared.datagrams_unblocked.notified(),
        }
    }

    /// Transmit one bounded batch of unreliable application datagrams.
    ///
    /// This method locks the connection once for each ready queue state. It
    /// wakes the driver once after it queues one or more datagrams. It waits
    /// for capacity without discarding older datagrams.
    pub fn send_datagrams_wait(&self, data: VecDeque<Bytes>) -> SendDatagrams<'_> {
        SendDatagrams {
            conn: &self.0,
            data,
            notify: self.0.shared.datagrams_unblocked.notified(),
            queued_at: None,
            packet_group: None,
            expiry: None,
        }
    }

    /// Send complete packet groups with bounded unsent residence time.
    /// The callback returns a shared identifier for contiguous fragments of one packet.
    pub fn send_datagrams_wait_grouped(
        &self,
        data: VecDeque<Bytes>,
        queued_at: Instant,
        packet_group: fn(&Bytes) -> Option<u64>,
    ) -> SendDatagrams<'_> {
        let mut send = self.send_datagrams_wait(data);
        send.queued_at = Some(queued_at);
        send.packet_group = Some(packet_group);
        send
    }

    /// Poll FIFO drain and register the single DATAGRAM writer for the next release.
    pub fn poll_datagrams_drained(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), SendDatagramError>> {
        let driver = {
            let mut state = self.0.state.lock("poll_datagrams_drained");
            if let Some(error) = &state.error {
                return Poll::Ready(Err(SendDatagramError::ConnectionLost(error.clone())));
            }
            if state.inner.datagrams().send_queue_drained() {
                return Poll::Ready(Ok(()));
            }
            *self.0.shared.datagrams_drained.lock().unwrap() = Some(cx.waker().clone());
            state.take_driver_waker()
        };
        if let Some(waker) = driver {
            waker.wake();
        }
        Poll::Pending
    }

    /// Compute the maximum size of datagrams that may be passed to [`send_datagram()`].
    ///
    /// Returns `None` if datagrams are unsupported by the peer or disabled locally.
    ///
    /// This may change over the lifetime of a connection according to variation in the path MTU
    /// estimate. The peer can also enforce an arbitrarily small fixed limit, but if the peer's
    /// limit is large this is guaranteed to be a little over a kilobyte at minimum.
    ///
    /// Not necessarily the maximum size of received datagrams.
    ///
    /// [`send_datagram()`]: Connection::send_datagram
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.0
            .shared
            .max_datagram_size
            .load(Ordering::Relaxed)
            .checked_sub(1)
    }

    /// Bytes available in the outgoing datagram buffer
    ///
    /// When greater than zero, calling [`send_datagram()`](Self::send_datagram) with a datagram of
    /// at most this size is guaranteed not to cause older datagrams to be dropped.
    pub fn datagram_send_buffer_space(&self) -> usize {
        self.0
            .state
            .lock("datagram_send_buffer_space")
            .inner
            .datagrams()
            .send_buffer_space()
    }

    /// Return shared unsent FIFO delay feedback for upstream flow admission.
    pub fn datagram_queue_feedback(&self) -> Arc<proto::DatagramQueueFeedback> {
        self.0
            .state
            .lock("datagram_queue_feedback")
            .inner
            .datagrams()
            .queue_feedback()
    }

    /// The side of the connection (client or server)
    pub fn side(&self) -> Side {
        self.0.state.lock("side").inner.side()
    }

    /// The peer's UDP address
    ///
    /// If `ServerConfig::migration` is `true`, clients may change addresses at will, e.g. when
    /// switching to a cellular internet connection.
    pub fn remote_address(&self) -> SocketAddr {
        self.0.state.lock("remote_address").inner.remote_address()
    }

    /// Set the application policy for remote path changes.
    /// Clients permit only port changes at the same server IP address.
    pub fn set_path_policy(&self, policy: Arc<dyn proto::PathPolicy>) {
        self.0
            .state
            .lock("set_path_policy")
            .inner
            .set_path_policy(policy);
    }

    /// Count a path change rejected before the endpoint socket is changed.
    pub fn record_migration_rejection(&self) {
        self.0
            .state
            .lock("record_migration_rejection")
            .inner
            .record_migration_rejection();
    }

    /// The local IP address which was used when the peer established
    /// the connection
    ///
    /// This can be different from the address the endpoint is bound to, in case
    /// the endpoint is bound to a wildcard address like `0.0.0.0` or `::`.
    ///
    /// This will return `None` for clients, or when the platform does not expose this
    /// information. See [`quinn_udp::RecvMeta::dst_ip`](udp::RecvMeta::dst_ip) for a list of
    /// supported platforms when using [`quinn_udp`](udp) for I/O, which is the default.
    pub fn local_ip(&self) -> Option<IpAddr> {
        self.0.state.lock("local_ip").inner.local_ip()
    }

    /// Current best estimate of this connection's latency (round-trip-time)
    pub fn rtt(&self) -> Duration {
        self.0.state.lock("rtt").inner.rtt()
    }

    /// Returns connection statistics
    pub fn stats(&self) -> ConnectionStats {
        self.0.state.lock("stats").inner.stats()
    }

    /// Current state of the congestion control algorithm, for debugging purposes
    pub fn congestion_state(&self) -> Box<dyn Controller> {
        self.0
            .state
            .lock("congestion_state")
            .inner
            .congestion_state()
            .clone_box()
    }

    /// Parameters negotiated during the handshake
    ///
    /// Guaranteed to return `Some` on fully established connections or after
    /// [`Connecting::handshake_data()`] succeeds. See that method's documentations for details on
    /// the returned value.
    ///
    /// [`Connection::handshake_data()`]: crate::Connecting::handshake_data
    pub fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.0
            .state
            .lock("handshake_data")
            .inner
            .crypto_session()
            .handshake_data()
    }

    /// Cryptographic identity of the peer
    ///
    /// The dynamic type returned is determined by the configured
    /// [`Session`](proto::crypto::Session). For the default `rustls` session, the return value can
    /// be [`downcast`](Box::downcast) to a <code>Vec<[rustls::pki_types::CertificateDer]></code>
    pub fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.0
            .state
            .lock("peer_identity")
            .inner
            .crypto_session()
            .peer_identity()
    }

    /// A stable identifier for this connection
    ///
    /// Peer addresses and connection IDs can change, but this value will remain
    /// fixed for the lifetime of the connection.
    pub fn stable_id(&self) -> usize {
        self.0.stable_id()
    }

    /// Update traffic keys spontaneously
    ///
    /// This primarily exists for testing purposes.
    pub fn force_key_update(&self) {
        self.0
            .state
            .lock("force_key_update")
            .inner
            .force_key_update()
    }

    /// Derive keying material from this connection's TLS session secrets.
    ///
    /// When both peers call this method with the same `label` and `context`
    /// arguments and `output` buffers of equal length, they will get the
    /// same sequence of bytes in `output`. These bytes are cryptographically
    /// strong and pseudorandom, and are suitable for use as keying material.
    ///
    /// See [RFC5705](https://tools.ietf.org/html/rfc5705) for more information.
    pub fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), proto::crypto::ExportKeyingMaterialError> {
        self.0
            .state
            .lock("export_keying_material")
            .inner
            .crypto_session()
            .export_keying_material(output, label, context)
    }

    /// Modify the number of remotely initiated unidirectional streams that may be concurrently open
    ///
    /// No streams may be opened by the peer unless fewer than `count` are already open. Large
    /// `count`s increase both minimum and worst-case memory consumption.
    pub fn set_max_concurrent_uni_streams(&self, count: VarInt) {
        let driver = {
            let mut conn = self.0.state.lock("set_max_concurrent_uni_streams");
            conn.inner.set_max_concurrent_streams(Dir::Uni, count);
            // May need to send MAX_STREAMS to make progress
            conn.take_driver_waker()
        };
        if let Some(waker) = driver {
            waker.wake();
        }
    }

    /// See [`proto::TransportConfig::send_window()`]
    pub fn set_send_window(&self, send_window: u64) {
        let driver = {
            let mut conn = self.0.state.lock("set_send_window");
            conn.inner.set_send_window(send_window);
            conn.take_driver_waker()
        };
        if let Some(waker) = driver {
            waker.wake();
        }
    }

    /// See [`proto::TransportConfig::receive_window()`]
    pub fn set_receive_window(&self, receive_window: VarInt) {
        let driver = {
            let mut conn = self.0.state.lock("set_receive_window");
            conn.inner.set_receive_window(receive_window);
            conn.take_driver_waker()
        };
        if let Some(waker) = driver {
            waker.wake();
        }
    }

    /// Modify the number of remotely initiated bidirectional streams that may be concurrently open
    ///
    /// No streams may be opened by the peer unless fewer than `count` are already open. Large
    /// `count`s increase both minimum and worst-case memory consumption.
    pub fn set_max_concurrent_bi_streams(&self, count: VarInt) {
        let driver = {
            let mut conn = self.0.state.lock("set_max_concurrent_bi_streams");
            conn.inner.set_max_concurrent_streams(Dir::Bi, count);
            // May need to send MAX_STREAMS to make progress
            conn.take_driver_waker()
        };
        if let Some(waker) = driver {
            waker.wake();
        }
    }
}

pin_project! {
    /// Future produced by [`Connection::open_uni`]
    pub struct OpenUni<'a> {
        conn: &'a ConnectionRef,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for OpenUni<'_> {
    type Output = Result<SendStream, ConnectionError>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let (conn, id, is_0rtt) = ready!(poll_open(ctx, this.conn, this.notify, Dir::Uni))?;
        Poll::Ready(Ok(SendStream::new(conn, id, is_0rtt)))
    }
}

pin_project! {
    /// Future produced by [`Connection::open_bi`]
    pub struct OpenBi<'a> {
        conn: &'a ConnectionRef,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for OpenBi<'_> {
    type Output = Result<(SendStream, RecvStream), ConnectionError>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let (conn, id, is_0rtt) = ready!(poll_open(ctx, this.conn, this.notify, Dir::Bi))?;

        Poll::Ready(Ok((
            SendStream::new(conn.clone(), id, is_0rtt),
            RecvStream::new(conn, id, is_0rtt),
        )))
    }
}

fn poll_open<'a>(
    ctx: &mut Context<'_>,
    conn: &'a ConnectionRef,
    mut notify: Pin<&mut Notified<'a>>,
    dir: Dir,
) -> Poll<Result<(ConnectionRef, StreamId, bool), ConnectionError>> {
    let mut state = conn.state.lock("poll_open");
    if let Some(ref e) = state.error {
        return Poll::Ready(Err(e.clone()));
    } else if let Some(id) = state.inner.streams().open(dir) {
        let is_0rtt = state.inner.side().is_client() && state.inner.is_handshaking();
        drop(state); // Release the lock so clone can take it
        return Poll::Ready(Ok((conn.clone(), id, is_0rtt)));
    }
    loop {
        match notify.as_mut().poll(ctx) {
            // `state` lock ensures we didn't race with readiness
            Poll::Pending => return Poll::Pending,
            // Spurious wakeup, get a new future
            Poll::Ready(()) => {
                notify.set(conn.shared.stream_budget_available[dir as usize].notified())
            }
        }
    }
}

pin_project! {
    /// Future produced by [`Connection::accept_uni`]
    pub struct AcceptUni<'a> {
        conn: &'a ConnectionRef,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for AcceptUni<'_> {
    type Output = Result<RecvStream, ConnectionError>;

    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let (conn, id, is_0rtt) = ready!(poll_accept(ctx, this.conn, this.notify, Dir::Uni))?;
        Poll::Ready(Ok(RecvStream::new(conn, id, is_0rtt)))
    }
}

pin_project! {
    /// Future produced by [`Connection::accept_bi`]
    pub struct AcceptBi<'a> {
        conn: &'a ConnectionRef,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for AcceptBi<'_> {
    type Output = Result<(SendStream, RecvStream), ConnectionError>;

    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let (conn, id, is_0rtt) = ready!(poll_accept(ctx, this.conn, this.notify, Dir::Bi))?;
        Poll::Ready(Ok((
            SendStream::new(conn.clone(), id, is_0rtt),
            RecvStream::new(conn, id, is_0rtt),
        )))
    }
}

fn poll_accept<'a>(
    ctx: &mut Context<'_>,
    conn: &'a ConnectionRef,
    mut notify: Pin<&mut Notified<'a>>,
    dir: Dir,
) -> Poll<Result<(ConnectionRef, StreamId, bool), ConnectionError>> {
    let mut state = conn.state.lock("poll_accept");
    // Check for incoming streams before checking `state.error` so that already-received streams,
    // which are necessarily finite, can be drained from a closed connection.
    if let Some(id) = state.inner.streams().accept(dir) {
        let is_0rtt = state.inner.is_handshaking();
        let driver = state.take_driver_waker(); // To send additional stream ID credit
        drop(state); // Release the lock so clone can take it and driver doesn't contend on it
        if let Some(waker) = driver {
            waker.wake();
        }
        return Poll::Ready(Ok((conn.clone(), id, is_0rtt)));
    } else if let Some(ref e) = state.error {
        return Poll::Ready(Err(e.clone()));
    }
    loop {
        match notify.as_mut().poll(ctx) {
            // `state` lock ensures we didn't race with readiness
            Poll::Pending => return Poll::Pending,
            // Spurious wakeup, get a new future
            Poll::Ready(()) => notify.set(conn.shared.stream_incoming[dir as usize].notified()),
        }
    }
}

pin_project! {
    /// Future produced by [`Connection::read_datagram`]
    pub struct ReadDatagram<'a> {
        conn: &'a ConnectionRef,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for ReadDatagram<'_> {
    type Output = Result<Bytes, ConnectionError>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let mut state = this.conn.state.lock("ReadDatagram::poll");
        // Check for buffered datagrams before checking `state.error` so that already-received
        // datagrams, which are necessarily finite, can be drained from a closed connection.
        if let Some(x) = state.inner.datagrams().recv() {
            return Poll::Ready(Ok(x));
        } else if let Some(ref e) = state.error {
            return Poll::Ready(Err(e.clone()));
        }
        loop {
            match this.notify.as_mut().poll(ctx) {
                // `state` lock ensures we didn't race with readiness
                Poll::Pending => return Poll::Pending,
                // Spurious wakeup, get a new future
                Poll::Ready(()) => this
                    .notify
                    .set(this.conn.shared.datagram_received.notified()),
            }
        }
    }
}

pin_project! {
    /// Future produced by [`Connection::read_datagrams`].
    pub struct ReadDatagrams<T = Bytes> {
        conn: ConnectionRef,
        read: fn(&mut proto::Datagrams<'_>) -> Option<T>,
        datagrams: Option<Vec<T>>,
        max_datagrams: usize,
        #[pin]
        notify: OwnedNotified,
    }
}

impl<T> Future for ReadDatagrams<T> {
    type Output = Result<Vec<T>, ConnectionError>;

    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let mut state = this.conn.state.lock("ReadDatagrams::poll");
        let datagrams = this
            .datagrams
            .as_mut()
            .expect("a completed datagram batch future cannot be polled again");
        while datagrams.len() < *this.max_datagrams {
            let Some(datagram) = (this.read)(&mut state.inner.datagrams()) else {
                break;
            };
            datagrams.push(datagram);
        }
        if !datagrams.is_empty() {
            return Poll::Ready(Ok(this
                .datagrams
                .take()
                .expect("the datagram batch is available")));
        }
        if let Some(error) = state.error.as_ref() {
            return Poll::Ready(Err(error.clone()));
        }
        loop {
            match this.notify.as_mut().poll(ctx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => this
                    .notify
                    .set(this.conn.shared.datagram_received.clone().notified_owned()),
            }
        }
    }
}

pin_project! {
    /// Future produced by [`Connection::send_datagram_wait`]
    pub struct SendDatagram<'a> {
        conn: &'a ConnectionRef,
        data: Option<Bytes>,
        #[pin]
        notify: Notified<'a>,
    }
}

pin_project! {
    /// Future produced by [`Connection::send_datagrams_wait`].
    pub struct SendDatagrams<'a> {
        conn: &'a ConnectionRef,
        data: VecDeque<Bytes>,
        #[pin]
        notify: Notified<'a>,
        queued_at: Option<Instant>,
        packet_group: Option<fn(&Bytes) -> Option<u64>>,
        expiry: Option<Pin<Box<dyn AsyncTimer>>>,
    }
}

impl Future for SendDatagrams<'_> {
    type Output = (Result<(), SendDatagramError>, VecDeque<Bytes>);

    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let mut state = this.conn.state.lock("SendDatagrams::poll");
        if let Some(ref error) = state.error {
            let data = std::mem::take(this.data);
            return Poll::Ready((Err(SendDatagramError::ConnectionLost(error.clone())), data));
        }

        let mut queued = false;
        let now = state.runtime.now();
        state.inner.datagrams().refresh_send_rate(now);
        state.inner.datagrams().refresh_send_queue(now);
        let deadline = this.queued_at.and_then(|queued_at| {
            state
                .inner
                .datagrams()
                .max_send_time()
                .map(|age| queued_at + age)
        });
        'packets: while let Some(front) = this.data.front() {
            let group = this.packet_group.and_then(|group| group(front));
            let count = if let Some(group) = group {
                this.data
                    .iter()
                    .take_while(|data| this.packet_group.unwrap()(data) == Some(group))
                    .count()
            } else {
                1
            };
            let bytes = this.data.iter().take(count).map(Bytes::len).sum();
            if deadline.is_some_and(|deadline| now >= deadline) {
                this.data.drain(..count);
                state.inner.datagrams().record_expired_packet(count, bytes);
                continue;
            }
            if this.packet_group.is_some() && !state.inner.datagrams().can_send_group(bytes) {
                break;
            }
            let maximum = state.inner.datagrams().max_size();
            if this.packet_group.is_some()
                && maximum.is_some_and(|maximum| {
                    this.data
                        .iter()
                        .take(count)
                        .any(|data| data.len() > maximum)
                })
            {
                this.data.drain(..count);
                continue;
            }
            for _ in 0..count {
                let data = this
                    .data
                    .pop_front()
                    .expect("packet group has a checked length");
                use proto::SendDatagramError::*;
                match state.inner.datagrams().send_with_deadline(
                    data,
                    false,
                    deadline,
                    group,
                    this.packet_group.is_some(),
                    now,
                ) {
                    Ok(()) => queued = true,
                    Err(Blocked(data)) => {
                        this.data.push_front(data);
                        break 'packets;
                    }
                    Err(error) => {
                        let driver = if queued {
                            state.take_driver_waker()
                        } else {
                            None
                        };
                        drop(state);
                        if let Some(waker) = driver {
                            waker.wake();
                        }
                        let error = match error {
                            UnsupportedByPeer => SendDatagramError::UnsupportedByPeer,
                            Disabled => SendDatagramError::Disabled,
                            TooLarge => SendDatagramError::TooLarge,
                            Blocked(_) => unreachable!(),
                        };
                        let data = std::mem::take(this.data);
                        return Poll::Ready((Err(error), data));
                    }
                }
            }
            // Attempt the next packet even when the queue is exactly full.
            // send_with_deadline marks send_blocked before we register the
            // waiter; otherwise draining this queue produces no wakeup.
        }

        let driver = if queued {
            state.take_driver_waker()
        } else {
            None
        };
        if this.data.is_empty() {
            drop(state);
            if let Some(waker) = driver {
                waker.wake();
            }
            return Poll::Ready((Ok(()), std::mem::take(this.data)));
        }
        let mut wake_self = false;
        if let Some(deadline) = deadline.filter(|_| !this.data.is_empty()) {
            let timer = this
                .expiry
                .get_or_insert_with(|| state.runtime.new_timer(deadline));
            if timer.as_mut().poll(ctx).is_ready() {
                wake_self = true;
            }
        }
        // Keep the connection locked until the waiter is registered. Otherwise the
        // driver can drain the queue here, and we consume its only wakeup as stale.
        loop {
            match this.notify.as_mut().poll(ctx) {
                Poll::Pending => {
                    drop(state);
                    if let Some(waker) = driver {
                        waker.wake();
                    }
                    if wake_self {
                        ctx.waker().wake_by_ref();
                    }
                    return Poll::Pending;
                }
                Poll::Ready(()) => this
                    .notify
                    .set(this.conn.shared.datagrams_unblocked.notified()),
            }
        }
    }
}

impl Future for SendDatagram<'_> {
    type Output = Result<(), SendDatagramError>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let mut state = this.conn.state.lock("SendDatagram::poll");
        if let Some(ref e) = state.error {
            return Poll::Ready(Err(SendDatagramError::ConnectionLost(e.clone())));
        }
        use proto::SendDatagramError::*;
        match state
            .inner
            .datagrams()
            .send(this.data.take().unwrap(), false)
        {
            Ok(()) => {
                let driver = state.take_driver_waker();
                drop(state);
                if let Some(waker) = driver {
                    waker.wake();
                }
                Poll::Ready(Ok(()))
            }
            Err(e) => Poll::Ready(Err(match e {
                Blocked(data) => {
                    this.data.replace(data);
                    loop {
                        match this.notify.as_mut().poll(ctx) {
                            Poll::Pending => return Poll::Pending,
                            // Spurious wakeup, get a new future
                            Poll::Ready(()) => this
                                .notify
                                .set(this.conn.shared.datagrams_unblocked.notified()),
                        }
                    }
                }
                UnsupportedByPeer => SendDatagramError::UnsupportedByPeer,
                Disabled => SendDatagramError::Disabled,
                TooLarge => SendDatagramError::TooLarge,
            })),
        }
    }
}

#[derive(Debug)]
pub(crate) struct ConnectionRef(Arc<ConnectionInner>);

impl ConnectionRef {
    #[allow(clippy::too_many_arguments)]
    fn new(
        handle: ConnectionHandle,
        mut conn: proto::Connection,
        endpoint_events: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
        conn_events: mpsc::UnboundedReceiver<ConnectionEvent>,
        on_handshake_data: oneshot::Sender<()>,
        on_connected: oneshot::Sender<bool>,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        let max_datagram_size = encode_max_datagram_size(conn.datagrams().max_size());
        Self(Arc::new(ConnectionInner {
            state: Mutex::new(State {
                inner: conn,
                driver: None,
                handle,
                on_handshake_data: Some(on_handshake_data),
                on_connected: Some(on_connected),
                connected: false,
                timer: None,
                timer_deadline: None,
                conn_events,
                endpoint_events,
                blocked_writers: FxHashMap::default(),
                blocked_readers: FxHashMap::default(),
                stopped: FxHashMap::default(),
                error: None,
                io_poller: socket.clone().create_io_poller(),
                write_blocked: false,
                socket,
                previous_socket: None,
                runtime,
                send_buffer: Vec::new(),
                buffered_transmit: None,
            }),
            shared: Shared {
                max_datagram_size: AtomicUsize::new(max_datagram_size),
                ..Shared::default()
            },
        }))
    }

    fn stable_id(&self) -> usize {
        &*self.0 as *const _ as usize
    }
}

impl Clone for ConnectionRef {
    fn clone(&self) -> Self {
        self.shared.ref_count.fetch_add(1, Ordering::Relaxed);
        Self(self.0.clone())
    }
}

impl Drop for ConnectionRef {
    fn drop(&mut self) {
        if self.shared.ref_count.fetch_sub(1, Ordering::Relaxed) > 1 {
            return;
        }

        let mut wakeups = AppWakeups::default();
        let driver = {
            let conn = &mut *self.state.lock("drop");

            if !conn.inner.is_closed() {
                // If the driver is alive, it's just it and us, so we'd better shut it down. If it's
                // not, we can't do any harm. If there were any streams being opened, then either
                // the connection will be closed for an unrelated reason or a fresh reference will
                // be constructed for the newly opened stream.
                conn.implicit_close(&self.shared, &mut wakeups)
            } else {
                None
            }
        };
        wakeups.wake(&self.shared);
        if let Some(waker) = driver {
            waker.wake();
        }
    }
}

impl std::ops::Deref for ConnectionRef {
    type Target = ConnectionInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[derive(Debug)]
pub(crate) struct ConnectionInner {
    pub(crate) state: Mutex<State>,
    pub(crate) shared: Shared,
}

#[inline]
fn encode_max_datagram_size(size: Option<usize>) -> usize {
    size.map_or(0, |size| size.saturating_add(1))
}

#[derive(Debug, Default)]
pub(crate) struct Shared {
    /// Notified when new streams may be locally initiated due to an increase in stream ID flow
    /// control budget
    stream_budget_available: [Notify; 2],
    /// Notified when the peer has initiated a new stream
    stream_incoming: [Notify; 2],
    datagram_received: Arc<Notify>,
    datagrams_unblocked: Notify,
    fast_datagrams_unblocked: std::sync::Mutex<Option<Waker>>,
    datagrams_drained: std::sync::Mutex<Option<Waker>>,
    closed: Notify,
    /// Cached `inner.datagrams().max_size()`: `0` = `None`, `size + 1` = `Some(size)`.
    max_datagram_size: AtomicUsize,
    /// Number of live handles that can used to initiate or handle I/O; excludes the driver
    ref_count: AtomicUsize,
}

pub(crate) struct State {
    pub(crate) inner: proto::Connection,
    driver: Option<Waker>,
    handle: ConnectionHandle,
    on_handshake_data: Option<oneshot::Sender<()>>,
    on_connected: Option<oneshot::Sender<bool>>,
    connected: bool,
    timer: Option<Pin<Box<dyn AsyncTimer>>>,
    timer_deadline: Option<Instant>,
    conn_events: mpsc::UnboundedReceiver<ConnectionEvent>,
    endpoint_events: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
    pub(crate) blocked_writers: FxHashMap<StreamId, Waker>,
    pub(crate) blocked_readers: FxHashMap<StreamId, Waker>,
    pub(crate) stopped: FxHashMap<StreamId, Arc<Notify>>,
    /// Always set to Some before the connection becomes drained
    pub(crate) error: Option<ConnectionError>,
    socket: Arc<dyn AsyncUdpSocket>,
    previous_socket: Option<(u64, Arc<dyn AsyncUdpSocket>)>,
    io_poller: Pin<Box<dyn UdpPoller>>,
    write_blocked: bool,
    runtime: Arc<dyn Runtime>,
    send_buffer: Vec<u8>,
    /// We buffer a transmit when the underlying I/O would block
    buffered_transmit: Option<proto::Transmit>,
}

/// Deferred application wakeups collected while holding `State` mutex and fired after release.
#[derive(Default)]
struct AppWakeups {
    stream_incoming: [bool; 2],
    stream_budget_available: [bool; 2],
    datagram_received: bool,
    datagrams_unblocked: bool,
    closed: bool,
    on_handshake_data: Option<oneshot::Sender<()>>,
    on_connected: Option<(oneshot::Sender<bool>, bool)>,
    inline_wakers: [Option<Waker>; 4],
    inline_wakers_len: usize,
    overflow_wakers: Vec<Waker>,
    notifies: Vec<Arc<Notify>>,
}

impl AppWakeups {
    fn push_waker(&mut self, waker: Waker) {
        if self.inline_wakers_len < self.inline_wakers.len() {
            self.inline_wakers[self.inline_wakers_len] = Some(waker);
            self.inline_wakers_len += 1;
        } else {
            self.overflow_wakers.push(waker);
        }
    }

    fn push_notify(&mut self, notify: Arc<Notify>) {
        self.notifies.push(notify);
    }

    /// Fire and clear data-plane wakeups while deferring connection lifecycle signals
    /// (`on_handshake_data`, `on_connected`, `closed`) until the poll completes.
    fn wake_data(&mut self, shared: &Shared) {
        if std::mem::take(&mut self.stream_budget_available[Dir::Uni as usize]) {
            shared.stream_budget_available[Dir::Uni as usize].notify_waiters();
        }
        if std::mem::take(&mut self.stream_budget_available[Dir::Bi as usize]) {
            shared.stream_budget_available[Dir::Bi as usize].notify_waiters();
        }
        if std::mem::take(&mut self.stream_incoming[Dir::Uni as usize]) {
            shared.stream_incoming[Dir::Uni as usize].notify_waiters();
        }
        if std::mem::take(&mut self.stream_incoming[Dir::Bi as usize]) {
            shared.stream_incoming[Dir::Bi as usize].notify_waiters();
        }
        if std::mem::take(&mut self.datagram_received) {
            shared.datagram_received.notify_waiters();
        }
        if std::mem::take(&mut self.datagrams_unblocked) {
            shared.datagrams_unblocked.notify_waiters();
        }
        for waker in self.inline_wakers[..self.inline_wakers_len].iter_mut() {
            if let Some(waker) = waker.take() {
                waker.wake();
            }
        }
        self.inline_wakers_len = 0;
        for waker in self.overflow_wakers.drain(..) {
            waker.wake();
        }
        for notify in self.notifies.drain(..) {
            notify.notify_waiters();
        }
    }

    fn wake(mut self, shared: &Shared) {
        self.wake_data(shared);
        if let Some(x) = self.on_handshake_data.take() {
            let _ = x.send(());
        }
        if let Some((x, accepted_0rtt)) = self.on_connected.take() {
            let _ = x.send(accepted_0rtt);
        }
        if self.closed {
            shared.closed.notify_waiters();
        }
    }
}

enum SendStatus {
    Complete,
    WouldBlock,
}

fn send_transmit_lock_free(
    socket: &dyn AsyncUdpSocket,
    transmit: &mut proto::Transmit,
    buffer: &mut Vec<u8>,
) -> io::Result<SendStatus> {
    let mut offset = 0usize;
    let total = transmit.size;
    while offset < total {
        let slice = &buffer[offset..total];
        let remaining = proto::Transmit {
            size: slice.len(),
            ..*transmit
        };
        match socket.try_send_partial(&udp_transmit(&remaining, slice)) {
            Ok(sent) => {
                if sent == slice.len() {
                    return Ok(SendStatus::Complete);
                }
                if sent == 0
                    || sent > slice.len()
                    || !transmit
                        .segment_size
                        .is_some_and(|segment| segment != 0 && sent % segment == 0)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "UDP send split a datagram",
                    ));
                }
                offset += sent;
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                if offset > 0 {
                    buffer.copy_within(offset..total, 0);
                    transmit.size = total - offset;
                    buffer.truncate(transmit.size);
                }
                return Ok(SendStatus::WouldBlock);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(SendStatus::Complete)
}

fn retain_unsent(
    transmit: &mut proto::Transmit,
    buffer: &mut Vec<u8>,
    sent: usize,
) -> io::Result<bool> {
    if sent == transmit.size {
        return Ok(false);
    }
    if sent == 0
        || sent > transmit.size
        || !transmit
            .segment_size
            .is_some_and(|segment| segment != 0 && sent % segment == 0)
    {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "UDP send split a datagram",
        ));
    }
    buffer.copy_within(sent..transmit.size, 0);
    transmit.size -= sent;
    buffer.truncate(transmit.size);
    Ok(true)
}

impl State {
    #[inline]
    fn sync_max_datagram_size(&mut self, shared: &Shared) {
        let encoded = encode_max_datagram_size(self.inner.datagrams().max_size());
        if shared.max_datagram_size.load(Ordering::Relaxed) != encoded {
            shared.max_datagram_size.store(encoded, Ordering::Release);
        }
    }

    /// Send queued packets without waiting for the driver or socket writability.
    ///
    /// Stops when `poll_transmit` yields nothing, the socket would block, or
    /// `MAX_EAGER_TRANSMIT_DATAGRAMS` have been sent. The caller must `wake()`
    /// so timers and leftover datagrams still run on the driver.
    fn drive_transmit_eager(&mut self) -> io::Result<usize> {
        let now = self.runtime.now();
        let mut transmitted = 0usize;
        let max_datagrams = transmit_segment_capacity(
            self.socket
                .max_transmit_segments()
                .max(self.socket.max_batch_segments()),
        );

        loop {
            let mut t = match self.buffered_transmit.take() {
                Some(t) => t,
                None => {
                    self.send_buffer.clear();
                    self.send_buffer.reserve(self.inner.current_mtu() as usize);
                    match self
                        .inner
                        .poll_transmit(now, max_datagrams, &mut self.send_buffer)
                    {
                        Some(t) => t,
                        None => break,
                    }
                }
            };
            let len = t.size;
            let segments = match t.segment_size {
                None => 1,
                Some(s) => t.size.div_ceil(s),
            };
            match self
                .socket
                .try_send_partial(&udp_transmit(&t, &self.send_buffer[..len]))
            {
                Ok(sent) => {
                    self.write_blocked = false;
                    let partial = retain_unsent(&mut t, &mut self.send_buffer, sent)?;
                    transmitted = transmitted.saturating_add(if partial {
                        sent / t.segment_size.expect("partial segmented transmit")
                    } else {
                        segments
                    });
                    if partial {
                        self.buffered_transmit = Some(t);
                    }
                    if transmitted >= MAX_EAGER_TRANSMIT_DATAGRAMS {
                        break;
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.write_blocked = true;
                    self.buffered_transmit = Some(t);
                    break;
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {
                    self.buffered_transmit = Some(t);
                    break;
                }
                Err(e) => return Err(e),
            }
        }

        Ok(transmitted)
    }

    fn forward_endpoint_events(&mut self) {
        while let Some(event) = self.inner.poll_endpoint_events() {
            // If the endpoint driver is gone, noop.
            let _ = self.endpoint_events.send((self.handle, event));
        }
    }

    /// If this returns `Err`, the endpoint is dead, so the driver should exit immediately.
    fn process_conn_events(
        &mut self,
        shared: &Shared,
        cx: &mut Context,
        wakeups: &mut AppWakeups,
    ) -> Result<bool, ConnectionError> {
        for _ in 0..MAX_CONNECTION_EVENT_BATCHES_PER_POLL {
            match self.conn_events.poll_recv(cx) {
                Poll::Ready(Some(ConnectionEvent::Rebind(socket))) => {
                    self.forward_app_events(shared, wakeups);
                    if self.inner.local_address_changed(self.runtime.now()) {
                        let previous = std::mem::replace(&mut self.socket, socket);
                        self.previous_socket = self
                            .inner
                            .local_path_validation_token()
                            .map(|token| (token, previous));
                        self.io_poller = self.socket.clone().create_io_poller();
                        self.write_blocked = false;
                    }
                }
                Poll::Ready(Some(ConnectionEvent::Proto(event))) => {
                    self.inner.handle_event(event);
                }
                Poll::Ready(Some(ConnectionEvent::ProtoBatch { events, socket_id })) => {
                    let current_socket =
                        Arc::as_ptr(&self.socket) as *const () as usize == socket_id;
                    match events {
                        crate::ConnectionEvents::One(event) => {
                            self.inner.handle_event_on_local_path(event, current_socket);
                        }
                        crate::ConnectionEvents::Many(events) => {
                            for event in events {
                                self.inner.handle_event_on_local_path(event, current_socket);
                            }
                        }
                    }
                }
                Poll::Ready(Some(ConnectionEvent::Close { reason, error_code })) => {
                    let _ = self.close(error_code, reason, shared, wakeups);
                }
                Poll::Ready(None) => {
                    return Err(ConnectionError::TransportError(proto::TransportError {
                        code: proto::TransportErrorCode::INTERNAL_ERROR,
                        frame: None,
                        reason: "endpoint driver future was dropped".to_string(),
                    }));
                }
                Poll::Pending => {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn forward_app_events(&mut self, shared: &Shared, wakeups: &mut AppWakeups) -> bool {
        let mut needs_retransmit = false;
        while let Some(event) = self.inner.poll() {
            use proto::Event::*;
            match event {
                HandshakeDataReady => {
                    self.sync_max_datagram_size(shared);
                    if let Some(x) = self.on_handshake_data.take() {
                        wakeups.on_handshake_data = Some(x);
                    }
                }
                Connected => {
                    self.sync_max_datagram_size(shared);
                    self.connected = true;
                    if let Some(x) = self.on_connected.take() {
                        // We don't care if the on-connected future was dropped
                        wakeups.on_connected = Some((x, self.inner.accepted_0rtt()));
                    }
                    if self.inner.side().is_client() && !self.inner.accepted_0rtt() {
                        // Wake up rejected 0-RTT streams so they can fail immediately with
                        // `ZeroRttRejected` errors.
                        collect_all(&mut self.blocked_writers, wakeups);
                        collect_all(&mut self.blocked_readers, wakeups);
                        collect_all_notify(&mut self.stopped, wakeups);
                    }
                }
                ConnectionLost { reason } => {
                    self.terminate(reason, shared, wakeups);
                }
                LocalPathValidationFinished { token, validated } => {
                    if self
                        .previous_socket
                        .as_ref()
                        .is_some_and(|(pending, _)| *pending == token)
                    {
                        let (_, previous) = self.previous_socket.take().unwrap();
                        if !validated {
                            self.socket = previous;
                            self.io_poller = self.socket.clone().create_io_poller();
                            self.write_blocked = false;
                            self.inner.ping();
                            needs_retransmit = true;
                        }
                    }
                }
                Stream(StreamEvent::Writable { id }) => {
                    collect_stream(id, &mut self.blocked_writers, wakeups)
                }
                Stream(StreamEvent::Opened { dir: Dir::Uni }) => {
                    wakeups.stream_incoming[Dir::Uni as usize] = true;
                }
                Stream(StreamEvent::Opened { dir: Dir::Bi }) => {
                    wakeups.stream_incoming[Dir::Bi as usize] = true;
                }
                DatagramReceived => {
                    wakeups.datagram_received = true;
                }
                DatagramsUnblocked => {
                    wakeups.datagrams_unblocked = true;
                    {
                        let mut drained = shared.datagrams_drained.lock().unwrap();
                        if drained.is_some() && self.inner.datagrams().send_queue_drained() {
                            if let Some(waker) = drained.take() {
                                wakeups.push_waker(waker);
                            }
                        }
                    }
                    if let Some(waker) = shared.fast_datagrams_unblocked.lock().unwrap().take() {
                        wakeups.push_waker(waker);
                    }
                }
                Stream(StreamEvent::Readable { id }) => {
                    collect_stream(id, &mut self.blocked_readers, wakeups)
                }
                Stream(StreamEvent::Available { dir }) => {
                    // Might mean any number of streams are ready, so we wake up everyone
                    wakeups.stream_budget_available[dir as usize] = true;
                }
                Stream(StreamEvent::Finished { id }) => {
                    collect_stream_notify(id, &mut self.stopped, wakeups)
                }
                Stream(StreamEvent::Stopped { id, .. }) => {
                    collect_stream_notify(id, &mut self.stopped, wakeups);
                    collect_stream(id, &mut self.blocked_writers, wakeups);
                }
            }
        }
        needs_retransmit
    }

    fn handle_expired_timeout(&mut self) {
        let Some(deadline) = self.inner.poll_timeout() else {
            self.timer_deadline = None;
            return;
        };

        let now = self.runtime.now();
        if now >= deadline {
            self.inner.handle_timeout(now);
            self.timer_deadline = None;
        }
    }

    fn drive_timer(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(deadline) = self.inner.poll_timeout() else {
            self.timer_deadline = None;
            return false;
        };

        // Use the clock rather than the async timer to detect expiry: Sleep::poll
        // respects Tokio's cooperative budget and can return Pending for elapsed
        // deadlines.
        let now = self.runtime.now();
        if now >= deadline {
            self.inner.handle_timeout(now);
            self.timer_deadline = None;
            return true;
        }

        match &mut self.timer {
            // Avoid resetting the timer when the deadline is unchanged.
            Some(delay) if self.timer_deadline != Some(deadline) => {
                delay.as_mut().reset(deadline);
            }
            None => {
                self.timer = Some(self.runtime.new_timer(deadline));
            }
            _ => {}
        }
        self.timer_deadline = Some(deadline);

        let delay = self
            .timer
            .as_mut()
            .expect("timer must exist in this state")
            .as_mut();
        if delay.poll(cx).is_pending() {
            return false;
        }

        // The deadline elapsed in the window between the clock check and poll.
        self.inner.handle_timeout(self.runtime.now());
        self.timer_deadline = None;
        true
    }

    /// Take the blocked `Driver` task waker so callers can wake it after dropping the state lock
    pub(crate) fn take_driver_waker(&mut self) -> Option<Waker> {
        self.driver.take()
    }

    /// Used to wake up all blocked futures when the connection becomes closed for any reason
    fn terminate(&mut self, reason: ConnectionError, shared: &Shared, wakeups: &mut AppWakeups) {
        self.error = Some(reason.clone());
        if let Some(x) = self.on_handshake_data.take() {
            wakeups.on_handshake_data = Some(x);
        }
        collect_all(&mut self.blocked_writers, wakeups);
        collect_all(&mut self.blocked_readers, wakeups);
        wakeups.stream_budget_available[Dir::Uni as usize] = true;
        wakeups.stream_budget_available[Dir::Bi as usize] = true;
        wakeups.stream_incoming[Dir::Uni as usize] = true;
        wakeups.stream_incoming[Dir::Bi as usize] = true;
        wakeups.datagram_received = true;
        wakeups.datagrams_unblocked = true;
        if let Some(waker) = shared.datagrams_drained.lock().unwrap().take() {
            wakeups.push_waker(waker);
        }
        if let Some(waker) = shared.fast_datagrams_unblocked.lock().unwrap().take() {
            wakeups.push_waker(waker);
        }
        if let Some(x) = self.on_connected.take() {
            wakeups.on_connected = Some((x, false));
        }
        collect_all_notify(&mut self.stopped, wakeups);
        wakeups.closed = true;
    }

    fn close(
        &mut self,
        error_code: VarInt,
        reason: Bytes,
        shared: &Shared,
        wakeups: &mut AppWakeups,
    ) -> Option<Waker> {
        self.inner.close(self.runtime.now(), error_code, reason);
        self.terminate(ConnectionError::LocallyClosed, shared, wakeups);
        self.take_driver_waker()
    }

    /// Close for a reason other than the application's explicit request
    fn implicit_close(&mut self, shared: &Shared, wakeups: &mut AppWakeups) -> Option<Waker> {
        self.close(0u32.into(), Bytes::new(), shared, wakeups)
    }

    pub(crate) fn check_0rtt(&self) -> Result<(), ()> {
        if self.inner.is_handshaking()
            || self.inner.accepted_0rtt()
            || self.inner.side().is_server()
        {
            Ok(())
        } else {
            Err(())
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        if !self.inner.is_drained() {
            // Ensure the endpoint can tidy up
            let _ = self
                .endpoint_events
                .send((self.handle, proto::EndpointEvent::drained()));
        }
    }
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("State").field("inner", &self.inner).finish()
    }
}

fn collect_stream(
    stream_id: StreamId,
    wakers: &mut FxHashMap<StreamId, Waker>,
    wakeups: &mut AppWakeups,
) {
    if let Some(waker) = wakers.remove(&stream_id) {
        wakeups.push_waker(waker);
    }
}

fn collect_all(wakers: &mut FxHashMap<StreamId, Waker>, wakeups: &mut AppWakeups) {
    for (_, waker) in wakers.drain() {
        wakeups.push_waker(waker);
    }
}

fn collect_stream_notify(
    stream_id: StreamId,
    wakers: &mut FxHashMap<StreamId, Arc<Notify>>,
    wakeups: &mut AppWakeups,
) {
    if let Some(notify) = wakers.remove(&stream_id) {
        wakeups.push_notify(notify);
    }
}

fn collect_all_notify(wakers: &mut FxHashMap<StreamId, Arc<Notify>>, wakeups: &mut AppWakeups) {
    for (_, notify) in wakers.drain() {
        wakeups.push_notify(notify);
    }
}

/// Errors that can arise when sending a datagram
#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum SendDatagramError {
    /// The peer does not support receiving datagram frames
    #[error("datagrams not supported by peer")]
    UnsupportedByPeer,
    /// Datagram support is disabled locally
    #[error("datagram support disabled")]
    Disabled,
    /// The datagram is larger than the connection can currently accommodate
    ///
    /// Indicates that the path MTU minus overhead or the limit advertised by the peer has been
    /// exceeded.
    #[error("datagram too large")]
    TooLarge,
    /// The connection was lost
    #[error("connection lost")]
    ConnectionLost(#[from] ConnectionError),
}

/// The maximum amount of datagrams which will be produced in a single `drive_transmit` call
///
/// This limits CPU spent generating datagrams so ACK processing can run in
/// between. 20 was enough on LAN and too small on a 200 ms path: tokio
/// cooperative yield after each 20-packet GSO left the UDP socket idle.
const MAX_TRANSMIT_DATAGRAMS: usize = 256;
/// Process one endpoint batch before application wakeups.
///
/// One endpoint batch fits inside the default application datagram buffer.
const MAX_CONNECTION_EVENT_BATCHES_PER_POLL: usize = 8;
#[cfg(target_os = "macos")]
/// Bound one macOS `sendmsg_x` connected transmit batch (matches `DARWIN_BATCH_SIZE`).
const MAX_TRANSMIT_SEGMENTS: usize = 32;
#[cfg(not(target_os = "macos"))]
/// Bound one Linux `UDP_SEGMENT` GSO burst to 20 segments (`20 * 1452 = 29040 B`),
/// keeping each super-packet inside a 32 KiB (`order-3`) kernel `sk_buff` so
/// default Linux `net.core.rmem_max` buffers pipeline smoothly without drops
/// (`quinn-proto` additionally caps single GSO sends at 65400 B).
const MAX_TRANSMIT_SEGMENTS: usize = 20;
/// Cap a TAP-thread send so ACK processing is not starved forever.
const MAX_EAGER_TRANSMIT_DATAGRAMS: usize = 4096;

/// Use the bounded GSO burst that the platform supports.
fn transmit_segment_capacity(platform_capacity: usize) -> usize {
    platform_capacity.min(MAX_TRANSMIT_SEGMENTS).max(1)
}

#[cfg(test)]
mod transmit_segment_tests {
    use super::{transmit_segment_capacity, MAX_TRANSMIT_SEGMENTS};

    #[test]
    fn respects_transmit_segment_limit() {
        assert_eq!(transmit_segment_capacity(10), 10);
        assert_eq!(transmit_segment_capacity(64), MAX_TRANSMIT_SEGMENTS);
        assert_eq!(transmit_segment_capacity(128), MAX_TRANSMIT_SEGMENTS);
    }

    #[test]
    fn keeps_non_segmenting_sockets_usable() {
        assert_eq!(transmit_segment_capacity(0), 1);
    }

    #[cfg(all(target_os = "linux", feature = "runtime-tokio"))]
    #[tokio::test]
    async fn blocked_pair_retains_both_then_only_the_unsent_train() {
        use super::*;
        use crate::runtime::TokioRuntime;

        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = receiver.local_addr().unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let socket = TokioRuntime.wrap_udp_socket(socket).unwrap();
        let make = |destination| proto::Transmit {
            destination,
            ecn: None,
            size: 3,
            segment_size: None,
            src_ip: None,
        };
        let mut first = make(dest);
        let mut bytes = b"one".to_vec();
        let mut next = ReadyTransmit {
            bytes: b"two".to_vec(),
            // Only the second message fails. The driver must keep its bytes.
            transmit: Some(make("127.0.0.1:0".parse().unwrap())),
        };
        let mut writable = socket.clone().create_io_poller();
        loop {
            match next.send(&*socket, &mut first, &mut bytes).unwrap() {
                SendStatus::WouldBlock => {
                    assert_eq!(bytes, b"one");
                    assert_eq!(next.bytes, b"two");
                    assert!(next.transmit.is_some());
                    std::future::poll_fn(|cx| writable.as_mut().poll_writable(cx))
                        .await
                        .unwrap();
                }
                SendStatus::Complete => break,
            }
        }
        let mut unsent = next.transmit.take().unwrap();
        unsent.destination = dest;
        assert!(matches!(
            send_transmit_lock_free(&*socket, &mut unsent, &mut next.bytes).unwrap(),
            SendStatus::Complete
        ));
        for expected in [b"one", b"two"] {
            let mut buf = [0; 16];
            let n = tokio::time::timeout(Duration::from_secs(2), receiver.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], expected);
        }
    }

    #[test]
    fn partial_transmit_preserves_exact_unsent_datagrams() {
        let mut transmit = proto::Transmit {
            destination: "127.0.0.1:1234".parse().unwrap(),
            ecn: None,
            size: 10,
            segment_size: Some(4),
            src_ip: None,
        };
        let mut bytes = (0..10).collect::<Vec<u8>>();
        assert!(super::retain_unsent(&mut transmit, &mut bytes, 3).is_err());
        assert!(super::retain_unsent(&mut transmit, &mut bytes, 0).is_err());
        assert_eq!(bytes, (0..10).collect::<Vec<u8>>());
        assert!(super::retain_unsent(&mut transmit, &mut bytes, 4).unwrap());
        assert_eq!(bytes, [4, 5, 6, 7, 8, 9]);
        assert_eq!(transmit.size, 6);
        assert!(super::retain_unsent(&mut transmit, &mut bytes, 4).unwrap());
        assert_eq!(bytes, [8, 9]);
        assert!(!super::retain_unsent(&mut transmit, &mut bytes, 2).unwrap());
    }
}
