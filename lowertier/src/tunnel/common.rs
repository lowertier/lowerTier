use bon::builder;
use futures::{Future, Sink, Stream, stream::FuturesUnordered};
use network_interface::NetworkInterfaceConfig as _;
use pin_project_lite::pin_project;
use std::{
    any::Any,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite};

use super::{
    PacketBatchSink, PacketBatchStream, ReceiveBackpressure, SinkItem, SplitTunnel, StreamItem,
    TransportBinding, Tunnel, TunnelError, TunnelInfo, ZCPacketSink, ZCPacketStream,
    batch::{ScalarToBatchSink, ScalarToBatchStream},
    buf::BufList,
    packet_def::{TCP_TUNNEL_HEADER_SIZE, TCPTunnelHeader, ZCPacketType},
};
use crate::common::{netns::NetNS, underlay_policy::UnderlayPolicy};
use crate::tunnel::packet_def::{PEER_MANAGER_HEADER_SIZE, ZCPacket};
use bytes::{Buf, Bytes, BytesMut};
use tokio::net::{TcpListener, TcpSocket, UdpSocket};
use tokio_stream::StreamExt;
use tokio_util::io::{poll_read_buf, poll_write_buf};
use zerocopy::FromBytes as _;

pub fn ensure_remote_allowed(
    policy: &UnderlayPolicy,
    remote: SocketAddr,
) -> Result<(), TunnelError> {
    if let Some(rule) = policy.denied_ip_rule(remote.ip()) {
        return Err(TunnelError::UnderlayPolicyDenied(format!(
            "remote address {} matches denied CIDR {}",
            remote.ip(),
            rule
        )));
    }
    Ok(())
}

pub fn ensure_local_allowed(policy: &UnderlayPolicy, local: SocketAddr) -> Result<(), TunnelError> {
    if !policy.has_interface_rules() || policy.denied_ip_rule(local.ip()).is_some() {
        return ensure_local_allowed_on_interface(policy, local, None);
    }
    let interface = policy
        .has_interface_rules()
        .then(|| get_interface_name_by_ip(&local.ip()))
        .flatten();
    ensure_local_allowed_on_interface(policy, local, interface.as_deref())
}

/// The caller must resolve the interface in the socket's network namespace.
pub(crate) fn ensure_local_allowed_on_interface(
    policy: &UnderlayPolicy,
    local: SocketAddr,
    interface: Option<&str>,
) -> Result<(), TunnelError> {
    if let Some(rule) = policy.denied_ip_rule(local.ip()) {
        return Err(TunnelError::UnderlayPolicyDenied(format!(
            "local address {} matches denied CIDR {}",
            local.ip(),
            rule
        )));
    }
    if local.ip().is_unspecified() && policy.has_address_rules_for(local.ip()) {
        return Err(TunnelError::UnderlayPolicyDenied(format!(
            "wildcard local address {} is not permitted when underlay.addresses is set",
            local.ip()
        )));
    }
    if !local.ip().is_unspecified() && !policy.allows_local_ip(local.ip()) {
        return Err(TunnelError::UnderlayPolicyDenied(format!(
            "local address {} is not in underlay.addresses",
            local.ip()
        )));
    }
    if policy.has_interface_rules() {
        let interface = interface.ok_or_else(|| {
            TunnelError::UnderlayPolicyDenied(format!(
                "cannot prove the interface for local address {}",
                local.ip()
            ))
        })?;
        if let Some(rule) = policy.denied_interface_rule(interface) {
            return Err(TunnelError::UnderlayPolicyDenied(format!(
                "local address {} belongs to denied interface {}",
                local.ip(),
                rule
            )));
        }
    }
    Ok(())
}

fn underlay_source_affinity(local: IpAddr, remote: IpAddr) -> u32 {
    match (local, remote) {
        (IpAddr::V4(local), IpAddr::V4(remote)) => {
            (u32::from(local) ^ u32::from(remote)).leading_zeros()
        }
        (IpAddr::V6(local), IpAddr::V6(remote)) => {
            (u128::from(local) ^ u128::from(remote)).leading_zeros()
        }
        _ => 0,
    }
}

pub fn eligible_bind_addrs(
    policy: &UnderlayPolicy,
    bind_addrs: &[SocketAddr],
    remote: SocketAddr,
) -> Result<Vec<SocketAddr>, TunnelError> {
    // Snapshot OS interfaces once per call instead of dumping netlink/getifaddrs per bind addr.
    let interface_snapshot = policy
        .has_interface_rules()
        .then(|| network_interface::NetworkInterface::show().ok())
        .flatten();
    let mut eligible = bind_addrs
        .iter()
        .copied()
        .filter(|addr| {
            if addr.is_ipv4() != remote.is_ipv4() {
                return false;
            }
            if remote.ip().is_loopback() && !addr.ip().is_loopback() {
                return false;
            }
            if let IpAddr::V6(v6) = addr.ip()
                && v6.is_unicast_link_local()
                && !matches!(remote.ip(), IpAddr::V6(dst) if dst.is_unicast_link_local())
            {
                return false;
            }
            let interface = interface_snapshot
                .as_deref()
                .and_then(|ifaces| interface_name_in_snapshot(ifaces, &addr.ip()));
            policy.allows_local_endpoint(interface, addr.ip())
        })
        .collect::<Vec<_>>();
    let min_prefix = if remote.is_ipv4() { 16 } else { 32 };
    if policy.has_address_rules_for(remote.ip()) {
        // Explicit `underlay.addresses` priority order takes strict precedence.
        eligible.sort_by_key(|addr| policy.address_rank(addr.ip()).unwrap_or(usize::MAX));
    } else {
        // Only boost genuine same-subnet / on-link prefix matches (>= /16 v4 or /32 v6).
        // Accidental top-bit overlap across unrelated public/private ranges must never
        // reorder OS default-route or explicit `underlay.interfaces` priority.
        eligible.sort_by_key(|addr| {
            let prefix = underlay_source_affinity(addr.ip(), remote.ip());
            std::cmp::Reverse(if prefix >= min_prefix { prefix } else { 0 })
        });
    }
    // The affinity heuristic only chooses when unrestricted connections defer
    // to the kernel route. A strict policy needs an explicitly permitted local
    // bind even across unrelated prefixes (for example, a NAT uplink).
    if !policy.is_active() {
        eligible.retain(|addr| underlay_source_affinity(addr.ip(), remote.ip()) >= min_prefix);
    }

    if policy.is_active() && eligible.is_empty() {
        return Err(TunnelError::UnderlayPolicyDenied(format!(
            "no allowed local {} source address is available for {}",
            if remote.is_ipv4() { "IPv4" } else { "IPv6" },
            remote
        )));
    }

    Ok(eligible)
}

pub struct TunnelWrapper<R, W> {
    reader: Arc<Mutex<Option<R>>>,
    writer: Arc<Mutex<Option<W>>>,
    info: Option<TunnelInfo>,
    associate_data: Option<Box<dyn Any + Send + 'static>>,
    transport_binding: Option<TransportBinding>,
    transport_authenticated: bool,
    probe_guard: Option<Arc<super::ProbeGuard>>,
}

impl<R, W> TunnelWrapper<R, W> {
    pub fn new(reader: R, writer: W, info: Option<TunnelInfo>) -> Self {
        Self::new_with_associate_data(reader, writer, info, None)
    }

    pub fn new_with_associate_data(
        reader: R,
        writer: W,
        info: Option<TunnelInfo>,
        associate_data: Option<Box<dyn Any + Send + 'static>>,
    ) -> Self {
        TunnelWrapper {
            reader: Arc::new(Mutex::new(Some(reader))),
            writer: Arc::new(Mutex::new(Some(writer))),
            info,
            associate_data,
            transport_binding: None,
            transport_authenticated: false,
            probe_guard: None,
        }
    }

    pub fn new_with_transport_authentication(
        reader: R,
        writer: W,
        info: Option<TunnelInfo>,
        transport_authenticated: bool,
    ) -> Self {
        TunnelWrapper {
            reader: Arc::new(Mutex::new(Some(reader))),
            writer: Arc::new(Mutex::new(Some(writer))),
            info,
            associate_data: None,
            transport_binding: None,
            transport_authenticated,
            probe_guard: None,
        }
    }

    pub fn new_with_transport_binding(
        reader: R,
        writer: W,
        info: Option<TunnelInfo>,
        transport_binding: Option<TransportBinding>,
    ) -> Self {
        Self::new_with_transport_authentication_and_binding(
            reader,
            writer,
            info,
            false,
            transport_binding,
        )
    }

    pub fn new_with_transport_authentication_and_binding(
        reader: R,
        writer: W,
        info: Option<TunnelInfo>,
        transport_authenticated: bool,
        transport_binding: Option<TransportBinding>,
    ) -> Self {
        TunnelWrapper {
            reader: Arc::new(Mutex::new(Some(reader))),
            writer: Arc::new(Mutex::new(Some(writer))),
            info,
            associate_data: None,
            transport_binding,
            transport_authenticated,
            probe_guard: None,
        }
    }

    pub fn set_associate_data(&mut self, associate_data: Box<dyn Any + Send + 'static>) {
        self.associate_data = Some(associate_data);
    }

    pub(crate) fn with_probe_guard(mut self, guard: Arc<super::ProbeGuard>) -> Self {
        self.probe_guard = Some(guard);
        self
    }
}

impl<R, W> Tunnel for TunnelWrapper<R, W>
where
    R: ZCPacketStream + Send + 'static,
    W: ZCPacketSink + Send + Unpin + 'static,
{
    fn split(&self) -> SplitTunnel {
        let reader = self.reader.lock().unwrap().take().unwrap();
        let writer = self.writer.lock().unwrap().take().unwrap();
        (
            Box::pin(ScalarToBatchStream::new(reader)),
            Box::pin(ScalarToBatchSink::new(writer)),
        )
    }

    fn info(&self) -> Option<TunnelInfo> {
        self.info.clone()
    }

    fn transport_binding(&self) -> Option<TransportBinding> {
        self.transport_binding
    }

    fn is_transport_authenticated(&self) -> bool {
        self.transport_authenticated
    }

    fn probe_guard(&self) -> Option<Arc<super::ProbeGuard>> {
        self.probe_guard.clone()
    }
}

/// Holds a transport that already reads and writes owned packet batches.
pub struct BatchTunnelWrapper<R, W> {
    reader: Arc<Mutex<Option<R>>>,
    writer: Arc<Mutex<Option<W>>>,
    info: Option<TunnelInfo>,
    _associate_data: Option<Box<dyn Any + Send + 'static>>,
    transport_binding: Option<TransportBinding>,
    transport_authenticated: bool,
    receive_backpressure: Option<ReceiveBackpressure>,
    path_state: Option<Arc<super::TunnelPathState>>,
    probe_guard: Option<Arc<super::ProbeGuard>>,
    tcp_proxy: Option<Arc<super::stream_proxy::ProxyEndpoint>>,
}

impl<R, W> BatchTunnelWrapper<R, W> {
    pub fn new(reader: R, writer: W, info: Option<TunnelInfo>) -> Self {
        Self::new_with_transport_authentication_and_binding(reader, writer, info, false, None)
    }

    pub fn new_with_transport_authentication(
        reader: R,
        writer: W,
        info: Option<TunnelInfo>,
        transport_authenticated: bool,
    ) -> Self {
        Self::new_with_transport_authentication_and_binding(
            reader,
            writer,
            info,
            transport_authenticated,
            None,
        )
    }

    pub fn new_with_transport_authentication_and_binding(
        reader: R,
        writer: W,
        info: Option<TunnelInfo>,
        transport_authenticated: bool,
        transport_binding: Option<TransportBinding>,
    ) -> Self {
        Self {
            reader: Arc::new(Mutex::new(Some(reader))),
            writer: Arc::new(Mutex::new(Some(writer))),
            info,
            _associate_data: None,
            transport_binding,
            transport_authenticated,
            receive_backpressure: None,
            path_state: None,
            probe_guard: None,
            tcp_proxy: None,
        }
    }

    pub fn set_associate_data(&mut self, associate_data: Box<dyn Any + Send + 'static>) {
        self._associate_data = Some(associate_data);
    }

    pub fn with_receive_backpressure(mut self, signal: ReceiveBackpressure) -> Self {
        self.receive_backpressure = Some(signal);
        self
    }

    pub(crate) fn with_probe_guard(mut self, guard: Arc<super::ProbeGuard>) -> Self {
        self.probe_guard = Some(guard);
        self
    }

    pub(crate) fn with_tcp_proxy(
        mut self,
        proxy: Option<Arc<super::stream_proxy::ProxyEndpoint>>,
    ) -> Self {
        self.tcp_proxy = proxy;
        self
    }

    pub(crate) fn with_path_state(mut self, state: Arc<super::TunnelPathState>) -> Self {
        self.path_state = Some(state);
        self
    }
}

impl<R, W> Tunnel for BatchTunnelWrapper<R, W>
where
    R: PacketBatchStream + Send + 'static,
    W: PacketBatchSink + Send + 'static,
{
    fn split(&self) -> SplitTunnel {
        let reader = self.reader.lock().unwrap().take().unwrap();
        let writer = self.writer.lock().unwrap().take().unwrap();
        (Box::pin(reader), Box::pin(writer))
    }

    fn info(&self) -> Option<TunnelInfo> {
        self.path_state
            .as_ref()
            .map(|state| state.info.read().clone())
            .or_else(|| self.info.clone())
    }

    fn path_state(&self) -> Option<Arc<super::TunnelPathState>> {
        self.path_state.clone()
    }

    fn transport_binding(&self) -> Option<TransportBinding> {
        self.transport_binding
    }

    fn is_transport_authenticated(&self) -> bool {
        self.transport_authenticated
    }

    fn receive_backpressure(&self) -> Option<ReceiveBackpressure> {
        self.receive_backpressure.clone()
    }

    fn probe_guard(&self) -> Option<Arc<super::ProbeGuard>> {
        self.probe_guard.clone()
    }

    fn tcp_proxy(&self) -> Option<Arc<super::stream_proxy::ProxyEndpoint>> {
        self.tcp_proxy.clone()
    }
}

// a length delimited codec for async reader
pin_project! {
    pub struct FramedReader<R> {
        #[pin]
        reader: R,
        buf: BytesMut,
        max_packet_size: usize,
        associate_data: Option<Box<dyn Any + Send + 'static>>,
        error: Option<TunnelError>,
    }
}

impl<R> FramedReader<R> {
    pub fn new(reader: R, max_packet_size: usize) -> Self {
        Self::new_with_associate_data(reader, max_packet_size, None)
    }

    pub fn new_with_initial_capacity(
        reader: R,
        max_packet_size: usize,
        initial_capacity: usize,
    ) -> Self {
        Self::new_with_associate_data_and_initial_capacity(
            reader,
            max_packet_size,
            initial_capacity,
            None,
        )
    }

    pub fn new_with_associate_data(
        reader: R,
        max_packet_size: usize,
        associate_data: Option<Box<dyn Any + Send + 'static>>,
    ) -> Self {
        Self::new_with_associate_data_and_initial_capacity(
            reader,
            max_packet_size,
            max_packet_size,
            associate_data,
        )
    }

    fn new_with_associate_data_and_initial_capacity(
        reader: R,
        max_packet_size: usize,
        initial_capacity: usize,
        associate_data: Option<Box<dyn Any + Send + 'static>>,
    ) -> Self {
        FramedReader {
            reader,
            buf: BytesMut::with_capacity(initial_capacity.min(max_packet_size)),
            max_packet_size,
            associate_data,
            error: None,
        }
    }

    pub(crate) fn extract_one_packet(
        buf: &mut BytesMut,
        max_packet_size: usize,
    ) -> Option<Result<ZCPacket, TunnelError>> {
        if buf.len() < TCP_TUNNEL_HEADER_SIZE {
            // header is not complete
            return None;
        }

        let header = TCPTunnelHeader::ref_from_prefix(&buf[..]).unwrap();
        let body_len = header.len.get() as usize;
        if body_len > max_packet_size {
            // body is too long
            return Some(Err(TunnelError::InvalidPacket("body too long".to_string())));
        }

        if body_len < PEER_MANAGER_HEADER_SIZE {
            return Some(Err(TunnelError::InvalidPacket(
                "body too short".to_string(),
            )));
        }

        let frame_len = match TCP_TUNNEL_HEADER_SIZE.checked_add(body_len) {
            Some(frame_len) => frame_len,
            None => {
                return Some(Err(TunnelError::InvalidPacket(
                    "framed packet length overflow".to_string(),
                )));
            }
        };
        if buf.len() < frame_len {
            // body is not complete
            return None;
        }

        // extract one packet
        let packet_buf = buf.split_to(frame_len);
        Some(Ok(ZCPacket::new_from_buf(packet_buf, ZCPacketType::TCP)))
    }
}

impl<R> Stream for FramedReader<R>
where
    R: AsyncRead + Send + 'static + Unpin,
{
    type Item = StreamItem;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let mut self_mut = self.project();

        loop {
            if let Some(e) = self_mut.error.as_ref() {
                tracing::warn!("poll_next on a failed FramedReader, {:?}", e);
                return Poll::Ready(None);
            }

            if let Some(packet) = Self::extract_one_packet(self_mut.buf, *self_mut.max_packet_size)
            {
                if let Err(TunnelError::InvalidPacket(msg)) = packet.as_ref() {
                    self_mut
                        .error
                        .replace(TunnelError::InvalidPacket(msg.clone()));
                }
                return Poll::Ready(Some(packet));
            }

            let frame_capacity = self_mut
                .max_packet_size
                .saturating_add(TCP_TUNNEL_HEADER_SIZE);
            reserve_buf(
                self_mut.buf,
                frame_capacity,
                frame_capacity.saturating_mul(2),
            );

            match ready!(poll_read_buf(self_mut.reader.as_mut(), cx, self_mut.buf)) {
                Ok(0) => {
                    if !self_mut.buf.is_empty() {
                        self_mut
                            .error
                            .replace(TunnelError::InvalidPacket("truncated frame".to_owned()));
                        return Poll::Ready(Some(Err(TunnelError::InvalidPacket(
                            "truncated frame".to_owned(),
                        ))));
                    }
                    return Poll::Ready(None);
                }
                Ok(_) => {}
                Err(e) => {
                    return Poll::Ready(Some(Err(TunnelError::IOError(e))));
                }
            }
        }
    }
}

pub trait ZCPacketToBytes {
    fn zcpacket_into_bytes(&self, zc_packet: ZCPacket) -> Result<Bytes, TunnelError>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct TcpZCPacketToBytes {
    max_frame_size: Option<usize>,
}

impl TcpZCPacketToBytes {
    /// Limit framed body size to bound receive allocation.
    pub fn with_max_frame_size(max_frame_size: usize) -> Self {
        Self {
            max_frame_size: Some(max_frame_size),
        }
    }
}

impl ZCPacketToBytes for TcpZCPacketToBytes {
    fn zcpacket_into_bytes(&self, item: ZCPacket) -> Result<Bytes, TunnelError> {
        let mut item = item.convert_type(ZCPacketType::TCP);

        let tcp_len = PEER_MANAGER_HEADER_SIZE
            .checked_add(item.payload_len())
            .ok_or_else(|| {
                TunnelError::InvalidPacket("framed packet length overflow".to_string())
            })?;
        if self.max_frame_size.is_some_and(|maximum| tcp_len > maximum) {
            return Err(TunnelError::InvalidPacket(
                "framed packet exceeds configured limit".to_string(),
            ));
        }
        let Some(header) = item.mut_tcp_tunnel_header() else {
            return Err(TunnelError::InvalidPacket("packet too short".to_string()));
        };
        let tcp_len = u32::try_from(tcp_len).map_err(|_| {
            TunnelError::InvalidPacket("framed packet exceeds the 32-bit length".to_string())
        })?;
        header.len.set(tcp_len);

        Ok(item.into_bytes())
    }
}

pin_project! {
    pub struct FramedWriter<W, C> {
        #[pin]
        writer: W,
        sending_bufs: BufList<Bytes>,
        associate_data: Option<Box<dyn Any + Send + 'static>>,
        max_buffer_count: usize,

        converter: C,
    }
}

impl<W, C> FramedWriter<W, C> {
    fn max_buffer_count(&self) -> usize {
        self.max_buffer_count
    }
}

impl<W> FramedWriter<W, TcpZCPacketToBytes> {
    pub fn new(writer: W) -> Self {
        Self::new_with_associate_data(writer, None)
    }

    pub fn new_with_associate_data(
        writer: W,
        associate_data: Option<Box<dyn Any + Send + 'static>>,
    ) -> Self {
        FramedWriter {
            writer,
            sending_bufs: BufList::new(),
            associate_data,
            max_buffer_count: 64,
            converter: TcpZCPacketToBytes::default(),
        }
    }
}

impl<W, C: ZCPacketToBytes + Send + 'static> FramedWriter<W, C> {
    pub fn new_with_converter(writer: W, converter: C) -> Self {
        Self::new_with_converter_and_associate_data(writer, converter, None)
    }

    pub fn new_with_converter_and_max_buffer_count(
        writer: W,
        converter: C,
        max_buffer_count: usize,
    ) -> Self {
        assert!(max_buffer_count > 0);
        FramedWriter {
            writer,
            sending_bufs: BufList::new(),
            associate_data: None,
            max_buffer_count,
            converter,
        }
    }

    pub fn new_with_converter_and_associate_data(
        writer: W,
        converter: C,
        associate_data: Option<Box<dyn Any + Send + 'static>>,
    ) -> Self {
        FramedWriter {
            writer,
            sending_bufs: BufList::new(),
            associate_data,
            max_buffer_count: 64,
            converter,
        }
    }
}

impl<W, C> Sink<SinkItem> for FramedWriter<W, C>
where
    W: AsyncWrite + Send + 'static,
    C: ZCPacketToBytes + Send + 'static,
{
    type Error = TunnelError;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        let max_buffer_count = self.max_buffer_count();
        if self.sending_bufs.bufs_cnt() >= max_buffer_count {
            self.as_mut().poll_flush(cx)
        } else {
            tracing::trace!(bufs_cnt = self.sending_bufs.bufs_cnt(), "ready to send");
            Poll::Ready(Ok(()))
        }
    }

    fn start_send(self: Pin<&mut Self>, mut item: ZCPacket) -> Result<(), Self::Error> {
        if let Some(feedback) = item.queue_feedback.take() {
            feedback.clear();
        }
        let pinned = self.project();
        pinned
            .sending_bufs
            .push(pinned.converter.zcpacket_into_bytes(item)?);

        Ok(())
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let mut pinned = self.project();
        let mut remaining = pinned.sending_bufs.remaining();
        while remaining != 0 {
            let n = ready!(poll_write_buf(
                pinned.writer.as_mut(),
                cx,
                pinned.sending_bufs
            ))?;
            if n == 0 {
                return Poll::Ready(Err(TunnelError::IOError(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to \
                     write frame to transport",
                ))));
            }
            remaining -= n;
        }

        tracing::trace!(?remaining, "flushed");

        // Try flushing the underlying IO
        ready!(pinned.writer.poll_flush(cx))?;

        Poll::Ready(Ok(()))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        ready!(self.as_mut().poll_flush(cx))?;
        ready!(self.project().writer.poll_shutdown(cx))?;

        Poll::Ready(Ok(()))
    }
}

pub(crate) fn interface_name_in_snapshot<'a>(
    ifaces: &'a [network_interface::NetworkInterface],
    local_ip: &IpAddr,
) -> Option<&'a str> {
    if local_ip.is_unspecified() || local_ip.is_multicast() {
        return None;
    }
    for iface in ifaces {
        for addr in &iface.addr {
            if addr.ip() == *local_ip {
                return Some(iface.name.as_str());
            }
        }
    }
    None
}

pub(crate) fn get_interface_name_by_ip(local_ip: &IpAddr) -> Option<String> {
    if local_ip.is_unspecified() || local_ip.is_multicast() {
        return None;
    }
    let ifaces = network_interface::NetworkInterface::show().ok()?;
    if let Some(name) = interface_name_in_snapshot(&ifaces, local_ip) {
        return Some(name.to_owned());
    }

    tracing::error!(?local_ip, "can not find interface name by ip");
    None
}

/// Return the first successful attempt and cancel the remaining attempts.
///
/// A failed attempt leaves the other attempts active.
/// If all attempts fail, return the last completed error. An empty set returns shutdown.
pub(crate) async fn wait_for_connect_futures<Fut, Ret, E>(
    mut futures: FuturesUnordered<Fut>,
) -> Result<Ret, TunnelError>
where
    Fut: Future<Output = Result<Ret, E>> + Send,
    E: std::error::Error + Into<TunnelError> + Send + 'static,
{
    let mut last_err = None;

    while let Some(attempt) = futures.next().await {
        match attempt {
            Ok(connection) => return Ok(connection),
            Err(error) => last_err = Some(error.into()),
        }
    }

    Err(last_err.unwrap_or(TunnelError::Shutdown))
}

// region bind

pub trait Bindable: Sized {
    const TYPE: socket2::Type;
    const PROTOCOL: Option<socket2::Protocol>;

    fn finalize(socket: socket2::Socket) -> Result<Self, TunnelError>;
}

impl Bindable for TcpSocket {
    const TYPE: socket2::Type = socket2::Type::STREAM;
    const PROTOCOL: Option<socket2::Protocol> = Some(socket2::Protocol::TCP);

    fn finalize(socket: socket2::Socket) -> Result<Self, TunnelError> {
        let socket = TcpSocket::from_std_stream(socket.into());

        if let Err(error) = socket.set_nodelay(true) {
            tracing::warn!(?error, "set_nodelay failed for tcp socket");
        }

        Ok(socket)
    }
}

impl Bindable for TcpListener {
    const TYPE: socket2::Type = socket2::Type::STREAM;
    const PROTOCOL: Option<socket2::Protocol> = Some(socket2::Protocol::TCP);

    fn finalize(socket: socket2::Socket) -> Result<Self, TunnelError> {
        Ok(TcpSocket::finalize(socket)?.listen(1024)?)
    }
}

impl Bindable for UdpSocket {
    const TYPE: socket2::Type = socket2::Type::DGRAM;
    const PROTOCOL: Option<socket2::Protocol> = Some(socket2::Protocol::UDP);

    fn finalize(socket: socket2::Socket) -> Result<Self, TunnelError> {
        size_plain_udp_socket_buffers(&socket);
        Ok(UdpSocket::from_std(socket.into())?)
    }
}

impl Bindable for std::net::UdpSocket {
    const TYPE: socket2::Type = socket2::Type::DGRAM;
    const PROTOCOL: Option<socket2::Protocol> = Some(socket2::Protocol::UDP);

    fn finalize(socket: socket2::Socket) -> Result<Self, TunnelError> {
        // The owner selects the buffer policy before registering asynchronous I/O.
        Ok(socket.into())
    }
}

// Bulk dataplane bursts overflow the kernel default (~200 KiB on Linux) between
// userspace recv calls, silently dropping control packets and feeding false
// liveness timeouts. Size buffers to match the QUIC transport.
const PLAIN_UDP_SOCKET_BUFFER_BYTES: usize = 7 * 1024 * 1024;

#[cfg(target_os = "linux")]
fn force_linux_socket_buffer(
    socket: &socket2::Socket,
    option: nix::libc::c_int,
    target: usize,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let target = nix::libc::c_int::try_from(target).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "socket buffer target exceeds Linux c_int",
        )
    })?;
    let result = unsafe {
        nix::libc::setsockopt(
            socket.as_raw_fd(),
            nix::libc::SOL_SOCKET,
            option,
            (&target as *const nix::libc::c_int).cast(),
            std::mem::size_of_val(&target) as nix::libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub(crate) fn size_tcp_socket_buffers(#[allow(unused_variables)] socket: &socket2::Socket) {
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("LOWTIER_ENABLE_TCP_LARGE_BUFFERS").is_none() {
            return;
        }
        const TARGET: usize = 32 * 1024 * 1024;
        for (index, path) in ["/proc/sys/net/ipv4/tcp_rmem", "/proc/sys/net/ipv4/tcp_wmem"]
            .into_iter()
            .enumerate()
        {
            let Some(automatic) = std::fs::read_to_string(path)
                .ok()
                .and_then(|value| value.split_whitespace().last()?.parse::<usize>().ok())
            else {
                continue;
            };
            let target = TARGET.max(automatic.div_ceil(2));
            let option = if index == 0 {
                nix::libc::SO_RCVBUFFORCE
            } else {
                nix::libc::SO_SNDBUFFORCE
            };
            if force_linux_socket_buffer(socket, option, target).is_ok() {
                continue;
            }
            // Explicit buffers disable autotuning. Probe separately so a small
            // net.core limit cannot lock an unprivileged tunnel below its ceiling.
            let Ok(probe) = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            ) else {
                continue;
            };
            let reported = if index == 0 {
                probe
                    .set_recv_buffer_size(target)
                    .and_then(|()| probe.recv_buffer_size())
            } else {
                probe
                    .set_send_buffer_size(target)
                    .and_then(|()| probe.send_buffer_size())
            };
            if reported.is_ok_and(|bytes| bytes / 2 >= target) {
                let result = if index == 0 {
                    socket.set_recv_buffer_size(target)
                } else {
                    socket.set_send_buffer_size(target)
                };
                if let Err(error) = result {
                    tracing::warn!(?error, "failed to increase the TCP socket buffer");
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn reported_plain_udp_buffer_meets_target(reported: Option<usize>, target: usize) -> bool {
    let Some(reported) = reported else {
        return false;
    };
    #[cfg(target_os = "linux")]
    // Linux doubles the value for bookkeeping before reporting it.
    return reported >= target.saturating_mul(2);
    #[cfg(not(target_os = "linux"))]
    return reported >= target;
}

fn size_plain_udp_socket_buffers(socket: &socket2::Socket) {
    let socket_ref = socket2::SockRef::from(socket);
    let target = PLAIN_UDP_SOCKET_BUFFER_BYTES;
    if let Err(error) = socket_ref.set_recv_buffer_size(target) {
        tracing::warn!(
            ?error,
            target,
            "failed to increase the plain UDP receive buffer"
        );
    }
    if let Err(error) = socket_ref.set_send_buffer_size(target) {
        tracing::warn!(
            ?error,
            target,
            "failed to increase the plain UDP send buffer"
        );
    }

    #[cfg(target_os = "linux")]
    {
        let mut recv_reported = socket_ref.recv_buffer_size().ok();
        let mut send_reported = socket_ref.send_buffer_size().ok();
        if !reported_plain_udp_buffer_meets_target(recv_reported, target) {
            match force_linux_socket_buffer(socket, nix::libc::SO_RCVBUFFORCE, target) {
                Ok(()) => recv_reported = socket_ref.recv_buffer_size().ok(),
                Err(error) => tracing::debug!(
                    ?error,
                    target,
                    "SO_RCVBUFFORCE is unavailable for the plain UDP socket"
                ),
            }
        }
        if !reported_plain_udp_buffer_meets_target(send_reported, target) {
            match force_linux_socket_buffer(socket, nix::libc::SO_SNDBUFFORCE, target) {
                Ok(()) => send_reported = socket_ref.send_buffer_size().ok(),
                Err(error) => tracing::debug!(
                    ?error,
                    target,
                    "SO_SNDBUFFORCE is unavailable for the plain UDP socket"
                ),
            }
        }
        if !reported_plain_udp_buffer_meets_target(recv_reported, target)
            || !reported_plain_udp_buffer_meets_target(send_reported, target)
        {
            tracing::info!(
                ?recv_reported,
                ?send_reported,
                target,
                "plain UDP socket buffers below target (clamped by the operating system)"
            );
        }
    }
}

fn setup_socket2_ext(
    socket2_socket: &socket2::Socket,
    bind_addr: &SocketAddr,
    #[allow(unused_variables)] bind_dev: Option<String>,
    only_v6: bool,
    socket_mark: Option<u32>,
    reuse_port: bool,
    reuse_address: Option<bool>,
) -> Result<(), TunnelError> {
    #[cfg(target_os = "windows")]
    {
        let is_udp = matches!(socket2_socket.r#type()?, socket2::Type::DGRAM);
        crate::arch::windows::setup_socket_for_win(socket2_socket, bind_addr, bind_dev, is_udp)?;
    }

    if bind_addr.is_ipv6() {
        socket2_socket.set_only_v6(only_v6)?;
    }

    socket2_socket.set_nonblocking(true)?;
    socket2_socket
        .set_reuse_address(reuse_address.unwrap_or(!cfg!(target_os = "windows") || reuse_port))?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    if reuse_port {
        socket2_socket.set_reuse_port(true)?;
    }
    #[cfg(not(all(unix, not(target_os = "solaris"), not(target_os = "illumos"))))]
    let _ = reuse_port;

    // SO_MARK must be set before bind() so the kernel applies the mark to
    // any source-address selection bind() triggers on unspecified binds.
    // Accepted child sockets inherit the mark from the listener on Linux.
    apply_socket_mark(socket2_socket, socket_mark)?;

    if let Err(e) = socket2_socket.bind(&socket2::SockAddr::from(*bind_addr)) {
        if bind_addr.is_ipv4() {
            return Err(e.into());
        } else {
            tracing::warn!(?e, "bind failed, do not return error for ipv6");
        }
    }

    if bind_addr.ip().is_unspecified() {
        return Ok(());
    }

    // linux/mac does not use interface of bind_addr to send packet, so we need to bind device
    // win can handle this with bind correctly
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    if let Some(dev_name) = bind_dev {
        let name = std::ffi::CString::new(dev_name.as_str()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid interface name")
        })?;
        // if_nametoindex requires a terminated C string. Index zero would remove the binding.
        let dev_idx = unsafe { nix::libc::if_nametoindex(name.as_ptr()) };
        let dev_idx =
            std::num::NonZeroU32::new(dev_idx).ok_or_else(std::io::Error::last_os_error)?;
        tracing::trace!(?dev_idx, ?dev_name, "bind device");
        if bind_addr.is_ipv4() {
            socket2_socket.bind_device_by_index_v4(Some(dev_idx))?;
        } else {
            socket2_socket.bind_device_by_index_v6(Some(dev_idx))?;
        }
    }

    #[cfg(any(target_os = "fuchsia", target_os = "linux"))]
    if let Some(dev_name) = bind_dev {
        tracing::trace!(dev_name = ?dev_name, "bind device");
        socket2_socket.bind_device(Some(dev_name.as_bytes()))?;
    }

    Ok(())
}

/// Apply Linux SO_MARK (a.k.a. fwmark) to a `socket2::Socket`. `None` leaves
/// SO_MARK untouched (kernel default 0); `Some(mark)` applies that exact value
/// — including `Some(0)`, which is a legitimate mark. On non-Linux platforms
/// this is unconditionally a no-op.
///
/// Exposed so the WebSocket default-bind path can apply the same mark.
pub fn apply_socket_mark(
    socket: &socket2::Socket,
    socket_mark: Option<u32>,
) -> Result<(), TunnelError> {
    #[cfg(any(target_os = "fuchsia", target_os = "linux"))]
    if let Some(mark) = socket_mark {
        tracing::trace!(socket_mark = mark, "set SO_MARK on socket");
        socket.set_mark(mark)?;
    }
    #[cfg(not(any(target_os = "fuchsia", target_os = "linux")))]
    {
        let _ = (socket, socket_mark);
    }
    Ok(())
}

#[derive(Debug, Default, Clone)]
pub enum BindDev {
    #[default]
    Auto,
    Disabled,
    Custom(String),
}

impl From<String> for BindDev {
    fn from(value: String) -> Self {
        if value.is_empty() {
            Self::Disabled
        } else {
            Self::Custom(value)
        }
    }
}

impl From<&str> for BindDev {
    fn from(value: &str) -> Self {
        value.to_string().into()
    }
}

/// Binds a socket to a specific address and optionally a network interface.
///
/// This function creates a new socket, applies specific configurations (such as
/// binding to a device or setting IPv6-only flags), and finalizes it into the
/// requested [`Bindable`] type.
///
/// # Arguments
///
/// * `addr` - The `SocketAddr` to bind the socket to.
/// * `dev` - The name of the network interface to bind to:
///   * **(default) `BindDev::Auto`**: Enables **auto-discovery**. The function will attempt to automatically
///     resolve the interface name associated with the provided `addr.ip()`.
///   * **empty string or `BindDev::Disabled`**: **Disables** auto-discovery and
///     explicitly chooses **not** to bind to any specific device. The routing will be
///     left entirely to the OS.
///   * **non-empty string or `BindDev::Custom(..)`**: Skips auto-discovery and explicitly binds to
///     the specified interface.
/// * `net_ns` - An optional network namespace to switch into before creating the socket.
/// * `only_v6` - If `true`, sets the `IPV6_V6ONLY` flag on the socket.
///
/// # Errors
///
/// Returns a [`TunnelError`] if socket creation, configuration, or finalization fails.
#[builder]
pub fn bind<B: Bindable>(
    addr: SocketAddr,
    #[builder(default, into)] dev: BindDev,
    net_ns: Option<NetNS>,
    #[builder(default)] only_v6: bool,
    /// Linux SO_MARK (fwmark) to apply to the socket. `None` leaves SO_MARK
    /// untouched; `Some(mark)` applies that exact value, including `Some(0)`.
    socket_mark: Option<u32>,
    /// Reserve one TCP source port for listening, STUN, and simultaneous open.
    #[builder(default)]
    reuse_port: bool,
    /// Disable address reuse when reserving an observed, locally assigned mapped port.
    reuse_address: Option<bool>,
) -> Result<B, TunnelError> {
    let _g = net_ns.map(|n| n.guard());
    let dev = match dev {
        BindDev::Auto => get_interface_name_by_ip(&addr.ip()),
        BindDev::Disabled => None,
        BindDev::Custom(s) => Some(s),
    };
    let socket = socket2::Socket::new(socket2::Domain::for_address(addr), B::TYPE, B::PROTOCOL)?;
    setup_socket2_ext(
        &socket,
        &addr,
        dev,
        only_v6,
        socket_mark,
        reuse_port,
        reuse_address,
    )?;
    B::finalize(socket)
}

pub fn reserve_buf(buf: &mut BytesMut, min_size: usize, max_size: usize) {
    if buf.capacity() < min_size {
        buf.reserve(max_size);
    }
}

// endregion

pub mod tests {
    use atomic_shim::AtomicU64;
    use std::{sync::Arc, time::Instant};

    use futures::{Future, SinkExt, StreamExt};
    use tokio_util::bytes::{BufMut, Bytes, BytesMut};

    use crate::{
        common::netns::NetNS,
        tunnel::{
            Tunnel, TunnelConnector, TunnelListener, batch::PacketBatch, packet_def::ZCPacket,
        },
    };

    #[cfg(test)]
    use crate::common::underlay_policy::UnderlayPolicy;

    #[cfg(test)]
    use crate::tunnel::TunnelError;

    #[cfg(test)]
    #[tokio::test]
    async fn framed_reader_accepts_split_reads_and_rejects_truncated_frames() {
        use tokio::io::AsyncWriteExt as _;

        let (mut writer, reader) = tokio::io::duplex(3);
        let payload = b"frame";
        let body_len = super::PEER_MANAGER_HEADER_SIZE + payload.len();
        let header = (body_len as u32).to_le_bytes();
        let mut reader = super::FramedReader::new_with_initial_capacity(reader, 1024, 0);
        tokio::join!(
            async {
                writer.write_all(&header).await.unwrap();
                writer
                    .write_all(&[0; super::PEER_MANAGER_HEADER_SIZE])
                    .await
                    .unwrap();
                writer.write_all(payload).await.unwrap();
                writer.write_all(&header[..2]).await.unwrap();
                writer.shutdown().await.unwrap();
            },
            async {
                assert_eq!(reader.next().await.unwrap().unwrap().payload(), payload);
                assert!(
                    matches!(reader.next().await, Some(Err(TunnelError::InvalidPacket(message))) if message == "truncated frame")
                );
                assert!(reader.next().await.is_none());
            },
        );
    }

    #[cfg(test)]
    #[test]
    fn strict_underlay_keeps_a_permitted_routed_ipv4_source() {
        let policy = UnderlayPolicy::new(&[], &["100.64.0.0/10".to_owned()]).unwrap();
        let physical = "10.44.0.12:0".parse().unwrap();
        let tailscale = "100.64.0.2:0".parse().unwrap();
        let remote = "203.0.113.32:15390".parse().unwrap();
        let actual = super::eligible_bind_addrs(&policy, &[tailscale, physical], remote).unwrap();
        assert_eq!(actual, vec![physical]);
    }

    #[cfg(test)]
    #[test]
    fn strict_underlay_rejects_an_empty_permitted_source_set() {
        let policy = UnderlayPolicy::new(&[], &["100.64.0.0/10".to_owned()]).unwrap();
        let remote = "203.0.113.32:15390".parse().unwrap();
        for sources in [
            vec![],
            vec!["100.64.0.2:0".parse().unwrap()],
            vec!["[::1]:0".parse().unwrap()],
        ] {
            assert!(matches!(
                super::eligible_bind_addrs(&policy, &sources, remote),
                Err(TunnelError::UnderlayPolicyDenied(_))
            ));
        }
    }

    #[cfg(test)]
    #[test]
    fn strict_underlay_preserves_primary_order_over_unrelated_public_bit_overlap() {
        let policy = UnderlayPolicy::new(&[], &["100.64.0.0/10".to_owned()]).unwrap();
        let primary_wan = "203.0.113.23:0".parse().unwrap();
        let backup_pppoe = "192.0.2.20:0".parse().unwrap();
        let warp = "172.16.0.2:0".parse().unwrap();
        // 198.51.100.84 shares 4 leading bits with 172.16.0.2, and 203.0.113.28
        // shares 3 leading bits with 192.0.2.20, yet neither is on-link (< /16).
        for remote in ["198.51.100.84:14192", "203.0.113.28:14192"] {
            let actual = super::eligible_bind_addrs(
                &policy,
                &[primary_wan, backup_pppoe, warp],
                remote.parse().unwrap(),
            )
            .unwrap();
            assert_eq!(actual, vec![primary_wan, backup_pppoe, warp], "{remote}");
        }
        // Genuine same-subnet (/16+) still takes precedence for LAN peers.
        let lan_remote = "10.44.0.1:14192".parse().unwrap();
        assert_eq!(
            super::eligible_bind_addrs(&policy, &[backup_pppoe, primary_wan], lan_remote).unwrap(),
            vec![primary_wan, backup_pppoe]
        );
    }

    #[cfg(test)]
    #[test]
    fn unrestricted_off_link_ipv4_still_uses_kernel_source_selection() {
        let policy = UnderlayPolicy::default();
        let physical = "10.44.0.12:0".parse().unwrap();
        let remote = "203.0.113.32:15390".parse().unwrap();
        assert!(
            super::eligible_bind_addrs(&policy, &[physical], remote)
                .unwrap()
                .is_empty()
        );
    }

    #[cfg(test)]
    #[test]
    fn unrestricted_off_link_ipv6_uses_kernel_source_selection() {
        let policy = UnderlayPolicy::default();
        let lan_v6 = "[fd7a:115c:a1e0::1]:0".parse().unwrap();
        let link_local = "[fe80::1]:0".parse().unwrap();
        let remote_global = "[2001:db8:abcd::1]:11012".parse().unwrap();
        let remote_loopback = "[::1]:11012".parse().unwrap();
        assert!(
            super::eligible_bind_addrs(&policy, &[lan_v6, link_local], remote_global)
                .unwrap()
                .is_empty()
        );
        assert!(
            super::eligible_bind_addrs(&policy, &[lan_v6, link_local], remote_loopback)
                .unwrap()
                .is_empty()
        );
        let on_link = "[2001:db8:1111::2]:0".parse().unwrap();
        assert_eq!(
            super::eligible_bind_addrs(&policy, &[lan_v6, on_link], remote_global).unwrap(),
            vec![on_link]
        );
    }

    #[cfg(all(test, target_os = "linux"))]
    #[tokio::test]
    async fn tcp_socket_buffers_are_inherited_without_shrinking() {
        let listener = super::bind::<tokio::net::TcpSocket>()
            .addr("127.0.0.1:0".parse().unwrap())
            .call()
            .unwrap();
        let socket = socket2::SockRef::from(&listener);
        let before = (
            socket.recv_buffer_size().unwrap(),
            socket.send_buffer_size().unwrap(),
        );
        super::size_tcp_socket_buffers(&socket);
        let after = (
            socket.recv_buffer_size().unwrap(),
            socket.send_buffer_size().unwrap(),
        );
        assert!(after.0 >= before.0);
        assert!(after.1 >= before.1);
        drop(socket);
        let listener = listener.listen(1024).unwrap();
        let (client, accepted) = tokio::join!(
            tokio::net::TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        );
        let _client = client.unwrap();
        let (accepted, _) = accepted.unwrap();
        let accepted = socket2::SockRef::from(&accepted);
        assert!(accepted.recv_buffer_size().unwrap() >= after.0);
        assert!(accepted.send_buffer_size().unwrap() >= after.1);
        println!("TCP socket buffers: before={before:?}, after={after:?}");
    }

    pub async fn _tunnel_echo_server(tunnel: Box<dyn super::Tunnel>, once: bool) {
        let (mut recv, mut send) = tunnel.split();

        if !once {
            while let Some(item) = recv.next().await {
                let Ok(msg) = item else {
                    continue;
                };
                tracing::debug!(?msg, "recv a msg, try echo back");
                if send.send(msg).await.is_err() {
                    break;
                }
            }
        } else {
            let Some(ret) = recv.next().await else {
                panic!("recv error");
            };

            if ret.is_err() {
                tracing::debug!(?ret, "recv error");
                return;
            }

            let res = ret.unwrap();
            tracing::debug!(?res, "recv a msg, try echo back");
            send.send(res).await.unwrap();
        }
        let _ = send.flush().await;
        let _ = send.close().await;

        tracing::warn!("echo server exit...");
    }

    pub(crate) async fn _tunnel_pingpong<L, C>(listener: L, connector: C)
    where
        L: TunnelListener + Send + Sync + 'static,
        C: TunnelConnector + Send + Sync + 'static,
    {
        _tunnel_pingpong_netns_with_timeout(
            listener,
            connector,
            NetNS::new(None),
            NetNS::new(None),
            "12345678abcdefg".as_bytes().to_vec(),
            // only used by tunnel test, so set a long timeout
            tokio::time::Duration::from_secs(5),
        )
        .await
        .unwrap();
    }

    async fn _tunnel_pingpong_netns<L, C>(
        mut listener: L,
        mut connector: C,
        l_netns: NetNS,
        c_netns: NetNS,
        buf: Vec<u8>,
    ) where
        L: TunnelListener + Send + Sync + 'static,
        C: TunnelConnector + Send + Sync + 'static,
    {
        l_netns
            .run_async(|| async {
                listener.listen().await.unwrap();
            })
            .await;

        let lis = tokio::spawn(async move {
            let ret = listener.accept().await.unwrap();
            println!("accept: {:?}", ret.info());
            assert_eq!(
                url::Url::from(ret.info().unwrap().local_addr.unwrap()),
                listener.local_url()
            );
            _tunnel_echo_server(ret, false).await
        });

        let tunnel = c_netns.run_async(|| connector.connect()).await.unwrap();
        println!("connect: {:?}", tunnel.info());

        assert_eq!(
            url::Url::from(tunnel.info().unwrap().remote_addr.unwrap()),
            connector.remote_url(),
        );

        let (mut recv, mut send) = tunnel.split();

        send.send(PacketBatch::singleton(ZCPacket::new_with_payload(
            buf.as_slice(),
        )))
        .await
        .unwrap();

        let ret = tokio::time::timeout(tokio::time::Duration::from_secs(1), recv.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .pop_singleton()
            .expect("the ping response contains one packet");
        println!("echo back: {:?}", ret);
        assert_eq!(ret.payload(), Bytes::from(buf));

        send.close().await.unwrap();
        // Half-closing the sink keeps a hybrid tunnel connection alive. Drop
        // both halves so the peer observes the full close before we wait for
        // the listener to finish.
        drop(send);
        drop(recv);

        let ret = tokio::time::timeout(tokio::time::Duration::from_secs(1), lis).await;
        assert!(ret.is_ok());
    }

    pub(crate) async fn _tunnel_pingpong_netns_with_timeout<L, C>(
        listener: L,
        connector: C,
        l_netns: NetNS,
        c_netns: NetNS,
        buf: Vec<u8>,
        timeout: std::time::Duration,
    ) -> Result<(), anyhow::Error>
    where
        L: TunnelListener + Send + Sync + 'static,
        C: TunnelConnector + Send + Sync + 'static,
    {
        let handle = tokio::spawn(async move {
            _tunnel_pingpong_netns(listener, connector, l_netns, c_netns, buf).await;
        });

        match tokio::time::timeout(timeout, handle).await {
            Ok(join_res) => match join_res {
                Ok(_) => Ok(()),
                Err(join_err) => {
                    if join_err.is_panic() {
                        let payload = join_err.into_panic();
                        let msg = match payload.downcast::<String>() {
                            Ok(s) => *s,
                            Err(payload) => match payload.downcast::<&str>() {
                                Ok(s) => (*s).to_string(),
                                Err(_) => "non-string panic payload".to_string(),
                            },
                        };
                        Err(anyhow::anyhow!("task panicked: {}", msg))
                    } else {
                        Err(anyhow::anyhow!("task cancelled"))
                    }
                }
            },
            Err(elapsed) => Err(elapsed.into()),
        }
    }

    pub(crate) async fn _tunnel_bench<L, C>(listener: L, connector: C)
    where
        L: TunnelListener + Send + Sync + 'static,
        C: TunnelConnector + Send + Sync + 'static,
    {
        _tunnel_bench_netns(listener, connector, NetNS::new(None), NetNS::new(None)).await;
    }

    pub(crate) async fn _tunnel_bench_netns<L, C>(
        mut listener: L,
        mut connector: C,
        netns_l: NetNS,
        netns_c: NetNS,
    ) -> usize
    where
        L: TunnelListener + Send + Sync + 'static,
        C: TunnelConnector + Send + Sync + 'static,
    {
        {
            let _g = netns_l.guard();
            listener.listen().await.unwrap();
        }

        let bps = Arc::new(AtomicU64::new(0));
        let bps_clone = bps.clone();

        let lis = tokio::spawn(async move {
            let ret = listener.accept().await.unwrap();
            // _tunnel_echo_server(ret, false).await
            let (mut r, _s) = ret.split();
            let now = Instant::now();
            let mut count = 0;
            while let Some(Ok(batch)) = r.next().await {
                count += batch.byte_len();
                let elapsed_sec = now.elapsed().as_secs();
                if elapsed_sec > 0 {
                    bps_clone.store(
                        count as u64 / now.elapsed().as_secs(),
                        std::sync::atomic::Ordering::Relaxed,
                    );
                }
            }
        });

        let tunnel = {
            let _g = netns_c.guard();
            connector.connect().await.unwrap()
        };

        let (_recv, mut send) = tunnel.split();

        // prepare a 4k buffer with random data
        let mut send_buf = BytesMut::new();
        for _ in 0..64 {
            send_buf.put_i128(rand::random::<i128>());
        }

        let now = Instant::now();
        while now.elapsed().as_secs() < 10 {
            // send.feed(item)
            let item = ZCPacket::new_with_payload(send_buf.as_ref());
            send.feed(PacketBatch::singleton(item)).await.unwrap();
        }

        send.close().await.unwrap();
        drop(send);
        drop(connector);
        drop(tunnel);

        tracing::warn!("wait for recv to finish...");
        let bps = bps.load(std::sync::atomic::Ordering::Acquire);
        println!("bps: {}", bps);

        lis.abort();
        bps as usize
    }

    pub async fn wait_for_condition<F, FRet>(mut condition: F, timeout: std::time::Duration)
    where
        F: FnMut() -> FRet + Send,
        FRet: Future<Output = bool>,
    {
        let now = std::time::Instant::now();
        while now.elapsed() < timeout {
            if condition().await {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(condition().await, "Timeout")
    }
}
