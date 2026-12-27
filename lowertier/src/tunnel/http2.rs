//! HTTP/2 over TLS for the TCP underlay.
//!
//! The socket still looks like HTTPS: TLS ALPN `h2` then `http/1.1`, then one
//! extended CONNECT stream at the same MASQUE CONNECT-IP path as QUIC. Overlay
//! frames ride in HTTP/2 DATA. Direct hops use the TLS exporter and skip inner
//! session AEAD.
//!
//! With `quic_decoy_upstream` and without `quic_sni_passthrough`, marked
//! clients send a tiny TLS handshake record (record length = routing CID)
//! before the real ClientHello. Shallow DPI sees `16 03 01`. A browser
//! ClientHello is hundreds of bytes and is spliced to the decoy. Nginx must
//! then be a dumb stream proxy: `ssl_preread` would parse the tiny record.
//!
//! With `quic_sni_passthrough`, the first bytes are a normal ClientHello, so
//! Nginx `ssl_preread` can split the VPN hostname from other sites. LowTier
//! does not splice TCP in that mode.

use super::{
    BatchStreamItem, TransportBinding, TransportBindingKind, Tunnel, TunnelError, TunnelInfo,
    batch::{MAX_PACKET_BATCH_SIZE, PacketBatch},
    buf::BufList,
    common::{BatchTunnelWrapper, TcpZCPacketToBytes, ZCPacketToBytes},
    packet_def::{
        PEER_MANAGER_HEADER_SIZE, TCP_TUNNEL_HEADER_SIZE, ZCPacket, ZCPacketType,
        bounded_owned_buffer,
    },
    sni_passthrough::{TCP_ROUTING_RECORD_LEN, is_tcp_routing_record},
    stealth_tls::{
        self, ConnectIpAdmission, QUIC_ROUTING_CID_BYTES, routing_cid_bytes,
        valid_routing_cid_bytes,
    },
};
use crate::common::{
    config::Flags,
    global_ctx::{ProcessMemoryGovernor, ProcessMemoryPermit},
};
use bytes::{Buf, Bytes, BytesMut};
use futures::{Sink, Stream};
use h2::{RecvStream, SendStream};
use http::{Method, Request, Response, StatusCode};
use std::{
    io::{self, IoSlice},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll, ready},
};
#[cfg(test)]
use tokio::io::{AsyncRead, ReadBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tokio_util::task::AbortOnDropHandle;

const HTTP2_ALPN: &[u8] = b"h2";
const HTTP11_ALPN: &[u8] = b"http/1.1";
const CONNECT_IP_PATH: &str = "/.well-known/masque/ip/%2A/%2A/";
const HTTP2_TRANSPORT_BINDING_LABEL: &[u8] = b"EXPORTER-LowTier-Http2-PeerConn-v1";
const HTTP2_TRANSPORT_BINDING_CONTEXT: &[u8] =
    b"Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256|peerconn-v4|h2";
const HTTP2_STREAM_WINDOW: u32 = 4 * 1024 * 1024;
const HTTP2_CONN_WINDOW: u32 = 8 * 1024 * 1024;
const HTTP2_MAX_FRAME: u32 = 256 * 1024;
// h2 flushes TLS after every DATA frame. Match the TLS record / SETTINGS
// default so each flush carries a full record instead of one overlay packet.
const HTTP2_COALESCE_BYTES: usize = 16 * 1024;
const TCP_MTU_BYTES: usize = 2000;

pub(super) fn window_sizes() -> (u32, u32) {
    let budget = crate::common::global_ctx::global_process_memory_governor().limit();
    if budget <= 20 * 1024 * 1024 {
        return (512 * 1024, 1024 * 1024);
    }
    if budget <= 64 * 1024 * 1024 {
        // Match quic.rs medium-VPS profile (4 MiB stream / 8 MiB connection):
        // H2 flow-control windows advertise receive credit without pre-allocating
        // buffers, avoiding a 100 ms WAN BDP bottleneck on 512 MiB-1 GiB hosts.
        return (HTTP2_STREAM_WINDOW, HTTP2_CONN_WINDOW);
    }
    // WINDOW_UPDATE is batched; leave credit for data sent during its round trip.
    let scale = if cfg!(target_os = "linux")
        && std::env::var_os("LOWTIER_ENABLE_TCP_LARGE_BUFFERS").is_some()
    {
        2
    } else {
        1
    };
    (HTTP2_STREAM_WINDOW * scale, HTTP2_CONN_WINDOW * scale)
}

pub fn tls_acceptor(flags: &Flags) -> Result<TlsAcceptor, TunnelError> {
    let config = stealth_tls::rustls_server_config(flags, &[HTTP2_ALPN])?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

async fn decoy_upstream(
    flags: &Flags,
    allow_default: bool,
) -> Result<Option<std::net::SocketAddr>, TunnelError> {
    let configured = flags.camouflage_config().tcp_decoy();
    let explicit = !configured.is_empty();
    let upstream = flags.camouflage_config().effective_tcp_decoy(allow_default);
    if upstream.is_empty() {
        return Ok(None);
    }
    if let Ok(address) = upstream.parse() {
        return Ok(Some(address));
    }
    if explicit {
        let addr = tokio::net::lookup_host(upstream)
            .await
            .ok()
            .and_then(|mut addrs| addrs.next())
            .ok_or_else(|| {
                TunnelError::InternalError("HTTP/2 decoy upstream resolution failed".to_owned())
            })?;
        Ok(Some(addr))
    } else {
        let resolved = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            tokio::net::lookup_host(upstream),
        )
        .await
        .ok()
        .and_then(|res| res.ok())
        .and_then(|mut addrs| addrs.next());
        if resolved.is_none() {
            tracing::warn!(
                decoy_upstream = upstream,
                "default HTTP/2 decoy upstream unavailable; falling back to local TLS handler"
            );
        }
        Ok(resolved)
    }
}

fn routing_secret(flags: &Flags) -> Option<Vec<u8>> {
    let secret = &flags.camouflage_config().admission_secret;
    if !secret.is_empty() {
        Some(secret.as_bytes().to_vec())
    } else {
        None
    }
}

fn tcp_routing_record(cid: &[u8; QUIC_ROUTING_CID_BYTES]) -> [u8; TCP_ROUTING_RECORD_LEN] {
    let mut record = [0_u8; TCP_ROUTING_RECORD_LEN];
    record[0] = 0x16;
    record[1] = 0x03;
    record[2] = 0x01;
    record[3] = 0x00;
    record[4] = QUIC_ROUTING_CID_BYTES as u8;
    record[5..].copy_from_slice(cid);
    record
}

fn spawn_passthrough_tcp(
    client: TcpStream,
    prefix: Vec<u8>,
    upstream: std::net::SocketAddr,
    limiter: &Arc<super::decoy::DecoyLimiter>,
) {
    let Ok(peer) = client.peer_addr() else {
        return;
    };
    // Acquire before spawning or dialing. All listeners and both protocols share
    // the same process and source-IP budgets; authenticated tunnels bypass this.
    let Some(permit) = limiter.admit(peer.ip()) else {
        return;
    };
    tokio::spawn(async move {
        let result = tokio::time::timeout(
            super::decoy::FLOW_LIFETIME,
            passthrough_tcp(client, &prefix, upstream, &permit),
        )
        .await;
        if !matches!(result, Ok(Ok(()))) {
            tracing::debug!(?result, "HTTP/2 decoy passthrough closed");
        }
    });
}

async fn passthrough_tcp(
    mut client: TcpStream,
    prefix: &[u8],
    upstream: std::net::SocketAddr,
    permit: &super::decoy::DecoyPermit,
) -> Result<(), TunnelError> {
    let mut upstream =
        tokio::time::timeout(super::decoy::CONNECT_TIMEOUT, TcpStream::connect(upstream)).await??;
    if let Err(error) = upstream.set_nodelay(true) {
        tracing::warn!(?error, "set_nodelay fail on HTTP/2 decoy upstream");
    }
    permit.wait(prefix.len()).await?;
    tokio::time::timeout(super::decoy::IDLE_TIMEOUT, upstream.write_all(prefix)).await??;
    let (client_read, client_write) = client.split();
    let (upstream_read, upstream_write) = upstream.split();
    let activity = tokio::sync::Notify::new();
    let relay = async {
        tokio::try_join!(
            super::decoy::copy_tcp(client_read, upstream_write, permit, &activity),
            super::decoy::copy_tcp(upstream_read, client_write, permit, &activity),
        )
    };
    tokio::select! {
        result = relay => { result?; }
        _ = super::decoy::tcp_idle(&activity, super::decoy::IDLE_TIMEOUT) => {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "decoy TCP idle timeout").into());
        }
    }
    Ok(())
}

fn derive_http2_binding(
    export: impl FnOnce(&mut [u8]) -> Result<(), rustls::Error>,
) -> Result<TransportBinding, TunnelError> {
    let mut bytes = [0_u8; 32];
    export(&mut bytes).map_err(|error| {
        TunnelError::InternalError(format!("derive HTTP/2 transport binding: {error:?}"))
    })?;
    Ok(TransportBinding {
        kind: TransportBindingKind::Http2TlsExporterV1,
        bytes,
    })
}

fn http2_authority(url: &url::Url) -> String {
    match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_string(),
        _ => crate::common::control_config::DEFAULT_CAMOUFLAGE_SERVER_NAME.to_string(),
    }
}

fn connect_ip_request(
    url: &url::Url,
    bearer: Option<&str>,
    http_host: &str,
) -> Result<Request<()>, TunnelError> {
    let authority = if http_host.is_empty() {
        http2_authority(url)
    } else {
        http_host.to_owned()
    };
    let uri = format!("https://{authority}{CONNECT_IP_PATH}");
    let mut builder = Request::builder().method(Method::CONNECT).uri(uri);
    if let Some(bearer) = bearer {
        builder = builder.header("proxy-authorization", format!("Bearer {bearer}"));
    }
    let mut request = builder
        .body(())
        .map_err(|error| TunnelError::InternalError(format!("build HTTP/2 CONNECT: {error}")))?;
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from_static("connect-ip"));
    Ok(request)
}

// AsyncRead reference adapter retained only for its original regression tests.
#[cfg(test)]
struct H2Reader {
    recv: RecvStream,
    buf: Bytes,
}

#[cfg(test)]
impl AsyncRead for H2Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.buf.is_empty() {
                let n = self.buf.len().min(dst.remaining());
                dst.put_slice(&self.buf[..n]);
                self.buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            match ready!(self.recv.poll_data(cx)) {
                Some(Ok(data)) => {
                    if !data.is_empty() {
                        let _ = self.recv.flow_control().release_capacity(data.len());
                    }
                    self.buf = data;
                }
                Some(Err(error)) => {
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// Own one DATA slab plus at most one incomplete LowTier frame. Complete
/// frames split disjoint mutable views directly, without an intermediate read.
#[derive(Default)]
struct H2FrameDecoder {
    chunk: BytesMut,
    partial: BytesMut,
}

impl H2FrameDecoder {
    fn load(&mut self, data: Bytes) {
        debug_assert!(self.chunk.is_empty());
        self.chunk = bounded_owned_buffer(data);
    }

    fn frame_len(header: &[u8]) -> Result<usize, TunnelError> {
        let body =
            u32::from_le_bytes(header[..TCP_TUNNEL_HEADER_SIZE].try_into().unwrap()) as usize;
        if !(PEER_MANAGER_HEADER_SIZE..=TCP_MTU_BYTES).contains(&body) {
            return Err(TunnelError::InvalidPacket(
                "invalid HTTP/2 tunnel frame length".into(),
            ));
        }
        body.checked_add(TCP_TUNNEL_HEADER_SIZE)
            .ok_or_else(|| TunnelError::InvalidPacket("HTTP/2 frame length overflow".into()))
    }

    fn decode(&mut self) -> Result<Option<ZCPacket>, TunnelError> {
        if self.partial.is_empty() && self.chunk.len() >= TCP_TUNNEL_HEADER_SIZE {
            let length = Self::frame_len(&self.chunk)?;
            if self.chunk.len() >= length {
                let packet = self.chunk.split_to(length);
                if self.chunk.is_empty() {
                    self.chunk = BytesMut::new();
                }
                return Ok(Some(ZCPacket::new_from_buf(packet, ZCPacketType::TCP)));
            }
        }
        if self.partial.len() < TCP_TUNNEL_HEADER_SIZE {
            let take = (TCP_TUNNEL_HEADER_SIZE - self.partial.len()).min(self.chunk.len());
            self.partial.extend_from_slice(&self.chunk[..take]);
            self.chunk.advance(take);
            if self.partial.len() < TCP_TUNNEL_HEADER_SIZE {
                return Ok(None);
            }
        }
        let length = Self::frame_len(&self.partial)?;
        let take = (length - self.partial.len()).min(self.chunk.len());
        // Allocation remains bounded by one validated frame even when the peer
        // sends a partial header followed by a huge advertised length.
        self.partial.reserve(length - self.partial.len());
        self.partial.extend_from_slice(&self.chunk[..take]);
        self.chunk.advance(take);
        if self.partial.len() == length {
            return Ok(Some(ZCPacket::new_from_buf(
                std::mem::take(&mut self.partial),
                ZCPacketType::TCP,
            )));
        }
        Ok(None)
    }

    fn finish(&self) -> Result<(), TunnelError> {
        if self.partial.is_empty() && self.chunk.is_empty() {
            Ok(())
        } else {
            Err(TunnelError::InvalidPacket(
                "truncated HTTP/2 tunnel frame".into(),
            ))
        }
    }
}

struct H2BatchReader {
    recv: RecvStream,
    decoder: H2FrameDecoder,
    // Return consumed credit at DATA boundaries, avoiding one flow-control
    // lock/wakeup operation for every small inner packet in a coalesced slab.
    pending_release: usize,
    pending_error: Option<TunnelError>,
    ended: bool,
}

fn is_h2_peer_close(error: &h2::Error) -> bool {
    if (error.is_reset() || error.is_go_away()) && error.is_remote() {
        return matches!(
            error.reason(),
            Some(h2::Reason::NO_ERROR | h2::Reason::CANCEL)
        );
    }
    if error.is_io()
        && let Some(io_err) = error.get_io()
    {
        return matches!(
            io_err.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionAborted
        );
    }
    false
}

impl H2BatchReader {
    fn new(recv: RecvStream) -> Self {
        Self {
            recv,
            decoder: H2FrameDecoder::default(),
            pending_release: 0,
            pending_error: None,
            ended: false,
        }
    }

    fn yield_or_err(
        &mut self,
        batch: PacketBatch,
        error: TunnelError,
    ) -> Poll<Option<BatchStreamItem>> {
        self.ended = true;
        if !batch.is_empty() {
            self.pending_error = Some(error);
            Poll::Ready(Some(Ok(batch)))
        } else {
            Poll::Ready(Some(Err(error)))
        }
    }
}

impl Stream for H2BatchReader {
    type Item = BatchStreamItem;

    fn poll_next(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if let Some(error) = this.pending_error.take() {
            return Poll::Ready(Some(Err(error)));
        }
        if this.ended {
            return Poll::Ready(None);
        }

        let mut batch = PacketBatch::new();
        // Bound empty DATA frames so a peer cannot monopolize a worker.
        let mut empty_polls = 0usize;
        loop {
            while batch.len() < MAX_PACKET_BATCH_SIZE {
                let before = this.decoder.chunk.len();
                let packet = this.decoder.decode();
                let consumed = before - this.decoder.chunk.len();
                this.pending_release += consumed;
                if this.pending_release != 0 && (this.decoder.chunk.is_empty() || packet.is_err()) {
                    let consumed = std::mem::take(&mut this.pending_release);
                    if let Err(error) = this.recv.flow_control().release_capacity(consumed) {
                        return this.yield_or_err(batch, TunnelError::IOError(io::Error::other(error)));
                    }
                }
                match packet {
                    Ok(Some(packet)) => {
                        batch
                            .try_push(packet)
                            .expect("batch length checked before push");
                    }
                    Err(error) => return this.yield_or_err(batch, error),
                    Ok(None) => break,
                }
            }

            if batch.len() >= MAX_PACKET_BATCH_SIZE {
                return Poll::Ready(Some(Ok(batch)));
            }
            if empty_polls >= MAX_PACKET_BATCH_SIZE {
                if !batch.is_empty() {
                    return Poll::Ready(Some(Ok(batch)));
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }

            match this.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    if data.is_empty() {
                        empty_polls += 1;
                    }
                    this.decoder.load(data);
                }
                Poll::Ready(Some(Err(error))) => {
                    this.ended = true;
                    if is_h2_peer_close(&error) && this.decoder.finish().is_ok() {
                        if !batch.is_empty() {
                            return Poll::Ready(Some(Ok(batch)));
                        }
                        return Poll::Ready(None);
                    }
                    return this.yield_or_err(batch, TunnelError::IOError(io::Error::other(error)));
                }
                Poll::Ready(None) => {
                    this.ended = true;
                    if let Err(error) = this.decoder.finish() {
                        return this.yield_or_err(batch, error);
                    }
                    if !batch.is_empty() {
                        return Poll::Ready(Some(Ok(batch)));
                    }
                    return Poll::Ready(None);
                }
                Poll::Pending => {
                    if !batch.is_empty() {
                        return Poll::Ready(Some(Ok(batch)));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

#[derive(Debug)]
pub(super) struct H2SendBudget {
    limit: Arc<AtomicUsize>,
    queued: AtomicUsize,
    waker: futures::task::AtomicWaker,
    pub(super) notify: tokio::sync::Notify,
}

impl H2SendBudget {
    fn new(limit: Arc<AtomicUsize>) -> Arc<Self> {
        Arc::new(Self {
            limit,
            queued: AtomicUsize::new(0),
            waker: futures::task::AtomicWaker::new(),
            notify: tokio::sync::Notify::new(),
        })
    }

    fn available(&self) -> usize {
        self.limit
            .load(Ordering::Relaxed)
            .saturating_sub(self.queued.load(Ordering::Acquire))
    }

    fn release(&self, bytes: usize) {
        if bytes != 0 {
            self.queued.fetch_sub(bytes, Ordering::AcqRel);
            self.waker.wake();
            self.notify.notify_waiters();
        }
    }

    pub(super) fn claim(&self, want: usize) -> usize {
        let mut queued = self.queued.load(Ordering::Acquire);
        loop {
            let take = want.min(self.limit.load(Ordering::Relaxed).saturating_sub(queued));
            if take == 0 {
                return 0;
            }
            match self.queued.compare_exchange_weak(
                queued,
                queued + take,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return take,
                Err(actual) => queued = actual,
            }
        }
    }
}

// Advertised connection credit cannot be revoked. Retain its memory reservation
// until the carrier and its remaining streams release this budget.
pub(super) struct H2ReceiveBudget {
    stream_window: u32,
    connection_window: u32,
    state: Mutex<H2ReceiveState>,
    target: tokio::sync::watch::Sender<u32>,
}

#[derive(Default)]
struct H2ReceiveState {
    active: usize,
    windows: usize,
    memory: Option<ProcessMemoryPermit>,
}

impl H2ReceiveBudget {
    fn new(
        stream_window: u32,
        connection_window: u32,
    ) -> (Arc<Self>, tokio::sync::watch::Receiver<u32>) {
        let (target, updates) = tokio::sync::watch::channel(connection_window);
        (
            Arc::new(Self {
                stream_window,
                connection_window,
                state: Mutex::new(H2ReceiveState::default()),
                target,
            }),
            updates,
        )
    }

    pub(super) fn reserve(
        self: &Arc<Self>,
        governor: &Arc<ProcessMemoryGovernor>,
    ) -> Option<H2ReceivePermit> {
        let mut state = self.state.lock().unwrap();
        if state.active == state.windows {
            let bytes = self.stream_window as usize;
            if let Some(memory) = &mut state.memory {
                if !memory.try_extend(bytes) {
                    return None;
                }
            } else {
                state.memory = Some(governor.try_reserve_owned(bytes)?);
            }
            state.windows += 1;
            self.target
                .send_replace(self.connection_window + self.stream_window * state.windows as u32);
        }
        state.active += 1;
        Some(H2ReceivePermit(self.clone()))
    }
}

pub(super) struct H2ReceivePermit(Arc<H2ReceiveBudget>);

impl Drop for H2ReceivePermit {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().active -= 1;
    }
}

// Release application admission when h2 consumes DATA, before TLS and socket admission.
#[derive(Debug)]
enum H2DataPayload {
    Single(Bytes),
    List(BufList<Bytes>),
}

impl H2DataPayload {
    #[inline]
    fn remaining(&self) -> usize {
        match self {
            Self::Single(bytes) => bytes.remaining(),
            Self::List(list) => list.remaining(),
        }
    }
}

#[derive(Debug)]
pub(super) struct H2Data {
    payload: H2DataPayload,
    budget: Arc<H2SendBudget>,
}

impl H2Data {
    pub(super) fn new(bytes: Bytes, budget: &Arc<H2SendBudget>) -> Self {
        budget.queued.fetch_add(bytes.len(), Ordering::AcqRel);
        Self {
            payload: H2DataPayload::Single(bytes),
            budget: budget.clone(),
        }
    }

    pub(super) fn admitted(bytes: Bytes, budget: &Arc<H2SendBudget>) -> Self {
        Self {
            payload: H2DataPayload::Single(bytes),
            budget: budget.clone(),
        }
    }

    fn admitted_list(list: BufList<Bytes>, budget: &Arc<H2SendBudget>) -> Self {
        Self {
            payload: H2DataPayload::List(list),
            budget: budget.clone(),
        }
    }
}

impl Buf for H2Data {
    fn remaining(&self) -> usize {
        self.payload.remaining()
    }

    fn chunk(&self) -> &[u8] {
        match &self.payload {
            H2DataPayload::Single(bytes) => bytes.chunk(),
            H2DataPayload::List(list) => list.chunk(),
        }
    }

    fn chunks_vectored<'t>(&'t self, dst: &mut [IoSlice<'t>]) -> usize {
        match &self.payload {
            H2DataPayload::Single(bytes) => bytes.chunks_vectored(dst),
            H2DataPayload::List(list) => list.chunks_vectored(dst),
        }
    }

    fn advance(&mut self, count: usize) {
        match &mut self.payload {
            H2DataPayload::Single(bytes) => bytes.advance(count),
            H2DataPayload::List(list) => list.advance(count),
        }
        self.budget.release(count);
    }
}

impl Drop for H2Data {
    fn drop(&mut self) {
        self.budget.release(self.payload.remaining());
    }
}

/// Zero-copy batch HTTP/2 DATA sink.
///
/// Coalesces `ZCPacket` payloads directly in a `BufList<Bytes>` up to one TLS
/// record (`coalesce_bytes`) and hands disjoint slices straight to `h2` for
/// vectored TLS writes, avoiding intermediate `BytesMut` payload copies.
struct H2BatchSink {
    send: SendStream<H2Data>,
    budget: Arc<H2SendBudget>,
    pending: BufList<Bytes>,
    coalesce_bytes: usize,
    converter: TcpZCPacketToBytes,
}

impl H2BatchSink {
    #[cfg(test)]
    fn new(send: SendStream<H2Data>, limit: Arc<AtomicUsize>) -> Self {
        Self::with_budget(send, H2SendBudget::new(limit))
    }

    fn with_budget(send: SendStream<H2Data>, budget: Arc<H2SendBudget>) -> Self {
        let coalesce_bytes = if cfg!(target_os = "linux")
            && std::env::var_os("LOWTIER_ENABLE_TCP_LARGE_BUFFERS").is_some()
        {
            64 * 1024
        } else {
            HTTP2_COALESCE_BYTES
        };
        Self {
            send,
            budget,
            pending: BufList::new(),
            coalesce_bytes,
            converter: TcpZCPacketToBytes::default(),
        }
    }

    fn poll_send_one_frame(
        &mut self,
        cx: &mut TaskContext<'_>,
        end_stream: bool,
    ) -> Poll<Result<(), TunnelError>> {
        if self.pending.is_empty() {
            if end_stream {
                self.send
                    .send_data(H2Data::new(Bytes::new(), &self.budget), true)
                    .map_err(|error| TunnelError::IOError(io::Error::other(error)))?;
            }
            return Poll::Ready(Ok(()));
        }

        self.budget.waker.register(cx.waker());
        let want = self
            .pending
            .remaining()
            .min(self.coalesce_bytes)
            .min(self.budget.available());
        if want == 0 {
            return Poll::Pending;
        }
        self.send.reserve_capacity(want);
        let capacity = self.send.capacity();
        match if capacity != 0 {
            Some(Ok(capacity))
        } else {
            ready!(self.send.poll_capacity(cx))
        } {
            Some(Ok(0)) => Poll::Pending,
            Some(Ok(capacity)) => {
                let take = self.budget.claim(capacity.min(want));
                if take == 0 {
                    return Poll::Pending;
                }
                let data = self.pending.split_to(take);
                let end = end_stream && self.pending.is_empty();
                self.send
                    .send_data(H2Data::admitted_list(data, &self.budget), end)
                    .map_err(|error| TunnelError::IOError(io::Error::other(error)))?;
                Poll::Ready(Ok(()))
            }
            Some(Err(error)) => Poll::Ready(Err(TunnelError::IOError(io::Error::other(error)))),
            None => Poll::Ready(Err(TunnelError::IOError(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 send stream closed",
            )))),
        }
    }
}

impl Sink<PacketBatch> for H2BatchSink {
    type Error = TunnelError;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        while self.pending.remaining() >= self.coalesce_bytes
            || self.pending.bufs_cnt() >= MAX_PACKET_BATCH_SIZE
        {
            ready!(self.poll_send_one_frame(cx, false))?;
        }
        Poll::Ready(Ok(()))
    }

    fn start_send(mut self: Pin<&mut Self>, batch: PacketBatch) -> Result<(), Self::Error> {
        let this = self.as_mut().get_mut();
        for mut packet in batch {
            if let Some(feedback) = packet.queue_feedback.take() {
                feedback.clear();
            }
            let bytes = this.converter.zcpacket_into_bytes(packet)?;
            if !bytes.is_empty() {
                this.pending.push(bytes);
            }
        }
        Ok(())
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        while !self.pending.is_empty() {
            ready!(self.poll_send_one_frame(cx, false))?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        ready!(self.as_mut().poll_flush(cx))?;
        ready!(self.poll_send_one_frame(cx, true))?;
        Poll::Ready(Ok(()))
    }
}

#[allow(clippy::too_many_arguments)]
fn wrap_http2_tunnel(
    recv: RecvStream,
    send: SendStream<H2Data>,
    budget: Arc<H2SendBudget>,
    info: TunnelInfo,
    binding: TransportBinding,
    driver: AbortOnDropHandle<()>,
    proxy: Arc<super::stream_proxy::ProxyEndpoint>,
    probe_guard: Option<Arc<super::ProbeGuard>>,
) -> Box<dyn Tunnel> {
    let mut tunnel = BatchTunnelWrapper::new_with_transport_authentication_and_binding(
        H2BatchReader::new(recv),
        H2BatchSink::with_budget(send, budget),
        Some(info),
        false,
        Some(binding),
    )
    .with_tcp_proxy(Some(proxy));
    if let Some(guard) = probe_guard {
        tunnel = tunnel.with_probe_guard(guard);
    }
    tunnel.set_associate_data(Box::new(driver));
    Box::new(tunnel)
}

use super::sni_passthrough::PrefixedIo;

async fn read_routing_probe(
    stream: &mut TcpStream,
) -> Result<([u8; 5], Option<[u8; QUIC_ROUTING_CID_BYTES]>), TunnelError> {
    let mut header = [0_u8; 5];
    tokio::time::timeout(
        super::decoy::CONNECT_TIMEOUT,
        stream.read_exact(&mut header),
    )
    .await??;
    if is_tcp_routing_record(&header) {
        let mut marker = [0_u8; QUIC_ROUTING_CID_BYTES];
        tokio::time::timeout(
            super::decoy::CONNECT_TIMEOUT,
            stream.read_exact(&mut marker),
        )
        .await??;
        Ok((header, Some(marker)))
    } else {
        Ok((header, None))
    }
}

pub async fn accept(
    stream: TcpStream,
    acceptor: &TlsAcceptor,
    local_url: url::Url,
    flags: &Flags,
) -> Result<Option<Box<dyn Tunnel>>, TunnelError> {
    accept_with_limiter(
        stream,
        acceptor,
        local_url,
        flags,
        super::decoy::process_limiter(),
        true,
    )
    .await
}

/// Accept an already hole-punched or tracker-discovered TCP stream as HTTP/2
/// without splicing unmatched ClientHellos to `decoy_upstream`.
pub(crate) async fn accept_punched(
    stream: TcpStream,
    acceptor: &TlsAcceptor,
    local_url: url::Url,
    flags: &Flags,
) -> Result<Box<dyn Tunnel>, TunnelError> {
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        accept_inner(
            stream,
            acceptor,
            local_url,
            flags,
            &super::decoy::process_limiter(),
            true,
            false,
        ),
    )
    .await
    .map_err(|_| TunnelError::InternalError("HTTP/2 admission timed out".into()))??
    .ok_or_else(|| TunnelError::InternalError("punched HTTP/2 connection was not admitted".into()))
}

pub(super) async fn accept_with_limiter(
    stream: TcpStream,
    acceptor: &TlsAcceptor,
    local_url: url::Url,
    flags: &Flags,
    limiter: Arc<super::decoy::DecoyLimiter>,
    limit_setup: bool,
) -> Result<Option<Box<dyn Tunnel>>, TunnelError> {
    // One deadline covers routing inspection, TLS, and CONNECT admission.
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        accept_inner(
            stream,
            acceptor,
            local_url,
            flags,
            &limiter,
            limit_setup,
            true,
        ),
    )
    .await
    .map_err(|_| TunnelError::InternalError("HTTP/2 admission timed out".into()))?
}

async fn accept_inner(
    mut stream: TcpStream,
    acceptor: &TlsAcceptor,
    local_url: url::Url,
    flags: &Flags,
    limiter: &Arc<super::decoy::DecoyLimiter>,
    limit_setup: bool,
    allow_decoy_passthrough: bool,
) -> Result<Option<Box<dyn Tunnel>>, TunnelError> {
    if let Err(error) = stream.set_nodelay(true) {
        tracing::warn!(?error, "set_nodelay fail in HTTP/2 accept");
    }
    let peer_addr = stream.peer_addr()?;
    // Zero-copy SNI passthrough for real local TLS servers (port 443 sharing).
    // Runs before decoy/TLS termination; routing markers still route to LowTier.
    let (pre_read_prefix, classified_marker) = if allow_decoy_passthrough
        && limit_setup
        && flags.camouflage_config().has_tcp_passthrough()
    {
        match super::sni_passthrough::classify_tcp_connection(&mut stream, flags, true, true)
            .await?
        {
            super::sni_passthrough::TcpSniAction::Passthrough { upstream, prefix } => {
                super::sni_passthrough::spawn_tcp_passthrough(stream, prefix, upstream);
                return Ok(None);
            }
            super::sni_passthrough::TcpSniAction::Local { prefix, marker } => {
                (prefix, Some(marker))
            }
        }
    } else {
        (smallvec::SmallVec::new(), None)
    };
    let allow_default_decoy = limit_setup
        && !stream
            .local_addr()
            .is_ok_and(|addr| addr.ip().is_loopback())
        && routing_secret(flags).is_some();
    let passthrough_enforced = allow_decoy_passthrough
        && limit_setup
        && flags.camouflage_config().website_root.is_empty()
        && !flags.camouflage_config().sni_routing
        && (routing_secret(flags).is_some() || !flags.camouflage_config().tcp_decoy().is_empty());
    let prefix: smallvec::SmallVec<[u8; 16]> =
        if classified_marker == Some(super::sni_passthrough::TcpRoutingMarker::Verified) {
            pre_read_prefix
        } else if passthrough_enforced {
            if let Some(_marker) = classified_marker {
                // `classify_tcp_connection` already checked the routing marker and
                // non-matching SNI; unauthenticated probes still go to decoy or drop.
                match decoy_upstream(flags, allow_default_decoy).await? {
                    Some(upstream) => {
                        spawn_passthrough_tcp(stream, pre_read_prefix.into_vec(), upstream, limiter);
                        return Ok(None);
                    }
                    None => {
                        return Err(TunnelError::InvalidProtocol(
                            "unauthenticated HTTP/2 probe dropped".to_owned(),
                        ));
                    }
                }
            }
            let secret = routing_secret(flags).ok_or_else(|| {
                TunnelError::InternalError(
                    "HTTP/2 decoy passthrough requires quic_admission_secret".to_owned(),
                )
            })?;
            let (header, marker) = read_routing_probe(&mut stream).await?;
            match marker {
                Some(marker)
                    if valid_routing_cid_bytes(&marker, &secret, std::time::SystemTime::now()) =>
                {
                    smallvec::SmallVec::new()
                }
                Some(marker) => match decoy_upstream(flags, allow_default_decoy).await? {
                    Some(upstream) => {
                        let mut prefix =
                            Vec::with_capacity(super::sni_passthrough::TCP_ROUTING_RECORD_LEN);
                        prefix.extend_from_slice(&header);
                        prefix.extend_from_slice(&marker);
                        spawn_passthrough_tcp(stream, prefix, upstream, limiter);
                        return Ok(None);
                    }
                    None => {
                        return Err(TunnelError::InvalidProtocol(
                            "unauthenticated HTTP/2 probe dropped".to_owned(),
                        ));
                    }
                },
                None => match decoy_upstream(flags, allow_default_decoy).await? {
                    Some(upstream) => {
                        spawn_passthrough_tcp(stream, header.to_vec(), upstream, limiter);
                        return Ok(None);
                    }
                    None => {
                        return Err(TunnelError::InvalidProtocol(
                            "unauthenticated HTTP/2 probe dropped".to_owned(),
                        ));
                    }
                },
            }
        } else if classified_marker == Some(super::sni_passthrough::TcpRoutingMarker::Invalid) {
            return Err(TunnelError::InvalidProtocol(
                "invalid HTTP/2 routing marker".to_owned(),
            ));
        } else if classified_marker.is_some() {
            pre_read_prefix
        } else if (!allow_decoy_passthrough || limit_setup)
            && let Some(secret) = routing_secret(flags)
        {
            // Strip an optional routing marker (e.g. from peers using default or explicit decoy) while
            // replaying standard ClientHellos without splicing to decoy_upstream.
            let (header, marker) = read_routing_probe(&mut stream).await?;
            if let Some(marker) = marker {
                if !valid_routing_cid_bytes(&marker, &secret, std::time::SystemTime::now()) {
                    return Err(TunnelError::InvalidProtocol(
                        "invalid HTTP/2 routing marker".to_owned(),
                    ));
                }
                smallvec::SmallVec::new()
            } else {
                smallvec::SmallVec::from_slice(&header)
            }
        } else {
            smallvec::SmallVec::new()
        };
    let underlay = super::tcp_socket::prepare(stream);
    let budget = underlay.send_budget();
    let stream = if prefix.is_empty() {
        PrefixedIo::empty(underlay)
    } else {
        PrefixedIo::from_smallvec(prefix, underlay)
    };
    let tls = acceptor.accept(stream).await?;
    let binding = derive_http2_binding(|output| {
        tls.get_ref()
            .1
            .export_keying_material(
                output,
                HTTP2_TRANSPORT_BINDING_LABEL,
                Some(HTTP2_TRANSPORT_BINDING_CONTEXT),
            )
            .map(|_| ())
    })?;

    let guard = super::decoy::ProbeGuard::new(limiter.clone(), peer_addr.ip(), false);
    if !limit_setup {
        guard.authenticate();
    }
    let tls = super::decoy::ProbeIo::new(tls, guard.clone());

    let (stream_window, conn_window) = window_sizes();
    let budget = H2SendBudget::new(budget);
    let (receive_budget, mut window_updates) = H2ReceiveBudget::new(stream_window, conn_window);
    let mut server = h2::server::Builder::new();
    server
        .enable_connect_protocol()
        .initial_window_size(stream_window)
        .initial_connection_window_size(conn_window)
        .max_send_buffer_size(super::tcp_socket::TCP_MAX_UNSENT_BYTES)
        .max_concurrent_streams(super::stream_proxy::MAX_STREAMS as u32 + 1)
        .max_frame_size(HTTP2_MAX_FRAME);
    let mut conn = server
        .handshake(tls)
        .await
        .map_err(|error| TunnelError::InternalError(format!("HTTP/2 server handshake: {error}")))?;

    let (request, mut respond) = conn
        .accept()
        .await
        .ok_or_else(|| TunnelError::InternalError("HTTP/2 connection closed".to_owned()))?
        .map_err(|error| TunnelError::InternalError(format!("HTTP/2 accept: {error}")))?;

    let is_connect_ip = request.method() == Method::CONNECT
        && request
            .extensions()
            .get::<h2::ext::Protocol>()
            .is_some_and(|protocol| protocol.as_str() == "connect-ip")
        && request.uri().path() == CONNECT_IP_PATH;
    let admission = ConnectIpAdmission::from_flags(flags);
    let authorized = match &admission {
        Some(admission) => request
            .headers()
            .get("proxy-authorization")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| admission.verify_header(value)),
        None => true,
    };
    if !is_connect_ip || !authorized {
        if flags.camouflage_config().website_root.is_empty() {
            return Err(TunnelError::InvalidProtocol(
                "HTTP/2 request was not CONNECT-IP".to_owned(),
            ));
        }
        if !guard.allow_response() {
            return Err(TunnelError::Shutdown);
        }
        let _ = respond.send_response(
            Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(())
                .unwrap(),
            true,
        );
        return Err(TunnelError::InvalidProtocol(
            "HTTP/2 request was not CONNECT-IP".to_owned(),
        ));
    }

    if admission.is_some() {
        guard.authenticate();
    }
    if !guard.allow_response() {
        return Err(TunnelError::Shutdown);
    }

    let recv = request.into_body();
    let send = respond
        .send_response(
            Response::builder().status(StatusCode::OK).body(()).unwrap(),
            false,
        )
        .map_err(|error| TunnelError::InternalError(format!("HTTP/2 response: {error}")))?;

    let receive_guard = receive_budget.clone();
    let proxy = super::stream_proxy::ProxyEndpoint::new_h2(None, budget.clone(), receive_budget);
    let handler = proxy.clone();
    let driver = AbortOnDropHandle::new(tokio::spawn(async move {
        let _receive_guard = receive_guard;
        let mut requests = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                result = requests.join_next(), if !requests.is_empty() => {
                    if !matches!(result, Some(Ok(Ok(())))) {
                        tracing::debug!(?result, "HTTP/2 proxy request ended");
                    }
                }
                changed = window_updates.changed() => {
                    if changed.is_err() { break; }
                    conn.set_target_window_size(*window_updates.borrow_and_update());
                }
                incoming = conn.accept() => {
                    let Some(Ok((request, mut respond))) = incoming else { break; };
                    if super::stream_proxy::ProxyEndpoint::is_request(&request) {
                        if requests.len() < super::stream_proxy::MAX_STREAMS {
                            requests.spawn(handler.clone().receive_h2(request, respond));
                        } else {
                            let _ = respond.send_response(
                                Response::builder().status(StatusCode::SERVICE_UNAVAILABLE)
                                    .body(()).unwrap(), true);
                        }
                    } else {
                        respond.send_reset(h2::Reason::REFUSED_STREAM);
                    }
                }
            }
        }
    }));

    let remote = super::build_url_from_socket_addr(&peer_addr.to_string(), "h2");
    let info = TunnelInfo {
        tunnel_type: "h2".to_owned(),
        local_addr: Some(local_url.into()),
        remote_addr: Some(remote.clone().into()),
        resolved_remote_addr: Some(remote.into()),
    };
    Ok(Some(wrap_http2_tunnel(
        recv,
        send,
        budget,
        info,
        binding,
        driver,
        proxy,
        Some(guard),
    )))
}

pub async fn connect(
    stream: TcpStream,
    url: url::Url,
    flags: &Flags,
) -> Result<Box<dyn Tunnel>, TunnelError> {
    connect_inner(stream, url, flags, false).await
}

/// Connect an already hole-punched or tracker-discovered TCP stream as HTTP/2
/// without adding a decoy routing prefix or requiring CA-signed peer certificates.
pub(crate) async fn connect_punched(
    stream: TcpStream,
    url: url::Url,
    flags: &Flags,
) -> Result<Box<dyn Tunnel>, TunnelError> {
    connect_inner(stream, url, flags, true).await
}

async fn connect_inner(
    mut stream: TcpStream,
    url: url::Url,
    flags: &Flags,
    punched: bool,
) -> Result<Box<dyn Tunnel>, TunnelError> {
    if let Err(error) = stream.set_nodelay(true) {
        tracing::warn!(?error, "set_nodelay fail in HTTP/2 connect");
    }
    let local_addr = stream.local_addr()?;
    let peer_addr = stream.peer_addr()?;
    if !punched
        && !flags.camouflage_config().sni_routing
        && let Some(secret) = routing_secret(flags)
    {
        let marker = routing_cid_bytes(&secret, std::time::SystemTime::now());
        stream.write_all(&tcp_routing_record(&marker)).await?;
    }
    let server_name = stealth_tls::client_server_name(flags, &url, peer_addr.ip())?;
    let stream = super::tcp_socket::prepare(stream);
    let budget = stream.send_budget();
    let verify_certificate = !punched && !stealth_tls::skip_server_verification(flags);
    let tls = super::browser_tls::connect(
        stream,
        &server_name.to_str(),
        &[HTTP2_ALPN, HTTP11_ALPN],
        verify_certificate,
    )
    .await?;
    if tls.get_ref().1.alpn_protocol() != Some(HTTP2_ALPN) {
        return Err(TunnelError::InvalidProtocol(
            "HTTP/2 ALPN was not negotiated".into(),
        ));
    }
    let binding = derive_http2_binding(|output| {
        tls.get_ref()
            .1
            .export_keying_material(
                output,
                HTTP2_TRANSPORT_BINDING_LABEL,
                Some(HTTP2_TRANSPORT_BINDING_CONTEXT),
            )
            .map(|_| ())
    })?;

    let (stream_window, conn_window) = window_sizes();
    let budget = H2SendBudget::new(budget);
    let (receive_budget, mut window_updates) = H2ReceiveBudget::new(stream_window, conn_window);
    let mut client = h2::client::Builder::new();
    client
        .initial_window_size(stream_window)
        .initial_connection_window_size(conn_window)
        .max_send_buffer_size(super::tcp_socket::TCP_MAX_UNSENT_BYTES)
        .max_frame_size(HTTP2_MAX_FRAME);
    let (h2, mut conn) = client
        .handshake(tls)
        .await
        .map_err(|error| TunnelError::InternalError(format!("HTTP/2 client handshake: {error}")))?;
    let receive_guard = receive_budget.clone();
    let driver = AbortOnDropHandle::new(tokio::spawn(async move {
        let _receive_guard = receive_guard;
        loop {
            tokio::select! {
                _ = &mut conn => break,
                changed = window_updates.changed() => {
                    if changed.is_err() { break; }
                    conn.set_target_window_size(*window_updates.borrow_and_update());
                }
            }
        }
    }));

    let mut h2 = h2;
    std::future::poll_fn(|cx| h2.poll_ready(cx))
        .await
        .map_err(|error| TunnelError::InternalError(format!("HTTP/2 client ready: {error}")))?;
    let bearer = ConnectIpAdmission::from_flags(flags).map(|admission| admission.current_token());
    let default_host;
    let http_host = if !flags.camouflage_config().http_host.is_empty() {
        flags.camouflage_config().http_host.as_str()
    } else if stealth_tls::url_dns_host(&url).is_none() {
        default_host = flags
            .camouflage_config()
            .effective_server_name_for(peer_addr.ip());
        default_host
    } else {
        ""
    };
    let request = connect_ip_request(&url, bearer.as_deref(), http_host)?;
    let (response, send) = h2
        .send_request(request, false)
        .map_err(|error| TunnelError::InternalError(format!("HTTP/2 CONNECT: {error}")))?;
    let response = response
        .await
        .map_err(|error| TunnelError::InternalError(format!("HTTP/2 CONNECT response: {error}")))?;
    if !response.status().is_success() {
        return Err(TunnelError::InternalError(format!(
            "HTTP/2 CONNECT returned {}",
            response.status()
        )));
    }
    let recv = response.into_body();
    let proxy =
        super::stream_proxy::ProxyEndpoint::new_h2(Some(h2), budget.clone(), receive_budget);

    let info = TunnelInfo {
        tunnel_type: "h2".to_owned(),
        local_addr: Some(super::build_url_from_socket_addr(&local_addr.to_string(), "h2").into()),
        remote_addr: Some(url.into()),
        resolved_remote_addr: Some(
            super::build_url_from_socket_addr(&peer_addr.to_string(), "h2").into(),
        ),
    };
    Ok(wrap_http2_tunnel(
        recv, send, budget, info, binding, driver, proxy, None,
    ))
}

#[cfg(test)]
mod tests {
    use crate::common::config::gen_default_flags;

    async fn stream_pair<B: bytes::Buf + Send + std::fmt::Debug + 'static>() -> (
        super::H2Reader,
        h2::SendStream<B>,
        tokio_util::task::AbortOnDropHandle<()>,
        tokio_util::task::AbortOnDropHandle<()>,
    ) {
        let (client_io, server_io) = tokio::io::duplex(65536);
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .handshake::<_, B>(server_io)
                .await
                .unwrap();
            let (_, mut respond) = connection.accept().await.unwrap().unwrap();
            let send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            sender.send(send).unwrap();
            while connection.accept().await.is_some() {}
        }));
        let (mut client, connection) = h2::client::handshake(client_io).await.unwrap();
        let driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let request = http::Request::builder()
            .uri("https://localhost/")
            .body(())
            .unwrap();
        let (response, _) = client.send_request(request, true).unwrap();
        let reader = super::H2Reader {
            recv: response.await.unwrap().into_body(),
            buf: bytes::Bytes::new(),
        };
        (reader, receiver.await.unwrap(), server, driver)
    }

    #[tokio::test]
    async fn empty_read_completes_on_an_idle_h2_stream() {
        use tokio::io::AsyncRead;
        let (mut reader, _send, _server, _driver) = stream_pair::<bytes::Bytes>().await;
        let mut cx = std::task::Context::from_waker(futures::task::noop_waker_ref());
        let mut empty = tokio::io::ReadBuf::new(&mut []);
        assert!(matches!(
            std::pin::Pin::new(&mut reader).poll_read(&mut cx, &mut empty),
            std::task::Poll::Ready(Ok(()))
        ));
        assert!(reader.buf.is_empty());
    }

    #[tokio::test]
    async fn partial_h2_reads_preserve_the_unread_suffix_and_eof() {
        use tokio::io::AsyncReadExt;
        let (mut reader, mut send, _server, _driver) = stream_pair::<bytes::Bytes>().await;
        send.send_data(bytes::Bytes::from_static(b"abcdef"), true)
            .unwrap();
        let mut prefix = [0; 2];
        reader.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"ab");
        assert_eq!(reader.buf.as_ref(), b"cdef");
        let pointer = reader.buf.as_ptr();
        reader.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"cd");
        assert_eq!(reader.buf.as_ptr(), pointer.wrapping_add(2));
        let mut suffix = Vec::new();
        reader.read_to_end(&mut suffix).await.unwrap();
        assert_eq!(&suffix, b"ef");
    }

    #[tokio::test]
    async fn h2_batch_sink_coalesces_zero_copy_and_releases_send_budget() {
        use bytes::Buf as _;
        use futures::Sink as _;

        let (reader, send, _server, _driver) = stream_pair::<super::H2Data>().await;
        let mut sink = super::H2BatchSink::new(
            send,
            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(131072)),
        );
        let mut batch = super::PacketBatch::new();
        for n in 0..4u8 {
            let mut packet = super::ZCPacket::new_with_payload(&[n; 64]);
            packet.fill_peer_manager_hdr(1, 2, crate::tunnel::packet_def::PacketType::Data as u8);
            batch.try_push(packet).unwrap();
        }
        std::pin::Pin::new(&mut sink).start_send(batch).unwrap();
        let queued_bytes = sink.pending.remaining();
        assert_eq!(sink.pending.bufs_cnt(), 4);
        assert!(queued_bytes > 0);

        // Consumed and discarded DATA both release admission after the shared limit changes.
        let limit = sink.budget.limit.clone();
        limit.store(6, super::Ordering::Relaxed);
        let mut data = super::H2Data::new(bytes::Bytes::from_static(b"abcdef"), &sink.budget);
        assert_eq!(sink.budget.available(), 0);
        struct WakeCount(std::sync::atomic::AtomicUsize);
        impl std::task::Wake for WakeCount {
            fn wake(self: std::sync::Arc<Self>) {
                self.0.fetch_add(1, super::Ordering::Relaxed);
            }
        }
        let wakes = std::sync::Arc::new(WakeCount(std::sync::atomic::AtomicUsize::new(0)));
        let waker = std::task::Waker::from(wakes.clone());
        let mut blocked = std::task::Context::from_waker(&waker);
        assert!(
            std::pin::Pin::new(&mut sink)
                .poll_flush(&mut blocked)
                .is_pending()
        );
        bytes::Buf::advance(&mut data, 2);
        assert_eq!(wakes.0.load(super::Ordering::Relaxed), 1);
        assert_eq!(sink.budget.available(), 2);
        limit.store(10, super::Ordering::Relaxed);
        assert_eq!(sink.budget.available(), 6);
        drop(data);
        assert_eq!(sink.budget.available(), 10);

        // Restore budget and flush the coalesced batch to H2BatchReader.
        limit.store(131072, super::Ordering::Relaxed);
        use futures::{SinkExt as _, StreamExt as _};
        sink.close().await.unwrap();
        let mut batch_reader = super::H2BatchReader::new(reader.recv);
        let mut received = Vec::new();
        while let Some(item) = batch_reader.next().await {
            for packet in item.unwrap() {
                received.push(packet.payload().to_vec());
            }
        }
        assert_eq!(received.len(), 4);
        for (idx, payload) in received.iter().enumerate() {
            assert_eq!(payload, &[idx as u8; 64]);
        }
    }

    #[test]
    fn receive_credit_remains_charged_after_native_streams_close() {
        use super::{H2ReceiveBudget, ProcessMemoryGovernor};
        use std::sync::Arc;
        let governor = Arc::new(ProcessMemoryGovernor::with_limit(2048));
        let (budget, updates) = H2ReceiveBudget::new(1024, 2048);
        let first = budget.reserve(&governor).unwrap();
        let second = budget.reserve(&governor).unwrap();
        assert!(budget.reserve(&governor).is_none());
        assert_eq!(*updates.borrow(), 4096);
        drop((first, second));
        assert!(governor.try_reserve_owned(1).is_none());
        assert_eq!(*updates.borrow(), 4096);
        let reused = budget.reserve(&governor).unwrap();
        drop(reused);
        let carrier = budget.clone();
        drop(budget);
        assert!(governor.try_reserve_owned(1).is_none());
        drop(carrier);
        assert!(governor.try_reserve_owned(2048).is_some());
    }

    #[tokio::test]
    async fn shared_send_budget_bounds_concurrent_claims_and_wakes_all_waiters() {
        use super::{H2Data, H2SendBudget, Ordering};
        use std::sync::{Arc, Barrier, atomic::AtomicUsize};
        let budget = H2SendBudget::new(Arc::new(AtomicUsize::new(6 * 16384)));
        let barrier = Arc::new(Barrier::new(16));
        let total: usize = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    let budget = budget.clone();
                    let barrier = barrier.clone();
                    scope.spawn(move || {
                        barrier.wait();
                        budget.claim(16384)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .sum()
        });
        assert_eq!(total, 6 * 16384);
        assert_eq!(budget.queued.load(Ordering::Acquire), total);
        let first = budget.notify.notified();
        let second = budget.notify.notified();
        tokio::pin!(first, second);
        first.as_mut().enable();
        second.as_mut().enable();
        let data = H2Data::admitted(bytes::Bytes::from(vec![0; total]), &budget);
        drop(data);
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            first.await;
            second.await;
        })
        .await
        .unwrap();
        assert_eq!(budget.queued.load(Ordering::Acquire), 0);
        assert_eq!(budget.claim(total + 1), total);
        drop(H2Data::admitted(
            bytes::Bytes::from(vec![0; total]),
            &budget,
        ));
    }

    #[test]
    fn routing_record_looks_like_a_tls_handshake_and_not_a_browser_clienthello() {
        use super::{
            QUIC_ROUTING_CID_BYTES, is_tcp_routing_record, routing_cid_bytes, tcp_routing_record,
        };
        use std::time::SystemTime;

        let cid = routing_cid_bytes(b"routing-test-secret-material", SystemTime::now());
        let record = tcp_routing_record(&cid);
        assert_eq!(&record[..3], &[0x16, 0x03, 0x01]);
        assert_eq!(
            u16::from_be_bytes([record[3], record[4]]) as usize,
            QUIC_ROUTING_CID_BYTES
        );
        assert!(is_tcp_routing_record(&record[..5]));
        // Live challenges.cloudflare.com ClientHello is ~1500 bytes (0x06xx),
        // never a 8-byte handshake record.
        assert!(!is_tcp_routing_record(&[0x16, 0x03, 0x01, 0x06, 0x07]));
    }
    fn framed(body: usize, value: u8) -> bytes::Bytes {
        let mut bytes = Vec::with_capacity(body + 4);
        bytes.extend_from_slice(&(body as u32).to_le_bytes());
        bytes.resize(body + 4, value);
        bytes.into()
    }

    #[test]
    fn owned_h2_decoder_handles_every_split_and_coalesced_frame() {
        use super::*;
        let data = framed(96, 0x42);
        for split in 0..=data.len() {
            let mut decoder = H2FrameDecoder::default();
            decoder.load(data.slice(..split));
            let mut packets = Vec::new();
            while let Some(p) = decoder.decode().unwrap() {
                packets.push(p);
            }
            decoder.load(data.slice(split..));
            while let Some(p) = decoder.decode().unwrap() {
                packets.push(p);
            }
            assert_eq!(packets.len(), 1, "split={split}");
            assert_eq!(packets[0].tunnel_payload(), &[0x42; 96]);
            decoder.finish().unwrap();
        }
        let mut coalesced = Vec::new();
        for n in 0..64 {
            coalesced.extend_from_slice(&framed(96, n));
        }
        let coalesced = coalesced.into_boxed_slice().into_vec();
        let pointer = coalesced.as_ptr();
        let mut decoder = H2FrameDecoder::default();
        decoder.load(coalesced.into());
        let mut packets = Vec::new();
        for n in 0..64 {
            let p = decoder.decode().unwrap().unwrap();
            assert_eq!(p.tunnel_payload(), &[n as u8; 96]);
            assert_eq!(
                p.tunnel_payload().as_ptr(),
                pointer.wrapping_add(n * 100 + 4)
            );
            packets.push(p);
        }
        assert!(decoder.decode().unwrap().is_none());
        decoder.finish().unwrap();
    }

    #[test]
    fn owned_h2_decoder_rejects_bad_lengths_before_reserving_and_truncated_eof() {
        use super::*;
        for length in [0_u32, 15, 2001, u32::MAX] {
            let mut decoder = H2FrameDecoder::default();
            decoder.load(Bytes::copy_from_slice(&length.to_le_bytes()));
            assert!(decoder.decode().is_err());
            assert!(decoder.partial.capacity() <= 8);
        }
        for bytes in [Bytes::from_static(&[1, 2]), framed(96, 3).slice(..50)] {
            let mut decoder = H2FrameDecoder::default();
            decoder.load(bytes);
            assert!(decoder.decode().unwrap().is_none());
            assert!(decoder.finish().is_err());
        }
        for length in [PEER_MANAGER_HEADER_SIZE, TCP_MTU_BYTES] {
            let mut decoder = H2FrameDecoder::default();
            decoder.load(framed(length, 7));
            assert_eq!(
                decoder.decode().unwrap().unwrap().tunnel_payload().len(),
                length
            );
            decoder.finish().unwrap();
        }
    }

    #[tokio::test]
    async fn owned_h2_reader_delivers_split_data_and_returns_exact_credit() {
        use futures::StreamExt;
        let (reader, mut send, _server, _driver) = stream_pair::<bytes::Bytes>().await;
        let mut reader = super::H2BatchReader::new(reader.recv);
        let mut data = Vec::new();
        for n in 0..32 {
            data.extend_from_slice(&framed(96, n));
        }
        let data = bytes::Bytes::from(data);
        send.send_data(data.slice(..2), false).unwrap();
        send.send_data(data.slice(2..199), false).unwrap();
        send.send_data(data.slice(199..), true).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut seen = 0usize;
            while let Some(batch) = reader.next().await {
                for p in batch.unwrap() {
                    assert_eq!(p.tunnel_payload(), &[seen as u8; 96]);
                    seen += 1;
                }
            }
            assert_eq!(seen, 32);
            assert!(reader.next().await.is_none());
            assert_eq!(reader.recv.flow_control().used_capacity(), 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn owned_h2_reader_returns_coalesced_credit_at_the_data_boundary() {
        use futures::StreamExt;
        let (reader, mut send, _server, _driver) = stream_pair::<bytes::Bytes>().await;
        let mut reader = super::H2BatchReader::new(reader.recv);
        let count = super::MAX_PACKET_BATCH_SIZE + 1;
        let mut data = Vec::new();
        for n in 0..count {
            data.extend_from_slice(&framed(96, (n % 250) as u8));
        }
        send.send_data(data.into(), true).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let first = reader.next().await.unwrap().unwrap();
            assert_eq!(first.len(), super::MAX_PACKET_BATCH_SIZE);
            assert_eq!(reader.pending_release, super::MAX_PACKET_BATCH_SIZE * 100);
            assert_eq!(reader.recv.flow_control().used_capacity(), count * 100);
            let second = reader.next().await.unwrap().unwrap();
            assert_eq!(second.len(), 1);
            assert_eq!(reader.pending_release, 0);
            assert_eq!(reader.recv.flow_control().used_capacity(), 0);
            assert!(reader.next().await.is_none());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn owned_h2_reader_reports_truncated_frame_once() {
        use futures::StreamExt;
        let (reader, mut send, _server, _driver) = stream_pair::<bytes::Bytes>().await;
        let mut reader = super::H2BatchReader::new(reader.recv);
        send.send_data(framed(96, 1).slice(..50), true).unwrap();
        assert!(reader.next().await.unwrap().is_err());
        assert!(reader.next().await.is_none());
    }

    #[tokio::test]
    async fn h2_packet_reader_treats_clean_remote_reset_as_eof_only_at_frame_boundary() {
        use futures::StreamExt;
        {
            let (reader, mut send, _server, _driver) = stream_pair::<bytes::Bytes>().await;
            let mut reader = super::H2BatchReader::new(reader.recv);
            send.send_data(framed(96, 5), false).unwrap();
            let batch = reader.next().await.unwrap().unwrap();
            assert_eq!(batch.len(), 1);
            assert_eq!(batch.pop_singleton().unwrap().tunnel_payload(), &[5; 96]);
            send.send_reset(h2::Reason::CANCEL);
            assert!(reader.next().await.is_none());
        }
        {
            let (reader, mut send, _server, _driver) = stream_pair::<bytes::Bytes>().await;
            let mut reader = super::H2BatchReader::new(reader.recv);
            send.send_reset(h2::Reason::CANCEL);
            assert!(reader.next().await.is_none());
        }
        {
            let (reader, mut send, _server, _driver) = stream_pair::<bytes::Bytes>().await;
            let mut reader = super::H2BatchReader::new(reader.recv);
            send.send_data(framed(96, 9).slice(..50), false).unwrap();
            tokio::select! {
                _ = reader.next() => panic!("partial frame should not yield yet"),
                _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
            }
            send.send_reset(h2::Reason::CANCEL);
            let mut saw_err = false;
            while let Some(item) = reader.next().await {
                if item.is_err() {
                    saw_err = true;
                    break;
                }
            }
            assert!(saw_err);
        }
    }

    fn decoy_flags(secret: &str) -> crate::common::config::Flags {
        let mut flags = gen_default_flags();
        flags.camouflage_config_mut().server_names = vec!["challenges.cloudflare.com".to_owned()];
        flags
            .camouflage_config_mut()
            .set_decoy_upstream("127.0.0.1:9".to_owned());
        flags.camouflage_config_mut().admission_secret = secret.to_owned();
        flags
    }

    fn plain_flags(secret: &str) -> crate::common::config::Flags {
        let mut flags = gen_default_flags();
        flags.camouflage_config_mut().admission_secret = secret.to_owned();
        flags
    }

    async fn round_trip_h2_tunnel_pair(
        a: Box<dyn crate::tunnel::Tunnel>,
        b: Box<dyn crate::tunnel::Tunnel>,
    ) {
        use crate::tunnel::{
            TransportBindingKind,
            batch::PacketBatch,
            packet_def::{PacketType, ZCPacket},
        };
        use futures::{SinkExt, StreamExt};

        let binding = a.transport_binding().unwrap();
        assert_eq!(binding.kind, TransportBindingKind::Http2TlsExporterV1);
        assert_eq!(Some(binding), b.transport_binding());
        let (mut ar, mut aw) = a.split();
        let (mut br, mut bw) = b.split();
        let mut packet = ZCPacket::new_with_payload(b"mixed-decoy-h2-payload");
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        aw.send(PacketBatch::singleton(packet)).await.unwrap();
        bw.send(br.next().await.unwrap().unwrap()).await.unwrap();
        assert_eq!(
            ar.next()
                .await
                .unwrap()
                .unwrap()
                .pop_singleton()
                .unwrap()
                .payload(),
            b"mixed-decoy-h2-payload"
        );
    }

    #[tokio::test]
    async fn punched_h2_succeeds_across_mixed_decoy_camouflage() {
        use tokio::net::{TcpListener, TcpStream};

        let secret = "mixed-camouflage-shared-secret";
        for (client_flags, server_flags) in [
            (decoy_flags(secret), plain_flags(secret)),
            (plain_flags(secret), decoy_flags(secret)),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let url: url::Url = format!("h2://{addr}").parse().unwrap();
            let acceptor = super::tls_acceptor(&server_flags).unwrap();

            let (client, server) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let server_fut = async {
                    let (stream, _) = listener.accept().await.unwrap();
                    super::accept_punched(stream, &acceptor, url.clone(), &server_flags).await
                };
                let client_fut = async {
                    let stream = TcpStream::connect(addr).await.unwrap();
                    super::connect_punched(stream, url.clone(), &client_flags).await
                };
                tokio::join!(client_fut, server_fut)
            })
            .await
            .unwrap();

            round_trip_h2_tunnel_pair(client.unwrap(), server.unwrap()).await;
        }
    }

    #[tokio::test]
    async fn static_non_decoy_h2_listener_accepts_marked_and_unmarked_clients() {
        use tokio::net::{TcpListener, TcpStream};

        let secret = "mixed-camouflage-shared-secret";
        let server_flags = plain_flags(secret);
        let acceptor = super::tls_acceptor(&server_flags).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url: url::Url = format!("h2://{addr}").parse().unwrap();

        for client_flags in [decoy_flags(secret), plain_flags(secret)] {
            let (client, server) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let server_fut = async {
                    let (stream, _) = listener.accept().await.unwrap();
                    super::accept(stream, &acceptor, url.clone(), &server_flags).await
                };
                let client_fut = async {
                    let stream = TcpStream::connect(addr).await.unwrap();
                    super::connect(stream, url.clone(), &client_flags).await
                };
                tokio::join!(client_fut, server_fut)
            })
            .await
            .unwrap();

            round_trip_h2_tunnel_pair(client.unwrap(), server.unwrap().unwrap()).await;
        }
    }

    #[tokio::test]
    async fn default_camouflage_http2_cross_mode_and_authority() {
        use crate::common::config::NetworkIdentity;
        use crate::common::global_ctx::tests::get_mock_global_ctx_with_network;
        use tokio::net::{TcpListener, TcpStream};

        let ctx = get_mock_global_ctx_with_network(Some(NetworkIdentity::new(
            "mesh".to_owned(),
            "shared-network-secret-material".to_owned(),
        )));
        let default_flags = crate::tunnel::stealth_tls::ConnectIpAdmission::stream_flags(&ctx);

        let ip_url: url::Url = "https://127.0.0.1:15888".parse().unwrap();
        let authority = default_flags
            .camouflage_config()
            .effective_server_name_for("127.0.0.1".parse().unwrap());
        let request = super::connect_ip_request(&ip_url, None, authority).unwrap();
        assert_eq!(
            request.uri().authority().map(|a| a.as_str()),
            Some("challenges.cloudflare.com")
        );

        let mut sni_flags = default_flags.clone();
        sni_flags.camouflage_config_mut().server_names =
            vec!["challenges.cloudflare.com".to_owned()];
        sni_flags
            .camouflage_config_mut()
            .set_decoy_upstream("127.0.0.1:9".to_owned());
        sni_flags.camouflage_config_mut().sni_routing = true;

        let decoy_server_flags = decoy_flags("shared-network-secret-material");
        for (client_flags, server_flags) in [
            (&default_flags, &default_flags),
            (&default_flags, &sni_flags),
            (&default_flags, &decoy_server_flags),
            (&sni_flags, &sni_flags),
        ] {
            let acceptor = super::tls_acceptor(server_flags).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let url: url::Url = format!("h2://{addr}").parse().unwrap();
            let (client, server) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let server_fut = async {
                    let (stream, _) = listener.accept().await.unwrap();
                    super::accept(stream, &acceptor, url.clone(), server_flags).await
                };
                let client_fut = async {
                    let stream = TcpStream::connect(addr).await.unwrap();
                    super::connect(stream, url.clone(), client_flags).await
                };
                tokio::join!(client_fut, server_fut)
            })
            .await
            .unwrap();
            round_trip_h2_tunnel_pair(client.unwrap(), server.unwrap().unwrap()).await;
        }

        for (client_flags, server_flags) in [
            (&sni_flags, &decoy_server_flags),
            (&default_flags, &sni_flags),
        ] {
            let acceptor = super::tls_acceptor(server_flags).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let url: url::Url = format!("h2://{addr}").parse().unwrap();
            let (client, server) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let server_fut = async {
                    let (stream, _) = listener.accept().await.unwrap();
                    super::accept_punched(stream, &acceptor, url.clone(), server_flags).await
                };
                let client_fut = async {
                    let stream = TcpStream::connect(addr).await.unwrap();
                    super::connect_punched(stream, url.clone(), client_flags).await
                };
                tokio::join!(client_fut, server_fut)
            })
            .await
            .unwrap();
            round_trip_h2_tunnel_pair(client.unwrap(), server.unwrap()).await;
        }

        // Unauthenticated probes (missing routing marker or wrong SNI) without decoy_upstream
        // must be rejected and dropped cleanly without completing TLS.
        let acceptor = super::tls_acceptor(&default_flags).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url: url::Url = format!("h2://{addr}").parse().unwrap();

        let accept_task = tokio::spawn({
            let acceptor = acceptor.clone();
            let flags = default_flags.clone();
            let url = url.clone();
            async move {
                let (stream, _) = listener.accept().await.unwrap();
                super::accept(stream, &acceptor, url, &flags).await
            }
        });
        let probe = TcpStream::connect(addr).await.unwrap();
        assert!(
            super::super::browser_tls::connect(probe, "challenges.cloudflare.com", &[b"h2"], false)
                .await
                .is_err(),
            "unmarked H2 probe should be dropped before TLS completes"
        );
        assert!(accept_task.await.unwrap().is_err());

        // Even with sni_routing = true and no decoy_upstream, wrong SNI ("localhost") must fail TLS.
        let mut sni_no_decoy = default_flags.clone();
        sni_no_decoy.camouflage_config_mut().sni_routing = true;
        let acceptor = super::tls_acceptor(&sni_no_decoy).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url: url::Url = format!("h2://{addr}").parse().unwrap();
        let accept_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            super::accept(stream, &acceptor, url, &sni_no_decoy).await
        });
        let probe = TcpStream::connect(addr).await.unwrap();
        assert!(
            super::super::browser_tls::connect(probe, "localhost", &[b"h2"], false)
                .await
                .is_err(),
            "wrong SNI probe must be rejected at TLS"
        );
        assert!(accept_task.await.unwrap().is_err());
    }
}
