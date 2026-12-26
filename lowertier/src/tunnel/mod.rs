use std::{
    collections::hash_map::DefaultHasher,
    hash::Hasher,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
};

use crate::{
    common::{dns::socket_addrs, error::Error, underlay_policy::UnderlayPolicy},
    proto::common::TunnelInfo,
};
use async_trait::async_trait;
use futures::{Sink, Stream};
use socket2::Protocol;
use std::fmt::Debug;
use strum::{Display, EnumString, IntoStaticStr, VariantArray};
use tokio::time::error::Elapsed;

use self::packet_def::ZCPacket;

#[cfg(test)]
mod caddy_tests;

pub mod batch;
mod browser_tls;
pub mod buf;
pub mod common;
mod decoy;
#[doc(hidden)]
pub use decoy::ProbeGuard;
pub mod direct;
pub mod filter;
pub mod mpsc;
pub mod packet_def;
pub(crate) mod queue_feedback;
pub mod ring;
pub(crate) mod sni_passthrough;
pub mod stats;
pub mod stream_proxy;
pub mod tcp;
mod tcp_dial;
pub(crate) mod tcp_lanes;
mod tcp_socket;

pub mod quic;

pub mod http2;

pub(crate) mod stealth_tls;

pub mod websocket;

#[derive(thiserror::Error, Debug)]
pub enum TunnelError {
    #[error("io error: {0}")]
    IOError(#[from] std::io::Error),
    #[error("invalid packet. msg: {0}")]
    InvalidPacket(String),
    #[error("exceed max packet size. max: {0}, input: {1}")]
    ExceedMaxPacketSize(usize, usize),

    #[error("invalid protocol: {0}")]
    InvalidProtocol(String),
    #[error("invalid addr: {0}")]
    InvalidAddr(String),

    #[error("internal error {0}")]
    InternalError(String),

    #[error("conn id not match, expect: {0}, actual: {1}")]
    ConnIdNotMatch(u32, u32),
    #[error("buffer full")]
    BufferFull,

    #[error("timeout")]
    Timeout(#[from] Elapsed),

    #[error("anyhow error: {0}")]
    Anyhow(#[from] anyhow::Error),

    #[error("shutdown")]
    Shutdown,

    #[error("no dns record found")]
    NoDnsRecordFound(IpVersion),

    #[error("underlay policy denied path: {0}")]
    UnderlayPolicyDenied(String),

    #[error("websocket error: {0}")]
    WebSocketError(#[from] tokio_websockets::Error),

    #[error("tunnel error: {0}")]
    TunError(String),
}

pub type StreamT = packet_def::ZCPacket;
pub type StreamItem = Result<StreamT, TunnelError>;
pub type SinkItem = packet_def::ZCPacket;
pub type SinkError = TunnelError;

pub type BatchStreamItem = Result<batch::PacketBatch, TunnelError>;
pub type BatchSinkItem = batch::PacketBatch;

/// Identifies the derivation scheme for a transport binding.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TransportBindingKind {
    QuicTlsExporterV1,
    WssTlsExporterV1,
    Http2TlsExporterV1,
    TlsExporterLanesV1,
}

/// Immutable, fixed-size binding for one authenticated transport connection.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TransportBinding {
    pub kind: TransportBindingKind,
    pub bytes: [u8; 32],
}

pub type ReceiveBackpressure = Arc<AtomicBool>;

/// Authentication state and validated endpoint information for a movable transport path.
pub struct TunnelPathState {
    pub(crate) peer_authenticated: AtomicBool,
    pub(crate) info: parking_lot::RwLock<TunnelInfo>,
    transport_rtt_us: AtomicU32,
    transport_loss_ppm: AtomicU32,
    siblings: parking_lot::Mutex<Vec<std::sync::Weak<TunnelPathState>>>,
}

impl TunnelPathState {
    pub(crate) fn new(info: TunnelInfo, peer_authenticated: bool) -> Self {
        Self {
            peer_authenticated: AtomicBool::new(peer_authenticated),
            info: parking_lot::RwLock::new(info),
            transport_rtt_us: AtomicU32::new(0),
            transport_loss_ppm: AtomicU32::new(0),
            siblings: parking_lot::Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn update_transport_health(&self, rtt_us: u32, loss_ppm: u32) {
        self.transport_rtt_us.store(rtt_us, Ordering::Relaxed);
        self.transport_loss_ppm.store(loss_ppm, Ordering::Relaxed);
    }

    pub(crate) fn transport_rtt_us(&self) -> u32 {
        self.transport_rtt_us.load(Ordering::Relaxed)
    }

    pub(crate) fn transport_loss_ppm(&self) -> u32 {
        self.transport_loss_ppm.load(Ordering::Relaxed)
    }

    pub(crate) fn link_sibling(&self, sibling: &Arc<TunnelPathState>) {
        if self
            .peer_authenticated
            .load(std::sync::atomic::Ordering::Acquire)
        {
            sibling.mark_peer_authenticated();
        }
        let mut siblings = self.siblings.lock();
        siblings.retain(|weak| weak.strong_count() > 0);
        siblings.push(Arc::downgrade(sibling));
    }

    pub(crate) fn mark_peer_authenticated(&self) {
        self.peer_authenticated
            .store(true, std::sync::atomic::Ordering::Release);
        let siblings: Vec<Arc<TunnelPathState>> = {
            let mut guard = self.siblings.lock();
            guard.retain(|weak| weak.strong_count() > 0);
            guard.iter().filter_map(std::sync::Weak::upgrade).collect()
        };
        for sibling in siblings {
            sibling.mark_peer_authenticated();
        }
    }
}

pub trait ZCPacketStream: Stream<Item = StreamItem> + Send {}
impl<T> ZCPacketStream for T where T: Stream<Item = StreamItem> + Send {}
pub trait ZCPacketSink: Sink<SinkItem, Error = SinkError> + Send {}
impl<T> ZCPacketSink for T where T: Sink<SinkItem, Error = SinkError> + Send {}

pub trait PacketBatchStream: Stream<Item = BatchStreamItem> + Send {}
impl<T> PacketBatchStream for T where T: Stream<Item = BatchStreamItem> + Send {}
pub trait PacketBatchSink: Sink<BatchSinkItem, Error = SinkError> + Send {}
impl<T> PacketBatchSink for T where T: Sink<BatchSinkItem, Error = SinkError> + Send {}

pub type SplitTunnel = (
    Pin<Box<dyn PacketBatchStream>>,
    Pin<Box<dyn PacketBatchSink>>,
);

/// Owned ingress streams and one shared egress sink for a tunnel.
///
/// Most tunnel transports expose one stream. Linux multiqueue TUN exposes one
/// stream per kernel queue so each queue can keep its own bounded worker.
pub type SplitIngressTunnel = (
    Vec<Pin<Box<dyn PacketBatchStream>>>,
    Pin<Box<dyn PacketBatchSink>>,
);

#[auto_impl::auto_impl(Box, Arc)]
pub trait Tunnel: Send {
    fn split(&self) -> SplitTunnel;

    /// Return independent ingress streams when the transport can preserve them.
    ///
    /// The default keeps every existing tunnel on one stream and one worker.
    fn split_ingress_queues(&self) -> SplitIngressTunnel {
        let (stream, sink) = self.split();
        (vec![stream], sink)
    }

    fn info(&self) -> Option<TunnelInfo>;

    /// Return shared path state when the transport supports validated endpoint changes.
    fn path_state(&self) -> Option<Arc<TunnelPathState>> {
        None
    }

    /// Return the binding for this transport connection, when one exists.
    ///
    /// QUIC, WSS, and HTTP/2 TCP tunnels derive this value from the TLS
    /// exporter. Other transports return `None` because they do not expose an
    /// equivalent connection secret.
    fn transport_binding(&self) -> Option<TransportBinding> {
        None
    }

    fn is_transport_authenticated(&self) -> bool {
        false
    }

    /// Return the setup limits that successful peer authentication can remove.
    fn probe_guard(&self) -> Option<Arc<ProbeGuard>> {
        None
    }

    fn pinned_peer_key(&self) -> Option<&str> {
        None
    }

    fn tcp_proxy(&self) -> Option<Arc<stream_proxy::ProxyEndpoint>> {
        None
    }

    /// Report local transport receive backpressure to connection liveness.
    fn receive_backpressure(&self) -> Option<ReceiveBackpressure> {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum IpVersion {
    V4,
    V6,
    Both,
}

#[async_trait]
#[auto_impl::auto_impl(Box)]
pub trait TunnelListener: Send {
    async fn listen(&mut self) -> Result<(), TunnelError>;
    async fn accept(&mut self) -> Result<Box<dyn Tunnel>, TunnelError>;
    fn local_url(&self) -> url::Url;
}

#[async_trait]
#[auto_impl::auto_impl(Box, &mut)]
pub trait TunnelConnector: Send {
    async fn connect(&mut self) -> Result<Box<dyn Tunnel>, TunnelError>;
    fn remote_url(&self) -> url::Url;
    fn set_bind_addrs(&mut self, _addrs: Vec<SocketAddr>) {}
    fn set_ip_version(&mut self, _ip_version: IpVersion) {}
    fn set_resolved_addr(&mut self, _addr: SocketAddr) {}
    fn set_underlay_policy(&mut self, _policy: Arc<UnderlayPolicy>) {}
    /// Linux SO_MARK to apply to outbound sockets. `None` leaves SO_MARK
    /// untouched; `Some(mark)` applies that exact value (including `Some(0)`).
    /// Default impl is a no-op; IP-based connectors override.
    fn set_socket_mark(&mut self, _socket_mark: Option<u32>) {}
    fn set_pinned_peer_key(&mut self, _key: Option<String>) {}
}

pub fn build_url_from_socket_addr(addr: &String, scheme: &str) -> url::Url {
    if let Ok(sock_addr) = addr.parse::<SocketAddr>() {
        let url_str = format!("{}://0.0.0.0", scheme);
        let mut ret_url = url::Url::parse(url_str.as_str())
            .unwrap_or_else(|_| panic!("invalid url: {}", url_str));
        ret_url.set_ip_host(sock_addr.ip()).unwrap();
        ret_url.set_port(Some(sock_addr.port())).unwrap();
        ret_url
    } else {
        url::Url::parse(format!("{}://{}", scheme, addr).as_str()).unwrap()
    }
}

impl std::fmt::Debug for dyn Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunnel")
            .field("info", &self.info())
            .finish()
    }
}

impl std::fmt::Debug for dyn TunnelConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelConnector")
            .field("remote_url", &self.remote_url())
            .finish()
    }
}

impl std::fmt::Debug for dyn TunnelListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelListener")
            .field("local_url", &self.local_url())
            .finish()
    }
}

#[async_trait::async_trait]
pub(crate) trait FromUrl {
    async fn from_url(url: url::Url, ip_version: IpVersion) -> Result<Self, TunnelError>
    where
        Self: Sized;
}

#[async_trait::async_trait]
impl FromUrl for SocketAddr {
    async fn from_url(url: url::Url, ip_version: IpVersion) -> Result<Self, TunnelError> {
        let addrs = socket_addrs(&url, || {
            IpScheme::try_from(&url).ok().map(IpScheme::default_port)
        })
        .await
        .map_err(|e| {
            TunnelError::InvalidAddr(format!(
                "failed to resolve socket addr, url: {}, error: {}",
                url, e
            ))
        })?;
        tracing::debug!(?addrs, ?ip_version, ?url, "convert url to socket addrs");
        let addrs = addrs
            .into_iter()
            .filter(|addr| match ip_version {
                IpVersion::V4 => addr.is_ipv4(),
                IpVersion::V6 => addr.is_ipv6(),
                IpVersion::Both => true,
            })
            .collect::<Vec<_>>();

        use rand::seq::SliceRandom;
        // randomly select one address
        addrs
            .choose(&mut rand::thread_rng())
            .copied()
            .ok_or(TunnelError::NoDnsRecordFound(ip_version))
    }
}

#[async_trait::async_trait]
impl FromUrl for uuid::Uuid {
    async fn from_url(url: url::Url, _ip_version: IpVersion) -> Result<Self, TunnelError> {
        let o = url.host_str().unwrap();
        let o = uuid::Uuid::parse_str(o).map_err(|e| TunnelError::InvalidAddr(e.to_string()))?;
        Ok(o)
    }
}

pub struct TunnelUrl {
    inner: url::Url,
}

impl From<url::Url> for TunnelUrl {
    fn from(url: url::Url) -> Self {
        TunnelUrl { inner: url }
    }
}

impl From<TunnelUrl> for url::Url {
    fn from(url: TunnelUrl) -> Self {
        url.into_inner()
    }
}

impl TunnelUrl {
    pub fn into_inner(self) -> url::Url {
        self.inner
    }

    pub fn bind_dev(&self) -> Option<String> {
        self.inner.path().strip_prefix("/").and_then(|s| {
            if s.is_empty() {
                None
            } else {
                Some(String::from_utf8(percent_encoding::percent_decode_str(s).collect()).unwrap())
            }
        })
    }
}

pub fn generate_digest_from_str(str1: &str, str2: &str, digest: &mut [u8]) {
    let mut hasher = DefaultHasher::new();
    hasher.write(str1.as_bytes());
    hasher.write(str2.as_bytes());

    assert_eq!(digest.len() % 8, 0, "digest length must be multiple of 8");

    let shard_count = digest.len() / 8;
    for i in 0..shard_count {
        digest[i * 8..(i + 1) * 8].copy_from_slice(&hasher.finish().to_be_bytes());
        hasher.write(&digest[..(i + 1) * 8]);
    }
}

#[derive(Debug, Clone, Copy)]
struct IpSchemeAttributes {
    protocol: Protocol,
    port_offset: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Display, EnumString, IntoStaticStr, VariantArray)]
#[strum(serialize_all = "lowercase")]
pub enum IpScheme {
    H2,
    Quic,
    Wss,
}

impl IpScheme {
    const fn attributes(self) -> IpSchemeAttributes {
        let (protocol, port_offset) = match self {
            Self::H2 => (Protocol::TCP, 0),
            Self::Quic => (Protocol::UDP, 2),
            Self::Wss => (Protocol::TCP, 2),
        };
        IpSchemeAttributes {
            protocol,
            port_offset,
        }
    }
    pub const fn protocol(self) -> Protocol {
        self.attributes().protocol
    }

    pub const fn port_offset(self) -> u16 {
        self.attributes().port_offset
    }

    pub const fn default_port(self) -> u16 {
        match self {
            Self::Wss => 443,
            _ => 11010 + self.port_offset(),
        }
    }
}

impl TryFrom<&url::Url> for IpScheme {
    type Error = Error;

    fn try_from(value: &url::Url) -> Result<Self, Self::Error> {
        value
            .scheme()
            .parse()
            .map_err(|_| Error::InvalidUrl(value.to_string()))
    }
}

pub fn get_protocol_by_url(l: &url::Url) -> Result<Protocol, Error> {
    Ok(IpScheme::try_from(l)?.protocol())
}

macro_rules! __matches_protocol__ {
    ($url:expr, $( $pattern:pat_param )|+ ) => {
        matches!($crate::tunnel::get_protocol_by_url($url), Ok($( $pattern )|+))
    };
}

pub(crate) use __matches_protocol__ as matches_protocol;

#[cfg(test)]
mod caddy_tcp_tests;
