use anyhow::Context;
use cidr::Ipv4Inet;
use core::panic;
use crossbeam::atomic::AtomicCell;
use dashmap::DashMap;
use pnet::packet::MutablePacket;
use pnet::packet::Packet;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::{Ipv4Packet, MutableIpv4Packet};
use pnet::packet::tcp::{MutableTcpPacket, TcpPacket};
use quanta::Instant;
use socket2::{SockRef, TcpKeepalive};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context as TaskContext, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tracing::Instrument;

use crate::common::error::Result;
use crate::common::global_ctx::{ArcGlobalCtx, GlobalCtx};
use crate::common::join_joinset_background;
use crate::common::log;
use crate::common::stats_manager::{LabelSet, LabelType, MetricName};
#[cfg(feature = "smoltcp")]
use crate::peers::fabric::{FabricBatch, FabricPayloadKind};
use crate::peers::peer_manager::PeerManager;
use crate::peers::{NicPacketFilter, PeerPacketFilter};
#[cfg(feature = "smoltcp")]
use crate::tunnel::batch::PacketBatch;
use crate::tunnel::packet_def::{PacketType, PeerManagerHeader, ZCPacket};

use super::CidrSet;

#[cfg(feature = "smoltcp")]
use super::tokio_smoltcp::{self, Net, NetConfig, channel_device};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NatDstEntryState {
    SynReceived,
    ConnectingDst,
    Connected,
    Closed,
    ClosingSrc,
    ClosingDst,
}

#[derive(Debug)]
pub struct NatDstEntry {
    id: uuid::Uuid,
    src: SocketAddr,
    real_dst: SocketAddr,
    mapped_dst: SocketAddr,
    start_time: Instant,
    tasks: Mutex<JoinSet<()>>,
    state: AtomicCell<NatDstEntryState>,
}

impl NatDstEntry {
    pub fn new(src: SocketAddr, real_dst: SocketAddr, mapped_dst: SocketAddr) -> Self {
        Self {
            id: uuid::Uuid::new_v4(),
            src,
            real_dst,
            mapped_dst,
            start_time: Instant::now(),
            tasks: Mutex::new(JoinSet::new()),
            state: AtomicCell::new(NatDstEntryState::SynReceived),
        }
    }
}

enum ProxyTcpStream {
    KernelTcpStream(TcpStream),
    #[cfg(feature = "smoltcp")]
    SmolTcpStream(tokio_smoltcp::TcpStream),
}

const ADAPTIVE_COPY_INITIAL_BUF: usize = 8 * 1024;
const ADAPTIVE_COPY_MEDIUM_BUF: usize = 32 * 1024;
const ADAPTIVE_COPY_MAX_BUF: usize = 64 * 1024;
const ADAPTIVE_COPY_MEDIUM_THRESHOLD: u64 = 64 * 1024;
const ADAPTIVE_COPY_MAX_THRESHOLD: u64 = 256 * 1024;
const ADAPTIVE_COPY_MAX_ITERS_PER_POLL: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AdaptiveCopyStats {
    a_to_b_bytes: u64,
    b_to_a_bytes: u64,
    a_to_b_buf_size: usize,
    b_to_a_buf_size: usize,
}

struct AdaptiveCopyBuffer {
    read_done: bool,
    need_flush: bool,
    pos: usize,
    cap: usize,
    amt: u64,
    buf: Box<[u8]>,
}

impl AdaptiveCopyBuffer {
    fn new() -> Self {
        Self {
            read_done: false,
            need_flush: false,
            pos: 0,
            cap: 0,
            amt: 0,
            buf: vec![0u8; ADAPTIVE_COPY_INITIAL_BUF].into_boxed_slice(),
        }
    }

    fn maybe_grow(&mut self) {
        let target = if self.amt >= ADAPTIVE_COPY_MAX_THRESHOLD {
            ADAPTIVE_COPY_MAX_BUF
        } else if self.amt >= ADAPTIVE_COPY_MEDIUM_THRESHOLD {
            ADAPTIVE_COPY_MEDIUM_BUF
        } else {
            ADAPTIVE_COPY_INITIAL_BUF
        };
        if target > self.buf.len() {
            self.buf = vec![0u8; target].into_boxed_slice();
        }
    }

    fn poll_copy<R, W>(
        &mut self,
        cx: &mut TaskContext<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
    ) -> Poll<io::Result<u64>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
    {
        let mut iters = 0;
        loop {
            if self.pos == self.cap && !self.read_done {
                if iters >= ADAPTIVE_COPY_MAX_ITERS_PER_POLL {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                iters += 1;
                self.maybe_grow();
                let me = &mut *self;
                let mut read_buf = ReadBuf::new(&mut me.buf);
                match reader.as_mut().poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => {
                        let n = read_buf.filled().len();
                        if n == 0 {
                            self.read_done = true;
                        } else {
                            self.pos = 0;
                            self.cap = n;
                        }
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        if self.need_flush {
                            ready!(writer.as_mut().poll_flush(cx))?;
                            self.need_flush = false;
                        }
                        return Poll::Pending;
                    }
                }
            }

            while self.pos < self.cap {
                let i = ready!(
                    writer
                        .as_mut()
                        .poll_write(cx, &self.buf[self.pos..self.cap])
                )?;
                if i == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte into writer",
                    )));
                }
                self.pos += i;
                self.amt += i as u64;
                self.need_flush = true;
            }

            if self.pos == self.cap && self.read_done {
                ready!(writer.as_mut().poll_flush(cx))?;
                return Poll::Ready(Ok(self.amt));
            }
        }
    }
}

enum TransferState {
    Running(AdaptiveCopyBuffer),
    ShuttingDown { amt: u64, buf_size: usize },
    Done { amt: u64, buf_size: usize },
}

fn transfer_one_direction<A, B>(
    cx: &mut TaskContext<'_>,
    state: &mut TransferState,
    r: &mut A,
    w: &mut B,
) -> Poll<io::Result<(u64, usize)>>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut r = Pin::new(r);
    let mut w = Pin::new(w);

    loop {
        match state {
            TransferState::Running(buf) => {
                let count = ready!(buf.poll_copy(cx, r.as_mut(), w.as_mut()))?;
                let buf_size = buf.buf.len();
                *state = TransferState::ShuttingDown {
                    amt: count,
                    buf_size,
                };
            }
            TransferState::ShuttingDown { amt, buf_size } => {
                ready!(w.as_mut().poll_shutdown(cx))?;
                let done = (*amt, *buf_size);
                *state = TransferState::Done {
                    amt: done.0,
                    buf_size: done.1,
                };
            }
            TransferState::Done { amt, buf_size } => {
                return Poll::Ready(Ok((*amt, *buf_size)));
            }
        }
    }
}

struct CopyBidirectionalAdaptive<'a, A: ?Sized, B: ?Sized> {
    a: &'a mut A,
    b: &'a mut B,
    a_to_b: TransferState,
    b_to_a: TransferState,
}

impl<A, B> Future for CopyBidirectionalAdaptive<'_, A, B>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    type Output = io::Result<AdaptiveCopyStats>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let Self {
            a,
            b,
            a_to_b,
            b_to_a,
        } = &mut *self;

        let ab_poll = transfer_one_direction(cx, a_to_b, &mut *a, &mut *b);
        let ba_poll = transfer_one_direction(cx, b_to_a, &mut *b, &mut *a);

        let ab_done = match ab_poll {
            Poll::Ready(Ok(val)) => Some(val),
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => None,
        };
        let ba_done = match ba_poll {
            Poll::Ready(Ok(val)) => Some(val),
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => None,
        };

        match (ab_done, ba_done) {
            (Some((a_to_b_bytes, a_to_b_buf_size)), Some((b_to_a_bytes, b_to_a_buf_size))) => {
                Poll::Ready(Ok(AdaptiveCopyStats {
                    a_to_b_bytes,
                    b_to_a_bytes,
                    a_to_b_buf_size,
                    b_to_a_buf_size,
                }))
            }
            _ => Poll::Pending,
        }
    }
}

async fn copy_bidirectional_adaptive_with_stats<A, B>(
    a: &mut A,
    b: &mut B,
) -> io::Result<AdaptiveCopyStats>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    CopyBidirectionalAdaptive {
        a,
        b,
        a_to_b: TransferState::Running(AdaptiveCopyBuffer::new()),
        b_to_a: TransferState::Running(AdaptiveCopyBuffer::new()),
    }
    .await
}

async fn copy_bidirectional_adaptive<A, B>(a: &mut A, b: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let stats = copy_bidirectional_adaptive_with_stats(a, b).await?;
    Ok((stats.a_to_b_bytes, stats.b_to_a_bytes))
}

#[cfg(target_os = "linux")]
mod linux_splice {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use tokio::io::{AsyncWriteExt, Interest};
    use tokio::net::TcpStream;

    const SPLICE_CHUNK_SIZE: usize = 64 * 1024;

    struct SplicePipe {
        read: OwnedFd,
        write: OwnedFd,
        buffered: usize,
    }

    impl SplicePipe {
        fn new() -> io::Result<Self> {
            let mut fds = [0 as nix::libc::c_int; 2];
            let ret = unsafe {
                nix::libc::pipe2(
                    fds.as_mut_ptr(),
                    nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC,
                )
            };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: pipe2 initialized both descriptors on success.
            let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            Ok(Self {
                read,
                write,
                buffered: 0,
            })
        }

        fn drain_buffered(&mut self) -> io::Result<Vec<u8>> {
            let expected = self.buffered;
            if expected == 0 {
                return Ok(Vec::new());
            }
            let mut buf = vec![0u8; expected];
            let mut read_total = 0;
            while read_total < expected {
                let n = unsafe {
                    nix::libc::read(
                        self.read.as_raw_fd(),
                        buf[read_total..].as_mut_ptr().cast(),
                        expected - read_total,
                    )
                };
                if n > 0 {
                    read_total += n as usize;
                } else if n == 0 {
                    break;
                } else {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.kind() == io::ErrorKind::WouldBlock {
                        break;
                    }
                    return Err(err);
                }
            }
            buf.truncate(read_total);
            self.buffered = 0;
            Ok(buf)
        }
    }

    enum SpliceError {
        Unsupported,
        Io(io::Error),
    }

    fn is_splice_unsupported(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(nix::libc::ENOSYS | nix::libc::EINVAL | nix::libc::EPERM)
        )
    }

    fn splice_once(fd_in: RawFd, fd_out: RawFd, len: usize) -> io::Result<usize> {
        loop {
            let n = unsafe {
                nix::libc::splice(
                    fd_in,
                    std::ptr::null_mut(),
                    fd_out,
                    std::ptr::null_mut(),
                    len,
                    nix::libc::SPLICE_F_MOVE | nix::libc::SPLICE_F_NONBLOCK,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    fn shutdown_write_fd(fd: RawFd) -> io::Result<()> {
        let ret = unsafe { nix::libc::shutdown(fd, nix::libc::SHUT_WR) };
        if ret == 0 {
            Ok(())
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(nix::libc::ENOTCONN) {
                Ok(())
            } else {
                Err(err)
            }
        }
    }

    async fn splice_one_direction(
        src: &TcpStream,
        dst: &TcpStream,
        pipe: &mut SplicePipe,
    ) -> Result<u64, SpliceError> {
        let src_fd = src.as_raw_fd();
        let dst_fd = dst.as_raw_fd();
        let pipe_r = pipe.read.as_raw_fd();
        let pipe_w = pipe.write.as_raw_fd();
        let mut total = 0u64;

        loop {
            // The pipe is drained to zero before refilling, so EAGAIN from
            // splicing `src -> pipe_w` reliably reflects `src` readability.
            debug_assert_eq!(pipe.buffered, 0);
            let moved = loop {
                src.readable().await.map_err(SpliceError::Io)?;
                match src.try_io(Interest::READABLE, || {
                    splice_once(src_fd, pipe_w, SPLICE_CHUNK_SIZE)
                }) {
                    Ok(0) => {
                        shutdown_write_fd(dst_fd).map_err(SpliceError::Io)?;
                        return Ok(total);
                    }
                    Ok(n) => break n,
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) if is_splice_unsupported(&e) => return Err(SpliceError::Unsupported),
                    Err(e) => return Err(SpliceError::Io(e)),
                }
            };
            pipe.buffered = moved;

            // Drain all buffered bytes before polling `src` again so EAGAIN
            // from splicing `pipe_r -> dst` reliably reflects `dst` writability.
            while pipe.buffered > 0 {
                dst.writable().await.map_err(SpliceError::Io)?;
                let to_write = pipe.buffered;
                match dst.try_io(Interest::WRITABLE, || splice_once(pipe_r, dst_fd, to_write)) {
                    Ok(0) => {
                        return Err(SpliceError::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "splice wrote zero bytes into destination socket",
                        )));
                    }
                    Ok(n) => {
                        pipe.buffered -= n;
                        total += n as u64;
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) if is_splice_unsupported(&e) => return Err(SpliceError::Unsupported),
                    Err(e) => return Err(SpliceError::Io(e)),
                }
            }
        }
    }

    pub(super) async fn copy_bidirectional_splice_or_fallback(
        a: &mut TcpStream,
        b: &mut TcpStream,
    ) -> io::Result<(u64, u64)> {
        let (mut pipe_ab, mut pipe_ba) = match (SplicePipe::new(), SplicePipe::new()) {
            (Ok(ab), Ok(ba)) => (ab, ba),
            (Err(err), _) | (_, Err(err)) if is_splice_unsupported(&err) => {
                return super::copy_bidirectional_adaptive(a, b).await;
            }
            (Err(err), _) | (_, Err(err)) => return Err(err),
        };

        let splice_result = {
            let a_ref: &TcpStream = &*a;
            let b_ref: &TcpStream = &*b;
            tokio::try_join!(
                splice_one_direction(a_ref, b_ref, &mut pipe_ab),
                splice_one_direction(b_ref, a_ref, &mut pipe_ba),
            )
        };

        match splice_result {
            Ok(counts) => Ok(counts),
            Err(SpliceError::Io(err)) => Err(err),
            Err(SpliceError::Unsupported) => {
                let pending_ab = pipe_ab.drain_buffered()?;
                let pending_ba = pipe_ba.drain_buffered()?;
                drop(pipe_ab);
                drop(pipe_ba);
                if !pending_ab.is_empty() {
                    b.write_all(&pending_ab).await?;
                }
                if !pending_ba.is_empty() {
                    a.write_all(&pending_ba).await?;
                }
                let (ab_rest, ba_rest) = super::copy_bidirectional_adaptive(a, b).await?;
                Ok((
                    ab_rest + pending_ab.len() as u64,
                    ba_rest + pending_ba.len() as u64,
                ))
            }
        }
    }
}

impl ProxyTcpStream {
    pub fn set_nodelay(&self, nodelay: bool) -> Result<()> {
        match self {
            Self::KernelTcpStream(stream) => stream.set_nodelay(nodelay).map_err(Into::into),
            #[cfg(feature = "smoltcp")]
            Self::SmolTcpStream(_stream) => {
                tracing::warn!("smol tcp stream set_nodelay not implemented");
                Ok(())
            }
        }
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        match self {
            Self::KernelTcpStream(stream) => {
                stream.shutdown().await?;
                Ok(())
            }
            #[cfg(feature = "smoltcp")]
            Self::SmolTcpStream(stream) => {
                stream.shutdown().await?;
                Ok(())
            }
        }
    }

    pub async fn copy_bidirectional(&mut self, dst: &mut TcpStream) -> Result<()> {
        match self {
            Self::KernelTcpStream(stream) => {
                #[cfg(target_os = "linux")]
                {
                    linux_splice::copy_bidirectional_splice_or_fallback(stream, dst).await?;
                }
                #[cfg(not(target_os = "linux"))]
                {
                    copy_bidirectional_adaptive(stream, dst).await?;
                }
                Ok(())
            }
            #[cfg(feature = "smoltcp")]
            Self::SmolTcpStream(stream) => {
                copy_bidirectional_adaptive(stream, dst).await?;
                Ok(())
            }
        }
    }
}

#[cfg(feature = "smoltcp")]
type SmolTcpAcceptResult = Result<(tokio_smoltcp::TcpStream, SocketAddr)>;
#[cfg(feature = "smoltcp")]
struct SmolTcpListener {
    stream_tx: mpsc::UnboundedSender<SmolTcpAcceptResult>,
    stream_rx: mpsc::UnboundedReceiver<SmolTcpAcceptResult>,

    _tasks: Arc<std::sync::Mutex<JoinSet<()>>>,
}

#[cfg(feature = "smoltcp")]
impl SmolTcpListener {
    pub async fn new() -> Self {
        let tasks = Arc::new(std::sync::Mutex::new(JoinSet::new()));
        join_joinset_background(tasks.clone(), "smoltcp listener".to_owned());

        let (tx, rx) = mpsc::unbounded_channel();

        Self {
            stream_tx: tx,
            stream_rx: rx,
            _tasks: tasks,
        }
    }

    pub async fn accept(&mut self) -> SmolTcpAcceptResult {
        self.stream_rx.recv().await.unwrap()
    }

    pub fn stream_tx(&self) -> mpsc::UnboundedSender<SmolTcpAcceptResult> {
        self.stream_tx.clone()
    }

    pub async fn add_listener(
        tx: mpsc::UnboundedSender<SmolTcpAcceptResult>,
        net: Arc<Mutex<Option<Net>>>,
        tasks: Arc<std::sync::Mutex<JoinSet<()>>>,
    ) {
        let locked_net = net.lock().await;
        let tcp = locked_net
            .as_ref()
            .unwrap()
            .tcp_bind("0.0.0.0:8899".parse().unwrap())
            .await;
        let mut tcp = match tcp {
            Ok(tcp) => tcp,
            Err(error) => {
                let _ = tx.send(Err(error.into()));
                return;
            }
        };
        tasks.lock().unwrap().spawn(async move {
            let ret = timeout(Duration::from_secs(10), tcp.accept()).await;
            if let Ok(accept_ret) = ret {
                tx.send(accept_ret.map_err(|e| {
                    anyhow::anyhow!("smol tcp listener accept failed: {:?}", e).into()
                }))
                .unwrap();
            } else {
                tracing::error!("smol tcp listener accept timeout");
            }
        });
    }
}

enum ProxyTcpListener {
    KernelTcpListener(TcpListener),
    #[cfg(feature = "smoltcp")]
    SmolTcpListener(SmolTcpListener),
}

fn prepare_kernel_tcp_socket(stream: &TcpStream) -> Result<()> {
    const TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(5);
    const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(2);
    const TCP_KEEPALIVE_RETRIES: u32 = 2;

    let ka = TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_TIME)
        .with_interval(TCP_KEEPALIVE_INTERVAL);

    #[cfg(not(target_os = "windows"))]
    let ka = ka.with_retries(TCP_KEEPALIVE_RETRIES);

    let sf = SockRef::from(&stream);
    sf.set_tcp_keepalive(&ka)?;
    if let Err(e) = sf.set_nodelay(true) {
        tracing::warn!("set_nodelay failed, ignore it: {:?}", e);
    }

    Ok(())
}

impl ProxyTcpListener {
    pub async fn accept(&mut self) -> Result<(ProxyTcpStream, SocketAddr)> {
        match self {
            Self::KernelTcpListener(listener) => {
                let (stream, addr) = listener.accept().await?;
                prepare_kernel_tcp_socket(&stream)?;
                Ok((ProxyTcpStream::KernelTcpStream(stream), addr))
            }
            #[cfg(feature = "smoltcp")]
            Self::SmolTcpListener(listener) => {
                let Ok((stream, src)) = listener.accept().await else {
                    return Err(anyhow::anyhow!("smol tcp listener closed").into());
                };
                tracing::info!(?src, "smol tcp listener accepted");
                Ok((ProxyTcpStream::SmolTcpStream(stream), src))
            }
        }
    }
}

type ArcNatDstEntry = Arc<NatDstEntry>;

type SynSockMap = Arc<DashMap<SocketAddr, ArcNatDstEntry>>;
type ConnSockMap = Arc<DashMap<uuid::Uuid, ArcNatDstEntry>>;
// peer src addr to nat entry, when respond tcp packet, should modify the tcp src addr to the nat entry's dst addr
type AddrConnSockMap = Arc<DashMap<SocketAddr, ArcNatDstEntry>>;

#[derive(Debug)]
pub struct TcpProxy {
    global_ctx: Arc<GlobalCtx>,
    peer_manager: Weak<PeerManager>,
    local_port: AtomicU16,

    tasks: Arc<std::sync::Mutex<JoinSet<()>>>,

    syn_map: SynSockMap,
    conn_map: ConnSockMap,
    addr_conn_map: AddrConnSockMap,

    cidr_set: Arc<CidrSet>,

    smoltcp_stack_sender: Option<mpsc::Sender<ZCPacket>>,
    #[cfg(feature = "smoltcp")]
    smoltcp_stack_receiver: Arc<Mutex<Option<mpsc::Receiver<ZCPacket>>>>,
    #[cfg(feature = "smoltcp")]
    smoltcp_net: Arc<Mutex<Option<Net>>>,
    #[cfg(feature = "smoltcp")]
    smoltcp_listener_tx: std::sync::Mutex<Option<mpsc::UnboundedSender<SmolTcpAcceptResult>>>,
    enable_smoltcp: Arc<AtomicBool>,
    runtime_started: AtomicBool,
    runtime_lock: Mutex<()>,
}

#[async_trait::async_trait]
impl PeerPacketFilter for TcpProxy {
    fn is_interested_in_direct_nic_batch(&self, batch: &crate::tunnel::batch::PacketBatch) -> bool {
        Self::check_packet_from_peer_fast(&self.cidr_set, &self.global_ctx)
            && batch.first().is_some_and(|packet| {
                packet
                    .peer_manager_header()
                    .is_some_and(|header| header.packet_type == PacketType::Data as u8)
            })
    }

    fn is_interested_in_packet_from_peer(&self, packet: &ZCPacket) -> bool {
        packet
            .peer_manager_header()
            .is_some_and(|header| header.packet_type == PacketType::Data as u8)
    }

    async fn try_process_packet_from_peer(&self, mut packet: ZCPacket) -> Option<ZCPacket> {
        if self.try_handle_peer_packet(&mut packet).await.is_some() {
            if self.is_smoltcp_enabled() {
                let smoltcp_stack_sender = self.smoltcp_stack_sender.as_ref().unwrap();
                if let Err(e) = smoltcp_stack_sender.try_send(packet) {
                    tracing::error!("send to smoltcp stack failed: {:?}", e);
                }
            } else if let Some(peer_manager) = self.get_peer_manager() {
                // A stopped NIC has no destination for this packet.
                match peer_manager.inject_packet_to_nic(packet).await {
                    Ok(()) | Err(crate::tunnel::TunnelError::Shutdown) => {}
                    Err(error) => tracing::error!(?error, "send to NIC failed"),
                }
            }
            return None;
        } else {
            Some(packet)
        }
    }
}

#[async_trait::async_trait]
impl NicPacketFilter for TcpProxy {
    async fn try_process_packet_from_nic(&self, zc_packet: &mut ZCPacket) -> bool {
        let Some(my_ipv4_inet) = self.get_local_inet() else {
            return false;
        };
        let my_ipv4 = my_ipv4_inet.address();

        let data = zc_packet.payload();
        let ip_packet = Ipv4Packet::new(data).unwrap();
        if ip_packet.get_version() != 4
            || ip_packet.get_source() != my_ipv4
            || ip_packet.get_next_level_protocol() != IpNextHeaderProtocols::Tcp
        {
            return false;
        }

        let tcp_packet = TcpPacket::new(ip_packet.payload()).unwrap();
        if tcp_packet.get_source() != self.get_local_port() {
            return false;
        }
        let is_tcp_syn = tcp_packet.get_flags() & pnet::packet::tcp::TcpFlags::SYN != 0;

        let mut dst_addr = SocketAddr::V4(SocketAddrV4::new(
            ip_packet.get_destination(),
            tcp_packet.get_destination(),
        ));
        let mut need_transform_dst = false;

        // here we need to convert it back
        if !self.is_smoltcp_enabled() && dst_addr.ip() == Self::get_fake_local_ipv4(&my_ipv4_inet) {
            dst_addr.set_ip(IpAddr::V4(my_ipv4));
            need_transform_dst = true;
        }

        tracing::trace!(dst_addr = ?dst_addr, "tcp packet try find entry");
        let entry = if let Some(entry) = self.addr_conn_map.get(&dst_addr) {
            entry
        } else {
            let Some(syn_entry) = self.syn_map.get(&dst_addr) else {
                return false;
            };
            syn_entry
        };
        let nat_entry = entry.clone();
        drop(entry);
        assert_eq!(nat_entry.src, dst_addr);

        let IpAddr::V4(ip) = nat_entry.mapped_dst.ip() else {
            panic!("v4 nat entry src ip is not v4");
        };

        zc_packet
            .mut_peer_manager_header()
            .unwrap()
            .set_no_proxy(true);
        if need_transform_dst {
            zc_packet.mut_peer_manager_header().unwrap().to_peer_id = self.get_my_peer_id().into();
        }

        let destination_port = dst_addr.port();
        let mut ip_packet = MutableIpv4Packet::new(zc_packet.mut_payload()).unwrap();
        let destination = if need_transform_dst {
            my_ipv4
        } else {
            ip_packet.get_destination()
        };
        Self::rewrite_tcp_packet(
            &mut ip_packet,
            ip,
            destination,
            nat_entry.real_dst.port(),
            destination_port,
        );
        if is_tcp_syn {
            Self::clamp_tcp_syn_mss(&mut ip_packet, self.effective_overlay_mtu());
        }

        tracing::trace!(dst_addr = ?dst_addr, nat_entry = ?nat_entry, packet = ?ip_packet, "tcp packet after modified");

        true
    }
}

impl TcpProxy {
    async fn connect_nat_dst_socket(
        socket: TcpSocket,
        nat_dst: SocketAddr,
    ) -> anyhow::Result<TcpStream> {
        let _gui_guard = if nat_dst.ip().is_loopback() {
            Some(crate::rpc_service::protected_port::allow_loopback_proxy(
                nat_dst.port(),
            )?)
        } else {
            None
        };
        let stream = timeout(Duration::from_secs(10), socket.connect(nat_dst))
            .await?
            .with_context(|| format!("connect to nat dst failed: {:?}", nat_dst))?;
        prepare_kernel_tcp_socket(&stream)?;
        Ok(stream)
    }

    pub(crate) async fn connect_nat_dst(nat_dst: SocketAddr) -> anyhow::Result<TcpStream> {
        let socket = TcpSocket::new_v4()
            .inspect_err(|error| log::error!(?error, "create v4 socket failed"))?;
        Self::connect_nat_dst_socket(socket, nat_dst).await
    }

    fn check_packet_from_peer_fast(cidr_set: &CidrSet, global_ctx: &GlobalCtx) -> bool {
        !cidr_set.is_empty() || global_ctx.enable_exit_node() || global_ctx.no_tun()
    }

    fn check_packet_from_peer(
        cidr_set: &CidrSet,
        global_ctx: &GlobalCtx,
        hdr: &PeerManagerHeader,
        ipv4: &Ipv4Addr,
        real_dst_ip: &mut Ipv4Addr,
    ) -> bool {
        let is_exit_node = hdr.is_exit_node();
        cidr_set.contains_v4(*ipv4, real_dst_ip)
            || is_exit_node
            || global_ctx.no_tun()
                && Some(*ipv4) == global_ctx.get_ipv4().as_ref().map(Ipv4Inet::address)
    }

    pub fn new(peer_manager: Arc<PeerManager>) -> Arc<Self> {
        #[cfg(feature = "smoltcp")]
        let (smoltcp_stack_sender, smoltcp_stack_receiver) = mpsc::channel::<ZCPacket>(1000);
        let global_ctx = peer_manager.get_global_ctx();

        Arc::new(Self {
            global_ctx: global_ctx.clone(),
            peer_manager: Arc::downgrade(&peer_manager),

            local_port: AtomicU16::new(0),
            tasks: Arc::new(std::sync::Mutex::new(JoinSet::new())),

            syn_map: Arc::new(DashMap::new()),
            conn_map: Arc::new(DashMap::new()),
            addr_conn_map: Arc::new(DashMap::new()),

            cidr_set: CidrSet::new(global_ctx),

            #[cfg(feature = "smoltcp")]
            smoltcp_stack_sender: Some(smoltcp_stack_sender),
            #[cfg(not(feature = "smoltcp"))]
            smoltcp_stack_sender: None,
            #[cfg(feature = "smoltcp")]
            smoltcp_stack_receiver: Arc::new(Mutex::new(Some(smoltcp_stack_receiver))),

            #[cfg(feature = "smoltcp")]
            smoltcp_net: Arc::new(Mutex::new(None)),
            #[cfg(feature = "smoltcp")]
            smoltcp_listener_tx: std::sync::Mutex::new(None),

            enable_smoltcp: Arc::new(AtomicBool::new(cfg!(feature = "smoltcp"))),
            runtime_started: AtomicBool::new(false),
            runtime_lock: Mutex::new(()),
        })
    }

    pub fn get_peer_manager(&self) -> Option<Arc<PeerManager>> {
        self.peer_manager.upgrade()
    }

    fn rfc1624_replace(sum: &mut u32, old: u16, new: u16) {
        *sum += u32::from(!old) + u32::from(new);
    }

    fn rfc1624_finish(mut sum: u32) -> u16 {
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn effective_overlay_mtu(&self) -> u16 {
        let mtu = self.global_ctx.get_flags().mtu;
        if mtu == 0 {
            return 0;
        }
        mtu.saturating_sub(20).clamp(576, u32::from(u16::MAX)) as u16
    }

    // RFC 1624: update the header and pseudo-header words without rescanning
    // the TCP payload. An invalid incoming checksum remains invalid.
    fn rewrite_tcp_packet(
        ip: &mut MutableIpv4Packet<'_>,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        source_port: u16,
        destination_port: u16,
    ) {
        let old_source = ip.get_source().octets();
        let old_destination = ip.get_destination().octets();
        let mut address_delta = 0_u32;
        for (old, new) in [
            (old_source, source.octets()),
            (old_destination, destination.octets()),
        ] {
            for offset in [0, 2] {
                Self::rfc1624_replace(
                    &mut address_delta,
                    u16::from_be_bytes([old[offset], old[offset + 1]]),
                    u16::from_be_bytes([new[offset], new[offset + 1]]),
                );
            }
        }
        let ip_checksum = Self::rfc1624_finish(u32::from(!ip.get_checksum()) + address_delta);
        ip.set_source(source);
        ip.set_destination(destination);
        ip.set_checksum(ip_checksum);
        let mut tcp = MutableTcpPacket::new(ip.payload_mut()).unwrap();
        let mut tcp_sum = u32::from(!tcp.get_checksum()) + address_delta;
        Self::rfc1624_replace(&mut tcp_sum, tcp.get_source(), source_port);
        Self::rfc1624_replace(&mut tcp_sum, tcp.get_destination(), destination_port);
        tcp.set_source(source_port);
        tcp.set_destination(destination_port);
        tcp.set_checksum(Self::rfc1624_finish(tcp_sum));
    }

    // Clamp TCP MSS on SYN / SYN-ACK packets to fit inside the overlay MTU and
    // update the TCP checksum incrementally via RFC 1624 without rescanning.
    fn clamp_tcp_syn_mss(ip: &mut MutableIpv4Packet<'_>, effective_mtu: u16) {
        const TCP_MIN_HEADER_LEN: usize = 20;
        const TCP_MIN_MSS: u16 = 536;
        const TCP_OPT_EOL: u8 = 0;
        const TCP_OPT_NOP: u8 = 1;
        const TCP_OPT_MSS: u8 = 2;
        const TCP_OPT_MSS_LEN: usize = 4;

        if effective_mtu == 0 || ip.get_next_level_protocol() != IpNextHeaderProtocols::Tcp {
            return;
        }
        let ip_hdr_len = usize::from(ip.get_header_length()) * 4;
        if ip_hdr_len < 20 || ip_hdr_len > ip.packet().len() {
            return;
        }
        let max_mss = effective_mtu
            .saturating_sub((ip_hdr_len + TCP_MIN_HEADER_LEN) as u16)
            .max(TCP_MIN_MSS);

        let tcp_bytes = ip.payload_mut();
        if tcp_bytes.len() < TCP_MIN_HEADER_LEN {
            return;
        }
        let Some(tcp) = TcpPacket::new(tcp_bytes) else {
            return;
        };
        if tcp.get_flags() & pnet::packet::tcp::TcpFlags::SYN == 0 {
            return;
        }
        let tcp_hdr_len = usize::from(tcp.get_data_offset()) * 4;
        if tcp_hdr_len <= TCP_MIN_HEADER_LEN || tcp_hdr_len > tcp_bytes.len() {
            return;
        }
        let old_checksum = tcp.get_checksum();

        let options = &mut tcp_bytes[TCP_MIN_HEADER_LEN..tcp_hdr_len];
        let mut i = 0;
        while i < options.len() {
            match options[i] {
                TCP_OPT_EOL => return,
                TCP_OPT_NOP => {
                    i += 1;
                }
                TCP_OPT_MSS => {
                    if i + TCP_OPT_MSS_LEN > options.len()
                        || usize::from(options[i + 1]) != TCP_OPT_MSS_LEN
                    {
                        return;
                    }
                    let current_mss = u16::from_be_bytes([options[i + 2], options[i + 3]]);
                    if current_mss <= max_mss {
                        return;
                    }
                    options[i + 2..i + 4].copy_from_slice(&max_mss.to_be_bytes());
                    let mut tcp_sum = u32::from(!old_checksum);
                    // Options start at byte offset 20 (even). When `i + 2` is odd,
                    // the 2-byte MSS straddles two 16-bit checksum words; swapping
                    // bytes computes the exact 1's-complement delta across both.
                    let (old_word, new_word) = if (i + 2) % 2 == 0 {
                        (current_mss, max_mss)
                    } else {
                        (current_mss.swap_bytes(), max_mss.swap_bytes())
                    };
                    Self::rfc1624_replace(&mut tcp_sum, old_word, new_word);
                    let new_checksum = Self::rfc1624_finish(tcp_sum);
                    let mut tcp_mut = MutableTcpPacket::new(tcp_bytes).unwrap();
                    tcp_mut.set_checksum(new_checksum);
                    return;
                }
                _ => {
                    if i + 2 > options.len() {
                        return;
                    }
                    let opt_len = usize::from(options[i + 1]);
                    if opt_len < 2 || i + opt_len > options.len() {
                        return;
                    }
                    i += opt_len;
                }
            }
        }
    }

    pub async fn start(self: &Arc<Self>, add_pipeline: bool) -> Result<()> {
        if add_pipeline {
            let peer_manager = self
                .get_peer_manager()
                .ok_or_else(|| anyhow::anyhow!("peer manager is gone"))?;
            peer_manager
                .add_packet_process_pipeline(Box::new(self.clone()))
                .await;
            peer_manager
                .add_nic_packet_process_pipeline(Box::new(self.clone()))
                .await;
        }

        Ok(())
    }

    async fn ensure_runtime(&self) -> bool {
        if self.runtime_started.load(Ordering::Acquire) {
            return true;
        }
        let _guard = self.runtime_lock.lock().await;
        if self.runtime_started.load(Ordering::Acquire) {
            return true;
        }
        match self.start_runtime().await {
            Ok(()) => {
                self.runtime_started.store(true, Ordering::Release);
                true
            }
            Err(error) => {
                tracing::error!(?error, "tcp proxy runtime start failed");
                false
            }
        }
    }

    async fn start_runtime(&self) -> Result<()> {
        self.run_syn_map_cleaner().await?;
        self.run_listener().await?;
        join_joinset_background(self.tasks.clone(), "TcpProxy".to_owned());
        Ok(())
    }

    async fn run_syn_map_cleaner(&self) -> Result<()> {
        let syn_map = self.syn_map.clone();
        let tasks = self.tasks.clone();
        let syn_map_cleaner_task = async move {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                if syn_map.is_empty() {
                    continue;
                }
                let mut removed = false;
                syn_map.retain(|_, entry| {
                    if entry.start_time.elapsed() > Duration::from_secs(30) {
                        tracing::warn!(entry = ?entry, "syn nat entry expired");
                        entry.state.store(NatDstEntryState::Closed);
                        removed = true;
                        false
                    } else {
                        true
                    }
                });
                if removed && syn_map.capacity().saturating_sub(syn_map.len()) > 16 {
                    syn_map.shrink_to_fit();
                }
            }
        };
        tasks.lock().unwrap().spawn(syn_map_cleaner_task);

        Ok(())
    }

    async fn get_proxy_listener(&self) -> Result<ProxyTcpListener> {
        #[cfg(feature = "smoltcp")]
        if self.global_ctx.no_tun()
            || cfg!(any(any(
                target_os = "ios",
                all(target_os = "macos", feature = "macos-ne")
            )))
        {
            // use smoltcp network stack

            use crate::gateway::tokio_smoltcp::BufferSize;
            self.local_port
                .store(8899, std::sync::atomic::Ordering::Relaxed);

            let mut cap = smoltcp::phy::DeviceCapabilities::default();
            cap.max_transmission_unit =
                self.global_ctx.get_flags().mtu.saturating_sub(20).max(1280) as usize;
            cap.medium = smoltcp::phy::Medium::Ip;
            let (dev, stack_sink, mut stack_stream) = channel_device::ChannelDevice::new(cap);

            let mut smoltcp_stack_receiver =
                self.smoltcp_stack_receiver.lock().await.take().unwrap();
            self.tasks.lock().unwrap().spawn(async move {
                while let Some(packet) = smoltcp_stack_receiver.recv().await {
                    let mut batch = PacketBatch::new();
                    tracing::trace!(?packet, "receive from peer send to smoltcp packet");
                    batch.try_push(packet).expect("the new batch has capacity");
                    while batch.len() < crate::tunnel::batch::MAX_PACKET_BATCH_SIZE {
                        let Ok(packet) = smoltcp_stack_receiver.try_recv() else {
                            break;
                        };
                        tracing::trace!(?packet, "receive from peer send to smoltcp packet");
                        batch.try_push(packet).expect("the batch has capacity");
                    }
                    if let Err(e) = stack_sink.send(Ok(batch)).await {
                        tracing::error!("send to smoltcp stack failed: {:?}", e);
                    }
                }
                tracing::error!("smoltcp stack sink exited");
            });

            let peer_mgr = self.peer_manager.clone();
            self.tasks.lock().unwrap().spawn(async move {
                while let Some(packet) = stack_stream.recv().await {
                    let mut batch = PacketBatch::new();
                    if Ipv4Packet::new(packet.payload()).is_none() {
                        tracing::error!("smoltcp stack stream produced a non-IPv4 packet");
                        continue;
                    }
                    batch.try_push(packet).expect("the new batch has capacity");
                    while batch.len() < crate::tunnel::batch::MAX_PACKET_BATCH_SIZE {
                        let Ok(packet) = stack_stream.try_recv() else {
                            break;
                        };
                        if Ipv4Packet::new(packet.payload()).is_some() {
                            batch.try_push(packet).expect("the batch has capacity");
                        }
                    }

                    let Some(peer_mgr) = peer_mgr.upgrade() else {
                        tracing::warn!("peer manager is gone, smoltcp sender exited");
                        return;
                    };
                    if let Err(e) = peer_mgr
                        .send_fabric_batch(FabricBatch::new(FabricPayloadKind::Ip, batch))
                        .await
                    {
                        tracing::error!("send to peer failed in smoltcp sender: {:?}", e);
                    }
                }
                tracing::error!("smoltcp stack stream exited");
            });

            let interface_config = smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip);
            let net = Net::new(
                dev,
                NetConfig::new(
                    interface_config,
                    format!("{}/24", self.get_local_ip().unwrap())
                        .parse()
                        .unwrap(),
                    vec![format!("{}", self.get_local_ip().unwrap()).parse().unwrap()],
                    Some(BufferSize {
                        tcp_rx_size: 64 * 1024,
                        tcp_tx_size: 64 * 1024,
                        ..Default::default()
                    }),
                ),
            );
            net.set_any_ip(true);
            self.smoltcp_net.lock().await.replace(net);
            let tcp = SmolTcpListener::new().await;
            self.smoltcp_listener_tx
                .lock()
                .unwrap()
                .replace(tcp.stream_tx());

            self.enable_smoltcp
                .store(true, std::sync::atomic::Ordering::Relaxed);

            return Ok(ProxyTcpListener::SmolTcpListener(tcp));
        }

        {
            // use kernel network stack
            let listen_addr = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
            let net_ns = self.global_ctx.net_ns.clone();
            let tcp_listener = net_ns
                .run_async(|| async { TcpListener::bind(&listen_addr).await })
                .await?;
            self.local_port.store(
                tcp_listener.local_addr()?.port(),
                std::sync::atomic::Ordering::Relaxed,
            );

            self.enable_smoltcp
                .store(false, std::sync::atomic::Ordering::Relaxed);

            Ok(ProxyTcpListener::KernelTcpListener(tcp_listener))
        }
    }

    async fn run_listener(&self) -> Result<()> {
        // bind on both v4 & v6
        let mut tcp_listener = self.get_proxy_listener().await?;

        let global_ctx = self.global_ctx.clone();
        let tasks = Arc::downgrade(&self.tasks);
        let syn_map = self.syn_map.clone();
        let conn_map = self.conn_map.clone();
        let addr_conn_map = self.addr_conn_map.clone();
        let accept_task = async move {
            let conn_map = conn_map.clone();
            loop {
                let accept_ret = tcp_listener.accept().await;
                let Ok((tcp_stream, mut socket_addr)) = accept_ret else {
                    tracing::error!("nat tcp listener accept failed: {:?}", accept_ret.err());
                    continue;
                };

                let my_ip_inet = global_ctx.get_ipv4();
                let my_ip = my_ip_inet
                    .as_ref()
                    .map(Ipv4Inet::address)
                    .unwrap_or(Ipv4Addr::UNSPECIFIED);

                if my_ip_inet.is_some()
                    && socket_addr.ip() == Self::get_fake_local_ipv4(&my_ip_inet.unwrap())
                {
                    socket_addr.set_ip(IpAddr::V4(my_ip));
                }

                let Some(entry) = syn_map.get(&socket_addr) else {
                    tracing::error!(
                        ?my_ip,
                        ?socket_addr,
                        "tcp connection from unknown source, ignore it"
                    );
                    continue;
                };
                tracing::info!(
                    ?socket_addr,
                    "tcp connection accepted for proxy, nat dst: {:?}",
                    entry.real_dst
                );
                assert_eq!(entry.state.load(), NatDstEntryState::SynReceived);

                let entry_clone = entry.clone();
                drop(entry);
                syn_map.remove_if(&socket_addr, |_, entry| entry.id == entry_clone.id);

                entry_clone.state.store(NatDstEntryState::ConnectingDst);

                let _ = addr_conn_map.insert(entry_clone.src, entry_clone.clone());
                let old_nat_val = conn_map.insert(entry_clone.id, entry_clone.clone());
                assert!(old_nat_val.is_none());

                let Some(tasks) = tasks.upgrade() else {
                    tracing::error!("tcp proxy tasks is dropped, exit accept loop");
                    break;
                };

                tasks.lock().unwrap().spawn(Self::connect_to_nat_dst(
                    global_ctx.clone(),
                    tcp_stream,
                    conn_map.clone(),
                    addr_conn_map.clone(),
                    entry_clone,
                ));
            }
        };
        self.tasks
            .lock()
            .unwrap()
            .spawn(accept_task.instrument(tracing::info_span!("tcp_proxy_listener")));

        Ok(())
    }

    fn remove_entry_from_all_conn_map(
        conn_map: ConnSockMap,
        addr_conn_map: AddrConnSockMap,
        nat_entry: ArcNatDstEntry,
    ) {
        conn_map.remove(&nat_entry.id);
        addr_conn_map.remove_if(&nat_entry.src, |_, entry| entry.id == nat_entry.id);
        if conn_map.capacity() - conn_map.len() > 16 {
            conn_map.shrink_to_fit();
        }
        if addr_conn_map.capacity() - addr_conn_map.len() > 16 {
            addr_conn_map.shrink_to_fit();
        }
    }

    async fn connect_to_nat_dst(
        global_ctx: ArcGlobalCtx,
        src_tcp_stream: ProxyTcpStream,
        conn_map: ConnSockMap,
        addr_conn_map: AddrConnSockMap,
        nat_entry: ArcNatDstEntry,
    ) {
        if let Err(e) = src_tcp_stream.set_nodelay(true) {
            tracing::warn!("set_nodelay failed, ignore it: {:?}", e);
        }

        if global_ctx.should_deny_proxy(&nat_entry.real_dst, false) {
            tracing::error!(
                ?nat_entry,
                "nat dst port {} is in running listeners, ignore it",
                nat_entry.real_dst.port()
            );
            nat_entry.state.store(NatDstEntryState::Closed);
            Self::remove_entry_from_all_conn_map(conn_map, addr_conn_map, nat_entry);
            return;
        }

        let nat_dst = if global_ctx.is_ip_local_virtual_ip(&nat_entry.real_dst.ip()) {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), nat_entry.real_dst.port())
        } else {
            nat_entry.real_dst
        };

        global_ctx
            .stats_manager()
            .get_counter(
                MetricName::TcpProxyConnect,
                LabelSet::new()
                    .with_label_type(LabelType::Protocol("TCP".to_string()))
                    .with_label_type(LabelType::DstIp(nat_dst.ip().to_string()))
                    .with_label_type(LabelType::MappedDstIp(
                        nat_entry.mapped_dst.ip().to_string(),
                    )),
            )
            .inc();

        // Bind the socket to the target network namespace synchronously at
        // creation time so `NetNSGuard` is never held across an async `.await`.
        let socket = {
            let _guard = global_ctx.net_ns.guard();
            TcpSocket::new_v4()
                .inspect_err(|error| log::error!(?error, "create v4 socket failed"))
        };
        let Ok(socket) = socket else {
            tracing::error!("connect to dst failed: {:?}", nat_entry);
            nat_entry.state.store(NatDstEntryState::Closed);
            Self::remove_entry_from_all_conn_map(conn_map, addr_conn_map, nat_entry);
            return;
        };
        let Ok(dst_tcp_stream) = Self::connect_nat_dst_socket(socket, nat_dst).await else {
            tracing::error!("connect to dst failed: {:?}", nat_entry);
            nat_entry.state.store(NatDstEntryState::Closed);
            Self::remove_entry_from_all_conn_map(conn_map, addr_conn_map, nat_entry);
            return;
        };

        tracing::info!(?nat_entry, ?nat_dst, "tcp connection to dst established");

        assert_eq!(nat_entry.state.load(), NatDstEntryState::ConnectingDst);
        nat_entry.state.store(NatDstEntryState::Connected);

        Self::handle_nat_connection(
            src_tcp_stream,
            dst_tcp_stream,
            conn_map,
            addr_conn_map,
            nat_entry,
        )
        .await;
    }

    async fn handle_nat_connection(
        mut src_tcp_stream: ProxyTcpStream,
        mut dst_tcp_stream: TcpStream,
        conn_map: ConnSockMap,
        addr_conn_map: AddrConnSockMap,
        nat_entry: ArcNatDstEntry,
    ) {
        let nat_entry_clone = nat_entry.clone();
        nat_entry.tasks.lock().await.spawn(async move {
            let ret = src_tcp_stream.copy_bidirectional(&mut dst_tcp_stream).await;
            tracing::info!(nat_entry = ?nat_entry_clone, ret = ?ret, "nat tcp connection closed");

            nat_entry_clone.state.store(NatDstEntryState::ClosingSrc);
            let ret = timeout(Duration::from_secs(10), src_tcp_stream.shutdown()).await;
            tracing::info!(nat_entry = ?nat_entry_clone, ret = ?ret, "src tcp stream shutdown");

            nat_entry_clone.state.store(NatDstEntryState::ClosingDst);
            let ret = timeout(Duration::from_secs(10), dst_tcp_stream.shutdown()).await;
            tracing::info!(nat_entry = ?nat_entry_clone, ret = ?ret, "dst tcp stream shutdown");

            drop(src_tcp_stream);
            drop(dst_tcp_stream);

            nat_entry_clone.state.store(NatDstEntryState::Closed);
            // sleep later so the fin packet can be processed
            tokio::time::sleep(Duration::from_secs(10)).await;

            Self::remove_entry_from_all_conn_map(conn_map, addr_conn_map, nat_entry_clone);
        });
    }

    pub fn get_local_port(&self) -> u16 {
        self.local_port.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn get_my_peer_id(&self) -> u32 {
        self.peer_manager
            .upgrade()
            .map(|pm| pm.my_peer_id())
            .unwrap_or_default()
    }

    #[cfg(feature = "smoltcp")]
    pub fn get_local_ip(&self) -> Option<Ipv4Addr> {
        self.get_local_inet().map(|inet| inet.address())
    }

    pub fn get_local_inet(&self) -> Option<Ipv4Inet> {
        if self.is_smoltcp_enabled() {
            Some(Ipv4Inet::new(Ipv4Addr::new(192, 88, 99, 254), 24).unwrap())
        } else {
            self.global_ctx.get_ipv4().as_ref().cloned()
        }
    }

    pub fn is_smoltcp_enabled(&self) -> bool {
        self.enable_smoltcp
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn get_fake_local_ipv4(local_ip: &Ipv4Inet) -> Ipv4Addr {
        local_ip.first_address()
    }

    async fn try_handle_peer_packet(&self, packet: &mut ZCPacket) -> Option<()> {
        if !Self::check_packet_from_peer_fast(&self.cidr_set, &self.global_ctx) {
            return None;
        }

        {
            let hdr = packet.peer_manager_header().unwrap();
            if hdr.packet_type != PacketType::Data as u8 || hdr.is_no_proxy() {
                return None;
            };
        }

        let origin_ip = {
            let payload_bytes = packet.mut_payload();
            let ipv4 = Ipv4Packet::new(payload_bytes)?;
            if ipv4.get_version() != 4
                || ipv4.get_next_level_protocol() != IpNextHeaderProtocols::Tcp
            {
                return None;
            }

            #[cfg(feature = "gui")]
            if self.global_ctx.no_tun()
                && self
                    .global_ctx
                    .is_ip_local_virtual_ip(&ipv4.get_destination().into())
            {
                let tcp = TcpPacket::new(ipv4.payload())?;
                if tcp.get_flags() & pnet::packet::tcp::TcpFlags::SYN != 0
                    && tcp.get_flags() & pnet::packet::tcp::TcpFlags::ACK == 0
                {
                    let gui = self.global_ctx.config.get_gui_config();
                    if gui.enabled.unwrap_or(true)
                        && tcp.get_destination() == gui.port.unwrap_or(15880)
                    {
                        // Keep GUI admission in the instance stack, including before its listener starts.
                        return None;
                    }
                }
            }

            ipv4.get_destination()
        };
        let mut real_dst_ip = origin_ip;
        let hdr = packet.mut_peer_manager_header().unwrap();

        if !Self::check_packet_from_peer(
            &self.cidr_set,
            &self.global_ctx,
            hdr,
            &origin_ip,
            &mut real_dst_ip,
        ) {
            return None;
        }

        if !self.ensure_runtime().await {
            return None;
        }

        let ipv4_inet = self.get_local_inet()?;
        let ipv4_addr = ipv4_inet.address();

        // restore to data packet
        hdr.packet_type = PacketType::Data as u8;

        tracing::trace!(ipv4 = ?origin_ip, cidr_set = ?self.cidr_set, "proxy tcp packet received");

        let payload_bytes = packet.mut_payload();
        let ip_packet = Ipv4Packet::new(payload_bytes).unwrap();
        let tcp_packet = TcpPacket::new(ip_packet.payload()).unwrap();

        let source_ip = ip_packet.get_source();
        let source_port = tcp_packet.get_source();
        let src = SocketAddr::V4(SocketAddrV4::new(source_ip, source_port));

        let is_tcp_syn = tcp_packet.get_flags() & pnet::packet::tcp::TcpFlags::SYN != 0;
        let is_tcp_ack = tcp_packet.get_flags() & pnet::packet::tcp::TcpFlags::ACK != 0;
        if is_tcp_syn && !is_tcp_ack {
            let dest_ip = ip_packet.get_destination();
            let dest_port = tcp_packet.get_destination();
            let mapped_dst = SocketAddr::V4(SocketAddrV4::new(dest_ip, dest_port));
            let real_dst = SocketAddr::V4(SocketAddrV4::new(real_dst_ip, dest_port));

            let old_val = self
                .syn_map
                .insert(src, Arc::new(NatDstEntry::new(src, real_dst, mapped_dst)));
            tracing::info!(src = ?src, ?real_dst, ?mapped_dst, old_entry = ?old_val, "tcp syn received");

            // if smoltcp is enabled, add the listener to the net
            #[cfg(feature = "smoltcp")]
            if self.is_smoltcp_enabled() {
                let smoltcp_listener_tx = self.smoltcp_listener_tx.lock().unwrap().clone().unwrap();
                SmolTcpListener::add_listener(
                    smoltcp_listener_tx,
                    self.smoltcp_net.clone(),
                    self.tasks.clone(),
                )
                .await;
                tracing::info!("smol tcp listener added for src: {:?}", src);
            }
        } else if !self.addr_conn_map.contains_key(&src) && !self.syn_map.contains_key(&src) {
            // if not in syn map and addr conn map, may forwarding n2n packet
            return None;
        }

        let mut ip_packet = MutableIpv4Packet::new(payload_bytes).unwrap();
        let source = if !self.is_smoltcp_enabled() && source_ip == ipv4_addr {
            Self::get_fake_local_ipv4(&ipv4_inet)
        } else {
            source_ip
        };
        Self::rewrite_tcp_packet(
            &mut ip_packet,
            source,
            ipv4_addr,
            source_port,
            self.get_local_port(),
        );
        if is_tcp_syn {
            Self::clamp_tcp_syn_mss(&mut ip_packet, self.effective_overlay_mtu());
        }

        tracing::trace!(?source, ?ipv4_addr, ?packet, "tcp packet after modified");

        Some(())
    }
}

#[cfg(test)]
mod rewrite_tests {
    use super::*;

    #[cfg(feature = "gui")]
    #[tokio::test]
    async fn userspace_gui_syn_never_enters_the_localhost_proxy_before_listener_start() {
        use crate::{common::config::TomlConfigLoader, peers::peer_manager::RouteAlgoType};

        for port in [15880, 18933] {
            let gui = if port == 15880 {
                String::new()
            } else {
                format!("[gui]\nport = {port}\n")
            };
            let config =
                TomlConfigLoader::new_from_str(&format!("[tun]\nmode = \"userspace\"\n{gui}"))
                    .unwrap();
            let context = Arc::new(GlobalCtx::new(config));
            context.set_ipv4(Some("10.201.70.2/24".parse().unwrap()));
            let peer = Arc::new(PeerManager::new(RouteAlgoType::None, context));
            let proxy = TcpProxy::new(peer.clone());
            let mut bytes = [0u8; 40];
            let mut ip = MutableIpv4Packet::new(&mut bytes).unwrap();
            ip.set_version(4);
            ip.set_header_length(5);
            ip.set_total_length(40);
            ip.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
            ip.set_source("10.201.70.1".parse().unwrap());
            ip.set_destination("10.201.70.2".parse().unwrap());
            let mut tcp = MutableTcpPacket::new(ip.payload_mut()).unwrap();
            tcp.set_data_offset(5);
            tcp.set_source(23000);
            tcp.set_destination(port);
            tcp.set_flags(pnet::packet::tcp::TcpFlags::SYN);
            let mut packet = ZCPacket::new_with_payload(&bytes);
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            assert!(proxy.try_handle_peer_packet(&mut packet).await.is_none());
            assert_eq!(packet.payload(), bytes);
            assert!(!proxy.runtime_started.load(Ordering::Acquire));
            assert!(proxy.syn_map.is_empty());
        }
    }

    #[test]
    fn incremental_nat_checksums_match_full_checksums_and_preserve_corruption() {
        for payload_len in [0, 1, 1240] {
            let source = Ipv4Addr::new(192, 0, 2, 1);
            let destination = Ipv4Addr::new(198, 51, 100, 2);
            let mut data = vec![0x5a; 40 + payload_len];
            let mut ip = MutableIpv4Packet::new(&mut data).unwrap();
            ip.set_version(4);
            ip.set_header_length(5);
            ip.set_total_length((40 + payload_len) as u16);
            ip.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
            ip.set_source(source);
            ip.set_destination(destination);
            let mut tcp = MutableTcpPacket::new(ip.payload_mut()).unwrap();
            tcp.set_data_offset(5);
            tcp.set_source(12345);
            tcp.set_destination(443);
            tcp.set_checksum(pnet::packet::tcp::ipv4_checksum(
                &tcp.to_immutable(),
                &source,
                &destination,
            ));
            ip.set_checksum(pnet::packet::ipv4::checksum(&ip.to_immutable()));
            for corrupt in [false, true] {
                let mut packet = data.clone();
                let mut ip = MutableIpv4Packet::new(&mut packet).unwrap();
                if corrupt {
                    let mut tcp = MutableTcpPacket::new(ip.payload_mut()).unwrap();
                    tcp.set_checksum(tcp.get_checksum() ^ 1);
                }
                let new_source = Ipv4Addr::new(203, 0, 113, 4);
                TcpProxy::rewrite_tcp_packet(&mut ip, new_source, source, 65535, 8899);
                assert_eq!(
                    ip.get_checksum(),
                    pnet::packet::ipv4::checksum(&ip.to_immutable())
                );
                let tcp = TcpPacket::new(ip.payload()).unwrap();
                assert_eq!(
                    tcp.get_checksum()
                        == pnet::packet::tcp::ipv4_checksum(&tcp, &new_source, &source),
                    !corrupt
                );
                assert_eq!(&tcp.payload(), &vec![0x5a; payload_len].as_slice());
            }
        }
    }

    fn build_tcp_ipv4_packet(
        source: Ipv4Addr,
        destination: Ipv4Addr,
        flags: u8,
        options: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let tcp_len = 20 + options.len() + payload.len();
        let total_len = 20 + tcp_len;
        let mut data = vec![0u8; total_len];
        let mut ip = MutableIpv4Packet::new(&mut data).unwrap();
        ip.set_version(4);
        ip.set_header_length(5);
        ip.set_total_length(total_len as u16);
        ip.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
        ip.set_source(source);
        ip.set_destination(destination);
        let tcp_bytes = ip.payload_mut();
        {
            let mut tcp = MutableTcpPacket::new(tcp_bytes).unwrap();
            tcp.set_data_offset(((20 + options.len()) / 4) as u8);
            tcp.set_source(40000);
            tcp.set_destination(443);
            tcp.set_flags(flags);
        }
        tcp_bytes[20..20 + options.len()].copy_from_slice(options);
        tcp_bytes[20 + options.len()..].copy_from_slice(payload);
        {
            let mut tcp = MutableTcpPacket::new(tcp_bytes).unwrap();
            let csum = pnet::packet::tcp::ipv4_checksum(&tcp.to_immutable(), &source, &destination);
            tcp.set_checksum(csum);
        }
        ip.set_checksum(pnet::packet::ipv4::checksum(&ip.to_immutable()));
        data
    }

    fn read_tcp_mss_option(packet: &[u8]) -> Option<u16> {
        let ip = Ipv4Packet::new(packet)?;
        let tcp_bytes = ip.payload();
        let tcp = TcpPacket::new(tcp_bytes)?;
        let hdr_len = usize::from(tcp.get_data_offset()) * 4;
        let options = &tcp_bytes[20..hdr_len];
        let mut i = 0;
        while i < options.len() {
            match options[i] {
                0 => return None,
                1 => i += 1,
                2 if i + 4 <= options.len() && options[i + 1] == 4 => {
                    return Some(u16::from_be_bytes([options[i + 2], options[i + 3]]));
                }
                _ => {
                    if i + 2 > options.len() {
                        return None;
                    }
                    let len = usize::from(options[i + 1]);
                    if len < 2 || i + len > options.len() {
                        return None;
                    }
                    i += len;
                }
            }
        }
        None
    }

    #[test]
    fn clamp_tcp_syn_mss_clamps_aligned_and_unaligned_and_preserves_checksums() {
        let src = Ipv4Addr::new(10, 0, 0, 1);
        let dst = Ipv4Addr::new(10, 0, 0, 2);
        let syn = pnet::packet::tcp::TcpFlags::SYN;
        let syn_ack = pnet::packet::tcp::TcpFlags::SYN | pnet::packet::tcp::TcpFlags::ACK;
        let ack = pnet::packet::tcp::TcpFlags::ACK;

        // 1) Aligned MSS=1460 on SYN with MTU=1360 -> clamps to 1320.
        let aligned_opts = [2, 4, 0x05, 0xb4, 4, 2, 1, 1];
        for flags in [syn, syn_ack] {
            let mut pkt = build_tcp_ipv4_packet(src, dst, flags, &aligned_opts, &[]);
            let mut ip = MutableIpv4Packet::new(&mut pkt).unwrap();
            TcpProxy::clamp_tcp_syn_mss(&mut ip, 1360);
            assert_eq!(read_tcp_mss_option(&pkt), Some(1320));
            let ip_ro = Ipv4Packet::new(&pkt).unwrap();
            let tcp = TcpPacket::new(ip_ro.payload()).unwrap();
            assert_eq!(
                tcp.get_checksum(),
                pnet::packet::tcp::ipv4_checksum(&tcp, &src, &dst)
            );
            assert_eq!(ip_ro.get_checksum(), pnet::packet::ipv4::checksum(&ip_ro));
        }

        // 2) Unaligned MSS=1460 preceded by a single NOP -> clamps to 1320 with valid checksum.
        let unaligned_opts = [1, 2, 4, 0x05, 0xb4, 1, 1, 0];
        let mut pkt = build_tcp_ipv4_packet(src, dst, syn, &unaligned_opts, b"syn-data");
        let mut ip = MutableIpv4Packet::new(&mut pkt).unwrap();
        TcpProxy::clamp_tcp_syn_mss(&mut ip, 1360);
        assert_eq!(read_tcp_mss_option(&pkt), Some(1320));
        let ip_ro = Ipv4Packet::new(&pkt).unwrap();
        let tcp = TcpPacket::new(ip_ro.payload()).unwrap();
        assert_eq!(
            tcp.get_checksum(),
            pnet::packet::tcp::ipv4_checksum(&tcp, &src, &dst)
        );

        // 3) MSS already <= max_mss stays untouched.
        let small_mss_opts = [2, 4, 0x04, 0xb0]; // 1200
        let orig_small = build_tcp_ipv4_packet(src, dst, syn, &small_mss_opts, &[]);
        let mut pkt = orig_small.clone();
        let mut ip = MutableIpv4Packet::new(&mut pkt).unwrap();
        TcpProxy::clamp_tcp_syn_mss(&mut ip, 1360);
        assert_eq!(pkt, orig_small);

        // 4) Non-SYN packet stays untouched even if options contain kind=2.
        let orig_ack = build_tcp_ipv4_packet(src, dst, ack, &aligned_opts, b"hello");
        let mut pkt = orig_ack.clone();
        let mut ip = MutableIpv4Packet::new(&mut pkt).unwrap();
        TcpProxy::clamp_tcp_syn_mss(&mut ip, 1360);
        assert_eq!(pkt, orig_ack);

        // 5) Very small effective MTU never clamps below 536.
        let mut pkt = build_tcp_ipv4_packet(src, dst, syn, &aligned_opts, &[]);
        let mut ip = MutableIpv4Packet::new(&mut pkt).unwrap();
        TcpProxy::clamp_tcp_syn_mss(&mut ip, 400);
        assert_eq!(read_tcp_mss_option(&pkt), Some(536));
        let ip_ro = Ipv4Packet::new(&pkt).unwrap();
        let tcp = TcpPacket::new(ip_ro.payload()).unwrap();
        assert_eq!(
            tcp.get_checksum(),
            pnet::packet::tcp::ipv4_checksum(&tcp, &src, &dst)
        );
    }

    #[tokio::test]
    async fn copy_bidirectional_adaptive_grows_for_bulk_and_preserves_half_close() {
        use tokio::io::AsyncReadExt;

        // Small transfer stays at 8 KiB in both directions.
        let (mut client_a, mut proxy_a) = tokio::io::duplex(16 * 1024);
        let (mut proxy_b, mut server_b) = tokio::io::duplex(16 * 1024);
        let small_req = vec![0x41u8; 4096];
        let small_resp = vec![0x42u8; 2048];
        let req_clone = small_req.clone();
        let resp_clone = small_resp.clone();

        let client_task = tokio::spawn(async move {
            client_a.write_all(&req_clone).await.unwrap();
            client_a.shutdown().await.unwrap();
            let mut got = Vec::new();
            client_a.read_to_end(&mut got).await.unwrap();
            got
        });
        let server_task = tokio::spawn(async move {
            let mut got = Vec::new();
            server_b.read_to_end(&mut got).await.unwrap();
            server_b.write_all(&resp_clone).await.unwrap();
            server_b.shutdown().await.unwrap();
            got
        });

        let stats = copy_bidirectional_adaptive_with_stats(&mut proxy_a, &mut proxy_b)
            .await
            .unwrap();
        assert_eq!(server_task.await.unwrap(), small_req);
        assert_eq!(client_task.await.unwrap(), small_resp);
        assert_eq!(stats.a_to_b_bytes, small_req.len() as u64);
        assert_eq!(stats.b_to_a_bytes, small_resp.len() as u64);
        assert_eq!(stats.a_to_b_buf_size, ADAPTIVE_COPY_INITIAL_BUF);
        assert_eq!(stats.b_to_a_buf_size, ADAPTIVE_COPY_INITIAL_BUF);

        // Medium transfer (>=64 KiB, <256 KiB) grows to 32 KiB.
        let (mut client_a, mut proxy_a) = tokio::io::duplex(32 * 1024);
        let (mut proxy_b, mut server_b) = tokio::io::duplex(32 * 1024);
        let med_payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 199) as u8).collect();
        let med_clone = med_payload.clone();
        let client_task = tokio::spawn(async move {
            client_a.write_all(&med_clone).await.unwrap();
            client_a.shutdown().await.unwrap();
            let mut got = Vec::new();
            client_a.read_to_end(&mut got).await.unwrap();
            got
        });
        let server_task = tokio::spawn(async move {
            let mut got = Vec::new();
            server_b.read_to_end(&mut got).await.unwrap();
            server_b.shutdown().await.unwrap();
            got
        });
        let stats = copy_bidirectional_adaptive_with_stats(&mut proxy_a, &mut proxy_b)
            .await
            .unwrap();
        assert_eq!(server_task.await.unwrap(), med_payload);
        assert!(client_task.await.unwrap().is_empty());
        assert_eq!(stats.a_to_b_buf_size, ADAPTIVE_COPY_MEDIUM_BUF);
        assert_eq!(stats.b_to_a_buf_size, ADAPTIVE_COPY_INITIAL_BUF);

        // Bulk transfer (>256 KiB) in one direction grows to 64 KiB while small
        // reply direction stays at 8 KiB, with clean half-close and exact bytes.
        let (mut client_a, mut proxy_a) = tokio::io::duplex(64 * 1024);
        let (mut proxy_b, mut server_b) = tokio::io::duplex(64 * 1024);
        let bulk_payload: Vec<u8> = (0..(400 * 1024)).map(|i| (i % 251) as u8).collect();
        let ack_reply = b"done-after-half-close".to_vec();
        let bulk_clone = bulk_payload.clone();
        let ack_clone = ack_reply.clone();

        let client_task = tokio::spawn(async move {
            client_a.write_all(&bulk_clone).await.unwrap();
            client_a.shutdown().await.unwrap();
            let mut got = Vec::new();
            client_a.read_to_end(&mut got).await.unwrap();
            got
        });
        let server_task = tokio::spawn(async move {
            let mut got = Vec::new();
            server_b.read_to_end(&mut got).await.unwrap();
            // Only send reply after seeing clean half-close EOF from client.
            server_b.write_all(&ack_clone).await.unwrap();
            server_b.shutdown().await.unwrap();
            got
        });

        let stats = copy_bidirectional_adaptive_with_stats(&mut proxy_a, &mut proxy_b)
            .await
            .unwrap();
        assert_eq!(server_task.await.unwrap(), bulk_payload);
        assert_eq!(client_task.await.unwrap(), ack_reply);
        assert_eq!(stats.a_to_b_bytes, bulk_payload.len() as u64);
        assert_eq!(stats.b_to_a_bytes, ack_reply.len() as u64);
        assert_eq!(stats.a_to_b_buf_size, ADAPTIVE_COPY_MAX_BUF);
        assert_eq!(stats.b_to_a_buf_size, ADAPTIVE_COPY_INITIAL_BUF);
    }
}
