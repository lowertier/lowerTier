//! Minimal-overhead SNI passthrough for shared port-443 TCP (H2/WSS) and QUIC listeners.
//!
//! TCP connections inspect the TLS ClientHello via `MSG_PEEK` (consuming zero bytes on
//! the normal single-segment path) and relay matched SNI flows directly to the real local
//! server with Linux kernel zero-copy `splice(2)` (or 64 KiB `copy_bidirectional` on
//! non-Linux platforms), with no TLS termination and no decoy rate limiting.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    sync::Semaphore,
};

/// Replays a small peeked/read prefix ahead of an underlying async stream.
/// Uses `SmallVec<[u8; 16]>` so empty and 5-byte prefixes require zero heap allocations.
pub(crate) struct PrefixedIo<S> {
    prefix: smallvec::SmallVec<[u8; 16]>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedIo<S> {
    pub(crate) fn empty(inner: S) -> Self {
        Self {
            prefix: smallvec::SmallVec::new(),
            offset: 0,
            inner,
        }
    }

    pub(crate) fn from_smallvec(prefix: smallvec::SmallVec<[u8; 16]>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        if this.offset < this.prefix.len() {
            let unread = &this.prefix[this.offset..];
            let take = unread.len().min(dst.remaining());
            dst.put_slice(&unread[..take]);
            this.offset += take;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.inner).poll_read(cx, dst)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

use super::{
    TunnelError,
    quic::sni::tls_client_hello_sni,
    stealth_tls::{QUIC_ROUTING_CID_BYTES, valid_routing_cid_bytes},
};
use crate::common::config::Flags;

pub(super) const TCP_ROUTING_RECORD_LEN: usize = 5 + QUIC_ROUTING_CID_BYTES;
const MAX_CLIENT_HELLO_BYTES: usize = 16 * 1024;
const PEEK_STACK_BYTES: usize = 4096;
const MAX_TCP_PASSTHROUGH_FLOWS: usize = 4096;
const MAX_TCP_PASSTHROUGH_FLOWS_PER_IP: usize = 64;
const PASSTHROUGH_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const PASSTHROUGH_COPY_BUF_BYTES: usize = 64 * 1024;

static TCP_PASSTHROUGH_SLOTS: Semaphore = Semaphore::const_new(MAX_TCP_PASSTHROUGH_FLOWS);
static TCP_PASSTHROUGH_PER_IP: LazyLock<dashmap::DashMap<IpAddr, usize>> =
    LazyLock::new(dashmap::DashMap::new);

struct TcpPassthroughIpGuard(IpAddr);

impl Drop for TcpPassthroughIpGuard {
    fn drop(&mut self) {
        if let dashmap::mapref::entry::Entry::Occupied(mut entry) =
            TCP_PASSTHROUGH_PER_IP.entry(self.0)
        {
            if *entry.get() <= 1 {
                entry.remove();
            } else {
                *entry.get_mut() -= 1;
            }
        }
    }
}

fn try_acquire_ip_slot(ip: IpAddr) -> Option<TcpPassthroughIpGuard> {
    let ip = ip.to_canonical();
    let mut entry = TCP_PASSTHROUGH_PER_IP.entry(ip).or_insert(0);
    if *entry >= MAX_TCP_PASSTHROUGH_FLOWS_PER_IP {
        return None;
    }
    *entry += 1;
    Some(TcpPassthroughIpGuard(ip))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TcpSniInspect {
    Found(String),
    Incomplete,
    NotTls,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TcpRoutingMarker {
    /// No LowTier routing marker was present.
    None,
    /// A valid LowTier routing marker was verified and stripped from the stream.
    Verified,
    /// A 13-byte routing-shaped TLS record failed MAC/window verification (preserved in `prefix`).
    Invalid,
}

#[derive(Debug)]
pub(crate) enum TcpSniAction {
    /// Proceed with LowTier local TLS/tunnel accept, replaying `prefix` (if any) first.
    Local {
        prefix: smallvec::SmallVec<[u8; 16]>,
        marker: TcpRoutingMarker,
    },
    /// Pass the raw TCP connection straight through to `upstream`, forwarding `prefix` (if any) first.
    Passthrough {
        upstream: SocketAddr,
        prefix: Vec<u8>,
    },
}

pub(super) fn is_tcp_routing_record(header: &[u8]) -> bool {
    header.len() >= 5
        && header[0] == 0x16
        && header[1] == 0x03
        && header[2] == 0x01
        && u16::from_be_bytes([header[3], header[4]]) as usize == QUIC_ROUTING_CID_BYTES
}

/// Inspect a raw TCP byte prefix for a TLS Handshake ClientHello and extract its SNI
/// without modifying or decrypting the stream. Handles both single-record (zero allocation)
/// and multi-record fragmented ClientHellos (e.g. hybrid PQ keyshares).
pub(crate) fn inspect_tcp_tls_sni(buf: &[u8]) -> TcpSniInspect {
    if buf.is_empty() {
        return TcpSniInspect::Incomplete;
    }
    if buf[0] != 0x16 {
        return TcpSniInspect::NotTls;
    }
    if buf.len() < 5 {
        return TcpSniInspect::Incomplete;
    }
    if buf[1] != 0x03 || buf[2] > 0x04 {
        return TcpSniInspect::NotTls;
    }
    let first_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if first_len == 0 || first_len > MAX_CLIENT_HELLO_BYTES {
        return TcpSniInspect::NotTls;
    }

    // Fast path: first TLS record holds the entire ClientHello (or at least the SNI extension).
    let first_available = buf.len().saturating_sub(5).min(first_len);
    if first_available >= 4 {
        let first_payload = &buf[5..5 + first_available];
        if first_payload[0] != 0x01 {
            return TcpSniInspect::NotTls;
        }
        let hello_len =
            u32::from_be_bytes([0, first_payload[1], first_payload[2], first_payload[3]]) as usize;
        if let Some(sni) = tls_client_hello_sni(first_payload) {
            return TcpSniInspect::Found(sni);
        }
        // If the entire ClientHello arrived inside the first record and had no SNI, stop.
        if first_available >= 4_usize.saturating_add(hello_len) {
            return TcpSniInspect::NotTls;
        }
        // If the first record itself is still incomplete, wait for more TCP bytes.
        if buf.len() < 5 + first_len {
            return TcpSniInspect::Incomplete;
        }
    } else if buf.len() < 5 + first_len {
        return TcpSniInspect::Incomplete;
    }

    // Rare path: ClientHello split across multiple consecutive TLS handshake records.
    let mut assembled = Vec::with_capacity(first_len.saturating_mul(2).min(MAX_CLIENT_HELLO_BYTES));
    let mut offset = 0usize;
    while offset + 5 <= buf.len() {
        if buf[offset] != 0x16 || buf[offset + 1] != 0x03 || buf[offset + 2] > 0x04 {
            return TcpSniInspect::NotTls;
        }
        let rec_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        if rec_len == 0 || assembled.len().saturating_add(rec_len) > MAX_CLIENT_HELLO_BYTES {
            return TcpSniInspect::NotTls;
        }
        let avail = buf.len().saturating_sub(offset + 5).min(rec_len);
        assembled.extend_from_slice(&buf[offset + 5..offset + 5 + avail]);
        if !assembled.is_empty() && assembled[0] != 0x01 {
            return TcpSniInspect::NotTls;
        }
        if let Some(sni) = tls_client_hello_sni(&assembled) {
            return TcpSniInspect::Found(sni);
        }
        if assembled.len() >= 4 {
            let hello_len =
                u32::from_be_bytes([0, assembled[1], assembled[2], assembled[3]]) as usize;
            if assembled.len() >= 4_usize.saturating_add(hello_len) {
                return TcpSniInspect::NotTls;
            }
        }
        if avail < rec_len {
            return TcpSniInspect::Incomplete;
        }
        offset += 5 + rec_len;
    }
    TcpSniInspect::Incomplete
}

pub(crate) async fn resolve_passthrough_target(target: &str) -> Result<SocketAddr, TunnelError> {
    let target = target.trim();
    if let Ok(addr) = target.parse::<SocketAddr>() {
        return Ok(addr);
    }
    tokio::net::lookup_host(target)
        .await
        .ok()
        .and_then(|mut addrs| addrs.next())
        .ok_or_else(|| {
            TunnelError::InternalError(format!("SNI passthrough target resolution failed: {target}"))
        })
}

/// Classify an incoming TCP connection on a shared port (e.g. 443) for zero-copy
/// SNI passthrough. When passthrough is disabled, returns `Local(Vec::new())` with
/// zero syscalls. When enabled, peeks the ClientHello without consuming bytes from
/// the kernel receive buffer so Linux `splice(2)` can transfer the full handshake
/// directly from socket to socket.
pub(crate) async fn classify_tcp_connection(
    stream: &mut TcpStream,
    flags: &Flags,
    allow_passthrough: bool,
    allow_routing_marker: bool,
) -> Result<TcpSniAction, TunnelError> {
    let camo = flags.camouflage_config();
    if !allow_passthrough || !camo.has_tcp_passthrough() {
        return Ok(TcpSniAction::Local {
            prefix: smallvec::SmallVec::new(),
            marker: TcpRoutingMarker::None,
        });
    }

    let mut stack = [0_u8; PEEK_STACK_BYTES];
    let n = tokio::time::timeout(super::decoy::CONNECT_TIMEOUT, stream.peek(&mut stack)).await??;
    if n == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF before ClientHello").into());
    }

    // Check LowTier's tiny routing-marker record first so authenticated LowTier
    // clients always reach LowTier even when camouflaging with a whitelisted SNI.
    if allow_routing_marker && !camo.admission_secret.is_empty() && is_tcp_routing_record(&stack[..n])
    {
        let mut record = [0_u8; TCP_ROUTING_RECORD_LEN];
        tokio::time::timeout(super::decoy::CONNECT_TIMEOUT, stream.read_exact(&mut record))
            .await??;
        if valid_routing_cid_bytes(
            &record[5..],
            camo.admission_secret.as_bytes(),
            std::time::SystemTime::now(),
        ) {
            return Ok(TcpSniAction::Local {
                prefix: smallvec::SmallVec::new(),
                marker: TcpRoutingMarker::Verified,
            });
        }
        return Ok(TcpSniAction::Local {
            prefix: smallvec::SmallVec::from_slice(&record),
            marker: TcpRoutingMarker::Invalid,
        });
    }

    match inspect_tcp_tls_sni(&stack[..n]) {
        TcpSniInspect::Found(sni) => {
            if camo.should_passthrough_sni(&sni) {
                let upstream =
                    resolve_passthrough_target(camo.passthrough_config().tcp_target()).await?;
                return Ok(TcpSniAction::Passthrough {
                    upstream,
                    prefix: Vec::new(),
                });
            }
            return Ok(TcpSniAction::Local {
                prefix: smallvec::SmallVec::new(),
                marker: TcpRoutingMarker::None,
            });
        }
        TcpSniInspect::NotTls => {
            return Ok(TcpSniAction::Local {
                prefix: smallvec::SmallVec::new(),
                marker: TcpRoutingMarker::None,
            });
        }
        TcpSniInspect::Incomplete => {}
    }

    // Rare fallback: ClientHello fragmented across TCP segments. Read until SNI is found
    // (or capped at MAX_CLIENT_HELLO_BYTES), then replay the prefix once.
    let mut prefix = Vec::with_capacity(n.max(2048));
    let mut tmp = [0_u8; 2048];
    let deadline = tokio::time::Instant::now() + super::decoy::CONNECT_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "ClientHello peek timed out").into());
        }
        let max_read = tmp.len().min(MAX_CLIENT_HELLO_BYTES.saturating_sub(prefix.len()));
        if max_read == 0 {
            return Ok(TcpSniAction::Local {
                prefix: smallvec::SmallVec::from_vec(prefix),
                marker: TcpRoutingMarker::None,
            });
        }
        let read = tokio::time::timeout(remaining, stream.read(&mut tmp[..max_read])).await??;
        if read == 0 {
            return Ok(TcpSniAction::Local {
                prefix: smallvec::SmallVec::from_vec(prefix),
                marker: TcpRoutingMarker::None,
            });
        }
        prefix.extend_from_slice(&tmp[..read]);
        if allow_routing_marker
            && !camo.admission_secret.is_empty()
            && prefix.len() >= TCP_ROUTING_RECORD_LEN
            && is_tcp_routing_record(&prefix)
        {
            if valid_routing_cid_bytes(
                &prefix[5..TCP_ROUTING_RECORD_LEN],
                camo.admission_secret.as_bytes(),
                std::time::SystemTime::now(),
            ) {
                prefix.drain(..TCP_ROUTING_RECORD_LEN);
                return Ok(TcpSniAction::Local {
                    prefix: smallvec::SmallVec::from_vec(prefix),
                    marker: TcpRoutingMarker::Verified,
                });
            }
            return Ok(TcpSniAction::Local {
                prefix: smallvec::SmallVec::from_vec(prefix),
                marker: TcpRoutingMarker::Invalid,
            });
        }
        match inspect_tcp_tls_sni(&prefix) {
            TcpSniInspect::Found(sni) => {
                if camo.should_passthrough_sni(&sni) {
                    let upstream =
                        resolve_passthrough_target(camo.passthrough_config().tcp_target()).await?;
                    return Ok(TcpSniAction::Passthrough { upstream, prefix });
                }
                return Ok(TcpSniAction::Local {
                    prefix: smallvec::SmallVec::from_vec(prefix),
                    marker: TcpRoutingMarker::None,
                });
            }
            TcpSniInspect::NotTls => {
                return Ok(TcpSniAction::Local {
                    prefix: smallvec::SmallVec::from_vec(prefix),
                    marker: TcpRoutingMarker::None,
                });
            }
            TcpSniInspect::Incomplete => {}
        }
    }
}

pub(crate) fn spawn_tcp_passthrough(client: TcpStream, prefix: Vec<u8>, upstream: SocketAddr) {
    if let Ok(local) = client.local_addr()
        && upstream.port() == local.port()
        && (upstream.ip() == local.ip()
            || (local.ip().is_unspecified() && upstream.ip().is_loopback()))
    {
        tracing::warn!(%upstream, %local, "refusing self-loop TCP SNI passthrough");
        return;
    }
    let Ok(peer) = client.peer_addr() else {
        return;
    };
    let Some(ip_guard) = try_acquire_ip_slot(peer.ip()) else {
        tracing::debug!(%upstream, peer_ip = %peer.ip(), "TCP SNI passthrough per-IP limit reached");
        return;
    };
    let Ok(permit) = TCP_PASSTHROUGH_SLOTS.try_acquire() else {
        tracing::debug!(%upstream, "TCP SNI passthrough flow capacity reached");
        return;
    };
    tokio::spawn(async move {
        let _ip_guard = ip_guard;
        let _permit = permit;
        if let Err(error) = run_tcp_passthrough(client, prefix, upstream).await {
            tracing::debug!(?error, %upstream, "TCP SNI passthrough ended");
        }
    });
}

async fn run_tcp_passthrough(
    mut client: TcpStream,
    prefix: Vec<u8>,
    upstream_addr: SocketAddr,
) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    let mut upstream = tokio::time::timeout(
        super::decoy::CONNECT_TIMEOUT,
        TcpStream::connect(upstream_addr),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "passthrough upstream connect timeout"))??;
    let _ = upstream.set_nodelay(true);

    if !prefix.is_empty() {
        tokio::time::timeout(super::decoy::CONNECT_TIMEOUT, upstream.write_all(&prefix))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "passthrough prefix write timeout"))??;
    }

    #[cfg(target_os = "linux")]
    {
        match linux_splice_bidirectional(&mut client, &mut upstream).await {
            Ok(()) => return Ok(()),
            Err(SpliceError::Unsupported) => {
                // Fallback only if the kernel/socket does not support splice(2).
            }
            Err(SpliceError::Io(err)) => return Err(err),
        }
    }

    fallback_copy_bidirectional(&mut client, &mut upstream).await
}

fn touch_activity(activity_secs: &AtomicU64, epoch: tokio::time::Instant) {
    let now = epoch.elapsed().as_secs();
    if activity_secs.load(Ordering::Relaxed) != now {
        activity_secs.store(now, Ordering::Relaxed);
    }
}

async fn wait_idle_timeout(activity_secs: &AtomicU64, epoch: tokio::time::Instant) {
    let check = Duration::from_secs(30);
    let mut interval = tokio::time::interval_at(epoch + check, check);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let now = epoch.elapsed().as_secs();
        let last = activity_secs.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= PASSTHROUGH_IDLE_TIMEOUT.as_secs() {
            return;
        }
    }
}

struct IdleTrackedIo<'a, S> {
    inner: &'a mut S,
    activity_secs: &'a AtomicU64,
    epoch: tokio::time::Instant,
}

impl<S: AsyncRead + Unpin> AsyncRead for IdleTrackedIo<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = dst.filled().len();
        let poll = Pin::new(&mut *self.inner).poll_read(cx, dst);
        if matches!(poll, Poll::Ready(Ok(()))) && dst.filled().len() > before {
            touch_activity(self.activity_secs, self.epoch);
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for IdleTrackedIo<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
            touch_activity(self.activity_secs, self.epoch);
        }
        poll
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs);
        if matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
            touch_activity(self.activity_secs, self.epoch);
        }
        poll
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

async fn fallback_copy_bidirectional(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
) -> io::Result<()> {
    let epoch = tokio::time::Instant::now();
    let activity = AtomicU64::new(0);
    let mut client_io = IdleTrackedIo {
        inner: client,
        activity_secs: &activity,
        epoch,
    };
    let mut upstream_io = IdleTrackedIo {
        inner: upstream,
        activity_secs: &activity,
        epoch,
    };
    tokio::select! {
        res = tokio::io::copy_bidirectional_with_sizes(
            &mut client_io,
            &mut upstream_io,
            PASSTHROUGH_COPY_BUF_BYTES,
            PASSTHROUGH_COPY_BUF_BYTES,
        ) => res.map(|_| ()),
        _ = wait_idle_timeout(&activity, epoch) => {
            Err(io::Error::new(io::ErrorKind::TimedOut, "passthrough idle timeout"))
        }
    }
}

#[cfg(target_os = "linux")]
enum SpliceError {
    Unsupported,
    Io(io::Error),
}

#[cfg(target_os = "linux")]
fn is_splice_unsupported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(nix::libc::EINVAL | nix::libc::ENOSYS | nix::libc::EPERM)
    )
}

#[cfg(target_os = "linux")]
struct NonBlockingPipe {
    read_fd: std::os::fd::OwnedFd,
    write_fd: std::os::fd::OwnedFd,
    buffered: usize,
}

#[cfg(target_os = "linux")]
impl NonBlockingPipe {
    fn new() -> io::Result<Self> {
        use std::os::fd::FromRawFd;
        let mut fds = [0 as nix::libc::c_int; 2];
        let rc = unsafe {
            nix::libc::pipe2(
                fds.as_mut_ptr(),
                nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        // Best-effort enlarge pipe buffer to 256 KiB for high-BDP zero-copy throughput.
        let _ = unsafe { nix::libc::fcntl(fds[1], nix::libc::F_SETPIPE_SZ, 256 * 1024) };
        Ok(Self {
            read_fd: unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) },
            write_fd: unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) },
            buffered: 0,
        })
    }

    fn drain_buffered(&mut self) -> io::Result<Vec<u8>> {
        use std::os::fd::AsRawFd;
        let expected = self.buffered;
        if expected == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0_u8; expected];
        let mut read_total = 0;
        while read_total < expected {
            let rc = unsafe {
                nix::libc::read(
                    self.read_fd.as_raw_fd(),
                    buf[read_total..].as_mut_ptr().cast(),
                    expected - read_total,
                )
            };
            if rc > 0 {
                read_total += rc as usize;
            } else if rc == 0 {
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

#[cfg(target_os = "linux")]
fn splice_once(src: std::os::fd::RawFd, dst: std::os::fd::RawFd, len: usize) -> io::Result<usize> {
    loop {
        let rc = unsafe {
            nix::libc::splice(
                src,
                std::ptr::null_mut(),
                dst,
                std::ptr::null_mut(),
                len,
                nix::libc::SPLICE_F_MOVE | nix::libc::SPLICE_F_NONBLOCK,
            )
        };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(target_os = "linux")]
fn shutdown_write_fd(fd: std::os::fd::RawFd) -> io::Result<()> {
    let rc = unsafe { nix::libc::shutdown(fd, nix::libc::SHUT_WR) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(nix::libc::ENOTCONN | nix::libc::EINVAL)
    ) {
        Ok(())
    } else {
        Err(err)
    }
}

#[cfg(target_os = "linux")]
async fn splice_one_way(
    src: &TcpStream,
    dst: &TcpStream,
    pipe: &mut NonBlockingPipe,
    activity_secs: &AtomicU64,
    epoch: tokio::time::Instant,
) -> Result<(), SpliceError> {
    use std::os::fd::AsRawFd;
    const SPLICE_CHUNK: usize = 256 * 1024;

    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let pipe_r = pipe.read_fd.as_raw_fd();
    let pipe_w = pipe.write_fd.as_raw_fd();

    loop {
        // The pipe is always drained to zero before refilling, so EAGAIN from
        // splicing `src -> pipe_w` reliably reflects `src` readability.
        debug_assert_eq!(pipe.buffered, 0);
        let moved = loop {
            match src.try_io(tokio::io::Interest::READABLE, || {
                splice_once(src_fd, pipe_w, SPLICE_CHUNK)
            }) {
                Ok(0) => {
                    shutdown_write_fd(dst_fd).map_err(SpliceError::Io)?;
                    return Ok(());
                }
                Ok(n) => {
                    touch_activity(activity_secs, epoch);
                    break n;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    src.readable().await.map_err(SpliceError::Io)?;
                }
                Err(err) if is_splice_unsupported(&err) => return Err(SpliceError::Unsupported),
                Err(err) => return Err(SpliceError::Io(err)),
            }
        };
        pipe.buffered = moved;

        // Drain all buffered bytes before polling `src` again so EAGAIN from
        // splicing `pipe_r -> dst` reliably reflects `dst` writability.
        while pipe.buffered > 0 {
            let to_write = pipe.buffered;
            match dst.try_io(tokio::io::Interest::WRITABLE, || {
                splice_once(pipe_r, dst_fd, to_write)
            }) {
                Ok(0) => {
                    return Err(SpliceError::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "splice wrote zero bytes",
                    )));
                }
                Ok(n) => {
                    pipe.buffered -= n;
                    touch_activity(activity_secs, epoch);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    dst.writable().await.map_err(SpliceError::Io)?;
                }
                Err(err) if is_splice_unsupported(&err) => return Err(SpliceError::Unsupported),
                Err(err) => return Err(SpliceError::Io(err)),
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn linux_splice_bidirectional(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
) -> Result<(), SpliceError> {
    let mut pipe_ab = NonBlockingPipe::new().map_err(|err| {
        if is_splice_unsupported(&err) {
            SpliceError::Unsupported
        } else {
            SpliceError::Io(err)
        }
    })?;
    let mut pipe_ba = NonBlockingPipe::new().map_err(|err| {
        if is_splice_unsupported(&err) {
            SpliceError::Unsupported
        } else {
            SpliceError::Io(err)
        }
    })?;
    let epoch = tokio::time::Instant::now();
    let activity = AtomicU64::new(0);

    let res = {
        let client_ref: &TcpStream = &*client;
        let upstream_ref: &TcpStream = &*upstream;
        tokio::select! {
            res = async {
                tokio::try_join!(
                    splice_one_way(client_ref, upstream_ref, &mut pipe_ab, &activity, epoch),
                    splice_one_way(upstream_ref, client_ref, &mut pipe_ba, &activity, epoch),
                )
            } => res.map(|_| ()),
            _ = wait_idle_timeout(&activity, epoch) => {
                Err(SpliceError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "passthrough idle timeout",
                )))
            }
        }
    };

    if matches!(res, Err(SpliceError::Unsupported)) {
        let to_upstream = pipe_ab.drain_buffered().map_err(SpliceError::Io)?;
        let to_client = pipe_ba.drain_buffered().map_err(SpliceError::Io)?;
        if !to_upstream.is_empty() {
            tokio::time::timeout(
                super::decoy::CONNECT_TIMEOUT,
                upstream.write_all(&to_upstream),
            )
            .await
            .map_err(|_| {
                SpliceError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "passthrough splice drain timeout",
                ))
            })?
            .map_err(SpliceError::Io)?;
        }
        if !to_client.is_empty() {
            tokio::time::timeout(super::decoy::CONNECT_TIMEOUT, client.write_all(&to_client))
                .await
                .map_err(|_| {
                    SpliceError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "passthrough splice drain timeout",
                    ))
                })?
                .map_err(SpliceError::Io)?;
        }
    }

    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::control_config::{
        DEFAULT_PASSTHROUGH_WHITELIST, PassthroughConfig, passthrough_sni_matches_pattern,
    };

    fn tls_record_client_hello(sni: &str) -> Vec<u8> {
        let host = sni.as_bytes();
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0_u8; 32]);
        body.push(0); // session_id len
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&[1, 0]); // compression
        let mut ext = Vec::new();
        ext.extend_from_slice(&0_u16.to_be_bytes());
        let list_len = (3 + host.len()) as u16;
        ext.extend_from_slice(&(2 + list_len).to_be_bytes());
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ext.extend_from_slice(host);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hello = Vec::new();
        hello.push(0x01);
        let len = body.len() as u32;
        hello.extend_from_slice(&len.to_be_bytes()[1..]);
        hello.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(5 + hello.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hello);
        rec
    }

    #[test]
    fn inspects_single_and_multi_record_tcp_client_hello_sni() {
        let record = tls_record_client_hello("api.paypal.com");
        assert_eq!(
            inspect_tcp_tls_sni(&record),
            TcpSniInspect::Found("api.paypal.com".to_owned())
        );
        assert_eq!(inspect_tcp_tls_sni(&record[..10]), TcpSniInspect::Incomplete);
        assert_eq!(inspect_tcp_tls_sni(b"GET / HTTP/1.1\r\n"), TcpSniInspect::NotTls);

        // Split the ClientHello body across two TLS Handshake records.
        let hello = &record[5..];
        let split = hello.len() / 2;
        let mut multi = Vec::new();
        for part in [&hello[..split], &hello[split..]] {
            multi.extend_from_slice(&[0x16, 0x03, 0x01]);
            multi.extend_from_slice(&(part.len() as u16).to_be_bytes());
            multi.extend_from_slice(part);
        }
        assert_eq!(
            inspect_tcp_tls_sni(&multi),
            TcpSniInspect::Found("api.paypal.com".to_owned())
        );

        // Even a tiny (< 4 byte) first TLS record fragment reassembles cleanly.
        let mut tiny_first = Vec::new();
        for part in [&hello[..2], &hello[2..]] {
            tiny_first.extend_from_slice(&[0x16, 0x03, 0x01]);
            tiny_first.extend_from_slice(&(part.len() as u16).to_be_bytes());
            tiny_first.extend_from_slice(part);
        }
        assert_eq!(
            inspect_tcp_tls_sni(&tiny_first),
            TcpSniInspect::Found("api.paypal.com".to_owned())
        );
    }

    #[test]
    fn default_whitelist_and_wildcard_matching() {
        let cfg = PassthroughConfig {
            mode: "whitelist".to_owned(),
            tcp: "127.0.0.1:8443".to_owned(),
            udp: String::new(),
            whitelist: Vec::new(),
        };
        for domain in DEFAULT_PASSTHROUGH_WHITELIST {
            assert!(cfg.matches_whitelist(domain), "default should allow {domain}");
            assert!(
                cfg.matches_whitelist(&domain.to_ascii_uppercase()),
                "matching must be case-insensitive"
            );
        }
        assert!(!cfg.matches_whitelist("evil.example.com"));
        assert!(!cfg.matches_whitelist("sub.paypal.com"));

        assert!(passthrough_sni_matches_pattern("www.paypal.com", "*.paypal.com"));
        assert!(passthrough_sni_matches_pattern("a.b.paypal.com.", "*.paypal.com"));
        assert!(!passthrough_sni_matches_pattern("paypal.com", "*.paypal.com"));
        assert!(!passthrough_sni_matches_pattern("evilpaypal.com", "*.paypal.com"));
    }

    #[tokio::test]
    async fn tcp_passthrough_splices_whitelisted_and_wildcard_sni_at_full_speed() {
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = backend.accept().await.unwrap();
            let mut buf = vec![0_u8; 64 * 1024];
            loop {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                sock.write_all(&buf[..n]).await.unwrap();
            }
        });

        let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();

        let mut flags = crate::common::config::gen_default_flags();
        let pt = flags.camouflage_config_mut().passthrough_config_mut();
        pt.mode = "whitelist".to_owned();
        pt.tcp = backend_addr.to_string();
        pt.whitelist = vec!["paypal.com".to_owned(), "*.paypal.com".to_owned()];

        let server_flags = flags.clone();
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = front.accept().await.unwrap();
            match classify_tcp_connection(&mut stream, &server_flags, true, true)
                .await
                .unwrap()
            {
                TcpSniAction::Passthrough { upstream, prefix } => {
                    assert_eq!(upstream, backend_addr);
                    assert!(prefix.is_empty(), "MSG_PEEK should leave ClientHello in kernel buffer");
                    run_tcp_passthrough(stream, prefix, upstream).await.unwrap();
                }
                TcpSniAction::Local { .. } => {
                    panic!("expected passthrough for checkout.paypal.com")
                }
            }
        });

        let client = TcpStream::connect(front_addr).await.unwrap();
        let hello = tls_record_client_hello("checkout.paypal.com");
        let payload = vec![0xAB_u8; 512 * 1024];
        let mut expected = Vec::with_capacity(hello.len() + payload.len());
        expected.extend_from_slice(&hello);
        expected.extend_from_slice(&payload);

        let write_buf = expected.clone();
        let (mut r, mut w) = client.into_split();
        let writer = tokio::spawn(async move {
            w.write_all(&write_buf).await.unwrap();
            w.shutdown().await.unwrap();
        });
        let mut received = Vec::with_capacity(expected.len());
        r.read_to_end(&mut received).await.unwrap();
        writer.await.unwrap();
        server_task.await.unwrap();
        echo_task.await.unwrap();
        assert_eq!(received, expected);
    }
}
