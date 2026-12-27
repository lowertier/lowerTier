#[cfg(target_os = "macos")]
use std::{
    ffi::{c_int, c_uint, c_void},
    mem::MaybeUninit,
    os::fd::AsRawFd,
    ptr,
    sync::atomic::{AtomicU8, Ordering},
};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
    time::Instant,
};

use tokio::{
    io::Interest,
    time::{sleep_until, Sleep},
};

use super::{AsyncTimer, AsyncUdpSocket, Runtime, UdpPollHelper};

#[cfg(target_os = "linux")]
mod linux;

/// Process-wide counters at the Tokio quinn-udp boundary (excluding Darwin connected sends).
pub mod udp_offload {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

    static ENABLED: AtomicBool = AtomicBool::new(false);
    static COUNTERS: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];

    /// Enable collection for existing and future sockets.
    pub fn enable() {
        ENABLED.store(true, Relaxed);
    }

    /// Accepted sends, TX segments, nonempty receives, RX messages and RX segments.
    /// quinn-udp may absorb send errors, so these are not kernel delivery confirmations.
    pub fn snapshot() -> [u64; 5] {
        std::array::from_fn(|i| COUNTERS[i].load(Relaxed))
    }

    fn segments(len: usize, stride: usize) -> u64 {
        if stride == 0 {
            1
        } else {
            len.div_ceil(stride).max(1) as u64
        }
    }

    pub(super) fn sent(tx: &udp::Transmit<'_>) {
        sent_batch(|| segments(tx.contents.len(), tx.segment_size.unwrap_or(0)));
    }

    pub(super) fn sent_batch(count: impl FnOnce() -> u64) {
        if ENABLED.load(Relaxed) {
            COUNTERS[0].fetch_add(1, Relaxed);
            COUNTERS[1].fetch_add(count(), Relaxed);
        }
    }

    pub(super) fn received(messages: &[udp::RecvMeta]) {
        if ENABLED.load(Relaxed) && !messages.is_empty() {
            let count = messages.iter().map(|m| segments(m.len, m.stride)).sum();
            COUNTERS[2].fetch_add(1, Relaxed);
            COUNTERS[3].fetch_add(messages.len() as u64, Relaxed);
            COUNTERS[4].fetch_add(count, Relaxed);
        }
    }

    #[test]
    fn offload_segments_include_short_tail() {
        assert_eq!(segments(2401, 1200), 3);
        assert_eq!(segments(2400, 1200), 2);
        assert_eq!(segments(1200, 0), 1);
        assert_eq!(segments(0, 0), 1);
    }
}

#[cfg(target_os = "macos")]
const DARWIN_BATCH_SIZE: usize = 32;
#[cfg(target_os = "macos")]
const DARWIN_IPPROTO_IP: c_int = 0;
#[cfg(target_os = "macos")]
const DARWIN_IP_TOS: c_int = 3;
#[cfg(target_os = "macos")]
const DARWIN_IPPROTO_IPV6: c_int = 41;
#[cfg(target_os = "macos")]
const DARWIN_IPV6_TCLASS: c_int = 36;
#[cfg(target_os = "macos")]
const DARWIN_ECN_UNSUPPORTED: u8 = u8::MAX;
#[cfg(target_os = "macos")]
const DARWIN_EINVAL: i32 = 22;
#[cfg(target_os = "macos")]
const DARWIN_EMSGSIZE: i32 = 40;
#[cfg(target_os = "macos")]
const DARWIN_ENOTSUP: i32 = 45;

#[cfg(target_os = "macos")]
#[derive(Copy, Clone)]
#[repr(C)]
struct DarwinIoVec {
    base: *mut c_void,
    len: usize,
}

// XNU `struct msghdr_x` ABI (`<sys/socket.h>`).
#[cfg(target_os = "macos")]
#[derive(Copy, Clone)]
#[repr(C)]
struct DarwinMsgHdrX {
    msg_name: *mut c_void,
    msg_namelen: u32,
    msg_iov: *mut DarwinIoVec,
    msg_iovlen: c_int,
    msg_control: *mut c_void,
    msg_controllen: u32,
    msg_flags: c_int,
    msg_datalen: usize,
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn sendmsg_x(s: c_int, msgp: *const DarwinMsgHdrX, cnt: c_uint, flags: c_int) -> isize;
    fn setsockopt(
        socket: c_int,
        level: c_int,
        option_name: c_int,
        option_value: *const c_void,
        option_len: u32,
    ) -> c_int;
}

/// A Quinn runtime for Tokio
#[derive(Debug)]
pub struct TokioRuntime;

impl Runtime for TokioRuntime {
    fn new_timer(&self, t: Instant) -> Pin<Box<dyn AsyncTimer>> {
        Box::pin(sleep_until(t.into()))
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        tokio::spawn(future);
    }

    fn wrap_udp_socket(&self, sock: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        Ok(Arc::new(UdpSocket::from_std(sock)?))
    }

    fn now(&self) -> Instant {
        tokio::time::Instant::now().into_std()
    }
}

impl AsyncTimer for Sleep {
    fn reset(self: Pin<&mut Self>, t: Instant) {
        Self::reset(self, t.into())
    }
    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<()> {
        Future::poll(self, cx)
    }
}

#[derive(Debug)]
struct UdpSocket {
    io: tokio::net::UdpSocket,
    inner: udp::UdpSocketState,
    #[cfg(target_os = "linux")]
    batch_disabled: std::sync::atomic::AtomicBool,
    // Socket mode is fixed before transfer to Quinn. Endpoint::rebind wraps a
    // new socket, so it obtains fresh state without querying the kernel per packet.
    #[cfg(target_os = "macos")]
    connected: bool,
    #[cfg(target_os = "macos")]
    connected_ipv4: bool,
    #[cfg(target_os = "macos")]
    connected_ecn: AtomicU8,
}

impl UdpSocket {
    fn from_std(sock: std::net::UdpSocket) -> io::Result<Self> {
        #[cfg(target_os = "macos")]
        let peer_addr = sock.peer_addr().ok();
        Ok(Self {
            #[cfg(target_os = "macos")]
            connected: peer_addr.is_some(),
            #[cfg(target_os = "macos")]
            connected_ipv4: peer_addr.is_some_and(|addr| {
                addr.is_ipv4()
                    || matches!(
                        addr.ip(),
                        std::net::IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()
                    )
            }),
            #[cfg(target_os = "macos")]
            connected_ecn: AtomicU8::new(0),
            #[cfg(target_os = "linux")]
            batch_disabled: std::sync::atomic::AtomicBool::new(false),
            inner: udp::UdpSocketState::new((&sock).into())?,
            io: tokio::net::UdpSocket::from_std(sock)?,
        })
    }

    #[cfg(target_os = "macos")]
    fn sync_connected_ecn(&self, ecn: Option<udp::EcnCodepoint>) {
        let desired = ecn.map_or(0u8, |codepoint| codepoint as u8);
        let current = self.connected_ecn.load(Ordering::Relaxed);
        if current == desired || current == DARWIN_ECN_UNSUPPORTED {
            return;
        }
        let (level, option) = if self.connected_ipv4 {
            (DARWIN_IPPROTO_IP, DARWIN_IP_TOS)
        } else {
            (DARWIN_IPPROTO_IPV6, DARWIN_IPV6_TCLASS)
        };
        let value = c_int::from(desired);
        // SAFETY: `self.io` owns a live socket fd and `value` is initialized for the call.
        let rc = unsafe {
            setsockopt(
                self.io.as_raw_fd(),
                level,
                option,
                (&value as *const c_int).cast(),
                std::mem::size_of::<c_int>() as u32,
            )
        };
        if rc == 0 {
            self.connected_ecn.store(desired, Ordering::Relaxed);
        } else {
            self.connected_ecn
                .store(DARWIN_ECN_UNSUPPORTED, Ordering::Relaxed);
        }
    }

    #[cfg(target_os = "macos")]
    fn try_send_connected_single(&self, payload: &[u8]) -> io::Result<()> {
        loop {
            match self.io.try_send(payload) {
                Err(ref error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => return connected_send_result(result, payload.len()),
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn try_send_connected_partial(&self, transmit: &udp::Transmit) -> io::Result<usize> {
        self.sync_connected_ecn(transmit.ecn);
        if let Some(segment) = transmit.segment_size {
            if segment == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty UDP segment",
                ));
            }
            if segment < transmit.contents.len() {
                let result = self.io.try_io(Interest::WRITABLE, || {
                    darwin_send_connected_batch(self.io.as_raw_fd(), transmit.contents, segment)
                });
                match result {
                    Ok(sent) => return Ok(sent),
                    Err(ref error)
                        if matches!(
                            error.raw_os_error(),
                            Some(DARWIN_EINVAL | DARWIN_EMSGSIZE | DARWIN_ENOTSUP)
                        ) =>
                    {
                        self.try_send_connected_single(&transmit.contents[..segment])?;
                        return Ok(segment);
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        self.try_send_connected_single(transmit.contents)?;
        Ok(transmit.contents.len())
    }
}

impl AsyncUdpSocket for UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn super::UdpPoller>> {
        Box::pin(UdpPollHelper::new(move || {
            let socket = self.clone();
            async move { socket.io.writable().await }
        }))
    }

    fn try_send(&self, transmit: &udp::Transmit) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        if self.connected {
            if transmit
                .segment_size
                .is_none_or(|segment| segment >= transmit.contents.len())
            {
                self.try_send_connected_partial(transmit)?;
                return Ok(());
            }
            let mut offset = 0usize;
            while offset < transmit.contents.len() {
                let slice = &transmit.contents[offset..];
                let remaining = udp::Transmit {
                    contents: slice,
                    ..*transmit
                };
                match self.try_send_connected_partial(&remaining) {
                    Ok(sent) => {
                        if sent == 0 || sent > slice.len() {
                            return Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "connected UDP send was partial",
                            ));
                        }
                        offset += sent;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock && offset > 0 => {
                        // Some datagrams already left the socket; treat unsent tail as UDP loss.
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                }
            }
            return Ok(());
        }
        self.io.try_io(Interest::WRITABLE, || {
            self.inner.send((&self.io).into(), transmit)?;
            udp_offload::sent(transmit);
            Ok(())
        })
    }

    fn try_send_partial(&self, transmit: &udp::Transmit) -> io::Result<usize> {
        #[cfg(target_os = "macos")]
        if self.connected {
            return self.try_send_connected_partial(transmit);
        }
        if let Some(segment) = transmit.segment_size {
            #[cfg(target_os = "linux")]
            if segment != 0 && segment < transmit.contents.len() && self.max_transmit_segments() > 1
            {
                // send() absorbs GSO refusals. Use try_send so the very first
                // refused train can be resubmitted without losing its packets.
                match self.io.try_io(Interest::WRITABLE, || {
                    self.inner.try_send((&self.io).into(), transmit)
                }) {
                    Ok(()) => {
                        udp_offload::sent(transmit);
                        return Ok(transmit.contents.len());
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(e),
                    Err(e)
                        if matches!(e.raw_os_error(), Some(libc::EIO | libc::EINVAL))
                            && self.max_transmit_segments() == 1 => {}
                    Err(error) => {
                        // As in quinn-udp, other UDP errors are recoverable packet loss.
                        tracing::debug!(?error, "UDP GSO send failed");
                        return Ok(transmit.contents.len());
                    }
                }
            }
            if self.max_transmit_segments() == 1
                && segment != 0
                && segment < transmit.contents.len()
            {
                #[cfg(target_os = "linux")]
                if self.max_batch_segments() > 1 {
                    let sent = self.send_mmsg(|| linux::split(&self.io, transmit, segment))?;
                    if sent != 0 {
                        return Ok(sent);
                    }
                }
                let first = udp::Transmit {
                    contents: &transmit.contents[..segment],
                    segment_size: None,
                    ..*transmit
                };
                self.try_send(&first)?;
                return Ok(segment);
            }
        }
        self.try_send(transmit)?;
        Ok(transmit.contents.len())
    }

    #[cfg(target_os = "linux")]
    fn try_send_pair(
        &self,
        first: &udp::Transmit<'_>,
        second: &udp::Transmit<'_>,
    ) -> io::Result<usize> {
        self.send_mmsg(|| linux::pair(&self.io, first, second))
    }

    fn max_batch_segments(&self) -> usize {
        #[cfg(target_os = "linux")]
        if !self
            .batch_disabled
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return linux::LIMIT;
        }
        1
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            if let Ok(res) = self.io.try_io(Interest::READABLE, || {
                let count = self.inner.recv((&self.io).into(), bufs, meta)?;
                udp_offload::received(&meta[..count]);
                Ok(count)
            }) {
                return Poll::Ready(Ok(res));
            }
        }
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        #[cfg(target_os = "macos")]
        if self.connected {
            return DARWIN_BATCH_SIZE;
        }
        self.inner.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.gro_segments()
    }
}

#[cfg(target_os = "macos")]
fn darwin_send_connected_batch(fd: c_int, contents: &[u8], segment: usize) -> io::Result<usize> {
    if segment == 0 || contents.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty UDP segment",
        ));
    }
    let count = contents.len().div_ceil(segment).min(DARWIN_BATCH_SIZE);
    let mut iovs = [MaybeUninit::<DarwinIoVec>::uninit(); DARWIN_BATCH_SIZE];
    let mut messages = [MaybeUninit::<DarwinMsgHdrX>::uninit(); DARWIN_BATCH_SIZE];
    for ((chunk, iov), message) in contents
        .chunks(segment)
        .take(count)
        .zip(&mut iovs)
        .zip(&mut messages)
    {
        let iov_ptr = iov.write(DarwinIoVec {
            base: chunk.as_ptr().cast_mut().cast(),
            len: chunk.len(),
        }) as *mut DarwinIoVec;
        message.write(DarwinMsgHdrX {
            msg_name: ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: iov_ptr,
            msg_iovlen: 1,
            msg_control: ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
            msg_datalen: chunk.len(),
        });
    }

    let sent = loop {
        // SAFETY: `messages[..count]` and `iovs[..count]` are initialized and point into
        // `contents`, which stays alive for the synchronous `sendmsg_x` syscall.
        let n = unsafe { sendmsg_x(fd, messages.as_ptr().cast(), count as c_uint, 0) };
        if n >= 0 {
            break n as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() == io::ErrorKind::WouldBlock
            || matches!(
                error.raw_os_error(),
                Some(DARWIN_EINVAL | DARWIN_EMSGSIZE | DARWIN_ENOTSUP)
            )
        {
            return Err(error);
        }
        // Match `connected_send_result` / `UdpSocketState::send`: UDP send errors
        // (e.g. `ENOBUFS`) represent packet loss and must not kill the driver.
        tracing::debug!(
            ?error,
            "connected UDP sendmsg_x failed; QUIC will recover packet loss"
        );
        return Ok(contents.len());
    };

    if sent == 0 || sent > count {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "invalid UDP batch completion",
        ));
    }

    Ok(sent.saturating_mul(segment).min(contents.len()))
}

#[cfg(any(target_os = "macos", test))]
fn connected_send_result(result: io::Result<usize>, expected: usize) -> io::Result<()> {
    match result {
        Ok(sent) => {
            if sent == expected {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "connected UDP send was partial",
                ))
            }
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(error),
        Err(error) => {
            // Match UdpSocketState::send. UDP errors represent packet loss;
            // ENOBUFS must not stop the connection's ACK and timer driver.
            tracing::debug!(?error, "UDP send failed; QUIC will recover packet loss");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn connected_segments_deliver_separate_datagrams_and_short_tail() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = receiver.local_addr().unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        socket.connect(destination).unwrap();
        let socket = UdpSocket::from_std(socket).unwrap();
        let payload: Vec<u8> = (0..16).flat_map(|i| [i; 1200]).chain([99; 37]).collect();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let mut remaining = payload.as_slice();
            while !remaining.is_empty() {
                socket.io.writable().await.unwrap();
                let transmit = udp::Transmit {
                    destination,
                    ecn: None,
                    contents: remaining,
                    segment_size: Some(1200),
                    src_ip: None,
                };
                match socket.try_send_partial(&transmit) {
                    Ok(sent) => remaining = &remaining[sent..],
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => panic!("batch send: {e}"),
                }
            }
            for expected in payload.chunks(1200) {
                let mut received = [0; 1500];
                let (len, source) = receiver.recv_from(&mut received).await.unwrap();
                assert_eq!(&received[..len], expected);
                assert_eq!(source, socket.local_addr().unwrap());
            }
        })
        .await
        .unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn wrapping_preserves_connected_and_unconnected_udp_delivery() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let destination = receiver.local_addr().unwrap();
                for connected in [false, true] {
                    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                    socket.set_nonblocking(true).unwrap();
                    if connected {
                        socket.connect(destination).unwrap();
                    }
                    let socket = UdpSocket::from_std(socket).unwrap();
                    assert_eq!(socket.connected, connected);
                    let transmit = udp::Transmit {
                        destination,
                        ecn: None,
                        contents: b"cached UDP mode",
                        segment_size: None,
                        src_ip: None,
                    };
                    tokio::time::timeout(std::time::Duration::from_secs(1), async {
                        loop {
                            socket.io.writable().await.unwrap();
                            match socket.try_send(&transmit) {
                                Ok(()) => break,
                                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                                Err(error) => panic!("UDP submission failed: {error}"),
                            }
                        }
                        let mut buffer = [0; 64];
                        let (received, source) = receiver.recv_from(&mut buffer).await.unwrap();
                        assert_eq!(&buffer[..received], transmit.contents);
                        assert_eq!(source, socket.local_addr().unwrap());
                    })
                    .await
                    .unwrap();
                }
            });
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn connected_32_segment_batch_delivers_all_33_segments_intact() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = receiver.local_addr().unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        socket.connect(destination).unwrap();
        let socket = UdpSocket::from_std(socket).unwrap();
        assert_eq!(socket.max_transmit_segments(), 32);

        let payload: Vec<u8> = (0_u8..32)
            .flat_map(|i| [i; 1400])
            .chain([0xAB; 37])
            .collect();
        assert_eq!(payload.len(), 32 * 1400 + 37);

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let mut remaining = payload.as_slice();
            let mut calls = 0usize;
            let mut first_sent = None;
            while !remaining.is_empty() {
                socket.io.writable().await.unwrap();
                let transmit = udp::Transmit {
                    destination,
                    ecn: Some(udp::EcnCodepoint::Ect0),
                    contents: remaining,
                    segment_size: Some(1400),
                    src_ip: None,
                };
                match socket.try_send_partial(&transmit) {
                    Ok(sent) => {
                        if first_sent.is_none() {
                            first_sent = Some(sent);
                        }
                        assert!(sent > 0 && sent <= remaining.len());
                        if sent < remaining.len() {
                            assert_eq!(sent % 1400, 0);
                        }
                        calls += 1;
                        remaining = &remaining[sent..];
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => panic!("batch send: {e}"),
                }
            }
            assert!(first_sent.unwrap() <= 32 * 1400);
            assert!(calls >= 2);
            for (idx, expected) in payload.chunks(1400).enumerate() {
                let mut received = [0u8; 1500];
                let (len, source) = receiver.recv_from(&mut received).await.unwrap();
                assert_eq!(&received[..len], expected, "segment {idx} payload mismatch");
                assert_eq!(source, socket.local_addr().unwrap());
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn connected_udp_errors_preserve_the_driver() {
        assert!(connected_send_result(Err(io::Error::from_raw_os_error(55)), 1200).is_ok());
        assert_eq!(
            connected_send_result(Err(io::ErrorKind::WouldBlock.into()), 1200)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock,
        );
        assert!(connected_send_result(Ok(1200), 1200).is_ok());
        assert_eq!(
            connected_send_result(Ok(1199), 1200).unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
    }
}
