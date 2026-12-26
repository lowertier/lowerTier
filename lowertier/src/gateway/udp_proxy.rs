use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::BytesMut;
use cidr::Ipv4Inet;
use crossbeam::atomic::AtomicCell;
use dashmap::DashMap;
use pnet::packet::{
    Packet,
    ip::IpNextHeaderProtocols,
    ipv4::{self, Ipv4Flags, Ipv4Packet, MutableIpv4Packet},
    udp::{self, MutableUdpPacket},
};
use quanta::Instant;
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use tokio::io::Interest;
use tokio::sync::mpsc::{Receiver, Sender, channel, error::TrySendError};
use tokio::{
    net::UdpSocket,
    sync::Mutex,
    task::{JoinHandle, JoinSet},
    time::timeout,
};

use tracing::Level;

use super::{CidrSet, ip_reassembler::IpReassembler};
use crate::tunnel::common::bind;
use crate::{
    common::{
        PeerId,
        error::Error,
        global_ctx::ArcGlobalCtx,
        stats_manager::{LabelSet, MetricName, StatsManager},
    },
    gateway::ip_reassembler::{ComposeIpv4PacketArgs, compose_ipv4_packet},
    peers::{PeerPacketFilter, peer_manager::PeerManager},
    tunnel::packet_def::{PacketType, TAIL_RESERVED_SIZE, ZCPacket, ZCPacketType},
};

const IPV4_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;
const IP_UDP_HEADER_LEN: usize = IPV4_HEADER_LEN + UDP_HEADER_LEN;
const UDP_REPLY_PAYLOAD_MTU: usize = 1280;
const UDP_POOL_PAYLOAD_CAPACITY: usize = 2048;
const UDP_POOL_CAPACITY: usize = 16;
const UDP_JUMBO_PAYLOAD_CAPACITY: usize = 64 * 1024;
const MAX_UDP_RECV_BATCH: usize = 16;

#[cfg(all(
    any(feature = "tun", test),
    any(target_os = "linux", target_os = "macos", target_os = "ios", test)
))]
struct UdpReplyBufferPool(crate::tunnel::packet_def::ReusableBufferPool);

#[cfg(all(
    any(feature = "tun", test),
    any(target_os = "linux", target_os = "macos", target_os = "ios", test)
))]
impl UdpReplyBufferPool {
    fn new(buffer_len: usize, buffer_count: usize) -> Self {
        Self(crate::tunnel::packet_def::ReusableBufferPool::new(
            buffer_len,
            buffer_count,
        ))
    }

    fn take_or_allocate(&self) -> BytesMut {
        self.0.take_or_allocate()
    }

    fn into_zc_packet(&self, buf: BytesMut) -> ZCPacket {
        ZCPacket::new_from_reusable_buf(buf, ZCPacketType::NIC, self.0.clone())
    }
}

#[cfg(not(all(
    any(feature = "tun", test),
    any(target_os = "linux", target_os = "macos", target_os = "ios", test)
)))]
struct UdpReplyBufferPool {
    buffer_len: usize,
}

#[cfg(not(all(
    any(feature = "tun", test),
    any(target_os = "linux", target_os = "macos", target_os = "ios", test)
)))]
impl UdpReplyBufferPool {
    fn new(buffer_len: usize, _buffer_count: usize) -> Self {
        Self { buffer_len }
    }

    fn take_or_allocate(&self) -> BytesMut {
        let mut buf = BytesMut::with_capacity(self.buffer_len);
        buf.resize(self.buffer_len, 0);
        buf
    }

    fn into_zc_packet(&self, buf: BytesMut) -> ZCPacket {
        ZCPacket::new_from_buf(buf, ZCPacketType::NIC)
    }
}

#[cfg(unix)]
fn sockaddr_storage_to_v4(
    storage: &nix::libc::sockaddr_storage,
    len: nix::libc::socklen_t,
) -> Option<SocketAddrV4> {
    if (len as usize) < std::mem::size_of::<nix::libc::sockaddr_in>()
        || storage.ss_family != nix::libc::AF_INET as nix::libc::sa_family_t
    {
        return None;
    }
    // SAFETY: `ss_family == AF_INET` and `len >= size_of::<sockaddr_in>()`.
    let addr_in: nix::libc::sockaddr_in =
        unsafe { std::ptr::read_unaligned((storage as *const nix::libc::sockaddr_storage).cast()) };
    let ip = Ipv4Addr::from(addr_in.sin_addr.s_addr.to_ne_bytes());
    let port = u16::from_be(addr_in.sin_port);
    Some(SocketAddrV4::new(ip, port))
}

#[cfg(unix)]
fn recvmsg_udp_reply(
    socket: &UdpSocket,
    head: &mut [u8],
    tail_ptr: *mut u8,
    tail_len: usize,
) -> std::io::Result<(usize, Option<SocketAddrV4>)> {
    let fd = socket.as_raw_fd();
    socket.try_io(Interest::READABLE, || {
        let mut addr: nix::libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut iovs = [
            nix::libc::iovec {
                iov_base: head.as_mut_ptr().cast(),
                iov_len: head.len(),
            },
            nix::libc::iovec {
                iov_base: tail_ptr.cast(),
                iov_len: tail_len,
            },
        ];
        let mut msg: nix::libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&mut addr as *mut nix::libc::sockaddr_storage).cast();
        msg.msg_namelen =
            std::mem::size_of::<nix::libc::sockaddr_storage>() as nix::libc::socklen_t;
        msg.msg_iov = iovs.as_mut_ptr();
        msg.msg_iovlen = iovs.len() as _;

        loop {
            let n = unsafe { nix::libc::recvmsg(fd, &mut msg, 0) };
            if n >= 0 {
                return Ok((n as usize, sockaddr_storage_to_v4(&addr, msg.msg_namelen)));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    })
}

#[cfg(unix)]
fn try_recv_udp_reply(
    socket: &UdpSocket,
    pool_buf: &mut [u8],
    payload_start: usize,
    jumbo_scratch: &mut Option<Vec<u8>>,
) -> std::io::Result<(usize, Option<SocketAddrV4>)> {
    use std::cell::RefCell;
    use std::mem::MaybeUninit;

    const JUMBO_TAIL_CAPACITY: usize = UDP_JUMBO_PAYLOAD_CAPACITY - UDP_POOL_PAYLOAD_CAPACITY;
    thread_local! {
        static TAIL_SCRATCH: RefCell<Box<[MaybeUninit<u8>]>> =
            RefCell::new(Box::new_uninit_slice(JUMBO_TAIL_CAPACITY));
    }

    let head_slice = &mut pool_buf[payload_start..payload_start + UDP_POOL_PAYLOAD_CAPACITY];

    if let Some(jumbo) = jumbo_scratch.as_mut() {
        let tail_slice = &mut jumbo[IP_UDP_HEADER_LEN + UDP_POOL_PAYLOAD_CAPACITY..];
        let (len, src_v4) =
            recvmsg_udp_reply(socket, head_slice, tail_slice.as_mut_ptr(), tail_slice.len())?;
        if len > UDP_POOL_PAYLOAD_CAPACITY && src_v4.is_some() {
            jumbo[IP_UDP_HEADER_LEN..IP_UDP_HEADER_LEN + UDP_POOL_PAYLOAD_CAPACITY]
                .copy_from_slice(head_slice);
        }
        Ok((len, src_v4))
    } else {
        TAIL_SCRATCH.with(|cell| {
            let mut tail_buf = cell.borrow_mut();
            let (len, src_v4) = recvmsg_udp_reply(
                socket,
                head_slice,
                tail_buf.as_mut_ptr().cast(),
                tail_buf.len(),
            )?;
            if len > UDP_POOL_PAYLOAD_CAPACITY && src_v4.is_some() {
                let tail_len = (len - UDP_POOL_PAYLOAD_CAPACITY).min(tail_buf.len());
                let jumbo = jumbo_scratch.get_or_insert_with(|| {
                    vec![0u8; IP_UDP_HEADER_LEN + UDP_JUMBO_PAYLOAD_CAPACITY]
                });
                jumbo[IP_UDP_HEADER_LEN..IP_UDP_HEADER_LEN + UDP_POOL_PAYLOAD_CAPACITY]
                    .copy_from_slice(head_slice);
                // SAFETY: `recvmsg` wrote `len` bytes sequentially across `head_slice`
                // (`UDP_POOL_PAYLOAD_CAPACITY` bytes) and `tail_buf[..tail_len]`.
                let tail_init =
                    unsafe { std::slice::from_raw_parts(tail_buf.as_ptr().cast::<u8>(), tail_len) };
                jumbo[IP_UDP_HEADER_LEN + UDP_POOL_PAYLOAD_CAPACITY
                    ..IP_UDP_HEADER_LEN + UDP_POOL_PAYLOAD_CAPACITY + tail_len]
                    .copy_from_slice(tail_init);
            }
            Ok((len, src_v4))
        })
    }
}

#[cfg(not(unix))]
fn try_recv_udp_reply(
    socket: &UdpSocket,
    pool_buf: &mut [u8],
    payload_start: usize,
    jumbo_scratch: &mut Option<Vec<u8>>,
) -> std::io::Result<(usize, Option<SocketAddrV4>)> {
    use std::cell::RefCell;

    thread_local! {
        static RECV_SCRATCH: RefCell<Vec<u8>> =
            RefCell::new(vec![0u8; UDP_JUMBO_PAYLOAD_CAPACITY]);
    }

    if let Some(jumbo) = jumbo_scratch.as_mut() {
        let (len, src_socket) = socket.try_recv_from(&mut jumbo[IP_UDP_HEADER_LEN..])?;
        let src_v4 = match src_socket {
            SocketAddr::V4(v4) => Some(v4),
            SocketAddr::V6(_) => None,
        };
        if len <= UDP_POOL_PAYLOAD_CAPACITY {
            pool_buf[payload_start..payload_start + len]
                .copy_from_slice(&jumbo[IP_UDP_HEADER_LEN..IP_UDP_HEADER_LEN + len]);
        }
        Ok((len, src_v4))
    } else {
        RECV_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            let (len, src_socket) = socket.try_recv_from(&mut scratch)?;
            let src_v4 = match src_socket {
                SocketAddr::V4(v4) => Some(v4),
                SocketAddr::V6(_) => None,
            };
            if len <= UDP_POOL_PAYLOAD_CAPACITY {
                pool_buf[payload_start..payload_start + len].copy_from_slice(&scratch[..len]);
            } else if src_v4.is_some() {
                let jumbo = jumbo_scratch.get_or_insert_with(|| {
                    vec![0u8; IP_UDP_HEADER_LEN + UDP_JUMBO_PAYLOAD_CAPACITY]
                });
                jumbo[IP_UDP_HEADER_LEN..IP_UDP_HEADER_LEN + len].copy_from_slice(&scratch[..len]);
            }
            Ok((len, src_v4))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpNatKey {
    src_peer_id: PeerId,
    dst_peer_id: PeerId,
    src_socket: SocketAddr,
    dst_socket: SocketAddr,
}

impl UdpNatKey {
    fn new(
        src_peer_id: PeerId,
        dst_peer_id: PeerId,
        src_socket: SocketAddr,
        dst_socket: SocketAddr,
    ) -> Self {
        Self {
            src_peer_id,
            dst_peer_id,
            src_socket,
            dst_socket,
        }
    }
}

#[derive(Debug)]
struct UdpNatEntry {
    src_peer_id: PeerId,
    my_peer_id: PeerId,
    src_socket: SocketAddr,
    socket: Option<UdpSocket>,
    forward_task: Mutex<Option<JoinHandle<()>>>,
    stopped: AtomicBool,

    last_active_time: AtomicCell<Instant>,
    denied: bool,
}

impl UdpNatEntry {
    #[tracing::instrument(err(level = Level::WARN))]
    fn new(
        src_peer_id: PeerId,
        my_peer_id: PeerId,
        src_socket: SocketAddr,
        denied: bool,
    ) -> Result<Self, Error> {
        // TODO: try use src port, so we will be ip restricted nat type
        let socket = (!denied)
            .then(|| bind().addr("0.0.0.0:0".parse().unwrap()).call())
            .transpose()?;

        Ok(Self {
            src_peer_id,
            my_peer_id,
            src_socket,
            socket,
            forward_task: Mutex::new(None),
            stopped: AtomicBool::new(false),

            last_active_time: AtomicCell::new(Instant::now()),
            denied,
        })
    }

    pub fn stop(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    async fn compose_ipv4_packet(
        self: &Arc<Self>,
        packet_sender: &Sender<ZCPacket>,
        buf: &mut [u8],
        src_v4: &SocketAddrV4,
        payload_len: usize,
        payload_mtu: usize,
        ip_id: u16,
        stats: &StatsManager,
    ) -> Result<(), Error> {
        let SocketAddr::V4(nat_src_v4) = self.src_socket else {
            return Err(Error::Unknown);
        };

        assert_eq!(0, payload_mtu % 8);

        // Reserve every fragment before emitting any of this datagram. Waiting
        // preserves the bounded queue without acknowledging a discarded reply.
        let fragments = (payload_len + 8).div_ceil(payload_mtu);
        let reservation = match packet_sender.try_reserve_many(fragments) {
            Ok(permits) => Ok(permits),
            Err(TrySendError::Full(())) => {
                stats
                    .get_counter(MetricName::UdpProxyReplyQueueWaits, LabelSet::default())
                    .inc();
                packet_sender.reserve_many(fragments).await
            }
            Err(TrySendError::Closed(())) => {
                stats
                    .get_counter(MetricName::UdpProxyReplyDrops, LabelSet::default())
                    .inc();
                return Err(Error::Unknown);
            }
        };
        let mut permits = reservation.map_err(|_| {
            stats
                .get_counter(MetricName::UdpProxyReplyDrops, LabelSet::default())
                .inc();
            Error::Unknown
        })?;

        // udp payload is in buf[20 + 8..]
        let mut udp_packet = MutableUdpPacket::new(&mut buf[20..28 + payload_len]).unwrap();
        udp_packet.set_source(src_v4.port());
        udp_packet.set_destination(self.src_socket.port());
        udp_packet.set_length(payload_len as u16 + 8);
        udp_packet.set_checksum(udp::ipv4_checksum(
            &udp_packet.to_immutable(),
            src_v4.ip(),
            nat_src_v4.ip(),
        ));

        compose_ipv4_packet(
            ComposeIpv4PacketArgs {
                buf: &mut buf[..],
                src_v4: src_v4.ip(),
                dst_v4: nat_src_v4.ip(),
                next_protocol: IpNextHeaderProtocols::Udp,
                payload_len: payload_len + 8, // include udp header
                payload_mtu,
                ip_id,
            },
            |buf| {
                let mut p = ZCPacket::new_with_payload(buf);
                p.fill_peer_manager_hdr(self.my_peer_id, self.src_peer_id, PacketType::Data as u8);
                p.mut_peer_manager_header().unwrap().set_no_proxy(true);

                permits
                    .next()
                    .expect("one queue permit per IPv4 fragment")
                    .send(p);
                Ok(())
            },
        )?;

        Ok(())
    }

    async fn send_single_ipv4_udp_packet(
        self: &Arc<Self>,
        packet_sender: &Sender<ZCPacket>,
        pool: &UdpReplyBufferPool,
        mut buf: BytesMut,
        payload_offset: usize,
        src_v4: &SocketAddrV4,
        payload_len: usize,
        ip_id: u16,
        stats: &StatsManager,
    ) -> Result<(), Error> {
        let SocketAddr::V4(nat_src_v4) = self.src_socket else {
            return Err(Error::Unknown);
        };

        let permit = match packet_sender.try_reserve() {
            Ok(permit) => Ok(permit),
            Err(TrySendError::Full(())) => {
                stats
                    .get_counter(MetricName::UdpProxyReplyQueueWaits, LabelSet::default())
                    .inc();
                packet_sender.reserve().await
            }
            Err(TrySendError::Closed(())) => {
                stats
                    .get_counter(MetricName::UdpProxyReplyDrops, LabelSet::default())
                    .inc();
                return Err(Error::Unknown);
            }
        };
        let permit = permit.map_err(|_| {
            stats
                .get_counter(MetricName::UdpProxyReplyDrops, LabelSet::default())
                .inc();
            Error::Unknown
        })?;

        let ip_len = IP_UDP_HEADER_LEN + payload_len;
        let udp_len = UDP_HEADER_LEN + payload_len;
        let ip_slice = &mut buf[payload_offset..payload_offset + ip_len];
        {
            let mut udp_packet = MutableUdpPacket::new(&mut ip_slice[IPV4_HEADER_LEN..]).unwrap();
            udp_packet.set_source(src_v4.port());
            udp_packet.set_destination(nat_src_v4.port());
            udp_packet.set_length(udp_len as u16);
            udp_packet.set_checksum(0);
            udp_packet.set_checksum(udp::ipv4_checksum(
                &udp_packet.to_immutable(),
                src_v4.ip(),
                nat_src_v4.ip(),
            ));
        }
        {
            let mut ipv4_packet = MutableIpv4Packet::new(ip_slice).unwrap();
            ipv4_packet.set_version(4);
            ipv4_packet.set_header_length(5);
            ipv4_packet.set_dscp(0);
            ipv4_packet.set_ecn(0);
            ipv4_packet.set_total_length(ip_len as u16);
            ipv4_packet.set_identification(ip_id);
            ipv4_packet.set_flags(Ipv4Flags::DontFragment);
            ipv4_packet.set_fragment_offset(0);
            ipv4_packet.set_ttl(32);
            ipv4_packet.set_next_level_protocol(IpNextHeaderProtocols::Udp);
            ipv4_packet.set_source(*src_v4.ip());
            ipv4_packet.set_destination(*nat_src_v4.ip());
            ipv4_packet.set_checksum(0);
            ipv4_packet.set_checksum(ipv4::checksum(&ipv4_packet.to_immutable()));
        }

        buf.truncate(payload_offset + ip_len);
        let mut packet = pool.into_zc_packet(buf);
        packet.fill_peer_manager_hdr(self.my_peer_id, self.src_peer_id, PacketType::Data as u8);
        packet.mut_peer_manager_header().unwrap().set_no_proxy(true);

        permit.send(packet);
        Ok(())
    }

    async fn forward_task(
        self: Arc<Self>,
        packet_sender: Sender<ZCPacket>,
        virtual_ipv4: Ipv4Addr,
        real_ipv4: Ipv4Addr,
        mapped_ipv4: Ipv4Addr,
        stats: Arc<StatsManager>,
    ) {
        let payload_offset = ZCPacketType::NIC.get_packet_offsets().payload_offset;
        let payload_start = payload_offset + IP_UDP_HEADER_LEN;
        let pool_buffer_len = payload_start + UDP_POOL_PAYLOAD_CAPACITY + TAIL_RESERVED_SIZE;
        let pool = UdpReplyBufferPool::new(pool_buffer_len, UDP_POOL_CAPACITY);
        let mut spare_buf: Option<BytesMut> = None;
        let mut jumbo_scratch: Option<Vec<u8>> = None;
        let has_mapped_dst = real_ipv4 != mapped_ipv4;
        let socket = self.socket.as_ref().unwrap();
        let mut ip_id: u16 = 1;

        'outer: loop {
            if self.stopped.load(Ordering::Relaxed) {
                break;
            }

            match timeout(Duration::from_secs(120), socket.readable()).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    tracing::error!(?err, "udp nat recv failed");
                    break;
                }
                Err(err) => {
                    tracing::debug!(?err, "udp nat entry idle timeout");
                    break;
                }
            }

            for _ in 0..MAX_UDP_RECV_BATCH {
                if self.stopped.load(Ordering::Relaxed) {
                    break 'outer;
                }

                let recv_buf = spare_buf.get_or_insert_with(|| pool.take_or_allocate());
                let (len, src_v4) =
                    match try_recv_udp_reply(socket, recv_buf, payload_start, &mut jumbo_scratch) {
                        Ok(result) => result,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(err) => {
                            tracing::error!(?err, "udp nat recv failed");
                            break 'outer;
                        }
                    };

                tracing::trace!(?len, ?src_v4, "udp nat packet response received");

                let Some(mut src_v4) = src_v4 else {
                    continue;
                };

                self.mark_active();

                let mut reply_src_ip = *src_v4.ip();

                // Preserve the existing priority for proxy rules that expose a
                // real loopback address as a mapped address. Other loopback
                // replies come from local delivery to 127.0.0.1 for the local
                // virtual IP and may need the mapped rewrite below.
                if has_mapped_dst && reply_src_ip == real_ipv4 {
                    reply_src_ip = mapped_ipv4;
                } else if reply_src_ip.is_loopback() {
                    reply_src_ip = virtual_ipv4;
                }

                if has_mapped_dst && reply_src_ip == real_ipv4 {
                    reply_src_ip = mapped_ipv4;
                }
                src_v4.set_ip(reply_src_ip);

                let send_res = if len + UDP_HEADER_LEN <= UDP_REPLY_PAYLOAD_MTU {
                    let owned_buf = spare_buf.take().expect("receive buffer was populated");
                    self.send_single_ipv4_udp_packet(
                        &packet_sender,
                        &pool,
                        owned_buf,
                        payload_offset,
                        &src_v4,
                        len,
                        ip_id,
                        &stats,
                    )
                    .await
                } else if len <= UDP_POOL_PAYLOAD_CAPACITY {
                    let slice = &mut recv_buf[payload_offset..payload_start + len];
                    self.compose_ipv4_packet(
                        &packet_sender,
                        slice,
                        &src_v4,
                        len,
                        UDP_REPLY_PAYLOAD_MTU,
                        ip_id,
                        &stats,
                    )
                    .await
                } else {
                    let jumbo = jumbo_scratch
                        .as_mut()
                        .expect("jumbo scratch allocated for oversized datagram");
                    self.compose_ipv4_packet(
                        &packet_sender,
                        &mut jumbo[..IP_UDP_HEADER_LEN + len],
                        &src_v4,
                        len,
                        UDP_REPLY_PAYLOAD_MTU,
                        ip_id,
                        &stats,
                    )
                    .await
                };

                if send_res.is_err() {
                    break 'outer;
                }
                ip_id = ip_id.wrapping_add(1);
            }
        }

        self.stop();
    }

    fn mark_active(&self) {
        self.last_active_time.store(Instant::now());
    }

    fn is_active(&self) -> bool {
        self.last_active_time.load().elapsed().as_secs() < 180
    }
}

#[derive(Debug)]
pub struct UdpProxy {
    global_ctx: ArcGlobalCtx,
    peer_manager: Weak<PeerManager>,

    cidr_set: Arc<CidrSet>,

    nat_table: Arc<DashMap<UdpNatKey, Arc<UdpNatEntry>>>,

    sender: Sender<ZCPacket>,
    receiver: Mutex<Option<Receiver<ZCPacket>>>,

    tasks: Mutex<JoinSet<()>>,

    ip_resemmbler: Arc<IpReassembler>,
    runtime_started: AtomicBool,
    runtime_lock: Mutex<()>,
}

impl UdpProxy {
    async fn try_handle_packet(&self, packet: &ZCPacket) -> Option<()> {
        if self.cidr_set.is_empty()
            && !self.global_ctx.enable_exit_node()
            && !self.global_ctx.no_tun()
        {
            return None;
        }

        let _ = self.global_ctx.get_ipv4()?;
        let hdr = packet.peer_manager_header().unwrap();
        let is_exit_node = hdr.is_exit_node();
        if hdr.packet_type != PacketType::Data as u8 || hdr.is_no_proxy() {
            return None;
        };

        let ipv4 = Ipv4Packet::new(packet.payload())?;
        if ipv4.get_version() != 4 || ipv4.get_next_level_protocol() != IpNextHeaderProtocols::Udp {
            return None;
        }

        let mut real_dst_ip = ipv4.get_destination();

        if !(self
            .cidr_set
            .contains_v4(ipv4.get_destination(), &mut real_dst_ip)
            || is_exit_node
            || self.global_ctx.no_tun()
                && Some(ipv4.get_destination())
                    == self.global_ctx.get_ipv4().as_ref().map(Ipv4Inet::address))
        {
            return None;
        }

        if !self.ensure_runtime().await {
            return None;
        }

        let resembled_buf: Option<Vec<u8>>;
        let udp_packet = if IpReassembler::is_packet_fragmented(&ipv4) {
            resembled_buf = self.ip_resemmbler.add_fragment(
                (hdr.from_peer_id.get(), hdr.to_peer_id.get()),
                ipv4.get_source(),
                ipv4.get_destination(),
                &ipv4,
            );
            resembled_buf.as_ref()?;
            udp::UdpPacket::new(resembled_buf.as_ref().unwrap())?
        } else {
            udp::UdpPacket::new(ipv4.payload())?
        };

        let dst_socket = if self.global_ctx.is_ip_local_virtual_ip(&real_dst_ip.into()) {
            SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                udp_packet.get_destination(),
            )
        } else {
            SocketAddr::new(real_dst_ip.into(), udp_packet.get_destination())
        };

        tracing::trace!(
            ?packet,
            ?ipv4,
            ?udp_packet,
            "udp nat packet request received"
        );

        let nat_key = UdpNatKey::new(
            hdr.from_peer_id.get(),
            hdr.to_peer_id.get(),
            SocketAddr::new(ipv4.get_source().into(), udp_packet.get_source()),
            SocketAddr::new(ipv4.get_destination().into(), udp_packet.get_destination()),
        );
        let nat_entry = if let Some(entry) = self.nat_table.get(&nat_key) {
            entry.clone()
        } else {
            let denied = self.global_ctx.should_deny_proxy(
                &SocketAddr::new(real_dst_ip.into(), udp_packet.get_destination()),
                true,
            );
            let candidate = {
                let _g = self.global_ctx.net_ns.guard();
                Arc::new(
                    UdpNatEntry::new(
                        hdr.from_peer_id.get(),
                        hdr.to_peer_id.get(),
                        nat_key.src_socket,
                        denied,
                    )
                    .ok()?,
                )
            };
            match self.nat_table.entry(nat_key) {
                dashmap::mapref::entry::Entry::Occupied(occupied) => occupied.get().clone(),
                dashmap::mapref::entry::Entry::Vacant(vacant) => {
                    tracing::info!(?packet, ?ipv4, ?udp_packet, "udp nat table entry created");
                    vacant.insert(candidate.clone());
                    candidate
                }
            }
        };

        if nat_entry.denied {
            tracing::debug!(
                dst_port = udp_packet.get_destination(),
                "dst socket is in running listeners, ignore it"
            );
            return Some(());
        }

        {
            let mut forward_task = nat_entry.forward_task.lock().await;
            if forward_task.is_none() {
                forward_task.replace(tokio::spawn(UdpNatEntry::forward_task(
                    nat_entry.clone(),
                    self.sender.clone(),
                    self.global_ctx.get_ipv4().map(|x| x.address())?,
                    real_dst_ip,
                    ipv4.get_destination(),
                    self.global_ctx.stats_manager().clone(),
                )));
            }
        }

        nat_entry.mark_active();

        // Bound UDP sockets inherit their creation network namespace; avoid
        // opening /proc/self/ns/net + setns on every packet and across `.await`.
        let send_ret = nat_entry
            .socket
            .as_ref()
            .unwrap()
            .send_to(udp_packet.payload(), dst_socket)
            .await;

        if let Err(send_err) = send_ret {
            tracing::error!(
                ?send_err,
                ?nat_key,
                ?nat_entry,
                ?send_err,
                "udp nat send failed"
            );
        }

        Some(())
    }
}

#[async_trait::async_trait]
impl PeerPacketFilter for UdpProxy {
    fn is_interested_in_direct_nic_batch(&self, batch: &crate::tunnel::batch::PacketBatch) -> bool {
        (!self.cidr_set.is_empty()
            || self.global_ctx.enable_exit_node()
            || self.global_ctx.no_tun())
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

    async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> Option<ZCPacket> {
        self.try_handle_packet(&packet)
            .await
            .is_none()
            .then_some(packet)
    }
}

impl UdpProxy {
    pub fn new(
        global_ctx: ArcGlobalCtx,
        peer_manager: Arc<PeerManager>,
    ) -> Result<Arc<Self>, Error> {
        let cidr_set = CidrSet::new(global_ctx.clone());
        let (sender, receiver) = channel(1024);
        let ret = Self {
            global_ctx,
            peer_manager: Arc::downgrade(&peer_manager),
            cidr_set,
            nat_table: Arc::new(DashMap::new()),
            sender,
            receiver: Mutex::new(Some(receiver)),
            tasks: Mutex::new(JoinSet::new()),
            ip_resemmbler: Arc::new(IpReassembler::new(Duration::from_secs(10))),
            runtime_started: AtomicBool::new(false),
            runtime_lock: Mutex::new(()),
        };
        Ok(Arc::new(ret))
    }

    pub async fn start(self: &Arc<Self>) -> Result<(), Error> {
        let Some(peer_manager) = self.peer_manager.upgrade() else {
            return Err(anyhow::anyhow!("peer manager is gone").into());
        };
        peer_manager
            .add_packet_process_pipeline(Box::new(self.clone()))
            .await;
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
                tracing::error!(?error, "udp proxy runtime start failed");
                false
            }
        }
    }

    async fn start_runtime(&self) -> Result<(), Error> {
        let nat_table = self.nat_table.clone();
        self.tasks.lock().await.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                if nat_table.is_empty() {
                    continue;
                }
                nat_table.retain(|_, v| {
                    if !v.is_active() {
                        tracing::info!(?v, "udp nat table entry removed");
                        v.stop();
                        false
                    } else {
                        true
                    }
                });
            }
        });

        let ip_resembler = self.ip_resemmbler.clone();
        self.tasks.lock().await.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                ip_resembler.remove_expired_packets();
            }
        });

        let mut receiver = self
            .receiver
            .lock()
            .await
            .take()
            .ok_or_else(|| anyhow::anyhow!("udp proxy receiver already taken"))?;
        let peer_manager = self.peer_manager.clone();
        let is_latency_first = self.global_ctx.latency_first();
        self.tasks.lock().await.spawn(async move {
            while let Some(mut msg) = receiver.recv().await {
                let hdr = msg.mut_peer_manager_header().unwrap();
                hdr.set_latency_first(is_latency_first);
                let to_peer_id = hdr.to_peer_id.into();
                tracing::trace!(?msg, ?to_peer_id, "udp nat packet response send");
                let Some(pm) = peer_manager.upgrade() else {
                    tracing::warn!("peer manager is gone, udp proxy send loop exit");
                    return;
                };
                let ret = pm.send_msg_for_proxy(msg, to_peer_id).await;
                if ret.is_err() {
                    tracing::error!("send UDP reply to peer failed: {:?}", ret);
                }
            }
        });
        Ok(())
    }
}

impl Drop for UdpProxy {
    fn drop(&mut self) {
        for v in self.nat_table.iter() {
            v.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reused_udp_flow_replies_to_the_current_peer() {
        use crate::{
            common::{config::TomlConfigLoader, global_ctx::GlobalCtx},
            peers::peer_manager::RouteAlgoType,
        };
        timeout(Duration::from_secs(3), async {
            let config = TomlConfigLoader::new_from_str("[tun]\nmode = \"userspace\"\n").unwrap();
            let context = Arc::new(GlobalCtx::new(config));
            context.set_ipv4(Some("10.201.70.2/24".parse().unwrap()));
            let manager = Arc::new(PeerManager::new(RouteAlgoType::None, context.clone()));
            let proxy = UdpProxy::new(context, manager.clone()).unwrap();
            // Read replies before the routing stage to check their peer ownership.
            proxy.runtime_started.store(true, Ordering::Release);
            let mut replies = proxy.receiver.lock().await.take().unwrap();
            let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let echo_port = echo.local_addr().unwrap().port();
            for peer_id in [7, 8] {
                let mut bytes = [0u8; 29];
                let mut ip = pnet::packet::ipv4::MutableIpv4Packet::new(&mut bytes).unwrap();
                ip.set_version(4);
                ip.set_header_length(5);
                ip.set_total_length(29);
                ip.set_next_level_protocol(IpNextHeaderProtocols::Udp);
                ip.set_source("10.201.70.1".parse().unwrap());
                ip.set_destination("10.201.70.2".parse().unwrap());
                let mut udp = MutableUdpPacket::new(&mut bytes[20..]).unwrap();
                udp.set_source(40000);
                udp.set_destination(echo_port);
                udp.set_length(9);
                udp.set_payload(&[peer_id as u8]);
                let mut request = ZCPacket::new_with_payload(&bytes);
                request.fill_peer_manager_hdr(peer_id, 9, PacketType::Data as u8);
                assert_eq!(proxy.try_handle_packet(&request).await, Some(()));
                let mut payload = [0u8; 1];
                let (_, source) = echo.recv_from(&mut payload).await.unwrap();
                echo.send_to(&payload, source).await.unwrap();
                let reply = replies.recv().await.unwrap();
                assert_eq!(reply.get_dst_peer_id(), Some(peer_id));
                assert_eq!(
                    udp::UdpPacket::new(&reply.payload()[20..])
                        .unwrap()
                        .payload(),
                    payload
                );
            }
            let mut fragments = Vec::new();
            for peer_id in [11, 12] {
                let mut bytes = vec![peer_id as u8; 2028];
                let mut udp = MutableUdpPacket::new(&mut bytes[20..]).unwrap();
                udp.set_source(40000);
                udp.set_destination(echo_port);
                udp.set_length(2008);
                let mut packets = Vec::new();
                compose_ipv4_packet(
                    ComposeIpv4PacketArgs {
                        buf: &mut bytes,
                        src_v4: &"10.201.70.1".parse().unwrap(),
                        dst_v4: &"10.201.70.2".parse().unwrap(),
                        next_protocol: IpNextHeaderProtocols::Udp,
                        payload_len: 2008,
                        payload_mtu: 1024,
                        ip_id: 33,
                    },
                    |bytes| {
                        let mut packet = ZCPacket::new_with_payload(bytes);
                        packet.fill_peer_manager_hdr(peer_id, 9, PacketType::Data as u8);
                        packets.push(packet);
                        Ok(())
                    },
                )
                .unwrap();
                assert_eq!(packets.len(), 2);
                fragments.push(packets);
            }
            for packet in [&fragments[0][0], &fragments[1][1]] {
                assert_eq!(proxy.try_handle_packet(packet).await, None);
            }
            let mut payload = vec![0u8; 2000];
            assert_eq!(
                echo.try_recv_from(&mut payload).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            for (packet, peer_id) in [(&fragments[1][0], 12), (&fragments[0][1], 11)] {
                assert_eq!(proxy.try_handle_packet(packet).await, Some(()));
                let (length, source) = echo.recv_from(&mut payload).await.unwrap();
                assert_eq!(length, 2000);
                assert!(payload.iter().all(|byte| *byte == peer_id as u8));
                echo.send_to(&payload, source).await.unwrap();
                let mut assembled = None;
                let reassembler = IpReassembler::new(Duration::from_secs(1));
                for _ in 0..2 {
                    let reply = replies.recv().await.unwrap();
                    assert_eq!(reply.get_dst_peer_id(), Some(peer_id));
                    let ip = Ipv4Packet::new(reply.payload()).unwrap();
                    assembled = reassembler.add_fragment(
                        (9, peer_id),
                        ip.get_source(),
                        ip.get_destination(),
                        &ip,
                    );
                }
                let bytes = assembled.unwrap();
                assert_eq!(udp::UdpPacket::new(&bytes).unwrap().payload(), payload);
            }
            for entry in proxy.nat_table.iter() {
                if let Some(task) = entry.forward_task.lock().await.take() {
                    task.abort();
                }
            }
        })
        .await
        .expect("UDP peer replacement must deliver both replies");
    }

    #[tokio::test]
    async fn reply_waits_for_all_fragment_capacity_and_counts_closed_queue() {
        let stats = Arc::new(StatsManager::new());
        let (sender, mut receiver) = channel(2);
        sender
            .send(ZCPacket::new_with_payload(b"occupied"))
            .await
            .unwrap();
        let entry =
            Arc::new(UdpNatEntry::new(7, 9, "127.0.0.1:40000".parse().unwrap(), true).unwrap());
        let payload = vec![0x5a; 2000];
        let task_sender = sender.clone();
        let task_stats = stats.clone();
        let task_entry = entry.clone();
        let task = tokio::spawn(async move {
            let mut buf = vec![0; 2028];
            buf[28..].fill(0x5a);
            task_entry
                .compose_ipv4_packet(
                    &task_sender,
                    &mut buf,
                    &"127.0.0.2:45262".parse().unwrap(),
                    2000,
                    1280,
                    17,
                    &task_stats,
                )
                .await
        });
        let waits = stats.get_counter(MetricName::UdpProxyReplyQueueWaits, LabelSet::default());
        timeout(Duration::from_secs(2), async {
            while waits.get() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!task.is_finished());
        assert_eq!(receiver.recv().await.unwrap().payload(), b"occupied");
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        let reassembler = IpReassembler::new(Duration::from_secs(1));
        let mut assembled = None;
        for _ in 0..2 {
            let packet = receiver.recv().await.unwrap();
            assert!(packet.peer_manager_header().unwrap().is_no_proxy());
            let ip = Ipv4Packet::new(packet.payload()).unwrap();
            assert_eq!(ip.get_identification(), 17);
            assembled =
                reassembler.add_fragment((7, 9), ip.get_source(), ip.get_destination(), &ip);
        }
        let assembled = assembled.unwrap();
        let udp = udp::UdpPacket::new(&assembled).unwrap();
        assert_eq!(udp.payload(), payload);
        assert_eq!(
            udp.get_checksum(),
            udp::ipv4_checksum(&udp, &Ipv4Addr::new(127, 0, 0, 2), &Ipv4Addr::LOCALHOST)
        );

        drop(receiver);
        let mut buf = vec![0; 29];
        assert!(
            entry
                .compose_ipv4_packet(
                    &sender,
                    &mut buf,
                    &"127.0.0.2:45262".parse().unwrap(),
                    1,
                    1280,
                    18,
                    &stats
                )
                .await
                .is_err()
        );
        assert_eq!(
            stats
                .get_counter(MetricName::UdpProxyReplyDrops, LabelSet::default())
                .get(),
            1
        );
    }

    #[tokio::test]
    async fn single_task_zero_copy_reply_handles_normal_burst_and_jumbo_fragmentation() {
        use crate::{
            common::{config::TomlConfigLoader, global_ctx::GlobalCtx},
            peers::peer_manager::RouteAlgoType,
        };

        timeout(Duration::from_secs(5), async {
            let config = TomlConfigLoader::new_from_str("[tun]\nmode = \"userspace\"\n").unwrap();
            let context = Arc::new(GlobalCtx::new(config));
            context.set_ipv4(Some("10.201.70.2/24".parse().unwrap()));
            let manager = Arc::new(PeerManager::new(RouteAlgoType::None, context.clone()));
            let proxy = UdpProxy::new(context, manager.clone()).unwrap();
            proxy.runtime_started.store(true, Ordering::Release);
            let mut replies = proxy.receiver.lock().await.take().unwrap();

            let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let echo_port = echo.local_addr().unwrap().port();

            // Prime the NAT entry with an initial request.
            let mut init_bytes = [0u8; 32];
            {
                let mut ip = MutableIpv4Packet::new(&mut init_bytes).unwrap();
                ip.set_version(4);
                ip.set_header_length(5);
                ip.set_total_length(32);
                ip.set_next_level_protocol(IpNextHeaderProtocols::Udp);
                ip.set_source("10.201.70.1".parse().unwrap());
                ip.set_destination("10.201.70.2".parse().unwrap());
            }
            {
                let mut udp = MutableUdpPacket::new(&mut init_bytes[20..]).unwrap();
                udp.set_source(41000);
                udp.set_destination(echo_port);
                udp.set_length(12);
                udp.set_payload(b"init");
            }
            let mut req = ZCPacket::new_with_payload(&init_bytes);
            req.fill_peer_manager_hdr(21, 9, PacketType::Data as u8);
            assert_eq!(proxy.try_handle_packet(&req).await, Some(()));
            let mut recv_buf = [0u8; 16];
            let (n, nat_source) = echo.recv_from(&mut recv_buf).await.unwrap();
            assert_eq!(&recv_buf[..n], b"init");

            // 1) Normal zero-copy burst (> MAX_UDP_RECV_BATCH) including 0-byte and MTU-edge payloads.
            let burst_sizes: Vec<usize> = (0..20)
                .map(|i| match i {
                    0 => 0,
                    1 => 1,
                    19 => UDP_REPLY_PAYLOAD_MTU - UDP_HEADER_LEN, // 1272 bytes exact non-fragmented max
                    _ => 64 + i * 31,
                })
                .collect();
            let burst_payloads: Vec<Vec<u8>> = burst_sizes
                .iter()
                .enumerate()
                .map(|(idx, &len)| {
                    (0..len)
                        .map(|b| ((idx * 37 + b * 13) & 0xff) as u8)
                        .collect()
                })
                .collect();
            for payload in &burst_payloads {
                echo.send_to(payload, nat_source).await.unwrap();
            }
            for expected in &burst_payloads {
                let reply = replies.recv().await.unwrap();
                let hdr = reply.peer_manager_header().unwrap();
                assert_eq!(hdr.from_peer_id.get(), 9);
                assert_eq!(hdr.to_peer_id.get(), 21);
                assert!(hdr.is_no_proxy());
                let ip = Ipv4Packet::new(reply.payload()).unwrap();
                assert_eq!(ip.get_version(), 4);
                assert_eq!(ip.get_flags(), Ipv4Flags::DontFragment);
                assert_eq!(ip.get_source(), Ipv4Addr::new(10, 201, 70, 2));
                assert_eq!(ip.get_destination(), Ipv4Addr::new(10, 201, 70, 1));
                assert_eq!(ip.get_checksum(), ipv4::checksum(&ip));
                let udp_pkt = udp::UdpPacket::new(ip.payload()).unwrap();
                assert_eq!(udp_pkt.get_source(), echo_port);
                assert_eq!(udp_pkt.get_destination(), 41000);
                assert_eq!(udp_pkt.payload(), expected.as_slice());
                assert_eq!(
                    udp_pkt.get_checksum(),
                    udp::ipv4_checksum(&udp_pkt, &ip.get_source(), &ip.get_destination())
                );
            }

            // 2) Jumbo fragmented UDP reply (> 2048 bytes) exercising the 64 KiB scratch path.
            let jumbo_payload: Vec<u8> = (0..4096).map(|i| ((i * 29 + 7) & 0xff) as u8).collect();
            echo.send_to(&jumbo_payload, nat_source).await.unwrap();
            let expected_frags =
                (jumbo_payload.len() + UDP_HEADER_LEN).div_ceil(UDP_REPLY_PAYLOAD_MTU);
            assert_eq!(expected_frags, 4);
            let reassembler = IpReassembler::new(Duration::from_secs(1));
            let mut assembled = None;
            for _ in 0..expected_frags {
                let reply = replies.recv().await.unwrap();
                assert!(reply.peer_manager_header().unwrap().is_no_proxy());
                let ip = Ipv4Packet::new(reply.payload()).unwrap();
                assert_eq!(ip.get_source(), Ipv4Addr::new(10, 201, 70, 2));
                assert_eq!(ip.get_destination(), Ipv4Addr::new(10, 201, 70, 1));
                assert_eq!(ip.get_checksum(), ipv4::checksum(&ip));
                assembled =
                    reassembler.add_fragment((9, 21), ip.get_source(), ip.get_destination(), &ip);
            }
            let assembled = assembled.expect("jumbo UDP reply must reassemble completely");
            let udp_pkt = udp::UdpPacket::new(&assembled).unwrap();
            assert_eq!(udp_pkt.payload(), jumbo_payload.as_slice());
            assert_eq!(
                udp_pkt.get_checksum(),
                udp::ipv4_checksum(
                    &udp_pkt,
                    &Ipv4Addr::new(10, 201, 70, 2),
                    &Ipv4Addr::new(10, 201, 70, 1)
                )
            );

            // 3) Single-packet zero-copy path honors bounded queue wait and drop counters.
            let stats = Arc::new(StatsManager::new());
            let (bounded_tx, mut bounded_rx) = channel(1);
            bounded_tx
                .send(ZCPacket::new_with_payload(b"full"))
                .await
                .unwrap();
            let entry = Arc::new(
                UdpNatEntry::new(21, 9, "10.201.70.1:41000".parse().unwrap(), true).unwrap(),
            );
            let payload_offset = ZCPacketType::NIC.get_packet_offsets().payload_offset;
            let pool = UdpReplyBufferPool::new(
                payload_offset + IP_UDP_HEADER_LEN + UDP_POOL_PAYLOAD_CAPACITY + TAIL_RESERVED_SIZE,
                4,
            );
            let mut zc_buf = pool.take_or_allocate();
            zc_buf[payload_offset + IP_UDP_HEADER_LEN..payload_offset + IP_UDP_HEADER_LEN + 5]
                .copy_from_slice(b"hello");
            let wait_tx = bounded_tx.clone();
            let wait_stats = stats.clone();
            let wait_entry = entry.clone();
            let wait_task = tokio::spawn(async move {
                wait_entry
                    .send_single_ipv4_udp_packet(
                        &wait_tx,
                        &pool,
                        zc_buf,
                        payload_offset,
                        &"10.201.70.2:5353".parse().unwrap(),
                        5,
                        42,
                        &wait_stats,
                    )
                    .await
            });
            let waits = stats.get_counter(MetricName::UdpProxyReplyQueueWaits, LabelSet::default());
            while waits.get() == 0 {
                tokio::task::yield_now().await;
            }
            assert_eq!(bounded_rx.recv().await.unwrap().payload(), b"full");
            wait_task.await.unwrap().unwrap();
            let delivered = bounded_rx.recv().await.unwrap();
            let ip = Ipv4Packet::new(delivered.payload()).unwrap();
            assert_eq!(
                udp::UdpPacket::new(ip.payload()).unwrap().payload(),
                b"hello"
            );

            drop(bounded_rx);
            let pool = UdpReplyBufferPool::new(
                payload_offset + IP_UDP_HEADER_LEN + UDP_POOL_PAYLOAD_CAPACITY + TAIL_RESERVED_SIZE,
                2,
            );
            let drop_buf = pool.take_or_allocate();
            assert!(
                entry
                    .send_single_ipv4_udp_packet(
                        &bounded_tx,
                        &pool,
                        drop_buf,
                        payload_offset,
                        &"10.201.70.2:5353".parse().unwrap(),
                        0,
                        43,
                        &stats,
                    )
                    .await
                    .is_err()
            );
            assert_eq!(
                stats
                    .get_counter(MetricName::UdpProxyReplyDrops, LabelSet::default())
                    .get(),
                1
            );

            for entry in proxy.nat_table.iter() {
                entry.stop();
                if let Some(task) = entry.forward_task.lock().await.take() {
                    task.abort();
                }
            }
        })
        .await
        .expect("single-task zero-copy UDP reply test timed out");
    }
}
