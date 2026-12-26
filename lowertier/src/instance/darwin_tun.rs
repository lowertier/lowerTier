use std::{
    collections::VecDeque,
    io,
    os::fd::AsRawFd,
    pin::Pin,
    ptr,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::BytesMut;
use futures::{Sink, Stream};
use nix::libc;
use tokio::io::unix::AsyncFd;

use crate::tunnel::{
    BatchStreamItem, Tunnel, TunnelError,
    batch::{MAX_PACKET_BATCH_SIZE, PacketBatch},
    common::BatchTunnelWrapper,
    packet_def::{ReusableBufferPool, TAIL_RESERVED_SIZE, ZCPacket, ZCPacketType},
};

const UTUN_HEADER_LEN: usize = 4;
pub(super) const MAX_TUN_BATCH: usize = 64;
const MAX_PENDING_WRITE_PACKETS: usize = MAX_TUN_BATCH * 2;
const UTUN_TARGET_PENDING_BYTES: usize = 512 * 1024;
const UTUN_MIN_MTU_FOR_QUEUE_SIZING: usize = 1500;
const UTUN_MAX_PENDING_PACKETS_CAP: usize = 256;
const SYSPROTO_CONTROL: libc::c_int = 2;
const UTUN_OPT_MAX_PENDING_PACKETS: libc::c_int = 16;

const _: () = assert!(MAX_TUN_BATCH <= MAX_PACKET_BATCH_SIZE);

static UTUN_HEADER_V4: [u8; UTUN_HEADER_LEN] = [0, 0, 0, libc::AF_INET as u8];
static UTUN_HEADER_V6: [u8; UTUN_HEADER_LEN] = [0, 0, 0, libc::AF_INET6 as u8];

#[repr(C)]
#[derive(Clone, Copy)]
struct MsgHdrX {
    msg_name: *mut libc::c_void,
    msg_namelen: libc::socklen_t,
    msg_iov: *mut libc::iovec,
    msg_iovlen: libc::c_int,
    msg_control: *mut libc::c_void,
    msg_controllen: libc::socklen_t,
    msg_flags: libc::c_int,
    msg_datalen: usize,
}

impl Default for MsgHdrX {
    fn default() -> Self {
        Self {
            msg_name: ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: ptr::null_mut(),
            msg_iovlen: 0,
            msg_control: ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
            msg_datalen: 0,
        }
    }
}

unsafe extern "C" {
    fn recvmsg_x(
        socket: libc::c_int,
        messages: *mut MsgHdrX,
        count: libc::c_uint,
        flags: libc::c_int,
    ) -> libc::ssize_t;

    fn sendmsg_x(
        socket: libc::c_int,
        messages: *const MsgHdrX,
        count: libc::c_uint,
        flags: libc::c_int,
    ) -> libc::ssize_t;
}

fn utun_max_pending_packets(mtu: usize) -> libc::c_int {
    let packets = (UTUN_TARGET_PENDING_BYTES / mtu.max(UTUN_MIN_MTU_FOR_QUEUE_SIZING) + 1)
        .clamp(MAX_TUN_BATCH, UTUN_MAX_PENDING_PACKETS_CAP);
    packets as libc::c_int
}

fn set_utun_max_pending_packets(fd: libc::c_int, pending_packets: libc::c_int) -> libc::c_int {
    unsafe {
        libc::setsockopt(
            fd,
            SYSPROTO_CONTROL,
            UTUN_OPT_MAX_PENDING_PACKETS,
            (&pending_packets as *const libc::c_int).cast(),
            std::mem::size_of_val(&pending_packets) as libc::socklen_t,
        )
    }
}

fn utun_header_for_payload(payload: &[u8]) -> Result<&'static [u8; UTUN_HEADER_LEN], TunnelError> {
    match payload.first().map(|byte| byte >> 4) {
        Some(4) => Ok(&UTUN_HEADER_V4),
        Some(6) => Ok(&UTUN_HEADER_V6),
        _ => Err(TunnelError::InvalidPacket(
            "neither an IPv4 nor IPv6 packet".to_owned(),
        )),
    }
}

fn validate_batch_completion(
    requested: usize,
    completed: usize,
    allow_zero: bool,
    op_name: &'static str,
) -> io::Result<usize> {
    if completed > requested {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{op_name} returned more messages than requested"),
        ));
    }
    if completed == 0 && !allow_zero {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            format!("{op_name} wrote zero messages"),
        ));
    }
    Ok(completed)
}

fn recvmsg_x_raw(fd: libc::c_int, messages: &mut [MsgHdrX]) -> io::Result<usize> {
    let received = unsafe {
        recvmsg_x(
            fd,
            messages.as_mut_ptr(),
            messages.len() as libc::c_uint,
            libc::MSG_DONTWAIT,
        )
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    validate_batch_completion(messages.len(), received as usize, true, "recvmsg_x")
}

fn sendmsg_x_raw(fd: libc::c_int, messages: &[MsgHdrX]) -> io::Result<usize> {
    let sent = unsafe {
        sendmsg_x(
            fd,
            messages.as_ptr(),
            messages.len() as libc::c_uint,
            libc::MSG_DONTWAIT,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    validate_batch_completion(messages.len(), sent as usize, false, "sendmsg_x")
}

struct ReceiveSlot {
    utun_header: [u8; UTUN_HEADER_LEN],
    packet: BytesMut,
    payload_offset: usize,
    mtu: usize,
}

impl ReceiveSlot {
    fn new(payload_prefix_len: usize, mtu: usize, pool: &ReusableBufferPool) -> Self {
        let base_payload_offset = ZCPacketType::NIC.get_packet_offsets().payload_offset;
        let payload_offset = base_payload_offset + payload_prefix_len;
        let required_len = payload_offset + mtu;
        // ReusableBufferPool::take_or_allocate returns fully initialized pool slabs.
        // PeerManagerHeader and transport headroom bytes are overwritten before transmission,
        // so only grow undersized buffers and zero an explicit payload prefix if requested.
        let mut packet = pool.take_or_allocate();
        if packet.len() < required_len {
            packet.resize(required_len, 0);
        }
        if payload_prefix_len != 0 {
            packet[base_payload_offset..payload_offset].fill(0);
        }
        Self {
            utun_header: [0; UTUN_HEADER_LEN],
            packet,
            payload_offset,
            mtu,
        }
    }

    fn payload_ptr(&mut self) -> *mut u8 {
        self.packet[self.payload_offset..self.payload_offset + self.mtu].as_mut_ptr()
    }

    fn finish(mut self, received_len: usize, pool: &ReusableBufferPool) -> io::Result<ZCPacket> {
        if received_len <= UTUN_HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "utun message did not contain an IP packet",
            ));
        }
        let payload_len = received_len - UTUN_HEADER_LEN;
        if payload_len > self.mtu {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "utun message exceeded the configured MTU",
            ));
        }
        self.packet.truncate(self.payload_offset + payload_len);
        Ok(ZCPacket::new_from_reusable_buf(
            self.packet,
            ZCPacketType::NIC,
            pool.clone(),
        ))
    }
}

struct DarwinTunDevice {
    io: AsyncFd<tun::platform::Device>,
}

impl DarwinTunDevice {
    fn new(device: tun::platform::Device, mtu: usize) -> io::Result<Arc<Self>> {
        device.set_nonblock()?;
        let fd = device.as_raw_fd();
        let pending_packets = utun_max_pending_packets(mtu);
        if set_utun_max_pending_packets(fd, pending_packets) != 0 {
            if pending_packets > MAX_TUN_BATCH as libc::c_int
                && set_utun_max_pending_packets(fd, MAX_TUN_BATCH as libc::c_int) == 0
            {
                tracing::debug!(
                    requested = pending_packets,
                    fallback = MAX_TUN_BATCH,
                    "Darwin utun rejected larger pending-packet limit; using batch size"
                );
            } else {
                tracing::warn!(
                    error = %io::Error::last_os_error(),
                    requested = pending_packets,
                    "failed to raise Darwin utun pending-packet limit"
                );
            }
        }
        Ok(Arc::new(Self {
            io: AsyncFd::new(device)?,
        }))
    }
}

struct DarwinReceiveState {
    slots: Vec<ReceiveSlot>,
    iovecs: Vec<[libc::iovec; 2]>,
    messages: Vec<MsgHdrX>,
    dirty_slots: usize,
    payload_prefix_len: usize,
    mtu: usize,
    pool: ReusableBufferPool,
}

// SAFETY: The raw pointers stored in `iovecs` and `messages` are refreshed from `slots`
// immediately before each `recvmsg_x` call and are never dereferenced after it returns.
// All other fields (`slots`, `pool`, scalars) are `Send`.
unsafe impl Send for DarwinReceiveState {}

impl DarwinReceiveState {
    fn new(payload_prefix_len: usize, mtu: usize) -> Self {
        let pool = ReusableBufferPool::new(
            ZCPacketType::NIC.get_packet_offsets().payload_offset
                + payload_prefix_len
                + mtu
                + TAIL_RESERVED_SIZE,
            MAX_TUN_BATCH * 2,
        );
        Self::with_pool(payload_prefix_len, mtu, pool)
    }

    fn with_pool(payload_prefix_len: usize, mtu: usize, pool: ReusableBufferPool) -> Self {
        let slots = (0..MAX_TUN_BATCH)
            .map(|_| ReceiveSlot::new(payload_prefix_len, mtu, &pool))
            .collect();
        let iovecs = vec![
            [libc::iovec {
                iov_base: ptr::null_mut(),
                iov_len: 0,
            }; 2];
            MAX_TUN_BATCH
        ];
        let messages = vec![MsgHdrX::default(); MAX_TUN_BATCH];
        Self {
            slots,
            iovecs,
            messages,
            dirty_slots: MAX_TUN_BATCH,
            payload_prefix_len,
            mtu,
            pool,
        }
    }

    fn recv_batch_with<F>(&mut self, mut receive: F) -> io::Result<Option<PacketBatch>>
    where
        F: FnMut(&mut [MsgHdrX]) -> io::Result<usize>,
    {
        let refresh = self.dirty_slots.min(self.slots.len());
        for ((slot, iovec), message) in self.slots[..refresh]
            .iter_mut()
            .zip(&mut self.iovecs[..refresh])
            .zip(&mut self.messages[..refresh])
        {
            *iovec = [
                libc::iovec {
                    iov_base: slot.utun_header.as_mut_ptr().cast(),
                    iov_len: UTUN_HEADER_LEN,
                },
                libc::iovec {
                    iov_base: slot.payload_ptr().cast(),
                    iov_len: slot.mtu,
                },
            ];
            // Reset all fields because XNU validates untouched msghdr_x members.
            *message = MsgHdrX {
                msg_iov: iovec.as_mut_ptr(),
                msg_iovlen: iovec.len() as libc::c_int,
                ..MsgHdrX::default()
            };
        }
        self.dirty_slots = 0;

        let received = receive(&mut self.messages)?;
        let received = validate_batch_completion(self.messages.len(), received, true, "recvmsg_x")?;
        if received == 0 {
            return Ok(None);
        }
        self.dirty_slots = received;

        let mut batch = PacketBatch::with_capacity(received);
        for (slot, message) in self.slots[..received]
            .iter_mut()
            .zip(&self.messages[..received])
        {
            let replacement = ReceiveSlot::new(self.payload_prefix_len, self.mtu, &self.pool);
            let filled = std::mem::replace(slot, replacement);
            let packet = filled.finish(message.msg_datalen, &self.pool)?;
            batch
                .try_push(packet)
                .expect("Darwin TUN receive batch is bounded by MAX_PACKET_BATCH_SIZE");
        }
        Ok(Some(batch))
    }
}

pub(super) struct DarwinTunBatchStream {
    device: Arc<DarwinTunDevice>,
    state: DarwinReceiveState,
}

impl DarwinTunBatchStream {
    fn new(device: Arc<DarwinTunDevice>, payload_prefix_len: usize, mtu: usize) -> Self {
        Self {
            device,
            state: DarwinReceiveState::new(payload_prefix_len, mtu),
        }
    }
}

impl Stream for DarwinTunBatchStream {
    type Item = BatchStreamItem;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.as_mut().get_mut();
        let fd = this.device.io.get_ref().as_raw_fd();
        loop {
            let mut readiness = match this.device.io.poll_read_ready(cx) {
                Poll::Ready(Ok(readiness)) => readiness,
                Poll::Ready(Err(error)) => return Poll::Ready(Some(Err(error.into()))),
                Poll::Pending => return Poll::Pending,
            };
            match readiness.try_io(|_| {
                this.state
                    .recv_batch_with(|messages| recvmsg_x_raw(fd, messages))
            }) {
                Ok(Ok(Some(batch))) => return Poll::Ready(Some(Ok(batch))),
                Ok(Ok(None)) => return Poll::Ready(None),
                Ok(Err(error)) => return Poll::Ready(Some(Err(error.into()))),
                Err(_would_block) => continue,
            }
        }
    }
}

struct DarwinSendQueue {
    has_packet_info: bool,
    pending: VecDeque<(ZCPacket, Option<&'static [u8; UTUN_HEADER_LEN]>)>,
    iovecs: Box<[[libc::iovec; 2]; MAX_TUN_BATCH]>,
    messages: Box<[MsgHdrX; MAX_TUN_BATCH]>,
}

// SAFETY: The raw pointers stored in `iovecs` and `messages` are refreshed from `pending`
// immediately before each `sendmsg_x` call and are never dereferenced after it returns.
// `pending` (`VecDeque<ZCPacket>`) and `has_packet_info` are `Send`.
unsafe impl Send for DarwinSendQueue {}

impl DarwinSendQueue {
    fn new(has_packet_info: bool) -> Self {
        let empty_iovec = libc::iovec {
            iov_base: ptr::null_mut(),
            iov_len: 0,
        };
        Self {
            has_packet_info,
            pending: VecDeque::with_capacity(MAX_PENDING_WRITE_PACKETS),
            iovecs: Box::new([[empty_iovec; 2]; MAX_TUN_BATCH]),
            messages: Box::new([MsgHdrX::default(); MAX_TUN_BATCH]),
        }
    }

    fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    fn needs_drain_before_accept(&self) -> bool {
        self.pending.len() >= MAX_TUN_BATCH
    }

    fn enqueue_batch(&mut self, batch: PacketBatch) -> Result<(), TunnelError> {
        if self.pending.len().saturating_add(batch.len()) > MAX_PENDING_WRITE_PACKETS {
            return Err(TunnelError::BufferFull);
        }
        let mut headers = [None; MAX_PACKET_BATCH_SIZE];
        if self.has_packet_info {
            for (slot, packet) in headers.iter_mut().zip(batch.iter()) {
                *slot = Some(utun_header_for_payload(packet.payload())?);
            }
        }
        for (mut packet, header) in batch.into_iter().zip(headers) {
            if let Some(feedback) = packet.queue_feedback.take() {
                feedback.clear();
            }
            self.pending.push_back((packet, header));
        }
        Ok(())
    }

    fn prepare_messages(&mut self) -> io::Result<usize> {
        let count = self.pending.len().min(MAX_TUN_BATCH);
        for (index, (packet, cached_header)) in self.pending.iter().take(count).enumerate() {
            let payload = packet.payload();
            let (iov_len, msg_datalen) = if let Some(header) = cached_header {
                self.iovecs[index] = [
                    libc::iovec {
                        iov_base: header.as_ptr().cast_mut().cast(),
                        iov_len: UTUN_HEADER_LEN,
                    },
                    libc::iovec {
                        iov_base: payload.as_ptr().cast_mut().cast(),
                        iov_len: payload.len(),
                    },
                ];
                (2_i32, UTUN_HEADER_LEN + payload.len())
            } else {
                self.iovecs[index][0] = libc::iovec {
                    iov_base: payload.as_ptr().cast_mut().cast(),
                    iov_len: payload.len(),
                };
                self.iovecs[index][1] = libc::iovec {
                    iov_base: ptr::null_mut(),
                    iov_len: 0,
                };
                (1_i32, payload.len())
            };
            self.messages[index] = MsgHdrX {
                msg_iov: self.iovecs[index].as_mut_ptr(),
                msg_iovlen: iov_len,
                msg_datalen,
                ..MsgHdrX::default()
            };
        }
        Ok(count)
    }

    fn send_next_chunk_with<F>(&mut self, mut submit: F) -> io::Result<usize>
    where
        F: FnMut(&[MsgHdrX]) -> io::Result<usize>,
    {
        let count = self.prepare_messages()?;
        if count == 0 {
            return Ok(0);
        }
        let sent = submit(&self.messages[..count])?;
        let sent = validate_batch_completion(count, sent, false, "sendmsg_x")?;
        self.pending.drain(..sent);
        Ok(sent)
    }
}

pub(super) struct DarwinTunBatchSink {
    device: Arc<DarwinTunDevice>,
    queue: DarwinSendQueue,
}

impl DarwinTunBatchSink {
    fn new(device: Arc<DarwinTunDevice>, has_packet_info: bool) -> Self {
        Self {
            device,
            queue: DarwinSendQueue::new(has_packet_info),
        }
    }

    fn poll_drain_until<F>(
        &mut self,
        cx: &mut Context<'_>,
        mut should_continue: F,
    ) -> Poll<Result<(), TunnelError>>
    where
        F: FnMut(&DarwinSendQueue) -> bool,
    {
        let fd = self.device.io.get_ref().as_raw_fd();
        while should_continue(&self.queue) {
            let mut readiness = match self.device.io.poll_write_ready(cx) {
                Poll::Ready(Ok(readiness)) => readiness,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                Poll::Pending => return Poll::Pending,
            };
            match readiness.try_io(|_| {
                self.queue
                    .send_next_chunk_with(|messages| sendmsg_x_raw(fd, messages))
            }) {
                Ok(Ok(_)) => continue,
                Ok(Err(error)) => return Poll::Ready(Err(error.into())),
                Err(_would_block) => continue,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl Sink<PacketBatch> for DarwinTunBatchSink {
    type Error = TunnelError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.as_mut()
            .get_mut()
            .poll_drain_until(cx, DarwinSendQueue::needs_drain_before_accept)
    }

    fn start_send(mut self: Pin<&mut Self>, batch: PacketBatch) -> Result<(), Self::Error> {
        self.as_mut().get_mut().queue.enqueue_batch(batch)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.as_mut()
            .get_mut()
            .poll_drain_until(cx, |queue| !queue.is_empty())
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.poll_flush(cx)
    }
}

pub(super) fn wrap_device(
    device: tun::platform::Device,
    has_packet_info: bool,
    payload_prefix_len: usize,
    mtu: usize,
) -> io::Result<Box<dyn Tunnel>> {
    let device = DarwinTunDevice::new(device, mtu)?;
    let stream = DarwinTunBatchStream::new(device.clone(), payload_prefix_len, mtu);
    let sink = DarwinTunBatchSink::new(device, has_packet_info);
    Ok(Box::new(BatchTunnelWrapper::new(stream, sink, None)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_packet(marker: u8, len: usize) -> ZCPacket {
        let mut payload = vec![marker; len.max(20)];
        payload[0] = 0x45;
        ZCPacket::new_with_payload(&payload)
    }

    fn ipv6_packet(marker: u8, len: usize) -> ZCPacket {
        let mut payload = vec![marker; len.max(40)];
        payload[0] = 0x60;
        ZCPacket::new_with_payload(&payload)
    }

    #[test]
    fn utun_pending_packet_limit_scales_and_clamps_by_mtu() {
        assert_eq!(utun_max_pending_packets(0), 256);
        assert_eq!(utun_max_pending_packets(1360), 256);
        assert_eq!(utun_max_pending_packets(1500), 256);
        assert_eq!(utun_max_pending_packets(4096), 129);
        assert_eq!(utun_max_pending_packets(9000), MAX_TUN_BATCH as libc::c_int);
        assert_eq!(
            utun_max_pending_packets(65535),
            MAX_TUN_BATCH as libc::c_int
        );
    }

    #[test]
    fn batch_completion_accounting_validates_bounds() {
        assert_eq!(
            validate_batch_completion(8, 0, true, "recvmsg_x").unwrap(),
            0
        );
        assert_eq!(
            validate_batch_completion(8, 5, true, "recvmsg_x").unwrap(),
            5
        );
        assert_eq!(
            validate_batch_completion(8, 8, false, "sendmsg_x").unwrap(),
            8
        );

        let zero_write = validate_batch_completion(8, 0, false, "sendmsg_x").unwrap_err();
        assert_eq!(zero_write.kind(), io::ErrorKind::WriteZero);

        let over_complete = validate_batch_completion(8, 9, false, "sendmsg_x").unwrap_err();
        assert_eq!(over_complete.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn static_af_header_selection_matches_ipv4_ipv6_and_rejects_invalid() {
        assert_eq!(
            utun_header_for_payload(&[0x45, 0x00]).unwrap(),
            &[0, 0, 0, libc::AF_INET as u8]
        );
        assert_eq!(
            utun_header_for_payload(&[0x60, 0x00]).unwrap(),
            &[0, 0, 0, libc::AF_INET6 as u8]
        );
        assert!(ptr::eq(
            utun_header_for_payload(&[0x45]).unwrap(),
            &UTUN_HEADER_V4
        ));
        assert!(ptr::eq(
            utun_header_for_payload(&[0x60]).unwrap(),
            &UTUN_HEADER_V6
        ));
        assert!(utun_header_for_payload(&[]).is_err());
        assert!(utun_header_for_payload(&[0x50, 0x00]).is_err());
    }

    #[test]
    fn receive_storage_is_recycled_only_after_last_transport_owner() {
        let prefix = ZCPacketType::NIC.get_packet_offsets().payload_offset;
        let pool = ReusableBufferPool::new(prefix + 1340 + TAIL_RESERVED_SIZE, 1);
        let mut slot = ReceiveSlot::new(0, 1340, &pool);
        let allocation = slot.packet.as_ptr();
        // Emulate a kernel receive directly into the initialized payload region.
        unsafe { ptr::write_bytes(slot.payload_ptr(), 0xa5, 1340) };
        let packet = slot.finish(UTUN_HEADER_LEN + 1340, &pool).unwrap();
        assert_eq!(packet.payload(), &[0xa5; 1340]);
        let bytes = packet.into_bytes();
        let alias = bytes.clone();
        drop(bytes);
        assert_eq!(pool.available(), 0);
        drop(alias);
        assert_eq!(pool.available(), 1);

        let mut slot = ReceiveSlot::new(0, 1340, &pool);
        assert_eq!(slot.packet.as_ptr(), allocation);
        assert!(slot.packet.len() >= prefix + 1340);
        unsafe { ptr::write_bytes(slot.payload_ptr(), 0x5a, 64) };
        let packet = slot.finish(UTUN_HEADER_LEN + 64, &pool).unwrap();
        assert_eq!(packet.payload(), &[0x5a; 64]);

        let invalid_slot = ReceiveSlot::new(0, 1340, &pool);
        assert!(invalid_slot.finish(UTUN_HEADER_LEN + 1341, &pool).is_err());
        let short_slot = ReceiveSlot::new(0, 1340, &pool);
        assert!(short_slot.finish(UTUN_HEADER_LEN, &pool).is_err());
    }

    #[test]
    fn zero_drain_receive_only_replaces_consumed_slots() {
        let prefix = ZCPacketType::NIC.get_packet_offsets().payload_offset;
        let mtu = 128;
        let pool = ReusableBufferPool::new(prefix + mtu + TAIL_RESERVED_SIZE, MAX_TUN_BATCH * 2);
        let mut state = DarwinReceiveState::with_pool(0, mtu, pool);

        let untouched_ptrs: Vec<*const u8> = state.slots[2..]
            .iter()
            .map(|slot| slot.packet.as_ptr())
            .collect();

        let batch = state
            .recv_batch_with(|messages| {
                assert_eq!(messages.len(), MAX_TUN_BATCH);
                for (index, payload_byte) in [0x11_u8, 0x22_u8].into_iter().enumerate() {
                    let msg = &mut messages[index];
                    assert_eq!(msg.msg_iovlen, 2);
                    let iovs = unsafe { std::slice::from_raw_parts(msg.msg_iov, 2) };
                    assert_eq!(iovs[0].iov_len, UTUN_HEADER_LEN);
                    assert_eq!(iovs[1].iov_len, mtu);
                    unsafe {
                        ptr::copy_nonoverlapping(
                            UTUN_HEADER_V4.as_ptr(),
                            iovs[0].iov_base.cast(),
                            UTUN_HEADER_LEN,
                        );
                        ptr::write_bytes(iovs[1].iov_base.cast::<u8>(), payload_byte, 24);
                    }
                    msg.msg_datalen = UTUN_HEADER_LEN + 24;
                }
                Ok(2)
            })
            .unwrap()
            .unwrap();

        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].payload(), &[0x11; 24]);
        assert_eq!(batch[1].payload(), &[0x22; 24]);
        assert_eq!(state.slots.len(), MAX_TUN_BATCH);

        // Slots beyond the received count were never shifted or replaced.
        let after_ptrs: Vec<*const u8> = state.slots[2..]
            .iter()
            .map(|slot| slot.packet.as_ptr())
            .collect();
        assert_eq!(untouched_ptrs, after_ptrs);

        // EOF (0 messages) returns Ok(None).
        assert!(state.recv_batch_with(|_| Ok(0)).unwrap().is_none());
    }

    #[test]
    fn partial_sendmsg_x_drains_queue_in_order_with_static_af_headers() {
        let mut queue = DarwinSendQueue::new(true);
        let mut batch = PacketBatch::new();
        batch.try_push(ipv4_packet(1, 20)).unwrap();
        batch.try_push(ipv6_packet(2, 40)).unwrap();
        batch.try_push(ipv4_packet(3, 28)).unwrap();
        batch.try_push(ipv6_packet(4, 48)).unwrap();
        batch.try_push(ipv4_packet(5, 32)).unwrap();
        queue.enqueue_batch(batch).unwrap();
        assert_eq!(queue.pending.len(), 5);

        let mut observed_packets: Vec<([u8; 4], Vec<u8>)> = Vec::new();

        // First call sends 2 of 5.
        let sent = queue
            .send_next_chunk_with(|messages| {
                assert_eq!(messages.len(), 5);
                for message in &messages[..2] {
                    assert_eq!(message.msg_iovlen, 2);
                    let iovs = unsafe { std::slice::from_raw_parts(message.msg_iov, 2) };
                    let header = unsafe {
                        std::slice::from_raw_parts(iovs[0].iov_base.cast::<u8>(), iovs[0].iov_len)
                    };
                    let payload = unsafe {
                        std::slice::from_raw_parts(iovs[1].iov_base.cast::<u8>(), iovs[1].iov_len)
                    };
                    assert_eq!(message.msg_datalen, header.len() + payload.len());
                    observed_packets.push((header.try_into().unwrap(), payload.to_vec()));
                }
                Ok(2)
            })
            .unwrap();
        assert_eq!(sent, 2);
        assert_eq!(queue.pending.len(), 3);

        // Simulated EWOULDBLOCK preserves remaining 3 packets untouched.
        let err = queue
            .send_next_chunk_with(|messages| {
                assert_eq!(messages.len(), 3);
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            })
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(queue.pending.len(), 3);

        // Remaining 3 packets drain cleanly in two partial completions (2 then 1).
        for step in [2_usize, 1_usize] {
            let sent = queue
                .send_next_chunk_with(|messages| {
                    for message in &messages[..step] {
                        let iovs = unsafe { std::slice::from_raw_parts(message.msg_iov, 2) };
                        let header = unsafe {
                            std::slice::from_raw_parts(
                                iovs[0].iov_base.cast::<u8>(),
                                iovs[0].iov_len,
                            )
                        };
                        let payload = unsafe {
                            std::slice::from_raw_parts(
                                iovs[1].iov_base.cast::<u8>(),
                                iovs[1].iov_len,
                            )
                        };
                        observed_packets.push((header.try_into().unwrap(), payload.to_vec()));
                    }
                    Ok(step)
                })
                .unwrap();
            assert_eq!(sent, step);
        }
        assert!(queue.is_empty());
        assert_eq!(observed_packets.len(), 5);
        assert_eq!(observed_packets[0].0, UTUN_HEADER_V4);
        assert_eq!(observed_packets[0].1[1], 1);
        assert_eq!(observed_packets[1].0, UTUN_HEADER_V6);
        assert_eq!(observed_packets[1].1[1], 2);
        assert_eq!(observed_packets[2].0, UTUN_HEADER_V4);
        assert_eq!(observed_packets[2].1[1], 3);
        assert_eq!(observed_packets[3].0, UTUN_HEADER_V6);
        assert_eq!(observed_packets[3].1[1], 4);
        assert_eq!(observed_packets[4].0, UTUN_HEADER_V4);
        assert_eq!(observed_packets[4].1[1], 5);
    }

    #[test]
    fn send_queue_without_packet_info_uses_single_iovec_and_enforces_bounds() {
        let mut queue = DarwinSendQueue::new(false);
        let mut batch = PacketBatch::new();
        batch
            .try_push(ZCPacket::new_with_payload(b"raw-l3-frame"))
            .unwrap();
        queue.enqueue_batch(batch).unwrap();

        let sent = queue
            .send_next_chunk_with(|messages| {
                assert_eq!(messages.len(), 1);
                assert_eq!(messages[0].msg_iovlen, 1);
                let iov = unsafe { &*messages[0].msg_iov };
                let payload =
                    unsafe { std::slice::from_raw_parts(iov.iov_base.cast::<u8>(), iov.iov_len) };
                assert_eq!(payload, b"raw-l3-frame");
                assert_eq!(messages[0].msg_datalen, b"raw-l3-frame".len());
                Ok(1)
            })
            .unwrap();
        assert_eq!(sent, 1);
        assert!(queue.is_empty());

        // Reject invalid IP batch atomically when packet info is enabled.
        let mut pi_queue = DarwinSendQueue::new(true);
        let mut bad_batch = PacketBatch::new();
        bad_batch.try_push(ipv4_packet(1, 20)).unwrap();
        bad_batch
            .try_push(ZCPacket::new_with_payload(&[0x30, 0x00]))
            .unwrap();
        assert!(matches!(
            pi_queue.enqueue_batch(bad_batch),
            Err(TunnelError::InvalidPacket(_))
        ));
        assert!(pi_queue.is_empty());

        // Enforce bounded write queue capacity.
        for _ in 0..2 {
            let mut full = PacketBatch::new();
            for marker in 0..MAX_TUN_BATCH {
                full.try_push(ipv4_packet(marker as u8, 20)).unwrap();
            }
            pi_queue.enqueue_batch(full).unwrap();
        }
        assert!(pi_queue.needs_drain_before_accept());
        let overflow = PacketBatch::singleton(ipv4_packet(99, 20));
        assert!(matches!(
            pi_queue.enqueue_batch(overflow),
            Err(TunnelError::BufferFull)
        ));

        // WriteZero and over-completion errors preserve queued packets untouched.
        let before = pi_queue.pending.len();
        let zero_err = pi_queue.send_next_chunk_with(|_| Ok(0)).unwrap_err();
        assert_eq!(zero_err.kind(), io::ErrorKind::WriteZero);
        assert_eq!(pi_queue.pending.len(), before);

        let over_err = pi_queue
            .send_next_chunk_with(|messages| Ok(messages.len() + 1))
            .unwrap_err();
        assert_eq!(over_err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(pi_queue.pending.len(), before);
    }

    #[test]
    fn batch_stream_and_sink_satisfy_tunnel_trait_bounds() {
        fn assert_stream<T: crate::tunnel::PacketBatchStream + Send + Unpin + 'static>() {}
        fn assert_sink<T: crate::tunnel::PacketBatchSink + Send + Unpin + 'static>() {}
        assert_stream::<DarwinTunBatchStream>();
        assert_sink::<DarwinTunBatchSink>();
    }
}
