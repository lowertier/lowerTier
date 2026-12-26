//! Native batch-oriented RFC 6455 WebSocket binary framer.
//!
//! Uses `ZCPacket` front headroom for zero-copy, zero-allocation TX framing,
//! in-place 8-byte word XOR masking, `poll_write_vectored` batch writes, and
//! reusable 64 KiB slab RX parsing directly into `PacketBatch`.

use std::{
    collections::VecDeque,
    io::{self, IoSlice},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker, ready},
};

use bytes::{Buf, BytesMut};
use futures::{Sink, Stream};
use parking_lot::Mutex;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::io::poll_read_buf;

use crate::{
    proto::common::TunnelInfo,
    tunnel::{
        BatchStreamItem, ReceiveBackpressure, SplitTunnel, TransportBinding, Tunnel, TunnelError,
        TunnelPathState,
        batch::{MAX_PACKET_BATCH_SIZE, PacketBatch},
        common::BatchTunnelWrapper,
        packet_def::{ZCPacket, ZCPacketType},
    },
};

use super::MAX_WS_MESSAGE_BYTES;

const FIN_BIT: u8 = 0x80;
const RSV_MASK: u8 = 0x70;
const OPCODE_MASK: u8 = 0x0f;
const MASK_BIT: u8 = 0x80;
const LEN_MASK: u8 = 0x7f;

const OPCODE_CONTINUATION: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xa;

const MAX_WS_HEADER_LEN: usize = 14;
const MAX_CONTROL_PAYLOAD_LEN: usize = 125;
const MAX_CONTROL_FRAME_LEN: usize = 2 + 4 + MAX_CONTROL_PAYLOAD_LEN;
const MAX_CONTROL_QUEUE: usize = 16;
const MAX_IO_SLICES: usize = 64;
const FLUSH_THRESHOLD: usize = 64 * 1024;
const READ_SLAB_BYTES: usize = 64 * 1024;
const READ_CHUNK_RESERVE: usize = 16 * 1024;
const READ_BATCH_MIN_SPARE: usize = 4 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum WsRole {
    Client,
    Server,
}

/// Apply RFC 6455 XOR masking in place using 8-byte word chunks.
#[inline]
pub(super) fn apply_mask(data: &mut [u8], mask: [u8; 4]) {
    let mask64 = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let mut chunks = data.chunks_exact_mut(8);
    for chunk in &mut chunks {
        let word = u64::from_ne_bytes(chunk.try_into().expect("8-byte chunk"));
        chunk.copy_from_slice(&(word ^ mask64).to_ne_bytes());
    }
    for (idx, byte) in chunks.into_remainder().iter_mut().enumerate() {
        *byte ^= mask[idx & 3];
    }
}

#[inline]
const fn header_len(payload_len: usize, masked: bool) -> usize {
    let base = if payload_len < 126 {
        2
    } else if payload_len <= u16::MAX as usize {
        4
    } else {
        10
    };
    base + if masked { 4 } else { 0 }
}

/// Encode a single FIN=1 RFC 6455 frame header into `out` and return bytes written.
#[inline]
fn encode_header(opcode: u8, payload_len: usize, mask: Option<[u8; 4]>, out: &mut [u8]) -> usize {
    out[0] = FIN_BIT | opcode;
    let mask_bit = if mask.is_some() { MASK_BIT } else { 0 };
    let base_len = if payload_len < 126 {
        out[1] = mask_bit | (payload_len as u8);
        2
    } else if payload_len <= u16::MAX as usize {
        out[1] = mask_bit | 126;
        out[2..4].copy_from_slice(&(payload_len as u16).to_be_bytes());
        4
    } else {
        out[1] = mask_bit | 127;
        out[2..10].copy_from_slice(&(payload_len as u64).to_be_bytes());
        10
    };
    if let Some(mask_key) = mask {
        out[base_len..base_len + 4].copy_from_slice(&mask_key);
        base_len + 4
    } else {
        base_len
    }
}

#[derive(Clone, Copy)]
struct ControlFrame {
    buf: [u8; MAX_CONTROL_FRAME_LEN],
    len: u8,
}

impl ControlFrame {
    fn encode(opcode: u8, payload: &[u8], role: WsRole) -> Self {
        debug_assert!(payload.len() <= MAX_CONTROL_PAYLOAD_LEN);
        let payload_len = payload.len().min(MAX_CONTROL_PAYLOAD_LEN);
        let mask = match role {
            WsRole::Client => {
                let mut key = [0u8; 4];
                rand::thread_rng().fill_bytes(&mut key);
                Some(key)
            }
            WsRole::Server => None,
        };
        let mut buf = [0u8; MAX_CONTROL_FRAME_LEN];
        let hdr_len = encode_header(opcode, payload_len, mask, &mut buf);
        buf[hdr_len..hdr_len + payload_len].copy_from_slice(&payload[..payload_len]);
        if let Some(mask_key) = mask {
            apply_mask(&mut buf[hdr_len..hdr_len + payload_len], mask_key);
        }
        Self {
            buf,
            len: (hdr_len + payload_len) as u8,
        }
    }

    fn pong(payload: &[u8], role: WsRole) -> Self {
        Self::encode(OPCODE_PONG, payload, role)
    }

    fn close_echo(payload: &[u8], role: WsRole) -> Self {
        let echo_len = if payload.len() >= 2 { 2 } else { 0 };
        Self::encode(OPCODE_CLOSE, &payload[..echo_len], role)
    }

    fn close_normal(role: WsRole) -> Self {
        Self::encode(OPCODE_CLOSE, &1000u16.to_be_bytes(), role)
    }
}

struct SharedInner<S> {
    io: S,
    control_queue: VecDeque<ControlFrame>,
    control_written: usize,
    writer_in_frame: bool,
    write_waker: Option<Waker>,
    write_closed: bool,
}

impl<S: AsyncWrite + Unpin> SharedInner<S> {
    fn queue_control(&mut self, frame: ControlFrame) {
        if !self.write_closed && self.control_queue.len() < MAX_CONTROL_QUEUE {
            self.control_queue.push_back(frame);
        }
    }

    fn poll_flush_control(&mut self, cx: &mut Context<'_>, flush_io: bool) -> Poll<io::Result<()>> {
        while let Some(front) = self.control_queue.front() {
            let remaining = &front.buf[self.control_written..usize::from(front.len)];
            let written = ready!(Pin::new(&mut self.io).poll_write(cx, remaining))?;
            if written == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            self.control_written += written;
            if self.control_written >= usize::from(front.len) {
                self.control_queue.pop_front();
                self.control_written = 0;
            }
        }
        if flush_io {
            ready!(Pin::new(&mut self.io).poll_flush(cx))?;
        }
        Poll::Ready(Ok(()))
    }

    /// Best-effort flush of pending control frames from the read task when the
    /// write task is neither mid-frame nor awaiting write readiness.
    fn try_flush_control_from_reader(&mut self, cx: &mut Context<'_>) {
        if self.control_queue.is_empty()
            || self.writer_in_frame
            || self.write_waker.is_some()
            || self.write_closed
        {
            return;
        }
        if let Poll::Ready(Err(_)) = self.poll_flush_control(cx, true) {
            self.write_closed = true;
            self.control_queue.clear();
            self.control_written = 0;
        }
    }
}

struct Shared<S> {
    inner: Mutex<SharedInner<S>>,
}

impl<S> Shared<S> {
    fn new(io: S) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(SharedInner {
                io,
                control_queue: VecDeque::with_capacity(4),
                control_written: 0,
                writer_in_frame: false,
                write_waker: None,
                write_closed: false,
            }),
        })
    }
}

pub(super) struct PendingFrame {
    packet: ZCPacket,
    fallback_header: [u8; MAX_WS_HEADER_LEN],
    fallback_header_len: u8,
    buf_start: usize,
    buf_len: usize,
}

impl PendingFrame {
    /// Encode one `ZCPacket` into a `PendingFrame`, using front headroom in place
    /// whenever available and masking the payload in place for client role.
    pub(super) fn encode(
        mut packet: ZCPacket,
        role: WsRole,
        mask_key: [u8; 4],
    ) -> Result<Self, TunnelError> {
        if let Some(feedback) = packet.queue_feedback.take() {
            feedback.clear();
        }
        let pm_offset = packet
            .packet_type()
            .get_packet_offsets()
            .peer_manager_header_offset;
        let inner = packet.mut_inner_preserving_flow_hash();
        if inner.len() < pm_offset {
            return Err(TunnelError::InvalidPacket(
                "packet shorter than tunnel header offset".to_owned(),
            ));
        }
        let payload_len = inner.len() - pm_offset;
        let mask = (role == WsRole::Client).then_some(mask_key);
        let hdr_len = header_len(payload_len, mask.is_some());

        if let Some(key) = mask {
            apply_mask(&mut inner[pm_offset..], key);
        }

        if pm_offset >= hdr_len {
            let buf_start = pm_offset - hdr_len;
            let written = encode_header(
                OPCODE_BINARY,
                payload_len,
                mask,
                &mut inner[buf_start..pm_offset],
            );
            debug_assert_eq!(written, hdr_len);
            let buf_len = inner.len() - buf_start;
            Ok(Self {
                packet,
                fallback_header: [0u8; MAX_WS_HEADER_LEN],
                fallback_header_len: 0,
                buf_start,
                buf_len,
            })
        } else {
            let mut fallback_header = [0u8; MAX_WS_HEADER_LEN];
            let written = encode_header(OPCODE_BINARY, payload_len, mask, &mut fallback_header);
            debug_assert_eq!(written, hdr_len);
            Ok(Self {
                packet,
                fallback_header,
                fallback_header_len: hdr_len as u8,
                buf_start: pm_offset,
                buf_len: payload_len,
            })
        }
    }

    #[inline]
    fn total_len(&self) -> usize {
        usize::from(self.fallback_header_len) + self.buf_len
    }
}

pub(super) struct FastWsWrite<S> {
    shared: Arc<Shared<S>>,
    role: WsRole,
    queue: VecDeque<PendingFrame>,
    bytes_written: usize,
    pending_bytes: usize,
    close_queued: bool,
}

impl<S> Drop for FastWsWrite<S> {
    fn drop(&mut self) {
        let mut inner = self.shared.inner.lock();
        inner.write_waker = None;
        if self.bytes_written > 0 {
            // Abandoning a partially written frame makes further control writes unsafe.
            inner.write_closed = true;
            inner.writer_in_frame = false;
        }
    }
}

impl<S> FastWsWrite<S> {
    fn new(shared: Arc<Shared<S>>, role: WsRole) -> Self {
        Self {
            shared,
            role,
            queue: VecDeque::with_capacity(MAX_PACKET_BATCH_SIZE),
            bytes_written: 0,
            pending_bytes: 0,
            close_queued: false,
        }
    }

    fn advance_queue(
        queue: &mut VecDeque<PendingFrame>,
        bytes_written: &mut usize,
        pending_bytes: &mut usize,
        mut cnt: usize,
    ) {
        debug_assert!(cnt <= *pending_bytes);
        *pending_bytes -= cnt;
        cnt += *bytes_written;
        while cnt > 0 {
            let frame_len = queue
                .front()
                .expect("advance exceeds queued frames")
                .total_len();
            if cnt >= frame_len {
                queue.pop_front();
                *bytes_written = 0;
                cnt -= frame_len;
            } else {
                *bytes_written = cnt;
                break;
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> FastWsWrite<S> {
    fn poll_write_pending(
        &mut self,
        cx: &mut Context<'_>,
        flush_io: bool,
    ) -> Poll<Result<(), TunnelError>> {
        let Self {
            shared,
            queue,
            bytes_written,
            pending_bytes,
            ..
        } = self;
        let mut inner = shared.inner.lock();

        loop {
            if *bytes_written == 0 && !inner.control_queue.is_empty() {
                inner.writer_in_frame = false;
                match inner.poll_flush_control(cx, false) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(err)) => {
                        inner.write_waker = None;
                        inner.write_closed = true;
                        return Poll::Ready(Err(err.into()));
                    }
                    Poll::Pending => {
                        inner.write_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                }
            }

            if *pending_bytes == 0 {
                inner.writer_in_frame = false;
                break;
            }

            let mut slices = [IoSlice::new(&[]); MAX_IO_SLICES];
            let mut slice_count = 0usize;
            let front_written = *bytes_written;

            for (idx, frame) in queue.iter_mut().enumerate() {
                if slice_count >= MAX_IO_SLICES {
                    break;
                }
                let hdr_len = usize::from(frame.fallback_header_len);
                let body = &frame.packet.mut_inner_preserving_flow_hash()[frame.buf_start..];
                if idx == 0 {
                    if front_written < hdr_len {
                        slices[slice_count] =
                            IoSlice::new(&frame.fallback_header[front_written..hdr_len]);
                        slice_count += 1;
                        if !body.is_empty() && slice_count < MAX_IO_SLICES {
                            slices[slice_count] = IoSlice::new(body);
                            slice_count += 1;
                        }
                    } else {
                        let body_written = front_written - hdr_len;
                        if body_written < body.len() {
                            slices[slice_count] = IoSlice::new(&body[body_written..]);
                            slice_count += 1;
                        }
                    }
                } else {
                    if hdr_len > 0 {
                        slices[slice_count] = IoSlice::new(&frame.fallback_header[..hdr_len]);
                        slice_count += 1;
                    }
                    if !body.is_empty() && slice_count < MAX_IO_SLICES {
                        slices[slice_count] = IoSlice::new(body);
                        slice_count += 1;
                    }
                }
            }

            debug_assert!(slice_count > 0);
            let write_result = if slice_count > 1 && inner.io.is_write_vectored() {
                Pin::new(&mut inner.io).poll_write_vectored(cx, &slices[..slice_count])
            } else {
                Pin::new(&mut inner.io).poll_write(cx, &slices[0])
            };

            match write_result {
                Poll::Ready(Ok(0)) => {
                    inner.write_waker = None;
                    inner.write_closed = true;
                    inner.writer_in_frame = *bytes_written > 0;
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero).into()));
                }
                Poll::Ready(Ok(written)) => {
                    Self::advance_queue(queue, bytes_written, pending_bytes, written);
                    inner.writer_in_frame = *bytes_written > 0;
                }
                Poll::Ready(Err(err)) => {
                    inner.write_waker = None;
                    inner.write_closed = true;
                    inner.writer_in_frame = *bytes_written > 0;
                    return Poll::Ready(Err(err.into()));
                }
                Poll::Pending => {
                    inner.writer_in_frame = *bytes_written > 0;
                    inner.write_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
        }

        if flush_io {
            match Pin::new(&mut inner.io).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    inner.write_waker = None;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(err)) => {
                    inner.write_waker = None;
                    inner.write_closed = true;
                    Poll::Ready(Err(err.into()))
                }
                Poll::Pending => {
                    inner.write_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        } else {
            inner.write_waker = None;
            Poll::Ready(Ok(()))
        }
    }
}

impl<S: AsyncWrite + Unpin + Send + 'static> Sink<PacketBatch> for FastWsWrite<S> {
    type Error = TunnelError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.pending_bytes >= FLUSH_THRESHOLD || self.queue.len() >= MAX_PACKET_BATCH_SIZE {
            self.poll_write_pending(cx, false)
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn start_send(mut self: Pin<&mut Self>, batch: PacketBatch) -> Result<(), Self::Error> {
        if self.close_queued {
            return Err(TunnelError::Shutdown);
        }
        if batch.is_empty() {
            return Ok(());
        }

        let mut masks = [0u8; MAX_PACKET_BATCH_SIZE * 4];
        if self.role == WsRole::Client {
            rand::thread_rng().fill_bytes(&mut masks[..batch.len() * 4]);
        }

        let role = self.role;
        for (idx, packet) in batch.into_iter().enumerate() {
            let key = [
                masks[idx * 4],
                masks[idx * 4 + 1],
                masks[idx * 4 + 2],
                masks[idx * 4 + 3],
            ];
            let frame = PendingFrame::encode(packet, role, key)?;
            self.pending_bytes += frame.total_len();
            self.queue.push_back(frame);
        }
        Ok(())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.poll_write_pending(cx, true)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        ready!(self.poll_write_pending(cx, false))?;
        if !self.close_queued {
            self.close_queued = true;
            let close = ControlFrame::close_normal(self.role);
            let mut inner = self.shared.inner.lock();
            inner.queue_control(close);
        }
        ready!(self.poll_write_pending(cx, true))?;
        let mut inner = self.shared.inner.lock();
        match Pin::new(&mut inner.io).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => {
                inner.write_closed = true;
                inner.write_waker = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                inner.write_closed = true;
                inner.write_waker = None;
                Poll::Ready(Err(err.into()))
            }
            Poll::Pending => {
                inner.write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

enum ParseStep {
    Packet(ZCPacket),
    Continue,
    Close(ControlFrame),
    NeedMore(usize),
}

fn is_valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

pub(super) struct FastWsRead<S> {
    shared: Arc<Shared<S>>,
    role: WsRole,
    max_message_bytes: usize,
    read_buf: BytesMut,
    frag_buf: BytesMut,
    frag_active: bool,
    closed: bool,
    pending_error: Option<TunnelError>,
}

impl<S> FastWsRead<S> {
    fn new(
        shared: Arc<Shared<S>>,
        role: WsRole,
        mut leftover: BytesMut,
        max_message_bytes: usize,
    ) -> Self {
        if leftover.capacity() < READ_SLAB_BYTES {
            leftover.reserve(READ_SLAB_BYTES - leftover.len());
        }
        Self {
            shared,
            role,
            max_message_bytes,
            read_buf: leftover,
            frag_buf: BytesMut::new(),
            frag_active: false,
            closed: false,
            pending_error: None,
        }
    }

    fn parse_one(
        &mut self,
        control_out: &mut Option<ControlFrame>,
    ) -> Result<ParseStep, TunnelError> {
        let buf = &self.read_buf;
        if buf.len() < 2 {
            return Ok(ParseStep::NeedMore(2 - buf.len()));
        }

        let b0 = buf[0];
        let b1 = buf[1];
        let fin = (b0 & FIN_BIT) != 0;
        if (b0 & RSV_MASK) != 0 {
            return Err(TunnelError::InvalidPacket(
                "WebSocket frame has non-zero RSV bits".to_owned(),
            ));
        }

        let opcode = b0 & OPCODE_MASK;
        let is_control = opcode >= OPCODE_CLOSE;
        match opcode {
            OPCODE_CONTINUATION | OPCODE_BINARY | OPCODE_CLOSE | OPCODE_PING | OPCODE_PONG => {}
            OPCODE_TEXT => {
                return Err(TunnelError::InvalidPacket(
                    "unexpected WebSocket text frame".to_owned(),
                ));
            }
            _ => {
                return Err(TunnelError::InvalidPacket(format!(
                    "invalid WebSocket opcode: {opcode:#x}"
                )));
            }
        }

        if is_control {
            if !fin {
                return Err(TunnelError::InvalidPacket(
                    "fragmented WebSocket control frame".to_owned(),
                ));
            }
        } else if self.frag_active {
            if opcode != OPCODE_CONTINUATION {
                return Err(TunnelError::InvalidPacket(
                    "expected continuation WebSocket frame".to_owned(),
                ));
            }
        } else if opcode != OPCODE_BINARY {
            return Err(TunnelError::InvalidPacket(
                "unexpected continuation WebSocket frame".to_owned(),
            ));
        }

        let masked = (b1 & MASK_BIT) != 0;
        match self.role {
            WsRole::Server if !masked => {
                return Err(TunnelError::InvalidPacket(
                    "unmasked client WebSocket frame".to_owned(),
                ));
            }
            WsRole::Client if masked => {
                return Err(TunnelError::InvalidPacket(
                    "masked server WebSocket frame".to_owned(),
                ));
            }
            _ => {}
        }

        let len7 = usize::from(b1 & LEN_MASK);
        if is_control && len7 > MAX_CONTROL_PAYLOAD_LEN {
            return Err(TunnelError::InvalidPacket(
                "WebSocket control frame payload exceeds 125 bytes".to_owned(),
            ));
        }
        if opcode == OPCODE_CLOSE && len7 == 1 {
            return Err(TunnelError::InvalidPacket(
                "invalid WebSocket close frame length".to_owned(),
            ));
        }

        let (payload_len, base_hdr_len) = match len7 {
            0..=125 => (len7, 2usize),
            126 => {
                if buf.len() < 4 {
                    return Ok(ParseStep::NeedMore(4 - buf.len()));
                }
                let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
                if len <= 125 {
                    return Err(TunnelError::InvalidPacket(
                        "non-minimal 16-bit WebSocket payload length".to_owned(),
                    ));
                }
                (len, 4usize)
            }
            127 => {
                if buf.len() < 10 {
                    return Ok(ParseStep::NeedMore(10 - buf.len()));
                }
                let raw_len = u64::from_be_bytes(buf[2..10].try_into().expect("8-byte length"));
                if (raw_len >> 63) != 0 || raw_len <= u64::from(u16::MAX) {
                    return Err(TunnelError::InvalidPacket(
                        "invalid 64-bit WebSocket payload length".to_owned(),
                    ));
                }
                if raw_len > self.max_message_bytes as u64 {
                    return Err(TunnelError::ExceedMaxPacketSize(
                        self.max_message_bytes,
                        usize::try_from(raw_len).unwrap_or(usize::MAX),
                    ));
                }
                (raw_len as usize, 10usize)
            }
            _ => unreachable!("7-bit length is <= 127"),
        };

        // Reject oversized frames before buffering or waiting for the payload.
        if !is_control {
            let total_len = if self.frag_active {
                self.frag_buf.len().saturating_add(payload_len)
            } else {
                payload_len
            };
            if total_len > self.max_message_bytes {
                return Err(TunnelError::ExceedMaxPacketSize(
                    self.max_message_bytes,
                    total_len,
                ));
            }
        }

        let total_hdr_len = base_hdr_len + if masked { 4 } else { 0 };
        let frame_len = total_hdr_len.saturating_add(payload_len);
        if buf.len() < frame_len {
            return Ok(ParseStep::NeedMore(frame_len - buf.len()));
        }

        let mask_key = if masked {
            let key: [u8; 4] = buf[base_hdr_len..total_hdr_len]
                .try_into()
                .expect("4-byte mask key");
            Some(key)
        } else {
            None
        };

        self.read_buf.advance(total_hdr_len);

        if is_control {
            if let Some(key) = mask_key {
                apply_mask(&mut self.read_buf[..payload_len], key);
            }
            let step = match opcode {
                OPCODE_PING => {
                    *control_out =
                        Some(ControlFrame::pong(&self.read_buf[..payload_len], self.role));
                    ParseStep::Continue
                }
                OPCODE_PONG => ParseStep::Continue,
                OPCODE_CLOSE => {
                    let payload = &self.read_buf[..payload_len];
                    if payload.len() >= 2 {
                        let code = u16::from_be_bytes([payload[0], payload[1]]);
                        if !is_valid_close_code(code) || std::str::from_utf8(&payload[2..]).is_err()
                        {
                            self.read_buf.advance(payload_len);
                            return Err(TunnelError::InvalidPacket(
                                "invalid WebSocket close frame payload".to_owned(),
                            ));
                        }
                    }
                    ParseStep::Close(ControlFrame::close_echo(payload, self.role))
                }
                _ => unreachable!("validated control opcode"),
            };
            self.read_buf.advance(payload_len);
            return Ok(step);
        }

        // Data frame (Binary or Continuation).
        if !self.frag_active && fin {
            let mut payload = self.read_buf.split_to(payload_len);
            if let Some(key) = mask_key {
                apply_mask(&mut payload, key);
            }
            return Ok(ParseStep::Packet(ZCPacket::new_from_buf(
                payload,
                ZCPacketType::DummyTunnel,
            )));
        }

        if !self.frag_active {
            let mut first = self.read_buf.split_to(payload_len);
            if let Some(key) = mask_key {
                apply_mask(&mut first, key);
            }
            self.frag_buf = first;
            self.frag_active = true;
            return Ok(ParseStep::Continue);
        }

        if let Some(key) = mask_key {
            apply_mask(&mut self.read_buf[..payload_len], key);
        }
        self.frag_buf
            .extend_from_slice(&self.read_buf[..payload_len]);
        self.read_buf.advance(payload_len);
        if fin {
            self.frag_active = false;
            let payload = std::mem::take(&mut self.frag_buf).freeze();
            return Ok(ParseStep::Packet(ZCPacket::new_from_owned_bytes(
                payload,
                ZCPacketType::DummyTunnel,
            )));
        }
        Ok(ParseStep::Continue)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for FastWsRead<S> {
    type Item = BatchStreamItem;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if let Some(err) = this.pending_error.take() {
            return Poll::Ready(Some(Err(err)));
        }
        if this.closed {
            return Poll::Ready(None);
        }

        // Finish any previously queued control frame flush if the writer is idle.
        {
            let mut inner = this.shared.inner.lock();
            inner.try_flush_control_from_reader(cx);
        }

        let mut batch = PacketBatch::new();
        // Bound non-data control frames (e.g. continuous PONGs) per poll so a
        // peer cannot monopolize a Tokio worker without yielding.
        const MAX_FRAMES_PER_POLL: usize = MAX_PACKET_BATCH_SIZE * 2;
        let mut frames_processed = 0usize;

        loop {
            while batch.len() < MAX_PACKET_BATCH_SIZE && frames_processed < MAX_FRAMES_PER_POLL {
                frames_processed += 1;
                let mut control_out = None;
                match this.parse_one(&mut control_out) {
                    Ok(ParseStep::Packet(packet)) => {
                        batch
                            .try_push(packet)
                            .expect("batch length checked before push");
                    }
                    Ok(ParseStep::Continue) => {
                        if let Some(ctrl) = control_out {
                            let mut inner = this.shared.inner.lock();
                            inner.queue_control(ctrl);
                            inner.try_flush_control_from_reader(cx);
                        }
                    }
                    Ok(ParseStep::Close(close_echo)) => {
                        this.closed = true;
                        {
                            let mut inner = this.shared.inner.lock();
                            inner.queue_control(close_echo);
                            inner.try_flush_control_from_reader(cx);
                        }
                        if !batch.is_empty() {
                            return Poll::Ready(Some(Ok(batch)));
                        }
                        return Poll::Ready(None);
                    }
                    Ok(ParseStep::NeedMore(needed)) => {
                        let spare = this.read_buf.capacity() - this.read_buf.len();
                        if !batch.is_empty() && spare < needed.max(READ_BATCH_MIN_SPARE) {
                            return Poll::Ready(Some(Ok(batch)));
                        }
                        if batch.is_empty() {
                            if this.read_buf.is_empty()
                                && this.read_buf.capacity() > READ_SLAB_BYTES * 2
                            {
                                this.read_buf = BytesMut::with_capacity(READ_SLAB_BYTES);
                            }
                            let min_spare = if this.read_buf.is_empty() {
                                needed.max(READ_SLAB_BYTES)
                            } else {
                                needed.max(READ_CHUNK_RESERVE)
                            };
                            if this.read_buf.capacity() - this.read_buf.len() < min_spare {
                                this.read_buf.reserve(min_spare);
                            }
                        }
                        break;
                    }
                    Err(err) => {
                        this.closed = true;
                        if !batch.is_empty() {
                            this.pending_error = Some(err);
                            return Poll::Ready(Some(Ok(batch)));
                        }
                        return Poll::Ready(Some(Err(err)));
                    }
                }
            }

            if batch.len() >= MAX_PACKET_BATCH_SIZE {
                return Poll::Ready(Some(Ok(batch)));
            }
            if frames_processed >= MAX_FRAMES_PER_POLL {
                if !batch.is_empty() {
                    return Poll::Ready(Some(Ok(batch)));
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }

            let read_result = {
                let mut inner = this.shared.inner.lock();
                poll_read_buf(Pin::new(&mut inner.io), cx, &mut this.read_buf)
            };

            match read_result {
                Poll::Ready(Ok(0)) => {
                    this.closed = true;
                    let truncated = !this.read_buf.is_empty() || this.frag_active;
                    if !batch.is_empty() {
                        if truncated {
                            this.pending_error = Some(TunnelError::InvalidPacket(
                                "truncated WebSocket frame".to_owned(),
                            ));
                        }
                        return Poll::Ready(Some(Ok(batch)));
                    }
                    if truncated {
                        return Poll::Ready(Some(Err(TunnelError::InvalidPacket(
                            "truncated WebSocket frame".to_owned(),
                        ))));
                    }
                    return Poll::Ready(None);
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(err)) => {
                    this.closed = true;
                    if !batch.is_empty() {
                        this.pending_error = Some(err.into());
                        return Poll::Ready(Some(Ok(batch)));
                    }
                    return Poll::Ready(Some(Err(err.into())));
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

struct FastWsTunnel<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    inner: BatchTunnelWrapper<FastWsRead<S>, FastWsWrite<S>>,
    probe_guard: Option<Arc<crate::tunnel::ProbeGuard>>,
}

impl<S> Tunnel for FastWsTunnel<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn split(&self) -> SplitTunnel {
        self.inner.split()
    }

    fn info(&self) -> Option<TunnelInfo> {
        self.inner.info()
    }

    fn path_state(&self) -> Option<Arc<TunnelPathState>> {
        self.inner.path_state()
    }

    fn transport_binding(&self) -> Option<TransportBinding> {
        self.inner.transport_binding()
    }

    fn is_transport_authenticated(&self) -> bool {
        self.inner.is_transport_authenticated()
    }

    fn probe_guard(&self) -> Option<Arc<crate::tunnel::ProbeGuard>> {
        self.probe_guard.clone()
    }

    fn tcp_proxy(&self) -> Option<Arc<crate::tunnel::stream_proxy::ProxyEndpoint>> {
        self.inner.tcp_proxy()
    }

    fn receive_backpressure(&self) -> Option<ReceiveBackpressure> {
        self.inner.receive_backpressure()
    }
}

pub(super) fn wrap_server<S>(
    io: S,
    leftover: BytesMut,
    info: TunnelInfo,
    transport_binding: Option<TransportBinding>,
    probe_guard: Arc<crate::tunnel::ProbeGuard>,
) -> Box<dyn Tunnel>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let shared = Shared::new(io);
    let read = FastWsRead::new(
        shared.clone(),
        WsRole::Server,
        leftover,
        MAX_WS_MESSAGE_BYTES,
    );
    let write = FastWsWrite::new(shared, WsRole::Server);
    Box::new(FastWsTunnel {
        inner: BatchTunnelWrapper::new_with_transport_authentication_and_binding(
            read,
            write,
            Some(info),
            false,
            transport_binding,
        ),
        probe_guard: Some(probe_guard),
    })
}

pub(super) fn wrap_client<S>(
    io: S,
    leftover: BytesMut,
    info: TunnelInfo,
    transport_binding: Option<TransportBinding>,
) -> Box<dyn Tunnel>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let shared = Shared::new(io);
    let read = FastWsRead::new(
        shared.clone(),
        WsRole::Client,
        leftover,
        MAX_WS_MESSAGE_BYTES,
    );
    let write = FastWsWrite::new(shared, WsRole::Client);
    Box::new(FastWsTunnel {
        inner: BatchTunnelWrapper::new_with_transport_authentication_and_binding(
            read,
            write,
            Some(info),
            false,
            transport_binding,
        ),
        probe_guard: None,
    })
}

#[cfg(test)]
pub(super) fn parse_single_frame_for_test(
    buf: BytesMut,
    role: WsRole,
) -> Result<Option<ZCPacket>, TunnelError> {
    let (io, _peer) = tokio::io::duplex(64);
    let shared = Shared::new(io);
    let mut reader = FastWsRead::new(shared, role, buf, MAX_WS_MESSAGE_BYTES);
    let mut ctrl = None;
    match reader.parse_one(&mut ctrl)? {
        ParseStep::Packet(packet) => Ok(Some(packet)),
        ParseStep::Continue | ParseStep::Close(_) | ParseStep::NeedMore(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{SinkExt, StreamExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};
    use tokio_websockets::{ClientBuilder, Limits, Message, ServerBuilder};

    fn naive_mask(data: &mut [u8], mask: [u8; 4]) {
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }

    #[test]
    fn u64_masking_matches_bytewise_across_lengths_and_alignments() {
        let mask = [0x13, 0x37, 0xab, 0xcd];
        for len in [
            0usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 125, 126, 127,
            257, 1400, 65535, 65536, 65537,
        ] {
            for align_offset in 0..8 {
                let mut backing: Vec<u8> = (0..(len + align_offset))
                    .map(|i| (i.wrapping_mul(37) ^ 0x5a) as u8)
                    .collect();
                let mut expected = backing[align_offset..].to_vec();
                naive_mask(&mut expected, mask);

                apply_mask(&mut backing[align_offset..], mask);
                assert_eq!(
                    &backing[align_offset..],
                    expected.as_slice(),
                    "mismatch for len={len} align_offset={align_offset}"
                );

                // Applying mask twice restores original bytes.
                let mut restored = backing[align_offset..].to_vec();
                apply_mask(&mut restored, mask);
                let orig: Vec<u8> = (align_offset..(len + align_offset))
                    .map(|i| (i.wrapping_mul(37) ^ 0x5a) as u8)
                    .collect();
                assert_eq!(restored, orig);
            }
        }
    }

    #[test]
    fn in_place_headroom_and_fallback_framing_across_all_rfc6455_length_classes() {
        let key = [0xde, 0xad, 0xbe, 0xef];
        // Test lengths in all three RFC 6455 length classes (<126, 126..=65535, >=65536).
        // Remember NIC ZCPacket tunnel_payload = 16-byte PeerManagerHeader + payload.
        for payload_len in [0usize, 1, 109, 110, 111, 1000, 65519, 65520, 65536, 70000] {
            for role in [WsRole::Client, WsRole::Server] {
                // 1) NIC packet (18 bytes headroom >= max 14-byte WS header -> always in-place!).
                let raw: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
                let nic = ZCPacket::new_with_payload(&raw);
                let expected_tunnel_payload = nic.tunnel_payload().to_vec();
                let mut pending = PendingFrame::encode(nic, role, key).unwrap();
                assert_eq!(
                    pending.fallback_header_len, 0,
                    "NIC packet must frame in-place without fallback header"
                );
                let wire =
                    pending.packet.mut_inner_preserving_flow_hash()[pending.buf_start..].to_vec();
                let expected_hdr_len =
                    header_len(expected_tunnel_payload.len(), role == WsRole::Client);
                assert_eq!(wire.len(), expected_hdr_len + expected_tunnel_payload.len());

                // Decode with opposite role and confirm exact payload recovery.
                let peer_role = match role {
                    WsRole::Client => WsRole::Server,
                    WsRole::Server => WsRole::Client,
                };
                let decoded =
                    parse_single_frame_for_test(BytesMut::from(wire.as_slice()), peer_role)
                        .unwrap()
                        .unwrap();
                assert_eq!(decoded.tunnel_payload(), expected_tunnel_payload.as_slice());

                // 2) DummyTunnel packet (0 bytes headroom -> uses inline fallback header, still zero-copy).
                let dummy = ZCPacket::new_from_buf(
                    BytesMut::from(expected_tunnel_payload.as_slice()),
                    ZCPacketType::DummyTunnel,
                );
                let mut pending = PendingFrame::encode(dummy, role, key).unwrap();
                assert_eq!(usize::from(pending.fallback_header_len), expected_hdr_len);
                let mut wire = Vec::with_capacity(pending.total_len());
                wire.extend_from_slice(
                    &pending.fallback_header[..usize::from(pending.fallback_header_len)],
                );
                wire.extend_from_slice(
                    &pending.packet.mut_inner_preserving_flow_hash()[pending.buf_start..],
                );
                let decoded =
                    parse_single_frame_for_test(BytesMut::from(wire.as_slice()), peer_role)
                        .unwrap()
                        .unwrap();
                assert_eq!(decoded.tunnel_payload(), expected_tunnel_payload.as_slice());
            }
        }
    }

    #[tokio::test]
    async fn interop_with_tokio_websockets_including_pipelined_fragments_ping_close_and_oversized()
    {
        // 1) FastWs client <-> tokio_websockets server, with pipelined bytes after HTTP 101!
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let server_task = tokio::spawn(async move {
            let (_req, mut ws) = ServerBuilder::new()
                .limits(Limits::default().max_payload_len(Some(MAX_WS_MESSAGE_BYTES)))
                .accept(server_io)
                .await
                .unwrap();

            // Immediately send a message right after 101 so it can pipeline with 101 response,
            // plus a Ping and a message spanning 65536+ bytes.
            ws.send(Message::binary(b"pipelined-hello".to_vec()))
                .await
                .unwrap();
            ws.send(Message::ping(b"ping-42".to_vec())).await.unwrap();

            // Receive Pong from FastWs client and a 70 KiB masked binary packet.
            let mut got_pong = false;
            let mut got_big = false;
            while let Some(item) = ws.next().await {
                let msg = item.unwrap();
                if msg.is_pong() {
                    assert_eq!(&msg.as_payload()[..], b"ping-42");
                    got_pong = true;
                } else if msg.is_binary() {
                    assert_eq!(msg.as_payload().len(), 70_000 + 16);
                    got_big = true;
                }
                if got_pong && got_big {
                    break;
                }
            }
            assert!(got_pong && got_big);

            // Send a fragmented binary message (2 fragments with an interleaved Ping!).
            let io = ws.into_inner();
            let mut io = io;
            // Fragment 1: FIN=0, opcode=2 (Binary), unmasked, len=5, "hello"
            io.write_all(&[0x02, 5, b'h', b'e', b'l', b'l', b'o'])
                .await
                .unwrap();
            // Interleaved Ping: FIN=1, opcode=9, unmasked, len=3, "mid"
            io.write_all(&[0x89, 3, b'm', b'i', b'd']).await.unwrap();
            // Fragment 2: FIN=1, opcode=0 (Continuation), unmasked, len=6, "-world"
            io.write_all(&[0x80, 6, b'-', b'w', b'o', b'r', b'l', b'd'])
                .await
                .unwrap();
            // Clean Close frame (1000)
            io.write_all(&[0x88, 2, 0x03, 0xe8]).await.unwrap();
            io.flush().await.unwrap();

            // Verify client echoed Pong("mid") and Close(1000).
            let mut rest = Vec::new();
            let _ = io.read_to_end(&mut rest).await;
            // First frame: masked Pong (0x8a, 0x80 | 3, 4-byte mask, 3-byte masked "mid") = 9 bytes
            assert!(
                rest.len() >= 9 + 8,
                "expected Pong + Close echo, got {} bytes",
                rest.len()
            );
            assert_eq!(rest[0], 0x8a);
            assert_eq!(rest[1], 0x83);
            let mut pong_payload = rest[6..9].to_vec();
            apply_mask(&mut pong_payload, rest[2..6].try_into().unwrap());
            assert_eq!(pong_payload, b"mid");
            // Second frame: masked Close (0x88, 0x82, 4-byte mask, 2-byte masked 1000)
            assert_eq!(rest[9], 0x88);
            assert_eq!(rest[10], 0x82);
            let mut close_payload = rest[15..17].to_vec();
            apply_mask(&mut close_payload, rest[11..15].try_into().unwrap());
            assert_eq!(close_payload, 1000u16.to_be_bytes());
        });

        let (ws_client, _resp) = ClientBuilder::new()
            .uri("ws://localhost/ws")
            .unwrap()
            .connect_on(client_io)
            .await
            .unwrap();
        let (io, leftover) = ws_client.into_parts();
        let tunnel = wrap_client(io, leftover, TunnelInfo::default(), None);
        let (mut rx, mut tx) = tunnel.split();

        let first = rx.next().await.unwrap().unwrap().pop_singleton().unwrap();
        assert_eq!(first.tunnel_payload(), b"pipelined-hello");

        let big = ZCPacket::new_with_payload(&vec![0x5c; 70_000]);
        tx.send(PacketBatch::singleton(big)).await.unwrap();

        // Next received packet should be the reassembled fragmented message ("hello-world").
        let frag = rx.next().await.unwrap().unwrap().pop_singleton().unwrap();
        assert_eq!(frag.tunnel_payload(), b"hello-world");

        // Next poll should observe clean EOF from the Close frame.
        assert!(rx.next().await.is_none());
        drop(tx);
        drop(rx);
        server_task.await.unwrap();

        // 2) Verify oversized frame rejection BEFORE payload arrives (16-bit and 64-bit lengths).
        let (mut raw_client, raw_server) = tokio::io::duplex(4096);
        let shared = Shared::new(raw_server);
        let mut reader = FastWsRead::new(shared, WsRole::Server, BytesMut::new(), 1024);
        let mut hdr16 = [0u8; 8];
        hdr16[0] = 0x82;
        hdr16[1] = 0x80 | 126;
        hdr16[2..4].copy_from_slice(&1025u16.to_be_bytes());
        raw_client.write_all(&hdr16).await.unwrap();
        raw_client.flush().await.unwrap();
        let err = reader.next().await.unwrap().unwrap_err();
        assert!(
            matches!(err, TunnelError::ExceedMaxPacketSize(1024, 1025)),
            "unexpected error: {err:?}"
        );

        let (mut raw_client, raw_server) = tokio::io::duplex(4096);
        let shared = Shared::new(raw_server);
        let mut reader = FastWsRead::new(shared, WsRole::Server, BytesMut::new(), 1024);
        let mut hdr64 = [0u8; 14];
        hdr64[0] = 0x82;
        hdr64[1] = 0x80 | 127;
        hdr64[2..10].copy_from_slice(&70_000u64.to_be_bytes());
        raw_client.write_all(&hdr64).await.unwrap();
        raw_client.flush().await.unwrap();
        let err = reader.next().await.unwrap().unwrap_err();
        assert!(
            matches!(err, TunnelError::ExceedMaxPacketSize(1024, 70_000)),
            "unexpected error: {err:?}"
        );
    }

    #[tokio::test]
    async fn multi_packet_batch_round_trip_preserves_order_and_uses_vectored_writes() {
        struct CountVectored<S> {
            inner: S,
            vectored_calls: Arc<AtomicUsize>,
        }
        impl<S: AsyncRead + Unpin> AsyncRead for CountVectored<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl<S: AsyncWrite + Unpin> AsyncWrite for CountVectored<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                bufs: &[IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                if bufs.len() > 1 {
                    self.vectored_calls.fetch_add(1, Ordering::Relaxed);
                }
                // Write all slices in sequence to the inner DuplexStream.
                let mut total = 0;
                for slice in bufs {
                    if slice.is_empty() {
                        continue;
                    }
                    match Pin::new(&mut self.inner).poll_write(cx, slice) {
                        Poll::Ready(Ok(n)) => {
                            total += n;
                            if n < slice.len() {
                                break;
                            }
                        }
                        Poll::Ready(Err(e)) if total == 0 => return Poll::Ready(Err(e)),
                        Poll::Pending if total == 0 => return Poll::Pending,
                        _ => break,
                    }
                }
                Poll::Ready(Ok(total))
            }
            fn is_write_vectored(&self) -> bool {
                true
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (c_io, s_io) = tokio::io::duplex(256 * 1024);
        let c_vectored = Arc::new(AtomicUsize::new(0));
        let s_vectored = Arc::new(AtomicUsize::new(0));
        let c_shared = Shared::new(CountVectored {
            inner: c_io,
            vectored_calls: c_vectored.clone(),
        });
        let s_shared = Shared::new(CountVectored {
            inner: s_io,
            vectored_calls: s_vectored.clone(),
        });
        let mut c_tx = FastWsWrite::new(c_shared.clone(), WsRole::Client);
        let mut c_rx = FastWsRead::new(
            c_shared,
            WsRole::Client,
            BytesMut::new(),
            MAX_WS_MESSAGE_BYTES,
        );
        let mut s_tx = FastWsWrite::new(s_shared.clone(), WsRole::Server);
        let mut s_rx = FastWsRead::new(
            s_shared,
            WsRole::Server,
            BytesMut::new(),
            MAX_WS_MESSAGE_BYTES,
        );

        // Send 64 packets of varying sizes in one PacketBatch client -> server, then echo back.
        let mut batch = PacketBatch::new();
        for seq in 0..64u32 {
            let mut payload = vec![(seq as u8).wrapping_mul(7); 32 + (seq as usize) * 23];
            payload[0..4].copy_from_slice(&seq.to_le_bytes());
            batch
                .try_push(ZCPacket::new_with_payload(&payload))
                .unwrap();
        }

        let send = async {
            c_tx.send(batch).await.unwrap();
        };
        let echo = async {
            let mut received = 0u32;
            while received < 64 {
                let in_batch = s_rx.next().await.unwrap().unwrap();
                for pkt in &in_batch {
                    let seq = u32::from_le_bytes(pkt.payload()[0..4].try_into().unwrap());
                    assert_eq!(seq, received);
                    assert_eq!(pkt.payload().len(), 32 + (received as usize) * 23);
                    received += 1;
                }
                s_tx.send(in_batch).await.unwrap();
            }
        };
        let recv_echo = async {
            let mut received = 0u32;
            while received < 64 {
                let in_batch = c_rx.next().await.unwrap().unwrap();
                for pkt in &in_batch {
                    let seq = u32::from_le_bytes(pkt.payload()[0..4].try_into().unwrap());
                    assert_eq!(seq, received);
                    assert_eq!(pkt.payload().len(), 32 + (received as usize) * 23);
                    received += 1;
                }
            }
        };
        tokio::join!(send, echo, recv_echo);

        assert!(c_vectored.load(Ordering::Relaxed) > 0);
        assert!(s_vectored.load(Ordering::Relaxed) > 0);
    }

    #[tokio::test]
    async fn pipelined_leftover_bytes_and_protocol_validation_are_preserved() {
        // Pipelined bytes already in `leftover` must be delivered even when the stream hits EOF.
        let (mut client_io, server_io) = tokio::io::duplex(4096);
        drop(client_io.shutdown().await);
        let mut leftover = BytesMut::new();
        // Two masked client->server binary frames ("one", "two") followed by Close(1000).
        let key1 = [1u8, 2, 3, 4];
        let mut p1 = *b"one";
        apply_mask(&mut p1, key1);
        leftover.extend_from_slice(&[0x82, 0x80 | 3]);
        leftover.extend_from_slice(&key1);
        leftover.extend_from_slice(&p1);

        let key2 = [5u8, 6, 7, 8];
        let mut p2 = *b"two";
        apply_mask(&mut p2, key2);
        leftover.extend_from_slice(&[0x82, 0x80 | 3]);
        leftover.extend_from_slice(&key2);
        leftover.extend_from_slice(&p2);

        let key3 = [9u8, 10, 11, 12];
        let mut close_code = 1000u16.to_be_bytes();
        apply_mask(&mut close_code, key3);
        leftover.extend_from_slice(&[0x88, 0x80 | 2]);
        leftover.extend_from_slice(&key3);
        leftover.extend_from_slice(&close_code);

        let shared = Shared::new(server_io);
        let mut reader = FastWsRead::new(shared, WsRole::Server, leftover, MAX_WS_MESSAGE_BYTES);
        let batch = reader.next().await.unwrap().unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].tunnel_payload(), b"one");
        assert_eq!(batch[1].tunnel_payload(), b"two");
        assert!(reader.next().await.is_none());

        // Protocol validation checks.
        // Non-zero RSV bit
        assert!(
            parse_single_frame_for_test(BytesMut::from(&[0x92, 0][..]), WsRole::Client).is_err()
        );
        // Unmasked client frame received by server
        assert!(
            parse_single_frame_for_test(BytesMut::from(&[0x82, 0][..]), WsRole::Server).is_err()
        );
        // Masked server frame received by client
        assert!(
            parse_single_frame_for_test(
                BytesMut::from(&[0x82, 0x80, 1, 2, 3, 4][..]),
                WsRole::Client
            )
            .is_err()
        );
        // Fragmented Ping control frame
        assert!(
            parse_single_frame_for_test(BytesMut::from(&[0x09, 0][..]), WsRole::Client).is_err()
        );
        // Stray Continuation frame
        assert!(
            parse_single_frame_for_test(BytesMut::from(&[0x80, 0][..]), WsRole::Client).is_err()
        );
        // Invalid opcode (0x3)
        assert!(
            parse_single_frame_for_test(BytesMut::from(&[0x83, 0][..]), WsRole::Client).is_err()
        );
        // Non-minimal 16-bit length (len=10 encoded with 126)
        assert!(
            parse_single_frame_for_test(BytesMut::from(&[0x82, 126, 0, 10][..]), WsRole::Client)
                .is_err()
        );
    }

    #[tokio::test]
    async fn fast_ws_write_close_sends_valid_rfc6455_close_frame() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let c_shared = Shared::new(client_io);
        let mut c_tx = FastWsWrite::new(c_shared, WsRole::Client);
        let s_shared = Shared::new(server_io);
        let mut s_rx = FastWsRead::new(
            s_shared,
            WsRole::Server,
            BytesMut::new(),
            MAX_WS_MESSAGE_BYTES,
        );

        let (close_res, read_res) = tokio::join!(c_tx.close(), s_rx.next());
        close_res.unwrap();
        assert!(
            read_res.is_none(),
            "server must observe clean EOF on client Close"
        );
    }
}
