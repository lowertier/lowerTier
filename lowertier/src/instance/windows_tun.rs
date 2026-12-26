#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use bytes::BytesMut;
use futures::{Sink, Stream, ready};
use tokio::sync::mpsc;

use crate::tunnel::{
    BatchStreamItem, Tunnel, TunnelError,
    batch::{MAX_PACKET_BATCH_SIZE, PacketBatch},
    common::BatchTunnelWrapper,
    packet_def::{ReusableBufferPool, TAIL_RESERVED_SIZE, ZCPacket, ZCPacketType},
};

/// Sliding window granularity for [`RateJuggler`] rate estimation.
pub(crate) const RATE_MEASUREMENT_GRANULARITY: Duration = Duration::from_secs(1);

/// Byte rate threshold (250 Mbps) above which Wintun adaptive spin-waiting engages.
pub(crate) const SPINLOOP_RATE_THRESHOLD: u64 = 250_000_000 / 8;

/// Maximum spinloop duration before parking on the OS wait event.
#[allow(dead_code)]
pub(crate) const SPINLOOP_DURATION: Duration = Duration::from_millis(150);

const WINDOWS_RX_CHANNEL_CAPACITY: usize = MAX_PACKET_BATCH_SIZE * 4;
const WINDOWS_MAX_IP_PACKET_SIZE: usize = u16::MAX as usize;
const RX_BACKPRESSURE_SPIN_ITERS: usize = 64;

/// Lock-free byte-rate tracker modeled after WireGuard / `sing-tun`'s `rateJuggler`.
///
/// Tracks a sliding 1-second byte rate using monotonic [`Instant`] timestamps so high-throughput
/// Wintun sessions can spin briefly under load and park cleanly when idle.
pub(crate) struct RateJuggler {
    epoch: Instant,
    current: AtomicU64,
    next_byte_count: AtomicU64,
    next_start_ns: AtomicU64,
    changing: AtomicBool,
}

impl RateJuggler {
    pub(crate) fn new() -> Self {
        Self::with_epoch(Instant::now())
    }

    pub(crate) fn with_epoch(epoch: Instant) -> Self {
        Self {
            epoch,
            current: AtomicU64::new(0),
            next_byte_count: AtomicU64::new(0),
            next_start_ns: AtomicU64::new(0),
            changing: AtomicBool::new(false),
        }
    }

    fn elapsed_ns(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.epoch).as_nanos()).unwrap_or(u64::MAX)
    }

    pub(crate) fn update(&self, packet_len: u64) {
        self.update_at(packet_len, Instant::now());
    }

    pub(crate) fn update_at(&self, packet_len: u64, now: Instant) {
        let now_ns = self.elapsed_ns(now);
        let total = self
            .next_byte_count
            .fetch_add(packet_len, Ordering::Relaxed)
            .saturating_add(packet_len);
        let granularity_ns = RATE_MEASUREMENT_GRANULARITY.as_nanos() as u64;
        let period_ns = now_ns.saturating_sub(self.next_start_ns.load(Ordering::Acquire));
        if period_ns >= granularity_ns {
            if self
                .changing
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                return;
            }
            let prev_start_ns = self.next_start_ns.load(Ordering::Relaxed);
            let period_ns = now_ns.saturating_sub(prev_start_ns);
            if period_ns >= granularity_ns {
                let bytes_per_sec =
                    u64::try_from((u128::from(total) * 1_000_000_000_u128) / u128::from(period_ns))
                        .unwrap_or(u64::MAX);
                self.next_start_ns.store(now_ns, Ordering::Release);
                self.current.store(bytes_per_sec, Ordering::Release);
                self.next_byte_count.store(0, Ordering::Relaxed);
            }
            self.changing.store(false, Ordering::Release);
        }
    }

    pub(crate) fn should_spin(&self, now: Instant) -> bool {
        let current = self.current.load(Ordering::Acquire);
        if current < SPINLOOP_RATE_THRESHOLD {
            return false;
        }
        let now_ns = self.elapsed_ns(now);
        let last_start_ns = self.next_start_ns.load(Ordering::Acquire);
        let granularity_ns = RATE_MEASUREMENT_GRANULARITY.as_nanos() as u64;
        now_ns.saturating_sub(last_start_ns) <= granularity_ns.saturating_mul(2)
    }

    #[allow(dead_code)]
    pub(crate) fn current_rate_bytes_per_sec(&self) -> u64 {
        self.current.load(Ordering::Acquire)
    }

    #[allow(dead_code)]
    pub(crate) const fn spinloop_duration(&self) -> Duration {
        SPINLOOP_DURATION
    }
}

impl Default for RateJuggler {
    fn default() -> Self {
        Self::new()
    }
}

/// Build a single `ZCPacketType::NIC` packet with reserved header headroom and AEAD tailroom.
pub(crate) fn zc_packet_from_raw_ip(
    raw: &[u8],
    payload_prefix_len: usize,
    mtu: usize,
) -> Result<ZCPacket, TunnelError> {
    if raw.is_empty() {
        return Err(TunnelError::InvalidPacket(
            "Wintun packet payload is empty".to_owned(),
        ));
    }
    if raw.len() > mtu {
        return Err(TunnelError::ExceedMaxPacketSize(mtu, raw.len()));
    }
    let base_payload_offset = ZCPacketType::NIC.get_packet_offsets().payload_offset;
    let payload_offset = base_payload_offset + payload_prefix_len;
    let total_len = payload_offset + raw.len();
    let mut buf = BytesMut::with_capacity(total_len + TAIL_RESERVED_SIZE);
    buf.resize(payload_offset, 0);
    buf.extend_from_slice(raw);
    Ok(ZCPacket::new_from_buf(buf, ZCPacketType::NIC))
}

/// Drain up to [`MAX_PACKET_BATCH_SIZE`] raw IP packet slices into a [`PacketBatch`] backed by
/// [`ReusableBufferPool`] with `ZCPacketType::NIC` headroom.
///
/// Any packets remaining after `MAX_PACKET_BATCH_SIZE` stay unread in `packets` for the next call.
#[allow(dead_code)]
pub(crate) fn batch_drain_into_zc_packets<'a, I>(
    packets: &mut I,
    payload_prefix_len: usize,
    mtu: usize,
    pool: &ReusableBufferPool,
) -> Result<PacketBatch, TunnelError>
where
    I: Iterator<Item = &'a [u8]>,
{
    let base_payload_offset = ZCPacketType::NIC.get_packet_offsets().payload_offset;
    let payload_offset = base_payload_offset + payload_prefix_len;
    let mut batch = PacketBatch::with_capacity(packets.size_hint().0.min(MAX_PACKET_BATCH_SIZE));

    while batch.len() < MAX_PACKET_BATCH_SIZE {
        let Some(raw) = packets.next() else {
            break;
        };
        if raw.is_empty() {
            return Err(TunnelError::InvalidPacket(
                "Wintun packet payload is empty".to_owned(),
            ));
        }
        if raw.len() > mtu {
            return Err(TunnelError::ExceedMaxPacketSize(mtu, raw.len()));
        }

        let required_len = payload_offset + raw.len();
        let mut buf = pool.take_or_allocate();
        if buf.len() < required_len {
            buf.resize(required_len, 0);
        }
        if payload_prefix_len != 0 {
            buf[base_payload_offset..payload_offset].fill(0);
        }
        buf[payload_offset..required_len].copy_from_slice(raw);
        buf.truncate(required_len);
        batch
            .try_push(ZCPacket::new_from_reusable_buf(
                buf,
                ZCPacketType::NIC,
                pool.clone(),
            ))
            .expect("batch length is checked against MAX_PACKET_BATCH_SIZE");
    }

    Ok(batch)
}

fn is_wintun_ring_overflow(error: &io::Error, closed: &AtomicBool) -> bool {
    if error.kind() != io::ErrorKind::OutOfMemory || closed.load(Ordering::Acquire) {
        return false;
    }
    let message = error.to_string().to_ascii_lowercase();
    !(message.contains("eof")
        || message.contains("closed")
        || message.contains("shutdown")
        || message.contains("shutting down"))
}

pub(super) struct WindowsTunBatchStream {
    rx: mpsc::Receiver<Result<ZCPacket, TunnelError>>,
    scratch: Vec<Result<ZCPacket, TunnelError>>,
    pending_error: Option<TunnelError>,
    closed: Arc<AtomicBool>,
}

impl WindowsTunBatchStream {
    fn spawn<R>(
        mut reader: R,
        payload_prefix_len: usize,
        mtu: usize,
        rate: Arc<RateJuggler>,
        closed: Arc<AtomicBool>,
    ) -> io::Result<Self>
    where
        R: io::Read + Send + 'static,
    {
        let (tx, rx) = mpsc::channel(WINDOWS_RX_CHANNEL_CAPACITY);
        let thread_closed = closed.clone();
        let base_payload_offset = ZCPacketType::NIC.get_packet_offsets().payload_offset;
        let payload_offset = base_payload_offset + payload_prefix_len;
        let read_buf_len = mtu.max(1500).min(WINDOWS_MAX_IP_PACKET_SIZE);
        let pool = ReusableBufferPool::new(
            payload_offset + read_buf_len + TAIL_RESERVED_SIZE,
            MAX_PACKET_BATCH_SIZE * 2,
        );
        std::thread::Builder::new()
            .name("wintun-rx".to_owned())
            .spawn(move || {
                loop {
                    if thread_closed.load(Ordering::Acquire) {
                        break;
                    }
                    let mut buf = pool.take_or_allocate();
                    let required_len = payload_offset + read_buf_len;
                    if buf.len() < required_len {
                        buf.resize(required_len, 0);
                    }
                    if payload_prefix_len != 0 {
                        buf[base_payload_offset..payload_offset].fill(0);
                    }
                    match reader.read(&mut buf[payload_offset..required_len]) {
                        Ok(0) => break,
                        Ok(n) => {
                            let now = Instant::now();
                            rate.update_at(n as u64, now);
                            buf.truncate(payload_offset + n);
                            let packet = ZCPacket::new_from_reusable_buf(
                                buf,
                                ZCPacketType::NIC,
                                pool.clone(),
                            );
                            match tx.try_send(Ok(packet)) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                                Err(mpsc::error::TrySendError::Full(item)) => {
                                    let mut pending = Some(item);
                                    if rate.should_spin(now) {
                                        for _ in 0..RX_BACKPRESSURE_SPIN_ITERS {
                                            if thread_closed.load(Ordering::Acquire) {
                                                return;
                                            }
                                            std::hint::spin_loop();
                                            let Some(next) = pending.take() else {
                                                break;
                                            };
                                            match tx.try_send(next) {
                                                Ok(()) => break,
                                                Err(mpsc::error::TrySendError::Full(returned)) => {
                                                    pending = Some(returned);
                                                }
                                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                                    return;
                                                }
                                            }
                                        }
                                    }
                                    if let Some(item) = pending {
                                        if tx.blocking_send(item).is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error) => {
                            if !thread_closed.load(Ordering::Acquire) {
                                let _ = tx.blocking_send(Err(TunnelError::IOError(error)));
                            }
                            break;
                        }
                    }
                }
            })?;

        Ok(Self {
            rx,
            scratch: Vec::with_capacity(MAX_PACKET_BATCH_SIZE),
            pending_error: None,
            closed,
        })
    }
}

impl Drop for WindowsTunBatchStream {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
    }
}

impl Stream for WindowsTunBatchStream {
    type Item = BatchStreamItem;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.as_mut().get_mut();
        if let Some(error) = this.pending_error.take() {
            return Poll::Ready(Some(Err(error)));
        }

        this.scratch.clear();
        let received = ready!(
            this.rx
                .poll_recv_many(cx, &mut this.scratch, MAX_PACKET_BATCH_SIZE)
        );
        if received == 0 {
            return Poll::Ready(None);
        }

        let mut batch = PacketBatch::with_capacity(received);
        for item in this.scratch.drain(..) {
            match item {
                Ok(packet) => batch
                    .try_push(packet)
                    .expect("Windows TUN receive batch is bounded by MAX_PACKET_BATCH_SIZE"),
                Err(error) => {
                    if batch.is_empty() {
                        return Poll::Ready(Some(Err(error)));
                    }
                    this.pending_error = Some(error);
                    break;
                }
            }
        }
        Poll::Ready(Some(Ok(batch)))
    }
}

pub(super) struct WindowsTunBatchSink<W> {
    writer: W,
    rate: Arc<RateJuggler>,
    closed: Arc<AtomicBool>,
}

impl<W> WindowsTunBatchSink<W> {
    fn new(writer: W, rate: Arc<RateJuggler>, closed: Arc<AtomicBool>) -> Self {
        Self {
            writer,
            rate,
            closed,
        }
    }
}

impl<W> Sink<PacketBatch> for WindowsTunBatchSink<W>
where
    W: io::Write + Send + Unpin + 'static,
{
    type Error = TunnelError;

    fn poll_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(mut self: Pin<&mut Self>, batch: PacketBatch) -> Result<(), Self::Error> {
        let this = self.as_mut().get_mut();
        let mut written_bytes = 0_u64;
        for mut packet in batch {
            if let Some(feedback) = packet.queue_feedback.take() {
                feedback.clear();
            }
            let payload = packet.payload();
            if payload.is_empty() {
                continue;
            }
            if payload.len() > WINDOWS_MAX_IP_PACKET_SIZE {
                return Err(TunnelError::ExceedMaxPacketSize(
                    WINDOWS_MAX_IP_PACKET_SIZE,
                    payload.len(),
                ));
            }
            match this.writer.write(payload) {
                Ok(written) => {
                    written_bytes = written_bytes.saturating_add(written as u64);
                }
                Err(error) if is_wintun_ring_overflow(&error, &this.closed) => {
                    tracing::trace!(
                        ?error,
                        len = payload.len(),
                        "dropping packet because Wintun send ring is full"
                    );
                }
                Err(error) => return Err(TunnelError::IOError(error)),
            }
        }
        if written_bytes != 0 {
            this.rate.update(written_bytes);
        }
        Ok(())
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.as_mut()
            .get_mut()
            .writer
            .flush()
            .map_err(TunnelError::IOError)?;
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.poll_flush(cx)
    }
}

fn wrap_split_device<R, W>(
    reader: R,
    writer: W,
    payload_prefix_len: usize,
    mtu: usize,
) -> io::Result<Box<dyn Tunnel>>
where
    R: io::Read + Send + 'static,
    W: io::Write + Send + Unpin + 'static,
{
    let rate = Arc::new(RateJuggler::new());
    let closed = Arc::new(AtomicBool::new(false));
    let stream = WindowsTunBatchStream::spawn(
        reader,
        payload_prefix_len,
        mtu,
        rate.clone(),
        closed.clone(),
    )?;
    let sink = WindowsTunBatchSink::new(writer, rate, closed);
    Ok(Box::new(BatchTunnelWrapper::new(stream, sink, None)))
}

#[cfg(target_os = "windows")]
pub(super) fn wrap_device(
    device: tun::platform::Device,
    payload_prefix_len: usize,
    mtu: usize,
) -> io::Result<Box<dyn Tunnel>> {
    let (reader, writer) = device.split();
    wrap_split_device(reader, writer, payload_prefix_len, mtu)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{SinkExt as _, StreamExt as _};
    use std::{collections::VecDeque, sync::Mutex};

    #[test]
    fn rate_juggler_spin_threshold_and_expiry_transitions() {
        let t0 = Instant::now();
        let juggler = RateJuggler::with_epoch(t0);

        assert_eq!(juggler.spinloop_duration(), Duration::from_millis(150));
        assert!(!juggler.should_spin(t0));
        assert_eq!(juggler.current_rate_bytes_per_sec(), 0);

        // Below threshold after a full 1-second window: spin stays disabled.
        juggler.update_at(10_000_000, t0 + Duration::from_millis(500));
        assert!(!juggler.should_spin(t0 + Duration::from_millis(500)));
        juggler.update_at(10_000_000, t0 + Duration::from_secs(1));
        assert_eq!(juggler.current_rate_bytes_per_sec(), 20_000_000);
        assert!(!juggler.should_spin(t0 + Duration::from_secs(1)));

        // Exceed 250 Mbps (31_250_000 bytes/s) over the next 1-second window: spin engages.
        juggler.update_at(SPINLOOP_RATE_THRESHOLD, t0 + Duration::from_secs(2));
        assert!(juggler.current_rate_bytes_per_sec() >= SPINLOOP_RATE_THRESHOLD);
        assert!(juggler.should_spin(t0 + Duration::from_secs(2)));
        assert!(juggler.should_spin(t0 + Duration::from_secs(3)));
        assert!(juggler.should_spin(t0 + Duration::from_secs(4)));

        // Idle past 2 * granularity (2s after last window rollover at t=2s): spin expires.
        assert!(!juggler.should_spin(t0 + Duration::from_secs(4) + Duration::from_millis(1)));

        // Spreading 2x threshold across a 3s period (t=2s -> t=5s) yields 2/3 threshold: still off.
        juggler.update_at(SPINLOOP_RATE_THRESHOLD * 2, t0 + Duration::from_secs(5));
        assert!(juggler.current_rate_bytes_per_sec() < SPINLOOP_RATE_THRESHOLD);
        assert!(!juggler.should_spin(t0 + Duration::from_secs(5)));

        // Sustained traffic over a fresh 1s window (t=5s -> t=6s) re-engages spinning.
        juggler.update_at(SPINLOOP_RATE_THRESHOLD * 2, t0 + Duration::from_secs(6));
        assert_eq!(
            juggler.current_rate_bytes_per_sec(),
            SPINLOOP_RATE_THRESHOLD * 2
        );
        assert!(juggler.should_spin(t0 + Duration::from_secs(6)));

        // Low-rate traffic in the following 1s window turns spinning back off immediately.
        juggler.update_at(1_000, t0 + Duration::from_secs(7));
        assert_eq!(juggler.current_rate_bytes_per_sec(), 1_000);
        assert!(!juggler.should_spin(t0 + Duration::from_secs(7)));
    }

    #[test]
    fn batch_drain_into_zc_packets_preserves_headroom_bounds_and_recycling() {
        let base_offset = ZCPacketType::NIC.get_packet_offsets().payload_offset;
        let mtu = 128;
        let pool = ReusableBufferPool::new(base_offset + mtu + TAIL_RESERVED_SIZE, 8);

        let frames: Vec<Vec<u8>> = (0..(MAX_PACKET_BATCH_SIZE + 5))
            .map(|index| {
                let mut pkt = vec![index as u8; 24];
                pkt[0] = 0x45;
                pkt
            })
            .collect();
        let mut iter = frames.iter().map(Vec::as_slice);

        // First drain caps at MAX_PACKET_BATCH_SIZE and leaves the remaining 5 in the iterator.
        let first_batch = batch_drain_into_zc_packets(&mut iter, 0, mtu, &pool).unwrap();
        assert_eq!(first_batch.len(), MAX_PACKET_BATCH_SIZE);
        assert_eq!(first_batch[0].payload_offset(), base_offset);
        assert_eq!(first_batch[0].payload(), frames[0].as_slice());
        assert_eq!(
            first_batch[MAX_PACKET_BATCH_SIZE - 1].payload(),
            frames[MAX_PACKET_BATCH_SIZE - 1].as_slice()
        );

        let second_batch = batch_drain_into_zc_packets(&mut iter, 0, mtu, &pool).unwrap();
        assert_eq!(second_batch.len(), 5);
        assert_eq!(
            second_batch[0].payload(),
            frames[MAX_PACKET_BATCH_SIZE].as_slice()
        );
        assert_eq!(
            second_batch[4].payload(),
            frames[MAX_PACKET_BATCH_SIZE + 4].as_slice()
        );

        // Next drain on exhausted iterator returns an empty batch.
        let empty = batch_drain_into_zc_packets(&mut iter, 0, mtu, &pool).unwrap();
        assert!(empty.is_empty());

        // Dropping batches recycles buffers back to the pool.
        drop(first_batch);
        drop(second_batch);
        assert!(pool.available() > 0);

        // Reject empty and oversized packets cleanly.
        let empty_pkt: [&[u8]; 1] = [&[]];
        assert!(matches!(
            batch_drain_into_zc_packets(&mut empty_pkt.into_iter(), 0, mtu, &pool),
            Err(TunnelError::InvalidPacket(_))
        ));

        let oversized = vec![0x45_u8; mtu + 1];
        let over_pkts = [oversized.as_slice()];
        assert!(matches!(
            batch_drain_into_zc_packets(&mut over_pkts.into_iter(), 0, mtu, &pool),
            Err(TunnelError::ExceedMaxPacketSize(max, actual)) if max == mtu && actual == mtu + 1
        ));
    }

    #[test]
    fn batch_drain_zeroes_optional_payload_prefix_and_raw_helper_reserves_tailroom() {
        let base_offset = ZCPacketType::NIC.get_packet_offsets().payload_offset;
        let prefix_len = 4;
        let mtu = 64;
        let pool = ReusableBufferPool::new(base_offset + prefix_len + mtu + TAIL_RESERVED_SIZE, 1);

        let raw = [0x45_u8, 1, 2, 3, 4, 5];
        let mut iter = [raw.as_slice()].into_iter();
        let batch = batch_drain_into_zc_packets(&mut iter, prefix_len, mtu, &pool).unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(&batch[0].payload()[..prefix_len], &[0, 0, 0, 0]);
        assert_eq!(&batch[0].payload()[prefix_len..], &raw);

        let allocated = zc_packet_from_raw_ip(&raw, 0, mtu).unwrap();
        assert_eq!(allocated.payload_offset(), base_offset);
        assert_eq!(allocated.payload(), &raw);
        assert!(
            allocated.retained_buffer_capacity() >= base_offset + raw.len() + TAIL_RESERVED_SIZE
        );
        assert!(matches!(
            zc_packet_from_raw_ip(&[], 0, mtu),
            Err(TunnelError::InvalidPacket(_))
        ));
        assert!(matches!(
            zc_packet_from_raw_ip(&vec![0x45; mtu + 1], 0, mtu),
            Err(TunnelError::ExceedMaxPacketSize(64, 65))
        ));
    }

    struct MockWintunReader {
        packets: VecDeque<io::Result<Vec<u8>>>,
    }

    impl io::Read for MockWintunReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.packets.pop_front() {
                Some(Ok(packet)) => {
                    buf[..packet.len()].copy_from_slice(&packet);
                    Ok(packet.len())
                }
                Some(Err(error)) => Err(error),
                None => Ok(0),
            }
        }
    }

    struct MockWintunWriter {
        written: Arc<Mutex<Vec<Vec<u8>>>>,
        fail_next: VecDeque<io::Error>,
    }

    impl io::Write for MockWintunWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if let Some(error) = self.fail_next.pop_front() {
                return Err(error);
            }
            self.written.lock().unwrap().push(buf.to_vec());
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn split_wintun_wrapper_batches_rx_and_handles_tx_overflow_without_bilock() {
        let rx_packets = (1..=6_u8)
            .map(|marker| {
                let mut pkt = vec![marker; 24];
                pkt[0] = 0x45;
                Ok(pkt)
            })
            .collect();
        let written = Arc::new(Mutex::new(Vec::new()));
        let reader = MockWintunReader {
            packets: rx_packets,
        };
        let writer = MockWintunWriter {
            written: written.clone(),
            fail_next: VecDeque::from([io::Error::new(
                io::ErrorKind::OutOfMemory,
                "ring buffer overflow",
            )]),
        };

        let tunnel = wrap_split_device(reader, writer, 0, 1500).unwrap();
        let (mut stream, mut sink) = tunnel.split();

        // Collect all RX packets from batched stream until EOF.
        let mut received = Vec::new();
        while let Some(batch) = stream.next().await {
            for packet in batch.unwrap() {
                received.push(packet.payload().to_vec());
            }
        }
        assert_eq!(received.len(), 6);
        for (idx, pkt) in received.iter().enumerate() {
            assert_eq!(pkt[0], 0x45);
            assert_eq!(pkt[1], (idx + 1) as u8);
        }

        // First TX packet hits transient OutOfMemory (ring full) and is dropped cleanly;
        // second TX packet succeeds in the same batch.
        let mut tx_batch = PacketBatch::new();
        tx_batch
            .try_push(ZCPacket::new_with_payload(&[0x45, 0xaa, 0x01]))
            .unwrap();
        tx_batch
            .try_push(ZCPacket::new_with_payload(&[0x45, 0xbb, 0x02]))
            .unwrap();
        sink.send(tx_batch).await.unwrap();
        assert_eq!(
            written.lock().unwrap().as_slice(),
            &[vec![0x45, 0xbb, 0x02]]
        );

        // Non-overflow errors propagate as IOError.
        let closed = AtomicBool::new(false);
        assert!(is_wintun_ring_overflow(
            &io::Error::new(io::ErrorKind::OutOfMemory, "ERROR_BUFFER_OVERFLOW"),
            &closed
        ));
        assert!(!is_wintun_ring_overflow(
            &io::Error::new(io::ErrorKind::OutOfMemory, "ERROR_HANDLE_EOF"),
            &closed
        ));
        closed.store(true, Ordering::Release);
        assert!(!is_wintun_ring_overflow(
            &io::Error::new(io::ErrorKind::OutOfMemory, "ERROR_BUFFER_OVERFLOW"),
            &closed
        ));
    }
}
