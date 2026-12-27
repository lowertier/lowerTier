//! One reporter for process-wide socket and NIC totals, independent of path count.
use std::{
    sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    time::Duration,
};

static ACTIVE: AtomicBool = AtomicBool::new(false);
static ORIGINALS: AtomicU64 = AtomicU64::new(0);
static FRAGMENTED: AtomicU64 = AtomicU64::new(0);
static READ_PACKETS: AtomicU64 = AtomicU64::new(0);
static READS: AtomicU64 = AtomicU64::new(0);
static READ_BLOCKED: AtomicU64 = AtomicU64::new(0);
static WRITE_PACKETS: AtomicU64 = AtomicU64::new(0);
static WRITES: AtomicU64 = AtomicU64::new(0);
static WRITE_BLOCKED: AtomicU64 = AtomicU64::new(0);

pub(super) fn original(encoded: usize) {
    if ACTIVE.load(Relaxed) {
        ORIGINALS.fetch_add(1, Relaxed);
        if encoded > 1 {
            FRAGMENTED.fetch_add(1, Relaxed);
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn read(packets: usize, calls: usize) {
    if ACTIVE.load(Relaxed) {
        READ_PACKETS.fetch_add(packets as u64, Relaxed);
        READS.fetch_add(calls as u64, Relaxed);
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn read_blocked() {
    if ACTIVE.load(Relaxed) {
        READ_BLOCKED.fetch_add(1, Relaxed);
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn written(packets: usize, writes: usize, blocked: usize) {
    if ACTIVE.load(Relaxed) {
        WRITE_PACKETS.fetch_add(packets as u64, Relaxed);
        WRITES.fetch_add(writes as u64, Relaxed);
        if blocked != 0 {
            WRITE_BLOCKED.fetch_add(blocked as u64, Relaxed);
        }
    }
}

fn snapshot() -> [u64; 13] {
    let [sends, tx, recvs, messages, rx] = quinn::udp_offload::snapshot();
    [
        sends,
        tx,
        recvs,
        messages,
        rx,
        ORIGINALS.load(Relaxed),
        FRAGMENTED.load(Relaxed),
        READ_PACKETS.load(Relaxed),
        READS.load(Relaxed),
        READ_BLOCKED.load(Relaxed),
        WRITE_PACKETS.load(Relaxed),
        WRITES.load(Relaxed),
        WRITE_BLOCKED.load(Relaxed),
    ]
}

fn ratio(n: u64, d: u64) -> f64 {
    if d == 0 { 0.0 } else { n as f64 / d as f64 }
}

fn delta(prev: &mut [u64; 13], now: [u64; 13]) -> [u64; 13] {
    let diff = std::array::from_fn(|i| now[i].wrapping_sub(prev[i]));
    *prev = now;
    diff
}

pub(super) fn start(period: Duration) {
    if ACTIVE.swap(true, Relaxed) {
        return;
    }
    quinn::udp_offload::enable();
    let mut prev = snapshot();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            interval.tick().await;
            let [
                udp_tx_sends,
                udp_tx_segments,
                udp_rx_recvs,
                udp_rx_messages,
                udp_rx_segments,
                quic_originals,
                quic_fragmented_originals,
                tun_read_packets,
                tun_reads,
                tun_read_would_block,
                tun_write_packets,
                tun_writes,
                tun_write_would_block,
            ] = delta(&mut prev, snapshot());
            tracing::warn!(target: "CORE::TUNNEL::QUIC_PATH",
                udp_tx_sends, udp_tx_segments, udp_rx_recvs, udp_rx_messages, udp_rx_segments,
                quic_originals, quic_fragmented_originals, tun_read_packets, tun_reads, tun_read_would_block,
                tun_write_packets, tun_writes, tun_write_would_block,
                "DATAPLANE_OFFLOAD scope=process tx_segments/send={:.2} rx_segments/message={:.2} rx_messages/recv={:.2} rx_segments/recv={:.2} packets/read={:.2} packets/write={:.2} frag_pct={:.3}",
                ratio(udp_tx_segments, udp_tx_sends), ratio(udp_rx_segments, udp_rx_messages),
                ratio(udp_rx_messages, udp_rx_recvs), ratio(udp_rx_segments, udp_rx_recvs),
                ratio(tun_read_packets, tun_reads), ratio(tun_write_packets, tun_writes),
                100.0 * ratio(quic_fragmented_originals, quic_originals));
        }
    });
}

#[test]
fn interval_counters_are_deltas_and_idle_ratios_are_finite() {
    let mut prev = [4; 13];
    assert_eq!(delta(&mut prev, [10; 13]), [6; 13]);
    assert_eq!(delta(&mut prev, [10; 13]), [0; 13]);
    assert_eq!(ratio(7, 2), 3.5);
    assert_eq!(ratio(1, 0), 0.0);
}
