use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use smoltcp::time::Duration as SmolDuration;

use crate::common::global_ctx::{
    ProcessMemoryGovernor, ProcessMemoryPermit, global_process_memory_governor,
};

// One full-duplex socket can retain at most one quarter of the process budget.
fn max_buffer_bytes(governor: &ProcessMemoryGovernor) -> usize {
    (governor.limit() / 8).min(8 * 1024 * 1024)
}

struct DeliverySample {
    start: Instant,
    bytes: usize,
}

impl DeliverySample {
    fn new(now: Instant) -> Self {
        Self {
            start: now,
            bytes: 0,
        }
    }

    fn target(
        &mut self,
        bytes: usize,
        now: Instant,
        rtt: Duration,
        capacity: usize,
        maximum: usize,
    ) -> usize {
        self.bytes = self.bytes.saturating_add(bytes);
        let elapsed = now.saturating_duration_since(self.start);
        if elapsed < rtt || rtt.is_zero() {
            return capacity;
        }
        // Two measured bandwidth-delay products allow ACK and application work
        // to overlap. Geometric growth bounds total copying by the final size.
        let target = (self.bytes as u128 * 2 * rtt.as_nanos())
            .div_ceil(elapsed.as_nanos().max(1))
            .min(maximum as u128) as usize;
        self.start = now;
        self.bytes = 0;
        if target <= capacity {
            capacity
        } else {
            target
                .next_power_of_two()
                .min(capacity.saturating_mul(2))
                .min(maximum)
        }
    }
}

pub(super) struct BufferGrowthPlan {
    pub(super) target: usize,
    pub(super) rtt: Duration,
    pub(super) permit: ProcessMemoryPermit,
}

pub(super) struct TcpBuffers {
    governor: Arc<ProcessMemoryGovernor>,
    rx_memory: ProcessMemoryPermit,
    tx_memory: ProcessMemoryPermit,
    rx_sample: DeliverySample,
    tx_sample: DeliverySample,
}

impl TcpBuffers {
    pub(super) fn new(
        rx: usize,
        tx: usize,
        governor: Arc<ProcessMemoryGovernor>,
    ) -> io::Result<Self> {
        let reserve = |bytes| {
            governor
                .try_reserve_owned(bytes)
                .ok_or_else(|| io::Error::other("userspace TCP memory budget exhausted"))
        };
        let rx_memory = reserve(rx)?;
        let tx_memory = reserve(tx)?;
        let now = Instant::now();
        Ok(Self {
            governor,
            rx_memory,
            tx_memory,
            rx_sample: DeliverySample::new(now),
            tx_sample: DeliverySample::new(now),
        })
    }

    pub(super) fn recv_limit(initial: usize) -> usize {
        initial.max(max_buffer_bytes(&global_process_memory_governor()))
    }

    pub(super) fn plan_recv_growth(
        &mut self,
        smoothed_rtt: Option<SmolDuration>,
        recv_capacity: usize,
        recv_capacity_limit: usize,
        bytes: usize,
    ) -> Option<BufferGrowthPlan> {
        let rtt = smoothed_rtt?;
        // smoltcp measures RTT in milliseconds. A zero sample represents a
        // sub-millisecond path, so use one measurement tick for its estimate.
        let rtt = Duration::from(rtt).max(Duration::from_millis(1));
        let target = self
            .rx_sample
            .target(
                bytes,
                Instant::now(),
                rtt,
                recv_capacity,
                max_buffer_bytes(&self.governor),
            )
            .min(recv_capacity_limit);
        if target <= recv_capacity {
            return None;
        }
        // Reserve the complete replacement before allocation. The old buffer
        // and its permit remain live until the copy finishes.
        let permit = self.governor.try_reserve_owned(target)?;
        Some(BufferGrowthPlan {
            target,
            rtt,
            permit,
        })
    }

    pub(super) fn commit_recv_growth(&mut self, permit: ProcessMemoryPermit) {
        self.rx_memory = permit;
    }

    pub(super) fn plan_send_growth(
        &mut self,
        smoothed_rtt: Option<SmolDuration>,
        send_capacity: usize,
        bytes: usize,
    ) -> Option<BufferGrowthPlan> {
        let rtt = smoothed_rtt?;
        let rtt = Duration::from(rtt).max(Duration::from_millis(1));
        let target = self.tx_sample.target(
            bytes,
            Instant::now(),
            rtt,
            send_capacity,
            max_buffer_bytes(&self.governor),
        );
        if target <= send_capacity {
            return None;
        }
        let permit = self.governor.try_reserve_owned(target)?;
        Some(BufferGrowthPlan {
            target,
            rtt,
            permit,
        })
    }

    pub(super) fn commit_send_growth(&mut self, permit: ProcessMemoryPermit) {
        self.tx_memory = permit;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::socket::tcp;

    #[test]
    fn userspace_tcp_keeps_congestion_control_with_growing_buffers() {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 8192]),
            tcp::SocketBuffer::new(vec![0; 8192]),
        );
        assert_ne!(socket.congestion_control(), tcp::CongestionControl::None);
        socket.grow_send_buffer(vec![0; 65536]);
        assert_ne!(socket.congestion_control(), tcp::CongestionControl::None);
    }

    #[test]
    fn demand_controls_growth_and_idle_samples_do_not_allocate() {
        let now = Instant::now();
        let rtt = Duration::from_millis(20);
        let mut sample = DeliverySample::new(now);
        let maximum = 8 * 1024 * 1024;
        assert_eq!(sample.target(8192, now + rtt / 2, rtt, 8192, maximum), 8192);
        assert_eq!(sample.target(0, now + rtt, rtt, 8192, maximum), 16384);
        assert_eq!(sample.target(0, now + rtt * 2, rtt, 16384, maximum), 16384);
        assert_eq!(
            sample.target(100, now + rtt * 3, rtt, 16384, maximum),
            16384
        );
        assert_eq!(
            sample.target(usize::MAX, now + rtt * 4, rtt, maximum, maximum),
            maximum
        );
        assert_eq!(
            max_buffer_bytes(&ProcessMemoryGovernor::with_limit(16 * 1024 * 1024)),
            2 * 1024 * 1024
        );
    }

    #[test]
    fn admission_failure_releases_partial_reservations() {
        let governor = Arc::new(ProcessMemoryGovernor::with_limit(24));
        let first = TcpBuffers::new(8, 8, governor.clone()).unwrap();
        assert!(TcpBuffers::new(8, 8, governor.clone()).is_err());
        assert!(governor.try_reserve_owned(8).is_some());
        drop(first);
        assert!(governor.try_reserve_owned(24).is_some());
    }
}
