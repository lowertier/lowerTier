use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};

use quanta::Instant;
use rand::{Rng, thread_rng};
use tokio::{
    sync::{Notify, broadcast},
    task::JoinSet,
    time::timeout,
};
use tracing::Instrument;

use crate::{
    common::{PeerId, error::Error},
    peers::traffic_metrics::AggregateTrafficMetrics,
    tunnel::{
        TunnelError,
        direct::DirectTunnelSender,
        packet_def::{PacketType, ZCPacket},
        stats::{Throughput, WindowLatency},
    },
};

struct PingIntervalController {
    throughput: Arc<Throughput>,
    loss_counter: Arc<AtomicU32>,

    last_send_at: Option<tokio::time::Instant>,

    backoff_idx: i32,
    max_backoff_idx: i32,

    last_throughput: Throughput,
}

impl std::fmt::Debug for PingIntervalController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PingIntervalController")
            .field("throughput", &self.throughput)
            .field("loss_counter", &self.loss_counter)
            .field("last_send_at", &self.last_send_at)
            .field("backoff_idx", &self.backoff_idx)
            .field("max_backoff_idx", &self.max_backoff_idx)
            .field("last_throughput", &self.last_throughput)
            .finish()
    }
}

impl PingIntervalController {
    fn new(throughput: Arc<Throughput>, loss_counter: Arc<AtomicU32>) -> Self {
        let last_throughput = (*throughput).clone();

        Self {
            throughput,
            loss_counter,
            last_send_at: None,

            backoff_idx: 0,
            max_backoff_idx: 5,

            last_throughput,
        }
    }

    fn tx_increase(&self) -> bool {
        self.throughput.tx_packets() > self.last_throughput.tx_packets()
    }

    fn rx_increase(&self) -> bool {
        self.throughput.rx_packets() > self.last_throughput.rx_packets()
    }

    fn refresh_backoff(&mut self) {
        if self.loss_counter.load(Ordering::Relaxed) > 0 {
            self.backoff_idx = 0;
        } else if self.tx_increase() && !self.rx_increase() {
            // if tx increase but rx not increase, we should do pingpong more frequently
            self.backoff_idx = 0;
        }

        self.last_throughput = (*self.throughput).clone();
    }

    fn current_interval(&self) -> Duration {
        Duration::from_secs(1_u64 << self.backoff_idx)
    }

    fn record_ping_sent(&mut self, now: tokio::time::Instant) {
        self.backoff_idx = std::cmp::min(self.backoff_idx + 1, self.max_backoff_idx);

        // use this makes two peers not pingpong at the same time
        if self.backoff_idx > self.max_backoff_idx - 2 && thread_rng().gen_bool(0.2) {
            self.backoff_idx -= 1;
        }

        self.last_send_at = Some(now);
    }

    /// Sleep directly until the next ping is due, waking immediately on stop or loss events.
    async fn wait_next_ping(&mut self, stopped: &AtomicBool, wakeup: &Notify) -> bool {
        loop {
            let notified = wakeup.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if stopped.load(Ordering::Acquire) {
                return false;
            }

            let now = tokio::time::Instant::now();
            self.refresh_backoff();

            let Some(last_send_at) = self.last_send_at else {
                self.record_ping_sent(now);
                return true;
            };

            let deadline = last_send_at + self.current_interval();
            if now >= deadline {
                self.record_ping_sent(now);
                return true;
            }

            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {}
                _ = notified => {}
            }
        }
    }
}

pub struct PeerConnPinger {
    my_peer_id: PeerId,
    peer_id: PeerId,
    sink: DirectTunnelSender,
    ctrl_sender: broadcast::Sender<ZCPacket>,
    latency_stats: Arc<WindowLatency>,
    loss_rate_stats: Arc<AtomicU32>,
    consecutive_loss_counter: Arc<AtomicU32>,
    throughput_stats: Arc<Throughput>,
    control_metrics: AggregateTrafficMetrics,
    receive_backpressure: Option<Arc<std::sync::atomic::AtomicBool>>,
    tasks: JoinSet<Result<(), TunnelError>>,
}

struct PingAttemptResult {
    result: Result<u128, Error>,
    rx_packets_at_start: u64,
    tx_data_packets_at_start: u64,
}

fn update_loss_counter(
    loss_counter: &AtomicU32,
    succeeded: bool,
    rx_packets_at_start: u64,
    current_rx_packets: u64,
    receive_backpressured: bool,
) {
    // Local send counters advance before transport delivery. Only ingress proves remote progress.
    if succeeded || current_rx_packets > rx_packets_at_start || receive_backpressured {
        loss_counter.store(0, Ordering::Relaxed);
    } else {
        loss_counter.fetch_add(1, Ordering::Relaxed);
    }
}

impl std::fmt::Debug for PeerConnPinger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConnPinger")
            .field("my_peer_id", &self.my_peer_id)
            .field("peer_id", &self.peer_id)
            .finish()
    }
}

impl PeerConnPinger {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        my_peer_id: PeerId,
        peer_id: PeerId,
        sink: DirectTunnelSender,
        ctrl_sender: broadcast::Sender<ZCPacket>,
        latency_stats: Arc<WindowLatency>,
        loss_rate_stats: Arc<AtomicU32>,
        consecutive_loss_counter: Arc<AtomicU32>,
        throughput_stats: Arc<Throughput>,
        control_metrics: AggregateTrafficMetrics,
        receive_backpressure: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Self {
        Self {
            my_peer_id,
            peer_id,
            sink,
            tasks: JoinSet::new(),
            latency_stats,
            ctrl_sender,
            loss_rate_stats,
            consecutive_loss_counter,
            throughput_stats,
            control_metrics,
            receive_backpressure,
        }
    }

    fn new_ping_packet(my_node_id: PeerId, peer_id: PeerId, seq: u32) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(&seq.to_le_bytes());
        packet.fill_peer_manager_hdr(my_node_id, peer_id, PacketType::Ping as u8);
        packet
    }

    async fn do_pingpong_once(
        my_node_id: PeerId,
        peer_id: PeerId,
        sink: &DirectTunnelSender,
        control_metrics: &AggregateTrafficMetrics,
        receiver: &mut broadcast::Receiver<ZCPacket>,
        seq: u32,
    ) -> Result<u128, Error> {
        let req = Self::new_ping_packet(my_node_id, peer_id, seq);
        let req_len = req.buf_len() as u64;
        // Bound queue admission too. A stalled transport must not suspend liveness checks indefinitely.
        let resp = timeout(Duration::from_secs(8), async {
            sink.send(req).await?;
            control_metrics.record_tx(req_len);
            let now = Instant::now();
            loop {
                match receiver.recv().await {
                    Ok(p) => {
                        let payload = p.payload();
                        let Ok(seq_buf) = payload[0..4].try_into() else {
                            tracing::debug!("pingpong recv invalid packet, continue");
                            continue;
                        };
                        let resp_seq = u32::from_le_bytes(seq_buf);
                        if resp_seq == seq {
                            break;
                        }
                    }
                    Err(e) => {
                        return Err(Error::WaitRespError(format!(
                            "wait ping response error: {:?}",
                            e
                        )));
                    }
                }
            }
            Ok(now.elapsed().as_micros())
        })
        .await;

        tracing::trace!(?resp, "wait ping response done");

        resp.map_err(|_| Error::WaitRespError("wait ping response timeout".to_owned()))?
    }

    pub async fn pingpong(&mut self, mut network: tokio::sync::watch::Receiver<u64>) {
        let mut epoch = *network.borrow();
        let pressure = self.receive_backpressure.clone();
        let sink = self.sink.clone();
        let control_metrics = self.control_metrics.clone();
        let my_node_id = self.my_peer_id;
        let peer_id = self.peer_id;
        let latency_stats = self.latency_stats.clone();

        let (ping_res_sender, mut ping_res_receiver) = tokio::sync::mpsc::channel(100);

        // one with 1% precision
        let loss_rate_stats_1 = WindowLatency::new(100);
        // disconnect the connection if lost 15 pingpong consecutively
        let loss_counter = self.consecutive_loss_counter.clone();

        let stopped = Arc::new(AtomicBool::new(false));
        let wakeup_notify = Arc::new(Notify::new());

        let mut pingpong_tasks = JoinSet::new();
        let ctrl_resp_sender = self.ctrl_sender.clone();
        let stopped_clone = stopped.clone();
        let wakeup_notify_clone = wakeup_notify.clone();
        let mut controller =
            PingIntervalController::new(self.throughput_stats.clone(), loss_counter.clone());
        self.tasks.spawn(
            async move {
                let mut req_seq = 0;
                let mut check = None;
                loop {
                    tokio::select! {
                        changed = network.changed() => {
                            if changed.is_err() { return Ok(()); }
                            let next = *network.borrow_and_update();
                            if next == epoch { continue; }
                            epoch = next;
                            // Probe this exact authenticated connection. A migrated
                            // QUIC socket can survive if it receives fresh traffic.
                            check = Some((tokio::time::Instant::now() + Duration::from_secs(4),
                                controller.throughput.rx_packets()));
                        }
                        _ = async { if let Some((deadline, _)) = check {
                            tokio::time::sleep_until(deadline).await;
                        } }, if check.is_some() => {
                            let (_, before) = check.take().unwrap();
                            if before == controller.throughput.rx_packets()
                                && !pressure.as_ref().is_some_and(|p| p.load(Ordering::Acquire)) {
                                return Ok(());
                            }
                            continue;
                        }
                        active = controller.wait_next_ping(&stopped_clone, &wakeup_notify_clone) => {
                            if !active { return Ok(()); }
                        }
                    }

                    while pingpong_tasks.len() > 5 {
                        pingpong_tasks.join_next().await;
                    }

                    tracing::debug!(
                        "pingpong controller send pingpong task, seq: {}, node_id: {}, controller: {:?}",
                        req_seq,
                        my_node_id,
                        controller,
                    );

                    let sink = sink.clone();
                    let control_metrics = control_metrics.clone();
                    let mut receiver = ctrl_resp_sender.subscribe();
                    let ping_res_sender = ping_res_sender.clone();
                    let rx_packets_at_start = controller.throughput.rx_packets();
                    let tx_data_packets_at_start = controller.throughput.tx_data_packets();
                    pingpong_tasks.spawn(async move {
                        let result = Self::do_pingpong_once(
                            my_node_id,
                            peer_id,
                            &sink,
                            &control_metrics,
                            &mut receiver,
                            req_seq,
                        )
                        .await;

                        let attempt = PingAttemptResult {
                            result,
                            rx_packets_at_start,
                            tx_data_packets_at_start,
                        };
                        if let Err(e) = ping_res_sender.send(attempt).await {
                            tracing::info!(?e, "pingpong task send result error, exit..");
                        };
                    });

                    req_seq = req_seq.wrapping_add(1);
                }
            }
            .instrument(tracing::info_span!(
                "pingpong_controller",
                ?my_node_id,
                ?peer_id
            )),
        );

        let throughput = self.throughput_stats.clone();
        while let Some(attempt) = ping_res_receiver.recv().await {
            let ret = attempt.result;
            let current_rx_packets = throughput.rx_packets();
            let current_tx_data_packets = throughput.tx_data_packets();
            if let Ok(lat) = ret {
                latency_stats.record_latency(lat as u32);
                loss_rate_stats_1.record_latency(0);
            } else {
                loss_rate_stats_1.record_latency(1);
            }
            update_loss_counter(
                &loss_counter,
                ret.is_ok(),
                attempt.rx_packets_at_start,
                current_rx_packets,
                self.receive_backpressure
                    .as_ref()
                    .is_some_and(|signal| signal.load(Ordering::Acquire)),
            );
            if loss_counter.load(Ordering::Relaxed) > 0 {
                wakeup_notify.notify_one();
            }

            let loss_rate_1: f64 = loss_rate_stats_1.get_latency_us();

            tracing::trace!(
                ?ret,
                ?self,
                ?loss_rate_1,
                "pingpong task recv pingpong_once result"
            );

            tracing::debug!(
                "loss_counter: {:?}, loss_rate_1: {}, cur_rx_packets: {}, attempt_rx: {}, cur_tx_data_packets: {}, attempt_tx_data: {}, node_id: {}",
                loss_counter,
                loss_rate_1,
                current_rx_packets,
                attempt.rx_packets_at_start,
                current_tx_data_packets,
                attempt.tx_data_packets_at_start,
                my_node_id
            );

            if loss_counter.load(Ordering::Relaxed) >= 15 {
                tracing::warn!(
                    ?ret,
                    ?self,
                    ?loss_rate_1,
                    ?loss_counter,
                    attempt_rx_packets = attempt.rx_packets_at_start,
                    ?current_rx_packets,
                    attempt_tx_data_packets = attempt.tx_data_packets_at_start,
                    ?current_tx_data_packets,
                    "pingpong loss too much pingpong packet and no other connection traffic, closing the connection",
                );
                break;
            }

            self.loss_rate_stats
                .store((loss_rate_1 * 100.0) as u32, Ordering::Relaxed);
        }

        stopped.store(true, Ordering::Release);
        wakeup_notify.notify_one();
        ping_res_receiver.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ping_interval_controller_sleeps_until_deadline_and_wakes_on_loss_or_stop() {
        let throughput = Arc::new(Throughput::new());
        let loss_counter = Arc::new(AtomicU32::new(0));
        let stopped = Arc::new(AtomicBool::new(false));
        let wakeup = Arc::new(Notify::new());
        let mut controller = PingIntervalController::new(throughput, loss_counter.clone());

        // First ping fires immediately and advances backoff to 2s.
        let started = tokio::time::Instant::now();
        assert!(controller.wait_next_ping(&stopped, &wakeup).await);
        assert!(started.elapsed() < Duration::from_millis(200));
        assert_eq!(controller.current_interval(), Duration::from_secs(2));

        // Simulate a long backoff (32s) whose 1s loss interval has already elapsed:
        // signaling loss must wake sleep_until immediately rather than waiting 32s.
        controller.backoff_idx = controller.max_backoff_idx;
        controller.last_send_at = Some(tokio::time::Instant::now() - Duration::from_secs(2));
        let loss_wakeup = wakeup.clone();
        let loss_trigger = loss_counter.clone();
        let notifier = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            loss_trigger.store(1, Ordering::Relaxed);
            loss_wakeup.notify_one();
        });
        let loss_started = tokio::time::Instant::now();
        assert!(controller.wait_next_ping(&stopped, &wakeup).await);
        notifier.await.unwrap();
        assert!(loss_started.elapsed() < Duration::from_millis(500));

        // Stop must interrupt a pending sleep immediately.
        loss_counter.store(0, Ordering::Relaxed);
        controller.backoff_idx = controller.max_backoff_idx;
        let stop_wakeup = wakeup.clone();
        let stop_flag = stopped.clone();
        let stopper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            stop_flag.store(true, Ordering::Release);
            stop_wakeup.notify_one();
        });
        let stop_started = tokio::time::Instant::now();
        assert!(!controller.wait_next_ping(&stopped, &wakeup).await);
        stopper.await.unwrap();
        assert!(stop_started.elapsed() < Duration::from_millis(500));
    }
}
