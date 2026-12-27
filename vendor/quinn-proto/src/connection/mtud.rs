use crate::{Instant, MAX_UDP_PAYLOAD, MtuDiscoveryConfig, packet::SpaceId};
use std::cmp;
use tracing::trace;

/// Implements Datagram Packetization Layer Path Maximum Transmission Unit Discovery
///
/// See [`MtuDiscoveryConfig`] for details
#[derive(Clone)]
pub(crate) struct MtuDiscovery {
    /// Detected MTU for the path
    current_mtu: u16,
    /// The state of the MTU discovery, if enabled
    state: Option<EnabledMtuDiscovery>,
    /// The state of the black hole detector
    black_hole_detector: BlackHoleDetector,
}

impl MtuDiscovery {
    pub(crate) fn new(
        initial_plpmtu: u16,
        min_mtu: u16,
        peer_max_udp_payload_size: Option<u16>,
        config: MtuDiscoveryConfig,
    ) -> Self {
        debug_assert!(
            initial_plpmtu >= min_mtu,
            "initial_max_udp_payload_size must be at least {min_mtu}"
        );

        let mut mtud = Self::with_state(
            initial_plpmtu,
            min_mtu,
            Some(EnabledMtuDiscovery::new(config)),
        );

        // We might be migrating an existing connection to a new path, in which case the transport
        // parameters have already been transmitted, and we already know the value of
        // `peer_max_udp_payload_size`
        if let Some(peer_max_udp_payload_size) = peer_max_udp_payload_size {
            mtud.on_peer_max_udp_payload_size_received(peer_max_udp_payload_size);
        }

        mtud
    }

    /// MTU discovery will be disabled and the current MTU will be fixed to the provided value
    pub(crate) fn disabled(plpmtu: u16, min_mtu: u16) -> Self {
        Self::with_state(plpmtu, min_mtu, None)
    }

    fn with_state(current_mtu: u16, min_mtu: u16, state: Option<EnabledMtuDiscovery>) -> Self {
        Self {
            current_mtu,
            state,
            black_hole_detector: BlackHoleDetector::new(min_mtu),
        }
    }

    pub(super) fn reset(&mut self, current_mtu: u16, min_mtu: u16) {
        self.current_mtu = current_mtu;
        if let Some(state) = self.state.take() {
            self.state = Some(EnabledMtuDiscovery::new(state.config));
            self.on_peer_max_udp_payload_size_received(state.peer_max_udp_payload_size);
        }
        self.black_hole_detector = BlackHoleDetector::new(min_mtu);
    }

    /// Returns the current MTU
    pub(crate) fn current_mtu(&self) -> u16 {
        self.current_mtu
    }

    /// Returns the amount of bytes that should be sent as an MTU probe, if any
    pub(crate) fn poll_transmit(&mut self, now: Instant, next_pn: u64) -> Option<u16> {
        self.state
            .as_mut()
            .and_then(|state| state.poll_transmit(now, self.current_mtu, next_pn))
    }

    /// Notifies the [`MtuDiscovery`] that the peer's `max_udp_payload_size` transport parameter has
    /// been received
    pub(crate) fn on_peer_max_udp_payload_size_received(&mut self, peer_max_udp_payload_size: u16) {
        self.current_mtu = self.current_mtu.min(peer_max_udp_payload_size);

        if let Some(state) = self.state.as_mut() {
            // MTUD is only active after the connection has been fully established, so it is
            // guaranteed we will receive the peer's transport parameters before we start probing
            debug_assert!(matches!(state.phase, Phase::Initial));
            state.peer_max_udp_payload_size = peer_max_udp_payload_size;
        }
    }

    /// Notifies the [`MtuDiscovery`] that a packet has been ACKed
    ///
    /// Returns true if the packet was an MTU probe
    pub(crate) fn on_acked(&mut self, space: SpaceId, pn: u64, len: u16) -> bool {
        // MTU probes are only sent in application data space
        if space != SpaceId::Data {
            return false;
        }

        // Update the state of the MTU search
        if let Some(new_mtu) = self
            .state
            .as_mut()
            .and_then(|state| state.on_probe_acked(pn))
        {
            self.current_mtu = new_mtu;
            trace!(current_mtu = self.current_mtu, "new MTU detected");

            self.black_hole_detector.on_probe_acked(pn, len);
            true
        } else {
            self.black_hole_detector.on_non_probe_acked(pn, len);
            false
        }
    }

    /// Returns the packet number of the in-flight MTU probe, if any
    pub(crate) fn in_flight_mtu_probe(&self) -> Option<u64> {
        match &self.state {
            Some(EnabledMtuDiscovery {
                phase: Phase::Searching(search_state),
                ..
            }) => search_state.in_flight_probe,
            _ => None,
        }
    }

    /// Notifies the [`MtuDiscovery`] that the in-flight MTU probe was lost
    pub(crate) fn on_probe_lost(&mut self) {
        if let Some(state) = &mut self.state {
            state.on_probe_lost();
        }
    }

    /// Notifies the [`MtuDiscovery`] that a non-probe packet was lost
    ///
    /// When done notifying of lost packets, [`MtuDiscovery::black_hole_detected`] must be called, to
    /// ensure the last loss burst is properly processed and to trigger black hole recovery logic if
    /// necessary.
    pub(crate) fn on_non_probe_lost(&mut self, pn: u64, len: u16, sent: Instant) {
        self.black_hole_detector.on_non_probe_lost(pn, len, sent);
    }

    /// Returns true if a black hole was detected
    ///
    /// Calling this function will close the previous loss burst. If a black hole is detected, the
    /// current MTU will be reset to the highest recently proven MTU below the suspicious loss
    /// sizes (or `min_mtu` when no larger packets were delivered after the losses).
    pub(crate) fn black_hole_detected(&mut self, now: Instant, rtt: crate::Duration) -> bool {
        let Some(fallback_mtu) = self.black_hole_detector.black_hole_fallback_mtu(rtt) else {
            return false;
        };

        self.current_mtu = fallback_mtu.min(self.current_mtu);

        if let Some(state) = &mut self.state {
            state.on_black_hole_detected(now);
        }

        true
    }
}

/// Additional state for enabled MTU discovery
#[derive(Debug, Clone)]
struct EnabledMtuDiscovery {
    phase: Phase,
    peer_max_udp_payload_size: u16,
    config: MtuDiscoveryConfig,
}

impl EnabledMtuDiscovery {
    fn new(config: MtuDiscoveryConfig) -> Self {
        Self {
            phase: Phase::Initial,
            peer_max_udp_payload_size: MAX_UDP_PAYLOAD,
            config,
        }
    }

    /// Returns the amount of bytes that should be sent as an MTU probe, if any
    fn poll_transmit(&mut self, now: Instant, current_mtu: u16, next_pn: u64) -> Option<u16> {
        if let Phase::Initial = &self.phase {
            // Start the first search
            self.phase = Phase::Searching(SearchState::new(
                current_mtu,
                self.peer_max_udp_payload_size,
                &self.config,
            ));
        } else if let Phase::Complete(next_mtud_activation) = &self.phase {
            if now < *next_mtud_activation {
                return None;
            }

            // Start a new search (we have reached the next activation time)
            self.phase = Phase::Searching(SearchState::new(
                current_mtu,
                self.peer_max_udp_payload_size,
                &self.config,
            ));
        }

        if let Phase::Searching(state) = &mut self.phase {
            // Nothing to do while there is a probe in flight
            if state.in_flight_probe.is_some() {
                return None;
            }

            // Retransmit lost probes, if any
            if 0 < state.lost_probe_count && state.lost_probe_count < MAX_PROBE_RETRANSMITS {
                state.in_flight_probe = Some(next_pn);
                return Some(state.last_probed_mtu);
            }

            let last_probe_succeeded = state.lost_probe_count == 0;

            // The probe is definitely lost (we reached the MAX_PROBE_RETRANSMITS threshold)
            if !last_probe_succeeded {
                state.lost_probe_count = 0;
                state.in_flight_probe = None;
            }

            if let Some(probe_udp_payload_size) = state.next_mtu_to_probe(last_probe_succeeded) {
                state.in_flight_probe = Some(next_pn);
                state.last_probed_mtu = probe_udp_payload_size;
                return Some(probe_udp_payload_size);
            } else {
                let next_mtud_activation = now + self.config.interval;
                self.phase = Phase::Complete(next_mtud_activation);
                return None;
            }
        }

        None
    }

    /// Called when a packet is acknowledged in [`SpaceId::Data`]
    ///
    /// Returns the new `current_mtu` if the packet number corresponds to the in-flight MTU probe
    fn on_probe_acked(&mut self, pn: u64) -> Option<u16> {
        match &mut self.phase {
            Phase::Searching(state) if state.in_flight_probe == Some(pn) => {
                state.in_flight_probe = None;
                state.lost_probe_count = 0;
                Some(state.last_probed_mtu)
            }
            _ => None,
        }
    }

    /// Called when the in-flight MTU probe was lost
    fn on_probe_lost(&mut self) {
        // We might no longer be searching, e.g. if a black hole was detected
        if let Phase::Searching(state) = &mut self.phase {
            state.in_flight_probe = None;
            state.lost_probe_count += 1;
        }
    }

    /// Called when a black hole is detected
    fn on_black_hole_detected(&mut self, now: Instant) {
        // Stop searching, if applicable, and reset the timer
        let next_mtud_activation = now + self.config.black_hole_cooldown;
        self.phase = Phase::Complete(next_mtud_activation);
    }
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    /// We haven't started polling yet
    Initial,
    /// We are currently searching for a higher PMTU
    Searching(SearchState),
    /// Searching has completed and will be triggered again at the provided instant
    Complete(Instant),
}

#[derive(Debug, Clone, Copy)]
struct SearchState {
    /// The lower bound for the current binary search
    lower_bound: u16,
    /// The upper bound for the current binary search
    upper_bound: u16,
    /// The minimum change to stop the current binary search
    minimum_change: u16,
    /// The UDP payload size we last sent a probe for
    last_probed_mtu: u16,
    /// Packet number of an in-flight probe (if any)
    in_flight_probe: Option<u64>,
    /// Lost probes at the current probe size
    lost_probe_count: usize,
}

impl SearchState {
    /// Creates a new search state, with the specified lower bound (the upper bound is derived from
    /// the config and the peer's `max_udp_payload_size` transport parameter)
    fn new(
        mut lower_bound: u16,
        peer_max_udp_payload_size: u16,
        config: &MtuDiscoveryConfig,
    ) -> Self {
        lower_bound = lower_bound.min(peer_max_udp_payload_size);
        let upper_bound = config
            .upper_bound
            .clamp(lower_bound, peer_max_udp_payload_size);

        Self {
            in_flight_probe: None,
            lost_probe_count: 0,
            lower_bound,
            upper_bound,
            minimum_change: config.minimum_change,
            // During initialization, we consider the lower bound to have already been
            // successfully probed
            last_probed_mtu: lower_bound,
        }
    }

    /// Determines the next MTU to probe using binary search
    fn next_mtu_to_probe(&mut self, last_probe_succeeded: bool) -> Option<u16> {
        debug_assert_eq!(self.in_flight_probe, None);

        if last_probe_succeeded {
            self.lower_bound = self.last_probed_mtu;
        } else {
            self.upper_bound = self.last_probed_mtu - 1;
        }

        let next_mtu = (self.lower_bound as i32 + self.upper_bound as i32) / 2;

        // Binary search stopping condition
        if ((next_mtu - self.last_probed_mtu as i32).unsigned_abs() as u16) < self.minimum_change {
            // Special case: if the upper bound is far enough, we want to probe it as a last
            // step (otherwise we will never achieve the upper bound)
            if self.upper_bound.saturating_sub(self.last_probed_mtu) >= self.minimum_change {
                return Some(self.upper_bound);
            }

            return None;
        }

        Some(next_mtu as u16)
    }
}

/// Judges whether packet loss might indicate a drop in MTU
///
/// Our MTU black hole detection scheme is a heuristic based on the order in which packets were sent
/// (the packet number order), their sizes, and which are deemed lost.
///
/// First, contiguous groups of lost packets ("loss bursts") are aggregated, because a group of
/// packets all lost together were probably lost for the same reason.
///
/// A loss burst is deemed "suspicious" if it contains no packets that are (a) smaller than the
/// minimum MTU or (b) smaller than a more recent acknowledged packet, because such a burst could be
/// fully explained by a reduction in MTU.
///
/// When the number of suspicious loss bursts exceeds [`BLACK_HOLE_THRESHOLD`], we judge the
/// path suspicious. Confirm only with failures spanning at least one RTT.
#[derive(Clone)]
struct BlackHoleDetector {
    /// Packet loss bursts currently considered suspicious
    suspicious_loss_bursts: Vec<LossBurst>,
    /// Loss burst currently being aggregated, if any
    current_loss_burst: Option<CurrentLossBurst>,
    /// Actual deliveries, ordered by increasing packet number and decreasing size.
    /// A later delivery replaces older deliveries of equal or smaller size.
    /// At most one entry remains per UDP payload size at or above `min_mtu`.
    acked_packets: Vec<AckedPacket>,
    /// The UDP payload size guaranteed to be supported by the network
    min_mtu: u16,
}

impl BlackHoleDetector {
    fn new(min_mtu: u16) -> Self {
        Self {
            suspicious_loss_bursts: Vec::with_capacity(BLACK_HOLE_THRESHOLD + 1),
            current_loss_burst: None,
            acked_packets: Vec::new(),
            min_mtu,
        }
    }

    fn on_probe_acked(&mut self, pn: u64, len: u16) {
        self.on_non_probe_acked(pn, len);
    }

    fn on_non_probe_acked(&mut self, pn: u64, len: u16) {
        if len < self.min_mtu {
            return;
        }

        // Size and packet number must come from the same delivered packet.
        // A delayed ACK for an older packet cannot disprove a later MTU reduction.
        self.suspicious_loss_bursts
            .retain(|burst| burst.latest_non_probe >= pn || burst.smallest_packet_size > len);

        let next = self.acked_packets.partition_point(|packet| packet.pn < pn);
        if self
            .acked_packets
            .get(next)
            .is_some_and(|packet| packet.len >= len)
        {
            return;
        }
        let first = self.acked_packets[..next].partition_point(|packet| packet.len > len);
        let end = next
            + usize::from(
                self.acked_packets
                    .get(next)
                    .is_some_and(|packet| packet.pn == pn),
            );
        self.acked_packets
            .splice(first..end, [AckedPacket { pn, len }]);
    }

    fn on_non_probe_lost(&mut self, pn: u64, len: u16, sent: Instant) {
        // A loss burst is a group of consecutive packets that are declared lost, so a distance
        // greater than 1 indicates a new burst
        let end_last_burst = self
            .current_loss_burst
            .as_ref()
            .is_some_and(|current| pn - current.latest_non_probe != 1);

        if end_last_burst {
            self.finish_loss_burst();
        }

        self.current_loss_burst = Some(CurrentLossBurst {
            sent,
            latest_non_probe: pn,
            smallest_packet_size: self
                .current_loss_burst
                .map_or(len, |prev| cmp::min(prev.smallest_packet_size, len)),
        });
    }

    #[cfg(test)]
    fn black_hole_detected(&mut self, rtt: crate::Duration) -> bool {
        self.black_hole_fallback_mtu(rtt).is_some()
    }

    fn black_hole_fallback_mtu(&mut self, rtt: crate::Duration) -> Option<u16> {
        self.finish_loss_burst();

        if self.suspicious_loss_bursts.len() <= BLACK_HOLE_THRESHOLD {
            return None;
        }

        let min_suspicious_size = self
            .suspicious_loss_bursts
            .iter()
            .map(|burst| burst.smallest_packet_size)
            .min()
            .unwrap_or(self.min_mtu);
        // A new, smaller loss can lower the candidate cutoff. Older losses
        // of larger packets survived ACK filtering at their own sizes, but
        // cannot count towards this cutoff across a successful delivery of
        // that size. Keep the suffix so a real reduction still needs only
        // four bursts following the last successful delivery.
        let end = self
            .acked_packets
            .partition_point(|packet| packet.len >= min_suspicious_size);
        if let Some(proof) = self.acked_packets[..end].last() {
            self.suspicious_loss_bursts
                .retain(|burst| burst.latest_non_probe >= proof.pn);
            if self.suspicious_loss_bursts.len() <= BLACK_HOLE_THRESHOLD {
                return None;
            }
        }

        // Four bursts in one send round are only suspicion. Loss callbacks
        // can be arbitrarily delayed, so compare actual send times. The ACK
        // filter above invalidates evidence across a successful delivery.
        let mut times = self.suspicious_loss_bursts.iter().map(|b| b.sent);
        let first = times.next().unwrap();
        let (start, end) = times.fold((first, first), |(a, b), t| (a.min(t), b.max(t)));
        if end == start || end - start < rtt {
            return None;
        }

        let latest_suspicious_pn = self
            .suspicious_loss_bursts
            .iter()
            .map(|burst| burst.latest_non_probe)
            .max()
            .unwrap_or(0);
        // Preserve the largest payload size proven deliverable *after* the suspicious
        // bursts rather than collapsing straight to 1200 B when slightly larger
        // coalesced packets (e.g. data + piggybacked ACK) dropped under policer loss.
        // Add up to 3 bytes for PN-length variation (1..4 B) when proven > min_mtu,
        // while staying strictly below `min_suspicious_size`.
        let proven_mtu = self
            .acked_packets
            .iter()
            .filter(|packet| {
                packet.pn > latest_suspicious_pn
                    && packet.len >= self.min_mtu
                    && packet.len < min_suspicious_size
            })
            .map(|packet| packet.len)
            .max();
        let fallback_mtu = match proven_mtu {
            Some(proven) if proven > self.min_mtu => proven
                .saturating_add(3)
                .min(min_suspicious_size.saturating_sub(1))
                .max(self.min_mtu),
            _ => self.min_mtu,
        };

        self.suspicious_loss_bursts.clear();

        Some(fallback_mtu)
    }

    /// Marks the end of the current loss burst, checking whether it was suspicious
    fn finish_loss_burst(&mut self) {
        let Some(burst) = self.current_loss_burst.take() else {
            return;
        };
        // If a loss burst contains a packet smaller than the minimum MTU or a more recently
        // transmitted packet, it is not suspicious.
        let next = self
            .acked_packets
            .partition_point(|packet| packet.pn <= burst.latest_non_probe);
        if burst.smallest_packet_size < self.min_mtu
            || self
                .acked_packets
                .get(next)
                .is_some_and(|packet| packet.len >= burst.smallest_packet_size)
        {
            return;
        }
        // The loss burst is now deemed suspicious.

        let burst = LossBurst {
            sent: burst.sent,
            smallest_packet_size: burst.smallest_packet_size,
            latest_non_probe: burst.latest_non_probe,
        };

        if self.suspicious_loss_bursts.len() <= BLACK_HOLE_THRESHOLD {
            self.suspicious_loss_bursts.push(burst);
            return;
        }

        // Keep the first round and the newest evidence even for equal
        // sizes. Otherwise a full single-round sample could never confirm.
        if let Some(latest) = self
            .suspicious_loss_bursts
            .iter_mut()
            .max_by_key(|b| b.latest_non_probe)
            .filter(|b| burst.latest_non_probe > b.latest_non_probe)
        {
            *latest = burst;
            return;
        }
        // Retain larger out-of-order losses when space is exhausted.
        let smallest = self
            .suspicious_loss_bursts
            .iter_mut()
            .min_by_key(|prev| prev.smallest_packet_size)
            .filter(|prev| prev.smallest_packet_size < burst.smallest_packet_size);
        if let Some(smallest) = smallest {
            *smallest = burst;
        }
    }

    #[cfg(test)]
    fn suspicious_loss_burst_count(&self) -> usize {
        self.suspicious_loss_bursts.len()
    }

    #[cfg(test)]
    fn largest_non_probe_lost(&self) -> Option<u64> {
        self.current_loss_burst.as_ref().map(|x| x.latest_non_probe)
    }
}

#[derive(Copy, Clone)]
struct LossBurst {
    sent: Instant,
    smallest_packet_size: u16,
    latest_non_probe: u64,
}

#[derive(Copy, Clone)]
struct AckedPacket {
    pn: u64,
    len: u16,
}

#[derive(Copy, Clone)]
struct CurrentLossBurst {
    sent: Instant,
    smallest_packet_size: u16,
    latest_non_probe: u64,
}

// Corresponds to the RFC's `MAX_PROBES` constant (see
// https://www.rfc-editor.org/rfc/rfc8899#section-5.1.2)
const MAX_PROBE_RETRANSMITS: usize = 3;
/// Maximum number of suspicious loss bursts that will not trigger black hole detection
const BLACK_HOLE_THRESHOLD: usize = 3;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Duration;
    use crate::MAX_UDP_PAYLOAD;
    use crate::packet::SpaceId;
    use assert_matches::assert_matches;

    const RTT: Duration = Duration::from_millis(5);

    // Existing burst tests model independent transmission rounds.
    fn sent(pn: u64) -> Instant {
        Instant::now() + RTT * pn as u32
    }

    #[test]
    fn consecutive_losses_split_across_callbacks_are_one_round() {
        let mut m = MtuDiscovery::disabled(1452, 1200);
        let t = Instant::now();
        for pn in 1..=10 {
            m.on_non_probe_lost(pn, 1342, t);
            assert!(!m.black_hole_detected(t + RTT * pn as u32, RTT));
        }
        assert_eq!(m.current_mtu(), 1452);
    }

    #[test]
    fn newer_delivery_cancels_one_round_of_suspicion() {
        let mut m = MtuDiscovery::disabled(1452, 1200);
        let t = Instant::now();
        for pn in [2, 4, 6, 8] {
            m.on_non_probe_lost(pn, 1342, t);
        }
        assert!(!m.black_hole_detected(t + RTT, RTT));
        m.on_acked(SpaceId::Data, 9, 1342);
        m.on_non_probe_lost(10, 1342, t + RTT);
        assert!(!m.black_hole_detected(t + RTT * 2, RTT));
        assert_eq!(m.current_mtu(), 1452);
    }

    fn continued_failure(smaller: Option<u16>) -> u16 {
        let mut m = MtuDiscovery::disabled(1452, 1200);
        let t = Instant::now();
        for pn in [2, 4, 6, 8, 10, 12] {
            let offset = match pn {
                10 => RTT - Duration::from_micros(1),
                12 => RTT,
                _ => Duration::ZERO,
            };
            m.on_non_probe_lost(pn, 1342, t + offset);
            if let Some(size) = smaller {
                m.on_acked(SpaceId::Data, pn + 1, size);
            }
            assert_eq!(m.black_hole_detected(t + RTT * 2, RTT), pn == 12);
        }
        m.current_mtu()
    }

    #[test]
    fn later_round_confirms_reduction() {
        assert_eq!(continued_failure(Some(1300)), 1303);
    }

    #[test]
    fn later_round_needs_no_smaller_traffic() {
        assert_eq!(continued_failure(None), 1200);
    }

    fn default_mtud() -> MtuDiscovery {
        let config = MtuDiscoveryConfig::default();
        MtuDiscovery::new(1_200, 1_200, None, config)
    }

    #[test]
    fn newer_smaller_deliveries_disprove_older_losses_in_one_ack_batch() {
        let mut mtud = MtuDiscovery::disabled(1420, 1200);
        mtud.on_acked(SpaceId::Data, 1, 1420);
        // ACK processing precedes loss detection. Each later delivery disproves
        // the loss immediately before it, even though an older packet was larger.
        for pn in [10, 20, 30, 40] {
            mtud.on_acked(SpaceId::Data, pn + 1, 1326);
        }
        for pn in [10, 20, 30, 40] {
            mtud.on_non_probe_lost(pn, 1326, sent(pn));
        }
        assert!(!mtud.black_hole_detected(Instant::now(), RTT));
        assert_eq!(mtud.current_mtu(), 1420);
    }

    #[test]
    fn delayed_large_ack_does_not_hide_a_later_black_hole() {
        for probe in [false, true] {
            let mut detector = BlackHoleDetector::new(1200);
            for pn in [10, 20, 30] {
                detector.on_non_probe_lost(pn, 1400, sent(pn));
            }
            assert!(!detector.black_hole_detected(RTT));
            if probe {
                detector.on_probe_acked(1, 1500);
            } else {
                detector.on_non_probe_acked(1, 1500);
            }
            detector.on_non_probe_acked(41, 1300);
            detector.on_non_probe_lost(40, 1400, sent(40));
            assert!(detector.black_hole_detected(RTT));
        }
    }

    #[test]
    fn delivery_frontier_matches_actual_packets_with_reordered_acks() {
        let deliveries = [(1, 1450), (5, 1250), (3, 1350), (7, 1300)];
        for order in [[0, 1, 2, 3], [3, 2, 1, 0], [2, 0, 3, 1]] {
            let mut detector = BlackHoleDetector::new(1200);
            for index in order {
                let (pn, len) = deliveries[index];
                detector.on_non_probe_acked(pn, len);
            }
            for pn in [0, 2, 4, 6, 8] {
                for len in [1199, 1200, 1250, 1300, 1350, 1450, 1500] {
                    let mut trial = detector.clone();
                    trial.on_non_probe_lost(pn, len, sent(pn));
                    assert!(!trial.black_hole_detected(RTT));
                    let disproved = len < 1200
                        || deliveries
                            .iter()
                            .any(|&(acked_pn, acked_len)| acked_pn > pn && acked_len >= len);
                    assert_eq!(trial.suspicious_loss_burst_count(), usize::from(!disproved));
                }
            }
        }

        let mut detector = BlackHoleDetector::new(1200);
        for pn in 0..100 {
            detector.on_non_probe_acked(pn, 1400);
        }
        assert_eq!(detector.acked_packets.len(), 1);
        for len in (1200..1400).rev() {
            detector.on_non_probe_acked(1500 - u64::from(len), len);
        }
        assert_eq!(detector.acked_packets.len(), 201);
        detector.on_non_probe_acked(1000, 1400);
        assert_eq!(detector.acked_packets.len(), 1);
    }

    #[test]
    fn equal_size_delivery_prevents_false_black_hole_in_ack_batch() {
        let mut mtud = MtuDiscovery::disabled(1452, 1200);
        mtud.on_acked(SpaceId::Data, 1, 1354);
        for pn in [10, 20, 30, 40, 50] {
            // ACK processing precedes loss detection for the same ACK frame.
            mtud.on_acked(SpaceId::Data, pn + 1, 1354);
            mtud.on_acked(SpaceId::Data, pn - 1, 1354);
            mtud.on_non_probe_lost(pn, 1354, sent(pn));
            assert!(!mtud.black_hole_detected(Instant::now(), RTT));
            assert_eq!(mtud.current_mtu(), 1452);
        }
        // Smaller successful packets cannot disprove a real MTU reduction.
        for pn in [60, 70, 80, 90] {
            mtud.on_acked(SpaceId::Data, pn + 1, 1200);
            mtud.on_non_probe_lost(pn, 1354, sent(pn));
        }
        assert!(mtud.black_hole_detected(Instant::now(), RTT));
        assert_eq!(mtud.current_mtu(), 1200);
    }

    #[test]
    fn policer_loss_does_not_combine_distinct_size_thresholds() {
        let mut mtud = MtuDiscovery::disabled(1452, 1200);
        // Three isolated losses of slightly larger packets remain suspicious
        // despite the successful 1342-byte traffic in between.
        for pn in [10, 20, 30] {
            mtud.on_non_probe_lost(pn, 1354, sent(pn));
            mtud.on_acked(SpaceId::Data, pn + 1, 1342);
            assert!(!mtud.black_hole_detected(Instant::now(), RTT));
        }
        // Check immediately on each loss, before the next ACK arrives.
        for pn in 32..=1031 {
            if pn % 10 == 0 {
                mtud.on_non_probe_lost(pn, 1342, sent(pn));
                assert!(!mtud.black_hole_detected(Instant::now(), RTT));
            } else {
                mtud.on_acked(SpaceId::Data, pn, 1342);
            }
        }
        assert_eq!(mtud.current_mtu(), 1452);

        // A subsequent path change drops every packet >= 1342. Only
        // minimum-size packets get through, separating four loss bursts.
        for pn in [1040, 1050, 1060, 1070] {
            mtud.on_acked(SpaceId::Data, pn + 1, 1200);
            mtud.on_non_probe_lost(pn, 1342, sent(pn));
            assert_eq!(mtud.black_hole_detected(Instant::now(), RTT), pn == 1070);
        }
        assert_eq!(mtud.current_mtu(), 1200);
    }

    #[test]
    fn black_hole_preserves_proven_intermediate_mtu_above_min_mtu() {
        let mut mtud = MtuDiscovery::disabled(1452, 1200);
        // Normal 1326-byte data packets continue succeeding after 4 slightly larger
        // (e.g. data + piggybacked ACK = 1354-byte) packets are lost under policer loss.
        for pn in [10, 20, 30, 40] {
            mtud.on_acked(SpaceId::Data, pn + 1, 1326);
            mtud.on_non_probe_lost(pn, 1354, sent(pn));
        }
        assert!(mtud.black_hole_detected(Instant::now(), RTT));
        // Must stay above 1326 (preserving room for 1280B overlay packets without
        // fragmenting into two datagrams) and strictly below the 1354-byte losses.
        assert_eq!(mtud.current_mtu(), 1329);
    }

    fn completed(mtud: &MtuDiscovery) -> bool {
        matches!(mtud.state.as_ref().unwrap().phase, Phase::Complete(_))
    }

    /// Drives mtud until it reaches `Phase::Completed`
    fn drive_to_completion(
        mtud: &mut MtuDiscovery,
        now: Instant,
        link_payload_size_limit: u16,
    ) -> Vec<u16> {
        let mut probed_sizes = Vec::new();
        for probe_pn in 1..100 {
            let result = mtud.poll_transmit(now, probe_pn);

            if completed(mtud) {
                break;
            }

            // "Send" next probe
            assert!(result.is_some());
            let probe_size = result.unwrap();
            probed_sizes.push(probe_size);

            if probe_size <= link_payload_size_limit {
                mtud.on_acked(SpaceId::Data, probe_pn, probe_size);
            } else {
                mtud.on_probe_lost();
            }
        }
        probed_sizes
    }

    #[test]
    fn black_hole_detector_ignores_burst_containing_non_suspicious_packet() {
        let mut mtud = default_mtud();
        mtud.on_non_probe_lost(2, 1300, sent(2));
        mtud.on_non_probe_lost(3, 1300, sent(3));
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), Some(3));
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);

        mtud.on_non_probe_lost(4, 800, sent(4));
        assert!(!mtud.black_hole_detected(Instant::now(), RTT));
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), None);
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);
    }

    #[test]
    fn black_hole_detector_counts_burst_containing_only_suspicious_packets() {
        let mut mtud = default_mtud();
        mtud.on_non_probe_lost(2, 1300, sent(2));
        mtud.on_non_probe_lost(3, 1300, sent(3));
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), Some(3));
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);

        assert!(!mtud.black_hole_detected(Instant::now(), RTT));
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), None);
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 1);
    }

    #[test]
    fn black_hole_detector_ignores_empty_burst() {
        let mut mtud = default_mtud();
        assert!(!mtud.black_hole_detected(Instant::now(), RTT));
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);
    }

    #[test]
    fn mtu_discovery_disabled_does_nothing() {
        let mut mtud = MtuDiscovery::disabled(1_200, 1_200);
        let probe_size = mtud.poll_transmit(Instant::now(), 0);
        assert_eq!(probe_size, None);
    }

    #[test]
    fn mtu_discovery_disabled_lost_four_packet_bursts_triggers_black_hole_detection() {
        let mut mtud = MtuDiscovery::disabled(1_400, 1_250);
        let now = Instant::now();

        for i in 0..4 {
            // The packets are never contiguous, so each one has its own burst
            mtud.on_non_probe_lost(i * 2, 1300, sent(i * 2));
        }

        assert!(mtud.black_hole_detected(now, RTT));
        assert_eq!(mtud.current_mtu, 1250);
        assert_matches!(mtud.state, None);
    }

    #[test]
    fn mtu_discovery_lost_two_packet_bursts_does_not_trigger_black_hole_detection() {
        let mut mtud = default_mtud();
        let now = Instant::now();

        for i in 0..2 {
            mtud.on_non_probe_lost(i, 1300, sent(i));
            assert!(!mtud.black_hole_detected(now, RTT));
        }
    }

    #[test]
    fn mtu_discovery_lost_four_packet_bursts_triggers_black_hole_detection_and_resets_timer() {
        let mut mtud = default_mtud();
        let now = Instant::now();

        for i in 0..4 {
            // The packets are never contiguous, so each one has its own burst
            mtud.on_non_probe_lost(i * 2, 1300, sent(i * 2));
        }

        assert!(mtud.black_hole_detected(now, RTT));
        assert_eq!(mtud.current_mtu, 1200);
        if let Phase::Complete(next_mtud_activation) = mtud.state.unwrap().phase {
            assert_eq!(next_mtud_activation, now + Duration::from_secs(60));
        } else {
            panic!("Unexpected MTUD phase!");
        }
    }

    #[test]
    fn mtu_discovery_after_complete_reactivates_when_interval_elapsed() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(9_000);
        let mut mtud = MtuDiscovery::new(1_200, 1_200, None, config);
        let now = Instant::now();
        drive_to_completion(&mut mtud, now, 1_500);

        // Polling right after completion does not cause new packets to be sent
        assert_eq!(mtud.poll_transmit(now, 42), None);
        assert!(completed(&mtud));
        assert_eq!(mtud.current_mtu, 1_471);

        // Polling after the interval has passed does (taking the current mtu as lower bound)
        assert_eq!(
            mtud.poll_transmit(now + Duration::from_secs(600), 43),
            Some(5235)
        );

        match mtud.state.unwrap().phase {
            Phase::Searching(state) => {
                assert_eq!(state.lower_bound, 1_471);
                assert_eq!(state.upper_bound, 9_000);
            }
            _ => {
                panic!("Unexpected MTUD phase!")
            }
        }
    }

    #[test]
    fn mtu_discovery_lost_three_probes_lowers_probe_size() {
        let mut mtud = default_mtud();

        let mut probe_sizes = (0..4).map(|i| {
            let probe_size = mtud.poll_transmit(Instant::now(), i);
            assert!(probe_size.is_some(), "no probe returned for packet {i}");

            mtud.on_probe_lost();
            probe_size.unwrap()
        });

        // After the first probe is lost, it gets retransmitted twice
        let first_probe_size = probe_sizes.next().unwrap();
        for _ in 0..2 {
            assert_eq!(probe_sizes.next().unwrap(), first_probe_size)
        }

        // After the third probe is lost, we decrement our probe size
        let fourth_probe_size = probe_sizes.next().unwrap();
        assert!(fourth_probe_size < first_probe_size);
        assert_eq!(
            fourth_probe_size,
            first_probe_size - (first_probe_size - 1_200) / 2 - 1
        );
    }

    #[test]
    fn mtu_discovery_with_peer_max_udp_payload_size_clamps_upper_bound() {
        let mut mtud = default_mtud();

        mtud.on_peer_max_udp_payload_size_received(1300);
        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        assert_eq!(mtud.state.as_ref().unwrap().peer_max_udp_payload_size, 1300);
        assert_eq!(mtud.current_mtu, 1300);
        let expected_probed_sizes = &[1250, 1275, 1300];
        assert_eq!(probed_sizes, expected_probed_sizes);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_with_previous_peer_max_udp_payload_size_clamps_upper_bound() {
        let mut mtud = MtuDiscovery::new(1500, 1_200, Some(1400), MtuDiscoveryConfig::default());

        assert_eq!(mtud.current_mtu, 1400);
        assert_eq!(mtud.state.as_ref().unwrap().peer_max_udp_payload_size, 1400);

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        assert_eq!(mtud.current_mtu, 1400);
        assert!(probed_sizes.is_empty());
        assert!(completed(&mtud));
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic]
    fn mtu_discovery_with_peer_max_udp_payload_size_after_search_panics() {
        let mut mtud = default_mtud();
        drive_to_completion(&mut mtud, Instant::now(), 1500);
        mtud.on_peer_max_udp_payload_size_received(1300);
    }

    #[test]
    fn mtu_discovery_with_1500_limit() {
        let mut mtud = default_mtud();

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        let expected_probed_sizes = &[1326, 1389, 1420, 1452];
        assert_eq!(probed_sizes, expected_probed_sizes);
        assert_eq!(mtud.current_mtu, 1452);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_with_1500_limit_and_10000_upper_bound() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(10_000);
        let mut mtud = MtuDiscovery::new(1_200, 1_200, None, config);

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        let expected_probed_sizes = &[
            5600, 5600, 5600, 3399, 3399, 3399, 2299, 2299, 2299, 1749, 1749, 1749, 1474, 1611,
            1611, 1611, 1542, 1542, 1542, 1507, 1507, 1507,
        ];
        assert_eq!(probed_sizes, expected_probed_sizes);
        assert_eq!(mtud.current_mtu, 1474);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_no_lost_probes_finds_maximum_udp_payload() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(MAX_UDP_PAYLOAD);
        let mut mtud = MtuDiscovery::new(1200, 1200, None, config);

        drive_to_completion(&mut mtud, Instant::now(), u16::MAX);

        assert_eq!(mtud.current_mtu, 65527);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_lost_half_of_probes_finds_maximum_udp_payload() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(MAX_UDP_PAYLOAD);
        let mut mtud = MtuDiscovery::new(1200, 1200, None, config);

        let now = Instant::now();
        let mut iterations = 0;
        for i in 1..100 {
            iterations += 1;

            let probe_pn = i * 2 - 1;
            let other_pn = i * 2;

            let result = mtud.poll_transmit(Instant::now(), probe_pn);

            if completed(&mtud) {
                break;
            }

            // "Send" next probe
            assert!(result.is_some());
            assert!(mtud.in_flight_mtu_probe().is_some());

            // Nothing else to send while the probe is in-flight
            assert_matches!(mtud.poll_transmit(now, other_pn), None);

            if i % 2 == 0 {
                // ACK probe and ensure it results in an increase of current_mtu
                let previous_max_size = mtud.current_mtu;
                mtud.on_acked(SpaceId::Data, probe_pn, result.unwrap());
                println!(
                    "ACK packet {}. Previous MTU = {previous_max_size}. New MTU = {}",
                    result.unwrap(),
                    mtud.current_mtu
                );
                // assert!(mtud.current_mtu > previous_max_size);
            } else {
                mtud.on_probe_lost();
            }
        }

        assert_eq!(iterations, 25);
        assert_eq!(mtud.current_mtu, 65527);
        assert!(completed(&mtud));
    }

    #[test]
    fn search_state_lower_bound_higher_than_upper_bound_clamps_upper_bound() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(1400);

        let state = SearchState::new(1500, u16::MAX, &config);
        assert_eq!(state.lower_bound, 1500);
        assert_eq!(state.upper_bound, 1500);
    }

    #[test]
    fn search_state_lower_bound_higher_than_peer_max_udp_payload_size_clamps_lower_bound() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(9000);

        let state = SearchState::new(1500, 1300, &config);
        assert_eq!(state.lower_bound, 1300);
        assert_eq!(state.upper_bound, 1300);
    }

    #[test]
    fn search_state_upper_bound_higher_than_peer_max_udp_payload_size_clamps_upper_bound() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(9000);

        let state = SearchState::new(1200, 1450, &config);
        assert_eq!(state.lower_bound, 1200);
        assert_eq!(state.upper_bound, 1450);
    }

    // Loss of packets larger than have been acknowledged should indicate a black hole
    #[test]
    fn simple_black_hole_detection() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1300);
        for i in 0..BLACK_HOLE_THRESHOLD {
            bhd.on_non_probe_lost(i as u64 * 2, 1400, sent(i as u64 * 2));
        }
        // But not before `BLACK_HOLE_THRESHOLD + 1` bursts
        assert!(!bhd.black_hole_detected(RTT));
        bhd.on_non_probe_lost(
            BLACK_HOLE_THRESHOLD as u64 * 2,
            1400,
            sent(BLACK_HOLE_THRESHOLD as u64 * 2),
        );
        assert!(bhd.black_hole_detected(RTT));
    }

    // Loss of packets followed in transmission order by confirmation of a larger packet should not
    // indicate a black hole
    #[test]
    fn non_suspicious_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1500);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2, 1400, sent(i as u64 * 2));
        }
        assert!(!bhd.black_hole_detected(RTT));
    }

    // Loss of packets smaller than have been acknowledged previously should still indicate a black
    // hole
    #[test]
    fn dynamic_mtu_reduction() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked(0, 1500);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2, 1400, sent(i as u64 * 2));
        }
        assert!(bhd.black_hole_detected(RTT));
    }

    // Bursts containing heterogeneous packets are judged based on the smallest
    #[test]
    fn mixed_non_suspicious_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 3, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 3, 1500, sent(i as u64 * 3));
            bhd.on_non_probe_lost(i as u64 * 3 + 1, 1300, sent(i as u64 * 3 + 1));
        }
        assert!(!bhd.black_hole_detected(RTT));
    }

    // Multi-packet bursts are only counted once
    #[test]
    fn bursts_count_once() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 3, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD) {
            bhd.on_non_probe_lost(i as u64 * 3, 1500, sent(i as u64 * 3));
            bhd.on_non_probe_lost(i as u64 * 3 + 1, 1500, sent(i as u64 * 3 + 1));
        }
        assert!(!bhd.black_hole_detected(RTT));
        bhd.on_non_probe_lost(
            BLACK_HOLE_THRESHOLD as u64 * 3,
            1500,
            sent(BLACK_HOLE_THRESHOLD as u64 * 3),
        );
        assert!(bhd.black_hole_detected(RTT));
    }

    // Non-suspicious bursts don't interfere with detection of suspicious bursts
    #[test]
    fn interleaved_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 4, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 4, 1500, sent(i as u64 * 4));
            bhd.on_non_probe_lost(i as u64 * 4 + 2, 1300, sent(i as u64 * 4 + 2));
        }
        assert!(bhd.black_hole_detected(RTT));
    }

    // Bursts that are non-suspicious before a delivered packet become suspicious past it
    #[test]
    fn suspicious_after_acked() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2, 1300, sent(i as u64 * 2));
        }
        assert!(
            !bhd.black_hole_detected(RTT),
            "1300 byte losses preceding a 1400 byte delivery are not suspicious"
        );
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(
                (BLACK_HOLE_THRESHOLD as u64 + 1 + i as u64) * 2,
                1300,
                sent((BLACK_HOLE_THRESHOLD as u64 + 1 + i as u64) * 2),
            );
        }
        assert!(
            bhd.black_hole_detected(RTT),
            "1300 byte losses following a 1400 byte delivery are suspicious"
        );
    }

    // Acknowledgment of a packet marks prior loss bursts with the same packet size as
    // non-suspicious
    #[test]
    fn retroactively_non_suspicious() {
        let mut bhd = BlackHoleDetector::new(1200);
        for i in 0..BLACK_HOLE_THRESHOLD {
            bhd.on_non_probe_lost(i as u64 * 2, 1400, sent(i as u64 * 2));
        }
        bhd.on_non_probe_acked(BLACK_HOLE_THRESHOLD as u64 * 2, 1400);
        bhd.on_non_probe_lost(
            BLACK_HOLE_THRESHOLD as u64 * 2 + 1,
            1400,
            sent(BLACK_HOLE_THRESHOLD as u64 * 2 + 1),
        );
        assert!(!bhd.black_hole_detected(RTT));
    }
}
