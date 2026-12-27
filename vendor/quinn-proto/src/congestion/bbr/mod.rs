use std::any::Any;
use std::fmt::Debug;
use std::sync::Arc;

use rand::{RngExt, SeedableRng};
use rand_pcg::Pcg32;

use crate::congestion::bbr::bw_estimation::BandwidthEstimation;
use crate::congestion::bbr::min_max::MinMax;
use crate::congestion::ControllerMetrics;
use crate::connection::RttEstimator;
use crate::{Duration, Instant};

use super::{Controller, ControllerFactory, BASE_DATAGRAM_SIZE};

mod bw_estimation;
mod min_max;

/// Experimental! Use at your own risk.
///
/// Aims for reduced buffer bloat and improved performance over high bandwidth-delay product networks.
/// Based on google's quiche implementation <https://source.chromium.org/chromium/chromium/src/+/master:net/third_party/quiche/src/quic/core/congestion_control/bbr_sender.cc>
/// of BBR <https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control>.
/// More discussion and links at <https://groups.google.com/g/bbr-dev>.
#[derive(Debug, Clone)]
pub struct Bbr {
    config: Arc<BbrConfig>,
    current_mtu: u64,
    max_bandwidth: BandwidthEstimation,
    acked_bytes: u64,
    mode: Mode,
    loss_state: LossState,
    recovery_state: RecoveryState,
    recovery_window: u64,
    is_at_full_bandwidth: bool,
    pacing_gain: f32,
    high_gain: f32,
    drain_gain: f32,
    cwnd_gain: f32,
    high_cwnd_gain: f32,
    last_cycle_start: Option<Instant>,
    current_cycle_offset: u8,
    init_cwnd: u64,
    min_cwnd: u64,
    prev_in_flight_count: u64,
    exit_probe_rtt_at: Option<Instant>,
    probe_rtt_last_started_at: Option<Instant>,
    min_rtt: Duration,
    smoothed_rtt: Duration,
    exiting_quiescence: bool,
    pacing_rate: u64,
    max_acked_packet_number: u64,
    max_sent_packet_number: u64,
    app_limited_until: Option<u64>,
    end_recovery_at_packet_number: u64,
    cwnd: u64,
    current_round_trip_end_packet_number: u64,
    round_count: u64,
    bw_at_last_round: u64,
    round_wo_bw_gain: u64,
    round_loss_events: u64,
    round_lost_bytes: u64,
    round_acked_bytes: u64,
    probe_bw_prev_bw: u64,
    probe_bw_growth_rounds: u8,
    ack_aggregation: AckAggregationState,
    random_number_generator: Pcg32,
}

impl Bbr {
    /// Construct a state using the given `config` and current time `now`
    pub fn new(config: Arc<BbrConfig>, current_mtu: u16) -> Self {
        let initial_window = config.initial_window;
        Self {
            config,
            current_mtu: current_mtu as u64,
            max_bandwidth: BandwidthEstimation::default(),
            acked_bytes: 0,
            mode: Mode::Startup,
            loss_state: Default::default(),
            recovery_state: RecoveryState::NotInRecovery,
            recovery_window: 0,
            is_at_full_bandwidth: false,
            pacing_gain: K_DEFAULT_HIGH_GAIN,
            high_gain: K_DEFAULT_HIGH_GAIN,
            drain_gain: 1.0 / K_DEFAULT_HIGH_GAIN,
            cwnd_gain: K_DEFAULT_HIGH_GAIN,
            high_cwnd_gain: K_DEFAULT_HIGH_GAIN,
            last_cycle_start: None,
            current_cycle_offset: 0,
            init_cwnd: initial_window,
            min_cwnd: calculate_min_window(current_mtu as u64),
            prev_in_flight_count: 0,
            exit_probe_rtt_at: None,
            probe_rtt_last_started_at: None,
            min_rtt: Duration::MAX,
            smoothed_rtt: Duration::ZERO,
            exiting_quiescence: false,
            pacing_rate: 0,
            max_acked_packet_number: 0,
            max_sent_packet_number: 0,
            app_limited_until: None,
            end_recovery_at_packet_number: 0,
            cwnd: initial_window,
            current_round_trip_end_packet_number: 0,
            round_count: 0,
            bw_at_last_round: 0,
            round_wo_bw_gain: 0,
            round_loss_events: 0,
            round_lost_bytes: 0,
            round_acked_bytes: 0,
            probe_bw_prev_bw: 0,
            probe_bw_growth_rounds: 0,
            ack_aggregation: AckAggregationState::default(),
            random_number_generator: Pcg32::from_rng(&mut rand::rng()),
        }
    }

    fn enter_startup_mode(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = self.high_gain;
        self.cwnd_gain = self.high_cwnd_gain;
    }

    fn enter_probe_bandwidth_mode(&mut self, now: Instant) {
        self.mode = Mode::ProbeBw;
        self.cwnd_gain = K_DERIVED_HIGH_CWNDGAIN;
        self.last_cycle_start = Some(now);
        self.probe_bw_prev_bw = self.max_bandwidth.get_estimate();
        self.probe_bw_growth_rounds = 0;
        // Pick a random offset for the gain cycle out of {0, 2..7} range. 1 is
        // excluded because in that case increased gain and decreased gain would not
        // follow each other.
        let mut rand_index = self
            .random_number_generator
            .random_range(0..K_PACING_GAIN.len() as u8 - 1);
        if rand_index >= 1 {
            rand_index += 1;
        }
        self.current_cycle_offset = rand_index;
        self.pacing_gain = K_PACING_GAIN[rand_index as usize];
    }

    fn update_recovery_state(&mut self, is_round_start: bool) {
        // Exit recovery when there are no losses for a round.
        if self.loss_state.has_losses() {
            self.end_recovery_at_packet_number = self.max_sent_packet_number;
        }
        match self.recovery_state {
            // Enter conservation on the first loss.
            RecoveryState::NotInRecovery if self.loss_state.has_losses() => {
                self.recovery_state = RecoveryState::Conservation;
                // This will cause the |recovery_window| to be set to the
                // correct value in CalculateRecoveryWindow().
                self.recovery_window = 0;
                // Since the conservation phase is meant to be lasting for a whole
                // round, extend the current round as if it were started right now.
                self.current_round_trip_end_packet_number = self.max_sent_packet_number;
            }
            RecoveryState::Growth | RecoveryState::Conservation => {
                if self.recovery_state == RecoveryState::Conservation && is_round_start {
                    self.recovery_state = RecoveryState::Growth;
                }
                // Exit recovery if appropriate.
                if !self.loss_state.has_losses()
                    && self.max_acked_packet_number > self.end_recovery_at_packet_number
                {
                    self.recovery_state = RecoveryState::NotInRecovery;
                }
            }
            _ => {}
        }
    }

    fn update_gain_cycle_phase(&mut self, now: Instant, in_flight: u64) {
        // In most cases, the cycle is advanced after an RTT passes.
        let cycle_rtt = self.bdp_rtt();
        let mut should_advance_gain_cycling = self
            .last_cycle_start
            .map(|last_cycle_start| now.duration_since(last_cycle_start) > cycle_rtt)
            .unwrap_or(false);
        // If the pacing gain is above 1.0, the connection is trying to probe the
        // bandwidth by increasing the number of bytes in flight to at least
        // pacing_gain * BDP.  Make sure that it actually reaches the target, as
        // long as there are no losses suggesting that the buffers are not able to
        // hold that much.
        if self.pacing_gain > 1.0
            && !self.loss_state.has_losses()
            && self.prev_in_flight_count < self.get_target_cwnd(self.pacing_gain)
        {
            should_advance_gain_cycling = false;
        }

        // If pacing gain is below 1.0, the connection is trying to drain the extra
        // queue which could have been incurred by probing prior to it.  If the
        // number of bytes in flight falls down to the estimated BDP value earlier,
        // conclude that the queue has been successfully drained and exit this cycle
        // early.
        if self.pacing_gain < 1.0 && in_flight <= self.get_target_cwnd(1.0) {
            should_advance_gain_cycling = true;
        }

        if should_advance_gain_cycling {
            self.current_cycle_offset = (self.current_cycle_offset + 1) % K_PACING_GAIN.len() as u8;
            self.last_cycle_start = Some(now);
            // Stay in low gain mode until the target BDP is hit.  Low gain mode
            // will be exited immediately when the target BDP is achieved.
            if DRAIN_TO_TARGET
                && self.pacing_gain < 1.0
                && (K_PACING_GAIN[self.current_cycle_offset as usize] - 1.0).abs() < f32::EPSILON
                && in_flight > self.get_target_cwnd(1.0)
            {
                return;
            }
            self.pacing_gain = K_PACING_GAIN[self.current_cycle_offset as usize];
        }
    }

    fn maybe_exit_startup_or_drain(&mut self, now: Instant, in_flight: u64) {
        if self.mode == Mode::Startup && self.is_at_full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = self.drain_gain;
            self.cwnd_gain = self.high_cwnd_gain;
        }
        if self.mode == Mode::Drain && in_flight <= self.get_target_cwnd(1.0) {
            self.enter_probe_bandwidth_mode(now);
        }
    }

    fn is_min_rtt_expired(&self, now: Instant, app_limited: bool) -> bool {
        !app_limited
            && self.min_rtt < Duration::MAX
            && self
                .probe_rtt_last_started_at
                .is_some_and(|last| now.saturating_duration_since(last) > Duration::from_secs(10))
    }

    fn maybe_enter_or_exit_probe_rtt(
        &mut self,
        now: Instant,
        is_round_start: bool,
        bytes_in_flight: u64,
        app_limited: bool,
    ) {
        let min_rtt_expired = self.is_min_rtt_expired(now, app_limited);
        if min_rtt_expired && !self.exiting_quiescence && self.mode != Mode::ProbeRtt {
            self.mode = Mode::ProbeRtt;
            self.pacing_gain = 1.0;
            // Do not decide on the time to exit ProbeRtt until the
            // |bytes_in_flight| is at the target small value.
            self.exit_probe_rtt_at = None;
            self.probe_rtt_last_started_at = Some(now);
        }

        if self.mode == Mode::ProbeRtt {
            // ProbeRTT deliberately drains the flight. Keep that limitation
            // attached through the first refill after exit; otherwise an old
            // max-bandwidth filter can learn the probe's low rate as capacity.
            // Refresh on every probe ACK, including the ACK that exits this mode.
            self.on_app_limited();
            match self.exit_probe_rtt_at {
                None => {
                    // If the window has reached the appropriate size, schedule exiting
                    // ProbeRtt.  The CWND during ProbeRtt is
                    // kMinimumCongestionWindow, but we allow an extra packet since QUIC
                    // checks CWND before sending a packet.
                    if bytes_in_flight < self.get_probe_rtt_cwnd() + self.current_mtu {
                        const K_PROBE_RTT_TIME: Duration = Duration::from_millis(200);
                        self.exit_probe_rtt_at = Some(now + K_PROBE_RTT_TIME);
                    }
                }
                Some(exit_time) if is_round_start && now >= exit_time => {
                    self.probe_rtt_last_started_at = Some(now);
                    if !self.is_at_full_bandwidth {
                        self.enter_startup_mode();
                    } else {
                        self.enter_probe_bandwidth_mode(now);
                    }
                }
                Some(_) => {}
            }
        }

        self.exiting_quiescence = false;
    }

    fn bdp_rtt(&self) -> Duration {
        if self.min_rtt == Duration::MAX {
            return Duration::MAX;
        }
        // Account for bounded non-queueing host/delayed-ACK turnaround (up to 2 ms)
        // above a jitter-low min_rtt sample on low-RTT metro/LAN links so ProbeBw's
        // target cwnd (2x BDP) and DRAIN_TO_TARGET (1x BDP) are not starved when
        // actual packet-to-ACK RTT is ~2 ms while min_rtt dipped to ~1 ms.
        let max_rtt = self.min_rtt.saturating_add(Duration::from_millis(2));
        self.smoothed_rtt.clamp(self.min_rtt, max_rtt)
    }

    fn get_target_cwnd_for_rtt(&self, gain: f32, rtt: Duration) -> u64 {
        let bw = self.max_bandwidth.get_estimate();
        if bw == 0 || rtt == Duration::MAX {
            return self.init_cwnd;
        }
        let bdp = u128::from(bw).saturating_mul(rtt.as_nanos());
        let cwnd = ((gain as f64 * bdp as f64) / 1_000_000_000f64) as u64;
        // BDP estimate will be zero if no bandwidth samples are available yet.
        if cwnd == 0 {
            return self.init_cwnd;
        }
        cwnd.max(self.min_cwnd)
    }

    fn get_target_cwnd(&self, gain: f32) -> u64 {
        self.get_target_cwnd_for_rtt(gain, self.bdp_rtt())
    }

    fn get_probe_rtt_cwnd(&self) -> u64 {
        const K_MODERATE_PROBE_RTT_MULTIPLIER: f32 = 0.75;
        if PROBE_RTT_BASED_ON_BDP {
            return self.get_target_cwnd_for_rtt(K_MODERATE_PROBE_RTT_MULTIPLIER, self.min_rtt);
        }
        self.min_cwnd
    }

    fn calculate_pacing_rate(&mut self) {
        let bw = self.max_bandwidth.get_estimate();
        let target_rate = (bw as f64 * self.pacing_gain as f64) as u64;
        if self.is_at_full_bandwidth {
            if bw != 0 {
                self.pacing_rate = target_rate;
            }
            return;
        }

        // Pace at the rate of initial_window / RTT (scaled by high_gain in Startup)
        // as soon as RTT measurements are available.
        if self.pacing_rate == 0
            && self.min_rtt > Duration::ZERO
            && self.min_rtt < Duration::MAX
        {
            if let Some(base_rate) =
                BandwidthEstimation::bw_from_delta(self.init_cwnd, self.min_rtt)
            {
                let gain = if self.mode == Mode::Startup {
                    self.high_gain as f64
                } else {
                    1.0
                };
                self.pacing_rate = (base_rate as f64 * gain) as u64;
            }
        }

        // Do not decrease the pacing rate during startup.
        if self.pacing_rate < target_rate {
            self.pacing_rate = target_rate;
        }
    }

    fn non_loss_min_cwnd(&self) -> u64 {
        self.min_cwnd
            .max(K_NON_LOSS_MIN_CWND_PACKETS * self.current_mtu)
    }

    fn calculate_cwnd(&mut self, bytes_acked: u64, excess_acked: u64) {
        if self.mode == Mode::ProbeRtt {
            return;
        }
        let cwnd_floor = if !self.recovery_state.in_recovery() {
            self.non_loss_min_cwnd()
        } else {
            self.min_cwnd
        };
        let mut target_window = self.get_target_cwnd(self.cwnd_gain).max(cwnd_floor);
        if self.is_at_full_bandwidth {
            // Add the max recently measured ack aggregation to CWND.
            target_window += self.ack_aggregation.max_ack_height.get();
        } else {
            // Add the most recent excess acked.  Because CWND never decreases in
            // STARTUP, this will automatically create a very localized max filter.
            target_window += excess_acked;
        }
        // Instead of immediately setting the target CWND as the new one, BBR grows
        // the CWND towards |target_window| by only increasing it |bytes_acked| at a
        // time.
        if self.is_at_full_bandwidth {
            self.cwnd = target_window.min(self.cwnd + bytes_acked);
        } else {
            // Probe by increasing with every ACK. Capping to a delayed-ACK BDP
            // estimate freezes the window at the initial flight (~1 Mbit/s at
            // 80 ms) and never leaves startup.
            let probe = target_window.max(self.init_cwnd.saturating_mul(2));
            if self.cwnd < probe || self.acked_bytes < self.init_cwnd {
                self.cwnd += bytes_acked;
            }
        }

        // Enforce the limits on the congestion window.
        if self.cwnd < cwnd_floor {
            self.cwnd = cwnd_floor;
        }
    }

    fn calculate_recovery_window(&mut self, bytes_acked: u64, bytes_lost: u64, in_flight: u64) {
        if !self.recovery_state.in_recovery() {
            return;
        }
        // Set up the initial recovery window.
        if self.recovery_window == 0 {
            self.recovery_window = self.min_cwnd.max(in_flight + bytes_acked);
            return;
        }

        // Remove losses from the recovery window, while accounting for a potential
        // integer underflow.
        if self.recovery_window >= bytes_lost {
            self.recovery_window -= bytes_lost;
        } else {
            // k_max_segment_size = current_mtu
            self.recovery_window = self.current_mtu;
        }
        // In CONSERVATION mode, just subtracting losses is sufficient.  In GROWTH,
        // release additional |bytes_acked| to achieve a slow-start-like behavior.
        if self.recovery_state == RecoveryState::Growth {
            self.recovery_window += bytes_acked;
        }

        // Sanity checks.  Ensure that we always allow to send at least an MSS or
        // |bytes_acked| in response, whichever is larger.
        self.recovery_window = self
            .recovery_window
            .max(in_flight + bytes_acked)
            .max(self.min_cwnd);
    }

    fn maybe_reenter_startup(&mut self, app_limited: bool) {
        // Only long-RTT WAN links (>= 20 ms) need Startup re-entry to recover from
        // a decayed ProbeBw estimate; on low-RTT metro/LAN links ProbeBw's 1.25x
        // cycle already doubles capacity in < 80 ms without risking 2.885x bursts
        // into egress policers.
        if app_limited
            || self.recovery_state.in_recovery()
            || self.round_lost_bytes > 0
            || self.round_loss_events > 0
            || self.min_rtt == Duration::ZERO
            || self.min_rtt == Duration::MAX
            || self.min_rtt < Duration::from_millis(20)
        {
            self.probe_bw_growth_rounds = 0;
            return;
        }
        let bw = self.max_bandwidth.get_estimate();
        let bdp = self
            .min_rtt
            .as_nanos()
            .saturating_mul(u128::from(bw))
            / 1_000_000_000;
        // Long-lived WAN tunnels can decay to a tiny ProbeBw bandwidth estimate
        // after a transient bottleneck or low-rate period, where 1.25x gain
        // cycling takes tens of seconds to recover. Re-enter Startup when clean
        // zero-loss traffic is trapped below init_cwnd on a WAN path, or when
        // ProbeBw observes sustained >= 20% zero-loss bandwidth growth.
        if bdp < u128::from(self.init_cwnd) && self.round_acked_bytes >= self.min_cwnd {
            self.is_at_full_bandwidth = false;
            self.bw_at_last_round = bw;
            self.round_wo_bw_gain = 0;
            self.probe_bw_prev_bw = bw;
            self.probe_bw_growth_rounds = 0;
            self.enter_startup_mode();
            return;
        }
        let target = (self.probe_bw_prev_bw as f64 * 1.20) as u64;
        if self.probe_bw_prev_bw > 0
            && bw >= target
            && self.round_acked_bytes >= self.init_cwnd
        {
            self.probe_bw_prev_bw = bw;
            self.probe_bw_growth_rounds = self.probe_bw_growth_rounds.saturating_add(1);
            if self.probe_bw_growth_rounds >= 2 {
                self.is_at_full_bandwidth = false;
                self.bw_at_last_round = bw;
                self.round_wo_bw_gain = 0;
                self.probe_bw_growth_rounds = 0;
                self.enter_startup_mode();
            }
        } else {
            self.probe_bw_prev_bw = bw;
            self.probe_bw_growth_rounds = 0;
        }
    }

    /// <https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control#section-4.3.2.2>
    fn check_if_full_bw_reached(&mut self, app_limited: bool, in_flight: u64) {
        let round_flight = self
            .round_acked_bytes
            .saturating_add(self.round_lost_bytes)
            .max(in_flight.saturating_add(self.round_lost_bytes));
        // Exit Startup immediately on severe policer/collapse loss (>= 10% of round
        // flight or >= K_STARTUP_FULL_LOSS_COUNT events with >= 8*MTU lost) even when
        // app_limited or when bursty policer refills inflate max_bandwidth. Keep the
        // threshold above normal 2-4% WAN background loss so long-RTT links finish
        // Startup growth before plateau checks run.
        let severe_startup_loss = self.round_lost_bytes >= 8 * self.current_mtu
            && (self.round_loss_events >= K_STARTUP_FULL_LOSS_COUNT
                || (round_flight >= self.init_cwnd
                    && u128::from(self.round_lost_bytes).saturating_mul(10)
                        > u128::from(round_flight)));
        if severe_startup_loss {
            self.is_at_full_bandwidth = true;
            return;
        }
        if app_limited {
            return;
        }
        if self.cwnd <= self.init_cwnd {
            // The path has not been probed beyond the initial flight.
            return;
        }
        if self.min_rtt > Duration::ZERO && self.min_rtt < Duration::MAX {
            let bdp = (self
                .min_rtt
                .as_nanos()
                .saturating_mul(u128::from(self.max_bandwidth.get_estimate())))
                / 1_000_000_000;
            if bdp < u128::from(self.init_cwnd) {
                return;
            }
        }
        let target = (self.bw_at_last_round as f64 * K_STARTUP_GROWTH_TARGET as f64) as u64;
        let bw = self.max_bandwidth.get_estimate();
        if bw >= target {
            self.bw_at_last_round = bw;
            self.round_wo_bw_gain = 0;
            self.ack_aggregation.max_ack_height.reset();
            return;
        }

        self.round_wo_bw_gain += 1;
        let sustained_startup_loss = self.round_loss_events >= K_STARTUP_FULL_LOSS_COUNT
            || (self.round_lost_bytes > self.current_mtu
                && u128::from(self.round_lost_bytes).saturating_mul(50)
                    > u128::from(round_flight));
        if self.round_wo_bw_gain >= K_ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP as u64
            || sustained_startup_loss
        {
            self.is_at_full_bandwidth = true;
        }
    }
}

impl Controller for Bbr {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        // A fresh connection has no stale RTT measurement to probe.
        self.probe_rtt_last_started_at.get_or_insert(now);
        self.max_sent_packet_number = last_packet_number;
        // RTT probing reduces offered load. Its delivery rate is not a path limit.
        self.max_bandwidth.on_sent(
            now, bytes, self.mode == Mode::ProbeRtt || self.app_limited_until.is_some(),
        );
    }

    fn on_app_limited(&mut self) {
        // Keep the marker until delivery passes the flight that ended the backlog.
        self.app_limited_until = Some(self.max_sent_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.max_bandwidth
            .on_ack(now, sent, bytes, self.round_count, app_limited);
        self.acked_bytes += bytes;
        self.smoothed_rtt = rtt.get();
        let sample_rtt = rtt.latest();
        let expired = self.is_min_rtt_expired(now, app_limited);
        if expired || sample_rtt <= self.min_rtt {
            self.min_rtt = sample_rtt;
            if !expired {
                self.probe_rtt_last_started_at = Some(now);
            }
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let bytes_acked = self.max_bandwidth.bytes_acked_this_window();
        self.round_acked_bytes = self.round_acked_bytes.saturating_add(bytes_acked);
        let previous_mode = self.mode;
        let excess_acked = self.ack_aggregation.update_ack_aggregation_bytes(
            bytes_acked,
            now,
            self.round_count,
            self.max_bandwidth.get_estimate(),
        );
        self.max_bandwidth
            .end_acks(self.round_count, in_flight);
        if let Some(largest_acked_packet) = largest_packet_num_acked {
            self.max_acked_packet_number = largest_acked_packet;
            if self.app_limited_until.is_some_and(|last| largest_acked_packet > last) {
                self.app_limited_until = None;
            }
        }

        let mut is_round_start = false;
        if bytes_acked > 0 {
            is_round_start =
                self.max_acked_packet_number > self.current_round_trip_end_packet_number;
            if is_round_start {
                self.current_round_trip_end_packet_number = self.max_sent_packet_number;
                self.round_count += 1;
            }
        }

        self.update_recovery_state(is_round_start);

        if self.mode == Mode::ProbeBw {
            self.update_gain_cycle_phase(now, in_flight);
        }

        if is_round_start {
            if !self.is_at_full_bandwidth {
                self.check_if_full_bw_reached(app_limited, in_flight);
            } else if self.mode == Mode::ProbeBw {
                self.maybe_reenter_startup(app_limited);
            }
            self.round_loss_events = 0;
            self.round_lost_bytes = 0;
            self.round_acked_bytes = 0;
        }

        self.maybe_exit_startup_or_drain(now, in_flight);

        self.maybe_enter_or_exit_probe_rtt(now, is_round_start, in_flight, app_limited);

        // After the model is updated, recalculate the pacing rate and congestion window.
        self.calculate_pacing_rate();
        self.calculate_cwnd(bytes_acked, excess_acked);
        self.calculate_recovery_window(bytes_acked, self.loss_state.lost_bytes, in_flight);

        self.prev_in_flight_count = in_flight;
        self.loss_state.reset();
        if self.mode != previous_mode {
            tracing::debug!(target: "quinn_proto::congestion::bbr",
                ?previous_mode, mode = ?self.mode, min_rtt_us = self.min_rtt.as_micros(),
                bandwidth_bytes_per_second = self.max_bandwidth.get_estimate(),
                pacing_bytes_per_second = self.pacing_rate, cwnd = self.window(),
                "BBR mode changed");
        }
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.loss_state.lost_bytes += lost_bytes;
        if lost_bytes > 0 {
            self.round_loss_events = self.round_loss_events.saturating_add(1);
            self.round_lost_bytes = self.round_lost_bytes.saturating_add(lost_bytes);
        }
        self.max_bandwidth.on_loss(lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = new_mtu as u64;
        self.min_cwnd = calculate_min_window(self.current_mtu);
        self.init_cwnd = self.config.initial_window.max(self.min_cwnd);
        self.cwnd = self.cwnd.max(self.min_cwnd);
    }

    fn window(&self) -> u64 {
        if self.mode == Mode::ProbeRtt {
            return self.get_probe_rtt_cwnd();
        } else if self.recovery_state.in_recovery() && self.mode != Mode::Startup {
            return self.cwnd.min(self.recovery_window);
        }
        self.cwnd
    }

    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: None,
            pacing_rate: Some(self.pacing_rate.saturating_mul(8)),
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.config.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Configuration for the [`Bbr`] congestion controller
#[derive(Debug, Clone)]
pub struct BbrConfig {
    initial_window: u64,
}

impl BbrConfig {
    /// Default limit on the amount of outstanding data in bytes.
    ///
    /// Recommended value: `min(10 * max_datagram_size, max(2 * max_datagram_size, 14720))`
    pub fn initial_window(&mut self, value: u64) -> &mut Self {
        self.initial_window = value;
        self
    }
}

impl Default for BbrConfig {
    fn default() -> Self {
        Self {
            initial_window: K_INITIAL_CONGESTION_WINDOW * BASE_DATAGRAM_SIZE,
        }
    }
}

impl ControllerFactory for BbrConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Bbr::new(self, current_mtu))
    }
}

#[derive(Debug, Default, Copy, Clone)]
struct AckAggregationState {
    max_ack_height: MinMax,
    aggregation_epoch_start_time: Option<Instant>,
    aggregation_epoch_bytes: u64,
}

impl AckAggregationState {
    fn update_ack_aggregation_bytes(
        &mut self,
        newly_acked_bytes: u64,
        now: Instant,
        round: u64,
        max_bandwidth: u64,
    ) -> u64 {
        // Compute how many bytes are expected to be delivered, assuming max
        // bandwidth is correct.
        let expected_bytes_acked = (u128::from(max_bandwidth).saturating_mul(
            now.saturating_duration_since(self.aggregation_epoch_start_time.unwrap_or(now))
                .as_nanos(),
        ) / 1_000_000_000)
            .min(u128::from(u64::MAX)) as u64;

        // Reset the current aggregation epoch as soon as the ack arrival rate is
        // less than or equal to the max bandwidth.
        if self.aggregation_epoch_bytes <= expected_bytes_acked {
            // Reset to start measuring a new aggregation epoch.
            self.aggregation_epoch_bytes = newly_acked_bytes;
            self.aggregation_epoch_start_time = Some(now);
            return 0;
        }

        // Compute how many extra bytes were delivered vs max bandwidth.
        // Include the bytes most recently acknowledged to account for stretch acks.
        self.aggregation_epoch_bytes += newly_acked_bytes;
        let diff = self.aggregation_epoch_bytes - expected_bytes_acked;
        self.max_ack_height.update_max(round, diff);
        diff
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum Mode {
    // Startup phase of the connection.
    Startup,
    // After achieving the highest possible bandwidth during the startup, lower
    // the pacing rate in order to drain the queue.
    Drain,
    // Cruising mode.
    ProbeBw,
    // Temporarily slow down sending in order to empty the buffer and measure
    // the real minimum RTT.
    ProbeRtt,
}

// Indicates how the congestion control limits the amount of bytes in flight.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum RecoveryState {
    // Do not limit.
    NotInRecovery,
    // Allow an extra outstanding byte for each byte acknowledged.
    Conservation,
    // Allow two extra outstanding bytes for each byte acknowledged (slow
    // start).
    Growth,
}

impl RecoveryState {
    pub(super) fn in_recovery(&self) -> bool {
        !matches!(self, Self::NotInRecovery)
    }
}

#[derive(Debug, Clone, Default)]
struct LossState {
    lost_bytes: u64,
}

impl LossState {
    pub(super) fn reset(&mut self) {
        self.lost_bytes = 0;
    }

    pub(super) fn has_losses(&self) -> bool {
        self.lost_bytes != 0
    }
}

fn calculate_min_window(current_mtu: u64) -> u64 {
    4 * current_mtu
}

// The gain used for the STARTUP, equal to 2/ln(2).
const K_DEFAULT_HIGH_GAIN: f32 = 2.885;
// The newly derived CWND gain for STARTUP, 2.
const K_DERIVED_HIGH_CWNDGAIN: f32 = 2.0;
// The cycle of gains used during the ProbeBw stage.
const K_PACING_GAIN: [f32; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

const K_STARTUP_GROWTH_TARGET: f32 = 1.25;
const K_ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP: u8 = 3;
const K_STARTUP_FULL_LOSS_COUNT: u64 = 8;

// Start with the recommended ten datagrams before measuring path capacity.
const K_INITIAL_CONGESTION_WINDOW: u64 = 10;
// Minimum congestion window (in packets) on a healthy, zero-loss path outside
// ProbeRtt and loss recovery. Keeps cwnd strictly above delayed-ACK thresholds
// (e.g. ack_eliciting_threshold = 8 -> 9 packets) on low-RTT paths where BDP is small.
const K_NON_LOSS_MIN_CWND_PACKETS: u64 = 16;

const PROBE_RTT_BASED_ON_BDP: bool = true;
const DRAIN_TO_TARGET: bool = true;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_limited_flight_keeps_its_send_time_state() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        controller.min_rtt = Duration::from_millis(1);
        let now = Instant::now();
        controller.on_sent(now, 100_000, 1);
        controller.max_bandwidth.on_ack(now + Duration::from_millis(1), now, 100_000, 0, false);
        controller.on_end_acks(now + Duration::from_millis(1), 0, false, Some(1));
        let bandwidth = controller.max_bandwidth.get_estimate();
        controller.on_app_limited();
        let sent = now + Duration::from_millis(2);
        controller.on_sent(sent, 1200, 2);
        controller.round_count = 20;
        controller.max_bandwidth.on_ack(sent + Duration::from_millis(10), sent, 1200, 20, false);
        controller.on_end_acks(sent + Duration::from_millis(10), 0, false, Some(2));
        assert_eq!(controller.max_bandwidth.get_estimate(), bandwidth);
        assert!(controller.app_limited_until.is_none());
    }

    #[test]
    fn rtt_probe_does_not_reduce_the_bandwidth_estimate() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let rtt = Duration::from_millis(1);
        controller.min_rtt = rtt;
        let mut now = Instant::now();
        controller.on_sent(now, 100_000, 1);
        controller.max_bandwidth.on_ack(now + rtt, now, 100_000, 0, false);
        controller.on_end_acks(now + rtt, 0, false, Some(1));
        let bandwidth = controller.max_bandwidth.get_estimate();
        controller.is_at_full_bandwidth = true;
        controller.mode = Mode::ProbeRtt;
        controller.exit_probe_rtt_at = Some(now + Duration::from_millis(200));
        for pn in 2..32 {
            now += rtt;
            let bytes = controller.window();
            controller.on_sent(now, bytes, pn);
            controller.max_bandwidth.on_ack(now + rtt, now, bytes, pn, false);
            controller.on_end_acks(now + rtt, 0, false, Some(pn));
        }
        assert_eq!(controller.max_bandwidth.get_estimate(), bandwidth);
        now += rtt;
        controller.on_sent(now, 1200, 32);
        controller.enter_probe_bandwidth_mode(now);
        controller.max_bandwidth.on_ack(now + rtt, now, 1200, 32, false);
        controller.on_end_acks(now + rtt, 0, false, Some(32));
        assert_eq!(controller.mode, Mode::ProbeBw);
        assert_eq!(controller.max_bandwidth.get_estimate(), bandwidth);
    }

    #[test]
    fn probe_rtt_exit_marks_the_refill_flight_as_application_limited() {
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let rtt = Duration::from_millis(1);
        let start = Instant::now();
        bbr.min_rtt = rtt;
        bbr.on_sent(start, 100_000, 1);
        bbr.max_bandwidth.on_ack(start + rtt, start, 100_000, 0, false);
        bbr.on_end_acks(start + rtt, 0, false, Some(1));
        let bandwidth = bbr.max_bandwidth.get_estimate();
        bbr.is_at_full_bandwidth = true;
        bbr.mode = Mode::ProbeRtt;
        bbr.probe_rtt_last_started_at = Some(start);
        bbr.exit_probe_rtt_at = Some(start + Duration::from_millis(200));
        // The ten-round max filter is old when the 200 ms probe completes.
        bbr.round_count = 30;
        let probe = start + Duration::from_millis(200);
        bbr.on_sent(probe, 1200, 2);
        bbr.max_bandwidth.on_ack(probe + rtt, probe, 1200, 30, false);
        bbr.on_end_acks(probe + rtt, 0, false, Some(2));
        assert_eq!(bbr.mode, Mode::ProbeBw);
        let refill = probe + rtt * 2;
        bbr.on_sent(refill, 1200, 3);
        bbr.max_bandwidth.on_ack(refill + rtt, refill, 1200, 31, false);
        bbr.on_end_acks(refill + rtt, 0, false, Some(3));
        assert_eq!(bbr.max_bandwidth.get_estimate(), bandwidth,
            "a probe-limited refill sample must not replace the path estimate");
        assert!(bbr.app_limited_until.is_none(), "the protected flight must end");
        // Real, sustained lower delivery must still replace the old path model.
        for packet in 4..30 {
            let sent = refill + Duration::from_millis((packet - 3) * 10);
            bbr.on_sent(sent, 1200, packet);
            bbr.max_bandwidth.on_ack(sent + rtt, sent, 1200, 31 + packet, false);
            bbr.on_end_acks(sent + rtt, 0, false, Some(packet));
        }
        assert!(bbr.max_bandwidth.get_estimate() < bandwidth);
    }

    #[test]
    fn startup_window_stops_growing_past_its_target() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        controller.min_rtt = Duration::from_millis(1);
        controller.cwnd = 1_000_000;
        controller.acked_bytes = controller.init_cwnd;
        controller.calculate_cwnd(1200, 0);
        assert_eq!(controller.window(), 1_000_000);
    }

    #[test]
    fn delayed_ack_does_not_freeze_startup_at_the_initial_window() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        controller.min_rtt = Duration::from_millis(80);
        let sent = Instant::now();
        let acked = sent + Duration::from_millis(600);
        let flight = controller.initial_window();
        controller.on_sent(sent, flight, 1);
        controller
            .max_bandwidth
            .on_ack(acked, sent, flight, 0, false);
        controller.on_end_acks(acked, 0, false, Some(1));
        assert_eq!(controller.mode, Mode::Startup);
        assert!(!controller.is_at_full_bandwidth);
        assert!(controller.window() > flight);
        assert_eq!(controller.max_bandwidth.get_estimate(), 20_000);
    }

    #[test]
    fn first_flight_starts_the_probe_interval() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        controller.min_rtt = Duration::from_millis(1);
        let sent = Instant::now();
        let acked = sent + Duration::from_millis(1);
        controller.on_sent(sent, 1200, 1);
        controller.max_bandwidth.on_ack(acked, sent, 1200, 0, false);
        controller.on_end_acks(acked, 0, false, Some(1));
        assert_eq!(controller.mode, Mode::Startup);
        assert!(controller.window() >= controller.initial_window());

        let sent = acked + Duration::from_secs(11);
        let acked = sent + Duration::from_millis(1);
        controller.on_sent(sent, 1200, 2);
        controller.max_bandwidth.on_ack(acked, sent, 1200, 1, false);
        controller.on_end_acks(acked, 0, false, Some(2));
        assert_eq!(controller.mode, Mode::ProbeRtt);
    }

    #[test]
    fn sub_microsecond_min_rtt_does_not_truncate_bdp_to_zero() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1452);
        let rtt = Duration::from_nanos(500);
        let now = Instant::now();
        controller.min_rtt = rtt;
        // 500_000 B delivered in 500 ns => 1 TB/s bandwidth; BDP = 500_000 B.
        controller.on_sent(now, 500_000, 1);
        controller.max_bandwidth.on_ack(now + rtt, now, 500_000, 0, false);
        controller.on_end_acks(now + rtt, 0, false, Some(1));
        assert!(controller.get_target_cwnd(2.0) >= 900_000);
    }

    #[test]
    fn initial_pacing_rate_in_startup_includes_high_gain() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1452);
        let rtt_dur = Duration::from_millis(10);
        let mut rtt = RttEstimator::new(Duration::from_millis(333));
        rtt.update(Duration::ZERO, rtt_dur);
        let now = Instant::now();
        controller.on_sent(now, 1452, 1);
        controller.on_ack(now + rtt_dur, now, 1452, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 0, false, Some(1));

        let expected_base =
            BandwidthEstimation::bw_from_delta(controller.init_cwnd, rtt_dur).unwrap();
        let expected = (expected_base as f64 * K_DEFAULT_HIGH_GAIN as f64) as u64;
        assert_eq!(controller.pacing_rate, expected);
    }

    #[test]
    fn single_loss_does_not_exit_startup_but_sustained_loss_does() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let rtt_dur = Duration::from_millis(10);
        let mut rtt = RttEstimator::new(rtt_dur);
        rtt.update(Duration::ZERO, rtt_dur);
        let mut now = Instant::now();
        controller.cwnd = 200_000;

        // Round 1: establish baseline bandwidth above init_cwnd BDP (20 MB/s => 200 KB BDP).
        controller.on_sent(now, 200_000, 1);
        controller.on_ack(now + rtt_dur, now, 200_000, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 0, false, Some(1));
        assert_eq!(controller.mode, Mode::Startup);

        // Round 2: same bandwidth (no growth) + a SINGLE lost packet (1200 B = 0.6%) must NOT exit Startup.
        now += rtt_dur;
        controller.on_sent(now, 200_000, 2);
        controller.on_congestion_event(now + rtt_dur, now, false, 1200);
        controller.on_ack(now + rtt_dur, now, 198_800, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 0, false, Some(2));
        assert_eq!(controller.mode, Mode::Startup);
        assert!(!controller.is_at_full_bandwidth);

        // Round 3: sustained loss (> 2% of flight, e.g. 6000 B out of 200_000 B = 3%) MUST exit Startup.
        now += rtt_dur;
        controller.on_sent(now, 200_000, 3);
        controller.on_congestion_event(now + rtt_dur, now, false, 6_000);
        controller.on_ack(now + rtt_dur, now, 194_000, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 100_000, false, Some(3));
        assert!(controller.is_at_full_bandwidth);
        assert_ne!(controller.mode, Mode::Startup);
    }

    #[test]
    fn eight_loss_events_in_one_round_exits_startup() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let rtt_dur = Duration::from_millis(10);
        let mut rtt = RttEstimator::new(rtt_dur);
        rtt.update(Duration::ZERO, rtt_dur);
        let mut now = Instant::now();
        controller.cwnd = 2_000_000;

        // Round 1: establish large BDP so 8 * 1200 B (< 0.5%) only triggers via event count.
        controller.on_sent(now, 2_000_000, 1);
        controller.on_ack(now + rtt_dur, now, 2_000_000, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 0, false, Some(1));
        assert_eq!(controller.mode, Mode::Startup);

        // Round 2: 8 distinct single-packet loss events (< 0.5% of flight) in one round.
        now += rtt_dur;
        controller.on_sent(now, 2_000_000, 10);
        for _ in 0..8 {
            controller.on_congestion_event(now + rtt_dur, now, false, 1200);
        }
        controller.on_ack(now + rtt_dur, now, 1_990_400, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 1_000_000, false, Some(10));
        assert!(controller.is_at_full_bandwidth);
        assert_ne!(controller.mode, Mode::Startup);
    }

    #[test]
    fn fresh_min_rtt_refreshes_probe_timestamp_and_expiry_tracks_latest_rtt() {
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        let mut rtt = RttEstimator::new(Duration::from_millis(333));
        let start = Instant::now();

        // Initial RTT = 5 ms.
        rtt.update(Duration::ZERO, Duration::from_millis(5));
        controller.on_sent(start, 20_000, 1);
        controller.on_ack(start + Duration::from_millis(5), start, 20_000, false, &rtt);
        controller.on_end_acks(start + Duration::from_millis(5), 0, false, Some(1));
        assert_eq!(controller.min_rtt, Duration::from_millis(5));
        assert_eq!(controller.mode, Mode::Startup);

        // At t = 6s, fresh 5 ms RTT refreshes `probe_rtt_last_started_at`.
        let t6 = start + Duration::from_secs(6);
        rtt.update(Duration::ZERO, Duration::from_millis(5));
        controller.on_sent(t6, 20_000, 2);
        controller.on_ack(t6 + Duration::from_millis(5), t6, 20_000, false, &rtt);
        controller.on_end_acks(t6 + Duration::from_millis(5), 0, false, Some(2));
        assert_eq!(controller.probe_rtt_last_started_at, Some(t6 + Duration::from_millis(5)));

        // At t = 11s (5s after refresh, 11s after start), must NOT enter ProbeRtt.
        let t11 = start + Duration::from_secs(11);
        rtt.update(Duration::ZERO, Duration::from_millis(6));
        controller.on_sent(t11, 20_000, 3);
        controller.on_ack(t11 + Duration::from_millis(6), t11, 20_000, false, &rtt);
        controller.on_end_acks(t11 + Duration::from_millis(6), 0, false, Some(3));
        assert_ne!(controller.mode, Mode::ProbeRtt);

        // At t = 17s (> 10s after t = 6s refresh), route RTT increased to 25 ms.
        // Expired min_rtt must update to rtt.latest() (25 ms), NOT rtt.min() (5 ms), and enter ProbeRtt.
        let t17 = start + Duration::from_secs(17);
        rtt.update(Duration::ZERO, Duration::from_millis(25));
        assert_eq!(rtt.min(), Duration::from_millis(5));
        assert_eq!(rtt.latest(), Duration::from_millis(25));
        controller.on_sent(t17, 20_000, 4);
        controller.on_ack(t17 + Duration::from_millis(25), t17, 20_000, false, &rtt);
        controller.on_end_acks(t17 + Duration::from_millis(25), 0, false, Some(4));
        assert_eq!(controller.min_rtt, Duration::from_millis(25));
        assert_eq!(controller.mode, Mode::ProbeRtt);
    }

    #[test]
    fn low_rtt_zero_loss_probe_bw_floors_cwnd_while_probe_rtt_and_recovery_drop_to_min() {
        const MTU: u16 = 1452;
        const MTU_U64: u64 = MTU as u64;
        let mut controller = Bbr::new(Arc::new(BbrConfig::default()), MTU);
        let rtt_dur = Duration::from_micros(50);
        let mut rtt = RttEstimator::new(rtt_dur);
        rtt.update(Duration::ZERO, rtt_dur);
        let mut now = Instant::now();

        // Establish 50 us min_rtt and 100 MB/s bandwidth => BDP = 5_000 B.
        // Without the non-loss floor, 2 * BDP = 10_000 B (< 9 * 1452 = 13_068 B).
        controller.on_sent(now, 5_000, 1);
        controller.on_ack(now + rtt_dur, now, 5_000, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 0, false, Some(1));
        assert_eq!(controller.min_rtt, rtt_dur);
        assert_eq!(controller.get_target_cwnd(2.0), 10_000);

        // Enter ProbeBw from a larger startup window and run zero-loss rounds.
        controller.is_at_full_bandwidth = true;
        controller.cwnd = 100_000;
        controller.enter_probe_bandwidth_mode(now + rtt_dur);
        let mut pn = 2u64;
        for _ in 0..4 {
            now += Duration::from_millis(1);
            controller.on_sent(now, 5_000, pn);
            controller.on_ack(now + rtt_dur, now, 5_000, false, &rtt);
            controller.on_end_acks(now + rtt_dur, 0, false, Some(pn));
            assert_eq!(controller.mode, Mode::ProbeBw);
            assert!(!controller.recovery_state.in_recovery());
            assert!(
                controller.window() >= 16 * MTU_U64,
                "expected ProbeBw window >= {}, got {}",
                16 * MTU_U64,
                controller.window()
            );
            pn += 1;
        }

        // Expire min_rtt (> 10s) to enter ProbeRtt; window must drop to min_cwnd (4 * MTU).
        now += Duration::from_secs(11);
        controller.on_sent(now, MTU_U64, pn);
        controller.on_ack(now + rtt_dur, now, MTU_U64, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 0, false, Some(pn));
        assert_eq!(controller.mode, Mode::ProbeRtt);
        assert_eq!(controller.window(), 4 * MTU_U64);
        pn += 1;

        // Exit ProbeRtt after 200 ms; ProbeBw window must return to >= 16 * MTU.
        now += Duration::from_millis(250);
        controller.on_sent(now, MTU_U64, pn);
        controller.on_ack(now + rtt_dur, now, MTU_U64, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 0, false, Some(pn));
        assert_eq!(controller.mode, Mode::ProbeBw);
        assert!(controller.window() >= 16 * MTU_U64);
        pn += 1;

        // Active loss recovery must still clamp window via recovery_window (down to min_cwnd).
        now += Duration::from_millis(1);
        let first_in_loss_flight = pn;
        controller.on_sent(now, 4 * MTU_U64, first_in_loss_flight);
        pn += 1;
        controller.on_sent(now, 2 * MTU_U64, pn);
        controller.on_congestion_event(now + rtt_dur, now, false, 2 * MTU_U64);
        controller.on_ack(now + rtt_dur, now, MTU_U64, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 3 * MTU_U64, false, Some(first_in_loss_flight));
        assert!(controller.recovery_state.in_recovery());
        assert_eq!(controller.window(), 4 * MTU_U64);
        pn += 1;

        // Once loss recovery completes with zero losses, window restores to >= 16 * MTU.
        now += Duration::from_millis(1);
        controller.on_sent(now, MTU_U64, pn);
        controller.on_ack(now + rtt_dur, now, MTU_U64, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 0, false, Some(pn));
        assert!(!controller.recovery_state.in_recovery());
        assert!(controller.window() >= 16 * MTU_U64);
    }

    #[test]
    fn wan_probe_bw_reenters_startup_when_trapped_below_init_cwnd_or_growing_cleanly() {
        const MTU: u16 = 1452;
        let mut config = BbrConfig::default();
        config.initial_window(38_400);
        let mut controller = Bbr::new(Arc::new(config), MTU);
        let rtt_dur = Duration::from_millis(100);
        let mut rtt = RttEstimator::new(rtt_dur);
        rtt.update(Duration::ZERO, rtt_dur);
        let mut now = Instant::now();

        // Simulate a long-lived 100 ms WAN tunnel stuck in ProbeBw at 100 KB/s (BDP = 10 KB < 38.4 KB).
        controller.is_at_full_bandwidth = true;
        controller.min_rtt = rtt_dur;
        controller.on_sent(now, 10_000, 1);
        controller.on_ack(now + rtt_dur, now, 10_000, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 0, false, Some(1));
        controller.enter_probe_bandwidth_mode(now + rtt_dur);
        assert_eq!(controller.mode, Mode::ProbeBw);

        // Next zero-loss non-app-limited round delivering >= min_cwnd must re-enter Startup.
        now += rtt_dur;
        controller.on_sent(now, 10_000, 2);
        controller.on_ack(now + rtt_dur, now, 10_000, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 10_000, false, Some(2));
        assert_eq!(controller.mode, Mode::Startup);
        assert!(!controller.is_at_full_bandwidth);

        // Simulate ProbeBw at 2 MB/s (BDP = 200 KB > init_cwnd) discovering clean >= 20% growth
        // across two consecutive zero-loss rounds -> re-enters Startup instead of 25s linear climb.
        now += rtt_dur;
        controller.on_sent(now, 200_000, 3);
        controller.on_ack(now + rtt_dur, now, 200_000, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 200_000, false, Some(3));
        controller.is_at_full_bandwidth = true;
        controller.enter_probe_bandwidth_mode(now + rtt_dur);
        assert_eq!(controller.mode, Mode::ProbeBw);

        now += rtt_dur;
        controller.on_sent(now, 250_000, 4);
        controller.on_ack(now + rtt_dur, now, 250_000, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 250_000, false, Some(4));
        assert_eq!(controller.mode, Mode::ProbeBw);

        now += rtt_dur;
        controller.on_sent(now, 320_000, 5);
        controller.on_ack(now + rtt_dur, now, 320_000, false, &rtt);
        controller.on_end_acks(now + rtt_dur, 320_000, false, Some(5));
        assert_eq!(controller.mode, Mode::Startup);
        assert!(!controller.is_at_full_bandwidth);
    }

    #[test]
    fn startup_exits_on_sustained_loss_even_when_app_limited_and_low_rtt_stays_in_probe_bw() {
        const MTU: u16 = 1452;
        let mut config = BbrConfig::default();
        config.initial_window(38_400);
        let mut controller = Bbr::new(Arc::new(config), MTU);
        let rtt_dur = Duration::from_millis(2);
        let mut rtt = RttEstimator::new(rtt_dur);
        rtt.update(Duration::ZERO, rtt_dur);
        let mut now = Instant::now();

        // Inflated Startup cwnd causes app_limited=true while a 500 Mbps policer drops 25%.
        controller.min_rtt = rtt_dur;
        controller.cwnd = 1_500_000;
        controller.on_sent(now, 120_000, 1);
        controller.on_congestion_event(now + rtt_dur, now, false, 30_000);
        controller.on_ack(now + rtt_dur, now, 90_000, true, &rtt);
        controller.on_end_acks(now + rtt_dur, 0, true, Some(1));
        assert!(controller.is_at_full_bandwidth);
        assert_ne!(controller.mode, Mode::Startup);

        // Once in ProbeBw on a 2 ms link, short >=20% bandwidth bursts must NOT
        // re-enter 2.885x Startup (ProbeBw's 1.25x cycle already adapts in milliseconds).
        now += rtt_dur;
        controller.enter_probe_bandwidth_mode(now);
        assert_eq!(controller.mode, Mode::ProbeBw);
        for (pn, bytes) in [(2_u64, 100_000_u64), (3, 140_000), (4, 190_000)] {
            now += rtt_dur;
            controller.on_sent(now, bytes, pn);
            controller.on_ack(now + rtt_dur, now, bytes, false, &rtt);
            controller.on_end_acks(now + rtt_dur, bytes, false, Some(pn));
            assert_eq!(controller.mode, Mode::ProbeBw);
        }

        // Normal 3% background loss on a 100 ms WAN link while Startup bandwidth is
        // still climbing must NOT prematurely abort Startup.
        let mut wan = Bbr::new(Arc::new(BbrConfig { initial_window: 38_400 }), MTU);
        let wan_rtt_dur = Duration::from_millis(100);
        let mut wan_rtt = RttEstimator::new(wan_rtt_dur);
        wan_rtt.update(Duration::ZERO, wan_rtt_dur);
        wan.min_rtt = wan_rtt_dur;
        wan.cwnd = 200_000;
        let mut t = Instant::now();
        wan.on_sent(t, 100_000, 1);
        wan.on_ack(t + wan_rtt_dur, t, 100_000, false, &wan_rtt);
        wan.on_end_acks(t + wan_rtt_dur, 100_000, false, Some(1));
        t += wan_rtt_dur;
        wan.on_sent(t, 160_000, 2);
        wan.on_congestion_event(t + wan_rtt_dur, t, false, 4 * u64::from(MTU));
        wan.on_ack(t + wan_rtt_dur, t, 154_000, false, &wan_rtt);
        wan.on_end_acks(t + wan_rtt_dur, 154_000, false, Some(2));
        assert_eq!(wan.mode, Mode::Startup);
        assert!(!wan.is_at_full_bandwidth);
    }

    #[test]
    fn low_rtt_probe_bw_avoids_cwnd_and_drain_starvation_with_delayed_ack_turnaround() {
        const MTU: u16 = 1452;
        let mut config = BbrConfig::default();
        config.initial_window(38_400);
        let mut controller = Bbr::new(Arc::new(config), MTU);

        // Simulate two low-RTT Linux peers: jitter-low min_rtt = 1.1 ms, actual turnaround
        // (with 1 ms delayed-ACK / host scheduling) = 2.2 ms, starting at 200 Mbps (25 MB/s).
        let min_rtt = Duration::from_micros(1_100);
        let actual_rtt = Duration::from_micros(2_200);
        let mut rtt = RttEstimator::new(actual_rtt);
        rtt.update(Duration::ZERO, actual_rtt);
        let mut now = Instant::now();

        controller.min_rtt = min_rtt;
        controller.smoothed_rtt = actual_rtt;
        controller.is_at_full_bandwidth = true;
        // Seed bandwidth at 25 MB/s (200 Mbps) over 2.2 ms = 55 KB per round.
        controller.on_sent(now, 55_000, 1);
        controller.on_ack(now + actual_rtt, now, 55_000, false, &rtt);
        controller.on_end_acks(now + actual_rtt, 55_000, false, Some(1));
        now += actual_rtt;
        controller.enter_probe_bandwidth_mode(now);

        // cwnd must exceed 1.25 * 25 MB/s * 2.2 ms = 68.75 KB so ProbeUp is never CWND-starved,
        // and DRAIN_TO_TARGET must exit 0.75x drain cleanly rather than staying trapped.
        let mut pn = 2_u64;
        for _ in 0..40 {
            let rate = controller.pacing_rate.max(25_000_000);
            let pace_bytes = ((rate as f64) * actual_rtt.as_secs_f64()) as u64;
            let flight = pace_bytes.min(controller.window()).min(137_500); // 500 Mbps link cap
            controller.on_sent(now, flight, pn);
            now += actual_rtt;
            controller.on_ack(now, now - actual_rtt, flight, false, &rtt);
            controller.on_end_acks(now, flight, false, Some(pn));
            pn += 1;
        }
        assert!(
            controller.max_bandwidth.get_estimate() >= 50_000_000,
            "expected ProbeBw to climb past 400 Mbps (50 MB/s), got {} B/s (cwnd={}, pacing={} B/s)",
            controller.max_bandwidth.get_estimate(),
            controller.window(),
            controller.pacing_rate,
        );
    }
}
