use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use crate::receive::Retention;
use bytes::{Bytes, BytesMut};
use thiserror::Error;
use tracing::{debug, trace};

use super::Connection;
use crate::{
    DatagramReceiveDropPolicy, Instant, TransportError,
    frame::Datagram,
};

/// API to control datagram traffic
pub struct Datagrams<'a> {
    pub(super) conn: &'a mut Connection,
}

/// Shared observation of the unsent DATAGRAM FIFO. No payload ownership crosses this interface.
#[derive(Debug, Default)]
pub struct DatagramQueueFeedback {
    // One atomic keeps delay and persistence from different observations from mixing.
    state: AtomicU64,
    congestions: AtomicU64,
}

impl DatagramQueueFeedback {
    /// Count persistent episodes so a blocked upstream flow can observe them after drain.
    pub fn congestion_events(&self) -> u64 {
        self.congestions.load(Ordering::Acquire)
    }

    /// Current head residence time, or zero when the FIFO is empty.
    pub fn sojourn(&self) -> std::time::Duration {
        self.snapshot().0
    }

    /// Whether head delay remained above the target for the configured interval.
    pub fn persistent(&self) -> bool {
        self.snapshot().1
    }

    /// Read residence time and persistence from one consistent observation.
    pub fn snapshot(&self) -> (std::time::Duration, bool) {
        let state = self.state.load(Ordering::Relaxed);
        (std::time::Duration::from_micros(state >> 1), state & 1 != 0)
    }
}

fn queue_byte_limit(rate: f64, target: std::time::Duration, mtu: u16, hard_limit: usize) -> usize {
    ((rate * target.as_secs_f64()) as usize)
        .max(3 * 64 * usize::from(mtu))
        .min(hard_limit)
}

impl Datagrams<'_> {
    /// Age admission rate samples before sending a batch after an idle period.
    pub fn refresh_send_rate(&mut self, now: Instant) {
        if self.conn.config.datagram_send_queue_time.is_some() {
            self.conn.datagrams.send_rate.update(now, 0.0);
        }
    }

    /// Observe head delay before admitting another complete packet group.
    pub fn refresh_send_queue(&mut self, now: Instant) {
        self.conn
            .datagrams
            .observe_send_queue(now, self.conn.config.datagram_send_queue_control);
    }

    /// Return shared FIFO delay feedback for upstream admission.
    pub fn queue_feedback(&self) -> Arc<DatagramQueueFeedback> {
        self.conn.datagrams.feedback.clone()
    }

    /// Return the configured maximum unsent residence time.
    pub fn max_send_time(&self) -> Option<std::time::Duration> {
        self.conn.config.datagram_send_max_time
    }

    /// Reserve capacity for all fragments of one application packet.
    pub fn can_send_group(&mut self, bytes: usize) -> bool {
        if self.conn.datagrams.feedback.persistent() {
            self.conn.datagrams.send_blocked = true;
            return false;
        }
        if bytes <= self.send_buffer_space()
            || (self.conn.datagrams.outgoing_total == 0
                && bytes <= self.conn.config.datagram_send_buffer_size)
        {
            true
        } else {
            self.conn.datagrams.send_blocked = true;
            false
        }
    }

    /// Count a complete application packet discarded by the external sender.
    pub fn record_expired_packet(&mut self, datagrams: usize, bytes: usize) {
        self.conn.datagrams.expired_packets += 1;
        self.conn.datagrams.expired_datagrams += datagrams as u64;
        self.conn.datagrams.expired_bytes += bytes as u64;
    }
    fn send_buffer_limit(&self) -> usize {
        let hard_limit = self.conn.config.datagram_send_buffer_size;
        let Some(target) = self.conn.config.datagram_send_queue_time else {
            return hard_limit;
        };
        let rate = self
            .conn
            .path
            .congestion
            .metrics()
            .pacing_rate
            .map(|bits| bits as f64 / 8.0)
            .unwrap_or_else(|| {
                self.conn.path.congestion.window() as f64
                    / self.conn.path.rtt.get().as_secs_f64().max(0.001)
            });
        queue_byte_limit(
            rate.max(self.conn.datagrams.send_rate.max),
            target,
            self.conn.path.current_mtu(),
            hard_limit,
        )
    }

    /// Wait for actual FIFO drain when queue-time admission is enabled.
    pub fn send_queue_drained(&mut self) -> bool {
        if self.conn.config.datagram_send_queue_time.is_none()
            || self.conn.datagrams.outgoing_total == 0
        {
            true
        } else {
            self.conn.datagrams.send_blocked = true;
            false
        }
    }
    /// Queue an unreliable, unordered datagram for immediate transmission
    ///
    /// If `drop` is true, previously queued datagrams which are still unsent may be discarded to
    /// make space for this datagram, in order of oldest to newest. If `drop` is false, and there
    /// isn't enough space due to previously queued datagrams, this function will return
    /// `SendDatagramError::Blocked`. `Event::DatagramsUnblocked` will be emitted once datagrams
    /// have been sent.
    ///
    /// Returns `Err` iff a `len`-byte datagram cannot currently be sent.
    pub fn send(&mut self, data: Bytes, drop: bool) -> Result<(), SendDatagramError> {
        self.send_with_deadline(data, drop, None, None, false, Instant::now())
    }

    /// Queue one fragment after its complete packet has passed capacity admission.
    pub fn send_with_deadline(
        &mut self,
        data: Bytes,
        drop: bool,
        deadline: Option<Instant>,
        group: Option<u64>,
        group_admitted: bool,
        queued_at: Instant,
    ) -> Result<(), SendDatagramError> {
        if self.conn.config.datagram_receive_buffer_size.is_none() {
            return Err(SendDatagramError::Disabled);
        }
        let max = self
            .max_size()
            .ok_or(SendDatagramError::UnsupportedByPeer)?;
        if data.len() > max {
            return Err(SendDatagramError::TooLarge);
        }
        let limit = self.send_buffer_limit();
        if drop {
            while self.conn.datagrams.outgoing_total > limit {
                let prev = self
                    .conn
                    .datagrams
                    .outgoing
                    .pop_front()
                    .expect("datagrams.outgoing_total desynchronized");
                trace!(len = prev.frame.data.len(), "dropping outgoing datagram");
                self.conn.datagrams.outgoing_total -= prev.frame.data.len();
            }
        } else if (self.conn.datagrams.feedback.persistent() && !group_admitted)
            || self.conn.datagrams.outgoing_total + data.len()
                > self.conn.config.datagram_send_buffer_size
            || (self.conn.datagrams.outgoing_total + data.len() > limit && !group_admitted)
        {
            self.conn.datagrams.send_blocked = true;
            return Err(SendDatagramError::Blocked(data));
        }
        self.conn.datagrams.outgoing_total += data.len();
        self.conn.datagrams.outgoing.push_back(OutgoingDatagram {
            frame: Datagram { data },
            deadline,
            group,
            queued_at,
        });
        Ok(())
    }

    /// Compute the maximum size of datagrams that may passed to `send_datagram`
    ///
    /// Returns `None` if datagrams are unsupported by the peer or disabled locally.
    ///
    /// This may change over the lifetime of a connection according to variation in the path MTU
    /// estimate. The peer can also enforce an arbitrarily small fixed limit, but if the peer's
    /// limit is large this is guaranteed to be a little over a kilobyte at minimum.
    ///
    /// Not necessarily the maximum size of received datagrams.
    pub fn max_size(&self) -> Option<usize> {
        // We use the conservative overhead bound for any packet number, reducing the budget by at
        // most 3 bytes, so that PN size fluctuations don't cause users sending maximum-size
        // datagrams to suffer avoidable packet loss.
        let max_frame_size = (self.conn.path.current_mtu() as usize)
            .saturating_sub(self.conn.predict_1rtt_overhead(None));
        let max_size = Datagram::max_payload_len(max_frame_size as u64);
        let limit = Datagram::max_payload_len(
            self.conn
                .peer_params
                .max_datagram_frame_size?
                .into_inner(),
        );
        Some(limit.min(max_size) as usize)
    }

    /// Receive an unreliable, unordered datagram
    pub fn recv(&mut self) -> Option<Bytes> {
        self.conn.datagrams.recv()
    }

    /// Receive mutable storage without freezing disjoint socket views.
    pub fn recv_mut(&mut self) -> Option<BytesMut> {
        self.conn.datagrams.pop().map(|data| match data {
            Payload::Mutable(data) => data,
            Payload::Shared(data) => data.into(),
        })
    }

    /// Bytes available in the outgoing datagram buffer
    ///
    /// When greater than zero, [`send`](Self::send)ing a datagram of at most this size is
    /// guaranteed not to cause older datagrams to be dropped.
    pub fn send_buffer_space(&self) -> usize {
        if self.conn.datagrams.feedback.persistent() {
            return 0;
        }
        self.send_buffer_limit()
            .saturating_sub(self.conn.datagrams.outgoing_total)
    }
}

#[derive(Default)]
pub(super) struct DatagramState {
    pub(super) send_rate: SendRate,
    pub(super) feedback: Arc<DatagramQueueFeedback>,
    above_since: Option<Instant>,
    pub(super) queue_sojourn_us: u64,
    pub(super) queue_dequeued: u64,
    pub(super) queue_congestions: u64,
    /// Payload bytes not yet delivered to the application.
    pub(super) recv_buffered: usize,
    recv_retained: usize,
    // Count the complete allocation once while any sibling remains queued.
    slot_refs: rustc_hash::FxHashMap<std::num::NonZeroUsize, usize>,
    incoming: VecDeque<ReceivedDatagram>,
    outgoing: VecDeque<OutgoingDatagram>,
    pub(super) outgoing_total: usize,
    pub(super) send_blocked: bool,
    pub(super) fast_send_blocked: bool,
    /// Payloads remain with the external sender until its next seal call.
    pub(super) fast_send_pending: bool,
    pub(super) expired_packets: u64,
    pub(super) expired_datagrams: u64,
    pub(super) expired_bytes: u64,
}

/// Retain recent rate peaks through congestion-controller drain and ProbeRTT.
#[derive(Default)]
pub(super) struct SendRate {
    buckets: [f64; 10],
    epoch: Option<Instant>,
    current: usize,
    max: f64,
}

impl SendRate {
    pub(super) fn update(&mut self, now: Instant, rate: f64) {
        let epoch = *self.epoch.get_or_insert(now);
        let steps = now.saturating_duration_since(epoch).as_millis() / 100;
        if steps != 0 {
            if steps >= self.buckets.len() as u128 {
                self.buckets.fill(0.0);
            } else {
                for _ in 0..steps {
                    self.current = (self.current + 1) % self.buckets.len();
                    self.buckets[self.current] = 0.0;
                }
            }
            self.epoch = Some(epoch + std::time::Duration::from_millis((steps * 100) as u64));
            self.max = self.buckets.iter().copied().fold(0.0, f64::max);
        }
        self.buckets[self.current] = self.buckets[self.current].max(rate);
        self.max = self.max.max(rate);
    }
}

struct OutgoingDatagram {
    frame: Datagram,
    deadline: Option<Instant>,
    group: Option<u64>,
    queued_at: Instant,
}

pub(super) enum Payload {
    Mutable(BytesMut),
    Shared(Bytes),
}

impl From<Datagram> for Payload {
    fn from(frame: Datagram) -> Self {
        Self::Shared(frame.data)
    }
}

impl AsRef<[u8]> for Payload {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Mutable(data) => data,
            Self::Shared(data) => data,
        }
    }
}

struct ReceivedDatagram {
    data: Payload,
    retention: Retention,
}

impl DatagramState {
    pub(super) fn observe_send_queue(
        &mut self,
        now: Instant,
        control: Option<(std::time::Duration, std::time::Duration)>,
    ) -> bool {
        let was_persistent = self.feedback.persistent();
        let delay = self
            .outgoing
            .front()
            .map_or(std::time::Duration::ZERO, |head| {
                now.saturating_duration_since(head.queued_at)
            });
        let persistent = if let Some((target, interval)) = control {
            if delay < target || self.outgoing.is_empty() {
                self.above_since = None;
                false
            } else {
                let since = self.above_since.get_or_insert(now);
                now.saturating_duration_since(*since) >= interval
            }
        } else {
            false
        };
        let micros = delay.as_micros().min((u64::MAX >> 1) as u128) as u64;
        self.feedback
            .state
            .store((micros << 1) | u64::from(persistent), Ordering::Relaxed);
        if persistent && !was_persistent {
            self.queue_congestions += 1;
            self.feedback.congestions.fetch_add(1, Ordering::Release);
        }
        was_persistent && !persistent
    }

    pub(super) fn next_queue_check(
        &self,
        control: Option<(std::time::Duration, std::time::Duration)>,
    ) -> Option<Instant> {
        let (target, interval) = control?;
        if self.feedback.persistent() {
            return None;
        }
        let head = self.outgoing.front()?;
        Some(
            self.above_since
                .map_or(head.queued_at + target, |since| since + interval),
        )
    }
    pub(super) fn is_send_empty(&self) -> bool {
        self.outgoing.is_empty()
    }

    pub(super) fn can_send(&self, max_size: usize) -> bool {
        self.outgoing
            .front()
            .is_some_and(|datagram| datagram.frame.size(true) <= max_size)
    }

    pub(super) fn next_expiry(&self) -> Option<Instant> {
        self.outgoing
            .iter()
            .filter_map(|datagram| datagram.deadline)
            .min()
    }

    pub(super) fn expire(&mut self, now: Instant) -> bool {
        if self.next_expiry().is_none_or(|deadline| now < deadline) {
            return false;
        }
        let before = self.outgoing_total;
        let mut last_group = None;
        self.outgoing.retain(|datagram| {
            if datagram.deadline.is_none_or(|deadline| now < deadline) {
                return true;
            }
            if datagram.group.is_none() || datagram.group != last_group {
                self.expired_packets += 1;
            }
            last_group = datagram.group;
            self.expired_datagrams += 1;
            self.expired_bytes += datagram.frame.data.len() as u64;
            self.outgoing_total -= datagram.frame.data.len();
            false
        });
        self.outgoing_total != before
    }
    pub(super) fn received(
        &mut self,
        datagram: impl Into<Payload>,
        retained: impl Into<Retention>,
        window: &Option<usize>,
        drop_policy: DatagramReceiveDropPolicy,
    ) -> Result<bool, TransportError> {
        let window = match window {
            None => {
                return Err(TransportError::PROTOCOL_VIOLATION(
                    "unexpected DATAGRAM frame",
                ));
            }
            Some(x) => *x,
        };

        let mut data = datagram.into();
        let mut retention = retained.into();
        let len = data.as_ref().len();
        if len > window {
            return Err(TransportError::PROTOCOL_VIOLATION("oversized datagram"));
        }

        // Bound metadata for tiny and empty frames, including deque capacity growth.
        // Even tiny nonzero windows can hold two frames. Keep the byte
        // limits authoritative when the queue metadata outweighs their data.
        let max_datagrams = window
            .div_ceil(2 * std::mem::size_of::<ReceivedDatagram>())
            .max(2);
        let was_empty = self.incoming.is_empty();
        if window == 0 {
            return Ok(false);
        }
        // Compact tiny payloads and avoid evicting otherwise deliverable
        // packets just to fit a new socket allocation in a small window.
        let available = window.saturating_sub(self.recv_retained);
        if retention.bytes > window
            || (retention.bytes > 4096 && len < 512)
            || (retention.bytes > available
                && retention
                    .slot
                    .is_some_and(|id| !self.slot_refs.contains_key(&id)))
        {
            let copy = BytesMut::from(data.as_ref());
            retention = copy.capacity().into();
            data = Payload::Mutable(copy);
        }
        loop {
            // Evicting the last sibling changes the cost of accepting this view.
            let charge = match retention.slot {
                Some(id) if self.slot_refs.contains_key(&id) => 0,
                _ => retention.bytes,
            };
            if len <= window.saturating_sub(self.recv_buffered)
                && charge <= window.saturating_sub(self.recv_retained)
                && self.incoming.len() < max_datagrams
            {
                self.recv_retained += charge;
                break;
            }
            if drop_policy == DatagramReceiveDropPolicy::Newest {
                debug!("dropping newest datagram");
                return Ok(false);
            }
            debug!("dropping stale datagram");
            self.pop();
        }
        if let Some(id) = retention.slot {
            *self.slot_refs.entry(id).or_default() += 1;
        }
        self.recv_buffered += len;
        self.incoming
            .push_back(ReceivedDatagram { data, retention });
        Ok(was_empty)
    }

    /// Discard outgoing datagrams with a payload larger than `max_payload` bytes
    ///
    /// Used to ensure that reductions in MTU don't get us stuck in a state where we have a datagram
    /// queued but can't send it.
    pub(super) fn drop_oversized(&mut self, max_payload: usize) -> bool {
        let before = self.outgoing_total;
        let mut index = 0;
        while index < self.outgoing.len() {
            let group = self.outgoing[index].group;
            let count = if let Some(group) = group {
                self.outgoing
                    .range(index..)
                    .take_while(|datagram| datagram.group == Some(group))
                    .count()
            } else {
                1
            };
            if self
                .outgoing
                .range(index..index + count)
                .any(|datagram| datagram.frame.data.len() > max_payload)
            {
                for datagram in self.outgoing.drain(index..index + count) {
                    self.outgoing_total -= datagram.frame.data.len();
                }
            } else {
                index += count;
            }
        }
        self.outgoing_total != before
    }

    /// Attempt to write a datagram frame into `buf`, consuming it from `self.outgoing`
    ///
    /// Returns whether a frame was written. At most `max_size` bytes will be written, including
    /// framing.
    pub(super) fn write(&mut self, buf: &mut Vec<u8>, max_size: usize, now: Instant) -> bool {
        let datagram = match self.outgoing.pop_front() {
            Some(x) => x,
            None => return false,
        };

        if buf.len() + datagram.frame.size(true) > max_size {
            // Future work: we could be more clever about cramming small datagrams into
            // mostly-full packets when a larger one is queued first
            self.outgoing.push_front(datagram);
            return false;
        }

        if let Some(group) = datagram.group.filter(|_| datagram.deadline.is_some()) {
            // Once transmission starts, preserve all remaining fragments of this packet.
            for remaining in self
                .outgoing
                .iter_mut()
                .take_while(|remaining| remaining.group == Some(group))
            {
                remaining.deadline = None;
            }
        }
        trace!(len = datagram.frame.data.len(), "DATAGRAM");

        self.outgoing_total -= datagram.frame.data.len();
        self.queue_sojourn_us = self.queue_sojourn_us.saturating_add(
            now.saturating_duration_since(datagram.queued_at)
                .as_micros()
                .min(u64::MAX as u128) as u64,
        );
        self.queue_dequeued += 1;
        datagram.frame.encode(true, buf);
        true
    }

    fn pop(&mut self) -> Option<Payload> {
        let datagram = self.incoming.pop_front()?;
        self.recv_buffered -= datagram.data.as_ref().len();
        let last = if let Some(id) = datagram.retention.slot {
            let refs = self
                .slot_refs
                .get_mut(&id)
                .expect("queued slot has a charge");
            *refs -= 1;
            if *refs == 0 {
                self.slot_refs.remove(&id);
                true
            } else {
                false
            }
        } else {
            true
        };
        if last {
            self.recv_retained -= datagram.retention.bytes;
        }
        Some(datagram.data)
    }

    pub(super) fn recv(&mut self) -> Option<Bytes> {
        self.pop().map(|data| match data {
            Payload::Mutable(data) => data.freeze(),
            Payload::Shared(data) => data,
        })
    }
}

/// Errors that can arise when sending a datagram
#[derive(Debug, Error, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SendDatagramError {
    /// The peer does not support receiving datagram frames
    #[error("datagrams not supported by peer")]
    UnsupportedByPeer,
    /// Datagram support is disabled locally
    #[error("datagram support disabled")]
    Disabled,
    /// The datagram is larger than the connection can currently accommodate
    ///
    /// Indicates that the path MTU minus overhead or the limit advertised by the peer has been
    /// exceeded.
    #[error("datagram too large")]
    TooLarge,
    /// Send would block
    #[error("datagram send blocked")]
    Blocked(Bytes),
}

#[cfg(test)]
mod mtu_limit_tests {
    use super::*;

    #[test]
    fn gro_queue_charges_once_until_last_sibling_and_compacts_under_pressure() {
        let mut slot = crate::ReceiveSlot::new(96_000);
        let mut state = DatagramState::default();
        let window = Some(97_000);
        let policy = DatagramReceiveDropPolicy::Newest;
        for segment in slot.segments(4096, 1024, false) {
            state
                .received(
                    Payload::Mutable(segment.data),
                    segment.retention,
                    &window,
                    policy,
                )
                .unwrap();
            assert_eq!(state.recv_retained, 96_000);
        }
        assert_eq!(state.slot_refs.len(), 1);
        for _ in 0..3 {
            drop(state.pop().unwrap());
            assert_eq!(state.recv_retained, 96_000);
        }
        let mut other = crate::ReceiveSlot::new(96_000);
        let data = other.segments(900, 900, false).next().unwrap();
        state
            .received(Payload::Mutable(data.data), data.retention, &window, policy)
            .unwrap();
        assert_eq!(state.recv_retained, 96_900);
        assert!(other.reclaim());
        drop(state.pop().unwrap());
        assert!(state.slot_refs.is_empty());
        assert_eq!(state.recv_retained, 900);
        drop(state.pop().unwrap());
        assert_eq!(state.recv_retained, 0);
        assert!(slot.reclaim());

        let tiny = slot.segments(12, 1024, false).next().unwrap();
        assert!(tiny.retention.general_parser);
        state
            .received(Payload::Mutable(tiny.data), tiny.retention, &window, policy)
            .unwrap();
        assert!(slot.reclaim());
        assert_eq!(state.recv_retained, 12);
        assert_eq!(state.recv().unwrap().len(), 12);
    }

    #[test]
    fn persistent_queue_delay_pauses_admission_without_discarding_frames() {
        let now = Instant::now();
        let control = Some((
            std::time::Duration::from_millis(5),
            std::time::Duration::from_millis(100),
        ));
        let mut state = DatagramState::default();
        for _ in 0..2 {
            state.outgoing.push_back(OutgoingDatagram {
                frame: Datagram {
                    data: Bytes::from_static(b"payload"),
                },
                deadline: None,
                group: Some(1),
                queued_at: now,
            });
            state.outgoing_total += 7;
        }
        assert_eq!(
            state.next_queue_check(control),
            Some(now + std::time::Duration::from_millis(5))
        );
        let first = now + std::time::Duration::from_millis(5);
        assert!(!state.observe_send_queue(first, control));
        assert!(!state.feedback.persistent());
        assert_eq!(
            state.next_queue_check(control),
            Some(first + std::time::Duration::from_millis(100))
        );
        let delayed = first + std::time::Duration::from_millis(100);
        assert!(!state.observe_send_queue(delayed, control));
        assert!(state.feedback.persistent());
        assert_eq!(
            state.feedback.sojourn(),
            std::time::Duration::from_millis(105)
        );
        assert_eq!(state.outgoing_total, 14);
        assert_eq!(state.expired_packets, 0);
        assert_eq!(state.queue_congestions, 1);
        let mut buffer = Vec::new();
        while state.write(&mut buffer, 1200, delayed) {}
        assert!(state.observe_send_queue(delayed, control));
        assert!(!state.feedback.persistent());
        assert_eq!(state.feedback.sojourn(), std::time::Duration::ZERO);
        assert_eq!(state.feedback.congestion_events(), 1);
        assert_eq!(state.queue_dequeued, 2);
        assert_eq!(state.queue_sojourn_us, 210_000);
        assert_eq!(state.expired_packets, 0);
        assert_eq!(state.next_queue_check(control), None);
    }

    #[test]
    fn expiry_discards_whole_unstarted_groups_and_releases_capacity() {
        let now = Instant::now();
        let mut rate = SendRate::default();
        rate.update(now, 1_000_000_000.0);
        for millis in [100, 200, 750, 899] {
            rate.update(now + std::time::Duration::from_millis(millis), 1.0);
            assert_eq!(rate.max, 1_000_000_000.0);
        }
        rate.update(now + std::time::Duration::from_millis(1000), 2.0);
        assert_eq!(rate.max, 2.0);
        rate.update(now + std::time::Duration::from_millis(3000), 0.0);
        assert_eq!(rate.max, 0.0);
        let target = std::time::Duration::from_millis(4);
        assert_eq!(
            queue_byte_limit(450_000_000.0 / 8.0, target, 1500, 1_048_576),
            288_000
        );
        assert_eq!(
            queue_byte_limit(10_000_000_000.0 / 8.0, target, 1500, 1_048_576),
            1_048_576
        );
        assert_eq!(queue_byte_limit(1.0, target, 1500, 4096), 4096);
        let now = Instant::now();
        let mut state = DatagramState::default();
        for (group, deadline) in [
            (Some(1), now),
            (Some(1), now),
            (None, now),
            (Some(2), now + std::time::Duration::from_millis(1)),
            (Some(2), now + std::time::Duration::from_millis(1)),
        ] {
            state.outgoing.push_back(OutgoingDatagram {
                frame: Datagram {
                    data: Bytes::from_static(b"payload"),
                },
                group,
                deadline: Some(deadline),
                queued_at: now,
            });
            state.outgoing_total += 7;
        }
        assert!(state.expire(now));
        assert_eq!(state.outgoing_total, 14);
        assert_eq!(
            (
                state.expired_packets,
                state.expired_datagrams,
                state.expired_bytes
            ),
            (2, 3, 21)
        );
        let mut buffer = Vec::new();
        assert!(state.write(&mut buffer, 1200, now));
        assert!(!state.expire(now + std::time::Duration::from_millis(10)));
        assert!(state.write(&mut buffer, 1200, now));
        assert_eq!(state.outgoing_total, 0);
        assert_eq!(state.expired_packets, 2);
        for length in [7, 1201] {
            state.outgoing.push_back(OutgoingDatagram {
                frame: Datagram {
                    data: Bytes::from(vec![0; length]),
                },
                group: Some(3),
                deadline: None,
                queued_at: now,
            });
            state.outgoing_total += length;
        }
        assert!(state.drop_oversized(1200));
        assert!(state.is_send_empty());
        assert_eq!(state.outgoing_total, 0);
        for deadline in [now + std::time::Duration::from_millis(1), now] {
            state.outgoing.push_back(OutgoingDatagram {
                frame: Datagram {
                    data: Bytes::from_static(b"payload"),
                },
                group: None,
                deadline: Some(deadline),
                queued_at: now,
            });
            state.outgoing_total += 7;
        }
        assert_eq!(state.next_expiry(), Some(now));
        assert!(state.expire(now));
        assert_eq!(state.outgoing_total, 7);
        assert_eq!(state.expired_packets, 3);
    }

    #[test]
    fn mtu_reduction_retains_datagrams_at_the_new_limit() {
        let window = Some(256);
        let mut receive = DatagramState::default();
        for _ in 0..100 {
            receive
                .received(
                    Datagram { data: Bytes::new() },
                    0,
                    &window,
                    DatagramReceiveDropPolicy::Newest,
                )
                .unwrap();
        }
        assert!(
            receive.incoming.len()
                <= 256_usize.div_ceil(2 * std::mem::size_of::<ReceivedDatagram>())
        );
        assert!(!receive.incoming.is_empty());
        while receive.recv().is_some() {}
        assert_eq!(receive.recv_buffered, 0);
        for _ in 0..100 {
            receive
                .received(
                    Datagram { data: Bytes::new() },
                    0,
                    &window,
                    DatagramReceiveDropPolicy::Oldest,
                )
                .unwrap();
        }
        assert!(
            receive.incoming.len()
                <= 256_usize.div_ceil(2 * std::mem::size_of::<ReceivedDatagram>())
        );
        assert_eq!(receive.recv().unwrap().len(), 0);
        while receive.recv().is_some() {}
        assert_eq!(receive.recv_buffered, 0);
        let padded = Bytes::from(vec![0x5a; 65536]);
        let slice = padded.slice(..1);
        let original = slice.as_ptr();
        receive
            .received(
                Datagram { data: slice },
                65536,
                &window,
                DatagramReceiveDropPolicy::Newest,
            )
            .unwrap();
        let compact = receive.recv().unwrap();
        assert_eq!(&compact[..], &[0x5a]);
        assert_ne!(compact.as_ptr(), original);
        assert_eq!(receive.recv_buffered, 0);
        assert_eq!(receive.recv_retained, 0);
        let data = Bytes::from(vec![0x3c; 128]);
        let original = data.as_ptr();
        receive
            .received(
                Datagram { data },
                144,
                &window,
                DatagramReceiveDropPolicy::Newest,
            )
            .unwrap();
        assert_eq!(receive.recv_retained, 144);
        assert_eq!(receive.recv().unwrap().as_ptr(), original);
        for policy in [
            DatagramReceiveDropPolicy::Newest,
            DatagramReceiveDropPolicy::Oldest,
        ] {
            receive
                .received(
                    Datagram {
                        data: Bytes::from(vec![1; 128]),
                    },
                    144,
                    &window,
                    policy,
                )
                .unwrap();
            receive
                .received(
                    Datagram {
                        data: Bytes::from(vec![2; 128]),
                    },
                    144,
                    &window,
                    policy,
                )
                .unwrap();
            assert_eq!(receive.incoming.len(), 1);
            assert_eq!(receive.recv_retained, 144);
            let expected = if policy == DatagramReceiveDropPolicy::Newest {
                1
            } else {
                2
            };
            assert_eq!(receive.recv().unwrap()[0], expected);
            assert_eq!(receive.recv_buffered, 0);
            assert_eq!(receive.recv_retained, 0);
        }
        let mut state = DatagramState::default();
        for length in [1199, 1200, 1201] {
            state.outgoing.push_back(OutgoingDatagram {
                frame: Datagram {
                    data: Bytes::from(vec![0; length]),
                },
                deadline: None,
                group: None,
                queued_at: Instant::now(),
            });
            state.outgoing_total += length;
        }

        state.drop_oversized(1200);

        let sizes: Vec<_> = state
            .outgoing
            .iter()
            .map(|packet| packet.frame.data.len())
            .collect();
        assert_eq!(sizes, [1199, 1200]);
        assert_eq!(state.outgoing_total, 2399);
    }
}
