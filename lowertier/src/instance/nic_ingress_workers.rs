//! The ingress owner polls one delivery per active flow. A pending delivery
//! keeps its admission credit until the owner consumes its completion.
use std::{
    collections::VecDeque,
    future::{Future, poll_fn},
    panic::{AssertUnwindSafe, catch_unwind},
    task::Poll,
};
use tokio_util::sync::ReusableBoxFuture;

use super::nic_ingress::ACTIVE_FLOW_LIMIT;
use crate::tunnel::batch::PacketBatch;

type Delivery<'a> = ReusableBoxFuture<'a, ()>;

pub(super) struct NicDeliveries<'a, F> {
    deliver: F,
    active: VecDeque<(u64, Delivery<'a>)>,
    spare: Vec<Delivery<'a>>,
    completions: usize,
}

impl<'a, F, Fut> NicDeliveries<'a, F>
where
    F: FnMut(u64, PacketBatch) -> Fut,
    Fut: Future<Output = ()> + Send + 'a,
{
    pub(super) fn new(deliver: F) -> Self {
        Self {
            deliver,
            active: VecDeque::with_capacity(ACTIVE_FLOW_LIMIT),
            spare: Vec::with_capacity(ACTIVE_FLOW_LIMIT),
            completions: 0,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.active.is_empty()
    }

    pub(super) fn submit(&mut self, hash: u64, batch: PacketBatch) -> Result<(), String> {
        if self.active.len() == ACTIVE_FLOW_LIMIT {
            return Err("NIC delivery slots exhausted".into());
        }
        let future = (self.deliver)(hash, batch);
        let slot = if let Some(mut slot) = self.spare.pop() {
            slot.set(future);
            slot
        } else {
            Delivery::new(future)
        };
        self.active.push_back((hash, slot));
        Ok(())
    }

    pub(super) async fn next(&mut self) -> Result<u64, String> {
        // Give the biased select a chance to poll TUN even when every new
        // delivery is immediately ready. Losing this select drops no work.
        if self.completions == ACTIVE_FLOW_LIMIT {
            self.completions = 0;
            tokio::task::yield_now().await;
        }
        poll_fn(|cx| {
            // One round at most. All pending futures register the owner waker.
            for _ in 0..self.active.len() {
                let (hash, mut slot) = self.active.pop_front().unwrap();
                match catch_unwind(AssertUnwindSafe(|| slot.poll(cx))) {
                    Ok(Poll::Pending) => self.active.push_back((hash, slot)),
                    Ok(Poll::Ready(())) => {
                        self.spare.push(slot);
                        self.completions += 1;
                        return Poll::Ready(Ok(hash));
                    }
                    Err(_) => {
                        return Poll::Ready(Err(format!("NIC delivery panicked for flow {hash}")));
                    }
                }
            }
            Poll::Pending
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;

    use tokio::{sync::Notify, time::timeout};

    use super::*;
    use crate::tunnel::packet_def::ZCPacket;

    fn batch(value: u8) -> PacketBatch {
        PacketBatch::singleton(ZCPacket::new_with_payload(&[value; 1200]))
    }

    fn echo_workers()
    -> NicDeliveries<'static, impl FnMut(u64, PacketBatch) -> std::future::Ready<()>> {
        NicDeliveries::new(|hash, packet| {
            assert_eq!(packet[0].payload()[0], hash as u8);
            std::future::ready(())
        })
    }

    #[tokio::test]
    async fn reuses_one_slot_for_many_serial_batches() {
        let mut workers = echo_workers();
        for value in 0..200_u64 {
            workers.submit(value, batch(value as u8)).unwrap();
            assert_eq!(
                timeout(Duration::from_secs(2), workers.next())
                    .await
                    .unwrap()
                    .unwrap(),
                value
            );
            assert!(workers.is_empty());
        }
        assert_eq!(workers.spare.len(), 1);
    }

    #[tokio::test]
    async fn active_slots_bound_unconsumed_deliveries() {
        let mut workers = echo_workers();
        for value in 0..ACTIVE_FLOW_LIMIT as u64 {
            workers.submit(value, batch(value as u8)).unwrap();
        }
        assert!(workers.submit(1000, batch(0)).is_err());
        assert!(!workers.is_empty());
        let mut seen = vec![false; ACTIVE_FLOW_LIMIT];
        for _ in 0..ACTIVE_FLOW_LIMIT {
            let hash = timeout(Duration::from_secs(2), workers.next())
                .await
                .unwrap()
                .unwrap();
            assert!(!seen[hash as usize]);
            seen[hash as usize] = true;
        }
        assert!(seen.into_iter().all(|value| value));
        assert!(workers.is_empty());
    }

    #[tokio::test]
    async fn blocked_bulk_flow_does_not_block_independent_completion() {
        let release = Arc::new(Notify::new());
        let mut workers = NicDeliveries::new({
            let release = release.clone();
            move |hash, _| {
                let release = release.clone();
                async move {
                    if hash == 1 {
                        release.notified().await;
                    }
                }
            }
        });
        workers.submit(1, batch(1)).unwrap();
        workers.submit(2, batch(2)).unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), workers.next())
                .await
                .unwrap()
                .unwrap(),
            2
        );
        release.notify_one();
        assert_eq!(
            timeout(Duration::from_secs(2), workers.next())
                .await
                .unwrap()
                .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn queue_and_deliveries_preserve_same_flow_fifo() {
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut workers = NicDeliveries::new({
            let observed = observed.clone();
            move |_, batch| {
                let observed = observed.clone();
                async move {
                    observed
                        .lock()
                        .unwrap()
                        .extend(batch.iter().map(|packet| packet.payload()[0]));
                }
            }
        });
        let mut queue = super::super::nic_ingress::NicIngressQueue::default();
        for value in 0..192_u8 {
            queue.push(7, ZCPacket::new_with_payload(&[value; 1200]));
        }
        while let Some((hash, batch)) = queue.pop() {
            workers.submit(hash, batch).unwrap();
            assert!(queue.pop().is_none());
            let completed = timeout(Duration::from_secs(2), workers.next())
                .await
                .unwrap()
                .unwrap();
            queue.complete(completed);
        }
        assert_eq!(*observed.lock().unwrap(), (0..192_u8).collect::<Vec<_>>());
        assert!(workers.is_empty());
    }

    #[tokio::test]
    async fn delivery_panic_is_terminal_instead_of_stranding_a_flow() {
        let mut workers = NicDeliveries::new(|_, _| async {
            panic!("intentional delivery failure");
        });
        workers.submit(9, batch(9)).unwrap();
        assert!(
            timeout(Duration::from_secs(2), workers.next())
                .await
                .unwrap()
                .is_err()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_deliveries_conserve_every_active_slot() {
        let mut workers = echo_workers();
        timeout(Duration::from_secs(20), async {
            for round in 0..1000_u64 {
                let first = round * ACTIVE_FLOW_LIMIT as u64;
                for index in 0..ACTIVE_FLOW_LIMIT as u64 {
                    let hash = first + index;
                    workers.submit(hash, batch(hash as u8)).unwrap();
                }
                let mut seen = 0_u64;
                for _ in 0..ACTIVE_FLOW_LIMIT {
                    let hash = workers.next().await.unwrap();
                    let index = hash
                        .checked_sub(first)
                        .expect("completion belongs to this round");
                    assert!(index < ACTIVE_FLOW_LIMIT as u64);
                    let bit = 1_u64 << index;
                    assert_eq!(seen & bit, 0, "each slot completes exactly once");
                    seen |= bit;
                }
                assert_eq!(seen.count_ones() as usize, ACTIVE_FLOW_LIMIT);
                assert!(workers.is_empty());
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelling_a_completion_wait_does_not_lose_notification() {
        let mut workers = echo_workers();
        let mut pending = Box::pin(workers.next());
        assert!(futures::poll!(pending.as_mut()).is_pending());
        drop(pending);
        workers.submit(3, batch(3)).unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), workers.next())
                .await
                .unwrap()
                .unwrap(),
            3
        );
        assert!(workers.is_empty());
    }

    struct DropCounter(Arc<AtomicUsize>);

    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Release);
        }
    }

    #[tokio::test]
    async fn dropping_owner_cancels_all_pending_deliveries() {
        let dropped = Arc::new(AtomicUsize::new(0));
        let mut workers = NicDeliveries::new({
            let dropped = dropped.clone();
            move |_, _| {
                let guard = DropCounter(dropped.clone());
                async move {
                    let _guard = guard;
                    std::future::pending::<()>().await;
                }
            }
        });
        for hash in 0..ACTIVE_FLOW_LIMIT as u64 {
            workers.submit(hash, batch(hash as u8)).unwrap();
        }
        assert!(futures::poll!(Box::pin(workers.next())).is_pending());
        drop(workers);
        assert_eq!(dropped.load(Ordering::Acquire), ACTIVE_FLOW_LIMIT);
    }

    #[tokio::test]
    async fn ready_deliveries_yield_to_read_and_survive_cancelled_select() {
        let mut deliveries = echo_workers();
        for hash in 0..ACTIVE_FLOW_LIMIT as u64 {
            deliveries.submit(hash, batch(hash as u8)).unwrap();
            assert_eq!(deliveries.next().await.unwrap(), hash);
        }
        deliveries.submit(99, batch(99)).unwrap();
        tokio::select! {
            biased;
            _ = deliveries.next() => panic!("starved ready NIC read"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(deliveries.next().await.unwrap(), 99);
    }
}
