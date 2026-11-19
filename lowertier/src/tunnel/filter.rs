use std::{
    sync::Arc,
    task::{Context, Poll},
};

use auto_impl::auto_impl;
use futures::{Sink, SinkExt, Stream, StreamExt};

use crate::proto::common::TunnelInfo;
use crate::tunnel::batch::PacketBatch;

use self::stats::Throughput;

use super::*;

pub(crate) fn scalar_before_send_batch<F: TunnelFilter + ?Sized>(
    filter: &F,
    data: PacketBatch,
) -> Option<PacketBatch> {
    let mut filtered = PacketBatch::with_capacity(data.len());
    for packet in data {
        if let Some(packet) = filter.before_send(packet) {
            filtered
                .try_push(packet)
                .expect("a filtered tunnel batch cannot exceed its input");
        }
    }
    (!filtered.is_empty()).then_some(filtered)
}

pub(crate) fn scalar_after_received_batch<F: TunnelFilter + ?Sized>(
    filter: &F,
    data: BatchStreamItem,
) -> Option<BatchStreamItem> {
    let batch = match data {
        Ok(batch) => batch,
        Err(error) => {
            return filter
                .after_received(Err(error))
                .map(|result| result.map(PacketBatch::singleton));
        }
    };
    let mut filtered = PacketBatch::with_capacity(batch.len());
    for packet in batch {
        if let Some(result) = filter.after_received(Ok(packet)) {
            match result {
                Ok(packet) => filtered
                    .try_push(packet)
                    .expect("a filtered tunnel batch cannot exceed its input"),
                Err(error) => return Some(Err(error)),
            }
        }
    }
    (!filtered.is_empty()).then_some(Ok(filtered))
}

#[auto_impl(Arc, Box)]
pub trait TunnelFilter: Send + Sync {
    type FilterOutput;

    fn before_send(&self, data: SinkItem) -> Option<SinkItem> {
        Some(data)
    }

    fn after_received(&self, data: StreamItem) -> Option<StreamItem> {
        match data {
            Ok(v) => Some(Ok(v)),
            Err(e) => Some(Err(e)),
        }
    }

    fn before_send_batch(&self, data: PacketBatch) -> Result<Option<PacketBatch>, SinkError> {
        Ok(scalar_before_send_batch(self, data))
    }

    fn after_received_batch(&self, data: BatchStreamItem) -> Option<BatchStreamItem> {
        scalar_after_received_batch(self, data)
    }

    fn filter_output(&self) -> Self::FilterOutput;
}

pub struct TunnelFilterChain<A, B> {
    a: A,
    b: B,
}

impl<A, B, OA, OB> TunnelFilter for TunnelFilterChain<A, B>
where
    A: TunnelFilter<FilterOutput = OA>,
    B: TunnelFilter<FilterOutput = OB>,
{
    type FilterOutput = (OA, OB);
    fn before_send(&self, data: SinkItem) -> Option<SinkItem> {
        let data = self.a.before_send(data)?;
        self.b.before_send(data)
    }
    fn after_received(&self, data: StreamItem) -> Option<StreamItem> {
        let data = self.b.after_received(data)?;
        self.a.after_received(data)
    }
    fn before_send_batch(&self, data: PacketBatch) -> Result<Option<PacketBatch>, SinkError> {
        let Some(data) = self.a.before_send_batch(data)? else {
            return Ok(None);
        };
        self.b.before_send_batch(data)
    }
    fn after_received_batch(&self, data: BatchStreamItem) -> Option<BatchStreamItem> {
        let data = self.b.after_received_batch(data)?;
        self.a.after_received_batch(data)
    }
    fn filter_output(&self) -> Self::FilterOutput {
        (self.a.filter_output(), self.b.filter_output())
    }
}

impl<A, B> TunnelFilterChain<A, B> {
    pub fn new(a: A, b: B) -> Self {
        Self { a, b }
    }

    pub fn chain<T: TunnelFilter>(self, c: T) -> TunnelFilterChain<Self, T> {
        TunnelFilterChain::new(self, c)
    }
}

pub struct EmptyFilter;
impl TunnelFilter for EmptyFilter {
    type FilterOutput = ();
    fn filter_output(&self) {}
}

pub trait ToTunnelChain {
    fn to_chain(self) -> TunnelFilterChain<EmptyFilter, Self>
    where
        Self: Sized,
    {
        TunnelFilterChain::new(EmptyFilter, self)
    }
}

impl<O, T: TunnelFilter<FilterOutput = O>> ToTunnelChain for T {}

struct FilteredBatchSink<F, S> {
    sink: S,
    filter: Arc<F>,
}

impl<F, S> FilteredBatchSink<F, S>
where
    F: TunnelFilter + 'static,
    S: PacketBatchSink + Unpin + 'static,
{
    fn new(filter: Arc<F>, sink: S) -> Self {
        Self { sink, filter }
    }
}

impl<F, S> Sink<PacketBatch> for FilteredBatchSink<F, S>
where
    F: TunnelFilter + 'static,
    S: PacketBatchSink + Unpin + 'static,
{
    type Error = SinkError;

    fn poll_ready(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.as_mut().get_mut().sink.poll_ready_unpin(cx)
    }

    fn start_send(self: std::pin::Pin<&mut Self>, item: PacketBatch) -> Result<(), Self::Error> {
        let self_mut = self.get_mut();
        let Some(item) = self_mut.filter.before_send_batch(item)? else {
            return Ok(());
        };
        self_mut.sink.start_send_unpin(item)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.as_mut().get_mut().sink.poll_flush_unpin(cx)
    }

    fn poll_close(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.as_mut().get_mut().sink.poll_close_unpin(cx)
    }
}

pub struct TunnelWithFilter<T, F> {
    inner: T,
    filter: Arc<F>,
}

impl<T, F> TunnelWithFilter<T, F>
where
    T: Tunnel + Send + 'static,
    F: TunnelFilter + Send + 'static,
{
    pub fn new(inner: T, filter: F) -> Self {
        Self {
            inner,
            filter: Arc::new(filter),
        }
    }

    fn wrap_sink<S: PacketBatchSink + Unpin + 'static>(
        filter: Arc<F>,
        sink: S,
    ) -> impl PacketBatchSink {
        FilteredBatchSink::new(filter, sink)
    }

    fn wrap_stream<S: PacketBatchStream + Unpin + 'static>(
        filter: Arc<F>,
        stream: S,
    ) -> impl PacketBatchStream {
        struct StreamWrapper<F, S> {
            stream: S,
            filter: Arc<F>,
        }

        impl<F, S> Stream for StreamWrapper<F, S>
        where
            F: TunnelFilter + 'static,
            S: PacketBatchStream + 'static + Unpin,
        {
            type Item = BatchStreamItem;

            fn poll_next(
                self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Self::Item>> {
                let self_mut = self.get_mut();
                loop {
                    match self_mut.stream.poll_next_unpin(cx) {
                        Poll::Ready(Some(ret)) => {
                            let Some(ret) = self_mut.filter.after_received_batch(ret) else {
                                continue;
                            };
                            return Poll::Ready(Some(ret));
                        }
                        Poll::Ready(None) => {
                            return Poll::Ready(None);
                        }
                        Poll::Pending => {
                            return Poll::Pending;
                        }
                    }
                }
            }
        }

        StreamWrapper { stream, filter }
    }
}

impl<T, F> Tunnel for TunnelWithFilter<T, F>
where
    T: Tunnel + Send + 'static,
    F: TunnelFilter + Send + 'static,
{
    fn info(&self) -> Option<TunnelInfo> {
        self.inner.info()
    }

    fn transport_binding(&self) -> Option<TransportBinding> {
        self.inner.transport_binding()
    }

    fn tcp_proxy(&self) -> Option<Arc<super::stream_proxy::ProxyEndpoint>> {
        self.inner.tcp_proxy()
    }

    fn path_state(&self) -> Option<Arc<super::TunnelPathState>> {
        self.inner.path_state()
    }

    fn is_transport_authenticated(&self) -> bool {
        self.inner.is_transport_authenticated()
    }

    fn probe_guard(&self) -> Option<Arc<super::ProbeGuard>> {
        self.inner.probe_guard()
    }

    fn split(&self) -> SplitTunnel {
        let (stream, sink) = self.inner.split();
        let filter = self.filter.clone();
        (
            Box::pin(Self::wrap_stream(filter.clone(), stream)),
            Box::pin(Self::wrap_sink(filter, sink)),
        )
    }
}

pub struct PacketRecorderTunnelFilter {
    pub received: Arc<std::sync::Mutex<Vec<ZCPacket>>>,
    pub sent: Arc<std::sync::Mutex<Vec<ZCPacket>>>,
}

impl TunnelFilter for PacketRecorderTunnelFilter {
    type FilterOutput = (Vec<ZCPacket>, Vec<ZCPacket>);

    fn before_send(&self, data: SinkItem) -> Option<SinkItem> {
        self.sent.lock().unwrap().push(data.clone());
        Some(data)
    }

    fn after_received(&self, data: StreamItem) -> Option<StreamItem> {
        match data {
            Ok(v) => {
                self.received.lock().unwrap().push(v.clone());
                Some(Ok(v))
            }
            Err(e) => Some(Err(e)),
        }
    }

    fn filter_output(&self) -> Self::FilterOutput {
        (
            self.sent.lock().unwrap().clone(),
            self.received.lock().unwrap().clone(),
        )
    }
}

impl Default for PacketRecorderTunnelFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl PacketRecorderTunnelFilter {
    pub fn new() -> Self {
        Self {
            received: Arc::new(std::sync::Mutex::new(Vec::new())),
            sent: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }
}

pub struct StatsRecorderTunnelFilter {
    throughput: Arc<Throughput>,
}

impl TunnelFilter for StatsRecorderTunnelFilter {
    type FilterOutput = Arc<Throughput>;

    fn before_send(&self, data: SinkItem) -> Option<SinkItem> {
        self.throughput.record_tx_bytes(data.buf_len() as u64);
        if super::direct::is_data_packet(&data) {
            self.throughput.record_tx_data_packets(1);
        }
        Some(data)
    }

    fn after_received(&self, data: StreamItem) -> Option<StreamItem> {
        match data {
            Ok(v) => {
                self.throughput.record_rx_bytes(v.buf_len() as u64);
                Some(Ok(v))
            }
            Err(e) => Some(Err(e)),
        }
    }

    fn before_send_batch(&self, data: PacketBatch) -> Result<Option<PacketBatch>, SinkError> {
        self.throughput
            .record_tx_batch(data.buffer_byte_len() as u64, data.len() as u64);
        let data_packets = data
            .iter()
            .filter(|packet| super::direct::is_data_packet(packet))
            .count() as u64;
        if data_packets > 0 {
            self.throughput.record_tx_data_packets(data_packets);
        }
        Ok(Some(data))
    }

    fn after_received_batch(&self, data: BatchStreamItem) -> Option<BatchStreamItem> {
        if let Ok(batch) = &data {
            self.throughput
                .record_rx_batch(batch.buffer_byte_len() as u64, batch.len() as u64);
        }
        Some(data)
    }

    fn filter_output(&self) -> Self::FilterOutput {
        self.throughput.clone()
    }
}

impl Default for StatsRecorderTunnelFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl StatsRecorderTunnelFilter {
    pub fn new() -> Self {
        Self {
            throughput: Arc::new(Throughput::new()),
        }
    }

    pub fn get_throughput(&self) -> Arc<Throughput> {
        self.throughput.clone()
    }
}

#[cfg(test)]
pub mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    pub struct DropSendTunnelFilter {
        start: AtomicU32,
        end: AtomicU32,
        cur: AtomicU32,
    }

    impl TunnelFilter for DropSendTunnelFilter {
        type FilterOutput = ();

        fn before_send(&self, data: SinkItem) -> Option<SinkItem> {
            self.cur.fetch_add(1, Ordering::SeqCst);
            if self.cur.load(Ordering::SeqCst) >= self.start.load(Ordering::SeqCst)
                && self.cur.load(std::sync::atomic::Ordering::SeqCst)
                    < self.end.load(Ordering::SeqCst)
            {
                tracing::trace!("drop packet: {:?}", data);
                return None;
            }
            Some(data)
        }

        fn filter_output(&self) {}
    }

    impl DropSendTunnelFilter {
        pub fn new(start: u32, end: u32) -> Self {
            Self {
                start: AtomicU32::new(start),
                end: AtomicU32::new(end),
                cur: AtomicU32::new(0),
            }
        }
    }
}
