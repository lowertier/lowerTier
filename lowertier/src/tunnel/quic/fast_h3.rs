//! Low-overhead `h3::quic` adapter directly over Quinn.
//!
//! Avoids `h3-quinn`'s two-lock/two-copy/two-wakeup `poll_write` path by
//! coalescing each HTTP/3 frame header + payload into a single `Bytes` slice
//! from a reusable slab and handing it to `quinn::SendStream::write_chunks`
//! in one connection lock, while draining incoming stream chunks in batches
//! via `quinn::RecvStream::read_chunks`.

use std::{
    collections::HashMap,
    future::Future,
    marker::PhantomData,
    pin::Pin,
    sync::Arc,
    task::{self, Poll, ready},
};

use bytes::{Buf, Bytes, BytesMut};
use futures::{Stream, StreamExt, stream};
use h3::{
    error::Code,
    quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf},
};
use parking_lot::Mutex as ParkingMutex;
use quinn::{AcceptBi, AcceptUni, OpenBi, OpenUni, ReadError, VarInt};
use tokio_util::sync::ReusableBoxFuture;

type BoxStreamSync<'a, T> = Pin<Box<dyn Stream<Item = T> + Sync + Send + 'a>>;

struct SendSlot {
    stream: Option<quinn::SendStream>,
    has_pending: bool,
}

type SharedSendSlot = Arc<ParkingMutex<SendSlot>>;
type SendSlotRegistry = Arc<ParkingMutex<HashMap<u64, SharedSendSlot>>>;

/// Handle allowing CONNECT-IP to claim direct zero-copy ownership of a
/// bidirectional `quinn::SendStream` after HTTP/3 `HEADERS` have been flushed.
#[derive(Clone)]
pub(crate) struct SendStreamClaimer {
    registry: SendSlotRegistry,
}

impl SendStreamClaimer {
    pub(crate) fn claim(&self, id: StreamId) -> Option<quinn::SendStream> {
        let slot = self.registry.lock().remove(&id.into_inner())?;
        let mut guard = slot.lock();
        if guard.has_pending {
            return None;
        }
        guard.stream.take()
    }
}

const INITIAL_RECV_CHUNKS: usize = 8;
const MAX_RECV_CHUNKS: usize = 64;
const SEND_SLAB_MIN_BYTES: usize = 4 * 1024;
const SEND_SLAB_MAX_BYTES: usize = 128 * 1024;
const SEND_SLAB_THRESHOLD_BYTES: usize = 256;

/// QUIC connection adapter implementing `h3::quic::Connection`.
pub(crate) struct Connection {
    conn: quinn::Connection,
    send_registry: SendSlotRegistry,
    incoming_bi: BoxStreamSync<'static, <AcceptBi<'static> as Future>::Output>,
    opening_bi: Option<BoxStreamSync<'static, <OpenBi<'static> as Future>::Output>>,
    incoming_uni: BoxStreamSync<'static, <AcceptUni<'static> as Future>::Output>,
    opening_uni: Option<BoxStreamSync<'static, <OpenUni<'static> as Future>::Output>>,
}

impl Connection {
    pub(crate) fn new_with_claimer(conn: quinn::Connection) -> (Self, SendStreamClaimer) {
        let send_registry: SendSlotRegistry = Arc::new(ParkingMutex::new(HashMap::new()));
        let claimer = SendStreamClaimer {
            registry: send_registry.clone(),
        };
        let connection = Self {
            conn: conn.clone(),
            send_registry,
            incoming_bi: Box::pin(stream::unfold(conn.clone(), |conn| async {
                Some((conn.accept_bi().await, conn))
            })),
            opening_bi: None,
            incoming_uni: Box::pin(stream::unfold(conn, |conn| async {
                Some((conn.accept_uni().await, conn))
            })),
            opening_uni: None,
        };
        (connection, claimer)
    }
}

impl<B> quic::Connection<B> for Connection
where
    B: Buf,
{
    type RecvStream = RecvStream;
    type OpenStreams = OpenStreams;

    fn poll_accept_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let (send, recv) = ready!(self.incoming_bi.poll_next_unpin(cx))
            .expect("incoming_bi stream never ends")
            .map_err(convert_connection_error)?;
        Poll::Ready(Ok(Self::BidiStream {
            send: Self::SendStream::new_claimable(send, self.send_registry.clone()),
            recv: Self::RecvStream::new(recv),
        }))
    }

    fn poll_accept_recv(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let recv = ready!(self.incoming_uni.poll_next_unpin(cx))
            .expect("incoming_uni stream never ends")
            .map_err(convert_connection_error)?;
        Poll::Ready(Ok(Self::RecvStream::new(recv)))
    }

    fn opener(&self) -> Self::OpenStreams {
        OpenStreams {
            conn: self.conn.clone(),
            send_registry: self.send_registry.clone(),
            opening_bi: None,
            opening_uni: None,
        }
    }
}

impl<B> quic::OpenStreams<B> for Connection
where
    B: Buf,
{
    type SendStream = SendStream<B>;
    type BidiStream = BidiStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let bi = self.opening_bi.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async {
                Some((conn.open_bi().await, conn))
            }))
        });
        let (send, recv) = ready!(bi.poll_next_unpin(cx))
            .expect("opening_bi stream never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(Self::BidiStream {
            send: Self::SendStream::new_claimable(send, self.send_registry.clone()),
            recv: RecvStream::new(recv),
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let uni = self.opening_uni.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async {
                Some((conn.open_uni().await, conn))
            }))
        });
        let send = ready!(uni.poll_next_unpin(cx))
            .expect("opening_uni stream never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(Self::SendStream::new(send)))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(
            VarInt::from_u64(code.value()).expect("error code VarInt"),
            reason,
        );
    }
}

/// Stream opener implementing `h3::quic::OpenStreams`.
pub(crate) struct OpenStreams {
    conn: quinn::Connection,
    send_registry: SendSlotRegistry,
    opening_bi: Option<BoxStreamSync<'static, <OpenBi<'static> as Future>::Output>>,
    opening_uni: Option<BoxStreamSync<'static, <OpenUni<'static> as Future>::Output>>,
}

impl Clone for OpenStreams {
    fn clone(&self) -> Self {
        Self {
            conn: self.conn.clone(),
            send_registry: self.send_registry.clone(),
            opening_bi: None,
            opening_uni: None,
        }
    }
}

impl<B> quic::OpenStreams<B> for OpenStreams
where
    B: Buf,
{
    type SendStream = SendStream<B>;
    type BidiStream = BidiStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let bi = self.opening_bi.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async {
                Some((conn.open_bi().await, conn))
            }))
        });
        let (send, recv) = ready!(bi.poll_next_unpin(cx))
            .expect("opening_bi stream never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(Self::BidiStream {
            send: Self::SendStream::new_claimable(send, self.send_registry.clone()),
            recv: RecvStream::new(recv),
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let uni = self.opening_uni.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async {
                Some((conn.open_uni().await, conn))
            }))
        });
        let send = ready!(uni.poll_next_unpin(cx))
            .expect("opening_uni stream never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(Self::SendStream::new(send)))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(
            VarInt::from_u64(code.value()).expect("error code VarInt"),
            reason,
        );
    }
}

/// Bidirectional stream implementing `h3::quic::BidiStream`.
pub(crate) struct BidiStream<B: Buf> {
    send: SendStream<B>,
    recv: RecvStream,
}

impl<B> quic::BidiStream<B> for BidiStream<B>
where
    B: Buf,
{
    type SendStream = SendStream<B>;
    type RecvStream = RecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

impl<B: Buf> quic::RecvStream for BidiStream<B> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

impl<B> quic::SendStream<B> for BidiStream<B>
where
    B: Buf,
{
    fn poll_ready(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn poll_finish(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl<B> quic::SendStreamUnframed<B> for BidiStream<B>
where
    B: Buf,
{
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut task::Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        self.send.poll_send(cx, buf)
    }
}

type ReadChunksFuture = ReusableBoxFuture<
    'static,
    (
        quinn::RecvStream,
        Vec<Bytes>,
        Result<Option<usize>, quinn::ReadError>,
    ),
>;

/// Receive stream draining ordered `Bytes` chunks in batches directly from Quinn's `Assembler`.
pub(crate) struct RecvStream {
    id: StreamId,
    stream: Option<quinn::RecvStream>,
    buffered: Vec<Bytes>,
    buffered_pos: usize,
    buffered_len: usize,
    stopped: bool,
    read_fut: ReadChunksFuture,
}

impl RecvStream {
    fn new(stream: quinn::RecvStream) -> Self {
        let num: u64 = stream.id().into();
        let id = num.try_into().expect("invalid stream id");
        Self {
            id,
            stream: Some(stream),
            buffered: Vec::new(),
            buffered_pos: 0,
            buffered_len: 0,
            stopped: false,
            read_fut: ReusableBoxFuture::new(async { unreachable!() }),
        }
    }
}

impl quic::RecvStream for RecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        if self.stopped {
            return Poll::Ready(Ok(None));
        }

        loop {
            while self.buffered_pos < self.buffered_len {
                let chunk = std::mem::take(&mut self.buffered[self.buffered_pos]);
                self.buffered_pos += 1;
                if !chunk.is_empty() {
                    return Poll::Ready(Ok(Some(chunk)));
                }
            }

            if let Some(mut stream) = self.stream.take() {
                let mut bufs = std::mem::take(&mut self.buffered);
                if bufs.is_empty() {
                    bufs.resize(INITIAL_RECV_CHUNKS, Bytes::new());
                }
                self.read_fut.set(async move {
                    let result = stream.read_chunks(&mut bufs).await;
                    (stream, bufs, result)
                });
            }

            let (stream, mut bufs, result) = ready!(self.read_fut.poll(cx));
            self.stream = Some(stream);

            match result {
                Ok(Some(count)) => {
                    if count == bufs.len() && bufs.len() < MAX_RECV_CHUNKS {
                        let next_len = (bufs.len() * 2).min(MAX_RECV_CHUNKS);
                        bufs.resize(next_len, Bytes::new());
                    }
                    self.buffered = bufs;
                    self.buffered_pos = 0;
                    self.buffered_len = count;
                }
                Ok(None) => {
                    self.buffered = bufs;
                    self.buffered_pos = 0;
                    self.buffered_len = 0;
                    return Poll::Ready(Ok(None));
                }
                Err(error) => {
                    self.buffered = bufs;
                    self.buffered_pos = 0;
                    self.buffered_len = 0;
                    return Poll::Ready(Err(convert_read_error_to_stream_error(error)));
                }
            }
        }
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.stopped = true;
        for chunk in &mut self.buffered[self.buffered_pos..self.buffered_len] {
            *chunk = Bytes::new();
        }
        self.buffered_pos = 0;
        self.buffered_len = 0;
        if let Some(stream) = self.stream.as_mut() {
            stream
                .stop(VarInt::from_u64(error_code).expect("invalid error_code"))
                .ok();
        } else {
            // Drop any in-flight read future and its RecvStream cleanly.
            self.read_fut.set(async { unreachable!() });
        }
    }

    fn recv_id(&self) -> StreamId {
        self.id
    }
}

/// Send stream coalescing each H3 frame header + payload into one `Bytes` slice
/// handed directly to `quinn::SendStream::write_chunks`, with optional handoff
/// of the underlying `quinn::SendStream` for zero-copy CONNECT-IP DATA framing.
pub(crate) struct SendStream<B: Buf> {
    id: StreamId,
    slot: SharedSendSlot,
    registry: Option<SendSlotRegistry>,
    pending: [Bytes; 1],
    scratch: BytesMut,
    _marker: PhantomData<fn(B)>,
}

impl<B> Drop for SendStream<B>
where
    B: Buf,
{
    fn drop(&mut self) {
        if let Some(registry) = self.registry.take() {
            registry.lock().remove(&self.id.into_inner());
        }
    }
}

impl<B> SendStream<B>
where
    B: Buf,
{
    fn new(stream: quinn::SendStream) -> Self {
        let num: u64 = stream.id().into();
        let id = num.try_into().expect("invalid stream id");
        Self {
            id,
            slot: Arc::new(ParkingMutex::new(SendSlot {
                stream: Some(stream),
                has_pending: false,
            })),
            registry: None,
            pending: [Bytes::new()],
            scratch: BytesMut::new(),
            _marker: PhantomData,
        }
    }

    fn new_claimable(stream: quinn::SendStream, registry: SendSlotRegistry) -> Self {
        let num: u64 = stream.id().into();
        let id = num.try_into().expect("invalid stream id");
        let slot = Arc::new(ParkingMutex::new(SendSlot {
            stream: Some(stream),
            has_pending: false,
        }));
        registry.lock().insert(num, slot.clone());
        Self {
            id,
            slot,
            registry: Some(registry),
            pending: [Bytes::new()],
            scratch: BytesMut::new(),
            _marker: PhantomData,
        }
    }
}

impl<B> quic::SendStream<B> for SendStream<B>
where
    B: Buf,
{
    fn poll_ready(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        let mut guard = self.slot.lock();
        let Some(stream) = guard.stream.as_mut() else {
            return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "HTTP/3 send stream was claimed for direct zero-copy framing".to_owned(),
                ),
            }));
        };
        while !self.pending[0].is_empty() {
            let poll = std::pin::pin!(stream.write_chunks(&mut self.pending)).poll(cx);
            match poll {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(written)) => {
                    if written.bytes == 0 && !self.pending[0].is_empty() {
                        return Poll::Pending;
                    }
                }
                Poll::Ready(Err(err)) => {
                    self.pending[0] = Bytes::new();
                    guard.has_pending = false;
                    return Poll::Ready(Err(convert_write_error_to_stream_error(err)));
                }
            }
        }
        guard.has_pending = false;
        Poll::Ready(Ok(()))
    }

    fn poll_finish(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        ready!(self.poll_ready(cx))?;
        let mut guard = self.slot.lock();
        let Some(stream) = guard.stream.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Poll::Ready(
            stream
                .finish()
                .map_err(|e| StreamErrorIncoming::Unknown(Box::new(e))),
        )
    }

    fn reset(&mut self, reset_code: u64) {
        self.pending[0] = Bytes::new();
        let mut guard = self.slot.lock();
        guard.has_pending = false;
        if let Some(stream) = guard.stream.as_mut() {
            let _ = stream.reset(VarInt::from_u64(reset_code).unwrap_or(VarInt::MAX));
        }
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        if !self.pending[0].is_empty() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "send_data called while send stream is not ready".to_owned(),
                ),
            });
        }
        let mut wbuf = data.into();
        let total = wbuf.remaining();
        if total == 0 {
            return Ok(());
        }
        debug_assert!(self.scratch.is_empty());
        if self.scratch.capacity() < total && !self.scratch.try_reclaim(total) {
            let reserve = if total > SEND_SLAB_THRESHOLD_BYTES {
                total
                    .saturating_mul(2)
                    .clamp(SEND_SLAB_MIN_BYTES, SEND_SLAB_MAX_BYTES)
                    .max(total)
            } else {
                total
            };
            self.scratch = BytesMut::with_capacity(reserve);
        }
        while wbuf.has_remaining() {
            let chunk = wbuf.chunk();
            self.scratch.extend_from_slice(chunk);
            let len = chunk.len();
            wbuf.advance(len);
        }
        self.pending[0] = self.scratch.split().freeze();
        self.slot.lock().has_pending = true;
        Ok(())
    }

    fn send_id(&self) -> StreamId {
        self.id
    }
}

impl<B> quic::SendStreamUnframed<B> for SendStream<B>
where
    B: Buf,
{
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut task::Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        if !self.pending[0].is_empty() {
            panic!("poll_send called while send stream is not ready");
        }
        let mut guard = self.slot.lock();
        let Some(stream) = guard.stream.as_mut() else {
            return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "HTTP/3 send stream was claimed for direct zero-copy framing".to_owned(),
                ),
            }));
        };
        let written = ready!(Pin::new(stream).poll_write(cx, buf.chunk()))
            .map_err(convert_write_error_to_stream_error)?;
        buf.advance(written);
        Poll::Ready(Ok(written))
    }
}

fn convert_connection_error(e: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match e {
        quinn::ConnectionError::ApplicationClosed(application_close) => {
            ConnectionErrorIncoming::ApplicationClose {
                error_code: application_close.error_code.into(),
            }
        }
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        error @ quinn::ConnectionError::VersionMismatch
        | error @ quinn::ConnectionError::Reset
        | error @ quinn::ConnectionError::LocallyClosed
        | error @ quinn::ConnectionError::CidsExhausted
        | error @ quinn::ConnectionError::TransportError(_)
        | error @ quinn::ConnectionError::ConnectionClosed(_) => {
            ConnectionErrorIncoming::Undefined(Arc::new(error))
        }
    }
}

fn convert_read_error_to_stream_error(error: ReadError) -> StreamErrorIncoming {
    match error {
        ReadError::Reset(var_int) => StreamErrorIncoming::StreamTerminated {
            error_code: var_int.into_inner(),
        },
        ReadError::ConnectionLost(connection_error) => {
            StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(connection_error),
            }
        }
        error @ ReadError::ClosedStream | error @ ReadError::ZeroRttRejected => {
            StreamErrorIncoming::Unknown(Box::new(error))
        }
        ReadError::IllegalOrderedRead => panic!("fast_h3 only performs ordered reads"),
    }
}

fn convert_write_error_to_stream_error(error: quinn::WriteError) -> StreamErrorIncoming {
    match error {
        quinn::WriteError::Stopped(var_int) => StreamErrorIncoming::StreamTerminated {
            error_code: var_int.into_inner(),
        },
        quinn::WriteError::ConnectionLost(connection_error) => {
            StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(connection_error),
            }
        }
        error @ quinn::WriteError::ClosedStream | error @ quinn::WriteError::ZeroRttRejected => {
            StreamErrorIncoming::Unknown(Box::new(error))
        }
    }
}
