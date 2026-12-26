//! Preserve peer TLS authentication across a WebSocket-terminating proxy.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes, BytesMut};
use futures::{Sink, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_websockets::{Message, WebSocketStream};

use super::*;
use crate::tunnel::common::{FramedReader, FramedWriter};

pub(super) const SUBPROTOCOL: &str = "lowertier-tls-v1";
const ALPN: &[u8] = b"lowertier-wss-cdn/1";
// TLS records fit in this bound. Writes can stop at any byte boundary.
const WRITE_CHUNK_BYTES: usize = 32 * 1024;
const WRITE_SLAB_BYTES: usize = WRITE_CHUNK_BYTES * 2;

struct WebSocketIo<S> {
    socket: WebSocketStream<S>,
    buffered: Bytes,
    write_slab: BytesMut,
    // Client frames are masked in-place inside tokio-websockets, which clones
    // shared slab slices; pass uniquely-owned buffers on the client side and
    // reuse a rolling slab on the unmasked server side.
    reuse_write_slab: bool,
    closed: bool,
}

impl<S> WebSocketIo<S> {
    fn new(socket: WebSocketStream<S>, reuse_write_slab: bool) -> Self {
        Self {
            socket,
            buffered: Bytes::new(),
            write_slab: if reuse_write_slab {
                BytesMut::with_capacity(WRITE_SLAB_BYTES)
            } else {
                BytesMut::new()
            },
            reuse_write_slab,
            closed: false,
        }
    }

    fn prepare_write_buf(&mut self, len: usize) -> BytesMut {
        if !self.reuse_write_slab {
            return BytesMut::with_capacity(len);
        }
        debug_assert!(self.write_slab.is_empty());
        if self.write_slab.capacity() < len && !self.write_slab.try_reclaim(len) {
            self.write_slab = BytesMut::with_capacity(WRITE_SLAB_BYTES.max(len));
        }
        std::mem::take(&mut self.write_slab)
    }

    fn finish_write_buf(&mut self, mut buf: BytesMut) -> Bytes {
        if self.reuse_write_slab {
            let payload = buf.split().freeze();
            self.write_slab = buf;
            payload
        } else {
            buf.freeze()
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WebSocketIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.buffered.is_empty() {
                let count = out.remaining().min(self.buffered.len());
                out.put_slice(&self.buffered[..count]);
                self.buffered.advance(count);
                return Poll::Ready(Ok(()));
            }
            if self.closed {
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut self.socket).poll_next(cx)) {
                Some(Ok(message)) if message.is_binary() => {
                    self.buffered = message.into_payload().into()
                }
                Some(Ok(message)) if message.is_close() => self.closed = true,
                Some(Ok(message)) if message.is_text() => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "CDN TLS requires binary WebSocket messages",
                    )));
                }
                Some(Ok(_)) => {}
                Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
                None => self.closed = true,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WebSocketIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(Pin::new(&mut self.socket).poll_ready(cx)).map_err(io::Error::other)?;
        let count = data.len().min(WRITE_CHUNK_BYTES);
        let mut buf = self.prepare_write_buf(count);
        buf.extend_from_slice(&data[..count]);
        let payload = self.finish_write_buf(buf);
        Pin::new(&mut self.socket)
            .start_send(Message::binary(payload))
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(count))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut total = 0usize;
        for slice in bufs {
            total = total.saturating_add(slice.len());
            if total >= WRITE_CHUNK_BYTES {
                total = WRITE_CHUNK_BYTES;
                break;
            }
        }
        if total == 0 {
            return Poll::Ready(Ok(0));
        }
        ready!(Pin::new(&mut self.socket).poll_ready(cx)).map_err(io::Error::other)?;
        let mut buf = self.prepare_write_buf(total);
        let mut remaining = total;
        for slice in bufs {
            if remaining == 0 {
                break;
            }
            let take = slice.len().min(remaining);
            if take > 0 {
                buf.extend_from_slice(&slice[..take]);
                remaining -= take;
            }
        }
        let payload = self.finish_write_buf(buf);
        Pin::new(&mut self.socket)
            .start_send(Message::binary(payload))
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(total))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}

fn wrap<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    info: TunnelInfo,
    binding: TransportBinding,
    guard: Option<Arc<super::super::ProbeGuard>>,
) -> Box<dyn Tunnel> {
    let (read, write) = tokio::io::split(stream);
    let mut tunnel = TunnelWrapper::new_with_transport_binding(
        FramedReader::new_with_initial_capacity(read, MAX_WS_MESSAGE_BYTES, 4096),
        FramedWriter::new(write),
        Some(info),
        Some(binding),
    );
    if let Some(guard) = guard {
        tunnel = tunnel.with_probe_guard(guard);
    }
    Box::new(tunnel)
}

fn cdn_tls_acceptor() -> Result<&'static TlsAcceptor, TunnelError> {
    static ACCEPTOR: std::sync::OnceLock<TlsAcceptor> = std::sync::OnceLock::new();
    if let Some(acceptor) = ACCEPTOR.get() {
        return Ok(acceptor);
    }
    let mut config = wss_server_config(&crate::common::config::gen_default_flags())?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    Ok(ACCEPTOR.get_or_init(|| acceptor))
}

pub(super) async fn accept<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    socket: WebSocketStream<S>,
    info: TunnelInfo,
    guard: Arc<super::super::ProbeGuard>,
) -> Result<Box<dyn Tunnel>, TunnelError> {
    let stream = cdn_tls_acceptor()?
        .accept(WebSocketIo::new(socket, true))
        .await?;
    let binding = derive_wss_binding(|output| {
        stream
            .get_ref()
            .1
            .export_keying_material(
                output,
                WSS_TRANSPORT_BINDING_LABEL,
                Some(WSS_TRANSPORT_BINDING_CONTEXT),
            )
            .map(|_| ())
    })?;
    Ok(wrap(stream, info, binding, Some(guard)))
}

pub(super) async fn connect<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    socket: WebSocketStream<S>,
    info: TunnelInfo,
) -> Result<Box<dyn Tunnel>, TunnelError> {
    // Noise authenticates this endpoint and binds its transcript to inner TLS.
    // The outer CDN TLS connection still requires a valid public certificate.
    let stream = super::super::browser_tls::connect(
        WebSocketIo::new(socket, false),
        "challenges.cloudflare.com",
        &[ALPN],
        false,
    )
    .await?;
    let binding = derive_wss_binding(|output| {
        stream
            .get_ref()
            .1
            .export_keying_material(
                output,
                WSS_TRANSPORT_BINDING_LABEL,
                Some(WSS_TRANSPORT_BINDING_CONTEXT),
            )
            .map(|_| ())
    })?;
    Ok(wrap(stream, info, binding, None))
}
