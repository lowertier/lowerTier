#![cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]

#[cfg(all(feature = "rustls-aws-lc-rs", not(feature = "rustls-ring")))]
use rustls::crypto::aws_lc_rs::default_provider;
#[cfg(feature = "rustls-ring")]
use rustls::crypto::ring::default_provider;

use std::{
    convert::TryInto,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    pin::pin,
    str,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
};

use crate::runtime::TokioRuntime;
use crate::{Duration, Instant};
use bytes::Bytes;
use proto::{crypto::rustls::QuicClientConfig, RandomConnectionIdGenerator};
use rand::{rngs::StdRng, RngCore, SeedableRng};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    RootCertStore,
};
use tokio::time::{sleep, timeout};
use tokio::{
    join,
    runtime::{Builder, Runtime},
};
use tracing::{error_span, info};
use tracing_futures::Instrument as _;
use tracing_subscriber::EnvFilter;

use super::{ClientConfig, Endpoint, EndpointConfig, RecvStream, SendStream, TransportConfig};

#[test]
fn handshake_timeout() {
    let _guard = subscribe();
    let runtime = rt_threaded();
    let client = {
        let _guard = runtime.enter();
        Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap()
    };

    // Avoid NoRootAnchors error
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.into()).unwrap();

    let mut client_config = crate::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    const IDLE_TIMEOUT: Duration = Duration::from_millis(500);
    let mut transport_config = crate::TransportConfig::default();
    transport_config
        .max_idle_timeout(Some(IDLE_TIMEOUT.try_into().unwrap()))
        .initial_rtt(Duration::from_millis(10));
    client_config.transport_config(Arc::new(transport_config));

    let start = Instant::now();
    runtime.block_on(async move {
        match client
            .connect_with(
                client_config,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
                "localhost",
            )
            .unwrap()
            .await
        {
            Err(crate::ConnectionError::TimedOut) => {}
            Err(e) => panic!("unexpected error: {e:?}"),
            Ok(_) => panic!("unexpected success"),
        }
    });
    let dt = start.elapsed();
    assert!(dt > IDLE_TIMEOUT && dt < 2 * IDLE_TIMEOUT);
}

#[tokio::test]
async fn close_endpoint() {
    let _guard = subscribe();

    // Avoid NoRootAnchors error
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.into()).unwrap();

    let mut endpoint =
        Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    endpoint
        .set_default_client_config(ClientConfig::with_root_certificates(Arc::new(roots)).unwrap());

    let conn = endpoint
        .connect(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234),
            "localhost",
        )
        .unwrap();

    tokio::spawn(async move {
        let _ = conn.await;
    });

    let conn = endpoint
        .connect(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234),
            "localhost",
        )
        .unwrap();
    endpoint.close(0u32.into(), &[]);
    match conn.await {
        Err(crate::ConnectionError::LocallyClosed) => (),
        Err(e) => panic!("unexpected error: {e}"),
        Ok(_) => {
            panic!("unexpected success");
        }
    }
}

#[test]
fn local_addr() {
    let socket = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    let runtime = rt_basic();
    let ep = {
        let _guard = runtime.enter();
        Endpoint::new(Default::default(), None, socket, Arc::new(TokioRuntime)).unwrap()
    };
    assert_eq!(
        addr,
        ep.local_addr()
            .expect("Could not obtain our local endpoint")
    );
}

#[test]
fn read_after_close() {
    let _guard = subscribe();
    let runtime = rt_basic();
    let endpoint = {
        let _guard = runtime.enter();
        endpoint()
    };

    const MSG: &[u8] = b"goodbye!";
    let endpoint2 = endpoint.clone();
    runtime.spawn(async move {
        let new_conn = endpoint2
            .accept()
            .await
            .expect("endpoint")
            .await
            .expect("connection");
        let mut s = new_conn.open_uni().await.unwrap();
        s.write_all(MSG).await.unwrap();
        s.finish().unwrap();
        // Wait for the stream to be closed, one way or another.
        _ = s.stopped().await;
    });
    runtime.block_on(async move {
        let new_conn = endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap()
            .await
            .expect("connect");
        sleep(Duration::from_millis(100)).await;
        let mut stream = new_conn.accept_uni().await.expect("incoming streams");
        let msg = stream.read_to_end(usize::MAX).await.expect("read_to_end");
        assert_eq!(msg, MSG);
    });
}

#[test]
fn export_keying_material() {
    let _guard = subscribe();
    let runtime = rt_basic();
    let endpoint = {
        let _guard = runtime.enter();
        endpoint()
    };

    runtime.block_on(async move {
        let outgoing_conn_fut = tokio::spawn({
            let endpoint = endpoint.clone();
            async move {
                endpoint
                    .connect(endpoint.local_addr().unwrap(), "localhost")
                    .unwrap()
                    .await
                    .expect("connect")
            }
        });
        let incoming_conn_fut = tokio::spawn({
            let endpoint = endpoint.clone();
            async move {
                endpoint
                    .accept()
                    .await
                    .expect("endpoint")
                    .await
                    .expect("connection")
            }
        });
        let outgoing_conn = outgoing_conn_fut.await.unwrap();
        let incoming_conn = incoming_conn_fut.await.unwrap();
        let mut i_buf = [0u8; 64];
        incoming_conn
            .export_keying_material(&mut i_buf, b"asdf", b"qwer")
            .unwrap();
        let mut o_buf = [0u8; 64];
        outgoing_conn
            .export_keying_material(&mut o_buf, b"asdf", b"qwer")
            .unwrap();
        assert_eq!(&i_buf[..], &o_buf[..]);
    });
}

#[tokio::test]
async fn ip_blocking() {
    let _guard = subscribe();
    let endpoint_factory = EndpointFactory::new();
    let client_1 = endpoint_factory.endpoint();
    let client_1_addr = client_1.local_addr().unwrap();
    let client_2 = endpoint_factory.endpoint();
    let server = endpoint_factory.endpoint();
    let server_addr = server.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        loop {
            let accepting = server.accept().await.unwrap();
            if accepting.remote_address() == client_1_addr {
                accepting.refuse();
            } else if accepting.remote_address_validated() {
                accepting.await.expect("connection");
            } else {
                accepting.retry().unwrap();
            }
        }
    });
    tokio::join!(
        async move {
            let e = client_1
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .expect_err("server should have blocked this");
            assert!(
                matches!(e, crate::ConnectionError::ConnectionClosed(_)),
                "wrong error"
            );
        },
        async move {
            client_2
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .expect("connect");
        }
    );
    server_task.abort();
}

/// Construct an endpoint suitable for connecting to itself
fn endpoint() -> Endpoint {
    EndpointFactory::new().endpoint()
}

fn endpoint_with_config(transport_config: TransportConfig) -> Endpoint {
    EndpointFactory::new().endpoint_with_config(transport_config)
}

/// Constructs endpoints suitable for connecting to themselves and each other
struct EndpointFactory {
    cert: rcgen::CertifiedKey<rcgen::KeyPair>,
    endpoint_config: EndpointConfig,
}

impl EndpointFactory {
    fn new() -> Self {
        Self {
            cert: rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap(),
            endpoint_config: EndpointConfig::default(),
        }
    }

    fn endpoint(&self) -> Endpoint {
        self.endpoint_with_config(TransportConfig::default())
    }

    fn endpoint_with_config(&self, transport_config: TransportConfig) -> Endpoint {
        let key = PrivateKeyDer::Pkcs8(self.cert.signing_key.serialize_der().into());
        let transport_config = Arc::new(transport_config);
        let mut server_config =
            crate::ServerConfig::with_single_cert(vec![self.cert.cert.der().clone()], key).unwrap();
        server_config.transport_config(transport_config.clone());

        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.cert.der().clone()).unwrap();
        let mut endpoint = Endpoint::new(
            self.endpoint_config.clone(),
            Some(server_config),
            UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap(),
            Arc::new(TokioRuntime),
        )
        .unwrap();
        let mut client_config = ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
        client_config.transport_config(transport_config);
        endpoint.set_default_client_config(client_config);

        endpoint
    }
}

#[tokio::test]
async fn zero_rtt() {
    let _guard = subscribe();
    let endpoint = endpoint();

    const MSG0: &[u8] = b"zero";
    const MSG1: &[u8] = b"one";
    let endpoint2 = endpoint.clone();
    tokio::spawn(async move {
        for _ in 0..2 {
            let incoming = endpoint2.accept().await.unwrap().accept().unwrap();
            let (connection, established) = incoming.into_0rtt().unwrap_or_else(|_| unreachable!());
            let c = connection.clone();
            tokio::spawn(async move {
                while let Ok(mut x) = c.accept_uni().await {
                    let msg = x.read_to_end(usize::MAX).await.unwrap();
                    assert_eq!(msg, MSG0);
                }
            });
            info!("sending 0.5-RTT");
            let mut s = connection.open_uni().await.expect("open_uni");
            s.write_all(MSG0).await.expect("write");
            s.finish().unwrap();
            established.await;
            info!("sending 1-RTT");
            let mut s = connection.open_uni().await.expect("open_uni");
            s.write_all(MSG1).await.expect("write");
            // The peer might close the connection before ACKing
            let _ = s.finish();
        }
    });

    let connection = endpoint
        .connect(endpoint.local_addr().unwrap(), "localhost")
        .unwrap()
        .into_0rtt()
        .err()
        .expect("0-RTT succeeded without keys")
        .await
        .expect("connect");

    {
        let mut stream = connection.accept_uni().await.expect("incoming streams");
        let msg = stream.read_to_end(usize::MAX).await.expect("read_to_end");
        assert_eq!(msg, MSG0);
        // Read a 1-RTT message to ensure the handshake completes fully, allowing the server's
        // NewSessionTicket frame to be received.
        let mut stream = connection.accept_uni().await.expect("incoming streams");
        let msg = stream.read_to_end(usize::MAX).await.expect("read_to_end");
        assert_eq!(msg, MSG1);
        drop(connection);
    }

    info!("initial connection complete");

    let (connection, zero_rtt) = endpoint
        .connect(endpoint.local_addr().unwrap(), "localhost")
        .unwrap()
        .into_0rtt()
        .unwrap_or_else(|_| panic!("missing 0-RTT keys"));
    // Send something ASAP to use 0-RTT
    let c = connection.clone();
    tokio::spawn(async move {
        let mut s = c.open_uni().await.expect("0-RTT open uni");
        info!("sending 0-RTT");
        s.write_all(MSG0).await.expect("0-RTT write");
        s.finish().unwrap();
    });

    let mut stream = connection.accept_uni().await.expect("incoming streams");
    let msg = stream.read_to_end(usize::MAX).await.expect("read_to_end");
    assert_eq!(msg, MSG0);
    assert!(zero_rtt.await);

    drop((stream, connection));

    endpoint.wait_idle().await;
}

#[test]
#[cfg_attr(
    any(target_os = "solaris", target_os = "illumos"),
    ignore = "Fails on Solaris and Illumos"
)]
fn echo_v6() {
    run_echo(EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        nr_streams: 1,
        stream_size: 10 * 1024,
        receive_window: None,
        stream_receive_window: None,
    });
}

#[test]
#[cfg_attr(target_os = "solaris", ignore = "Sometimes hangs in poll() on Solaris")]
fn echo_v4() {
    run_echo(EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nr_streams: 1,
        stream_size: 10 * 1024,
        receive_window: None,
        stream_receive_window: None,
    });
}

#[test]
#[cfg_attr(target_os = "solaris", ignore = "Hangs in poll() on Solaris")]
fn echo_dualstack() {
    run_echo(EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nr_streams: 1,
        stream_size: 10 * 1024,
        receive_window: None,
        stream_receive_window: None,
    });
}

#[test]
#[ignore]
#[cfg_attr(target_os = "solaris", ignore = "Hangs in poll() on Solaris")]
fn stress_receive_window() {
    run_echo(EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nr_streams: 50,
        stream_size: 25 * 1024 + 11,
        receive_window: Some(37),
        stream_receive_window: Some(100 * 1024 * 1024),
    });
}

#[test]
#[ignore]
#[cfg_attr(target_os = "solaris", ignore = "Hangs in poll() on Solaris")]
fn stress_stream_receive_window() {
    // Note that there is no point in running this with too many streams,
    // since the window is only active within a stream.
    run_echo(EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nr_streams: 2,
        stream_size: 250 * 1024 + 11,
        receive_window: Some(100 * 1024 * 1024),
        stream_receive_window: Some(37),
    });
}

#[test]
#[ignore]
#[cfg_attr(target_os = "solaris", ignore = "Hangs in poll() on Solaris")]
fn stress_both_windows() {
    run_echo(EchoArgs {
        client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        nr_streams: 50,
        stream_size: 25 * 1024 + 11,
        receive_window: Some(37),
        stream_receive_window: Some(37),
    });
}

fn run_echo(args: EchoArgs) {
    let _guard = subscribe();
    let runtime = rt_basic();
    let handle = {
        // Use small receive windows
        let mut transport_config = TransportConfig::default();
        if let Some(receive_window) = args.receive_window {
            transport_config.receive_window(receive_window.try_into().unwrap());
        }
        if let Some(stream_receive_window) = args.stream_receive_window {
            transport_config.stream_receive_window(stream_receive_window.try_into().unwrap());
        }
        transport_config.max_concurrent_bidi_streams(1_u8.into());
        transport_config.max_concurrent_uni_streams(1_u8.into());
        let transport_config = Arc::new(transport_config);

        // We don't use the `endpoint` helper here because we want two different endpoints with
        // different addresses.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let cert = CertificateDer::from(cert.cert);
        let mut server_config =
            crate::ServerConfig::with_single_cert(vec![cert.clone()], key.into()).unwrap();

        server_config.transport = transport_config.clone();
        let server_sock = UdpSocket::bind(args.server_addr).unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let server = {
            let _guard = runtime.enter();
            let _guard = error_span!("server").entered();
            Endpoint::new(
                Default::default(),
                Some(server_config),
                server_sock,
                Arc::new(TokioRuntime),
            )
            .unwrap()
        };

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut client_crypto =
            rustls::ClientConfig::builder_with_provider(default_provider().into())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        client_crypto.key_log = Arc::new(rustls::KeyLogFile::new());

        let mut client = {
            let _guard = runtime.enter();
            let _guard = error_span!("client").entered();
            Endpoint::client(args.client_addr).unwrap()
        };
        let mut client_config =
            ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_crypto).unwrap()));
        client_config.transport_config(transport_config);
        client.set_default_client_config(client_config);

        let handle = runtime.spawn(async move {
            let incoming = server.accept().await.unwrap();

            // Note for anyone modifying the platform support in this test:
            // If `local_ip` gets available on additional platforms - which
            // requires modifying this test - please update the list of supported
            // platforms in the doc comment of `quinn_udp::RecvMeta::dst_ip`.
            if cfg!(target_os = "linux")
                || cfg!(target_os = "android")
                || cfg!(target_os = "freebsd")
                || cfg!(target_os = "openbsd")
                || cfg!(target_os = "netbsd")
                || cfg!(target_os = "macos")
                || cfg!(target_os = "windows")
            {
                let local_ip = incoming.local_ip().expect("Local IP must be available");
                assert!(local_ip.is_loopback());
            } else {
                assert_eq!(None, incoming.local_ip());
            }

            let new_conn = incoming.await.unwrap();
            tokio::spawn(async move {
                while let Ok(stream) = new_conn.accept_bi().await {
                    tokio::spawn(echo(stream));
                }
            });
            server.wait_idle().await;
        });

        info!("connecting from {} to {}", args.client_addr, server_addr);
        runtime.block_on(
            async move {
                let new_conn = client
                    .connect(server_addr, "localhost")
                    .unwrap()
                    .await
                    .expect("connect");

                /// This is just an arbitrary number to generate deterministic test data
                const SEED: u64 = 0x12345678;

                for i in 0..args.nr_streams {
                    println!("Opening stream {i}");
                    let (mut send, mut recv) = new_conn.open_bi().await.expect("stream open");
                    let msg = gen_data(args.stream_size, SEED);

                    let send_task = async {
                        send.write_all(&msg).await.expect("write");
                        send.finish().unwrap();
                    };
                    let recv_task = async { recv.read_to_end(usize::MAX).await.expect("read") };

                    let (_, data) = tokio::join!(send_task, recv_task);

                    assert_eq!(data[..], msg[..], "Data mismatch");
                }
                new_conn.close(0u32.into(), b"done");
                client.wait_idle().await;
            }
            .instrument(error_span!("client")),
        );
        handle
    };
    runtime.block_on(handle).unwrap();
}

struct EchoArgs {
    client_addr: SocketAddr,
    server_addr: SocketAddr,
    nr_streams: usize,
    stream_size: usize,
    receive_window: Option<u64>,
    stream_receive_window: Option<u64>,
}

async fn echo((mut send, mut recv): (SendStream, RecvStream)) {
    loop {
        // These are 32 buffers, for reading approximately 32kB at once
        #[rustfmt::skip]
        let mut bufs = [
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
            Bytes::new(), Bytes::new(), Bytes::new(), Bytes::new(),
        ];

        match recv.read_chunks(&mut bufs).await.expect("read chunks") {
            Some(n) => {
                send.write_all_chunks(&mut bufs[..n])
                    .await
                    .expect("write chunks");
            }
            None => break,
        }
    }

    let _ = send.finish();
}

fn gen_data(size: usize, seed: u64) -> Vec<u8> {
    let mut rng: StdRng = SeedableRng::seed_from_u64(seed);
    let mut buf = vec![0; size];
    rng.fill_bytes(&mut buf);
    buf
}

fn subscribe() -> tracing::subscriber::DefaultGuard {
    let sub = tracing_subscriber::FmtSubscriber::builder()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(|| TestWriter)
        .finish();
    tracing::subscriber::set_default(sub)
}

struct TestWriter;

impl std::io::Write for TestWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        print!(
            "{}",
            str::from_utf8(buf).expect("tried to log invalid UTF-8")
        );
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        io::stdout().flush()
    }
}

fn rt_basic() -> Runtime {
    Builder::new_current_thread().enable_all().build().unwrap()
}

fn rt_threaded() -> Runtime {
    Builder::new_multi_thread().enable_all().build().unwrap()
}

#[tokio::test]
async fn rebind_recv() {
    let _guard = subscribe();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let cert = CertificateDer::from(cert.cert);

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();

    let mut client = Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let mut client_config = ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    client_config.transport_config(Arc::new({
        let mut cfg = TransportConfig::default();
        cfg.max_concurrent_uni_streams(1u32.into());
        cfg
    }));
    client.set_default_client_config(client_config);

    let server_config =
        crate::ServerConfig::with_single_cert(vec![cert.clone()], key.into()).unwrap();
    let server = {
        let _guard = tracing::error_span!("server").entered();
        Endpoint::server(
            server_config,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .unwrap()
    };
    let server_addr = server.local_addr().unwrap();

    const MSG: &[u8; 5] = b"hello";

    let write_send = Arc::new(tokio::sync::Notify::new());
    let write_recv = write_send.clone();
    let connected_send = Arc::new(tokio::sync::Notify::new());
    let connected_recv = connected_send.clone();
    let server = tokio::spawn(async move {
        let connection = server.accept().await.unwrap().await.unwrap();
        info!("got conn");
        connected_send.notify_one();
        write_recv.notified().await;
        let mut stream = connection.open_uni().await.unwrap();
        stream.write_all(MSG).await.unwrap();
        stream.finish().unwrap();
        // Wait for the stream to be closed, one way or another.
        _ = stream.stopped().await;
    });

    let connection = {
        let _guard = tracing::error_span!("client").entered();
        client
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap()
    };
    info!("connected");
    connected_recv.notified().await;
    client
        .rebind(UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap())
        .unwrap();
    info!("rebound");
    write_send.notify_one();
    let mut stream = connection.accept_uni().await.unwrap();
    assert_eq!(stream.read_to_end(MSG.len()).await.unwrap(), MSG);
    server.await.unwrap();
}

#[tokio::test]
async fn stream_id_flow_control() {
    let _guard = subscribe();
    let mut cfg = TransportConfig::default();
    cfg.max_concurrent_uni_streams(1u32.into());
    let endpoint = endpoint_with_config(cfg);

    let (client, server) = tokio::join!(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await }
    );
    let client = client.unwrap();
    let server = server.unwrap();

    // If `open_uni` doesn't get unblocked when the previous stream is dropped, this will time out.
    tokio::join!(
        async {
            client.open_uni().await.unwrap();
        },
        async {
            client.open_uni().await.unwrap();
        },
        async {
            client.open_uni().await.unwrap();
        },
        async {
            server.accept_uni().await.unwrap();
            server.accept_uni().await.unwrap();
        }
    );
}

#[tokio::test]
async fn two_datagram_readers() {
    let _guard = subscribe();
    let endpoint = endpoint();

    let (client, server) = tokio::join!(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await }
    );
    let client = client.unwrap();
    let server = server.unwrap();

    let done = tokio::sync::Notify::new();
    let (a, b, ()) = tokio::join!(
        async {
            let x = client.read_datagram().await.unwrap();
            done.notify_waiters();
            x
        },
        async {
            let x = client.read_datagram().await.unwrap();
            done.notify_waiters();
            x
        },
        async {
            server.send_datagram(b"one"[..].into()).unwrap();
            done.notified().await;
            server.send_datagram_wait(b"two"[..].into()).await.unwrap();
        }
    );
    assert!(*a == *b"one" || *b == *b"one");
    assert!(*a == *b"two" || *b == *b"two");
}

#[tokio::test]
async fn one_datagram_batch_read_drains_to_its_bound() {
    let _guard = subscribe();
    let endpoint = endpoint();

    let (client, server) = tokio::join!(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await }
    );
    let client = client.unwrap();
    let server = server.unwrap();

    for value in 0_u8..4 {
        server
            .send_datagram_wait(Bytes::from(vec![value]))
            .await
            .unwrap();
    }

    let first = client
        .read_datagrams(Vec::with_capacity(3), 3)
        .await
        .unwrap();
    assert_eq!(
        first.iter().map(|datagram| datagram[0]).collect::<Vec<_>>(),
        vec![0, 1, 2]
    );

    let second = client.read_datagrams(first, 3).await.unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0][0], 3);
}

#[tokio::test]
async fn datagram_batch_reader_does_not_lose_edge_wakes() {
    let _guard = subscribe();
    let endpoint = endpoint();

    let (client, server) = tokio::join!(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await }
    );
    let client = client.unwrap();
    let server = server.unwrap();

    for value in 0_u8..16 {
        let reader = {
            let client = client.clone();
            tokio::spawn(async move {
                client
                    .read_datagrams(Vec::with_capacity(4), 4)
                    .await
                    .unwrap()
            })
        };
        tokio::task::yield_now().await;
        server
            .send_datagram_wait(Bytes::from(vec![value]))
            .await
            .unwrap();
        let datagrams = timeout(Duration::from_secs(1), reader)
            .await
            .expect("the registered batch reader must receive the edge wake")
            .unwrap();
        assert_eq!(datagrams[0][0], value);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn datagram_batch_writer_does_not_lose_edge_wakes() {
    use std::collections::VecDeque;

    let mut config = TransportConfig::default();
    // Every batch must wait for the driver to drain the one-datagram buffer.
    config.datagram_send_buffer_size(64);
    config.datagram_receive_buffer_size(Some(1024 * 1024));
    let endpoint = endpoint_with_config(config);
    let (client, server) = tokio::join!(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await }
    );
    let client = client.unwrap();
    let server = server.unwrap();
    let reader = tokio::spawn(async move { while server.read_datagram().await.is_ok() {} });

    let payload = Bytes::from_static(&[0x5a; 64]);
    let mut batch = VecDeque::with_capacity(32);
    for round in 0..2048 {
        batch.extend((0..32).map(|_| payload.clone()));
        let (result, remaining) =
            timeout(Duration::from_secs(2), client.send_datagrams_wait(batch))
                .await
                .unwrap_or_else(|_| panic!("batch {round} lost its queue-space wakeup"));
        result.unwrap();
        assert!(remaining.is_empty());
        batch = remaining;
    }
    client.close(0_u32.into(), b"done");
    reader.await.unwrap();
}

#[tokio::test]
async fn multiple_conns_with_zero_length_cids() {
    let _guard = subscribe();
    let mut factory = EndpointFactory::new();
    factory
        .endpoint_config
        .cid_generator(|| Box::new(RandomConnectionIdGenerator::new(0)));
    let server = {
        let _guard = error_span!("server").entered();
        factory.endpoint()
    };
    let server_addr = server.local_addr().unwrap();

    let client1 = {
        let _guard = error_span!("client1").entered();
        factory.endpoint()
    };
    let client2 = {
        let _guard = error_span!("client2").entered();
        factory.endpoint()
    };

    let client1 = async move {
        let conn = client1
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        conn.closed().await;
    }
    .instrument(error_span!("client1"));
    let client2 = async move {
        let conn = client2
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        conn.closed().await;
    }
    .instrument(error_span!("client2"));
    let server = async move {
        let client1 = server.accept().await.unwrap().await.unwrap();
        let client2 = server.accept().await.unwrap().await.unwrap();
        // Both connections are now concurrently live.
        client1.close(42u32.into(), &[]);
        client2.close(42u32.into(), &[]);
    }
    .instrument(error_span!("server"));
    tokio::join!(client1, client2, server);
}

#[tokio::test]
async fn stream_stopped() {
    let _guard = subscribe();
    let factory = EndpointFactory::new();
    let server = {
        let _guard = error_span!("server").entered();
        factory.endpoint()
    };
    let server_addr = server.local_addr().unwrap();

    let client = {
        let _guard = error_span!("client1").entered();
        factory.endpoint()
    };

    let client = async move {
        let conn = client
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut stream = conn.open_uni().await.unwrap();
        let stopped1 = stream.stopped();
        let stopped2 = stream.stopped();
        let stopped3 = stream.stopped();

        stream.write_all(b"hi").await.unwrap();
        // spawn one of the futures into a task
        let stopped1 = tokio::task::spawn(stopped1);
        // verify that both futures resolved
        let (stopped1, stopped2) = tokio::join!(stopped1, stopped2);
        assert!(matches!(stopped1, Ok(Ok(Some(val))) if val == 42u32.into()));
        assert!(matches!(stopped2, Ok(Some(val)) if val == 42u32.into()));
        // drop the stream
        drop(stream);
        // verify that a future also resolves after dropping the stream
        let stopped3 = stopped3.await;
        assert_eq!(stopped3, Ok(Some(42u32.into())));
    };
    let client = timeout(Duration::from_millis(100), client).instrument(error_span!("client"));
    let server = async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let mut stream = conn.accept_uni().await.unwrap();
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        stream.stop(42u32.into()).unwrap();
        conn
    }
    .instrument(error_span!("server"));
    let (client, conn) = tokio::join!(client, server);
    client.expect("timeout");
    drop(conn);
}

#[tokio::test]
async fn stream_stopped_2() {
    let _guard = subscribe();
    let endpoint = endpoint();

    let (conn, _server_conn) = tokio::try_join!(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await }
    )
    .unwrap();
    let send_stream = conn.open_uni().await.unwrap();
    let stopped = timeout(Duration::from_millis(100), send_stream.stopped())
        .instrument(error_span!("stopped"));
    tokio::pin!(stopped);
    // poll the future once so that the waker is registered.
    tokio::select! {
        biased;
        _x = &mut stopped => {},
        _x = std::future::ready(()) => {}
    }
    // drop the send stream
    drop(send_stream);
    // make sure the stopped future still resolves
    let res = stopped.await;
    assert_eq!(res, Ok(Ok(None)));
}

#[tokio::test]
async fn stream_drop_removes_blocked_reader() {
    let _guard = subscribe();

    for drop_stream in [false, true] {
        let endpoint_factory = EndpointFactory::new();
        let server = endpoint_factory.endpoint();
        let server_address = server.local_addr().unwrap();
        let client = endpoint_factory.endpoint();

        let server_task = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let mut stream = conn.accept_uni().await.unwrap();

            // read "hello"
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();

            let (waker, wake_counter) = new_count_waker();
            let mut cx = Context::from_waker(&waker);
            // do a blocking read which will add the stream in conn.blocked_readers
            {
                let mut buf = [0u8; 64];
                let read_fut = stream.read(&mut buf);
                tokio::pin!(read_fut);
                assert!(matches!(read_fut.as_mut().poll(&mut cx), Poll::Pending));
            }

            if !drop_stream {
                assert_eq!(wake_counter.wakes(), 0);
                // We have a blocked reader, closing the connection should wake it. We use this as
                // a proxy to assert that the stream is in conn.blocked_readers.
                conn.close(0u32.into(), b"done");
                assert_eq!(wake_counter.wakes(), 1);
            } else {
                // dropping the stream should remove it from conn.blocked_readers, so we don't
                // expect any wakeups
                drop(stream);
                assert_eq!(wake_counter.wakes(), 0, "no wakeups should have occurred");
                conn.close(0u32.into(), b"done");
                assert_eq!(wake_counter.wakes(), 0, "no wakeups should have occurred");
            }
        });

        let conn = client
            .connect(server_address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut stream = conn.open_uni().await.unwrap();
        // need to send some data to actually start the stream
        stream.write_all(b"hello").await.unwrap();

        server_task.await.unwrap();
    }
}

/// Test that dropping a `RecvStream` after cancelling a read and then
/// explicitly `stop`ing it doesn't panic.
#[tokio::test]
async fn recv_stream_cancel_stop_drop() {
    let _guard = subscribe();
    let factory = EndpointFactory::new();
    let server = {
        let _guard = error_span!("server").entered();
        factory.endpoint()
    };
    let server_addr = server.local_addr().unwrap();

    let client = {
        let _guard = error_span!("client").entered();
        factory.endpoint()
    };
    let recv_dropped = tokio::sync::SetOnce::new();
    join!(
        async {
            let conn = server.accept().await.unwrap().await.unwrap();
            let mut recv = conn.accept_uni().await.unwrap();
            // Create a future to read from the stream, poll it once, then immediately drop it
            {
                let fut = pin!(recv.read_to_end(usize::MAX));
                let mut cx = Context::from_waker(Waker::noop());
                assert!(fut.poll(&mut cx).is_pending());
            }
            recv_dropped.set(()).unwrap();
            recv.stop(0u32.into()).unwrap();
        },
        async {
            let conn = client
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .unwrap();
            let mut send = conn.open_uni().await.unwrap();
            _ = send.write_all(b"hello").await;
            // Don't drop (finish) the send stream until the read has been
            // cancelled by the server, ensuring that read_to_end can't complete
            // immediately.
            recv_dropped.wait().await;
        },
    );
}

#[derive(Default)]
struct WakeCounter {
    wakes: AtomicUsize,
}

impl WakeCounter {
    fn wakes(&self) -> usize {
        self.wakes.load(Ordering::SeqCst)
    }
}

fn new_count_waker() -> (Waker, Arc<WakeCounter>) {
    // instance of WakeCounter
    let counter = Arc::new(WakeCounter::default());

    // convert
    let waker = unsafe { Waker::from_raw(raw_waker(counter.clone())) };
    (waker, counter)
}

fn raw_waker(counter: Arc<WakeCounter>) -> RawWaker {
    // Store an Arc<WakeCounter> behind the raw pointer.
    let ptr = Arc::into_raw(counter) as *const ();
    RawWaker::new(ptr, &VTABLE)
}

static VTABLE: RawWakerVTable =
    RawWakerVTable::new(clone_waker, wake_waker, wake_by_ref_waker, drop_waker);

unsafe fn clone_waker(data: *const ()) -> RawWaker {
    let arc = Arc::<WakeCounter>::from_raw(data as *const WakeCounter);
    let cloned = arc.clone();
    std::mem::forget(arc);
    raw_waker(cloned)
}

unsafe fn wake_waker(data: *const ()) {
    let arc = Arc::<WakeCounter>::from_raw(data as *const WakeCounter);
    arc.wakes.fetch_add(1, Ordering::SeqCst);
    // arc drops here
}

unsafe fn wake_by_ref_waker(data: *const ()) {
    let arc = Arc::<WakeCounter>::from_raw(data as *const WakeCounter);
    arc.wakes.fetch_add(1, Ordering::SeqCst);
    std::mem::forget(arc);
}

unsafe fn drop_waker(data: *const ()) {
    drop(Arc::<WakeCounter>::from_raw(data as *const WakeCounter));
}

#[derive(Debug)]
struct ControlledUdpSocket {
    inner: Arc<dyn crate::AsyncUdpSocket>,
    blocked: std::sync::atomic::AtomicBool,
    send_budget: AtomicUsize,
    try_send_calls: AtomicUsize,
    poll_writable_calls: AtomicUsize,
    single_segment: bool,
    poller_waker: std::sync::Mutex<Option<Waker>>,
}

impl ControlledUdpSocket {
    fn new(inner: Arc<dyn crate::AsyncUdpSocket>, single_segment: bool) -> Arc<Self> {
        Arc::new(Self {
            inner,
            blocked: std::sync::atomic::AtomicBool::new(false),
            send_budget: AtomicUsize::new(usize::MAX),
            try_send_calls: AtomicUsize::new(0),
            poll_writable_calls: AtomicUsize::new(0),
            single_segment,
            poller_waker: std::sync::Mutex::new(None),
        })
    }

    fn set_blocked(&self, blocked: bool) {
        self.blocked.store(blocked, Ordering::SeqCst);
        if !blocked {
            if let Some(waker) = self.poller_waker.lock().unwrap().take() {
                waker.wake();
            }
        }
    }

    fn allow_sends(&self, budget: usize) {
        self.send_budget.store(budget, Ordering::SeqCst);
        self.blocked.store(false, Ordering::SeqCst);
        if let Some(waker) = self.poller_waker.lock().unwrap().take() {
            waker.wake();
        }
    }

    fn consume_send_budget(&self) -> bool {
        let mut current = self.send_budget.load(Ordering::SeqCst);
        loop {
            if current == 0 {
                return false;
            }
            if current == usize::MAX {
                return true;
            }
            match self.send_budget.compare_exchange_weak(
                current,
                current - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(next) => current = next,
            }
        }
    }
}

#[derive(Debug)]
struct ControlledUdpPoller {
    socket: Arc<ControlledUdpSocket>,
    inner: std::pin::Pin<Box<dyn crate::UdpPoller>>,
}

impl crate::UdpPoller for ControlledUdpPoller {
    fn poll_writable(mut self: std::pin::Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.socket
            .poll_writable_calls
            .fetch_add(1, Ordering::SeqCst);
        if self.socket.blocked.load(Ordering::SeqCst)
            || self.socket.send_budget.load(Ordering::SeqCst) == 0
        {
            *self.socket.poller_waker.lock().unwrap() = Some(cx.waker().clone());
            // Re-check after storing waker to avoid lost wakeups.
            if self.socket.blocked.load(Ordering::SeqCst)
                || self.socket.send_budget.load(Ordering::SeqCst) == 0
            {
                return Poll::Pending;
            }
        }
        self.inner.as_mut().poll_writable(cx)
    }
}

impl crate::AsyncUdpSocket for ControlledUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn crate::UdpPoller>> {
        let inner = self.inner.clone().create_io_poller();
        Box::pin(ControlledUdpPoller {
            socket: self,
            inner,
        })
    }

    fn try_send(&self, transmit: &udp::Transmit) -> io::Result<()> {
        self.try_send_calls.fetch_add(1, Ordering::SeqCst);
        if self.blocked.load(Ordering::SeqCst) || !self.consume_send_budget() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.inner.try_send(transmit)
    }

    fn try_send_partial(&self, transmit: &udp::Transmit) -> io::Result<usize> {
        self.try_send_calls.fetch_add(1, Ordering::SeqCst);
        if self.blocked.load(Ordering::SeqCst) || !self.consume_send_budget() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.inner.try_send_partial(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.single_segment {
            1
        } else {
            self.inner.max_transmit_segments()
        }
    }

    fn max_batch_segments(&self) -> usize {
        if self.single_segment {
            1
        } else {
            self.inner.max_batch_segments()
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

fn controlled_endpoint_pair(
    transport_config: TransportConfig,
    single_segment: bool,
) -> (Endpoint, Endpoint, Arc<ControlledUdpSocket>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
    let transport_config = Arc::new(transport_config);
    let mut server_config =
        crate::ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key).unwrap();
    server_config.transport_config(transport_config.clone());

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut client_config = ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    client_config.transport_config(transport_config);

    let runtime: Arc<dyn crate::Runtime> = Arc::new(TokioRuntime);
    let server = Endpoint::new(
        EndpointConfig::default(),
        Some(server_config),
        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap(),
        runtime.clone(),
    )
    .unwrap();

    let raw_client_sock =
        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let wrapped = runtime.wrap_udp_socket(raw_client_sock).unwrap();
    let controlled = ControlledUdpSocket::new(wrapped, single_segment);
    let mut client = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        controlled.clone(),
        runtime,
    )
    .unwrap();
    client.set_default_client_config(client_config);

    (client, server, controlled)
}

#[tokio::test]
async fn optimistic_transmit_only_polls_writable_after_would_block() {
    let _guard = subscribe();
    let mut cfg = TransportConfig::default();
    cfg.datagram_receive_buffer_size(Some(1024 * 1024));
    cfg.datagram_send_buffer_size(1024 * 1024);
    let (client_ep, server_ep, controlled) = controlled_endpoint_pair(cfg, true);

    let (client, server) = tokio::join!(
        client_ep
            .connect(server_ep.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { server_ep.accept().await.unwrap().await }
    );
    let client = client.unwrap();
    let server = server.unwrap();

    // Warm up one datagram so any initial Tokio socket readiness has already settled.
    client.send_datagram(Bytes::from_static(b"warmup")).unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), server.read_datagram())
            .await
            .unwrap()
            .unwrap(),
        Bytes::from_static(b"warmup")
    );

    // Phase 1: writable socket must NOT invoke io_poller.poll_writable.
    // Use MTU-sized datagrams so each datagram produces its own UDP transmit.
    controlled.poll_writable_calls.store(0, Ordering::SeqCst);
    controlled.try_send_calls.store(0, Ordering::SeqCst);
    let payload_len = client.max_datagram_size().unwrap().min(1000);
    for i in 0_u8..16 {
        client
            .send_datagram(Bytes::from(vec![i; payload_len]))
            .unwrap();
    }
    for _ in 0..16 {
        timeout(Duration::from_secs(2), server.read_datagram())
            .await
            .unwrap()
            .unwrap();
    }
    assert!(controlled.try_send_calls.load(Ordering::SeqCst) >= 16);
    assert_eq!(
        controlled.poll_writable_calls.load(Ordering::SeqCst),
        0,
        "writable socket should send optimistically without polling io_poller"
    );

    // Phase 2: WouldBlock arms io_poller; subsequent driver wakeups while still blocked
    // must check poll_writable instead of issuing wasted try_send_partial calls.
    controlled.set_blocked(true);
    controlled.poll_writable_calls.store(0, Ordering::SeqCst);
    controlled.try_send_calls.store(0, Ordering::SeqCst);
    client
        .send_datagram(Bytes::from_static(b"blocked-1"))
        .unwrap();
    timeout(Duration::from_secs(1), async {
        while controlled.poll_writable_calls.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("WouldBlock must register io_poller");
    let sends_after_first_block = controlled.try_send_calls.load(Ordering::SeqCst);
    assert_eq!(sends_after_first_block, 1);

    // Wake driver while still write-blocked; it should poll io_poller without re-trying send.
    client
        .send_datagram(Bytes::from_static(b"blocked-2"))
        .unwrap();
    sleep(Duration::from_millis(20)).await;
    assert_eq!(
        controlled.try_send_calls.load(Ordering::SeqCst),
        sends_after_first_block,
        "write_blocked connection should not retry try_send_partial before poll_writable is ready"
    );

    // Phase 3: unblocking resets write_blocked and delivers both buffered/queued datagrams.
    controlled.set_blocked(false);
    let mut got = Vec::new();
    for _ in 0..2 {
        got.push(
            timeout(Duration::from_secs(2), server.read_datagram())
                .await
                .unwrap()
                .unwrap(),
        );
    }
    assert_eq!(
        got,
        vec![
            Bytes::from_static(b"blocked-1"),
            Bytes::from_static(b"blocked-2"),
        ]
    );

    // After unblocking, subsequent sends must again avoid poll_writable.
    let polls_after_unblock = controlled.poll_writable_calls.load(Ordering::SeqCst);
    for i in 0_u8..8 {
        client
            .send_datagram(Bytes::from(vec![0x80 + i; 64]))
            .unwrap();
    }
    for _ in 0..8 {
        timeout(Duration::from_secs(2), server.read_datagram())
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(
        controlled.poll_writable_calls.load(Ordering::SeqCst),
        polls_after_unblock,
        "write_blocked flag must reset after poll_writable returns Ready"
    );

    client.close(0u32.into(), b"done");
}

#[tokio::test]
async fn datagrams_drained_only_wakes_once_send_queue_empties() {
    let _guard = subscribe();
    let mut cfg = TransportConfig::default();
    cfg.datagram_receive_buffer_size(Some(1024 * 1024));
    cfg.datagram_send_buffer_size(1024 * 1024);
    cfg.datagram_send_queue_time(Some(Duration::from_secs(1)));
    let (client_ep, server_ep, controlled) = controlled_endpoint_pair(cfg, true);

    let (client, server) = tokio::join!(
        client_ep
            .connect(server_ep.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { server_ep.accept().await.unwrap().await }
    );
    let client = client.unwrap();
    let server = server.unwrap();

    // Ensure handshake packets are done before gating transmits.
    client.send_datagram(Bytes::from_static(b"ready")).unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), server.read_datagram())
            .await
            .unwrap()
            .unwrap(),
        Bytes::from_static(b"ready")
    );
    sleep(Duration::from_millis(20)).await;

    // Block all transmits, queue 4 MTU-sized datagrams (4 separate packets).
    // Note: when the socket blocks, drive_transmit may hold 1 packet in buffered_transmit,
    // so after 2 sends the 4th datagram still sits in quinn-proto's outgoing FIFO.
    controlled.send_budget.store(0, Ordering::SeqCst);
    controlled.set_blocked(true);
    let payload_len = client.max_datagram_size().unwrap().min(1000);
    for tag in [1_u8, 2_u8, 3_u8, 4_u8] {
        client
            .queue_datagram(Bytes::from(vec![tag; payload_len]))
            .unwrap();
    }

    let (waker, counter) = new_count_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(matches!(
        client.poll_datagrams_drained(&mut cx),
        Poll::Pending
    ));
    assert_eq!(counter.wakes(), 0);

    // Release 1st packet: DatagramsUnblocked fires, but unsent datagrams remain -> no wakeup.
    controlled.allow_sends(1);
    let first = timeout(Duration::from_secs(2), server.read_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first[0], 1);
    sleep(Duration::from_millis(20)).await;
    assert_eq!(
        counter.wakes(),
        0,
        "datagrams_drained must not spuriously wake while unsent datagrams remain"
    );

    // Release 2nd packet: 3rd may sit in buffered_transmit, 4th still in FIFO -> still no wakeup.
    controlled.allow_sends(1);
    let second = timeout(Duration::from_secs(2), server.read_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second[0], 2);
    sleep(Duration::from_millis(20)).await;
    assert_eq!(
        counter.wakes(),
        0,
        "datagrams_drained must stay quiet until the final datagram leaves the queue"
    );

    // Release remaining packets: send queue empties -> single wakeup and poll returns Ready(Ok).
    controlled.allow_sends(usize::MAX);
    let third = timeout(Duration::from_secs(2), server.read_datagram())
        .await
        .unwrap()
        .unwrap();
    let fourth = timeout(Duration::from_secs(2), server.read_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(third[0], 3);
    assert_eq!(fourth[0], 4);
    timeout(Duration::from_secs(1), async {
        while counter.wakes() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("datagrams_drained must wake once send queue drains");
    assert_eq!(counter.wakes(), 1);
    assert!(matches!(
        client.poll_datagrams_drained(&mut cx),
        Poll::Ready(Ok(()))
    ));

    client.close(0u32.into(), b"done");
}

#[derive(Debug)]
struct CountingTimer {
    inner: std::pin::Pin<Box<dyn crate::AsyncTimer>>,
    resets: Arc<AtomicUsize>,
    polls: Arc<AtomicUsize>,
}

impl crate::AsyncTimer for CountingTimer {
    fn reset(mut self: std::pin::Pin<&mut Self>, i: Instant) {
        self.resets.fetch_add(1, Ordering::SeqCst);
        self.inner.as_mut().reset(i);
    }

    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context) -> Poll<()> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        self.inner.as_mut().poll(cx)
    }
}

#[derive(Debug)]
struct CountingTimerRuntime {
    resets: Arc<AtomicUsize>,
    polls: Arc<AtomicUsize>,
}

impl crate::Runtime for CountingTimerRuntime {
    fn new_timer(&self, i: Instant) -> std::pin::Pin<Box<dyn crate::AsyncTimer>> {
        Box::pin(CountingTimer {
            inner: TokioRuntime.new_timer(i),
            resets: self.resets.clone(),
            polls: self.polls.clone(),
        })
    }

    fn spawn(&self, future: std::pin::Pin<Box<dyn Future<Output = ()> + Send>>) {
        TokioRuntime.spawn(future);
    }

    fn wrap_udp_socket(
        &self,
        t: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn crate::AsyncUdpSocket>> {
        TokioRuntime.wrap_udp_socket(t)
    }

    fn now(&self) -> Instant {
        TokioRuntime.now()
    }
}

#[tokio::test]
async fn drive_timer_skips_timer_polls_while_keep_going() {
    let _guard = subscribe();
    let resets = Arc::new(AtomicUsize::new(0));
    let polls = Arc::new(AtomicUsize::new(0));
    let runtime: Arc<dyn crate::Runtime> = Arc::new(CountingTimerRuntime {
        resets: resets.clone(),
        polls: polls.clone(),
    });

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
    let mut cfg = TransportConfig::default();
    cfg.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    cfg.datagram_send_buffer_size(4 * 1024 * 1024);
    let transport_config = Arc::new(cfg);

    let mut server_config =
        crate::ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key).unwrap();
    server_config.transport_config(transport_config.clone());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut client_config = ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    client_config.transport_config(transport_config);

    let server_ep = Endpoint::new(
        EndpointConfig::default(),
        Some(server_config),
        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap(),
        Arc::new(TokioRuntime),
    )
    .unwrap();
    let mut client_ep = Endpoint::new(
        EndpointConfig::default(),
        None,
        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap(),
        runtime,
    )
    .unwrap();
    client_ep.set_default_client_config(client_config);

    let (client, server) = tokio::join!(
        client_ep
            .connect(server_ep.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { server_ep.accept().await.unwrap().await }
    );
    let client = client.unwrap();
    let server = server.unwrap();

    // Queue a burst exceeding MAX_TRANSMIT_DATAGRAMS (256) so ConnectionDriver loops
    // with keep_going == true across multiple polls before parking.
    let reader = tokio::spawn(async move {
        let mut received = 0usize;
        while received < 600 {
            if server.read_datagram().await.is_err() {
                break;
            }
            received += 1;
        }
        received
    });

    resets.store(0, Ordering::SeqCst);
    polls.store(0, Ordering::SeqCst);
    for i in 0..600_u16 {
        client
            .queue_datagram(Bytes::from(i.to_le_bytes().to_vec()))
            .unwrap();
    }
    client.send_datagram(Bytes::from_static(b"kick")).unwrap();

    let count = timeout(Duration::from_secs(3), reader)
        .await
        .expect("datagram burst must drain without stalling timers")
        .unwrap();
    assert_eq!(count, 600);
    // Verify the driver parked and armed timers cleanly without polling on every keep_going turn.
    assert!(
        polls.load(Ordering::SeqCst) < 50,
        "unexpectedly high timer poll count: {}",
        polls.load(Ordering::SeqCst)
    );

    client.close(0u32.into(), b"done");
}

#[derive(Debug)]
struct LockCheckUdpSocket {
    inner: Arc<dyn crate::AsyncUdpSocket>,
    conn: std::sync::Mutex<Option<crate::Connection>>,
    lock_free_sends: AtomicUsize,
}

impl crate::AsyncUdpSocket for LockCheckUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn crate::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &udp::Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn try_send_partial(&self, transmit: &udp::Transmit) -> io::Result<usize> {
        if let Some(conn) = self.conn.lock().unwrap().clone() {
            // If `ConnectionDriver::poll` still held `State`'s mutex across
            // `try_send_partial`, acquiring `State` via `stats()` / `rtt()` on this
            // same thread would immediately deadlock.
            let _ = conn.rtt();
            let _ = conn.stats();
            let _ = conn.max_datagram_size();
            self.lock_free_sends.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.try_send_partial(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_batch_segments(&self) -> usize {
        self.inner.max_batch_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[tokio::test]
async fn connection_driver_releases_state_lock_during_try_send_partial_and_caches_max_datagram_size(
) {
    let _guard = subscribe();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
    let mut cfg = TransportConfig::default();
    cfg.datagram_receive_buffer_size(Some(1024 * 1024));
    cfg.datagram_send_buffer_size(1024 * 1024);
    let transport_config = Arc::new(cfg);

    let mut server_config =
        crate::ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key).unwrap();
    server_config.transport_config(transport_config.clone());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut client_config = ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    client_config.transport_config(transport_config);

    let runtime: Arc<dyn crate::Runtime> = Arc::new(TokioRuntime);
    let server_ep = Endpoint::new(
        EndpointConfig::default(),
        Some(server_config),
        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap(),
        runtime.clone(),
    )
    .unwrap();

    let raw_client_sock =
        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let wrapped = runtime.wrap_udp_socket(raw_client_sock).unwrap();
    let lock_check = Arc::new(LockCheckUdpSocket {
        inner: wrapped,
        conn: std::sync::Mutex::new(None),
        lock_free_sends: AtomicUsize::new(0),
    });
    let mut client_ep = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        lock_check.clone(),
        runtime,
    )
    .unwrap();
    client_ep.set_default_client_config(client_config);

    let (client, server) = tokio::join!(
        client_ep
            .connect(server_ep.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { server_ep.accept().await.unwrap().await }
    );
    let client = client.unwrap();
    let server = server.unwrap();

    // Lock-free `max_datagram_size()` must accurately reflect the negotiated MTU right
    // after handshake: `max` bytes succeeds while `max + 1` bytes fails with `TooLarge`.
    let max_size = client
        .max_datagram_size()
        .expect("datagrams enabled by both peers");
    assert!(max_size > 1000);
    assert_eq!(
        client.send_datagram(Bytes::from(vec![0u8; max_size + 1])),
        Err(crate::SendDatagramError::TooLarge)
    );

    *lock_check.conn.lock().unwrap() = Some(client.clone());
    for i in 0_u8..8 {
        client
            .send_datagram(Bytes::from(vec![i; max_size]))
            .unwrap();
    }
    for i in 0_u8..8 {
        let received = timeout(Duration::from_secs(2), server.read_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.len(), max_size);
        assert_eq!(received[0], i);
    }
    assert!(
        lock_check.lock_free_sends.load(Ordering::SeqCst) > 0,
        "expected lock-free try_send_partial checks to execute"
    );

    // Clear reference held by the test socket before closing so the connection drops cleanly.
    *lock_check.conn.lock().unwrap() = None;
    client.close(0u32.into(), b"done");
}

#[tokio::test]
async fn max_datagram_size_is_none_when_peer_disables_datagrams() {
    let _guard = subscribe();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
    let mut cfg = TransportConfig::default();
    cfg.datagram_receive_buffer_size(None);
    let transport_config = Arc::new(cfg);

    let mut server_config =
        crate::ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key).unwrap();
    server_config.transport_config(transport_config.clone());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut client_config = ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    client_config.transport_config(transport_config);

    let runtime: Arc<dyn crate::Runtime> = Arc::new(TokioRuntime);
    let server_ep = Endpoint::new(
        EndpointConfig::default(),
        Some(server_config),
        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap(),
        runtime.clone(),
    )
    .unwrap();
    let mut client_ep = Endpoint::new(
        EndpointConfig::default(),
        None,
        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap(),
        runtime,
    )
    .unwrap();
    client_ep.set_default_client_config(client_config);

    let (client, server) = tokio::join!(
        client_ep
            .connect(server_ep.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { server_ep.accept().await.unwrap().await }
    );
    let client = client.unwrap();
    let server = server.unwrap();
    assert_eq!(client.max_datagram_size(), None);
    assert_eq!(server.max_datagram_size(), None);
    client.close(0u32.into(), b"done");
}
