//! Shared outbound TCP setup for H2 and WSS.
//!
//! Address policy applies before socket creation and after connection.
//! Each attempt from a source address includes its transport handshake.
//! The first complete transport wins. Failed attempts do not cancel the other attempts.
//! Multiple lanes repeat the same procedure and retain their authenticated lane binding.

use std::{
    collections::HashMap,
    future::Future,
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use futures::{StreamExt, stream::FuturesUnordered};
use tokio::net::{TcpSocket, TcpStream};

use crate::common::underlay_policy::UnderlayPolicy;

use super::{
    FromUrl, IpVersion, Tunnel, TunnelError,
    common::{
        apply_socket_mark, bind, eligible_bind_addrs, ensure_local_allowed, ensure_remote_allowed,
        size_tcp_socket_buffers, wait_for_connect_futures,
    },
};

#[cfg(target_os = "linux")]
use super::common::get_interface_name_by_ip;

const SOURCE_WINNER_CACHE_CAPACITY: usize = 256;
const SOURCE_WINNER_TTL: Duration = Duration::from_secs(60);
const WINNER_HEAD_START: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SourceWinnerKey {
    remote: SocketAddr,
    socket_mark: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
struct SourceWinnerEntry {
    source: SocketAddr,
    recorded_at: Instant,
}

#[derive(Debug)]
struct SourceWinnerCache {
    entries: HashMap<SourceWinnerKey, SourceWinnerEntry>,
    ttl: Duration,
    max_entries: usize,
}

impl SourceWinnerCache {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            max_entries: max_entries.max(1),
        }
    }

    fn get(&mut self, key: SourceWinnerKey, now: Instant) -> Option<SocketAddr> {
        let entry = *self.entries.get(&key)?;
        if now.saturating_duration_since(entry.recorded_at) <= self.ttl {
            Some(entry.source)
        } else {
            self.entries.remove(&key);
            None
        }
    }

    fn record(&mut self, key: SourceWinnerKey, source: SocketAddr, now: Instant) {
        self.entries.insert(
            key,
            SourceWinnerEntry {
                source,
                recorded_at: now,
            },
        );
        if self.entries.len() > self.max_entries {
            let ttl = self.ttl;
            self.entries
                .retain(|_, entry| now.saturating_duration_since(entry.recorded_at) <= ttl);
        }
        while self.entries.len() > self.max_entries {
            let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.recorded_at)
                .map(|(entry_key, _)| *entry_key)
            else {
                break;
            };
            self.entries.remove(&oldest_key);
        }
    }

    fn clear_if_matches(&mut self, key: SourceWinnerKey, source: SocketAddr) {
        if self
            .entries
            .get(&key)
            .is_some_and(|entry| entry.source == source)
        {
            self.entries.remove(&key);
        }
    }
}

fn shared_source_winner_cache() -> Arc<Mutex<SourceWinnerCache>> {
    static CACHE: OnceLock<Arc<Mutex<SourceWinnerCache>>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            Arc::new(Mutex::new(SourceWinnerCache::new(
                SOURCE_WINNER_TTL,
                SOURCE_WINNER_CACHE_CAPACITY,
            )))
        })
        .clone()
}

fn tfo_enabled_from_env(disable_value: Option<&str>) -> bool {
    !disable_value.is_some_and(|value| {
        let value = value.trim();
        !value.is_empty()
            && value != "0"
            && !value.eq_ignore_ascii_case("false")
            && !value.eq_ignore_ascii_case("no")
            && !value.eq_ignore_ascii_case("off")
    })
}

fn tfo_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        let disable = std::env::var("LOWTIER_DISABLE_TFO").ok();
        tfo_enabled_from_env(disable.as_deref())
    })
}

#[cfg(target_os = "linux")]
fn apply_bind_address_no_port(socket: &socket2::Socket) {
    use std::os::fd::AsRawFd as _;

    const IP_BIND_ADDRESS_NO_PORT: nix::libc::c_int = 24;
    let enable: nix::libc::c_int = 1;
    // SAFETY: `socket` is an open fd and `enable` points to a valid `c_int`.
    let result = unsafe {
        nix::libc::setsockopt(
            socket.as_raw_fd(),
            nix::libc::IPPROTO_IP,
            IP_BIND_ADDRESS_NO_PORT,
            (&enable as *const nix::libc::c_int).cast(),
            std::mem::size_of_val(&enable) as nix::libc::socklen_t,
        )
    };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        if matches!(
            error.raw_os_error(),
            Some(nix::libc::ENOPROTOOPT | nix::libc::EPERM)
        ) {
            tracing::debug!(
                ?error,
                "IP_BIND_ADDRESS_NO_PORT is unavailable on TCP socket"
            );
        } else {
            tracing::debug!(
                ?error,
                "failed to enable IP_BIND_ADDRESS_NO_PORT on TCP socket"
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn bind_linux_tcp_socket_no_port(
    source: SocketAddr,
    socket_mark: Option<u32>,
) -> Result<TcpSocket, TunnelError> {
    let dev = get_interface_name_by_ip(&source.ip());
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(source),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    if source.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    apply_socket_mark(&socket, socket_mark)?;
    apply_bind_address_no_port(&socket);

    if let Err(error) = socket.bind(&socket2::SockAddr::from(source)) {
        if source.is_ipv4() {
            return Err(error.into());
        } else {
            tracing::warn!(?error, "bind failed, do not return error for ipv6");
        }
    }

    if !source.ip().is_unspecified()
        && let Some(dev_name) = dev
    {
        tracing::trace!(dev_name = ?dev_name, "bind device");
        socket.bind_device(Some(dev_name.as_bytes()))?;
    }

    let socket = TcpSocket::from_std_stream(socket.into());
    if let Err(error) = socket.set_nodelay(true) {
        tracing::warn!(?error, "set_nodelay failed for tcp socket");
    }
    Ok(socket)
}

/// Best-effort server-side TCP Fast Open (`TCP_FASTOPEN`) on listening sockets
/// so incoming TLS ClientHello packets can ride in the TCP SYN when supported.
///
/// Client-side `TCP_FASTOPEN_CONNECT` is intentionally not enabled on Tokio
/// `TcpStream` because Linux returns `EINPROGRESS` (not `EAGAIN`) from the
/// first non-blocking `write(2)` across real/bridged links, which Tokio's
/// `poll_write` treats as a fatal I/O error.
pub(super) fn enable_tcp_fastopen_listener(#[allow(unused_variables)] socket: &TcpSocket) {
    if !tfo_enabled() {
        return;
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::fd::AsRawFd as _;

        #[cfg(target_os = "linux")]
        const TCP_FASTOPEN: nix::libc::c_int = 23;
        #[cfg(target_os = "linux")]
        let value: nix::libc::c_int = 128;

        #[cfg(target_os = "macos")]
        const TCP_FASTOPEN: nix::libc::c_int = 0x105;
        #[cfg(target_os = "macos")]
        let value: nix::libc::c_int = 1;

        // SAFETY: `socket` is an open listening fd and `value` points to a valid `c_int`.
        let result = unsafe {
            nix::libc::setsockopt(
                socket.as_raw_fd(),
                nix::libc::IPPROTO_TCP,
                TCP_FASTOPEN,
                (&value as *const nix::libc::c_int).cast(),
                std::mem::size_of_val(&value) as nix::libc::socklen_t,
            )
        };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            tracing::debug!(?error, "TCP_FASTOPEN listener option is unavailable");
        }
    }
}

/// Socket selection and policy shared by both TCP transports.
///
/// An explicit resolved address avoids a second DNS lookup.
/// Empty source addresses let the operating system select the source.
/// Explicit sources race independently after the policy filters them, with a
/// short Happy-Eyeballs head start for a recently winning source.
#[derive(Debug)]
pub(super) struct TcpDialer {
    pub bind_addrs: Vec<SocketAddr>,
    pub ip_version: IpVersion,
    pub resolved_addr: Option<SocketAddr>,
    pub socket_mark: Option<u32>,
    pub underlay_policy: Arc<UnderlayPolicy>,
    winner_cache: Arc<Mutex<SourceWinnerCache>>,
    winner_head_start: Duration,
}

impl Default for TcpDialer {
    fn default() -> Self {
        Self {
            bind_addrs: Vec::new(),
            ip_version: IpVersion::Both,
            resolved_addr: None,
            socket_mark: None,
            underlay_policy: Arc::new(UnderlayPolicy::default()),
            winner_cache: shared_source_winner_cache(),
            winner_head_start: WINNER_HEAD_START,
        }
    }
}

impl TcpDialer {
    fn winner_key(&self, remote: SocketAddr) -> SourceWinnerKey {
        SourceWinnerKey {
            remote,
            socket_mark: self.socket_mark,
        }
    }

    fn cached_source_winner(&self, key: SourceWinnerKey) -> Option<SocketAddr> {
        let mut cache = self.winner_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.get(key, Instant::now())
    }

    fn record_source_winner(&self, key: SourceWinnerKey, source: SocketAddr) {
        let mut cache = self.winner_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.record(key, source, Instant::now());
    }

    fn clear_source_winner(&self, key: SourceWinnerKey, source: SocketAddr) {
        let mut cache = self.winner_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.clear_if_matches(key, source);
    }

    /// Connect one transport, or its requested set of authenticated lanes.
    ///
    /// A pinned address takes precedence over DNS. Policy rejection stops before dialing.
    /// A single lane returns the first complete handshake.
    /// Multiple lanes use the same dial procedure and the existing lane admission limits.
    pub async fn connect<F, Fut>(
        &self,
        url: &url::Url,
        handshake: F,
    ) -> Result<Box<dyn Tunnel>, TunnelError>
    where
        F: Fn(TcpStream) -> Fut + Sync,
        Fut: Future<Output = Result<Box<dyn Tunnel>, TunnelError>> + Send,
    {
        let remote = match self.resolved_addr {
            Some(remote) => remote,
            None => SocketAddr::from_url(url.clone(), self.ip_version).await?,
        };
        ensure_remote_allowed(&self.underlay_policy, remote)?;
        let sources = eligible_bind_addrs(&self.underlay_policy, &self.bind_addrs, remote)?;
        let connect_lane = || async {
            match sources.as_slice() {
                [] => self.connect_from(remote, None, &handshake).await,
                [single] => self.connect_from(remote, Some(*single), &handshake).await,
                many => self.connect_multi_source(remote, many, &handshake).await,
            }
        };
        let lanes = super::tcp_lanes::requested(url)?;
        if lanes > 1 {
            super::tcp_lanes::connect(lanes, connect_lane).await
        } else {
            connect_lane().await
        }
    }

    async fn connect_multi_source<F, Fut>(
        &self,
        remote: SocketAddr,
        sources: &[SocketAddr],
        handshake: &F,
    ) -> Result<Box<dyn Tunnel>, TunnelError>
    where
        F: Fn(TcpStream) -> Fut + Sync,
        Fut: Future<Output = Result<Box<dyn Tunnel>, TunnelError>> + Send,
    {
        let cache_key = self.winner_key(remote);
        // Prefer a recently winning source, otherwise give sources[0] (OS default-route
        // address) a Happy-Eyeballs head start so secondary NICs (e.g. Wi-Fi or backup
        // PPPoE) do not steal connections unless the primary stalls or fails.
        let preferred_idx = self
            .cached_source_winner(cache_key)
            .and_then(|winner| sources.iter().position(|&source| source == winner))
            .unwrap_or(0);
        let dial_source = |source: SocketAddr| async move {
            let tunnel = self.connect_from(remote, Some(source), handshake).await?;
            Ok::<_, TunnelError>((source, tunnel))
        };

        let preferred = sources[preferred_idx];
        let mut attempts = FuturesUnordered::new();
        attempts.push(dial_source(preferred));

        let head_start = tokio::time::sleep(self.winner_head_start);
        tokio::pin!(head_start);

        let mut preferred_error = None;
        tokio::select! {
            biased;
            attempt = attempts.next() => {
                match attempt {
                    Some(Ok((source, tunnel))) => {
                        self.record_source_winner(cache_key, source);
                        return Ok(tunnel);
                    }
                    Some(Err(error)) => {
                        self.clear_source_winner(cache_key, preferred);
                        preferred_error = Some(error);
                    }
                    None => {}
                }
            }
            () = &mut head_start => {}
        }

        for (index, source) in sources.iter().copied().enumerate() {
            if index == preferred_idx {
                continue;
            }
            attempts.push(dial_source(source));
        }

        match wait_for_connect_futures(attempts).await {
            Ok((winning_source, tunnel)) => {
                self.record_source_winner(cache_key, winning_source);
                Ok(tunnel)
            }
            Err(error) => {
                self.clear_source_winner(cache_key, preferred);
                Err(preferred_error
                    .filter(|_| matches!(error, TunnelError::Shutdown))
                    .unwrap_or(error))
            }
        }
    }

    /// Apply socket settings and policy before handing the stream to its transport.
    ///
    /// Explicit sources use a bound socket. Automatic sources select the remote address family.
    /// The handshake runs only after the connected local and remote addresses pass policy.
    async fn connect_from<F, Fut>(
        &self,
        remote: SocketAddr,
        source: Option<SocketAddr>,
        handshake: &F,
    ) -> Result<Box<dyn Tunnel>, TunnelError>
    where
        F: Fn(TcpStream) -> Fut + Sync,
        Fut: Future<Output = Result<Box<dyn Tunnel>, TunnelError>> + Send,
    {
        let socket = match source {
            Some(source) => {
                #[cfg(target_os = "linux")]
                if source.port() == 0 {
                    bind_linux_tcp_socket_no_port(source, self.socket_mark)?
                } else {
                    bind::<TcpSocket>()
                        .addr(source)
                        .only_v6(true)
                        .maybe_socket_mark(self.socket_mark)
                        .call()?
                }
                #[cfg(not(target_os = "linux"))]
                {
                    bind::<TcpSocket>()
                        .addr(source)
                        .only_v6(true)
                        .maybe_socket_mark(self.socket_mark)
                        .call()?
                }
            }
            None => {
                let socket = if remote.is_ipv4() {
                    TcpSocket::new_v4()?
                } else {
                    TcpSocket::new_v6()?
                };
                apply_socket_mark(&socket2::SockRef::from(&socket), self.socket_mark)?;
                socket
            }
        };
        let sock_ref = socket2::SockRef::from(&socket);
        size_tcp_socket_buffers(&sock_ref);
        let stream = socket.connect(remote).await?;
        ensure_local_allowed(&self.underlay_policy, stream.local_addr()?)?;
        ensure_remote_allowed(&self.underlay_policy, stream.peer_addr()?)?;
        handshake(stream).await
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::{Duration, Instant},
    };

    use super::*;

    fn isolated_dialer(
        bind_addrs: Vec<SocketAddr>,
        remote: SocketAddr,
        ttl: Duration,
        head_start: Duration,
    ) -> TcpDialer {
        TcpDialer {
            bind_addrs,
            resolved_addr: Some(remote),
            winner_cache: Arc::new(Mutex::new(SourceWinnerCache::new(
                ttl,
                SOURCE_WINNER_CACHE_CAPACITY,
            ))),
            winner_head_start: head_start,
            ..Default::default()
        }
    }

    fn reserve_unused_loopback_addr() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        addr
    }

    #[tokio::test]
    async fn failed_handshake_keeps_other_sources_active() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let explicit_source = reserve_unused_loopback_addr();
        let dialer = isolated_dialer(
            vec!["127.0.0.1:0".parse().unwrap(), explicit_source],
            listener.local_addr().unwrap(),
            SOURCE_WINNER_TTL,
            WINNER_HEAD_START,
        );
        let attempts = AtomicUsize::new(0);
        let tunnel = tokio::time::timeout(
            Duration::from_secs(3),
            dialer.connect(&"h2://unresolved.invalid".parse().unwrap(), |_stream| {
                let first = attempts.fetch_add(1, Ordering::SeqCst) == 0;
                async move {
                    if first {
                        return Err(std::io::Error::other("source handshake rejected").into());
                    }
                    Ok(crate::tunnel::ring::create_ring_tunnel_pair().0)
                }
            }),
        )
        .await
        .unwrap();
        assert!(tunnel.is_ok(), "{tunnel:?}");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn sticky_winner_skips_unnecessary_fallback_dials() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = listener.local_addr().unwrap();
        let source_a = reserve_unused_loopback_addr();
        let source_b = "127.0.0.1:0".parse::<SocketAddr>().unwrap();
        let dialer = isolated_dialer(
            vec![source_a, source_b],
            remote,
            Duration::from_secs(60),
            Duration::from_millis(200),
        );
        let url: url::Url = "h2://unresolved.invalid".parse().unwrap();

        // First dial: reject source_a so source_b wins and is cached.
        let first_attempts = AtomicUsize::new(0);
        let tunnel = dialer
            .connect(&url, |stream| {
                first_attempts.fetch_add(1, Ordering::SeqCst);
                let local = stream.local_addr().unwrap();
                async move {
                    if local == source_a {
                        return Err(std::io::Error::other("reject source_a").into());
                    }
                    Ok(crate::tunnel::ring::create_ring_tunnel_pair().0)
                }
            })
            .await;
        assert!(tunnel.is_ok(), "{tunnel:?}");
        assert_eq!(first_attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            dialer.cached_source_winner(dialer.winner_key(remote)),
            Some(source_b)
        );

        // Second dial: cached winner source_b succeeds immediately without dialing source_a.
        let second_attempts = AtomicUsize::new(0);
        let source_a_hits = AtomicUsize::new(0);
        let tunnel = dialer
            .connect(&url, |stream| {
                second_attempts.fetch_add(1, Ordering::SeqCst);
                let local = stream.local_addr().unwrap();
                if local == source_a {
                    source_a_hits.fetch_add(1, Ordering::SeqCst);
                }
                async move { Ok(crate::tunnel::ring::create_ring_tunnel_pair().0) }
            })
            .await;
        assert!(tunnel.is_ok(), "{tunnel:?}");
        assert_eq!(second_attempts.load(Ordering::SeqCst), 1);
        assert_eq!(source_a_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn failed_cached_winner_falls_back_immediately() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = listener.local_addr().unwrap();
        let source_a = reserve_unused_loopback_addr();
        let source_b = "127.0.0.1:0".parse::<SocketAddr>().unwrap();
        let dialer = isolated_dialer(
            vec![source_a, source_b],
            remote,
            Duration::from_secs(60),
            // Large head start proves failure does not wait for the stagger timer.
            Duration::from_secs(5),
        );
        dialer.record_source_winner(dialer.winner_key(remote), source_a);

        let url: url::Url = "h2://unresolved.invalid".parse().unwrap();
        let attempts = AtomicUsize::new(0);
        let started = Instant::now();
        let tunnel = tokio::time::timeout(
            Duration::from_secs(2),
            dialer.connect(&url, |stream| {
                attempts.fetch_add(1, Ordering::SeqCst);
                let local = stream.local_addr().unwrap();
                async move {
                    if local == source_a {
                        return Err(std::io::Error::other("cached winner failed").into());
                    }
                    Ok(crate::tunnel::ring::create_ring_tunnel_pair().0)
                }
            }),
        )
        .await
        .unwrap();
        assert!(tunnel.is_ok(), "{tunnel:?}");
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            dialer.cached_source_winner(dialer.winner_key(remote)),
            Some(source_b)
        );
    }

    #[tokio::test]
    async fn stalled_cached_winner_triggers_fallback_after_head_start() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = listener.local_addr().unwrap();
        let source_a = reserve_unused_loopback_addr();
        let source_b = "127.0.0.1:0".parse::<SocketAddr>().unwrap();
        let dialer = isolated_dialer(
            vec![source_a, source_b],
            remote,
            Duration::from_secs(60),
            Duration::from_millis(30),
        );
        dialer.record_source_winner(dialer.winner_key(remote), source_a);

        let url: url::Url = "h2://unresolved.invalid".parse().unwrap();
        let started = Instant::now();
        let tunnel = tokio::time::timeout(
            Duration::from_secs(2),
            dialer.connect(&url, |stream| {
                let local = stream.local_addr().unwrap();
                async move {
                    if local == source_a {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    Ok(crate::tunnel::ring::create_ring_tunnel_pair().0)
                }
            }),
        )
        .await
        .unwrap();
        assert!(tunnel.is_ok(), "{tunnel:?}");
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(
            dialer.cached_source_winner(dialer.winner_key(remote)),
            Some(source_b)
        );
    }

    #[test]
    fn source_winner_cache_honors_ttl_and_capacity_bound() {
        let base = Instant::now();
        let mut cache = SourceWinnerCache::new(Duration::from_secs(60), 2);
        let key1 = SourceWinnerKey {
            remote: "127.0.0.1:443".parse().unwrap(),
            socket_mark: None,
        };
        let key2 = SourceWinnerKey {
            remote: "127.0.0.1:444".parse().unwrap(),
            socket_mark: None,
        };
        let key3 = SourceWinnerKey {
            remote: "127.0.0.1:445".parse().unwrap(),
            socket_mark: Some(7),
        };
        let src1: SocketAddr = "127.0.0.1:10001".parse().unwrap();
        let src2: SocketAddr = "127.0.0.1:10002".parse().unwrap();
        let src3: SocketAddr = "127.0.0.1:10003".parse().unwrap();

        cache.record(key1, src1, base);
        cache.record(key2, src2, base + Duration::from_secs(10));
        assert_eq!(cache.get(key1, base + Duration::from_secs(59)), Some(src1));
        assert_eq!(cache.get(key1, base + Duration::from_secs(61)), None);

        // Capacity bound evicts the oldest live entry.
        cache.record(key1, src1, base + Duration::from_secs(20));
        cache.record(key3, src3, base + Duration::from_secs(30));
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.get(key2, base + Duration::from_secs(35)), None);
        assert_eq!(cache.get(key1, base + Duration::from_secs(35)), Some(src1));
        assert_eq!(cache.get(key3, base + Duration::from_secs(35)), Some(src3));

        // clear_if_matches removes only matching source.
        cache.clear_if_matches(key3, src1);
        assert_eq!(cache.get(key3, base + Duration::from_secs(35)), Some(src3));
        cache.clear_if_matches(key3, src3);
        assert_eq!(cache.get(key3, base + Duration::from_secs(35)), None);
    }

    #[tokio::test]
    async fn default_primary_source_gets_head_start_before_secondary() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = listener.local_addr().unwrap();
        let primary = reserve_unused_loopback_addr();
        let secondary = reserve_unused_loopback_addr();
        let dialer = isolated_dialer(
            vec![primary, secondary],
            remote,
            Duration::from_secs(60),
            Duration::from_millis(200),
        );
        let url: url::Url = "h2://unresolved.invalid".parse().unwrap();
        let attempts = AtomicUsize::new(0);
        let tunnel = dialer
            .connect(&url, |stream| {
                attempts.fetch_add(1, Ordering::SeqCst);
                let local = stream.local_addr().unwrap();
                assert_eq!(local, primary);
                async move { Ok(crate::tunnel::ring::create_ring_tunnel_pair().0) }
            })
            .await;
        assert!(tunnel.is_ok(), "{tunnel:?}");
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(
            dialer.cached_source_winner(dialer.winner_key(remote)),
            Some(primary)
        );
    }

    #[test]
    fn tfo_opt_out_env_helper_parses_values() {
        assert!(tfo_enabled_from_env(None));
        assert!(tfo_enabled_from_env(Some("")));
        assert!(tfo_enabled_from_env(Some("0")));
        assert!(tfo_enabled_from_env(Some("false")));
        assert!(tfo_enabled_from_env(Some("FALSE")));
        assert!(tfo_enabled_from_env(Some("no")));
        assert!(tfo_enabled_from_env(Some("off")));
        assert!(!tfo_enabled_from_env(Some("1")));
        assert!(!tfo_enabled_from_env(Some("true")));
        assert!(!tfo_enabled_from_env(Some("yes")));
        assert!(!tfo_enabled_from_env(Some(" 1 ")));
    }
}
