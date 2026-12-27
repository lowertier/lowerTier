use super::{
    client::{self, UdpTracker},
    wire::{self, Announce, unix_seconds},
};
use crate::connector::tcp_hole_punch::TcpBootstrap;
use crate::{
    common::{config::TrackerDiscoveryConfig, global_ctx::ArcGlobalCtx, stun::StunPacket},
    peers::{peer_conn::DiscoveryPeerHint, peer_manager::PeerManager},
    tunnel::{
        TunnelConnector, TunnelListener,
        common::{bind, ensure_local_allowed, ensure_remote_allowed},
        quic::{self, QuicTunnelConnector, QuicTunnelListener},
    },
};
use anyhow::{Context, Result, ensure};
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::UdpSocket,
    sync::{broadcast, mpsc, oneshot, watch},
    task::JoinSet,
    time::Instant,
};
use tokio_util::task::AbortOnDropHandle;

// Speculative QUIC handshakes share one quarter of the process memory budget.
// A per-interface limit can otherwise consume all credit before Noise can send.
static QUIC_DISCOVERY_HANDSHAKES: std::sync::LazyLock<tokio::sync::Semaphore> =
    std::sync::LazyLock::new(|| {
        tokio::sync::Semaphore::new(
            (crate::common::global_ctx::global_process_memory_governor().limit()
                / quic::QUIC_CONNECTION_MEMORY_CHARGE_BYTES
                / 4)
            .max(1),
        )
    });
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(15);
const MAPPING_EVENT_INTERVAL: Duration = Duration::from_secs(5);

// All discovery paths share these limits. Configured seed connectors remain independent.
static DISCOVERY_BUDGET: std::sync::LazyLock<std::sync::Mutex<DiscoveryBudget>> =
    std::sync::LazyLock::new(|| {
        std::sync::Mutex::new(DiscoveryBudget {
            second: std::time::Instant::now(),
            bytes: 0,
            attempts: 0,
        })
    });

struct DiscoveryBudget {
    second: std::time::Instant,
    bytes: usize,
    attempts: usize,
}

fn admit_discovery(bytes: usize, attempt: bool) -> bool {
    let mut budget = DISCOVERY_BUDGET.lock().unwrap();
    if budget.second.elapsed() >= Duration::from_secs(1) {
        budget.second = std::time::Instant::now();
        budget.bytes = 0;
        budget.attempts = 0;
    }
    if budget.bytes + bytes > 64 * 1024 || (attempt && budget.attempts >= 32) {
        return false;
    }
    budget.bytes += bytes;
    budget.attempts += usize::from(attempt);
    true
}

fn valid_mapping(ctx: &ArcGlobalCtx, bound: SocketAddr, mapped: SocketAddr) -> bool {
    mapped.is_ipv4() == bound.is_ipv4()
        && mapped.port() != 0
        && !mapped.ip().is_unspecified()
        && !mapped.ip().is_multicast()
        && ensure_remote_allowed(&ctx.get_underlay_policy(), mapped).is_ok()
}

#[derive(Clone, Copy)]
struct Candidate {
    address: SocketAddr,
    expires: Instant,
}

type DiscoveryConnection = (crate::common::PeerId, crate::peers::peer_conn::PeerConnId);

fn connection_alive(peers: &PeerManager, (peer, connection): DiscoveryConnection) -> bool {
    peers
        .get_peer_map()
        .get_live_direct_conn(peer, connection)
        .is_some()
}

#[derive(Default)]
struct PathOwnership {
    closed: bool,
    connections: std::collections::HashSet<DiscoveryConnection>,
}

#[derive(Default)]
pub(crate) struct PathConnections {
    protocol: String,
    candidates: std::sync::Mutex<HashMap<SocketAddr, CandidateState>>,
    ownership: std::sync::Mutex<PathOwnership>,
    admission: tokio::sync::Mutex<()>,
    changed: tokio::sync::Notify,
    trackers: std::sync::Mutex<Vec<TrackerStatus>>,
}

#[derive(Clone)]
pub(crate) struct TrackerStatus {
    pub uri: String,
    pub last_error: String,
    pub candidate_count: Option<u32>,
}

struct CandidateState {
    expires: Option<Instant>,
    retry_at: Instant,
    attempted: Option<Instant>,
    retry_admission: Option<crate::connector::retry::Attempt>,
    active_generation: Option<u64>,
    upgrade: Option<oneshot::Sender<u32>>,
    probe: Option<([u8; 16], Instant)>,
    passive_punch: Option<Instant>,
    responded: Option<Instant>,
    nonces: [Option<([u8; 16], Instant)>; 4],
    connection: Option<DiscoveryConnection>,
    hint: Arc<DiscoveryPeerHint>,
}

impl CandidateState {
    fn new() -> Self {
        Self {
            expires: None,
            retry_at: Instant::now(),
            attempted: None,
            retry_admission: None,
            active_generation: None,
            upgrade: None,
            probe: None,
            passive_punch: None,
            responded: None,
            nonces: [None; 4],
            connection: None,
            hint: Arc::default(),
        }
    }

    fn retry_now(&mut self) {
        if let Some(attempted) = self.attempted
            && attempted.elapsed() < crate::connector::COLD_RETRY_INTERVAL
        {
            self.retry_at = attempted + crate::connector::COLD_RETRY_INTERVAL;
            return;
        }
        self.retry_at = Instant::now();
        if self.active_generation.is_none() {
            self.attempted = None;
            self.retry_admission = None;
            self.probe = None;
            self.passive_punch = None;
            self.upgrade = None;
        }
    }

    fn has_passive_punch(&self) -> bool {
        self.passive_punch
            .is_some_and(|seen| seen.elapsed() < BOOTSTRAP_TIMEOUT)
    }

    fn live_peer(&self, peers: &PeerManager, protocol: &str, is_ipv6: bool) -> bool {
        self.hint
            .recent_peer_id(Duration::from_secs(30))
            .is_some_and(|peer| {
                peers.has_live_peer_connection_for_protocol_and_family(peer, protocol, is_ipv6)
            })
    }

    fn accept_request(&mut self, nonce: [u8; 16], expires: Instant) -> bool {
        let now = Instant::now();
        for seen in &mut self.nonces {
            if seen.is_some_and(|(_, deadline)| deadline <= now) {
                *seen = None;
            }
        }
        if self.nonces.iter().flatten().any(|(seen, _)| *seen == nonce)
            || self
                .responded
                .is_some_and(|time| time.elapsed() < Duration::from_secs(1))
        {
            return false;
        }
        let Some(slot) = self.nonces.iter_mut().find(|slot| slot.is_none()) else {
            return false;
        };
        *slot = Some((nonce, expires));
        self.responded = Some(now);
        true
    }
}

#[cfg(test)]
#[test]
fn failed_candidate_preserves_cooldown_across_connection_events() {
    let mut state = CandidateState::new();
    let attempted = Instant::now();
    state.attempted = Some(attempted);
    state.retry_now();
    assert_eq!(
        state.retry_at,
        attempted + crate::connector::COLD_RETRY_INTERVAL
    );
    assert_eq!(state.attempted, Some(attempted));
    state.attempted = Some(Instant::now() - crate::connector::COLD_RETRY_INTERVAL);
    state.retry_now();
    assert!(state.attempted.is_none());
}

struct PathLifetime {
    peers: Arc<PeerManager>,
    connections: Arc<PathConnections>,
    local: SocketAddr,
}

impl Drop for PathLifetime {
    fn drop(&mut self) {
        let peers = self.peers.clone();
        let owned = {
            let mut ownership = self.connections.ownership.lock().unwrap();
            ownership.closed = true;
            peers
                .get_global_ctx()
                .remove_discovery_listeners(self.local, self.connections.protocol());
            std::mem::take(&mut ownership.connections)
        };
        // Published tunnels outlive discovery tasks. Release their admission slots when the path stops.
        tokio::spawn(async move {
            for (peer, connection) in owned {
                let _ = peers.close_peer_conn(peer, &connection).await;
            }
        });
    }
}

impl PathConnections {
    pub(crate) fn protocol(&self) -> &str {
        &self.protocol
    }

    pub(crate) fn candidate_count(&self) -> usize {
        self.candidates
            .lock()
            .unwrap()
            .values()
            .filter(|state| state.expires.is_none_or(|expiry| expiry > Instant::now()))
            .count()
    }

    pub(crate) fn has_live_connections(&self, peers: &PeerManager) -> bool {
        self.ownership
            .lock()
            .unwrap()
            .connections
            .iter()
            .any(|connection| connection_alive(peers, *connection))
    }
    pub(crate) fn control_snapshot(
        &self,
        peers: &PeerManager,
    ) -> (Vec<TrackerStatus>, usize, bool) {
        let candidates = self.candidate_count();
        let active = self.has_live_connections(peers);
        (self.trackers.lock().unwrap().clone(), candidates, active)
    }

    fn record_tracker(&self, uri: &url::Url, last_error: String, candidate_count: Option<u32>) {
        let uri = super::observer_uri(uri);
        let mut trackers = self.trackers.lock().unwrap();
        let status = TrackerStatus {
            uri: uri.clone(),
            last_error,
            candidate_count,
        };
        if let Some(previous) = trackers.iter_mut().find(|previous| previous.uri == uri) {
            *previous = status;
        } else if trackers.len() < 256 {
            trackers.push(status);
        }
    }

    fn entry(
        candidates: &mut HashMap<SocketAddr, CandidateState>,
        address: SocketAddr,
    ) -> Option<&mut CandidateState> {
        if !candidates.contains_key(&address) && candidates.len() >= 64 {
            let idle = candidates
                .iter()
                .filter(|(_, state)| {
                    state.active_generation.is_none()
                        && state.connection.is_none()
                        && Arc::strong_count(&state.hint) == 1
                        && state.attempted.is_none_or(|time| {
                            time.elapsed() >= crate::connector::COLD_RETRY_INTERVAL
                        })
                        && state
                            .nonces
                            .iter()
                            .flatten()
                            .all(|(_, expires)| *expires <= Instant::now())
                        && state
                            .probe
                            .is_none_or(|(_, sent)| sent.elapsed() >= Duration::from_secs(15))
                        && !state.has_passive_punch()
                })
                .min_by_key(|(_, state)| state.retry_at)
                .map(|(address, _)| *address);
            if let Some(idle) = idle {
                candidates.remove(&idle);
            } else {
                return None;
            }
        }
        Some(
            candidates
                .entry(address)
                .or_insert_with(CandidateState::new),
        )
    }

    fn hint(&self, address: SocketAddr) -> Arc<DiscoveryPeerHint> {
        Self::entry(&mut self.candidates.lock().unwrap(), address)
            .map(|state| state.hint.clone())
            .unwrap_or_default()
    }

    fn known_live_peer(&self, peers: &PeerManager, address: SocketAddr) -> bool {
        // Recheck old endpoint identities. A different node can reuse the same endpoint.
        self.candidates
            .lock()
            .unwrap()
            .get(&address)
            .is_some_and(|state| state.live_peer(peers, &self.protocol, address.is_ipv6()))
    }

    fn publish_listener(
        &self,
        ctx: &ArcGlobalCtx,
        local: SocketAddr,
        protocol: &str,
        mapped: Option<SocketAddr>,
    ) {
        // Serialize mapping publication with path withdrawal.
        let ownership = self.ownership.lock().unwrap();
        if !ownership.closed {
            ctx.set_discovery_listeners(local, protocol, mapped);
        }
    }

    fn live(&self, peers: &PeerManager, address: SocketAddr) -> Option<DiscoveryConnection> {
        self.candidates
            .lock()
            .unwrap()
            .get(&address)
            .and_then(|state| state.connection)
            .filter(|connection| connection_alive(peers, *connection))
    }

    fn has_passive_punch(&self, address: SocketAddr) -> bool {
        self.candidates
            .lock()
            .unwrap()
            .get(&address)
            .is_some_and(CandidateState::has_passive_punch)
    }

    fn refresh_validated_addresses(&self, peers: &PeerManager) {
        let mut entries = self.candidates.lock().unwrap();
        let changed = entries
            .iter()
            .filter_map(|(address, state)| {
                let connection = state.connection?;
                let peer = peers
                    .get_peer_map()
                    .get_live_direct_conn(connection.0, connection.1)?;
                let info = peer.current_tunnel_info()?;
                if info.tunnel_type != "quic" {
                    return None;
                }
                let remote = literal_endpoint(&info.resolved_remote_addr?.url)?;
                (remote != *address).then_some((*address, remote, connection))
            })
            .collect::<Vec<_>>();
        for (old, _, connection) in &changed {
            if let Some(state) = entries.get_mut(&old) {
                if state.connection == Some(*connection) {
                    state.connection = None;
                }
            }
        }
        let mut published = false;
        for (_, remote, connection) in &changed {
            // Reuse a vacated source slot before the candidate table exceeds its limit.
            if !entries.contains_key(remote) && entries.len() >= 64 {
                let vacated = changed.iter().find_map(|(old, _, _)| {
                    entries
                        .get(old)
                        .is_some_and(|state| state.connection.is_none())
                        .then_some(*old)
                });
                if let Some(vacated) = vacated {
                    entries.remove(&vacated);
                }
            }
            if let Some(state) = Self::entry(&mut entries, *remote) {
                state.connection = Some(*connection);
                state.hint.observe(connection.0);
                published = true;
            }
        }
        drop(entries);
        if published {
            self.changed.notify_waiters();
        }
    }

    async fn record(
        &self,
        peers: &Arc<PeerManager>,
        address: SocketAddr,
        connection: DiscoveryConnection,
    ) -> DiscoveryConnection {
        self.hint(address).observe(connection.0);
        // Register ownership before the first await. Teardown must also see pending duplicate resolution.
        let open = {
            let mut ownership = self.ownership.lock().unwrap();
            if ownership.closed {
                false
            } else {
                ownership
                    .connections
                    .retain(|connection| connection_alive(peers, *connection));
                ownership.connections.insert(connection);
                true
            }
        };
        if !open {
            let peers = peers.clone();
            tokio::spawn(async move {
                let _ = peers.close_peer_conn(connection.0, &connection.1).await;
            });
            return connection;
        }
        let _admission = self.admission.lock().await;
        if self.ownership.lock().unwrap().closed {
            return connection;
        }
        let existing = self
            .candidates
            .lock()
            .unwrap()
            .iter()
            .find_map(|(remote, state)| {
                let old = state.connection?;
                (remote.ip() == address.ip()
                    && old.0 == connection.0
                    && old != connection
                    && connection_alive(peers, old))
                .then_some(old)
            });
        let mut selected = connection;
        if let Some(existing) = existing {
            // Both ends prefer the same authenticated flow when fresh source ports differ.
            // Include the peer identity and remote IP to preserve separate nodes and interfaces.
            let order = |connection: DiscoveryConnection| {
                peers
                    .get_peer_map()
                    .get_live_direct_conn(connection.0, connection.1)
                    .and_then(|conn| conn.discovery_order())
            };
            let discarded = if order(connection) > order(existing) {
                existing
            } else {
                selected = existing;
                connection
            };
            let _ = peers.close_peer_conn(discarded.0, &discarded.1).await;
            self.ownership.lock().unwrap().connections.remove(&discarded);
            for state in self.candidates.lock().unwrap().values_mut() {
                if state.connection == Some(discarded) {
                    state.connection = Some(selected);
                }
            }
        }
        let mut entries = self.candidates.lock().unwrap();
        if let Some(state) = Self::entry(&mut entries, address) {
            state.connection = Some(selected);
            state.attempted = None;
            if let Some(admission) = state.retry_admission.take() {
                admission.authenticated();
            }
        }
        drop(entries);
        self.changed.notify_waiters();
        selected
    }

    async fn wait(&self, peers: &PeerManager, address: SocketAddr) -> DiscoveryConnection {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(connection) = self.live(peers, address) {
                return connection;
            }
            changed.await;
        }
    }
}

fn tunnel_remote(tunnel: &dyn crate::tunnel::Tunnel) -> Option<SocketAddr> {
    literal_endpoint(&tunnel.info()?.remote_addr?.url)
}

fn literal_endpoint(address: &str) -> Option<SocketAddr> {
    let remote = url::Url::parse(address).ok()?;
    let ip = match remote.host()? {
        url::Host::Ipv4(ip) => ip.into(),
        url::Host::Ipv6(ip) => ip.into(),
        // Non-special schemes retain numeric IPv4 hosts as opaque domain strings.
        url::Host::Domain(host) => host.parse::<std::net::IpAddr>().ok()?,
    };
    Some(SocketAddr::new(ip, remote.port_or_known_default()?))
}

#[cfg(test)]
impl From<SocketAddr> for Candidate {
    fn from(address: SocketAddr) -> Self {
        Self {
            address,
            expires: Instant::now() + Duration::from_secs(120),
        }
    }
}

/// Withdraw expired observations without disturbing established QUIC sessions.
/// A restored mapping (including the same address) must wake tracker watchers.
fn publish_udp_mapping(
    sender: &watch::Sender<Option<SocketAddr>>,
    mapped: Option<SocketAddr>,
) -> Duration {
    sender.send_if_modified(|current| {
        if *current == mapped {
            return false;
        }
        *current = mapped;
        true
    });
    if mapped.is_some() {
        Duration::from_secs(30)
    } else {
        // Mapping recovery is independent of the tracker's announce interval.
        Duration::from_secs(5)
    }
}

async fn acquire_quic_discovery_slot<'a>(
    slots: &'a tokio::sync::Semaphore,
    upgrade: &mut Option<oneshot::Receiver<u32>>,
    expected: &mut Option<u32>,
) -> Result<tokio::sync::SemaphorePermit<'a>, tokio::sync::AcquireError> {
    let permit = slots.acquire().await?;
    if let Some(receiver) = upgrade.as_mut() {
        // try_recv consumes ready and closed channels. Neither can be polled again.
        match receiver.try_recv() {
            Ok(peer) => {
                *expected = Some(peer);
                *upgrade = None;
            }
            Err(oneshot::error::TryRecvError::Closed) => {
                *upgrade = None;
            }
            Err(oneshot::error::TryRecvError::Empty) => {}
        }
    }
    Ok(permit)
}

pub(crate) fn start(
    peers: Arc<PeerManager>,
    mut config: TrackerDiscoveryConfig,
) -> Result<AbortOnDropHandle<()>> {
    let ctx = peers.get_global_ctx();
    config
        .trackers
        .extend(config.private_trackers.iter().cloned());
    config.trackers.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    config.trackers.dedup();
    ensure!(
        !config.trackers.is_empty() && config.trackers.len() <= 8,
        "discovery needs 1–8 trackers"
    );
    let identity = ctx.get_network_identity();
    ensure!(
        identity
            .network_secret
            .as_ref()
            .is_some_and(|secret| !secret.is_empty()),
        "tracker discovery requires a nonempty network secret"
    );
    let key = identity
        .network_secret_digest
        .context("tracker discovery requires a network secret digest")?;
    ensure!(
        matches!(
            ctx.get_flags().default_protocol.as_str(),
            "quic" | "h2" | "wss"
        ),
        "unsupported discovery protocol"
    );
    for url in &config.trackers {
        ensure!(
            matches!(url.scheme(), "udp" | "tcp" | "http" | "https")
                && url[url::Position::BeforePath..url::Position::AfterQuery].len() <= 1024
                && url.host_str().is_some()
                && url.port_or_known_default().is_some()
                && url.username().is_empty()
                && url.password().is_none(),
            "invalid tracker URL"
        );
    }
    if let Some(local) = config.bind {
        ensure!(
            !local.ip().is_unspecified(),
            "discovery bind needs a concrete local address"
        );
        let _guard = ctx.net_ns.guard();
        ensure_local_allowed(&ctx.get_underlay_policy(), local)?;
    }
    if let Some(advertise) = config.advertise {
        ensure!(
            config.bind.is_some()
                && advertise.port() != 0
                && !advertise.ip().is_unspecified()
                && !advertise.ip().is_multicast(),
            "discovery advertise requires bind and a valid endpoint"
        );
    }
    // Keep the configured fixed endpoint on its original protocol when preference changes.
    let pinned_protocol = ctx.get_flags().default_protocol;
    Ok(AbortOnDropHandle::new(tokio::spawn(async move {
        let mut paths = HashMap::new();
        let connected = crate::common::config::TRANSPORT_PROTOCOLS.map(|protocol| {
            let (sender, receiver) = watch::channel(false);
            (protocol, sender, receiver)
        });
        let mut events = ctx.subscribe();
        let mut refresh = tokio::time::interval(Duration::from_secs(2));
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let map = peers.get_peer_map();
            for (protocol, sender, _) in &connected {
                let healthy = map.list_peers().into_iter().any(|peer| {
                    use crate::proto::peer_rpc::{PeerIdentityType, SecureAuthLevel};
                    peers.has_live_peer_connection_for_protocol(peer, protocol)
                        && matches!(
                            map.get_peer_identity_type(peer),
                            Some(PeerIdentityType::Admin | PeerIdentityType::Credential)
                        )
                        && matches!(
                            map.get_peer_secure_auth_level(peer),
                            Some(
                                SecureAuthLevel::PeerVerified
                                    | SecureAuthLevel::NetworkSecretConfirmed
                            )
                        )
                });
                sender.send_if_modified(|current| {
                    if *current == healthy {
                        false
                    } else {
                        *current = healthy;
                        true
                    }
                });
            }
            tokio::select! {
                _ = refresh.tick() => {},
                event = events.recv() => {
                    if matches!(event, Err(broadcast::error::RecvError::Closed)) { break; }
                    while events.try_recv().is_ok() {}
                    continue;
                }
            }
            let mut addresses = if let Some(local) = config.bind {
                vec![local]
            } else {
                let policy = ctx.get_underlay_policy();
                let interfaces = ctx.get_ip_collector().collect_current_bind_addrs().await;
                let allow_source = |local: &SocketAddr| {
                    !ctx.is_ip_in_same_network(&local.ip())
                        && !(local.is_ipv6()
                            && matches!(local.ip(), std::net::IpAddr::V6(v6) if ctx.is_ip_lowertier_managed_ipv6(&v6)))
                        && {
                            let _guard = ctx.net_ns.guard();
                            ensure_local_allowed(&policy, *local).is_ok()
                        }
                };
                // Unless the user explicitly selected interfaces or bind addresses
                // for an IP family, bind discovery only on the primary default-route
                // IPv4 and primary default-route IPv6 so secondary NICs (e.g. backup
                // Wi-Fi, LANs, or WARP) do not advertise or steal direct connections
                // while the primary NIC is healthy.
                let v4_limit = if policy.allowed_interfaces().is_empty()
                    && policy.allowed_ipv4_addrs().is_empty()
                {
                    1
                } else {
                    usize::MAX
                };
                let v6_limit = if policy.allowed_interfaces().is_empty()
                    && policy.allowed_ipv6_addrs().is_empty()
                {
                    1
                } else {
                    usize::MAX
                };
                let v4s = interfaces
                    .interface_ipv4s
                    .into_iter()
                    .map(|ip| SocketAddr::new(std::net::Ipv4Addr::from(ip).into(), 0))
                    .filter(allow_source)
                    .take(v4_limit);
                let v6s = interfaces
                    .interface_ipv6s
                    .into_iter()
                    .map(|ip| SocketAddr::new(std::net::Ipv6Addr::from(ip).into(), 0))
                    .filter(allow_source)
                    .take(v6_limit);
                v4s.chain(v6s).collect::<Vec<_>>()
            };
            addresses.sort_unstable();
            addresses.dedup();
            let flags = ctx.flags_arc();
            let enabled = crate::common::config::TRANSPORT_PROTOCOLS
                .into_iter()
                .filter(|protocol| {
                    crate::common::config::transport_protocol_enabled(&flags, protocol)
                })
                .collect::<Vec<_>>();
            let needed = addresses
                .into_iter()
                .flat_map(|local| {
                    let pinned_protocol = pinned_protocol.as_str();
                    enabled.iter().map(move |&protocol| {
                        (
                            if protocol == pinned_protocol {
                                local
                            } else {
                                SocketAddr::new(local.ip(), 0)
                            },
                            protocol,
                        )
                    })
                })
                .collect::<std::collections::HashSet<_>>();
            paths.retain(|path, _: &mut AbortOnDropHandle<()>| needed.contains(path));
            for (local, protocol) in needed {
                if paths.contains_key(&(local, protocol)) {
                    continue;
                }
                let (ctx, peers, mut config) = (ctx.clone(), peers.clone(), config.clone());
                if protocol != pinned_protocol {
                    config.advertise = None;
                }
                let connected = connected
                    .iter()
                    .find(|(name, _, _)| *name == protocol)
                    .unwrap()
                    .2
                    .clone();
                paths.insert(
                    (local, protocol),
                    AbortOnDropHandle::new(tokio::spawn(async move {
                        loop {
                            if let Err(error) = run_path(
                                ctx.clone(),
                                peers.clone(),
                                config.clone(),
                                protocol.to_owned(),
                                local,
                                key,
                                connected.clone(),
                            )
                            .await
                            {
                                tracing::warn!(?local, %error, "tracker discovery path failed");
                            }
                            tokio::time::sleep(Duration::from_secs(30)).await;
                        }
                    })),
                );
            }
        }
    })))
}

async fn run_path(
    ctx: ArcGlobalCtx,
    peers: Arc<PeerManager>,
    config: TrackerDiscoveryConfig,
    protocol: String,
    local: SocketAddr,
    key: [u8; 32],
    connected: watch::Receiver<bool>,
) -> Result<()> {
    let udp_local = if protocol == "quic" {
        local
    } else {
        SocketAddr::new(local.ip(), 0)
    };
    let udp = bind::<UdpSocket>()
        .addr(udp_local)
        .net_ns(ctx.net_ns.clone())
        .maybe_socket_mark(ctx.get_flags().socket_mark)
        .call()?;
    let (packets, _) = broadcast::channel::<StunPacket>(128);
    let mut tasks = JoinSet::new();
    let (endpoint, udp) = if protocol == "quic" {
        let (endpoint, udp) = quic::discovery_endpoint(udp, &ctx, packets.clone())?;
        (Some(endpoint), udp)
    } else {
        let udp = Arc::new(udp);
        let (socket, packets) = (udp.clone(), packets.clone());
        tasks.spawn(async move {
            let mut bytes = [0; wire::MAX_RESPONSE];
            loop {
                let (length, addr) = socket.recv_from(&mut bytes).await?;
                let _ = packets.send(StunPacket {
                    data: bytes[..length].to_vec(),
                    addr,
                });
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        });
        (None, udp)
    };
    let bootstrap_tcp = if protocol != "quic" {
        Some(Arc::new(
            TcpBootstrap::new(ctx.clone(), &protocol, local, config.advertise).await?,
        ))
    } else {
        None
    };
    let bound = if let Some(tcp) = &bootstrap_tcp {
        tcp.local_addr()?
    } else {
        udp.local_addr()?
    };
    // A provisional port permits outbound bootstrap before any observer replies.
    let (mapped_tx, mapped_rx) = watch::channel(Some(config.advertise.unwrap_or(bound)));
    let (candidate_tx, candidate_rx) = mpsc::channel(64);
    let hash = wire::rendezvous_id(&key, &protocol);
    let observe_udp = protocol == "quic" && config.advertise.is_none();
    let connections = Arc::new(PathConnections {
        protocol: protocol.clone(),
        ..Default::default()
    });
    ctx.register_discovery_source(bound, &protocol, Arc::downgrade(&connections));
    ctx.record_discovery_observation(super::DiscoveryObservation {
        protocol: protocol.clone(),
        socket: bound,
        observer: "configured".into(),
        endpoint: config.advertise.unwrap_or(bound),
        sampled_at: std::time::Instant::now(),
        lifetime: None,
        provisional: true,
    });
    // CONNECT requests start while STUN is still in flight.
    for url in config.trackers.clone() {
        let private = config.private_trackers.contains(&url);
        let connected = connected.clone();
        let connections = connections.clone();
        let (ctx, udp, packets, mapped, candidates) = (
            ctx.clone(),
            udp.clone(),
            packets.clone(),
            mapped_rx.clone(),
            candidate_tx.clone(),
        );
        tasks.spawn(async move {
            tracker_loop(
                url,
                ctx,
                udp,
                packets,
                mapped,
                candidates,
                hash,
                connected,
                bound,
                private,
                observe_udp,
                connections,
            )
            .await
        });
    }
    let tcp = if protocol != "quic" {
        let tcp = bootstrap_tcp.unwrap();
        mapped_tx.send_replace(Some(tcp.mapped().await?));
        if config.advertise.is_none() && local.is_ipv4() {
            let tcp = tcp.clone();
            let ctx = ctx.clone();
            let protocol = protocol.clone();
            let connections = connections.clone();
            tasks.spawn(async move {
                let mut network = ctx.network_changes();
                loop {
                    let previous = *mapped_tx.borrow();
                    let mapped = match tcp.refresh_mapping(previous).await {
                        Ok(address) => Some(address),
                        Err(error) => {
                            tracing::debug!(%error, "tracker TCP mapping refresh failed");
                            None
                        }
                    };
                    connections.publish_listener(&ctx, tcp.local_addr()?, &protocol, mapped);
                    mapped_tx.send_if_modified(|current| {
                        if *current == mapped {
                            false
                        } else {
                            *current = mapped;
                            true
                        }
                    });
                    let seconds = if mapped.is_some() { 30 } else { 5 };
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(seconds)) => {}
                        _ = network.changed() => { mapped_tx.send_replace(None); }
                    }
                }
                #[allow(unreachable_code)]
                Ok::<(), anyhow::Error>(())
            });
        }
        Some(tcp)
    } else {
        if config.advertise.is_none() && local.is_ipv4() {
            let (ctx, udp, packets) = (ctx.clone(), udp.clone(), packets.clone());
            let connections = connections.clone();
            tasks.spawn(async move {
                let mut network = ctx.network_changes();
                let mut observed = false;
                let mut retry_multiplier = 1;
                loop {
                    let current = *mapped_tx.borrow();
                    let mapping = if let Some(current) = current.filter(|_| observed) {
                        ctx.get_stun_info_collector()
                            .get_udp_port_mappings_with_socket_receiver(
                                udp.clone(),
                                packets.subscribe(),
                            )
                            .await
                            .and_then(|addresses| {
                                addresses
                                    .iter()
                                    .copied()
                                    .find(|address| *address == current)
                                    .or_else(|| addresses.first().copied())
                                    .ok_or(crate::common::error::Error::NotFound)
                            })
                    } else {
                        ctx.get_stun_info_collector()
                            .get_first_udp_mapping_with_receiver(udp.clone(), packets.subscribe())
                            .await
                    };
                    let mapped = match mapping {
                        Ok(mapped) if valid_mapping(&ctx, udp.local_addr()?, mapped) => Some(mapped),
                        Ok(_) => None,
                        Err(error) => {
                            tracing::debug!(%error, "tracker discovery STUN failed; mapping withdrawn");
                            None
                        }
                    };
                    observed = mapped.is_some();
                    connections.publish_listener(&ctx, udp.local_addr()?, "quic", mapped);
                    let delay = publish_udp_mapping(&mapped_tx, mapped);
                    if observed {
                        retry_multiplier = 1;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(delay * retry_multiplier) => {}
                        _ = network.changed() => {
                            mapped_tx.send_replace(None);
                            observed = false;
                            retry_multiplier = 1;
                            continue;
                        }
                    }
                    if !observed {
                        retry_multiplier = (retry_multiplier * 2).min(12);
                    }
                }
                #[allow(unreachable_code)]
                Ok::<(), anyhow::Error>(())
            });
        }
        None
    };
    let bound = if let Some(tcp) = &tcp {
        tcp.local_addr()?
    } else {
        udp.local_addr()?
    };
    let _lifetime = PathLifetime {
        peers: peers.clone(),
        connections: connections.clone(),
        local: bound,
    };
    connections.publish_listener(&ctx, bound, &protocol, *mapped_rx.borrow());
    let listener_connections = connections.clone();
    let (listener_peers, listener_ctx, listener_tcp) = (peers.clone(), ctx.clone(), tcp.clone());
    let listener_endpoint = endpoint.clone();
    tasks.spawn(async move {
        let mut quic = listener_endpoint.map(|endpoint| QuicTunnelListener::from_discovery_endpoint(endpoint, listener_ctx)).transpose()?;
        let mut handshakes = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = handshakes.join_next(), if !handshakes.is_empty() => {}
                accepted = async {
                    if let Some(listener) = quic.as_mut() { Ok(futures::future::Either::Left(listener.accept().await?)) }
                    else { Ok::<_, anyhow::Error>(futures::future::Either::Right(listener_tcp.as_ref().unwrap().accept_stream().await?)) }
                }, if handshakes.len() < 16 => {
                    let Ok(accepted) = accepted else { continue; };
                    let peers = listener_peers.clone();
                    let tcp = listener_tcp.clone();
                    let connections = listener_connections.clone();
                    handshakes.spawn(async move {
                        let result = tokio::time::timeout(Duration::from_secs(15), async {
                            let (tunnel, client) = match accepted { futures::future::Either::Left(tunnel) => (tunnel, false),
                                futures::future::Either::Right(stream) => tcp.unwrap().accept_candidate(stream).await? };
                            let remote = tunnel_remote(tunnel.as_ref());
                            if let Some(remote) = remote {
                                admit_discovered_connection(
                                    &peers,
                                    &connections,
                                    remote,
                                    tunnel,
                                    None,
                                    client,
                                )
                                .await?;
                            } else {
                                peers
                                    .add_discovered_tunnel_with_hint(tunnel, None, client, None)
                                    .await?;
                            }
                            Ok::<(), anyhow::Error>(())
                        }).await;
                        match result {
                            Ok(Ok(())) => tracing::info!("tracker bootstrap accepted authenticated peer"),
                            error => tracing::debug!(?error, "tracker bootstrap admission failed"),
                        }
                    });
                }
            }
        }
        #[allow(unreachable_code)] Ok::<(), anyhow::Error>(())
    });
    tasks.spawn(candidate_loop(
        ctx,
        peers,
        udp,
        packets,
        endpoint,
        tcp,
        candidate_rx,
        key,
        connections,
    ));
    while let Some(result) = tasks.join_next().await {
        result??;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn tracker_loop(
    url: url::Url,
    ctx: ArcGlobalCtx,
    udp: Arc<UdpSocket>,
    packets: broadcast::Sender<StunPacket>,
    mut mapped: watch::Receiver<Option<SocketAddr>>,
    candidates: mpsc::Sender<Candidate>,
    hash: wire::Id,
    mut connected: watch::Receiver<bool>,
    bound: SocketAddr,
    private: bool,
    observe_udp: bool,
    connections: Arc<PathConnections>,
) -> Result<()> {
    let local = udp.local_addr()?;
    // Each tracker, protocol, and interface receives an independent temporary identity.
    let peer: wire::Id = rand::random();
    let announce_key: u32 = rand::random();
    let tracker_name = url.host_str().unwrap().to_owned();
    let mut started = true;
    let mut cached_tracker = None;
    let mut address_index = 0usize;
    let mut mapping_changes = mapped.clone();
    let mut network = ctx.network_changes();
    let mut next_event = Instant::now();
    loop {
        mapping_changes.borrow_and_update();
        connected.borrow_and_update();
        let result = async {
            if started {
                tokio::time::sleep_until(next_event).await;
            }
            if url.scheme() == "udp" && cached_tracker.is_none() {
                let host = match url.host().unwrap() {
                    url::Host::Domain(host) => host.to_owned(),
                    url::Host::Ipv4(ip) => ip.to_string(),
                    url::Host::Ipv6(ip) => ip.to_string(),
                };
                let addresses =
                    client::resolve_tracker_host(&ctx, host, url.port().unwrap()).await?;
                let mut allowed = addresses
                    .into_iter()
                    .filter(|addr| {
                        addr.is_ipv4() == local.is_ipv4()
                            && ensure_remote_allowed(&ctx.get_underlay_policy(), *addr).is_ok()
                    })
                    .collect::<Vec<_>>();
                allowed.sort_unstable();
                allowed.dedup();
                ensure!(!allowed.is_empty(), "no allowed UDP tracker address");
                let remote = allowed[address_index % allowed.len()];
                let tracker =
                    UdpTracker::new(remote, udp.clone(), packets.clone()).with_url(&url, private);
                tracker.connect().await?;
                cached_tracker = Some(tracker);
            }
            let observed = if observe_udp {
                if let Some(tracker) = cached_tracker.as_ref() {
                    // Refresh the observer before choosing the port for this announce.
                    tracker.connect().await?;
                    tracker.observed_sample().await
                } else {
                    None
                }
            } else {
                None
            };
            // This observation applies only to this observer and the shared UDP transport socket.
            let address = observed
                .map(|(endpoint, _)| endpoint)
                .filter(|address| valid_mapping(&ctx, bound, *address))
                .unwrap_or_else(|| (*mapped.borrow_and_update()).unwrap_or(bound));
            if let Some((endpoint, received)) =
                observed.filter(|(address, _)| valid_mapping(&ctx, bound, *address))
            {
                ctx.record_discovery_observation(super::DiscoveryObservation {
                    protocol: "udp".into(),
                    socket: local,
                    observer: super::observer_uri(&url),
                    endpoint,
                    sampled_at: received.into_std(),
                    lifetime: Some(Duration::from_secs(60)),
                    provisional: false,
                });
            }
            let announce = Announce {
                hash,
                peer,
                key: announce_key,
                port: address.port(),
                event: if started { 2 } else { 0 },
                left: if private { 2 } else { 1 },
                numwant: wire::MAX_PEERS as i32,
            };
            let peers = if let Some(tracker) = cached_tracker.as_ref() {
                tracker.announce(&announce).await?
            } else if url.scheme() == "tcp" {
                tokio::time::timeout(
                    Duration::from_secs(15),
                    client::tcp_announce_rotating(&url, &announce, local, &ctx, address_index),
                )
                .await??
            } else {
                let mut target = url.clone();
                if private {
                    let query = match target.query() {
                        Some(query) => format!("{query}&lt_observe=1"),
                        None => "lt_observe=1".to_owned(),
                    };
                    target.set_query(Some(&query));
                }
                tokio::time::timeout(
                    Duration::from_secs(15),
                    client::http_announce_rotating(&target, &announce, local, &ctx, address_index),
                )
                .await??
            };
            next_event = Instant::now() + MAPPING_EVENT_INTERVAL;
            connections.record_tracker(&url, String::new(), Some(peers.addresses.len() as u32));
            ctx.mark_control_change();
            tracing::info!(tracker = %tracker_name, protocol = %connections.protocol(), count = peers.addresses.len(), interval = peers.interval, ?address, "tracker discovery announce succeeded");
            for peer in peers.addresses {
                if peer.is_ipv4() == local.is_ipv4()
                    && peer != address
                    && peer != local
                    && ensure_remote_allowed(&ctx.get_underlay_policy(), peer).is_ok()
                    && (private || crate::connector::traversal::public_candidate(peer))
                {
                    let _ = candidates.try_send(Candidate {
                        address: peer,
                        expires: Instant::now()
                            + Duration::from_secs((u64::from(peers.interval) * 2 + 60).min(3600)),
                    });
                }
            }
            Ok::<u32, anyhow::Error>(peers.interval)
        };
        // Link loss and mapping changes must cancel stalled tracker requests.
        let result = tokio::select! {
            result = result => result,
            changed = connected.changed() => {
                if changed.is_err() { return Ok(()); }
                continue;
            }
            changed = mapping_changes.changed() => {
                if changed.is_err() { return Ok(()); }
                // Tracker cookies can bind the previous public source IP.
                cached_tracker = None;
                started = true;
                continue;
            }
        };
        let interval = match result {
            Ok(interval) => {
                started = false;
                Duration::from_secs(u64::from(interval))
            }
            Err(error) => {
                connections.record_tracker(&url, "The tracker request failed.".into(), None);
                ctx.mark_control_change();
                cached_tracker = None;
                // A failed DNS address must not monopolize subsequent tracker attempts.
                address_index = address_index.wrapping_add(1);
                tracing::debug!(tracker = %tracker_name, %error, "tracker discovery request failed");
                Duration::from_secs(60)
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            changed = network.changed() => {
                if changed.is_err() { return Ok(()); }
                cached_tracker = None;
                started = true;
                next_event = Instant::now();
            }
            changed = connected.changed() => {
                if changed.is_err() { return Ok(()); }
            }
            changed = mapped.changed() => {
                // A changed NAT mapping is a new announce event, not membership polling.
                if changed.is_err() { tokio::time::sleep(interval).await; }
                else {
                    cached_tracker = None;
                    started = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::server::TrackerServer;
    use super::*;
    use crate::peers::tests::create_mock_peer_manager_secure;

    #[tokio::test]
    async fn blocked_stun_does_not_block_enabled_tracker_protocols() {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_test_writer()
            .finish();
        let _logs = std::env::var_os("LOWTIER_TRACKER_TEST_LOG")
            .map(|_| tracing::subscriber::set_default(subscriber));
        for protocol in ["quic", "h2", "wss"] {
            tokio::time::timeout(Duration::from_secs(5), async {
                let tracker = TrackerServer::new(1).unwrap();
                let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let url: url::Url = format!("udp://{}/announce", udp.local_addr().unwrap())
                    .parse()
                    .unwrap();
                let _tracker = AbortOnDropHandle::new(tokio::spawn(tracker.clone().serve_udp(udp)));
                let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let a = create_mock_peer_manager_secure("no-stun".into(), "secret".into()).await;
                let b = create_mock_peer_manager_secure("no-stun".into(), "secret".into()).await;
                let mut paths = Vec::new();
                for peer in [&a, &b] {
                    let ctx = peer.get_global_ctx();
                    let mut flags = ctx.get_flags();
                    flags.default_protocol = protocol.into();
                    flags.enabled_protocols = vec![protocol.into()];
                    ctx.set_flags(flags);
                    ctx.replace_stun_info_collector(Box::new(
                        crate::common::stun::StunInfoCollector::new(
                            vec![blackhole.local_addr().unwrap().to_string()],
                            Vec::new(),
                            Vec::new(),
                        ),
                    ));
                    paths.push(
                        start(
                            peer.clone(),
                            toml::from_str(&format!(
                                "private_trackers = [\"{url}\", \"{url}\"]\nbind = \"127.0.0.1:0\""
                            ))
                            .unwrap(),
                        )
                        .unwrap(),
                    );
                    while tracker.peer_count() < paths.len() {
                        tokio::task::yield_now().await;
                    }
                }
                while !a.has_live_peer_connection(b.my_peer_id())
                    || !b.has_live_peer_connection(a.my_peer_id())
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                for (local, remote) in [(&a, &b), (&b, &a)] {
                    for transport in crate::common::config::TRANSPORT_PROTOCOLS {
                        assert_eq!(
                            local.has_live_peer_connection_for_protocol(
                                remote.my_peer_id(),
                                transport
                            ),
                            transport == protocol,
                            "bootstrap used an unexpected protocol"
                        );
                    }
                }
                for peer in [&a, &b] {
                    let context = peer.get_global_ctx();
                    let sources = context.discovery_sources();
                    assert!(!sources.is_empty());
                    assert!(sources.iter().any(|(_, source)| {
                        source.control_snapshot(peer).0.iter().any(|status| {
                            status.candidate_count.is_some() && status.last_error.is_empty()
                        })
                    }));
                    assert!(
                        context
                            .discovery_observations()
                            .iter()
                            .any(|observation| observation.observer == "configured"
                                && observation.provisional)
                    );
                    if protocol == "quic" {
                        assert!(context.discovery_observations().iter().any(|observation| {
                            observation.protocol == "udp"
                                && !observation.provisional
                                && observation.socket.ip().is_loopback()
                        }));
                    }
                }
            })
            .await
            .expect("STUN delayed tracker bootstrap");
        }
        all_enabled_tracker_protocols_bootstrap().await;
        independent_tracker_identities().await;
    }

    async fn independent_tracker_identities() {
        let records = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let mut trackers = Vec::new();
        let mut urls = Vec::new();
        for tracker in 0..2 {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            urls.push(format!("udp://{}/announce", udp.local_addr().unwrap()));
            let records = records.clone();
            trackers.push(AbortOnDropHandle::new(tokio::spawn(async move {
                let mut packet = [0; wire::MAX_RESPONSE];
                loop {
                    let (length, source) = udp.recv_from(&mut packet).await.unwrap();
                    assert!(length >= 16);
                    let action = u32::from_be_bytes(packet[8..12].try_into().unwrap());
                    let mut response = Vec::from(&packet[8..16]);
                    match action {
                        0 => response.extend_from_slice(&1_u64.to_be_bytes()),
                        1 => {
                            let hash: wire::Id = packet[16..36].try_into().unwrap();
                            let peer: wire::Id = packet[36..56].try_into().unwrap();
                            let key = u32::from_be_bytes(packet[88..92].try_into().unwrap());
                            records.lock().unwrap().insert((tracker, hash), (peer, key));
                            response.extend_from_slice(&30_u32.to_be_bytes());
                            response.extend_from_slice(&[0; 8]);
                        }
                        _ => panic!("unexpected tracker action"),
                    }
                    udp.send_to(&response, source).await.unwrap();
                }
            })));
        }
        let peer =
            create_mock_peer_manager_secure("tracker-identity".into(), "secret".into()).await;
        peer.get_global_ctx().replace_stun_info_collector(Box::new(
            crate::common::stun::StunInfoCollector::new(Vec::new(), Vec::new(), Vec::new()),
        ));
        let _paths = start(
            peer,
            toml::from_str(&format!(
                "private_trackers = {}\nbind = \"127.0.0.1:0\"",
                serde_json::to_string(&urls).unwrap()
            ))
            .unwrap(),
        )
        .unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while records.lock().unwrap().len() < 6 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("enabled protocols did not announce to both trackers");
        let records = records.lock().unwrap();
        assert_eq!(
            records
                .values()
                .map(|(peer, _)| *peer)
                .collect::<std::collections::HashSet<_>>()
                .len(),
            6
        );
        assert!(
            records
                .values()
                .any(|(peer, key)| *key != u32::from_be_bytes(peer[..4].try_into().unwrap()))
        );
    }

    async fn all_enabled_tracker_protocols_bootstrap() {
        let stage = std::cell::Cell::new("setup");
        let progress = std::cell::Cell::new(0_u8);
        let publication = std::cell::Cell::new(0_u8);
        tokio::time::timeout(Duration::from_secs(20), async {
            let tracker = TrackerServer::new(1).unwrap();
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let url = format!("udp://{}/announce", udp.local_addr().unwrap());
            let _tracker = AbortOnDropHandle::new(tokio::spawn(tracker.clone().serve_udp(udp)));
            let a = create_mock_peer_manager_secure("all-tracker".into(), "secret".into()).await;
            let b = create_mock_peer_manager_secure("all-tracker".into(), "secret".into()).await;
            let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut paths = Vec::new();
            for (peer, preference) in [(&a, "quic"), (&b, "wss")] {
                let ctx = peer.get_global_ctx();
                let mut flags = ctx.get_flags();
                flags.default_protocol = preference.into();
                ctx.set_flags(flags);
                ctx.replace_stun_info_collector(Box::new(
                    crate::common::stun::StunInfoCollector::new(
                        vec![blackhole.local_addr().unwrap().to_string()],
                        Vec::new(),
                        Vec::new(),
                    ),
                ));
                let reserved = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let fixed = reserved.local_addr().unwrap();
                drop(reserved);
                paths.push(start(peer.clone(), toml::from_str(&format!(
                    "private_trackers = [\"{url}\"]\nbind = \"{fixed}\"\nadvertise = \"{fixed}\""
                )).unwrap()).unwrap());
            }
            stage.set("connection establishment");
            loop {
                progress.set(
                    crate::common::config::TRANSPORT_PROTOCOLS
                        .iter()
                        .enumerate()
                        .fold(0, |mask, (index, protocol)| {
                            mask | ((a
                                .has_live_peer_connection_for_protocol(b.my_peer_id(), protocol)
                                as u8)
                                << index)
                                | ((b
                                    .has_live_peer_connection_for_protocol(a.my_peer_id(), protocol)
                                    as u8)
                                    << (index + 3))
                        }),
                );
                let connected = crate::common::config::TRANSPORT_PROTOCOLS
                    .iter()
                    .all(|protocol| {
                        a.has_live_peer_connection_for_protocol(b.my_peer_id(), protocol)
                            && b.has_live_peer_connection_for_protocol(a.my_peer_id(), protocol)
                    });
                let published = [&a, &b].into_iter().all(|peer| {
                    let sources = peer.get_global_ctx().discovery_sources();
                    crate::common::config::TRANSPORT_PROTOCOLS
                        .iter()
                        .all(|protocol| {
                            sources.iter().any(|(_, source)| {
                                source.protocol() == *protocol && source.has_live_connections(peer)
                            })
                        })
                });
                publication.set(
                    [&a, &b]
                        .into_iter()
                        .enumerate()
                        .fold(0, |mask, (side, peer)| {
                            let sources = peer.get_global_ctx().discovery_sources();
                            crate::common::config::TRANSPORT_PROTOCOLS
                                .iter()
                                .enumerate()
                                .fold(mask, |mask, (index, protocol)| {
                                    mask | ((sources.iter().any(|(_, source)| {
                                        source.protocol() == *protocol
                                            && source.has_live_connections(peer)
                                    }) as u8)
                                        << (side * 3 + index))
                                })
                        }),
                );
                if connected && published {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            for peer in [&a, &b] {
                let ctx = peer.get_global_ctx();
                let sources = ctx.discovery_sources();
                for protocol in crate::common::config::TRANSPORT_PROTOCOLS {
                    assert!(
                        sources
                            .iter()
                            .any(|(_, source)| source.protocol() == protocol
                                && source.has_live_connections(peer))
                    );
                    assert!(
                        ctx.get_discovery_listeners()
                            .iter()
                            .any(|listener| listener.scheme() == protocol)
                    );
                }
            }
            let ctx = a.get_global_ctx();
            let mut flags = ctx.get_flags();
            flags.enabled_protocols = vec!["quic".into(), "h2".into()];
            ctx.set_flags(flags);
            stage.set("WSS withdrawal");
            while ctx
                .discovery_sources()
                .iter()
                .any(|(_, source)| source.protocol() == "wss")
                || a.has_live_peer_connection_for_protocol(b.my_peer_id(), "wss")
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(!ctx.get_feature_flags().wss_hole_punch);
            assert!(a.has_live_peer_connection_for_protocol(b.my_peer_id(), "quic"));
            assert!(a.has_live_peer_connection_for_protocol(b.my_peer_id(), "h2"));
            assert!(
                ctx.get_discovery_listeners()
                    .iter()
                    .all(|listener| listener.scheme() != "wss")
            );
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "tracker discovery stopped at {} with protocol mask {} and publication mask {}",
                stage.get(),
                progress.get(),
                publication.get()
            )
        });
    }

    #[tokio::test]
    async fn udp_mapping_failure_withdraws_and_same_address_recovery_notifies() {
        for url in [
            "quic://127.0.0.1:443",
            "h2://127.0.0.1:443",
            "wss://127.0.0.1:443",
        ] {
            assert_eq!(
                literal_endpoint(url),
                Some("127.0.0.1:443".parse().unwrap())
            );
        }
        assert!(literal_endpoint("quic://example.invalid:443").is_none());
        let ctx = crate::common::global_ctx::tests::get_mock_global_ctx_with_network(None);
        let shared = "127.0.0.1:443".parse().unwrap();
        for protocol in crate::common::config::TRANSPORT_PROTOCOLS {
            ctx.set_discovery_listeners(shared, protocol, None);
        }
        ctx.remove_discovery_listeners(shared, "quic");
        let listeners = ctx.get_discovery_listeners();
        assert_eq!(listeners.len(), 2);
        assert!(listeners.iter().any(|listener| listener.scheme() == "h2"));
        assert!(listeners.iter().any(|listener| listener.scheme() == "wss"));
        let address = "198.51.100.7:16969".parse().unwrap();
        let (sender, mut receiver) = watch::channel(None);
        assert_eq!(publish_udp_mapping(&sender, None), Duration::from_secs(5));
        assert!(!receiver.has_changed().unwrap());
        assert_eq!(
            publish_udp_mapping(&sender, Some(address)),
            Duration::from_secs(30)
        );
        assert_eq!(*receiver.borrow_and_update(), Some(address));
        publish_udp_mapping(&sender, Some(address));
        assert!(!receiver.has_changed().unwrap());
        assert_eq!(publish_udp_mapping(&sender, None), Duration::from_secs(5));
        assert!(receiver.has_changed().unwrap());
        assert_eq!(*receiver.borrow_and_update(), None);
        publish_udp_mapping(&sender, Some(address));
        assert!(receiver.has_changed().unwrap());
        assert_eq!(*receiver.borrow_and_update(), Some(address));
    }

    #[tokio::test]
    async fn queued_handshake_consumes_ready_and_closed_upgrades() {
        for reply in [None, Some(42)] {
            let slots = Arc::new(tokio::sync::Semaphore::new(1));
            let held = slots.clone().acquire_owned().await.unwrap();
            let (sender, receiver) = oneshot::channel();
            let task_slots = slots.clone();
            let task = tokio::spawn(async move {
                let mut upgrade = Some(receiver);
                let mut expected = None;
                let _permit = acquire_quic_discovery_slot(&task_slots, &mut upgrade, &mut expected)
                    .await
                    .unwrap();
                assert!(
                    upgrade.is_none(),
                    "completed upgrade remained available for another poll"
                );
                expected
            });
            tokio::task::yield_now().await;
            assert!(!task.is_finished());
            if let Some(peer) = reply {
                sender.send(peer).unwrap();
            } else {
                drop(sender);
            }
            drop(held);
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), task)
                    .await
                    .unwrap()
                    .unwrap(),
                reply
            );
            assert_eq!(slots.available_permits(), 1);
        }
    }

    #[tokio::test]
    async fn duplicate_candidates_keep_one_authenticated_probe_challenge() {
        let mut state = CandidateState::new();
        let expiry = Instant::now() + Duration::from_secs(120);
        assert!(state.accept_request([1; 16], expiry));
        state.responded = Some(Instant::now() - Duration::from_secs(2));
        assert!(state.accept_request([2; 16], expiry));
        state.responded = Some(Instant::now() - Duration::from_secs(2));
        assert!(!state.accept_request([1; 16], expiry));
        let peers =
            create_mock_peer_manager_secure("probe-test".into(), "probe-secret".into()).await;
        let ctx = peers.get_global_ctx();
        let key = ctx.get_network_identity().network_secret_digest.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (packets, _) = broadcast::channel(128);
        let (endpoint, socket) = quic::discovery_endpoint(socket, &ctx, packets.clone()).unwrap();
        let (candidates, receiver) = mpsc::channel(64);
        let _task = AbortOnDropHandle::new(tokio::spawn(candidate_loop(
            ctx,
            peers,
            socket,
            packets,
            Some(endpoint),
            None,
            receiver,
            key,
            Arc::new(PathConnections {
                protocol: "quic".into(),
                ..Default::default()
            }),
        )));
        let address = remote.local_addr().unwrap();
        candidates.send(address.into()).await.unwrap();
        let mut bytes = [0; wire::PUNCH_MAX_BYTES];
        let (length, _) =
            tokio::time::timeout(Duration::from_secs(2), remote.recv_from(&mut bytes))
                .await
                .unwrap()
                .unwrap();
        let first = wire::read_punch(&bytes[..length], &key, unix_seconds()).unwrap();
        // Independent tracker replies can repeat an endpoint before its first reply arrives.
        for _ in 0..7 {
            candidates.send(address.into()).await.unwrap();
        }
        for _ in 0..4 {
            let (length, _) =
                tokio::time::timeout(Duration::from_secs(2), remote.recv_from(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap();
            let current = wire::read_punch(&bytes[..length], &key, unix_seconds()).unwrap();
            assert_eq!(
                (current.0, current.1, current.2),
                (first.0, first.1, first.2)
            );
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), async {
                loop {
                    let (length, _) = remote.recv_from(&mut bytes).await.unwrap();
                    assert!(
                        wire::read_punch(&bytes[..length], &key, unix_seconds()).is_err(),
                        "duplicate probe burst"
                    );
                }
            })
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn authenticated_reply_replaces_a_failed_fresh_port_attempt() {
        let a = create_mock_peer_manager_secure("late-punch".into(), "late-secret".into()).await;
        let b = create_mock_peer_manager_secure("late-punch".into(), "late-secret".into()).await;
        let (client, server) = if a.my_peer_id() < b.my_peer_id() {
            (a, b)
        } else {
            (b, a)
        };
        let ctx = client.get_global_ctx();
        let key = ctx.get_network_identity().network_secret_digest.unwrap();
        let (packets, _) = broadcast::channel(128);
        let (endpoint, socket) = quic::discovery_endpoint(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            &ctx,
            packets.clone(),
        )
        .unwrap();
        let original = socket.local_addr().unwrap();
        let (server_packets, _) = broadcast::channel(128);
        let (server_endpoint, _) = quic::discovery_endpoint(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            &server.get_global_ctx(),
            server_packets,
        )
        .unwrap();
        let server_address = server_endpoint.local_addr().unwrap();
        let mut listener =
            QuicTunnelListener::from_discovery_endpoint(server_endpoint, server.get_global_ctx())
                .unwrap();
        let accepting = server.clone();
        let _server = AbortOnDropHandle::new(tokio::spawn(async move {
            let tunnel = listener.accept().await.unwrap();
            accepting
                .add_discovered_tunnel(tunnel, None, false)
                .await
                .unwrap();
        }));
        let proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = proxy.local_addr().unwrap();
        let server_id = server.my_peer_id();
        let (fallback_tx, fallback_rx) = tokio::sync::oneshot::channel();
        let _proxy = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut bytes = [0; 65535];
            let mut nonce = None;
            let mut fallback_tx = Some(fallback_tx);
            loop {
                let (length, source) = proxy.recv_from(&mut bytes).await.unwrap();
                if source == server_address {
                    proxy.send_to(&bytes[..length], original).await.unwrap();
                } else if let Ok((_, challenge, false, _)) =
                    wire::read_punch(&bytes[..length], &key, unix_seconds())
                {
                    assert_eq!(source, original);
                    nonce = Some(challenge);
                } else if source == original {
                    proxy
                        .send_to(&bytes[..length], server_address)
                        .await
                        .unwrap();
                } else if let Some(sent) = fallback_tx.take() {
                    // Reject the fresh flow before replying to the mapped socket's challenge.
                    proxy
                        .send_to(
                            &wire::punch(&key, server_id, nonce.unwrap(), unix_seconds(), true),
                            original,
                        )
                        .await
                        .unwrap();
                    sent.send(()).unwrap();
                }
            }
        }));
        let (candidates, receiver) = mpsc::channel(64);
        let _client = AbortOnDropHandle::new(tokio::spawn(candidate_loop(
            ctx,
            client.clone(),
            socket,
            packets,
            Some(endpoint),
            None,
            receiver,
            key,
            Arc::new(PathConnections {
                protocol: "quic".into(),
                ..Default::default()
            }),
        )));
        candidates.send(address.into()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), fallback_rx)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !client.get_peer_map().has_peer(server.my_peer_id())
                || !server.get_peer_map().has_peer(client.my_peer_id())
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("authenticated reply did not replace the failed fresh flow");
    }

    #[tokio::test]
    async fn tcp_bootstrap_retries_failed_authentication_and_stalled_tls() {
        for protocol in ["h2", "wss"] {
            for stalled in [false, true] {
                tokio::time::timeout(BOOTSTRAP_TIMEOUT + Duration::from_secs(1), async {
                    let client =
                        create_mock_peer_manager_secure("tcp-retry".into(), "secret".into()).await;
                    let server =
                        create_mock_peer_manager_secure("tcp-retry".into(), "secret".into()).await;
                    let mut bootstraps = Vec::new();
                    for peer in [&client, &server] {
                        let ctx = peer.get_global_ctx();
                        let mut flags = ctx.get_flags();
                        flags.default_protocol = protocol.into();
                        ctx.set_flags(flags);
                        let reserve = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let address = reserve.local_addr().unwrap();
                        drop(reserve);
                        let tcp = TcpBootstrap::new(ctx, protocol, address, Some(address))
                            .await
                            .unwrap();
                        bootstraps.push((Arc::new(tcp), address));
                    }
                    let (accepting, address) = bootstraps.pop().unwrap();
                    let (tcp, original) = bootstraps.pop().unwrap();
                    let remote = server.clone();
                    let accepted = AbortOnDropHandle::new(tokio::spawn(async move {
                        let first = accepting.accept_stream().await.unwrap();
                        assert_eq!(first.peer_addr().unwrap(), original);
                        let retained = if stalled {
                            // Keep TCP open without answering the client's TLS handshake.
                            Some(first)
                        } else {
                            let first = accepting.accept(first).await.unwrap();
                            let (mut reader, writer) = first.split();
                            use futures::StreamExt;
                            let packet = reader
                                .next()
                                .await
                                .unwrap()
                                .unwrap()
                                .pop_singleton()
                                .unwrap();
                            assert_eq!(
                                packet.peer_manager_header().unwrap().packet_type,
                                crate::tunnel::packet_def::PacketType::NoiseHandshakeMsg1 as u8
                            );
                            drop((reader, writer, first));
                            None
                        };
                        let second = accepting.accept_stream().await.unwrap();
                        let source = second.peer_addr().unwrap();
                        assert_eq!(source.ip(), original.ip());
                        assert_ne!(source.port(), original.port());
                        let tunnel = accepting.accept(second).await.unwrap();
                        let peer = remote
                            .add_discovered_tunnel(tunnel, None, false)
                            .await
                            .unwrap();
                        drop(retained);
                        peer
                    }));
                    assert_eq!(
                        connect_tcp_candidate(
                            &tcp,
                            &client,
                            address,
                            &Arc::new(PathConnections::default()),
                            None,
                            None,
                        )
                        .await
                        .unwrap()
                        .0,
                        server.my_peer_id()
                    );
                    assert_eq!(accepted.await.unwrap().0, client.my_peer_id());
                    assert!(client.get_peer_map().has_peer(server.my_peer_id()));
                    assert!(server.get_peer_map().has_peer(client.my_peer_id()));
                    assert_eq!(tcp.mapped().await.unwrap(), original);
                    // The fresh flow must not consume the advertised listening socket.
                    let connected = tokio::net::TcpStream::connect(original).await.unwrap();
                    assert_eq!(
                        tcp.accept_stream().await.unwrap().peer_addr().unwrap(),
                        connected.local_addr().unwrap()
                    );
                })
                .await
                .expect("TCP bootstrap did not recover through a fresh port");
            }
        }
    }

    #[tokio::test]
    async fn reachable_quic_peer_bootstraps_when_punch_replies_are_absent() {
        let a =
            create_mock_peer_manager_secure("fallback-test".into(), "fallback-secret".into()).await;
        let b =
            create_mock_peer_manager_secure("fallback-test".into(), "fallback-secret".into()).await;
        let (server_packets, _) = broadcast::channel(128);
        let (server, _) = quic::discovery_endpoint(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            &a.get_global_ctx(),
            server_packets,
        )
        .unwrap();
        let address = server.local_addr().unwrap();
        let mut listener =
            QuicTunnelListener::from_discovery_endpoint(server, a.get_global_ctx()).unwrap();
        let accepting = a.clone();
        let (source_tx, source_rx) = tokio::sync::oneshot::channel();
        // This receiver discards punch packets but accepts standard authenticated QUIC.
        let _server = AbortOnDropHandle::new(tokio::spawn(async move {
            let tunnel = listener.accept().await.unwrap();
            source_tx
                .send(tunnel.info().unwrap().remote_addr.unwrap().url)
                .unwrap();
            accepting
                .add_discovered_tunnel(tunnel, None, false)
                .await
                .unwrap();
        }));
        let ctx = b.get_global_ctx();
        let key = ctx.get_network_identity().network_secret_digest.unwrap();
        let mut clients = Vec::new();
        let mut silent = Vec::new();
        let mut discovery_sources = Vec::new();
        // Two interface paths must retain memory for authentication during candidate bursts.
        for _ in 0..2 {
            let (packets, _) = broadcast::channel(128);
            let (endpoint, socket) = quic::discovery_endpoint(
                UdpSocket::bind("127.0.0.1:0").await.unwrap(),
                &ctx,
                packets.clone(),
            )
            .unwrap();
            discovery_sources.push(socket.local_addr().unwrap());
            let (candidates, receiver) = mpsc::channel(64);
            clients.push(AbortOnDropHandle::new(tokio::spawn(candidate_loop(
                ctx.clone(),
                b.clone(),
                socket,
                packets,
                Some(endpoint),
                None,
                receiver,
                key,
                Arc::new(PathConnections {
                    protocol: "quic".into(),
                    ..Default::default()
                }),
            ))));
            candidates.send(address.into()).await.unwrap();
            for _ in 0..7 {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                candidates
                    .send(socket.local_addr().unwrap().into())
                    .await
                    .unwrap();
                silent.push(socket);
            }
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while !a.has_directly_connected_conn(b.my_peer_id())
                || !b.has_directly_connected_conn(a.my_peer_id())
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("standard QUIC fallback did not authenticate");
        let source = url::Url::parse(&source_rx.await.unwrap()).unwrap();
        assert_eq!(source.host_str().unwrap(), "127.0.0.1");
        assert!(
            discovery_sources
                .iter()
                .all(|local| local.port() != source.port().unwrap())
        );
    }

    #[tokio::test]
    async fn reachable_quic_candidate_recovers_while_another_peer_is_live() {
        let a =
            create_mock_peer_manager_secure("fallback-test".into(), "fallback-secret".into()).await;
        let b =
            create_mock_peer_manager_secure("fallback-test".into(), "fallback-secret".into()).await;
        let other =
            create_mock_peer_manager_secure("fallback-test".into(), "fallback-secret".into()).await;
        let (client_link, server_link) = crate::tunnel::ring::create_ring_tunnel_pair();
        let (client_result, server_result) = tokio::join!(
            b.add_discovered_tunnel(client_link, None, true),
            other.add_discovered_tunnel(server_link, None, false),
        );
        client_result.unwrap();
        server_result.unwrap();
        assert!(b.has_directly_connected_conn(other.my_peer_id()));
        let (server_packets, _) = broadcast::channel(128);
        let (server, _) = quic::discovery_endpoint(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            &a.get_global_ctx(),
            server_packets,
        )
        .unwrap();
        let address = server.local_addr().unwrap();
        let mut listener =
            QuicTunnelListener::from_discovery_endpoint(server, a.get_global_ctx()).unwrap();
        let accepting = a.clone();
        let (source_tx, source_rx) = tokio::sync::oneshot::channel();
        // This receiver discards punch packets but accepts standard authenticated QUIC.
        let _server = AbortOnDropHandle::new(tokio::spawn(async move {
            let tunnel = listener.accept().await.unwrap();
            source_tx
                .send(tunnel.info().unwrap().remote_addr.unwrap().url)
                .unwrap();
            accepting
                .add_discovered_tunnel(tunnel, None, false)
                .await
                .unwrap();
        }));
        let ctx = b.get_global_ctx();
        let key = ctx.get_network_identity().network_secret_digest.unwrap();
        let mut clients = Vec::new();
        let mut silent = Vec::new();
        let mut discovery_sources = Vec::new();
        // Two interface paths must retain memory for authentication during candidate bursts.
        for _ in 0..2 {
            let (packets, _) = broadcast::channel(128);
            let (endpoint, socket) = quic::discovery_endpoint(
                UdpSocket::bind("127.0.0.1:0").await.unwrap(),
                &ctx,
                packets.clone(),
            )
            .unwrap();
            discovery_sources.push(socket.local_addr().unwrap());
            let (candidates, receiver) = mpsc::channel(64);
            clients.push(AbortOnDropHandle::new(tokio::spawn(candidate_loop(
                ctx.clone(),
                b.clone(),
                socket,
                packets,
                Some(endpoint),
                None,
                receiver,
                key,
                Arc::new(PathConnections {
                    protocol: "quic".into(),
                    ..Default::default()
                }),
            ))));
            candidates.send(address.into()).await.unwrap();
            for _ in 0..7 {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                candidates
                    .send(socket.local_addr().unwrap().into())
                    .await
                    .unwrap();
                silent.push(socket);
            }
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while !a.has_directly_connected_conn(b.my_peer_id())
                || !b.has_directly_connected_conn(a.my_peer_id())
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("standard QUIC fallback did not authenticate");
        let source = url::Url::parse(&source_rx.await.unwrap()).unwrap();
        assert_eq!(source.host_str().unwrap(), "127.0.0.1");
        assert!(
            discovery_sources
                .iter()
                .all(|local| local.port() != source.port().unwrap())
        );
    }

    #[tokio::test]
    async fn cached_tracker_candidate_recovers_lost_link_with_healthy_mesh_peer() {
        let a =
            create_mock_peer_manager_secure("cached-recovery".into(), "test-secret".into()).await;
        let b =
            create_mock_peer_manager_secure("cached-recovery".into(), "test-secret".into()).await;
        let healthy =
            create_mock_peer_manager_secure("cached-recovery".into(), "test-secret".into()).await;
        let (c, s) = crate::tunnel::ring::create_ring_tunnel_pair();
        let (c, s) = tokio::join!(
            a.add_discovered_tunnel(c, None, true),
            healthy.add_discovered_tunnel(s, None, false),
        );
        c.unwrap();
        s.unwrap();
        let (server_packets, _) = broadcast::channel(128);
        let (server_endpoint, _) = quic::discovery_endpoint(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            &b.get_global_ctx(),
            server_packets,
        )
        .unwrap();
        let address = server_endpoint.local_addr().unwrap();
        let mut listener =
            QuicTunnelListener::from_discovery_endpoint(server_endpoint, b.get_global_ctx())
                .unwrap();
        let server = b.clone();
        let _accept = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                let tunnel = listener.accept().await.unwrap();
                server
                    .add_discovered_tunnel(tunnel, None, false)
                    .await
                    .unwrap();
            }
        }));
        let ctx = a.get_global_ctx();
        let key = ctx.get_network_identity().network_secret_digest.unwrap();
        let (packets, _) = broadcast::channel(128);
        let (client_endpoint, udp) = quic::discovery_endpoint(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            &ctx,
            packets.clone(),
        )
        .unwrap();
        let (tx, rx) = mpsc::channel(64);
        let _path = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(candidate_loop(
            a.get_global_ctx(),
            a.clone(),
            udp,
            packets,
            Some(client_endpoint),
            None,
            rx,
            key,
            Arc::new(PathConnections {
                protocol: "quic".into(),
                ..Default::default()
            }),
        )));
        tx.send(address.into()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !a.has_directly_connected_conn(b.my_peer_id()) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert!(a.has_directly_connected_conn(healthy.my_peer_id()));
        let sk =
            crate::peers::peer_session::SessionKey::new("cached-recovery".into(), a.my_peer_id());
        let bk = b
            .get_peer_session_store()
            .peek(&sk)
            .unwrap()
            .peer_static_pubkey()
            .unwrap();
        a.get_peer_map().close_peer(b.my_peer_id()).await.unwrap();
        b.get_peer_map().close_peer(a.my_peer_id()).await.unwrap();
        assert!(
            b.get_peer_session_store()
                .clear_peer_records_if_static_key_matches(&sk, bk)
        );
        assert!(!a.has_directly_connected_conn(b.my_peer_id()));
        // No new tracker result is supplied. The bounded 30-second retry must
        // repair the lost peer even while the unrelated connection stays live.
        tokio::time::timeout(Duration::from_secs(40), async {
            while !a.has_directly_connected_conn(b.my_peer_id()) {
                assert!(a.has_directly_connected_conn(healthy.my_peer_id()));
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("cached candidate did not repair the lost link");
        assert!(a.has_directly_connected_conn(healthy.my_peer_id()));
        assert!(b.has_directly_connected_conn(a.my_peer_id()));
    }

    #[tokio::test]
    async fn discovery_rejects_foreign_networks_before_publication() {
        let a = create_mock_peer_manager_secure("tracker-a".into(), "secret-a".into()).await;
        let b = create_mock_peer_manager_secure("tracker-b".into(), "secret-b".into()).await;
        let (client, server) = crate::tunnel::ring::create_ring_tunnel_pair();
        let (client, server) = tokio::join!(
            a.add_discovered_tunnel(client, None, true),
            b.add_discovered_tunnel(server, None, false)
        );
        assert!(client.is_err(), "foreign tracker candidate was published");
        assert!(server.is_err(), "foreign discovery arrival was published");
        assert!(!a.has_directly_connected_conn(b.my_peer_id()));
        assert!(!b.has_directly_connected_conn(a.my_peer_id()));
    }

    #[tokio::test]
    async fn udp_tcp_and_http_trackers_bootstrap_all_transports_without_peer_urls() {
        if let Some(directory) = std::env::var_os("LOWERTIER_TRACKER_HTTPS_CHILD_DIR") {
            https_bootstrap_child(std::path::Path::new(&directory)).await;
            return;
        }
        for (bind_ip, interval) in [("127.0.0.1", 1800), ("[::1]", 2)] {
            for tracker_protocol in ["udp", "tcp", "http"] {
                for protocol in ["quic", "h2", "wss"] {
                    let started = Instant::now();
                    tokio::time::timeout(Duration::from_secs(20), async {
                        let server = TrackerServer::new(interval).unwrap();
                        let blackhole = UdpSocket::bind(format!("{bind_ip}:0")).await.unwrap();
                        let blackhole_url: url::Url =
                            format!("udp://{}/announce", blackhole.local_addr().unwrap())
                                .parse()
                                .unwrap();
                        let udp = UdpSocket::bind(format!("{bind_ip}:0")).await.unwrap();
                        let http = tokio::net::TcpListener::bind(format!("{bind_ip}:0"))
                            .await
                            .unwrap();
                        let tcp = tokio::net::TcpListener::bind(format!("{bind_ip}:0"))
                            .await
                            .unwrap();
                        let http_url: url::Url =
                            format!("http://{}/announce", http.local_addr().unwrap())
                                .parse()
                                .unwrap();
                        let tracker_address = if tracker_protocol == "udp" {
                            udp.local_addr().unwrap()
                        } else if tracker_protocol == "tcp" {
                            tcp.local_addr().unwrap()
                        } else {
                            http.local_addr().unwrap()
                        };
                        let tracker_url: url::Url = format!(
                            "{tracker_protocol}://localhost:{}/announce",
                            tracker_address.port()
                        )
                        .parse()
                        .unwrap();
                        let _udp =
                            AbortOnDropHandle::new(tokio::spawn(server.clone().serve_udp(udp)));
                        let _http = AbortOnDropHandle::new(tokio::spawn(
                            server.clone().serve_http(http, vec![], "X-Real-IP".into()),
                        ));
                        let _tcp =
                            AbortOnDropHandle::new(tokio::spawn(server.clone().serve_tcp(tcp)));
                        let a = create_mock_peer_manager_secure(
                            "tracker-test".into(),
                            "tracker-test-secret".into(),
                        )
                        .await;
                        let b = create_mock_peer_manager_secure(
                            "tracker-test".into(),
                            "tracker-test-secret".into(),
                        )
                        .await;
                        let (a, b) = if a.my_peer_id() > b.my_peer_id() {
                            (a, b)
                        } else {
                            (b, a)
                        };
                        let mut silent_peers = Vec::new();
                        if protocol == "quic" {
                            let ctx = a.get_global_ctx();
                            let hash = wire::rendezvous_id(
                                &ctx.get_network_identity().network_secret_digest.unwrap(),
                                protocol,
                            );
                            // Eight simultaneous probes must leave room for the valid peer handshake.
                            for _ in 0..7 {
                                let socket = UdpSocket::bind(format!("{bind_ip}:0")).await.unwrap();
                                let announce = Announce {
                                    hash,
                                    peer: rand::random(),
                                    key: 0,
                                    port: socket.local_addr().unwrap().port(),
                                    event: 2,
                                    left: 1,
                                    numwant: wire::MAX_PEERS as i32,
                                };
                                client::http_announce(
                                    &http_url,
                                    &announce,
                                    format!("{bind_ip}:0").parse().unwrap(),
                                    &ctx,
                                )
                                .await
                                .unwrap();
                                silent_peers.push(socket);
                            }
                        }
                        let mut tasks = Vec::new();
                        for peer in [&a, &b] {
                            let ctx = peer.get_global_ctx();
                            let mut flags = ctx.get_flags();
                            flags.default_protocol = protocol.into();
                            flags.enabled_protocols = vec![protocol.into()];
                            ctx.set_flags(flags);
                            let reserve =
                                std::net::TcpListener::bind(format!("{bind_ip}:0")).unwrap();
                            let address = reserve.local_addr().unwrap();
                            drop(reserve);
                            let config = TrackerDiscoveryConfig {
                                trackers: vec![blackhole_url.clone(), tracker_url.clone()],
                                private_trackers: vec![tracker_url.clone()],
                                bind: Some(address),
                                advertise: address.is_ipv4().then_some(address),
                            };
                            assert!(ctx.config.get_peers().is_empty());
                            tasks.push(start(peer.clone(), config).unwrap());
                            while server.peer_count() < tasks.len() + silent_peers.len() {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                        while !a.get_peer_map().has_peer(b.my_peer_id())
                            || !b.get_peer_map().has_peer(a.my_peer_id())
                        {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                        assert_eq!(
                            a.get_peer_map().list_peers_with_conn().await,
                            vec![b.my_peer_id()]
                        );
                    })
                    .await
                    .unwrap_or_else(|_| {
                        panic!("{tracker_protocol} tracker did not bootstrap {protocol}")
                    });
                    println!(
                        "bootstrap transport={protocol} discovery={tracker_protocol} address={bind_ip} elapsed_ms={}",
                        started.elapsed().as_millis()
                    );
                }
            }
        }
        https_bootstrap_process().await;
    }

    async fn https_bootstrap_process() {
        let directory = tempfile::tempdir().unwrap();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(
            directory.path().join("cert.pem"),
            certificate.serialize_pem().unwrap(),
        )
        .unwrap();
        std::fs::write(
            directory.path().join("key.pem"),
            certificate.serialize_private_key_pem(),
        )
        .unwrap();
        let output = tokio::time::timeout(Duration::from_secs(45),
            tokio::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "connector::tracker_discovery::runtime::tests::udp_tcp_and_http_trackers_bootstrap_all_transports_without_peer_urls", "--nocapture", "--test-threads=1"])
                .env("LOWERTIER_TRACKER_HTTPS_CHILD_DIR", directory.path())
                .env("SSL_CERT_FILE", directory.path().join("cert.pem"))
                .kill_on_drop(true)
                .output()
        ).await.unwrap().unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("HTTPS_BOOTSTRAP_VERIFIED"));
    }

    async fn https_bootstrap_child(directory: &std::path::Path) {
        let certificate = std::fs::read(directory.join("cert.pem")).unwrap();
        let certificates = rustls_pemfile::certs(&mut std::io::Cursor::new(certificate))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = std::fs::read(directory.join("key.pem")).unwrap();
        let key = rustls_pemfile::private_key(&mut std::io::Cursor::new(key))
            .unwrap()
            .unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            crate::common::pq_crypto::tls_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_address = origin.local_addr().unwrap();
        let tracker = TrackerServer::new(1).unwrap();
        let _origin = AbortOnDropHandle::new(tokio::spawn(tracker.serve_http(
            origin,
            vec![],
            "X-Real-IP".into(),
        )));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let _proxy = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                    accepted = listener.accept() => {
                        let (stream, _) = accepted.unwrap();
                        let acceptor = acceptor.clone();
                        tasks.spawn(async move {
                            let Ok(mut stream) = acceptor.accept(stream).await else { return; };
                            let mut upstream = tokio::net::TcpStream::connect(origin_address).await.unwrap();
                            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                        });
                    }
                }
            }
        }));
        for protocol in ["h2", "wss"] {
            let a =
                create_mock_peer_manager_secure(format!("https-{protocol}"), "secret".into()).await;
            let b =
                create_mock_peer_manager_secure(format!("https-{protocol}"), "secret".into()).await;
            let mut paths = Vec::new();
            for peer in [&a, &b] {
                let ctx = peer.get_global_ctx();
                let mut flags = ctx.get_flags();
                flags.default_protocol = protocol.into();
                flags.enabled_protocols = vec![protocol.into()];
                ctx.set_flags(flags);
                ctx.replace_stun_info_collector(Box::new(
                    crate::common::stun::StunInfoCollector::new(Vec::new(), Vec::new(), Vec::new()),
                ));
                paths.push(start(peer.clone(), toml::from_str(&format!(
                    "private_trackers = [\"https://localhost:{}/announce\"]\nbind = \"127.0.0.1:0\"", address.port()
                )).unwrap()).unwrap());
            }
            tokio::time::timeout(Duration::from_secs(15), async {
                while !a.has_live_peer_connection_for_protocol(b.my_peer_id(), protocol)
                    || !b.has_live_peer_connection_for_protocol(a.my_peer_id(), protocol)
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("HTTPS tracker did not bootstrap the enabled TCP transport");
            assert!(!a.has_live_peer_connection_for_protocol(b.my_peer_id(), "quic"));
            let announce = Announce {
                hash: [1; 20],
                peer: [2; 20],
                key: 3,
                port: 17000,
                event: 2,
                left: 1,
                numwant: 16,
            };
            let wrong_name = format!("https://127.0.0.1:{}/announce", address.port())
                .parse()
                .unwrap();
            assert!(
                client::http_announce(
                    &wrong_name,
                    &announce,
                    "127.0.0.1:0".parse().unwrap(),
                    &a.get_global_ctx()
                )
                .await
                .is_err()
            );
        }
        println!("HTTPS_BOOTSTRAP_VERIFIED");
    }
}

#[allow(clippy::too_many_arguments)]
async fn candidate_loop(
    ctx: ArcGlobalCtx,
    peers: Arc<PeerManager>,
    udp: Arc<UdpSocket>,
    packets: broadcast::Sender<StunPacket>,
    endpoint: Option<quinn::Endpoint>,
    tcp: Option<Arc<TcpBootstrap>>,
    mut candidates: mpsc::Receiver<Candidate>,
    key: [u8; 32],
    connections: Arc<PathConnections>,
) -> Result<()> {
    let mut incoming = packets.subscribe();
    let mut attempts = JoinSet::new();
    let mut released = peers.get_peer_map().connection_release_generation();
    let mut punch_tasks = JoinSet::new();
    let (fallback_tx, mut fallbacks) = mpsc::channel(64);
    let mut retry = tokio::time::interval(Duration::from_secs(1));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let my_id = peers.my_peer_id();
    let local_ip = udp.local_addr()?.ip();
    loop {
        let mut connect = None;
        let mut candidate = None;
        tokio::select! {
            Some(result) = attempts.join_next(), if !attempts.is_empty() => {
                if let Ok(address) = result {
                    if let Some(state) = connections.candidates.lock().unwrap().get_mut(&address) {
                        if state.active_generation.take().is_some_and(|generation| generation != peers.get_peer_map().connection_release_generation()) {
                            state.retry_now();
                        }
                    }
                }
            }
            Some(_) = punch_tasks.join_next(), if !punch_tasks.is_empty() => {}
            Some(address) = fallbacks.recv(), if attempts.len() < 8 => {
                // Other healthy peers do not establish reachability to this candidate.
                if connections.live(&peers, address).is_none()
                    && connections
                        .candidates
                        .lock()
                        .unwrap()
                        .get(&address)
                        .is_some_and(|state| {
                            state.active_generation.is_none() && !state.has_passive_punch()
                        })
                {
                    connect = Some((address, None));
                }
            }
            _ = retry.tick() => {
                connections.refresh_validated_addresses(&peers);
                let generation = peers.get_peer_map().connection_release_generation();
                let mut entries = connections.candidates.lock().unwrap();
                for state in entries.values_mut() {
                    let lost = state.connection.is_some_and(|connection| !connection_alive(&peers, connection));
                    if lost { state.connection = None; }
                    if lost || (generation != released && state.active_generation.is_none() && state.attempted.is_some()) {
                        state.retry_now();
                    }
                    if state.probe.is_some_and(|(_, sent)| sent.elapsed() >= Duration::from_secs(15)) { state.probe = None; }
                    if state.passive_punch.is_some_and(|seen| seen.elapsed() >= BOOTSTRAP_TIMEOUT) { state.passive_punch = None; }
                    if state.expires.is_some_and(|expires| expires <= Instant::now()) { state.expires = None; }
                }
                released = generation;
                entries.retain(|_, state| state.expires.is_some() || state.connection.is_some()
                    || state.active_generation.is_some() || state.probe.is_some()
                    || state.has_passive_punch()
                    || state.attempted.is_some_and(|time| time.elapsed() < crate::connector::COLD_RETRY_INTERVAL)
                    || state.nonces.iter().flatten().any(|(_, expires)| *expires > Instant::now())
                    || Arc::strong_count(&state.hint) > 1);
                if attempts.len() < 8 && punch_tasks.len() < 16 {
                    candidate = entries.iter()
                        .filter(|(address, state)| state.expires.is_some() && state.connection.is_none()
                            && state.active_generation.is_none() && !state.live_peer(&peers, connections.protocol(), address.is_ipv6())
                            && state.retry_at <= Instant::now())
                        .min_by_key(|(_, state)| state.retry_at)
                        .map(|(address, state)| Candidate { address: *address, expires: state.expires.unwrap() });
                }
            }
            Some(Candidate { address, expires }) = candidates.recv(), if attempts.len() < 8 && punch_tasks.len() < 16 => {
                candidate = Some(Candidate { address, expires });
            }
            packet = incoming.recv(), if endpoint.is_some() => {
                let packet = match packet { Ok(packet) => packet, Err(broadcast::error::RecvError::Lagged(_)) => continue, Err(error) => return Err(error.into()) };
                if ensure_remote_allowed(&ctx.get_underlay_policy(), packet.addr).is_err() { continue; }
                let Ok((peer, nonce, reply, sent)) = wire::read_punch(&packet.data, &key, unix_seconds()) else { continue; };
                if peer == my_id { continue; }
                {
                    let mut entries = connections.candidates.lock().unwrap();
                    let Some(state) = PathConnections::entry(&mut entries, packet.addr) else { continue; };
                    if reply {
                        if !state.probe.is_some_and(|(sent, time)| sent == nonce && time.elapsed() < Duration::from_secs(15)) { continue; }
                    } else {
                        let lifetime = sent.saturating_add(60).saturating_sub(unix_seconds()).saturating_add(1);
                        if !state.accept_request(nonce, Instant::now() + Duration::from_secs(lifetime)) { continue; }
                    }
                    if my_id > peer {
                        state.passive_punch = Some(Instant::now());
                    }
                }
                if !reply {
                    let response = wire::punch(&key, my_id, nonce, unix_seconds(), true);
                    if admit_discovery(response.len(), false) {
                        let _ = udp.send_to(&response, packet.addr).await;
                    }
                }
                // Retain the authenticated identity for session recovery on every interface.
                connections.hint(packet.addr).observe(peer);
                if peers.has_live_peer_connection_for_protocol_and_family(
                    peer,
                    connections.protocol(),
                    packet.addr.is_ipv6(),
                ) {
                    continue;
                }
                if my_id < peer && connections.live(&peers, packet.addr).is_none() {
                    connect = Some((packet.addr, Some(peer)));
                }
            }
        }
        if let Some(Candidate { address, expires }) = candidate {
            if expires <= Instant::now() {
                continue;
            }
            if let Some(tcp) = tcp.as_ref() {
                tcp.register_candidate(address);
            }
            let mut entries = connections.candidates.lock().unwrap();
            let Some(state) = PathConnections::entry(&mut entries, address) else {
                continue;
            };
            state.expires = Some(state.expires.unwrap_or(expires).max(expires));
            if state.live_peer(&peers, connections.protocol(), address.is_ipv6())
                || state
                    .connection
                    .is_some_and(|connection| connection_alive(&peers, connection))
                || state.active_generation.is_some()
                || state
                    .attempted
                    .is_some_and(|time| time.elapsed() < crate::connector::COLD_RETRY_INTERVAL)
            {
                continue;
            }
            if endpoint.is_some() {
                if state
                    .probe
                    .is_some_and(|(_, time)| time.elapsed() < Duration::from_secs(15))
                {
                    continue;
                }
                if state.retry_admission.is_none() {
                    let Ok(admission) = crate::connector::retry::begin_endpoint(
                        &ctx,
                        connections.protocol(),
                        address,
                    ) else {
                        state.attempted = Some(Instant::now());
                        state.retry_at = Instant::now() + crate::connector::COLD_RETRY_INTERVAL;
                        continue;
                    };
                    state.retry_admission = Some(admission);
                }
                let nonce = rand::random();
                state.probe = Some((nonce, Instant::now()));
                state.retry_at = Instant::now() + crate::connector::COLD_RETRY_INTERVAL;
                let udp = udp.clone();
                let fallback = fallback_tx.clone();
                let connections_for_punch = connections.clone();
                punch_tasks.spawn(async move {
                    let start = Instant::now();
                    for millis in [0, 50, 150, 350, 750] {
                        tokio::time::sleep_until(start + Duration::from_millis(millis)).await;
                        let packet = wire::punch(&key, my_id, nonce, unix_seconds(), false);
                        if !admit_discovery(packet.len(), false) {
                            continue;
                        }
                        let _ = udp.send_to(&packet, address).await;
                    }
                    if !connections_for_punch.has_passive_punch(address) {
                        let _ = fallback.try_send(address);
                    }
                });
            } else {
                state.retry_at = Instant::now() + crate::connector::COLD_RETRY_INTERVAL;
                connect = Some((address, None));
            }
        }
        let Some((address, expected)) = connect else {
            continue;
        };
        if connections.known_live_peer(&peers, address) {
            continue;
        }
        let (mut upgrade_rx, retry_admission) = {
            let mut entries = connections.candidates.lock().unwrap();
            let Some(state) = PathConnections::entry(&mut entries, address) else {
                continue;
            };
            if state.active_generation.is_some()
                || state
                    .attempted
                    .is_some_and(|time| time.elapsed() < crate::connector::COLD_RETRY_INTERVAL)
            {
                if let Some(peer) = expected {
                    if let Some(upgrade) = state.upgrade.take() {
                        let _ = upgrade.send(peer);
                    }
                }
                continue;
            }
            if attempts.len() >= 8 {
                continue;
            }
            if !admit_discovery(0, true) {
                state.retry_at = Instant::now() + Duration::from_secs(1);
                continue;
            }
            let admission = match state.retry_admission.take() {
                Some(admission) => admission,
                None => match crate::connector::retry::begin_endpoint(
                    &ctx,
                    connections.protocol(),
                    address,
                ) {
                    Ok(admission) => admission,
                    Err(_) => {
                        state.attempted = Some(Instant::now());
                        state.retry_at = Instant::now() + crate::connector::COLD_RETRY_INTERVAL;
                        continue;
                    }
                },
            };
            let upgrade = if endpoint.is_some() && expected.is_none() {
                let (sender, receiver) = oneshot::channel();
                state.upgrade = Some(sender);
                Some(receiver)
            } else {
                None
            };
            state.attempted = Some(Instant::now());
            state.retry_at = Instant::now() + crate::connector::COLD_RETRY_INTERVAL;
            state.active_generation = Some(peers.get_peer_map().connection_release_generation());
            (upgrade, admission)
        };
        let (ctx, peers, endpoint, tcp) =
            (ctx.clone(), peers.clone(), endpoint.clone(), tcp.clone());
        let connections = connections.clone();
        attempts.spawn(async move {
            let mut expected = expected;
            let _permit = if endpoint.is_some() {
                let Ok(permit) = acquire_quic_discovery_slot(
                    &QUIC_DISCOVERY_HANDSHAKES,
                    &mut upgrade_rx,
                    &mut expected,
                )
                .await
                else {
                    return address;
                };
                Some(permit)
            } else {
                None
            };
            if connections.live(&peers, address).is_some() {
                return address;
            }
            if connections.known_live_peer(&peers, address) {
                return address;
            }
            // Keep the mapped TCP flow alive until an idle peer can learn this endpoint.
            // Canceling its SYN early can leave NAT state for a socket that no longer exists.
            let timeout = if tcp.is_some() {
                BOOTSTRAP_TIMEOUT
                    + Duration::from_secs(u64::from(wire::IDLE_ANNOUNCE_INTERVAL_SECS))
            } else {
                BOOTSTRAP_TIMEOUT
            };
            let result = tokio::time::timeout(timeout, async {
                let peer = if let Some(endpoint) = endpoint {
                    let outgoing = async {
                        let tunnel = loop {
                            let connect = async {
                                let mut connector = if expected.is_some() {
                                    QuicTunnelConnector::from_discovery_endpoint(
                                        endpoint.clone(),
                                        address,
                                        ctx.clone(),
                                    )
                                } else {
                                    // Preserve the mapped socket while testing a fresh bootstrap flow.
                                    QuicTunnelConnector::from_discovery_source(
                                        local_ip,
                                        address,
                                        ctx.clone(),
                                    )?
                                };
                                connector.connect().await
                            };
                            tokio::select! {
                                biased;
                                Ok(peer) = async {
                                    match upgrade_rx.as_mut() {
                                        Some(receiver) => receiver.await,
                                        None => std::future::pending().await,
                                    }
                                }, if expected.is_none() => { expected = Some(peer); }
                                tunnel = connect => break tunnel?,
                            }
                        };
                        admit_discovered_connection(
                            &peers,
                            &connections,
                            address,
                            crate::connector::retry::retain_attempt(
                                tunnel,
                                retry_admission.clone(),
                            ),
                            expected,
                            true,
                        )
                        .await
                    };
                    tokio::select! {
                        biased;
                        accepted = connections.wait(&peers, address) => accepted,
                        connected = outgoing => connected?,
                    }
                } else {
                    connect_tcp_candidate(
                        tcp.as_ref().unwrap(),
                        &peers,
                        address,
                        &connections,
                        expected,
                        Some(retry_admission.clone()),
                    )
                    .await?
                };
                let _ = peer;
                retry_admission.authenticated();
                Ok::<(), anyhow::Error>(())
            })
            .await;
            match result {
                Ok(Ok(())) => {
                    tracing::info!(?address, "tracker bootstrap connected authenticated peer")
                }
                error => tracing::debug!(?address, ?error, "tracker bootstrap connection failed"),
            }
            address
        });
    }
}

async fn admit_discovered_connection(
    peers: &Arc<PeerManager>,
    connections: &Arc<PathConnections>,
    address: SocketAddr,
    tunnel: Box<dyn crate::tunnel::Tunnel>,
    expected: Option<crate::common::PeerId>,
    client: bool,
) -> Result<DiscoveryConnection> {
    let connection = peers
        .add_discovered_tunnel_with_hint(
            tunnel,
            expected,
            client,
            Some(connections.hint(address)),
        )
        .await?;
    // Complete PathConnections::record even if this racing branch is dropped after admission.
    let peers = peers.clone();
    let connections = connections.clone();
    let recorded =
        tokio::spawn(async move { connections.record(&peers, address, connection).await });
    Ok(recorded.await.unwrap_or(connection))
}

async fn connect_tcp_candidate(
    tcp: &TcpBootstrap,
    peers: &Arc<PeerManager>,
    address: SocketAddr,
    connections: &Arc<PathConnections>,
    expected: Option<crate::common::PeerId>,
    admission: Option<crate::connector::retry::Attempt>,
) -> Result<DiscoveryConnection> {
    use futures::{FutureExt, StreamExt};
    let mut attempts = futures::stream::FuturesUnordered::new();
    attempts.push(
        async {
            let (tunnel, client) = tcp.connect_candidate(address).await?;
            let tunnel = match &admission {
                Some(admission) => {
                    crate::connector::retry::retain_attempt(tunnel, admission.clone())
                }
                None => tunnel,
            };
            admit_discovered_connection(peers, connections, address, tunnel, expected, client).await
        }
        .boxed(),
    );
    // A reachable listener needs no rendezvous agreement. Race its conventional TLS flow
    // with the mapped simultaneous open, which keeps the advertised NAT mapping intact.
    attempts.push(
        async {
            tokio::time::sleep(Duration::from_millis(750)).await;
            if let Some(connection) = connections.live(peers, address) {
                return Ok(connection);
            }
            let tunnel = tcp.connect(address, true).await?;
            let tunnel = match &admission {
                Some(admission) => {
                    crate::connector::retry::retain_attempt(tunnel, admission.clone())
                }
                None => tunnel,
            };
            admit_discovered_connection(peers, connections, address, tunnel, expected, true).await
        }
        .boxed(),
    );
    attempts.push(async { Ok(connections.wait(peers, address).await) }.boxed());
    let mut error = anyhow::anyhow!("TCP bootstrap attempts stopped");
    while let Some(result) = attempts.next().await {
        match result {
            Ok(peer) => return Ok(peer),
            Err(failed) => error = failed,
        }
    }
    Err(error)
}
