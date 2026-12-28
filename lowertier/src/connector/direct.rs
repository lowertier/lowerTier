// try connect peers directly, with either its public ip or lan ip

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv6Addr, SocketAddr},
    str::FromStr,
    sync::{
        Arc, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use quanta::Instant;

use crate::{
    common::{
        PeerId, dns::socket_addrs, error::Error, global_ctx::ArcGlobalCtx,
        underlay_policy::UnderlayPolicy,
    },
    peers::{
        peer_manager::PeerManager,
        peer_rpc::PeerRpcManager,
        peer_rpc_service::DirectConnectorManagerRpcServer,
        peer_task::{PeerTaskLauncher, PeerTaskManager},
    },
    proto::{
        peer_rpc::{
            DirectConnectorRpc, DirectConnectorRpcClientFactory, DirectConnectorRpcServer,
            GetIpListRequest, GetIpListResponse,
        },
        rpc_types::controller::BaseController,
    },
    tunnel::{IpVersion, matches_protocol},
    use_global_var,
};

use super::{
    RetryBackoff, create_connector_by_url, should_background_p2p_with_peer,
    should_try_p2p_with_peer,
};

fn handle_rpc_result<T>(
    ret: Result<T, crate::proto::rpc_types::error::Error>,
    dst_peer_id: PeerId,
    blacklist: &timedmap::TimedMap<PeerId, ()>,
) -> Result<T, crate::proto::rpc_types::error::Error> {
    match ret {
        Ok(ret) => Ok(ret),
        Err(e) => {
            if matches!(
                e,
                crate::proto::rpc_types::error::Error::InvalidServiceKey(_, _)
            ) {
                blacklist.insert(
                    dst_peer_id,
                    (),
                    Duration::from_secs(DIRECT_CONNECTOR_BLACKLIST_TIMEOUT_SEC),
                );
            }
            Err(e)
        }
    }
}
use crate::tunnel::IpScheme;
use anyhow::Context;
use socket2::Protocol;
use tokio::{sync::Mutex, task::JoinSet, time::timeout};
use url::Host;

pub const DIRECT_CONNECTOR_SERVICE_ID: u32 = 1;
pub const DIRECT_CONNECTOR_BLACKLIST_TIMEOUT_SEC: u64 = 300;
const DIRECT_PROBE_GRACE_PERIOD: Duration = Duration::from_millis(1_500);
const DIRECT_SECONDARY_CANDIDATE_STAGGER: Duration = Duration::from_millis(150);
const DIRECT_MAX_CANDIDATE_STAGGER: Duration = Duration::from_millis(600);

fn direct_protocol_priority(scheme: &str, configured_default: &str) -> u8 {
    if scheme == configured_default {
        return 4;
    }
    match scheme {
        "quic" => 3,
        "h2" => 2,
        "wss" => 1,
        _ => 0,
    }
}

static TESTING: AtomicUsize = AtomicUsize::new(0);

fn is_testing() -> bool {
    TESTING.load(Ordering::Relaxed) > 0
}

#[cfg(test)]
struct TestingGuard;

#[cfg(test)]
impl TestingGuard {
    fn enter() -> Self {
        TESTING.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

#[cfg(test)]
impl Drop for TestingGuard {
    fn drop(&mut self) {
        TESTING.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn wait_for_probe_group<F>(
    tasks: &mut JoinSet<Result<(), Error>>,
    has_success: F,
    grace_period: Duration,
) -> Vec<Result<Result<(), Error>, tokio::task::JoinError>>
where
    F: Fn() -> bool,
{
    let mut results = Vec::new();
    let mut deadline = has_success().then(|| tokio::time::Instant::now() + grace_period);

    while !tasks.is_empty() {
        let next = if let Some(deadline) = deadline {
            match tokio::time::timeout_at(deadline, tasks.join_next()).await {
                Ok(next) => next,
                Err(_) => break,
            }
        } else {
            tasks.join_next().await
        };

        let Some(result) = next else {
            break;
        };
        results.push(result);

        if deadline.is_none() && has_success() {
            deadline = Some(tokio::time::Instant::now() + grace_period);
        }
    }

    if !tasks.is_empty() {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }

    results
}

fn mapped_listener_port(url: &url::Url) -> Option<u16> {
    url.port()
        .or_else(|| IpScheme::try_from(url).ok().map(IpScheme::default_port))
}

async fn resolve_mapped_listener_addrs(listener: &url::Url) -> Result<Vec<SocketAddr>, Error> {
    socket_addrs(listener, || mapped_listener_port(listener)).await
}

fn direct_listener_allowed_before_resolution(policy: &UnderlayPolicy, listener: &url::Url) -> bool {
    !policy.strict_deny_active() || super::url_has_ip_literal_host(listener)
}

fn is_usable_public_ipv6_candidate(ip: &Ipv6Addr, global_ctx: &ArcGlobalCtx) -> bool {
    is_usable_public_ipv6_candidate_with_mode(ip, global_ctx, is_testing())
}

fn is_usable_public_ipv6_candidate_with_mode(
    ip: &Ipv6Addr,
    global_ctx: &ArcGlobalCtx,
    testing: bool,
) -> bool {
    !global_ctx.is_ip_lowertier_managed_ipv6(ip)
        && global_ctx.get_underlay_policy().allows_ip((*ip).into())
        && (testing
            || (!ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_unicast_link_local()
                && !ip.is_multicast()))
}

#[async_trait::async_trait]
pub trait PeerManagerForDirectConnector {
    async fn list_peers(&self) -> Vec<PeerId>;
    fn get_peer_rpc_mgr(&self) -> Arc<PeerRpcManager>;
}

#[async_trait::async_trait]
impl PeerManagerForDirectConnector for PeerManager {
    async fn list_peers(&self) -> Vec<PeerId> {
        let mut ret = vec![];
        let allow_public_server = use_global_var!(DIRECT_CONNECT_TO_PUBLIC_SERVER);
        let flags = self.get_global_ctx().get_flags();
        let now = Instant::now();

        let require_p2p = !flags.relay_config().can_use_relays();
        let routes = self.list_routes().await;
        for route in routes.iter() {
            let static_allowed = should_background_p2p_with_peer(
                route.feature_flag.as_ref(),
                allow_public_server,
                flags.p2p_mode(),
                require_p2p,
            );
            let dynamic_allowed = should_try_p2p_with_peer(
                route.feature_flag.as_ref(),
                allow_public_server,
                flags.p2p_mode(),
                require_p2p,
            ) && self.has_recent_traffic(route.peer_id, now);
            if static_allowed || dynamic_allowed {
                ret.push(route.peer_id);
            }
        }

        ret
    }

    fn get_peer_rpc_mgr(&self) -> Arc<PeerRpcManager> {
        self.get_peer_rpc_mgr()
    }
}

#[derive(Hash, Eq, PartialEq, Clone)]
struct DstListenerUrlBlackListItem(PeerId, String);

struct DirectConnectorManagerData {
    global_ctx: ArcGlobalCtx,
    peer_manager: Arc<PeerManager>,
    dst_listener_blacklist: RetryBackoff<DstListenerUrlBlackListItem>,
    peer_black_list: timedmap::TimedMap<PeerId, ()>,
    peer_ipv6_absent: timedmap::TimedMap<PeerId, ()>,
    next_scan: RetryBackoff<PeerId>,
    direct_handshake_locks: Mutex<HashMap<PeerId, Weak<Mutex<()>>>>,
    mesh_seeds: Option<Arc<super::mesh_seeds::MeshSeedCache>>,
}

impl DirectConnectorManagerData {
    #[cfg(test)]
    pub fn new(global_ctx: ArcGlobalCtx, peer_manager: Arc<PeerManager>) -> Self {
        Self::new_with_mesh_seeds(global_ctx, peer_manager, None)
    }

    pub fn new_with_mesh_seeds(
        global_ctx: ArcGlobalCtx,
        peer_manager: Arc<PeerManager>,
        mesh_seeds: Option<Arc<super::mesh_seeds::MeshSeedCache>>,
    ) -> Self {
        Self {
            global_ctx,
            peer_manager,
            dst_listener_blacklist: RetryBackoff::default(),
            peer_black_list: timedmap::TimedMap::new(),
            peer_ipv6_absent: timedmap::TimedMap::new(),
            next_scan: RetryBackoff::default(),
            direct_handshake_locks: Mutex::new(HashMap::new()),
            mesh_seeds,
        }
    }

    fn url_is_ipv6(url: &url::Url) -> bool {
        matches!(url.host(), Some(Host::Ipv6(_)))
    }

    fn url_is_loopback_ipv6(url: &url::Url) -> bool {
        matches!(url.host(), Some(Host::Ipv6(ip)) if ip.is_loopback())
    }

    async fn has_local_ipv6(&self) -> bool {
        let ips = self.global_ctx.get_ip_collector().collect_ip_addrs().await;
        !ips.interface_ipv6s.is_empty()
    }

    async fn direct_handshake_lock(&self, dst_peer_id: PeerId) -> Arc<Mutex<()>> {
        let mut locks = self.direct_handshake_locks.lock().await;
        locks.retain(|_, lock| lock.strong_count() != 0);
        if let Some(lock) = locks.get(&dst_peer_id).and_then(Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(Mutex::new(()));
        locks.insert(dst_peer_id, Arc::downgrade(&lock));
        lock
    }

    async fn do_try_connect_to_ip(&self, dst_peer_id: PeerId, addr: String) -> Result<(), Error> {
        let parsed = url::Url::parse(&addr).map_err(|_| Error::InvalidUrl(addr.clone()))?;
        let protocol = parsed.scheme().to_owned();
        let is_ipv6 = Self::url_is_ipv6(&parsed);
        if self
            .peer_manager
            .has_live_peer_connection_for_protocol_and_family(dst_peer_id, &protocol, is_ipv6)
        {
            return Ok(());
        }
        let connector = create_connector_by_url(&addr, &self.global_ctx, IpVersion::Both).await?;
        if self
            .peer_manager
            .has_live_peer_connection_for_protocol_and_family(dst_peer_id, &protocol, is_ipv6)
        {
            return Ok(());
        }
        let tunnel = timeout(
            std::time::Duration::from_secs(10),
            self.peer_manager.connect_tunnel(connector),
        )
        .await??;
        let handshake_lock = self.direct_handshake_lock(dst_peer_id).await;
        let _handshake_guard = handshake_lock.lock().await;
        if self
            .peer_manager
            .has_live_peer_connection_for_protocol_and_family(dst_peer_id, &protocol, is_ipv6)
        {
            return Ok(());
        }
        let (peer_id, conn_id) = timeout(
            std::time::Duration::from_secs(20),
            self.peer_manager
                .add_client_tunnel_with_peer_id_hint(tunnel, true, Some(dst_peer_id)),
        )
        .await??;

        if peer_id != dst_peer_id && !is_testing() {
            tracing::info!(
                "connect to ip succ: {}, but peer id mismatch, expect: {}, actual: {}",
                addr,
                dst_peer_id,
                peer_id
            );
            self.peer_manager.close_peer_conn(peer_id, &conn_id).await?;
            return Err(Error::InvalidUrl(addr));
        }

        Ok(())
    }

    #[tracing::instrument(skip(self))]
    async fn try_connect_to_ip(
        self: Arc<DirectConnectorManagerData>,
        dst_peer_id: PeerId,
        addr: String,
    ) -> Result<(), Error> {
        tracing::debug!(?dst_peer_id, ?addr, "try_connect_to_ip start");

        let key = DstListenerUrlBlackListItem(dst_peer_id, addr.clone());
        if !self.dst_listener_blacklist.ready(&key) {
            return Err(Error::UrlInBlacklist);
        }

        let ret = self.do_try_connect_to_ip(dst_peer_id, addr).await;
        if ret.is_err() {
            self.dst_listener_blacklist.fail(key);
        } else {
            self.dst_listener_blacklist.succeed(&key);
        }
        ret
    }

    #[allow(clippy::too_many_arguments)]
    fn schedule_direct_connect_candidate(
        self: &Arc<DirectConnectorManagerData>,
        dst_peer_id: PeerId,
        protocol: &str,
        addr: String,
        tasks: &mut JoinSet<Result<(), Error>>,
        scheduled: &mut HashSet<String>,
        active_index: &mut usize,
        connected: &tokio::sync::watch::Sender<bool>,
    ) {
        if !scheduled.insert(addr.clone()) {
            return;
        }
        let key = DstListenerUrlBlackListItem(dst_peer_id, addr.clone());
        if !self.dst_listener_blacklist.ready(&key) {
            return;
        }
        let stagger = if *active_index == 0 {
            Duration::ZERO
        } else {
            DIRECT_SECONDARY_CANDIDATE_STAGGER
                .saturating_mul(*active_index as u32)
                .min(DIRECT_MAX_CANDIDATE_STAGGER)
        };
        *active_index += 1;
        let is_ipv6 = url::Url::parse(&addr)
            .ok()
            .is_some_and(|parsed| Self::url_is_ipv6(&parsed));
        let data = self.clone();
        let protocol = protocol.to_owned();
        let connected_tx = connected.clone();
        let mut connected_rx = connected.subscribe();
        tasks.spawn(async move {
            if !stagger.is_zero() {
                if *connected_rx.borrow()
                    || data
                        .peer_manager
                        .has_live_peer_connection_for_protocol_and_family(
                            dst_peer_id,
                            &protocol,
                            is_ipv6,
                        )
                {
                    return Ok(());
                }
                tokio::select! {
                    _ = tokio::time::sleep(stagger) => {}
                    _ = connected_rx.changed() => {}
                }
                if *connected_rx.borrow()
                    || data
                        .peer_manager
                        .has_live_peer_connection_for_protocol_and_family(
                            dst_peer_id,
                            &protocol,
                            is_ipv6,
                        )
                {
                    return Ok(());
                }
            }
            let ret = data.clone().try_connect_to_ip(dst_peer_id, addr).await;
            if ret.is_ok()
                && data
                    .peer_manager
                    .has_live_peer_connection_for_protocol_and_family(
                        dst_peer_id,
                        &protocol,
                        is_ipv6,
                    )
            {
                let _ = connected_tx.send_replace(true);
            }
            ret
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_direct_connect_task(
        self: &Arc<DirectConnectorManagerData>,
        dst_peer_id: PeerId,
        ip_list: &GetIpListResponse,
        listener: &url::Url,
        tasks: &mut JoinSet<Result<(), Error>>,
        scheduled: &mut HashSet<String>,
        active_index: &mut usize,
        connected: &tokio::sync::watch::Sender<bool>,
    ) {
        let policy = self.global_ctx.get_underlay_policy();
        if !direct_listener_allowed_before_resolution(&policy, listener) {
            tracing::warn!(
                ?listener,
                "strict underlay policy skipped hostname listener before DNS resolution"
            );
            return;
        }
        let Ok(mut addrs) = resolve_mapped_listener_addrs(listener).await else {
            tracing::error!(?listener, "failed to parse socket address from listener");
            return;
        };
        let listener_host = addrs.pop();
        tracing::info!(?listener_host, ?listener, "try direct connect to peer");

        let protocol = listener.scheme();
        let is_udp = matches_protocol!(listener, Protocol::UDP);
        // Snapshot running listeners once; used for cheap port pre-checks before the
        // expensive should_deny_proxy call (which binds a socket per IP) in the
        // unspecified-address expansion loops below.
        let local_listeners = self.global_ctx.get_running_listeners();
        let port_has_local_listener = |port: u16| -> bool {
            local_listeners
                .iter()
                .any(|l| l.port() == Some(port) && matches_protocol!(l, Protocol::UDP) == is_udp)
        };

        match listener_host {
            Some(SocketAddr::V4(s_addr)) => {
                if s_addr.ip().is_unspecified() {
                    // Only pay the should_deny_proxy cost (bind per IP) when a local
                    // listener actually uses this port+protocol; otherwise the check
                    // can never return true.
                    let check_self = port_has_local_listener(s_addr.port());
                    for ip in ip_list
                        .interface_ipv4s
                        .iter()
                        .chain(ip_list.public_ipv4.iter())
                    {
                        let sock_addr = SocketAddr::new(
                            IpAddr::V4(std::net::Ipv4Addr::from(ip.addr)),
                            s_addr.port(),
                        );
                        if check_self && self.global_ctx.should_deny_proxy(&sock_addr, is_udp) {
                            tracing::debug!(
                                ?ip,
                                ?listener,
                                "skip self-connection (0.0.0.0 expansion)"
                            );
                            continue;
                        }
                        let mut addr = (*listener).clone();
                        if addr.set_host(Some(ip.to_string().as_str())).is_ok() {
                            self.schedule_direct_connect_candidate(
                                dst_peer_id,
                                protocol,
                                addr.to_string(),
                                tasks,
                                scheduled,
                                active_index,
                                connected,
                            );
                        } else {
                            tracing::error!(
                                ?ip,
                                ?listener,
                                ?dst_peer_id,
                                "failed to set host for interface ipv4"
                            );
                        }
                    }
                } else if !s_addr.ip().is_loopback() || is_testing() {
                    if self
                        .global_ctx
                        .should_deny_proxy(&SocketAddr::from(s_addr), is_udp)
                    {
                        tracing::debug!(?listener, "skip self-connection (specific IPv4)");
                    } else {
                        self.schedule_direct_connect_candidate(
                            dst_peer_id,
                            protocol,
                            listener.to_string(),
                            tasks,
                            scheduled,
                            active_index,
                            connected,
                        );
                    }
                }
            }
            Some(SocketAddr::V6(s_addr)) => {
                if s_addr.ip().is_unspecified() {
                    // for ipv6, only try public ip
                    // Same port pre-check as IPv4: avoid binding per IP when no local
                    // listener uses this port+protocol.
                    let check_self = port_has_local_listener(s_addr.port());
                    for ip in ip_list
                        .interface_ipv6s
                        .iter()
                        .chain(ip_list.public_ipv6.iter())
                        .filter_map(|x| Ipv6Addr::from_str(&x.to_string()).ok())
                        .filter(|x| is_usable_public_ipv6_candidate(x, &self.global_ctx))
                    {
                        let sock_addr = SocketAddr::new(IpAddr::V6(ip), s_addr.port());
                        if check_self && self.global_ctx.should_deny_proxy(&sock_addr, is_udp) {
                            tracing::debug!(?ip, ?listener, "skip self-connection (:: expansion)");
                            continue;
                        }
                        let mut addr = (*listener).clone();
                        if addr.set_host(Some(format!("[{}]", ip).as_str())).is_ok() {
                            self.schedule_direct_connect_candidate(
                                dst_peer_id,
                                protocol,
                                addr.to_string(),
                                tasks,
                                scheduled,
                                active_index,
                                connected,
                            );
                        } else {
                            tracing::error!(
                                ?ip,
                                ?listener,
                                ?dst_peer_id,
                                "failed to set host for public ipv6"
                            );
                        }
                    }
                } else if self.global_ctx.is_ip_lowertier_managed_ipv6(s_addr.ip()) {
                    tracing::debug!(
                        ?listener,
                        "skip LowTier-managed IPv6 as direct-connect target"
                    );
                } else if !s_addr.ip().is_loopback() || is_testing() {
                    if self
                        .global_ctx
                        .should_deny_proxy(&SocketAddr::from(s_addr), is_udp)
                    {
                        tracing::debug!(?listener, "skip self-connection (specific IPv6)");
                    } else {
                        self.schedule_direct_connect_candidate(
                            dst_peer_id,
                            protocol,
                            listener.to_string(),
                            tasks,
                            scheduled,
                            active_index,
                            connected,
                        );
                    }
                }
            }
            p => {
                tracing::error!(?p, ?listener, "failed to parse ip version from listener");
            }
        }
    }

    #[tracing::instrument(skip(self))]
    async fn do_try_direct_connect_internal(
        self: &Arc<DirectConnectorManagerData>,
        dst_peer_id: PeerId,
        ip_list: GetIpListResponse,
    ) -> Result<(), Error> {
        let local_has_ipv6 = self.has_local_ipv6().await;
        let testing = is_testing();
        let available_listeners = ip_list
            .listeners
            .clone()
            .into_iter()
            .map(Into::<url::Url>::into)
            .filter_map(|l| if l.scheme() != "ring" { Some(l) } else { None })
            .filter(|l| mapped_listener_port(l).is_some() && l.host().is_some())
            .collect::<Vec<_>>();

        let remote_has_ipv6 = available_listeners.iter().any(Self::url_is_ipv6);
        if remote_has_ipv6 {
            self.peer_ipv6_absent.remove(&dst_peer_id);
        } else {
            self.peer_ipv6_absent.insert(
                dst_peer_id,
                (),
                Duration::from_secs(DIRECT_CONNECTOR_BLACKLIST_TIMEOUT_SEC),
            );
        }

        let mut available_listeners = available_listeners
            .into_iter()
            .filter(|l| {
                !Self::url_is_ipv6(l) || local_has_ipv6 || testing || Self::url_is_loopback_ipv6(l)
            })
            .collect::<Vec<_>>();

        tracing::debug!(?available_listeners, "got available listeners");

        if available_listeners.is_empty() {
            return Err(anyhow::anyhow!("peer {} have no valid listener", dst_peer_id).into());
        }

        let default_protocol = self.global_ctx.get_flags().default_protocol;
        // Prefer the configured protocol. Default is QUIC/h3, then H2/TCP, then WSS.
        // Group by (scheme, is_ipv6) so dual-stack peers establish both IPv4 and IPv6
        // direct connections independently instead of IPv4 short-circuiting IPv6.
        let flags = self.global_ctx.flags_arc();
        let mut unique_listeners = HashSet::new();
        available_listeners.retain(|listener| {
            crate::common::config::transport_protocol_enabled(&flags, listener.scheme())
                && unique_listeners.insert(listener.clone())
        });
        available_listeners.sort_by_key(|listener| {
            (
                direct_protocol_priority(listener.scheme(), &default_protocol),
                Self::url_is_ipv6(listener),
            )
        });

        let mut groups = JoinSet::new();
        while !available_listeners.is_empty() {
            let cur_scheme = available_listeners.last().unwrap().scheme().to_owned();
            let cur_is_ipv6 = Self::url_is_ipv6(available_listeners.last().unwrap());
            let mut listeners = Vec::new();
            while let Some(listener) = available_listeners.last() {
                if listener.scheme() != cur_scheme || Self::url_is_ipv6(listener) != cur_is_ipv6 {
                    break;
                }
                listeners.push(available_listeners.pop().unwrap());
            }
            let data = self.clone();
            let ip_list = ip_list.clone();
            groups.spawn(async move {
                if data
                    .peer_manager
                    .has_live_peer_connection_for_protocol_and_family(
                        dst_peer_id,
                        &cur_scheme,
                        cur_is_ipv6,
                    )
                {
                    return;
                }
                let mut tasks = JoinSet::new();
                let mut scheduled = HashSet::new();
                let mut active_index = 0usize;
                let (connected_tx, _connected_rx) = tokio::sync::watch::channel(false);
                for listener in &listeners {
                    data.spawn_direct_connect_task(
                        dst_peer_id,
                        &ip_list,
                        listener,
                        &mut tasks,
                        &mut scheduled,
                        &mut active_index,
                        &connected_tx,
                    )
                    .await;
                }
                let result = wait_for_probe_group(
                    &mut tasks,
                    || {
                        data.peer_manager
                            .has_live_peer_connection_for_protocol_and_family(
                                dst_peer_id,
                                &cur_scheme,
                                cur_is_ipv6,
                            )
                    },
                    DIRECT_PROBE_GRACE_PERIOD,
                )
                .await;
                tracing::debug!(
                    ?result,
                    dst_peer_id,
                    protocol = %cur_scheme,
                    is_ipv6 = cur_is_ipv6,
                    "direct transport check finished"
                );
            });
        }
        while let Some(result) = groups.join_next().await {
            result.map_err(|error| anyhow::anyhow!("direct transport task failed: {error}"))?;
        }

        Ok(())
    }

    #[tracing::instrument(skip(self))]
    async fn do_try_direct_connect(
        self: Arc<DirectConnectorManagerData>,
        dst_peer_id: PeerId,
    ) -> Result<(), Error> {
        let result = async {
            if self.peer_black_list.contains(&dst_peer_id) {
                return Err(anyhow::anyhow!("peer {} is blacklisted", dst_peer_id).into());
            }

            let peer_manager = self.peer_manager.clone();
            tracing::debug!("try direct connect to peer: {}", dst_peer_id);

            let rpc_stub = peer_manager
                .get_peer_rpc_mgr()
                .rpc_client()
                .scoped_client::<DirectConnectorRpcClientFactory<BaseController>>(
                peer_manager.my_peer_id(),
                dst_peer_id,
                self.global_ctx.get_network_name(),
            );

            let ip_list = rpc_stub
                .get_ip_list(BaseController::default(), GetIpListRequest {})
                .await;
            let mut ip_list = handle_rpc_result(ip_list, dst_peer_id, &self.peer_black_list)
                .with_context(|| format!("get ip list from peer {}", dst_peer_id))?;

            // Resolve by authenticated identity, never by a hostname or a recycled peer ID.
            let key = super::destination_key(&self.peer_manager, dst_peer_id);
            let mut urls = std::mem::take(&mut ip_list.listeners)
                .into_iter()
                .map(Into::<url::Url>::into)
                .filter_map(crate::common::destination::public_url)
                .collect::<Vec<_>>();
            if let Some(key) = key {
                use base64::Engine as _;
                let encoded = base64::prelude::BASE64_STANDARD.encode(&key);
                let mut cache = self.global_ctx.peer_listeners.lock().unwrap();
                if cache.len() >= 512 && !cache.contains_key(&key) {
                    cache.clear();
                }
                cache.insert(
                    key,
                    urls.iter()
                        .filter(|u| u.as_str().len() <= 2048)
                        .take(24)
                        .map(ToString::to_string)
                        .collect(),
                );
                drop(cache);
                let flags = self.global_ctx.flags_arc();
                for url in &mut urls {
                    flags.camouflage_config().override_url(url, &encoded);
                }
            }
            ip_list.listeners = urls.into_iter().map(Into::into).collect();
            if let Some(mesh_seeds) = &self.mesh_seeds {
                mesh_seeds.record_peer_ip_list(&ip_list);
            }

            let ret = self
                .do_try_direct_connect_internal(dst_peer_id, ip_list)
                .await;
            tracing::info!(?ret, ?dst_peer_id, "do_try_direct_connect return");

            ret
        }
        .await;
        // Back off while any enabled transport still lacks a direct connection on
        // IPv4 or (when both endpoints support IPv6) IPv6.
        let flags = self.global_ctx.flags_arc();
        let need_ipv6 =
            self.has_local_ipv6().await && !self.peer_ipv6_absent.contains(&dst_peer_id);
        let missing = crate::common::config::TRANSPORT_PROTOCOLS
            .iter()
            .any(|protocol| {
                crate::common::config::transport_protocol_enabled(&flags, protocol)
                    && (!self
                        .peer_manager
                        .has_live_peer_connection_for_protocol_and_family(
                            dst_peer_id,
                            protocol,
                            false,
                        )
                        || (need_ipv6
                            && !self
                                .peer_manager
                                .has_live_peer_connection_for_protocol_and_family(
                                    dst_peer_id,
                                    protocol,
                                    true,
                                )))
            });
        if missing {
            let wait = self.next_scan.fail(dst_peer_id);
            tracing::debug!(dst_peer_id, ?wait, "direct connect incomplete; retry later");
        } else {
            self.next_scan.succeed(&dst_peer_id);
        }
        result
    }
}

impl std::fmt::Debug for DirectConnectorManagerData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectConnectorManagerData")
            .field("peer_manager", &self.peer_manager)
            .finish()
    }
}

pub struct DirectConnectorManager {
    global_ctx: ArcGlobalCtx,
    data: Arc<DirectConnectorManagerData>,
    client: PeerTaskManager<DirectConnectorLauncher>,
}

#[derive(Clone)]
struct DirectConnectorLauncher(Arc<DirectConnectorManagerData>);

#[async_trait::async_trait]
impl PeerTaskLauncher for DirectConnectorLauncher {
    type Data = Arc<DirectConnectorManagerData>;
    type CollectPeerItem = PeerId;
    type TaskRet = ();

    fn task_name(&self) -> &'static str {
        "direct connect"
    }

    fn new_data(&self, _peer_mgr: Arc<PeerManager>) -> Self::Data {
        self.0.clone()
    }

    async fn collect_peers_need_task(&self, data: &Self::Data) -> Vec<Self::CollectPeerItem> {
        data.peer_black_list.cleanup();
        data.peer_ipv6_absent.cleanup();
        let my_peer_id = data.peer_manager.my_peer_id();
        let local_has_ipv6 = data.has_local_ipv6().await;
        let flags = data.global_ctx.flags_arc();
        let mut peers = Vec::new();
        for peer_id in data.peer_manager.list_peers().await {
            let need_ipv6 = local_has_ipv6 && !data.peer_ipv6_absent.contains(&peer_id);
            if peer_id != my_peer_id
                && crate::common::config::TRANSPORT_PROTOCOLS
                    .iter()
                    .any(|protocol| {
                        crate::common::config::transport_protocol_enabled(&flags, protocol)
                            && (!data
                                .peer_manager
                                .has_live_peer_connection_for_protocol_and_family(
                                    peer_id, protocol, false,
                                )
                                || (need_ipv6
                                    && !data
                                        .peer_manager
                                        .has_live_peer_connection_for_protocol_and_family(
                                            peer_id, protocol, true,
                                        )))
                    })
                && data.next_scan.ready(&peer_id)
                && !data.peer_black_list.contains(&peer_id)
                && !data
                    .peer_manager
                    .direct_mesh_peer_budget_reached(peer_id)
                    .await
            {
                peers.push(peer_id);
            }
        }
        peers
    }

    async fn launch_task(
        &self,
        data: &Self::Data,
        item: Self::CollectPeerItem,
    ) -> tokio::task::JoinHandle<Result<Self::TaskRet, anyhow::Error>> {
        let data = data.clone();
        tokio::spawn(async move { data.do_try_direct_connect(item).await.map_err(Into::into) })
    }

    async fn all_task_done(&self, data: &Self::Data) {
        data.peer_manager.prune_idle_direct_peers().await;
    }

    fn loop_interval_ms(&self) -> u64 {
        5000
    }
}

impl DirectConnectorManager {
    pub fn new(global_ctx: ArcGlobalCtx, peer_manager: Arc<PeerManager>) -> Self {
        Self::new_with_mesh_seeds(global_ctx, peer_manager, None)
    }

    pub(crate) fn new_with_mesh_seeds(
        global_ctx: ArcGlobalCtx,
        peer_manager: Arc<PeerManager>,
        mesh_seeds: Option<Arc<super::mesh_seeds::MeshSeedCache>>,
    ) -> Self {
        let data = Arc::new(DirectConnectorManagerData::new_with_mesh_seeds(
            global_ctx.clone(),
            peer_manager.clone(),
            mesh_seeds,
        ));
        let client = PeerTaskManager::new_with_external_signal(
            DirectConnectorLauncher(data.clone()),
            peer_manager.clone(),
            Some(peer_manager.p2p_demand_notify()),
        );
        Self {
            global_ctx,
            data,
            client,
        }
    }

    pub fn run(&mut self) {
        self.run_as_server();
        self.run_as_client();
    }

    pub fn run_as_server(&mut self) {
        self.data
            .peer_manager
            .get_peer_rpc_mgr()
            .rpc_server()
            .registry()
            .register(
                DirectConnectorRpcServer::new(DirectConnectorManagerRpcServer::new(
                    self.global_ctx.clone(),
                )),
                &self.data.global_ctx.get_network_name(),
            );
    }

    pub fn run_as_client(&mut self) {
        self.client.start();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        peers::tests::create_mock_peer_manager_secure,
        tunnel::{
            TunnelListener, quic::QuicTunnelListener, tcp::TcpTunnelListener,
            websocket::WsTunnelListener,
        },
    };

    #[tokio::test]
    async fn direct_discovery_keeps_three_protocols_and_fails_over() {
        let _restore = TestingGuard::enter();
        timeout(Duration::from_secs(30), async {
            let a = create_mock_peer_manager_secure("direct-backups".into(), "secret".into()).await;
            let b = create_mock_peer_manager_secure("direct-backups".into(), "secret".into()).await;
            let mut servers = JoinSet::new();
            let mut listeners = Vec::new();
            for protocol in crate::common::config::TRANSPORT_PROTOCOLS {
                let url = format!("{protocol}://127.0.0.1:0").parse().unwrap();
                let mut listener: Box<dyn TunnelListener> = match protocol {
                    "quic" => Box::new(QuicTunnelListener::new(url, b.get_global_ctx())),
                    "h2" => {
                        let mut listener = TcpTunnelListener::new(url);
                        listener.set_global_ctx(&b.get_global_ctx());
                        Box::new(listener)
                    }
                    "wss" => {
                        let mut listener = WsTunnelListener::new(url);
                        listener.set_global_ctx(&b.get_global_ctx());
                        Box::new(listener)
                    }
                    _ => unreachable!(),
                };
                listener.listen().await.unwrap();
                listeners.push(listener.local_url().into());
                let b = b.clone();
                servers.spawn(async move {
                    while let Ok(tunnel) = listener.accept().await {
                        b.add_tunnel_as_server(tunnel, true).await.unwrap();
                    }
                });
            }
            let data = Arc::new(DirectConnectorManagerData::new(
                a.get_global_ctx(),
                a.clone(),
            ));
            let ip_list = GetIpListResponse {
                listeners,
                ..Default::default()
            };
            data.do_try_direct_connect_internal(b.my_peer_id(), ip_list.clone())
                .await
                .unwrap();
            for protocol in crate::common::config::TRANSPORT_PROTOCOLS {
                assert!(
                    a.has_live_peer_connection_for_protocol(b.my_peer_id(), protocol),
                    "{protocol}"
                );
                assert!(
                    b.has_live_peer_connection_for_protocol(a.my_peer_id(), protocol),
                    "{protocol}"
                );
            }
            data.do_try_direct_connect_internal(b.my_peer_id(), ip_list)
                .await
                .unwrap();
            let peer = a.get_peer_map().get_peer_by_id(b.my_peer_id()).unwrap();
            assert_eq!(peer.list_peer_conns().await.len(), 3);
            let selected = peer
                .select_conn_for_flow(crate::peers::route_trait::NextHopPolicy::LeastHop, 1)
                .unwrap();
            let selected_id = selected.get_conn_id();
            a.close_peer_conn(b.my_peer_id(), &selected_id)
                .await
                .unwrap();
            while peer.get_live_conn(selected_id).is_some() {
                tokio::task::yield_now().await;
            }
            let backup = peer
                .select_conn_for_flow(crate::peers::route_trait::NextHopPolicy::LeastHop, 1)
                .unwrap();
            assert_ne!(backup.get_conn_id(), selected_id);
            assert_eq!(peer.list_peer_conns().await.len(), 2);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn direct_parallel_transfer_stripes_across_quic_h2_and_wss_in_order() {
        let _restore = TestingGuard::enter();
        timeout(Duration::from_secs(30), async {
            use crate::peers::PeerPacketFilter;
            use crate::tunnel::packet_def::{PacketType, ZCPacket};
            use tokio::sync::mpsc;

            let a = create_mock_peer_manager_secure("direct-mp".into(), "secret".into()).await;
            let b = create_mock_peer_manager_secure("direct-mp".into(), "secret".into()).await;
            let mut a_flags = a.get_global_ctx().get_flags();
            a_flags.direct_parallel = "on".to_string();
            a.get_global_ctx().set_flags(a_flags);

            struct FlowSeqCapture(mpsc::UnboundedSender<(u16, u32)>);
            #[async_trait::async_trait]
            impl PeerPacketFilter for FlowSeqCapture {
                async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> Option<ZCPacket> {
                    if packet
                        .peer_manager_header()
                        .is_some_and(|h| h.packet_type == PacketType::Data as u8)
                        && packet.payload().len() >= 32
                    {
                        let flow = u16::from_be_bytes(packet.payload()[20..22].try_into().unwrap());
                        let seq = u32::from_le_bytes(packet.payload()[28..32].try_into().unwrap());
                        let _ = self.0.send((flow, seq));
                    }
                    Some(packet)
                }
            }
            let (rx_tx, mut rx_rx) = mpsc::unbounded_channel();
            b.add_packet_process_pipeline(Box::new(FlowSeqCapture(rx_tx)))
                .await;

            let mut servers = JoinSet::new();
            let mut listeners = Vec::new();
            for protocol in crate::common::config::TRANSPORT_PROTOCOLS {
                let url = format!("{protocol}://127.0.0.1:0").parse().unwrap();
                let mut listener: Box<dyn TunnelListener> = match protocol {
                    "quic" => Box::new(QuicTunnelListener::new(url, b.get_global_ctx())),
                    "h2" => {
                        let mut listener = TcpTunnelListener::new(url);
                        listener.set_global_ctx(&b.get_global_ctx());
                        Box::new(listener)
                    }
                    "wss" => {
                        let mut listener = WsTunnelListener::new(url);
                        listener.set_global_ctx(&b.get_global_ctx());
                        Box::new(listener)
                    }
                    _ => unreachable!(),
                };
                listener.listen().await.unwrap();
                listeners.push(listener.local_url().into());
                let b = b.clone();
                servers.spawn(async move {
                    while let Ok(tunnel) = listener.accept().await {
                        b.add_tunnel_as_server(tunnel, true).await.unwrap();
                    }
                });
            }
            let data = Arc::new(DirectConnectorManagerData::new(
                a.get_global_ctx(),
                a.clone(),
            ));
            let ip_list = GetIpListResponse {
                listeners,
                ..Default::default()
            };
            data.do_try_direct_connect_internal(b.my_peer_id(), ip_list)
                .await
                .unwrap();

            let peer = a.get_peer_map().get_peer_by_id(b.my_peer_id()).unwrap();
            assert_eq!(peer.list_peer_conns().await.len(), 3);

            let before_tx: std::collections::HashMap<String, u64> = peer
                .list_peer_conns()
                .await
                .into_iter()
                .map(|info| {
                    let proto = info.tunnel.map(|t| t.tunnel_type).unwrap_or_default();
                    let tx = info.stats.map_or(0, |s| s.tx_packets);
                    (proto, tx)
                })
                .collect();

            // Send 6 concurrent flows x 32 packets (= 192 packets) and verify all 3
            // protocols carry traffic in parallel while every flow stays strictly in order.
            const FLOWS: u16 = 6;
            const PER_FLOW: u32 = 32;
            const TOTAL: usize = (FLOWS as usize) * (PER_FLOW as usize);
            let mut batch = crate::tunnel::batch::PacketBatch::with_capacity(24);
            for seq in 0..PER_FLOW {
                for flow in 0..FLOWS {
                    let mut payload = vec![0_u8; 64];
                    payload[0] = 0x45; // IPv4 header
                    payload[9] = 17; // UDP
                    payload[12..16].copy_from_slice(&[10, 0, 0, 1]);
                    payload[16..20].copy_from_slice(&[10, 0, 0, 2]);
                    payload[20..22].copy_from_slice(&(10_000 + flow).to_be_bytes());
                    payload[22..24].copy_from_slice(&5000_u16.to_be_bytes());
                    payload[28..32].copy_from_slice(&seq.to_le_bytes());
                    let mut pkt = ZCPacket::new_with_payload(&payload);
                    pkt.fill_peer_manager_hdr(
                        a.my_peer_id(),
                        b.my_peer_id(),
                        PacketType::Data as u8,
                    );
                    batch.try_push(pkt).unwrap();
                    if batch.len() == 24 {
                        peer.send_msg_batch(std::mem::replace(
                            &mut batch,
                            crate::tunnel::batch::PacketBatch::with_capacity(24),
                        ))
                        .await
                        .unwrap();
                    }
                }
            }

            let mut per_flow: std::collections::HashMap<u16, Vec<u32>> =
                std::collections::HashMap::new();
            for _ in 0..TOTAL {
                let (flow, seq) = rx_rx.recv().await.expect("all flow packets delivered");
                per_flow.entry(flow).or_default().push(seq);
            }
            for flow in 0..FLOWS {
                let seqs = per_flow.get(&(10_000 + flow)).expect("all flows received");
                assert_eq!(seqs, &(0..PER_FLOW).collect::<Vec<_>>(), "flow {flow}");
            }

            let after = peer.list_peer_conns().await;
            for info in after {
                let proto = info.tunnel.map(|t| t.tunnel_type).unwrap_or_default();
                let delta = info
                    .stats
                    .map_or(0, |s| s.tx_packets)
                    .saturating_sub(before_tx.get(&proto).copied().unwrap_or(0));
                assert!(
                    delta > 0,
                    "expected protocol {proto} to carry parallel direct traffic, got delta={delta}"
                );
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn direct_connect_establishes_ipv6_alongside_ipv4_even_when_tun_ipv6_disabled() {
        let _restore = TestingGuard::enter();
        timeout(Duration::from_secs(30), async {
            let a =
                create_mock_peer_manager_secure("direct-dualstack".into(), "secret".into()).await;
            let b =
                create_mock_peer_manager_secure("direct-dualstack".into(), "secret".into()).await;
            // Disable overlay tun.ipv6 on both nodes: underlay IPv6 must still connect.
            for pm in [&a, &b] {
                let mut flags = pm.get_global_ctx().get_flags();
                flags.enable_ipv6 = false;
                pm.get_global_ctx().set_flags(flags);
            }
            let mut servers = JoinSet::new();
            let mut v4_listeners = Vec::new();
            let mut dual_listeners = Vec::new();
            for protocol in ["quic", "h2"] {
                for host in ["127.0.0.1", "[::1]"] {
                    let url = format!("{protocol}://{host}:0").parse().unwrap();
                    let mut listener: Box<dyn TunnelListener> = match protocol {
                        "quic" => Box::new(QuicTunnelListener::new(url, b.get_global_ctx())),
                        "h2" => {
                            let mut listener = TcpTunnelListener::new(url);
                            listener.set_global_ctx(&b.get_global_ctx());
                            Box::new(listener)
                        }
                        _ => unreachable!(),
                    };
                    listener.listen().await.unwrap();
                    let local: crate::proto::common::Url = listener.local_url().into();
                    if host == "127.0.0.1" {
                        v4_listeners.push(local.clone());
                    }
                    dual_listeners.push(local);
                    let b = b.clone();
                    servers.spawn(async move {
                        while let Ok(tunnel) = listener.accept().await {
                            b.add_tunnel_as_server(tunnel, true).await.unwrap();
                        }
                    });
                }
            }
            let data = Arc::new(DirectConnectorManagerData::new(
                a.get_global_ctx(),
                a.clone(),
            ));
            // First establish IPv4 only.
            data.do_try_direct_connect_internal(
                b.my_peer_id(),
                GetIpListResponse {
                    listeners: v4_listeners,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            for protocol in ["quic", "h2"] {
                assert!(a.has_live_peer_connection_for_protocol_and_family(
                    b.my_peer_id(),
                    protocol,
                    false
                ));
                assert!(!a.has_live_peer_connection_for_protocol_and_family(
                    b.my_peer_id(),
                    protocol,
                    true
                ));
            }
            // Now advertise both IPv4 and IPv6 listeners: IPv6 must connect alongside IPv4.
            data.do_try_direct_connect_internal(
                b.my_peer_id(),
                GetIpListResponse {
                    listeners: dual_listeners,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            for protocol in ["quic", "h2"] {
                assert!(
                    a.has_live_peer_connection_for_protocol_and_family(
                        b.my_peer_id(),
                        protocol,
                        false
                    ),
                    "expected IPv4 {protocol}"
                );
                assert!(
                    a.has_live_peer_connection_for_protocol_and_family(
                        b.my_peer_id(),
                        protocol,
                        true
                    ),
                    "expected IPv6 {protocol} alongside IPv4 with tun.ipv6=false"
                );
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn failed_direct_listener_stays_cold() {
        let peer = create_mock_peer_manager_secure("direct-cold".into(), "secret".into()).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("h2://{}", listener.local_addr().unwrap());
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = accepts.clone();
        let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                seen.fetch_add(1, Ordering::Relaxed);
                drop(socket);
            }
        }));
        let data = Arc::new(DirectConnectorManagerData::new(peer.get_global_ctx(), peer));
        assert!(
            timeout(
                Duration::from_secs(15),
                data.clone().try_connect_to_ip(7, address.clone())
            )
            .await
            .unwrap()
            .is_err()
        );
        let count = accepts.load(Ordering::Relaxed);
        assert!(count > 0);
        assert!(matches!(
            data.try_connect_to_ip(7, address).await,
            Err(Error::UrlInBlacklist)
        ));
        assert_eq!(accepts.load(Ordering::Relaxed), count);
        drop(server);
    }
}
