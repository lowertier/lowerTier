use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Weak},
    time::{Duration, SystemTime},
};

use base64::{Engine as _, prelude::BASE64_STANDARD};
use cidr::{IpCidr, Ipv4Cidr, Ipv6Cidr};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

use crate::{
    common::{
        PeerId,
        config::{DelegatePoolConfig, cidr_contains_cidr, format_cidr},
        global_ctx::{ArcGlobalCtx, DelegatedTunAddr, GlobalCtxEvent},
    },
    proto::{
        peer_rpc::{
            DelegatedLeaseAdvertisement, DelegatedLeaseGrant, DelegatedLeaseHint,
            DelegatedPoolAdvertisement, ReleaseDelegatedLeasesRequest, SubnetDelegationRpc,
            SubnetDelegationRpcClientFactory, SyncDelegatedLeasesRequest,
            SyncDelegatedLeasesResponse,
        },
        rpc_types::{
            self,
            controller::{BaseController, Controller},
        },
    },
};

use super::peer_rpc::PeerRpcManager;

const LEASE_TTL: Duration = Duration::from_secs(120);
const LEASE_RENEW_LEAD: Duration = Duration::from_secs(40);
const RETRY_DELAY: Duration = Duration::from_secs(10);
const MAX_LINEAR_PROBES: u128 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPool {
    pub config: DelegatePoolConfig,
    pub name: String,
    pub cidr: Option<IpCidr>,
    pub unit_prefix_len: u8,
    pub exclude: Vec<IpCidr>,
    pub assignments: Vec<(String, IpCidr)>,
}

impl ResolvedPool {
    pub fn total_slots(&self) -> u128 {
        let Some(cidr) = self.cidr else {
            return 0;
        };
        let shift = u32::from(self.unit_prefix_len.saturating_sub(cidr.network_length()));
        let raw = if shift >= 128 {
            u128::MAX
        } else {
            1u128 << shift
        };
        match cidr {
            IpCidr::V4(v4) if self.unit_prefix_len == 32 && v4.network_length() < 31 => {
                raw.saturating_sub(2)
            }
            IpCidr::V6(v6) if self.unit_prefix_len == 128 && v6.network_length() < 127 => {
                raw.saturating_sub(1)
            }
            _ => raw,
        }
    }

    pub fn advertisement(&self) -> Option<DelegatedPoolAdvertisement> {
        let cidr = self.cidr?;
        Some(DelegatedPoolAdvertisement {
            pool_name: self.name.clone(),
            cidr: format_cidr(cidr),
            prefix_len: u32::from(self.unit_prefix_len),
            auto: self.config.auto,
            default_route: self.config.default_route,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderLease {
    pub pool_name: String,
    pub pool_cidr: IpCidr,
    pub peer_id: PeerId,
    pub inst_id: uuid::Uuid,
    pub peer_key: Vec<u8>,
    pub cidr: IpCidr,
    pub valid_until: SystemTime,
    pub is_static: bool,
    pub default_route: bool,
    pub reused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientLease {
    pub provider_peer_id: PeerId,
    pub provider_inst_id: uuid::Uuid,
    pub pool_name: String,
    pub pool_cidr: IpCidr,
    pub cidr: IpCidr,
    pub valid_until: SystemTime,
    pub is_static: bool,
    pub default_route: bool,
    pub reused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DelegationPeerRouteInfo {
    pub peer_id: PeerId,
    pub inst_id: Option<uuid::Uuid>,
    pub peer_key: Vec<u8>,
    pub ipv4_addr: Option<Ipv4Addr>,
    pub hostname: String,
    pub advertised_pools: Vec<DelegatedPoolAdvertisement>,
    pub delegated_leases: Vec<DelegatedLeaseAdvertisement>,
    pub reachable: bool,
}

#[derive(Debug, Clone)]
pub struct LocalPoolSnapshot {
    pub pool: ResolvedPool,
    pub state: String,
    pub status_detail: String,
    pub leases: Vec<ProviderLease>,
}

pub(crate) trait SubnetDelegationRouteControl: Send + Sync {
    fn my_peer_id(&self) -> PeerId;
    fn peer_route_snapshot(&self) -> Vec<DelegationPeerRouteInfo>;
    fn publish_self_delegation(
        &self,
        pools: Vec<DelegatedPoolAdvertisement>,
        leases: Vec<DelegatedLeaseAdvertisement>,
    ) -> bool;
}

pub(crate) trait SubnetDelegationSyncTrigger: Send + Sync {
    fn sync_now(&self, reason: &str);
}

pub(crate) struct SubnetDelegationService {
    global_ctx: ArcGlobalCtx,
    peer_rpc: Weak<PeerRpcManager>,
    route_control: Arc<dyn SubnetDelegationRouteControl>,
    sync_trigger: Arc<dyn SubnetDelegationSyncTrigger>,

    /// Provider-side active leases keyed by `(pool_name, requester_inst_id)`.
    provider_leases: std::sync::Mutex<BTreeMap<(String, uuid::Uuid), ProviderLease>>,
    /// Client-side active leases keyed by `(provider_inst_id, pool_name)`.
    client_leases: std::sync::Mutex<BTreeMap<(uuid::Uuid, String), ClientLease>>,
    /// Last published TUN addresses.
    tun_addrs_cache: std::sync::Mutex<Vec<DelegatedTunAddr>>,
    /// Last published peer delegated routes (installed on local TUN).
    route_cache: std::sync::Mutex<BTreeSet<IpCidr>>,
    /// Wakes client sync and provider GC immediately on config or route changes.
    wake_notify: Arc<Notify>,
}

pub(crate) fn cidrs_overlap(a: IpCidr, b: IpCidr) -> bool {
    match (a, b) {
        (IpCidr::V4(a), IpCidr::V4(b)) => {
            a.contains(&b.first_address()) || b.contains(&a.first_address())
        }
        (IpCidr::V6(a), IpCidr::V6(b)) => {
            a.contains(&b.first_address()) || b.contains(&a.first_address())
        }
        _ => false,
    }
}

fn is_disallowed_boundary(pool_cidr: IpCidr, candidate: IpCidr) -> bool {
    match (pool_cidr, candidate) {
        (IpCidr::V4(pool), IpCidr::V4(cand))
            if cand.network_length() == 32 && pool.network_length() < 31 =>
        {
            let ip = cand.first_address();
            ip == pool.first_address() || ip == pool.last_address()
        }
        (IpCidr::V6(pool), IpCidr::V6(cand))
            if cand.network_length() == 128 && pool.network_length() < 127 =>
        {
            cand.first_address() == pool.first_address()
        }
        _ => false,
    }
}

fn slot_cidr(pool_cidr: IpCidr, unit_prefix_len: u8, slot_index: u128) -> Option<IpCidr> {
    match pool_cidr {
        IpCidr::V4(pool) => {
            let host_bits = 32u32.checked_sub(u32::from(unit_prefix_len))?;
            let step = 1u128 << host_bits;
            let base = u128::from(u32::from(pool.first_address()));
            let addr_u128 = base.checked_add(slot_index.checked_mul(step)?)?;
            if addr_u128 > u128::from(u32::MAX) {
                return None;
            }
            let cidr = Ipv4Cidr::new(Ipv4Addr::from(addr_u128 as u32), unit_prefix_len).ok()?;
            if cidr_contains_cidr(pool_cidr, IpCidr::V4(cidr)) {
                Some(IpCidr::V4(cidr))
            } else {
                None
            }
        }
        IpCidr::V6(pool) => {
            let host_bits = 128u32.checked_sub(u32::from(unit_prefix_len))?;
            let base = u128::from(pool.first_address());
            let offset = if host_bits == 0 {
                slot_index
            } else {
                slot_index.checked_shl(host_bits)?
            };
            let addr_u128 = base.checked_add(offset)?;
            let cidr = Ipv6Cidr::new(Ipv6Addr::from(addr_u128), unit_prefix_len).ok()?;
            if cidr_contains_cidr(pool_cidr, IpCidr::V6(cidr)) {
                Some(IpCidr::V6(cidr))
            } else {
                None
            }
        }
    }
}

fn deterministic_start_slot(
    pool_name: &str,
    pool_cidr: IpCidr,
    inst_id: uuid::Uuid,
    raw_slots: u128,
) -> u128 {
    if raw_slots <= 1 {
        return 0;
    }
    let mut hasher = Sha256::new();
    hasher.update(pool_name.as_bytes());
    hasher.update(b"|");
    hasher.update(pool_cidr.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(inst_id.as_bytes());
    let digest = hasher.finalize();
    let hash_u128 = u128::from_be_bytes(digest[..16].try_into().unwrap());
    hash_u128 % raw_slots
}

pub(crate) fn allocate_from_pool(
    pool_name: &str,
    pool_cidr: IpCidr,
    unit_prefix_len: u8,
    inst_id: uuid::Uuid,
    excluded: &[IpCidr],
    reserved_cidrs: &[IpCidr],
    reserved_host_ips: &HashSet<IpAddr>,
    preferred: Option<IpCidr>,
) -> Option<(IpCidr, bool)> {
    let shift = u32::from(unit_prefix_len.checked_sub(pool_cidr.network_length())?);
    let raw_slots = if shift >= 128 {
        u128::MAX
    } else {
        1u128 << shift
    };
    let is_usable = |candidate: IpCidr| -> bool {
        if candidate.network_length() != unit_prefix_len
            || !cidr_contains_cidr(pool_cidr, candidate)
            || is_disallowed_boundary(pool_cidr, candidate)
        {
            return false;
        }
        if excluded.iter().any(|ex| cidrs_overlap(candidate, *ex)) {
            return false;
        }
        if reserved_cidrs
            .iter()
            .any(|res| cidrs_overlap(candidate, *res))
        {
            return false;
        }
        if reserved_host_ips.iter().any(|ip| candidate.contains(ip)) {
            return false;
        }
        true
    };

    if let Some(pref) = preferred
        && is_usable(pref)
    {
        return Some((pref, true));
    }

    let start = deterministic_start_slot(pool_name, pool_cidr, inst_id, raw_slots);
    let probes = raw_slots.min(MAX_LINEAR_PROBES);
    for step in 0..probes {
        let index = if raw_slots == u128::MAX {
            start.wrapping_add(step)
        } else {
            (start + step) % raw_slots
        };
        let Some(candidate) = slot_cidr(pool_cidr, unit_prefix_len, index) else {
            continue;
        };
        if is_usable(candidate) {
            return Some((candidate, false));
        }
    }
    None
}

fn peer_ref_matches(
    peer_ref: &str,
    inst_id: uuid::Uuid,
    peer_key: &[u8],
    ipv4_addr: Option<Ipv4Addr>,
) -> bool {
    let trimmed = peer_ref.trim();
    if trimmed.is_empty() {
        return false;
    }
    if !peer_key.is_empty() {
        let key_stripped = trimmed
            .strip_prefix("pubkey:")
            .or_else(|| trimmed.strip_prefix("x25519:"))
            .unwrap_or(trimmed);
        if key_stripped == BASE64_STANDARD.encode(peer_key) {
            return true;
        }
    }
    if let Ok(uuid) = trimmed.parse::<uuid::Uuid>()
        && uuid == inst_id
    {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>()
        && ipv4_addr == Some(ip)
    {
        return true;
    }
    false
}

impl SubnetDelegationService {
    pub(crate) fn new(
        global_ctx: ArcGlobalCtx,
        peer_rpc: Weak<PeerRpcManager>,
        route_control: Arc<dyn SubnetDelegationRouteControl>,
        sync_trigger: Arc<dyn SubnetDelegationSyncTrigger>,
    ) -> Self {
        Self {
            global_ctx,
            peer_rpc,
            route_control,
            sync_trigger,
            provider_leases: std::sync::Mutex::new(BTreeMap::new()),
            client_leases: std::sync::Mutex::new(BTreeMap::new()),
            tun_addrs_cache: std::sync::Mutex::new(Vec::new()),
            route_cache: std::sync::Mutex::new(BTreeSet::new()),
            wake_notify: Arc::new(Notify::new()),
        }
    }

    pub(crate) fn rpc_server(self: &Arc<Self>) -> SubnetDelegationRpcServerImpl {
        SubnetDelegationRpcServerImpl {
            service: Arc::downgrade(self),
        }
    }

    fn my_peer_id(&self) -> PeerId {
        self.route_control.my_peer_id()
    }

    fn my_peer_key(&self) -> Vec<u8> {
        self.global_ctx
            .config
            .get_secure_mode()
            .and_then(|cfg| cfg.public_key().ok())
            .map(|pk| pk.as_bytes().to_vec())
            .unwrap_or_default()
    }

    pub(crate) fn resolve_local_pools(&self) -> Vec<ResolvedPool> {
        let auto_v6 = self.global_ctx.get_resolved_auto_ipv6_prefix();
        self.global_ctx
            .config
            .get_delegate_pools()
            .into_iter()
            .map(|config| {
                let name = config.effective_name();
                let cidr = if config.is_auto_ipv6() {
                    auto_v6.map(IpCidr::V6)
                } else {
                    config.parsed_cidr()
                };
                let unit_prefix_len = cidr
                    .map(|c| config.unit_prefix_len_for(c))
                    .unwrap_or_else(|| config.prefix_len.unwrap_or(128));
                let exclude = config
                    .exclude
                    .iter()
                    .filter_map(|text| DelegatePoolConfig::parse_ip_or_cidr(text, None).ok())
                    .collect();
                let assignments = config
                    .assignments
                    .iter()
                    .filter_map(|entry| {
                        DelegatePoolConfig::parse_assignment(entry, unit_prefix_len).ok()
                    })
                    .collect();
                ResolvedPool {
                    config,
                    name,
                    cidr,
                    unit_prefix_len,
                    exclude,
                    assignments,
                }
            })
            .collect()
    }

    pub(crate) fn advertised_pools(&self) -> Vec<DelegatedPoolAdvertisement> {
        self.resolve_local_pools()
            .iter()
            .filter_map(ResolvedPool::advertisement)
            .collect()
    }

    pub(crate) fn self_lease_advertisements(&self) -> Vec<DelegatedLeaseAdvertisement> {
        let leases = self.client_leases.lock().unwrap();
        leases
            .values()
            .map(|lease| DelegatedLeaseAdvertisement {
                pool_name: lease.pool_name.clone(),
                pool_cidr: format_cidr(lease.pool_cidr),
                provider_peer_id: lease.provider_peer_id,
                cidr: format_cidr(lease.cidr),
                is_static: lease.is_static,
                default_route: lease.default_route,
            })
            .collect()
    }

    fn publish_self_state(&self) -> bool {
        let pools = self.advertised_pools();
        let leases = self.self_lease_advertisements();
        self.global_ctx
            .set_delegation_provider_feature_flag(!pools.is_empty());
        self.route_control.publish_self_delegation(pools, leases)
    }

    fn prune_provider_leases_locked(
        leases: &mut BTreeMap<(String, uuid::Uuid), ProviderLease>,
        pools: &[ResolvedPool],
    ) -> bool {
        let now = SystemTime::now();
        let before = leases.len();
        let active_pools: BTreeMap<&str, &ResolvedPool> = pools
            .iter()
            .filter(|pool| pool.cidr.is_some())
            .map(|pool| (pool.name.as_str(), pool))
            .collect();
        leases.retain(|(pool_name, _), lease| {
            let Some(pool) = active_pools.get(pool_name.as_str()) else {
                return false;
            };
            let Some(pool_cidr) = pool.cidr else {
                return false;
            };
            if lease.pool_cidr != pool_cidr {
                return false;
            }
            if lease.valid_until <= now {
                return false;
            }
            if lease.is_static {
                pool.assignments.iter().any(|(_, cidr)| *cidr == lease.cidr)
            } else {
                pool.config.auto
            }
        });
        leases.len() != before
    }

    fn collect_runtime_from_snapshot(
        &self,
        peers: &[DelegationPeerRouteInfo],
    ) -> (Vec<DelegatedTunAddr>, BTreeSet<IpCidr>) {
        let accept = self.global_ctx.config.get_accept_delegated();
        let my_addrs = if accept {
            let mut addrs: Vec<DelegatedTunAddr> = self
                .client_leases
                .lock()
                .unwrap()
                .values()
                .map(|lease| DelegatedTunAddr {
                    pool_name: lease.pool_name.clone(),
                    pool_cidr: lease.pool_cidr,
                    cidr: lease.cidr,
                    default_route: lease.default_route,
                })
                .collect();
            addrs.sort();
            addrs.dedup();
            addrs
        } else {
            Vec::new()
        };

        let mut routes = BTreeSet::new();
        for info in peers {
            if info.peer_id == self.my_peer_id() || !info.reachable {
                continue;
            }
            for lease in &info.delegated_leases {
                if let Ok(cidr) = lease.cidr.parse::<IpCidr>() {
                    routes.insert(cidr);
                }
            }
        }
        // Also install return routes to each provider's parent pool CIDR for active client leases.
        for addr in &my_addrs {
            if addr.pool_cidr != addr.cidr {
                routes.insert(addr.pool_cidr);
            }
        }

        (my_addrs, routes)
    }

    fn reconcile_runtime_from_snapshot(&self, peers: &[DelegationPeerRouteInfo]) {
        let (my_addrs, routes) = self.collect_runtime_from_snapshot(peers);

        let mut cached_addrs = self.tun_addrs_cache.lock().unwrap();
        if *cached_addrs != my_addrs {
            let old_set: BTreeSet<_> = cached_addrs.iter().cloned().collect();
            let new_set: BTreeSet<_> = my_addrs.iter().cloned().collect();
            let added: Vec<_> = new_set.difference(&old_set).cloned().collect();
            let removed: Vec<_> = old_set.difference(&new_set).cloned().collect();
            *cached_addrs = my_addrs.clone();
            self.global_ctx.set_delegated_addrs(my_addrs);
            self.global_ctx
                .issue_event(GlobalCtxEvent::DelegatedAddrsChanged(added, removed));
        }
        drop(cached_addrs);

        let mut cached_routes = self.route_cache.lock().unwrap();
        if *cached_routes != routes {
            let added: Vec<_> = routes.difference(&cached_routes).copied().collect();
            let removed: Vec<_> = cached_routes.difference(&routes).copied().collect();
            *cached_routes = routes.clone();
            self.global_ctx.set_delegated_routes(routes);
            self.global_ctx
                .issue_event(GlobalCtxEvent::DelegatedRoutesUpdated(added, removed));
        }
    }

    pub(crate) fn handle_route_change(&self) -> bool {
        let peers = self.route_control.peer_route_snapshot();
        let reachable_providers: HashSet<uuid::Uuid> = peers
            .iter()
            .filter(|info| {
                info.peer_id != self.my_peer_id()
                    && info.reachable
                    && !info.advertised_pools.is_empty()
            })
            .filter_map(|info| info.inst_id)
            .collect();

        let mut client_changed = false;
        {
            let mut leases = self.client_leases.lock().unwrap();
            let before = leases.len();
            leases.retain(|(provider_inst_id, _), _| reachable_providers.contains(provider_inst_id));
            if leases.len() != before {
                client_changed = true;
            }
        }

        let peer_info_changed = self.publish_self_state();
        if client_changed || peer_info_changed {
            let refreshed = self.route_control.peer_route_snapshot();
            self.reconcile_runtime_from_snapshot(&refreshed);
        } else {
            self.reconcile_runtime_from_snapshot(&peers);
        }
        if !reachable_providers.is_empty() && self.global_ctx.config.get_accept_delegated() {
            self.wake_notify.notify_waiters();
        }
        peer_info_changed
    }

    pub(crate) fn handle_config_or_provider_change(&self) -> bool {
        let pools = self.resolve_local_pools();
        {
            let mut guard = self.provider_leases.lock().unwrap();
            Self::prune_provider_leases_locked(&mut guard, &pools);
        }
        if !self.global_ctx.config.get_accept_delegated() {
            self.client_leases.lock().unwrap().clear();
        }
        let changed = self.publish_self_state();
        let peers = self.route_control.peer_route_snapshot();
        self.reconcile_runtime_from_snapshot(&peers);
        self.wake_notify.notify_waiters();
        changed
    }

    async fn collect_host_reserved_ips(&self) -> HashSet<IpAddr> {
        let mut reserved = HashSet::new();
        let ip_list = self.global_ctx.get_ip_collector().collect_ip_addrs().await;
        reserved.extend(
            ip_list
                .interface_ipv4s
                .into_iter()
                .map(|ip| IpAddr::V4(Ipv4Addr::from(ip))),
        );
        if let Some(pub_v4) = ip_list.public_ipv4 {
            reserved.insert(IpAddr::V4(Ipv4Addr::from(pub_v4)));
        }
        reserved.extend(
            ip_list
                .interface_ipv6s
                .into_iter()
                .map(|ip| IpAddr::V6(Ipv6Addr::from(ip))),
        );
        if let Some(pub_v6) = ip_list.public_ipv6 {
            reserved.insert(IpAddr::V6(Ipv6Addr::from(pub_v6)));
        }
        if let Some(v4) = self.global_ctx.get_ipv4() {
            reserved.insert(IpAddr::V4(v4.address()));
        }
        if let Some(v6) = self.global_ctx.get_ipv6() {
            reserved.insert(IpAddr::V6(v6.address()));
        }
        reserved
    }

    async fn sync_leases_for_peer(
        &self,
        requester_peer_id: PeerId,
        requester_inst_id: uuid::Uuid,
        requester_peer_key: Vec<u8>,
        held_leases: Vec<DelegatedLeaseHint>,
    ) -> Result<Vec<ProviderLease>, String> {
        let pools = self.resolve_local_pools();
        if pools.iter().all(|pool| pool.cidr.is_none()) {
            return Ok(Vec::new());
        }

        // Look up peer's authenticated route info for overlay IP matching if needed.
        let peer_snapshot = self.route_control.peer_route_snapshot();
        let route_info = peer_snapshot
            .iter()
            .find(|info| info.peer_id == requester_peer_id);
        let effective_key = route_info
            .filter(|info| !info.peer_key.is_empty())
            .map(|info| info.peer_key.clone())
            .unwrap_or(requester_peer_key);
        let peer_ipv4 = route_info.and_then(|info| info.ipv4_addr);

        let host_reserved = self.collect_host_reserved_ips().await;
        let held_by_pool: BTreeMap<&str, IpCidr> = held_leases
            .iter()
            .filter_map(|hint| Some((hint.pool_name.as_str(), hint.cidr.parse::<IpCidr>().ok()?)))
            .collect();

        let mut leases_guard = self.provider_leases.lock().unwrap();
        Self::prune_provider_leases_locked(&mut leases_guard, &pools);
        let now = SystemTime::now();
        let valid_until = now + LEASE_TTL;
        let mut grants = Vec::new();

        for pool in &pools {
            let Some(pool_cidr) = pool.cidr else {
                continue;
            };
            let key = (pool.name.clone(), requester_inst_id);

            // 1. Check static assignments first (always honored regardless of pool.config.auto).
            let static_match = pool.assignments.iter().find_map(|(peer_ref, cidr)| {
                peer_ref_matches(peer_ref, requester_inst_id, &effective_key, peer_ipv4)
                    .then_some(*cidr)
            });
            if let Some(assigned_cidr) = static_match {
                let reused = leases_guard
                    .get(&key)
                    .is_some_and(|existing| existing.cidr == assigned_cidr);
                // Evict any conflicting dynamic lease on this exact overlapping prefix.
                leases_guard.retain(|(p_name, other_inst), other| {
                    !(p_name == &pool.name
                        && *other_inst != requester_inst_id
                        && cidrs_overlap(other.cidr, assigned_cidr))
                });
                let lease = ProviderLease {
                    pool_name: pool.name.clone(),
                    pool_cidr,
                    peer_id: requester_peer_id,
                    inst_id: requester_inst_id,
                    peer_key: effective_key.clone(),
                    cidr: assigned_cidr,
                    valid_until,
                    is_static: true,
                    default_route: pool.config.default_route,
                    reused,
                };
                leases_guard.insert(key, lease.clone());
                grants.push(lease);
                continue;
            }

            // 2. Dynamic allocation if pool.auto is enabled.
            if !pool.config.auto {
                leases_guard.remove(&key);
                continue;
            }

            let mut reserved_cidrs: Vec<IpCidr> = pool
                .assignments
                .iter()
                .map(|(_, cidr)| *cidr)
                .collect();
            for ((p_name, other_inst), other_lease) in leases_guard.iter() {
                if p_name == &pool.name && *other_inst != requester_inst_id {
                    reserved_cidrs.push(other_lease.cidr);
                }
            }

            let preferred = leases_guard
                .get(&key)
                .map(|lease| lease.cidr)
                .or_else(|| held_by_pool.get(pool.name.as_str()).copied());

            if let Some((allocated_cidr, reused)) = allocate_from_pool(
                &pool.name,
                pool_cidr,
                pool.unit_prefix_len,
                requester_inst_id,
                &pool.exclude,
                &reserved_cidrs,
                &host_reserved,
                preferred,
            ) {
                let lease = ProviderLease {
                    pool_name: pool.name.clone(),
                    pool_cidr,
                    peer_id: requester_peer_id,
                    inst_id: requester_inst_id,
                    peer_key: effective_key.clone(),
                    cidr: allocated_cidr,
                    valid_until,
                    is_static: false,
                    default_route: pool.config.default_route,
                    reused,
                };
                leases_guard.insert(key, lease.clone());
                grants.push(lease);
            }
        }

        Ok(grants)
    }

    fn release_leases_for_peer(&self, requester_peer_id: PeerId, requester_inst_id: uuid::Uuid) {
        let mut guard = self.provider_leases.lock().unwrap();
        guard.retain(|(_, inst_id), lease| {
            !(*inst_id == requester_inst_id && lease.peer_id == requester_peer_id)
        });
    }

    pub(crate) async fn sync_client_state(&self) -> (bool, Option<Duration>) {
        if !self.global_ctx.config.get_accept_delegated() {
            let had_leases = !self.client_leases.lock().unwrap().is_empty();
            if had_leases {
                self.client_leases.lock().unwrap().clear();
                let changed = self.publish_self_state();
                let peers = self.route_control.peer_route_snapshot();
                self.reconcile_runtime_from_snapshot(&peers);
                return (changed, None);
            }
            return (false, None);
        }

        let peers = self.route_control.peer_route_snapshot();
        let providers: Vec<&DelegationPeerRouteInfo> = peers
            .iter()
            .filter(|info| {
                info.peer_id != self.my_peer_id()
                    && info.reachable
                    && !info.advertised_pools.is_empty()
                    && info.inst_id.is_some()
            })
            .collect();

        if providers.is_empty() {
            let had_leases = !self.client_leases.lock().unwrap().is_empty();
            if had_leases {
                self.client_leases.lock().unwrap().clear();
                let changed = self.publish_self_state();
                self.reconcile_runtime_from_snapshot(&peers);
                return (changed, None);
            }
            return (false, None);
        }

        let Some(peer_rpc) = self.peer_rpc.upgrade() else {
            return (false, Some(RETRY_DELAY));
        };

        let my_inst_id = self.global_ctx.get_id();
        let my_key = self.my_peer_key();
        let now = SystemTime::now();
        let mut state_changed = false;
        let mut next_wakeup: Option<Duration> = None;

        for provider in &providers {
            let provider_inst_id = provider.inst_id.unwrap();
            let current_for_provider: Vec<ClientLease> = self
                .client_leases
                .lock()
                .unwrap()
                .iter()
                .filter(|((inst_id, _), _)| *inst_id == provider_inst_id)
                .map(|(_, lease)| lease.clone())
                .collect();

            let advertised_pool_names: HashSet<&str> = provider
                .advertised_pools
                .iter()
                .map(|p| p.pool_name.as_str())
                .collect();
            let current_pool_names: HashSet<&str> = current_for_provider
                .iter()
                .map(|l| l.pool_name.as_str())
                .collect();

            let needs_sync = current_for_provider.is_empty()
                || advertised_pool_names != current_pool_names
                || current_for_provider.iter().any(|lease| {
                    lease.provider_peer_id != provider.peer_id
                        || lease.valid_until <= now + LEASE_RENEW_LEAD
                });

            if !needs_sync {
                for lease in &current_for_provider {
                    let renew_at = lease
                        .valid_until
                        .checked_sub(LEASE_RENEW_LEAD)
                        .unwrap_or(now);
                    let wait = renew_at
                        .duration_since(now)
                        .unwrap_or(Duration::from_secs(1));
                    next_wakeup = Some(match next_wakeup {
                        Some(existing) => existing.min(wait),
                        None => wait,
                    });
                }
                continue;
            }

            let held_leases = current_for_provider
                .iter()
                .map(|lease| DelegatedLeaseHint {
                    pool_name: lease.pool_name.clone(),
                    cidr: format_cidr(lease.cidr),
                })
                .collect();

            let mut ctrl = BaseController::default();
            ctrl.set_timeout_ms(3000);
            let rpc_stub = peer_rpc
                .rpc_client()
                .scoped_client::<SubnetDelegationRpcClientFactory<BaseController>>(
                    self.my_peer_id(),
                    provider.peer_id,
                    self.global_ctx.get_network_name(),
                );

            let reply = rpc_stub
                .sync_leases(
                    ctrl,
                    SyncDelegatedLeasesRequest {
                        peer_id: self.my_peer_id(),
                        inst_id: Some(my_inst_id.into()),
                        peer_key: my_key.clone(),
                        held_leases,
                    },
                )
                .await;

            match reply {
                Ok(resp) if resp.error_msg.is_none() => {
                    let mut next_map = BTreeMap::new();
                    for grant in resp.leases {
                        let Ok(cidr) = grant.cidr.parse::<IpCidr>() else {
                            continue;
                        };
                        let Ok(pool_cidr) = grant.pool_cidr.parse::<IpCidr>() else {
                            continue;
                        };
                        let valid_until = grant
                            .valid_until
                            .and_then(|ts| SystemTime::try_from(ts).ok())
                            .unwrap_or_else(|| SystemTime::now() + LEASE_TTL);
                        let wait = valid_until
                            .checked_sub(LEASE_RENEW_LEAD)
                            .and_then(|t| t.duration_since(SystemTime::now()).ok())
                            .unwrap_or(Duration::from_secs(5));
                        next_wakeup = Some(match next_wakeup {
                            Some(existing) => existing.min(wait),
                            None => wait,
                        });
                        next_map.insert(
                            (provider_inst_id, grant.pool_name.clone()),
                            ClientLease {
                                provider_peer_id: provider.peer_id,
                                provider_inst_id,
                                pool_name: grant.pool_name,
                                pool_cidr,
                                cidr,
                                valid_until,
                                is_static: grant.is_static,
                                default_route: grant.default_route,
                                reused: grant.reused,
                            },
                        );
                    }
                    let mut guard = self.client_leases.lock().unwrap();
                    let old_entries: BTreeMap<_, _> = guard
                        .iter()
                        .filter(|((inst_id, _), _)| *inst_id == provider_inst_id)
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    guard.retain(|(inst_id, _), _| *inst_id != provider_inst_id);
                    for (k, v) in &next_map {
                        guard.insert(k.clone(), v.clone());
                    }
                    if old_entries != next_map {
                        state_changed = true;
                    }
                }
                Ok(_) | Err(_) => {
                    let mut guard = self.client_leases.lock().unwrap();
                    let before = guard.len();
                    guard.retain(|(inst_id, _), lease| {
                        !(*inst_id == provider_inst_id && lease.valid_until <= now)
                    });
                    if guard.len() != before {
                        state_changed = true;
                    }
                    next_wakeup = Some(match next_wakeup {
                        Some(existing) => existing.min(RETRY_DELAY),
                        None => RETRY_DELAY,
                    });
                }
            }
        }

        let peer_info_changed = if state_changed {
            self.publish_self_state()
        } else {
            false
        };
        if state_changed || peer_info_changed {
            let refreshed = self.route_control.peer_route_snapshot();
            self.reconcile_runtime_from_snapshot(&refreshed);
        }
        (peer_info_changed, next_wakeup)
    }

    pub(crate) async fn provider_gc_routine(self: Arc<Self>) {
        let mut config_rx = self.global_ctx.config.config_watch();
        loop {
            let pools = self.resolve_local_pools();
            let next_expiry = {
                let mut guard = self.provider_leases.lock().unwrap();
                Self::prune_provider_leases_locked(&mut guard, &pools);
                guard.values().map(|lease| lease.valid_until).min()
            };

            if pools.is_empty() || next_expiry.is_none() {
                tokio::select! {
                    _ = self.wake_notify.notified() => {}
                    changed = config_rx.changed() => {
                        if changed.is_err() { break; }
                    }
                }
                continue;
            }

            let sleep_for = next_expiry
                .unwrap()
                .duration_since(SystemTime::now())
                .unwrap_or(Duration::from_secs(1))
                .clamp(Duration::from_secs(1), Duration::from_secs(30));

            tokio::select! {
                _ = tokio::time::sleep(sleep_for) => {}
                _ = self.wake_notify.notified() => {}
                changed = config_rx.changed() => {
                    if changed.is_err() { break; }
                }
            }
        }
    }

    pub(crate) async fn client_routine(self: Arc<Self>) {
        let mut config_rx = self.global_ctx.config.config_watch();
        loop {
            let (changed, next_wait) = self.sync_client_state().await;
            if changed {
                self.sync_trigger
                    .sync_now("sync_subnet_delegation_client_state");
            }
            match next_wait {
                Some(wait) => {
                    let sleep_for = wait.clamp(Duration::from_secs(1), Duration::from_secs(60));
                    tokio::select! {
                        _ = tokio::time::sleep(sleep_for) => {}
                        _ = self.wake_notify.notified() => {}
                        changed = config_rx.changed() => {
                            if changed.is_err() { break; }
                        }
                    }
                }
                None => {
                    tokio::select! {
                        _ = self.wake_notify.notified() => {}
                        changed = config_rx.changed() => {
                            if changed.is_err() { break; }
                        }
                    }
                }
            }
        }
    }

    pub(crate) fn list_routes(&self) -> BTreeSet<IpCidr> {
        self.route_cache.lock().unwrap().clone()
    }

    pub(crate) fn my_delegated_addrs(&self) -> Vec<DelegatedTunAddr> {
        self.tun_addrs_cache.lock().unwrap().clone()
    }

    pub(crate) fn delegated_ipv4_gateway_peer_id(&self) -> Option<PeerId> {
        self.client_leases
            .lock()
            .unwrap()
            .values()
            .find(|lease| lease.default_route && lease.cidr.is_ipv4())
            .map(|lease| lease.provider_peer_id)
    }

    pub(crate) fn delegated_ipv6_gateway_peer_id(&self) -> Option<PeerId> {
        self.client_leases
            .lock()
            .unwrap()
            .values()
            .find(|lease| lease.default_route && lease.cidr.is_ipv6())
            .map(|lease| lease.provider_peer_id)
    }

    pub(crate) fn delegated_pool_return_routes(&self) -> Vec<(IpCidr, PeerId)> {
        self.client_leases
            .lock()
            .unwrap()
            .values()
            .filter(|lease| lease.pool_cidr != lease.cidr)
            .map(|lease| (lease.pool_cidr, lease.provider_peer_id))
            .collect()
    }

    pub(crate) fn local_pools_snapshot(&self) -> Vec<LocalPoolSnapshot> {
        let pools = self.resolve_local_pools();
        let mut leases_guard = self.provider_leases.lock().unwrap();
        Self::prune_provider_leases_locked(&mut leases_guard, &pools);
        pools
            .into_iter()
            .map(|pool| {
                let (state, status_detail) = self
                    .global_ctx
                    .get_delegation_pool_status(&pool.name)
                    .unwrap_or_else(|| {
                        if pool.cidr.is_some() {
                            ("active".into(), String::new())
                        } else if pool.config.is_auto_ipv6() {
                            (
                                "pending".into(),
                                "Waiting for auto-detected Linux IPv6 prefix".into(),
                            )
                        } else {
                            ("error".into(), "Invalid pool CIDR".into())
                        }
                    });
                let mut leases: Vec<ProviderLease> = leases_guard
                    .values()
                    .filter(|lease| lease.pool_name == pool.name)
                    .cloned()
                    .collect();
                leases.sort_by_key(|lease| (lease.peer_id, lease.inst_id, lease.cidr));
                LocalPoolSnapshot {
                    pool,
                    state,
                    status_detail,
                    leases,
                }
            })
            .collect()
    }

    pub(crate) fn client_leases_snapshot(&self) -> Vec<ClientLease> {
        self.client_leases
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect()
    }
}

#[derive(Clone)]
pub(crate) struct SubnetDelegationRpcServerImpl {
    service: Weak<SubnetDelegationService>,
}

impl SubnetDelegationRpcServerImpl {
    fn require_authenticated_peer(
        ctrl: &BaseController,
        claimed_peer_id: PeerId,
    ) -> rpc_types::error::Result<()> {
        let authenticated_peer_id = ctrl.authenticated_peer_id().ok_or_else(|| {
            rpc_types::error::Error::MalformatRpcPacket(
                "subnet delegation request requires an authenticated peer".to_string(),
            )
        })?;
        if authenticated_peer_id != claimed_peer_id {
            return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                "subnet delegation peer mismatch: authenticated {authenticated_peer_id}, claimed {claimed_peer_id}"
            )));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl SubnetDelegationRpc for SubnetDelegationRpcServerImpl {
    type Controller = BaseController;

    async fn sync_leases(
        &self,
        ctrl: BaseController,
        request: SyncDelegatedLeasesRequest,
    ) -> rpc_types::error::Result<SyncDelegatedLeasesResponse> {
        Self::require_authenticated_peer(&ctrl, request.peer_id)?;
        let Some(service) = self.service.upgrade() else {
            return Err(anyhow::anyhow!("subnet delegation service stopped").into());
        };
        let inst_id: uuid::Uuid = request
            .inst_id
            .ok_or_else(|| anyhow::anyhow!("inst_id is required"))?
            .into();

        match service
            .sync_leases_for_peer(
                request.peer_id,
                inst_id,
                request.peer_key,
                request.held_leases,
            )
            .await
        {
            Ok(leases) => Ok(SyncDelegatedLeasesResponse {
                provider_peer_id: service.my_peer_id(),
                provider_inst_id: Some(service.global_ctx.get_id().into()),
                leases: leases
                    .into_iter()
                    .map(|lease| DelegatedLeaseGrant {
                        pool_name: lease.pool_name,
                        pool_cidr: format_cidr(lease.pool_cidr),
                        cidr: format_cidr(lease.cidr),
                        valid_until: Some(lease.valid_until.into()),
                        is_static: lease.is_static,
                        default_route: lease.default_route,
                        reused: lease.reused,
                    })
                    .collect(),
                error_msg: None,
            }),
            Err(error_msg) => Ok(SyncDelegatedLeasesResponse {
                provider_peer_id: service.my_peer_id(),
                provider_inst_id: Some(service.global_ctx.get_id().into()),
                leases: Vec::new(),
                error_msg: Some(error_msg),
            }),
        }
    }

    async fn release_leases(
        &self,
        ctrl: BaseController,
        request: ReleaseDelegatedLeasesRequest,
    ) -> rpc_types::error::Result<crate::proto::common::Void> {
        Self::require_authenticated_peer(&ctrl, request.peer_id)?;
        let Some(service) = self.service.upgrade() else {
            return Err(anyhow::anyhow!("subnet delegation service stopped").into());
        };
        let inst_id: uuid::Uuid = request
            .inst_id
            .ok_or_else(|| anyhow::anyhow!("inst_id is required"))?
            .into();
        service.release_leases_for_peer(request.peer_id, inst_id);
        Ok(Default::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocate_ipv4_ipv6_and_subprefixes_with_exclusions_and_pins() {
        // IPv4 /29 pool (8 addresses, .0 network and .7 broadcast excluded -> 6 usable /32s)
        let v4_pool: IpCidr = "192.168.50.0/29".parse().unwrap();
        let excluded: Vec<IpCidr> = vec!["192.168.50.1/32".parse().unwrap()];
        let mut reserved: Vec<IpCidr> = vec!["192.168.50.2/32".parse().unwrap()];
        let host_ips = HashSet::from([IpAddr::V4(Ipv4Addr::new(192, 168, 50, 3))]);

        let mut allocated = BTreeSet::new();
        for seed in 1u128..=3 {
            let inst = uuid::Uuid::from_u128(seed);
            let (cidr, reused) = allocate_from_pool(
                "lan-v4",
                v4_pool,
                32,
                inst,
                &excluded,
                &reserved,
                &host_ips,
                None,
            )
            .expect("should allocate one of .4, .5, .6");
            assert!(!reused);
            assert!(allocated.insert(cidr));
            reserved.push(cidr);
        }
        assert_eq!(
            allocated,
            BTreeSet::from([
                "192.168.50.4/32".parse().unwrap(),
                "192.168.50.5/32".parse().unwrap(),
                "192.168.50.6/32".parse().unwrap(),
            ])
        );
        // Pool is now exhausted.
        assert!(
            allocate_from_pool(
                "lan-v4",
                v4_pool,
                32,
                uuid::Uuid::from_u128(99),
                &excluded,
                &reserved,
                &host_ips,
                None,
            )
            .is_none()
        );

        // IPv6 /56 sub-prefix delegation into /64 chunks
        let v6_pool: IpCidr = "2001:db8:ab00::/56".parse().unwrap();
        let inst = uuid::Uuid::from_u128(42);
        let (sub1, reused) = allocate_from_pool(
            "site-v6",
            v6_pool,
            64,
            inst,
            &[],
            &[],
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert!(!reused);
        assert_eq!(sub1.network_length(), 64);
        assert!(cidr_contains_cidr(v6_pool, sub1));

        // Reuse preferred prefix deterministically
        let (sub1_again, reused_again) = allocate_from_pool(
            "site-v6",
            v6_pool,
            64,
            inst,
            &[],
            &[],
            &HashSet::new(),
            Some(sub1),
        )
        .unwrap();
        assert!(reused_again);
        assert_eq!(sub1_again, sub1);
    }
}
