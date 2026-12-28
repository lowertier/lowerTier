#[cfg(any(feature = "tun", test))]
use std::time::Duration;
use std::{
    collections::{BTreeSet, HashMap, hash_map::DefaultHasher},
    hash::Hasher,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use arc_swap::ArcSwap;
use dashmap::DashMap;

use super::{
    PeerId,
    config::{
        ConfigLoader, Flags, InterfaceAdapter, process_secure_mode_cfg,
        validate_flags_with_network_secret,
    },
    netns::NetNS,
    network::IPCollector,
    stun::{StunInfoCollector, StunInfoCollectorTrait},
    underlay_policy::UnderlayPolicy,
};
use crate::{
    common::{
        dataplane_telemetry::DataplaneTelemetry, shrink_dashmap, stats_manager::StatsManager,
    },
    peers::{acl_filter::AclFilter, credential_manager::CredentialManager},
    proto::{
        acl::GroupIdentity,
        api::instance::PeerConnInfo,
        common::{PeerFeatureFlag, PortForwardConfigPb, SecureModeConfig},
        peer_rpc::PeerGroupInfo,
    },
    rpc_service::protected_port,
    tunnel::matches_protocol,
};
use crossbeam::atomic::AtomicCell;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use socket2::Protocol;

pub type NetworkIdentity = crate::common::config::NetworkIdentity;

const MIN_PROCESS_MEMORY_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROCESS_MEMORY_BYTES: usize = 1024 * 1024 * 1024;
const NETWORK_EXTENSION_MEMORY_BYTES: usize = 16 * 1024 * 1024;

pub(crate) fn process_memory_limit(
    physical_bytes: u64,
    override_bytes: Option<u64>,
    network_extension: bool,
) -> usize {
    let default = (physical_bytes / 16).clamp(
        MIN_PROCESS_MEMORY_BYTES as u64,
        MAX_PROCESS_MEMORY_BYTES as u64,
    );
    let limit = override_bytes.unwrap_or(default).min(usize::MAX as u64) as usize;
    if network_extension {
        limit.min(NETWORK_EXTENSION_MEMORY_BYTES)
    } else {
        limit
    }
}

fn physical_memory_bytes() -> u64 {
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    {
        let mut bytes = 0_u64;
        let mut length = std::mem::size_of_val(&bytes);
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        let name = c"hw.memsize";
        #[cfg(target_os = "freebsd")]
        let name = c"hw.physmem";
        // The kernel writes one integer into the supplied storage.
        let result = unsafe {
            nix::libc::sysctlbyname(
                name.as_ptr(),
                (&mut bytes as *mut u64).cast(),
                &mut length,
                std::ptr::null_mut(),
                0,
            )
        };
        if result == 0 && length == std::mem::size_of_val(&bytes) {
            return bytes;
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // sysconf returns -1 when a value is unavailable.
        let pages = unsafe { nix::libc::sysconf(nix::libc::_SC_PHYS_PAGES) };
        let page_size = unsafe { nix::libc::sysconf(nix::libc::_SC_PAGESIZE) };
        if pages > 0 && page_size > 0 {
            return (pages as u64).saturating_mul(page_size as u64);
        }
    }
    #[cfg(windows)]
    {
        use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let mut status = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        // dwLength identifies the writable structure size for Windows.
        if unsafe { GlobalMemoryStatusEx(&mut status) }.is_ok() {
            return status.ullTotalPhys;
        }
    }
    tracing::warn!("physical memory query failed; use the minimum process memory budget");
    0
}

#[derive(Debug)]
pub(crate) struct ProcessMemoryGovernor {
    limit: AtomicUsize,
    explicit_limit: Mutex<Option<usize>>,
    retained: AtomicUsize,
    refused: AtomicUsize,
    released: tokio::sync::Notify,
}

#[derive(Debug)]
pub(crate) struct ProcessMemoryPermit {
    governor: Arc<ProcessMemoryGovernor>,
    bytes: usize,
}

impl ProcessMemoryPermit {
    pub(crate) fn try_extend(&mut self, bytes: usize) -> bool {
        let Some(total) = self.bytes.checked_add(bytes) else {
            return false;
        };
        if !self.governor.reserve(bytes) {
            return false;
        }
        self.bytes = total;
        true
    }
}

impl Drop for ProcessMemoryPermit {
    fn drop(&mut self) {
        self.governor.release(self.bytes);
    }
}

static PROCESS_MEMORY_GOVERNOR: OnceLock<Arc<ProcessMemoryGovernor>> = OnceLock::new();

pub(crate) fn global_process_memory_governor() -> Arc<ProcessMemoryGovernor> {
    PROCESS_MEMORY_GOVERNOR
        .get_or_init(|| Arc::new(ProcessMemoryGovernor::new()))
        .clone()
}

impl ProcessMemoryGovernor {
    pub(crate) fn new() -> Self {
        Self::with_limit(process_memory_limit(
            physical_memory_bytes(),
            None,
            cfg!(any(target_os = "ios", feature = "macos-ne")),
        ))
    }

    pub(crate) fn with_limit(limit: usize) -> Self {
        Self {
            limit: AtomicUsize::new(limit),
            explicit_limit: Mutex::new(None),
            retained: AtomicUsize::new(0),
            refused: AtomicUsize::new(0),
            released: tokio::sync::Notify::new(),
        }
    }

    fn configure(&self, override_bytes: Option<u64>) {
        let Some(bytes) = override_bytes else {
            return;
        };
        let limit = process_memory_limit(
            0,
            Some(bytes),
            cfg!(any(target_os = "ios", feature = "macos-ne")),
        );
        // Instances share one governor. Keep the strictest explicit limit until process restart.
        let mut explicit = self.explicit_limit.lock().unwrap();
        let limit = explicit.map_or(limit, |previous| previous.min(limit));
        *explicit = Some(limit);
        let previous = self.limit.swap(limit, Ordering::AcqRel);
        if limit != previous {
            tracing::info!(limit_bytes = limit, "process memory budget configured");
            self.released.notify_waiters();
        }
    }

    pub(crate) fn limit(&self) -> usize {
        self.limit.load(Ordering::Acquire)
    }

    pub(crate) fn record_connection_refusal(&self, transport: &str) {
        let refused = self.refused.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::warn!(
            transport,
            refused,
            limit_bytes = self.limit(),
            retained_bytes = self.retained.load(Ordering::Acquire),
            "connection refused: process memory budget exhausted"
        );
    }

    pub(crate) fn release_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.released.notified()
    }

    pub(crate) fn reserve(&self, bytes: usize) -> bool {
        self.reserve_with_headroom(bytes, 0)
    }

    fn reserve_with_headroom(&self, bytes: usize, headroom: usize) -> bool {
        self.retained
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current
                    .checked_add(bytes)
                    .filter(|total| *total <= self.limit().saturating_sub(headroom))
            })
            .is_ok()
    }

    pub(crate) fn try_reserve_connection(
        self: &Arc<Self>,
        bytes: usize,
    ) -> Option<ProcessMemoryPermit> {
        // Admission leaves one quarter available for control packets and shared buffer growth.
        self.reserve_with_headroom(bytes, self.limit() / 4)
            .then(|| ProcessMemoryPermit {
                governor: self.clone(),
                bytes,
            })
    }

    pub(crate) fn try_reserve_owned(self: &Arc<Self>, bytes: usize) -> Option<ProcessMemoryPermit> {
        self.reserve(bytes).then(|| ProcessMemoryPermit {
            governor: self.clone(),
            bytes,
        })
    }

    pub(crate) fn release(&self, bytes: usize) {
        let mut current = self.retained.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_sub(bytes) else {
                tracing::error!(
                    retained = current,
                    release = bytes,
                    "process memory governor underflow"
                );
                debug_assert!(false, "process memory governor ownership was lost");
                return;
            };
            match self.retained.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if bytes != 0 {
                        self.released.notify_waiters();
                    }
                    return;
                }
                Err(observed) => current = observed,
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn retained(&self) -> usize {
        self.retained.load(Ordering::Acquire)
    }
}

/// One delegated address or sub-prefix installed on the local TUN device.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct DelegatedTunAddr {
    pub pool_name: String,
    pub pool_cidr: cidr::IpCidr,
    pub cidr: cidr::IpCidr,
    pub default_route: bool,
}

impl DelegatedTunAddr {
    /// Local host address to assign to the TUN device.
    /// For host prefixes (/32 v4, /128 v6) this is the exact address;
    /// for delegated sub-prefixes (e.g. /29 or /64) this uses the first host address in the prefix.
    pub fn tun_inet(&self) -> cidr::IpInet {
        match self.cidr {
            cidr::IpCidr::V4(c) => {
                let addr = if c.network_length() < 31 {
                    std::net::Ipv4Addr::from(u32::from(c.first_address()).saturating_add(1))
                } else {
                    c.first_address()
                };
                cidr::IpInet::V4(cidr::Ipv4Inet::new(addr, c.network_length()).unwrap())
            }
            cidr::IpCidr::V6(c) => {
                let addr = if c.network_length() < 127 {
                    std::net::Ipv6Addr::from(u128::from(c.first_address()).saturating_add(1))
                } else {
                    c.first_address()
                };
                cidr::IpInet::V6(cidr::Ipv6Inet::new(addr, c.network_length()).unwrap())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum GlobalCtxEvent {
    NetworkChanged { major: bool, reason: String },
    TunDeviceReady(String),
    TunDeviceError(String),

    PeerAdded(PeerId),
    PeerRemoved(PeerId),
    PeerConnAdded(PeerConnInfo),
    PeerConnRemoved(PeerConnInfo),
    PeerRoutesUpdated,

    ListenerAdded(url::Url),
    ListenerAddFailed(url::Url, String), // (url, error message)
    ListenerAcceptFailed(url::Url, String), // (url, error message)
    ConnectionAccepted(String, String),  // (local url, remote url)
    ConnectionError(String, String, String), // (local url, remote url, error message)

    Connecting(url::Url),
    ConnectError(String, String, String), // (dst, ip version, error message)

    DhcpIpv4Changed(Option<cidr::Ipv4Inet>, Option<cidr::Ipv4Inet>), // (old, new)
    DhcpIpv4Conflicted(Option<cidr::Ipv4Inet>),
    DelegatedAddrsChanged(Vec<DelegatedTunAddr>, Vec<DelegatedTunAddr>), // (added, removed)
    DelegatedRoutesUpdated(Vec<cidr::IpCidr>, Vec<cidr::IpCidr>),        // (added, removed)

    PortForwardAdded(PortForwardConfigPb),

    /// Runtime flags were published. Subscribers read the current configuration and runtime flags.
    ConfigPatched,

    ProxyCidrsUpdated(Vec<cidr::IpCidr>, Vec<cidr::IpCidr>), // (added, removed)

    UdpBroadcastRelayStartResult {
        capture_backend: Option<String>,
        error: Option<String>,
    },

    CredentialChanged,
    MulticastGroupsUpdated,
}

pub type EventBus = tokio::sync::broadcast::Sender<GlobalCtxEvent>;
pub type EventBusSubscriber = tokio::sync::broadcast::Receiver<GlobalCtxEvent>;

/// Source of a trusted public key from route-sync propagation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedKeySource {
    /// Peer node's noise static pubkey
    RouteSyncNode,
    /// Admin-declared trusted credential pubkey
    RouteSyncCredential,
}

/// Metadata for a trusted public key
#[derive(Debug, Clone)]
pub struct TrustedKeyMetadata {
    pub source: TrustedKeySource,
    /// Expiry time in Unix seconds. None means never expires.
    pub expiry_unix: Option<i64>,
}

impl TrustedKeyMetadata {
    pub fn is_expired(&self) -> bool {
        if let Some(expiry) = self.expiry_unix {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            return now >= expiry;
        }
        false
    }
}

// key is (pubkey, network-name)
pub type TrustedKeyMap = HashMap<Vec<u8>, TrustedKeyMetadata>;

struct TrustedKeyMapManager {
    network_trusted_keys: DashMap<String, ArcSwap<TrustedKeyMap>>,
}

impl TrustedKeyMapManager {
    pub fn new() -> Self {
        Self {
            network_trusted_keys: DashMap::new(),
        }
    }

    pub fn update_trusted_keys(&self, network_name: &str, trusted_keys: TrustedKeyMap) {
        match self.network_trusted_keys.entry(network_name.to_string()) {
            dashmap::Entry::Vacant(entry) => {
                entry.insert(ArcSwap::new(Arc::new(trusted_keys)));
            }
            dashmap::Entry::Occupied(entry) => {
                entry.get().store(Arc::new(trusted_keys));
            }
        }
    }

    pub fn remove_trusted_keys(&self, network_name: &str) {
        self.network_trusted_keys.remove(network_name);
        shrink_dashmap(&self.network_trusted_keys, None);
    }

    pub fn verify_trusted_key(&self, pubkey: &[u8], network_name: &str) -> bool {
        self.verify_trusted_key_with_source(pubkey, network_name, None)
    }

    pub fn verify_trusted_key_with_source(
        &self,
        pubkey: &[u8],
        network_name: &str,
        source: Option<TrustedKeySource>,
    ) -> bool {
        let Some(trusted_keys) = self
            .network_trusted_keys
            .get(network_name)
            .map(|v| v.load_full())
        else {
            return false;
        };

        let Some(metadata) = trusted_keys.get(&pubkey.to_vec()) else {
            return false;
        };

        if let Some(source) = source {
            metadata.source == source && !metadata.is_expired()
        } else {
            !metadata.is_expired()
        }
    }

    pub fn list_trusted_keys(&self, network_name: &str) -> Vec<(Vec<u8>, TrustedKeyMetadata)> {
        let Some(trusted_keys) = self
            .network_trusted_keys
            .get(network_name)
            .map(|v| v.load_full())
        else {
            return Vec::new();
        };

        let mut items = trusted_keys
            .iter()
            .filter(|(_, metadata)| !metadata.is_expired())
            .map(|(pubkey, metadata)| (pubkey.clone(), metadata.clone()))
            .collect::<Vec<_>>();
        items.sort_by(|left, right| left.0.cmp(&right.0));
        items
    }
}

#[derive(Default)]
struct TunDeviceState {
    name: Option<String>,
    #[cfg(any(feature = "tun", test))]
    writer_generation: u64,
    #[cfg(feature = "packet-tunnel")]
    packet_flow_owned: bool,
}

pub struct GlobalCtx {
    pub(crate) interface_adapter: InterfaceAdapter,
    pub inst_name: String,
    pub id: uuid::Uuid,
    pub config: Box<dyn ConfigLoader>,
    pub net_ns: NetNS,
    pub network: NetworkIdentity,
    pub(crate) transport_retries: Arc<crate::connector::retry::TransportRetries>,

    event_bus: EventBus,
    // Every change wakes subscribers. The value counts major transitions so
    // a subsequent cost-only update cannot mask a pending path migration.
    network_changes: tokio::sync::watch::Sender<u64>,
    control_generation: std::sync::atomic::AtomicU64,

    cached_ipv4: AtomicCell<Option<cidr::Ipv4Inet>>,
    cached_ipv6: AtomicCell<Option<cidr::Ipv6Inet>>,
    auto_ipv6: AtomicCell<Option<cidr::Ipv6Inet>>,
    delegated_addrs: Mutex<Vec<DelegatedTunAddr>>,
    delegated_routes: Mutex<BTreeSet<cidr::IpCidr>>,
    multicast_membership_state: Mutex<MulticastMembershipState>,

    ip_collector: Mutex<Option<Arc<IPCollector>>>,
    pub(crate) proxy_cidrs: OnceLock<Arc<crate::gateway::CidrSet>>,

    hostname: Mutex<String>,

    stun_info_collection: Mutex<Arc<dyn StunInfoCollectorTrait>>,

    running_listeners: Mutex<Vec<url::Url>>,
    pub(crate) peer_listeners: Mutex<std::collections::HashMap<Vec<u8>, Vec<String>>>,
    #[cfg(test)]
    pub(crate) sealed_transit: std::sync::atomic::AtomicUsize,
    discovery_listeners: Mutex<HashMap<(SocketAddr, String), Vec<url::Url>>>,
    discovery_sources: Mutex<
        HashMap<
            (SocketAddr, String),
            std::sync::Weak<crate::connector::tracker_discovery::PathConnections>,
        >,
    >,
    discovery_observations: Mutex<Vec<crate::connector::tracker_discovery::DiscoveryObservation>>,
    resolved_auto_ipv6_prefix: Mutex<Option<cidr::Ipv6Cidr>>,
    delegation_pool_statuses: Mutex<std::collections::BTreeMap<String, (String, String)>>,
    tun_device: Mutex<TunDeviceState>,

    flags: ArcSwap<Flags>,
    path_runtimes: Mutex<Vec<std::sync::Weak<crate::peers::path_policy::PathRuntime>>>,
    transit_budget: std::sync::Mutex<super::transit_budget::TransitBudget>,
    receive_budget: std::sync::Mutex<super::transit_budget::TransitBudget>,
    receive_limited: AtomicBool,
    pub(crate) transit_parent: std::sync::Weak<GlobalCtx>,
    underlay_policy: Arc<ArcSwap<UnderlayPolicy>>,

    // Runtime/base advertised feature flags before config-owned fields are
    // overlaid by set_flags. Keep this separate so config patches do not erase
    // runtime state such as public-server role, IPv6 provider status, or the
    // non-whitelist avoid-relay preference.
    base_feature_flags: AtomicCell<PeerFeatureFlag>,

    feature_flags: AtomicCell<PeerFeatureFlag>,

    stats_manager: Arc<StatsManager>,
    dataplane_telemetry: Arc<DataplaneTelemetry>,

    acl_filter: Arc<AclFilter>,

    credential_manager: Arc<CredentialManager>,

    /// Route-sync propagated trusted keys (peer pubkeys and admin credentials)
    /// Stored in ArcSwap for lock-free reads and atomic batch updates
    trusted_keys: Arc<TrustedKeyMapManager>,

    process_memory_governor: Arc<ProcessMemoryGovernor>,
}

impl std::fmt::Debug for GlobalCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GlobalCtx")
            .field("inst_name", &self.inst_name)
            .field("id", &self.id)
            .field("net_ns", &self.net_ns.name())
            .field("event_bus", &"EventBus")
            .field("ipv4", &self.cached_ipv4)
            .finish()
    }
}

pub type ArcGlobalCtx = std::sync::Arc<GlobalCtx>;

/// Identifies the edge reporter that announced a multicast membership.
///
/// The key keeps VLAN context and both source identities. This prevents a
/// leave from one edge host or VLAN from removing another host membership.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct MulticastReporterKey {
    pub vlan_tags: [u16; 4],
    pub vlan_len: u8,
    pub source_mac: [u8; 6],
    pub source_ip: Option<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct MulticastMembershipKey {
    reporter: MulticastReporterKey,
    group: IpAddr,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct MulticastMembershipWorkCounters {
    /// Number of report entries processed by the membership state.
    pub updates: u64,
    /// Number of live membership entries removed by expiry or capacity eviction.
    pub expired_or_evicted: u64,
    /// Number of deadline index entries popped from the head.
    pub deadline_index_pops: u64,
    /// Number of stale deadline index entries discarded from the head.
    pub stale_deadline_entries: u64,
    /// Number of group reference count changes.
    pub group_refcount_updates: u64,
    /// Full-map scans must remain zero on the report path.
    pub full_map_scans: u64,
}

#[derive(Debug)]
struct MulticastMembershipEntry {
    deadline: Instant,
}

#[derive(Debug)]
struct MulticastMembershipState {
    configured_groups: BTreeSet<IpAddr>,
    memberships: HashMap<MulticastMembershipKey, MulticastMembershipEntry>,
    group_refcounts: HashMap<IpAddr, usize>,
    deadline_index: BTreeSet<(Instant, MulticastMembershipKey)>,
    next_expiry: Option<Instant>,
    #[cfg(any(feature = "tun", test))]
    expiry_notify: Arc<tokio::sync::Notify>,
    work: MulticastMembershipWorkCounters,
}

impl MulticastMembershipState {
    fn new() -> Self {
        Self {
            configured_groups: BTreeSet::new(),
            memberships: HashMap::new(),
            group_refcounts: HashMap::new(),
            deadline_index: BTreeSet::new(),
            next_expiry: None,
            #[cfg(any(feature = "tun", test))]
            expiry_notify: Arc::new(tokio::sync::Notify::new()),
            work: MulticastMembershipWorkCounters::default(),
        }
    }

    fn advertised_groups(&self) -> BTreeSet<IpAddr> {
        let mut groups = self.configured_groups.clone();
        groups.extend(
            self.group_refcounts
                .iter()
                .filter_map(|(group, count)| (*count > 0).then_some(*group)),
        );
        groups
    }

    fn refresh_next_expiry(&mut self) {
        self.next_expiry = self.deadline_index.first().map(|(deadline, _)| *deadline);
    }

    fn decrement_group_refcount(&mut self, group: IpAddr) -> bool {
        let Some(count) = self.group_refcounts.get_mut(&group) else {
            return false;
        };
        self.work.group_refcount_updates += 1;
        if *count <= 1 {
            self.group_refcounts.remove(&group);
            true
        } else {
            *count -= 1;
            false
        }
    }

    #[cfg(any(feature = "tun", test))]
    fn increment_group_refcount(&mut self, group: IpAddr) -> bool {
        let count = self.group_refcounts.entry(group).or_insert(0);
        self.work.group_refcount_updates += 1;
        let crossed_zero = *count == 0;
        *count += 1;
        crossed_zero
    }

    fn expire_from_deadline_head(&mut self, now: Instant) -> bool {
        let mut groups_changed = false;
        while let Some((deadline, key)) = self.deadline_index.first().copied() {
            if deadline > now {
                break;
            }
            self.deadline_index.pop_first();
            self.work.deadline_index_pops += 1;
            let is_current = self
                .memberships
                .get(&key)
                .is_some_and(|entry| entry.deadline == deadline);
            if !is_current {
                self.work.stale_deadline_entries += 1;
                continue;
            }
            self.memberships.remove(&key);
            self.work.expired_or_evicted += 1;
            let crossed_one = self.decrement_group_refcount(key.group);
            groups_changed |= crossed_one && !self.configured_groups.contains(&key.group);
        }
        self.refresh_next_expiry();
        groups_changed
    }

    #[cfg(any(feature = "tun", test))]
    fn refresh_membership_deadline(
        &mut self,
        key: MulticastMembershipKey,
        deadline: Instant,
    ) -> bool {
        let Some(old_deadline) = self.memberships.get(&key).map(|entry| entry.deadline) else {
            return false;
        };
        if old_deadline == deadline {
            return true;
        }
        self.deadline_index.remove(&(old_deadline, key));
        self.memberships
            .get_mut(&key)
            .expect("membership exists after deadline lookup")
            .deadline = deadline;
        self.deadline_index.insert((deadline, key));
        true
    }

    #[cfg(any(feature = "tun", test))]
    fn remove_membership(&mut self, key: MulticastMembershipKey) -> bool {
        let Some(entry) = self.memberships.remove(&key) else {
            return false;
        };
        self.deadline_index.remove(&(entry.deadline, key));
        let crossed_one = self.decrement_group_refcount(key.group);
        crossed_one && !self.configured_groups.contains(&key.group)
    }

    #[cfg(any(feature = "tun", test))]
    fn evict_oldest(&mut self) -> Option<(IpAddr, bool)> {
        while let Some((deadline, key)) = self.deadline_index.pop_first() {
            self.work.deadline_index_pops += 1;
            let is_current = self
                .memberships
                .get(&key)
                .is_some_and(|entry| entry.deadline == deadline);
            if !is_current {
                self.work.stale_deadline_entries += 1;
                continue;
            }
            self.memberships.remove(&key);
            self.work.expired_or_evicted += 1;
            let crossed_one = self.decrement_group_refcount(key.group);
            self.refresh_next_expiry();
            return Some((key.group, crossed_one));
        }
        self.refresh_next_expiry();
        None
    }
}

#[cfg(any(feature = "tun", test))]
pub(crate) const MAX_MULTICAST_MEMBERSHIPS: usize = 4096;
#[cfg(any(feature = "tun", test))]
pub(crate) const MULTICAST_MEMBERSHIP_TTL: Duration = Duration::from_secs(260);

impl GlobalCtx {
    fn apply_required_feature_flags(
        flags: &Flags,
        mut feature_flags: PeerFeatureFlag,
    ) -> PeerFeatureFlag {
        feature_flags.avoid_relay_data =
            flags.relay_config().transit() == crate::proto::common::TransitPolicy::Avoid;
        feature_flags.deny_transit_data =
            flags.relay_config().transit() == crate::proto::common::TransitPolicy::Deny;
        feature_flags.relay_semantics_v1 = true;
        feature_flags.multipath_relay_v1 = true;
        feature_flags.exit_node = flags.enable_exit_node;
        feature_flags.speed_routing = true;
        feature_flags.relay_origin_proof = true;
        feature_flags.quic_hole_punch = super::config::hole_punch_protocol_enabled(flags, "quic");
        feature_flags.tcp_hole_punch = super::config::hole_punch_protocol_enabled(flags, "h2");
        feature_flags.wss_hole_punch = super::config::hole_punch_protocol_enabled(flags, "wss");
        feature_flags
    }

    fn derive_feature_flags(
        flags: &Flags,
        interface_adapter: InterfaceAdapter,
        mut feature_flags: PeerFeatureFlag,
    ) -> PeerFeatureFlag {
        feature_flags.support_conn_list_sync = true;
        feature_flags.need_p2p = !flags.relay_config().can_use_relays()
            && flags.p2p_mode() != crate::common::config::P2pMode::Off;
        feature_flags.disable_p2p = flags.p2p_mode() == crate::common::config::P2pMode::Off;
        feature_flags.ethernet_input = interface_adapter.uses_native_ethernet();
        feature_flags.hybrid_l3 = true;
        feature_flags.bridge_input = interface_adapter.allows_bridge_input(flags.enable_bridge);
        feature_flags.multicast_membership = true;
        Self::apply_required_feature_flags(flags, feature_flags)
    }

    pub fn new(config_fs: impl ConfigLoader + 'static) -> Self {
        let secure_mode = match config_fs.get_secure_mode() {
            Some(secure_mode) => Some(
                process_secure_mode_cfg(secure_mode)
                    .expect("secure mode configuration must be valid"),
            ),
            None => Some(
                process_secure_mode_cfg(SecureModeConfig {
                    enabled: true,
                    local_private_key: None,
                    local_public_key: None,
                    credential_bundle: None,
                    credential_root_fingerprint: Vec::new(),
                    credential_certificate: Vec::new(),
                })
                .expect("automatic secure mode configuration must be valid"),
            ),
        };
        config_fs.set_secure_mode(secure_mode);
        let id = config_fs.get_id();
        let network = config_fs.get_network_identity();
        let net_ns = NetNS::new(config_fs.get_netns());
        let hostname = config_fs.get_hostname();

        let (event_bus, _) = tokio::sync::broadcast::channel(16);

        let mut stun_info_collector = StunInfoCollector::new_with_default_servers();
        if let Some(servers) = config_fs.get_tcp_stun_servers() {
            stun_info_collector.set_tcp_stun_servers(servers);
        }

        if let Some(stun_servers) = config_fs.get_stun_servers() {
            stun_info_collector.set_stun_servers(stun_servers);
        } else {
            stun_info_collector.set_stun_servers(StunInfoCollector::get_default_servers());
        }

        if let Some(stun_servers) = config_fs.get_stun_servers_v6() {
            stun_info_collector.set_stun_servers_v6(stun_servers);
        } else {
            stun_info_collector.set_stun_servers_v6(StunInfoCollector::get_default_servers_v6());
        }

        let flags = config_fs.get_flags();
        validate_flags_with_network_secret(
            &flags,
            network
                .network_secret
                .as_ref()
                .is_some_and(|s| !s.is_empty()),
        )
        .expect("configuration flags must be valid");
        let underlay_policy = Arc::new(ArcSwap::new(Arc::new(
            UnderlayPolicy::with_rules(
                &flags.underlay_interfaces,
                &flags.underlay_addresses,
                &flags.underlay_deny_interfaces,
                &flags.underlay_deny_cidrs,
            )
            .expect("underlay policy was validated"),
        )));
        let udp_nat = crate::common::config::transport_protocol_enabled(&flags, "quic");
        let tcp_nat = crate::common::config::transport_protocol_enabled(&flags, "h2")
            || crate::common::config::transport_protocol_enabled(&flags, "wss");
        stun_info_collector.set_nat_protocols(udp_nat, tcp_nat);
        if !udp_nat {
            stun_info_collector.set_stun_servers(Vec::new());
        }
        if !tcp_nat {
            stun_info_collector.set_tcp_stun_servers(Vec::new());
        }
        stun_info_collector.set_underlay_policy_source(underlay_policy.clone());
        let stun_info_collector = Arc::new(stun_info_collector);

        let base_feature_flags = PeerFeatureFlag::default();
        let interface_adapter = InterfaceAdapter::for_startup(&flags);
        let feature_flags =
            Self::derive_feature_flags(&flags, interface_adapter, base_feature_flags);

        let credential_storage_path = config_fs.get_credential_file();
        let secure_mode = config_fs.get_secure_mode();
        let network_secret = network
            .network_secret
            .as_deref()
            .filter(|secret| !secret.is_empty());
        if network_secret.is_some()
            && secure_mode
                .as_ref()
                .and_then(|secure_mode| secure_mode.credential_bundle.as_deref())
                .is_some()
        {
            panic!("network secret and credential bundle cannot be used together");
        }
        if network.is_credential_marker()
            && secure_mode
                .as_ref()
                .and_then(|secure_mode| secure_mode.credential_bundle.as_deref())
                .is_none()
        {
            panic!("credential identity requires a signed credential bundle");
        }
        let credential_manager = if let Some(network_secret) = network_secret {
            CredentialManager::new_with_network(
                credential_storage_path,
                network.network_name.clone(),
                Some(network_secret),
            )
        } else {
            let credential_bundle = secure_mode
                .as_ref()
                .and_then(|secure_mode| secure_mode.credential_bundle.as_deref());
            CredentialManager::new_with_network_and_bundle_pinned(
                credential_storage_path,
                network.network_name.clone(),
                None,
                credential_bundle,
                network
                    .credential_root_fingerprint()
                    .map(|fingerprint| fingerprint.as_slice()),
            )
            .unwrap_or_else(|error| {
                panic!("credential identity failed validation before startup: {error}")
            })
        };
        let credential_manager = Arc::new(credential_manager);
        let process_memory_governor = global_process_memory_governor();
        process_memory_governor.configure(flags.memory_bytes());

        GlobalCtx {
            inst_name: config_fs.get_inst_name(),
            id,
            config: Box::new(config_fs),
            net_ns: net_ns.clone(),
            network,

            event_bus,
            network_changes: tokio::sync::watch::channel(0).0,
            control_generation: std::sync::atomic::AtomicU64::new(1),
            transport_retries: Arc::default(),
            cached_ipv4: AtomicCell::new(None),
            cached_ipv6: AtomicCell::new(None),
            auto_ipv6: AtomicCell::new(None),
            delegated_addrs: Mutex::new(Vec::new()),
            delegated_routes: Mutex::new(BTreeSet::new()),
            multicast_membership_state: Mutex::new(MulticastMembershipState::new()),
            proxy_cidrs: OnceLock::new(),

            ip_collector: Mutex::new(Some(Arc::new(IPCollector::new(
                net_ns,
                stun_info_collector.clone(),
                underlay_policy.clone(),
            )))),

            hostname: Mutex::new(hostname),

            stun_info_collection: Mutex::new(stun_info_collector),

            running_listeners: Mutex::new(Vec::new()),
            peer_listeners: Default::default(),
            #[cfg(test)]
            sealed_transit: Default::default(),
            discovery_listeners: Mutex::new(HashMap::new()),
            discovery_sources: Mutex::new(HashMap::new()),
            discovery_observations: Mutex::new(Vec::new()),
            resolved_auto_ipv6_prefix: Mutex::new(None),
            delegation_pool_statuses: Mutex::new(std::collections::BTreeMap::new()),
            tun_device: Mutex::new(TunDeviceState::default()),

            transit_budget: std::sync::Mutex::new(super::transit_budget::TransitBudget::new(
                flags.relay_config(),
            )),
            transit_parent: std::sync::Weak::new(),
            receive_budget: std::sync::Mutex::new(super::transit_budget::TransitBudget::new(
                &crate::proto::common::RelayConfig {
                    transit_bps_limit: flags.receive_bps(),
                    ..Default::default()
                },
            )),
            receive_limited: AtomicBool::new(flags.receive_bps().is_some()),
            flags: ArcSwap::new(Arc::new(flags)),
            path_runtimes: Mutex::new(Vec::new()),
            underlay_policy,

            interface_adapter,
            base_feature_flags: AtomicCell::new(base_feature_flags),

            feature_flags: AtomicCell::new(feature_flags),

            stats_manager: Arc::new(StatsManager::new()),
            dataplane_telemetry: Arc::new(DataplaneTelemetry::new()),

            acl_filter: Arc::new(AclFilter::new()),

            credential_manager,

            trusted_keys: Arc::new(TrustedKeyMapManager::new()),

            process_memory_governor,
        }
    }

    pub fn subscribe(&self) -> EventBusSubscriber {
        self.event_bus.subscribe()
    }

    pub(crate) fn network_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.network_changes.subscribe()
    }

    pub fn issue_event(&self, event: GlobalCtxEvent) {
        if let GlobalCtxEvent::NetworkChanged { major, .. } = &event {
            self.get_stun_info_collector().trigger_redetect(*major);
            self.network_changes.send_modify(|epoch| {
                if *major { *epoch = epoch.wrapping_add(1); }
            });
        }
        self.control_generation.fetch_add(1, Ordering::Release);
        if let Err(e) = self.event_bus.send(event.clone()) {
            tracing::warn!(
                "Failed to send event: {:?}, error: {:?}, receiver count: {}",
                event,
                e,
                self.event_bus.receiver_count()
            );
        }
    }

    pub(crate) fn control_generation(&self) -> u64 {
        self.control_generation.load(Ordering::Acquire)
    }

    #[cfg(any(feature = "tun", test))]
    fn set_tun_device_name(&self, name: Option<String>) {
        self.tun_device.lock().unwrap().name = name;
    }

    #[cfg(any(feature = "tun", test))]
    pub(crate) fn set_tun_device_ready(&self, name: String) {
        self.set_tun_device_name(Some(name.clone()));
        self.issue_event(GlobalCtxEvent::TunDeviceReady(name));
    }

    #[cfg(any(feature = "tun", test))]
    pub(crate) fn set_tun_device_error(&self, error: String) {
        self.set_tun_device_name(None);
        self.issue_event(GlobalCtxEvent::TunDeviceError(error));
    }

    pub fn get_tun_device_name(&self) -> Option<String> {
        self.tun_device.lock().unwrap().name.clone()
    }

    #[cfg(any(feature = "tun", test))]
    pub(crate) fn begin_tun_writer(&self) -> u64 {
        let mut device = self.tun_device.lock().unwrap();
        device.writer_generation = device.writer_generation.wrapping_add(1);
        device.writer_generation
    }

    #[cfg(any(feature = "tun", test))]
    pub(crate) fn set_tun_writer_error(&self, generation: u64, error: String) -> bool {
        let mut device = self.tun_device.lock().unwrap();
        if device.writer_generation != generation {
            return false;
        }
        device.name = None;
        // Publish the error before a replacement writer can claim its generation.
        self.issue_event(GlobalCtxEvent::TunDeviceError(error));
        drop(device);
        true
    }

    #[cfg(feature = "packet-tunnel")]
    pub(crate) fn claim_packet_flow(&self) -> bool {
        let mut device = self.tun_device.lock().unwrap();
        if device.packet_flow_owned || device.name.is_some() {
            return false;
        }
        device.packet_flow_owned = true;
        device.name = Some("packet-flow".into());
        true
    }

    #[cfg(feature = "packet-tunnel")]
    pub(crate) fn release_packet_flow(&self) {
        let mut device = self.tun_device.lock().unwrap();
        device.packet_flow_owned = false;
        device.name = None;
        device.writer_generation = device.writer_generation.wrapping_add(1);
    }

    pub fn get_multicast_groups(&self) -> BTreeSet<std::net::IpAddr> {
        let now = Instant::now();
        let (groups, changed) = {
            let mut state = self.multicast_membership_state.lock().unwrap();
            let changed = state.expire_from_deadline_head(now);
            (state.advertised_groups(), changed)
        };
        if changed {
            self.issue_event(GlobalCtxEvent::MulticastGroupsUpdated);
        }
        groups
    }

    pub fn set_multicast_groups(&self, groups: BTreeSet<std::net::IpAddr>) -> bool {
        const MAX_MULTICAST_GROUPS: usize = 256;
        let groups = groups
            .into_iter()
            .filter(std::net::IpAddr::is_multicast)
            .take(MAX_MULTICAST_GROUPS)
            .collect();
        let mut state = self.multicast_membership_state.lock().unwrap();
        if state.configured_groups == groups {
            return false;
        }
        state.configured_groups = groups;
        drop(state);
        self.issue_event(GlobalCtxEvent::MulticastGroupsUpdated);
        true
    }

    /// Updates a batch of reporter memberships while holding each state lock once.
    #[cfg(any(feature = "tun", test))]
    pub(crate) fn update_multicast_memberships(
        &self,
        updates: &[(MulticastReporterKey, IpAddr, bool)],
        now: Instant,
    ) -> bool {
        if updates.is_empty() {
            return false;
        }
        let deadline = now + MULTICAST_MEMBERSHIP_TTL;
        let (changed, expiry_notify) = {
            let mut state = self.multicast_membership_state.lock().unwrap();
            let mut changed = state.expire_from_deadline_head(now);

            for &(reporter, group, joined) in updates {
                if !group.is_multicast() {
                    continue;
                }
                state.work.updates += 1;
                let key = MulticastMembershipKey { reporter, group };
                if joined {
                    if state.memberships.contains_key(&key) {
                        let refreshed = state.refresh_membership_deadline(key, deadline);
                        debug_assert!(refreshed);
                    } else {
                        while state.memberships.len() >= MAX_MULTICAST_MEMBERSHIPS {
                            let Some((evicted_group, crossed_one)) = state.evict_oldest() else {
                                break;
                            };
                            changed |=
                                crossed_one && !state.configured_groups.contains(&evicted_group);
                        }
                        if state.memberships.len() >= MAX_MULTICAST_MEMBERSHIPS {
                            continue;
                        }
                        let crossed_zero = state.increment_group_refcount(group);
                        changed |= crossed_zero && !state.configured_groups.contains(&group);
                        state
                            .memberships
                            .insert(key, MulticastMembershipEntry { deadline });
                        state.deadline_index.insert((deadline, key));
                    }
                } else {
                    changed |= state.remove_membership(key);
                }
            }
            state.refresh_next_expiry();
            (changed, state.expiry_notify.clone())
        };
        expiry_notify.notify_one();
        changed
    }

    /// Removes expired reporter entries and returns whether advertised groups changed.
    #[cfg(any(feature = "tun", test))]
    pub(crate) fn expire_multicast_memberships(&self, now: Instant) -> bool {
        let (changed, expiry_notify) = {
            let mut state = self.multicast_membership_state.lock().unwrap();
            let changed = state.expire_from_deadline_head(now);
            (changed, state.expiry_notify.clone())
        };
        expiry_notify.notify_one();
        if changed {
            self.issue_event(GlobalCtxEvent::MulticastGroupsUpdated);
        }
        changed
    }

    #[cfg(any(feature = "tun", test))]
    pub(crate) fn multicast_membership_next_expiry(&self) -> Option<Instant> {
        self.multicast_membership_state.lock().unwrap().next_expiry
    }

    #[cfg(any(feature = "tun", test))]
    pub(crate) fn multicast_membership_notify(&self) -> Arc<tokio::sync::Notify> {
        let notify = self
            .multicast_membership_state
            .lock()
            .unwrap()
            .expiry_notify
            .clone();
        notify
    }

    pub fn check_network_in_whitelist(&self, network_name: &str) -> Result<(), anyhow::Error> {
        if self
            .flags
            .load()
            .relay_config()
            .permits_foreign_network(network_name)
        {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "network {network_name} is not in relay.transit_networks"
            ))
        }
    }

    pub fn get_ipv4(&self) -> Option<cidr::Ipv4Inet> {
        if let Some(ret) = self.cached_ipv4.load() {
            return Some(ret);
        }
        let addr = self.config.get_ipv4();
        self.cached_ipv4.store(addr);
        addr
    }

    pub fn set_ipv4(&self, addr: Option<cidr::Ipv4Inet>) {
        let mut paths = self.path_runtimes.lock().unwrap();
        self.config.set_ipv4(addr);
        self.cached_ipv4.store(None);
        paths.retain(|path| {
            let Some(path) = path.upgrade() else {
                return false;
            };
            path.set_local_ipv4(addr.map(|address| address.address()));
            true
        });
        drop(paths);
        self.issue_event(GlobalCtxEvent::ConfigPatched);
    }

    pub fn has_explicit_ipv6(&self) -> bool {
        self.config.get_ipv6().is_some()
    }

    pub fn get_ipv6(&self) -> Option<cidr::Ipv6Inet> {
        if let Some(ret) = self.cached_ipv6.load() {
            return Some(ret);
        }
        let addr = self.config.get_ipv6().or_else(|| {
            (!self.config.is_ipv6_disabled())
                .then(|| self.auto_ipv6.load())
                .flatten()
        });
        self.cached_ipv6.store(addr);
        addr
    }

    pub fn set_ipv6(&self, addr: Option<cidr::Ipv6Inet>) {
        self.config.set_ipv6(addr);
        self.cached_ipv6.store(None);
    }

    pub fn set_auto_ipv6(&self, addr: Option<cidr::Ipv6Inet>) {
        self.auto_ipv6.store(addr);
        self.cached_ipv6.store(None);
    }

    /// Derive a stable RFC 4193 intra-mesh IPv6 ULA (`/64`) for this node unless an explicit
    /// static `address.ipv6` is set, `address.ipv6 = "off"`, or the node has no L3 overlay IP mode.
    pub fn resolve_auto_ipv6(&self, prefix_override: Option<cidr::Ipv6Cidr>) -> Option<cidr::Ipv6Inet> {
        if self.config.is_ipv6_disabled() || self.config.get_ipv6().is_some() {
            return None;
        }
        if self.config.get_ipv4().is_none() && !self.config.get_dhcp() {
            return None;
        }
        let secure_mode = self.config.get_secure_mode();
        let pubkey_seed = secure_mode
            .as_ref()
            .and_then(|mode| mode.local_public_key.as_deref())
            .filter(|k| !k.is_empty());
        let id_bytes = self.id.as_bytes();
        let node_seed = pubkey_seed.map(str::as_bytes).unwrap_or(id_bytes);
        Some(derive_mesh_ipv6_ula(
            &self.get_network_name(),
            node_seed,
            prefix_override,
        ))
    }

    pub fn get_delegated_addrs(&self) -> Vec<DelegatedTunAddr> {
        self.delegated_addrs.lock().unwrap().clone()
    }

    pub fn set_delegated_addrs(&self, addrs: Vec<DelegatedTunAddr>) {
        *self.delegated_addrs.lock().unwrap() = addrs;
    }

    pub fn set_delegated_routes(&self, routes: BTreeSet<cidr::IpCidr>) {
        *self.delegated_routes.lock().unwrap() = routes;
    }

    pub fn get_delegated_routes(&self) -> BTreeSet<cidr::IpCidr> {
        self.delegated_routes.lock().unwrap().clone()
    }

    pub fn is_ip_local_ipv6(&self, ip: &std::net::Ipv6Addr) -> bool {
        self.get_ipv6().map(|x| x.address() == *ip).unwrap_or(false)
            || self
                .delegated_addrs
                .lock()
                .unwrap()
                .iter()
                .any(|entry| matches!(entry.cidr, cidr::IpCidr::V6(v6) if v6.contains(ip)))
    }

    pub fn is_ip_lowertier_managed_ipv6(&self, ip: &std::net::Ipv6Addr) -> bool {
        self.is_ip_local_ipv6(ip)
            || self
                .delegated_routes
                .lock()
                .unwrap()
                .iter()
                .any(|cidr| matches!(cidr, cidr::IpCidr::V6(v6) if v6.contains(ip)))
    }

    pub fn get_resolved_auto_ipv6_prefix(&self) -> Option<cidr::Ipv6Cidr> {
        *self.resolved_auto_ipv6_prefix.lock().unwrap()
    }

    pub fn set_resolved_auto_ipv6_prefix(&self, prefix: Option<cidr::Ipv6Cidr>) -> bool {
        let mut guard = self.resolved_auto_ipv6_prefix.lock().unwrap();
        if *guard == prefix {
            return false;
        }
        *guard = prefix;
        true
    }

    pub fn set_delegation_pool_status(&self, pool_name: String, state: String, detail: String) {
        self.delegation_pool_statuses
            .lock()
            .unwrap()
            .insert(pool_name, (state, detail));
    }

    pub fn retain_delegation_pool_statuses(
        &self,
        active_names: &std::collections::HashSet<String>,
    ) {
        self.delegation_pool_statuses
            .lock()
            .unwrap()
            .retain(|name, _| active_names.contains(name));
    }

    pub fn get_delegation_pool_status(&self, pool_name: &str) -> Option<(String, String)> {
        self.delegation_pool_statuses
            .lock()
            .unwrap()
            .get(pool_name)
            .cloned()
    }

    pub fn get_id(&self) -> uuid::Uuid {
        self.config.get_id()
    }

    pub fn is_ip_in_same_network(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.get_ipv4().map(|x| x.contains(v4)).unwrap_or(false),
            IpAddr::V6(v6) => self.get_ipv6().map(|x| x.contains(v6)).unwrap_or(false),
        }
    }

    pub fn is_ip_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.get_ipv4().map(|x| x.address() == *v4).unwrap_or(false),
            IpAddr::V6(v6) => self.is_ip_local_ipv6(v6),
        }
    }

    pub fn get_network_identity(&self) -> NetworkIdentity {
        self.config.get_network_identity()
    }

    pub fn get_secret_proof(&self, challenge: &[u8]) -> Option<Hmac<Sha256>> {
        let network_secret = self
            .get_network_identity()
            .network_secret
            .filter(|secret| !secret.is_empty())?;
        let key = network_secret.as_bytes();
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(b"lowertier secret proof");
        mac.update(challenge);
        Some(mac)
    }

    pub fn get_network_name(&self) -> String {
        self.get_network_identity().network_name
    }

    pub fn get_ip_collector(&self) -> Arc<IPCollector> {
        self.ip_collector.lock().unwrap().as_ref().unwrap().clone()
    }

    pub fn get_hostname(&self) -> String {
        return self.hostname.lock().unwrap().clone();
    }

    pub fn set_hostname(&self, hostname: String) {
        *self.hostname.lock().unwrap() = hostname;
    }

    pub fn get_stun_info_collector(&self) -> Arc<dyn StunInfoCollectorTrait> {
        self.stun_info_collection.lock().unwrap().clone()
    }

    pub fn replace_stun_info_collector(&self, collector: Box<dyn StunInfoCollectorTrait>) {
        let arc_collector: Arc<dyn StunInfoCollectorTrait> = Arc::new(collector);
        *self.stun_info_collection.lock().unwrap() = arc_collector.clone();

        // rebuild the ip collector
        *self.ip_collector.lock().unwrap() = Some(Arc::new(IPCollector::new(
            self.net_ns.clone(),
            arc_collector,
            self.underlay_policy.clone(),
        )));
    }

    pub fn get_running_listeners(&self) -> Vec<url::Url> {
        self.running_listeners.lock().unwrap().clone()
    }

    // An implicit WSS listener path follows live changes. Explicit endpoint
    // paths remain fixed, including on the IPv6 companion listener.
    pub(crate) fn public_running_listeners(&self) -> Vec<url::Url> {
        let flags = self.flags_arc();
        let configured = self.config.get_listener_uris();
        self.get_running_listeners()
            .into_iter()
            .filter_map(|mut url| {
                if url.scheme() == "wss" && configured.iter().any(|listener| {
                    listener.scheme() == "wss" && listener.path() == "/"
                        && (listener.port() == Some(0)
                            || listener.port_or_known_default() == url.port_or_known_default())
                        && (listener.host() == url.host()
                            || matches!(listener.host_str(), Some("0.0.0.0" | "[::]")))
                }) {
                    url.set_path(flags.camouflage_config().websocket_path());
                }
                flags.camouflage_config().advertise(url)
            })
            .collect()
    }

    pub fn add_running_listener(&self, url: url::Url) {
        let mut l = self.running_listeners.lock().unwrap();
        if !l.contains(&url) {
            l.push(url);
        }
    }

    pub(crate) fn set_discovery_listeners(
        &self,
        local: SocketAddr,
        protocol: &str,
        mapped: Option<SocketAddr>,
    ) {
        let mut addresses = vec![local];
        if let Some(mapped) = mapped.filter(|address| *address != local) {
            addresses.push(mapped);
        }
        let listeners = addresses
            .into_iter()
            .filter_map(|address| url::Url::parse(&format!("{protocol}://{address}")).ok())
            .collect();
        self.discovery_listeners
            .lock()
            .unwrap()
            .insert((local, protocol.to_owned()), listeners);
        self.control_generation.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn remove_discovery_listeners(&self, local: SocketAddr, protocol: &str) {
        let key = (local, protocol.to_owned());
        self.discovery_listeners.lock().unwrap().remove(&key);
        self.discovery_sources.lock().unwrap().remove(&key);
        self.discovery_observations
            .lock()
            .unwrap()
            .retain(|observation| {
                observation.socket != local
                    || (observation.protocol != protocol
                        && !(protocol == "quic" && observation.protocol == "udp"))
            });
        self.control_generation.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn register_discovery_source(
        &self,
        local: SocketAddr,
        protocol: &str,
        source: std::sync::Weak<crate::connector::tracker_discovery::PathConnections>,
    ) {
        self.discovery_sources
            .lock()
            .unwrap()
            .insert((local, protocol.to_owned()), source);
    }

    pub(crate) fn mark_control_change(&self) {
        self.control_generation.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn discovery_sources(
        &self,
    ) -> Vec<(
        SocketAddr,
        Arc<crate::connector::tracker_discovery::PathConnections>,
    )> {
        let mut sources = self.discovery_sources.lock().unwrap();
        sources.retain(|_, source| source.strong_count() != 0);
        sources
            .iter()
            .filter_map(|((local, _), source)| source.upgrade().map(|source| (*local, source)))
            .collect()
    }

    pub(crate) fn record_discovery_observation(
        &self,
        observation: crate::connector::tracker_discovery::DiscoveryObservation,
    ) {
        let mut observations = self.discovery_observations.lock().unwrap();
        observations.retain(|entry| {
            entry
                .lifetime
                .is_none_or(|lifetime| entry.sampled_at.elapsed() < lifetime)
        });
        let previous = observations.iter_mut().find(|entry| {
            entry.protocol == observation.protocol
                && entry.observer == observation.observer
                && (entry.socket == observation.socket
                    || (entry.protocol == "http" && entry.socket.ip() == observation.socket.ip()))
        });
        if let Some(previous) = previous {
            *previous = observation;
        } else if observations.len() < 256 {
            observations.push(observation);
        } else {
            return;
        }
        self.control_generation.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn discovery_observations(
        &self,
    ) -> Vec<crate::connector::tracker_discovery::DiscoveryObservation> {
        let mut observations = self.discovery_observations.lock().unwrap();
        observations.retain(|entry| {
            entry
                .lifetime
                .is_none_or(|lifetime| entry.sampled_at.elapsed() < lifetime)
        });
        observations.clone()
    }

    pub(crate) fn get_discovery_listeners(&self) -> Vec<url::Url> {
        self.discovery_listeners
            .lock()
            .unwrap()
            .values()
            .flatten()
            .cloned()
            .collect()
    }

    pub fn get_flags(&self) -> Flags {
        self.flags.load().as_ref().clone()
    }

    pub(crate) fn process_memory_governor(&self) -> Arc<ProcessMemoryGovernor> {
        self.process_memory_governor.clone()
    }

    pub fn set_flags(&self, flags: Flags) {
        let secure_mode = self.config.get_secure_mode();
        if let Err(error) = validate_flags_with_network_secret(
            &flags,
            self.get_network_identity()
                .network_secret
                .is_some_and(|s| !s.is_empty()),
        )
        .and_then(|_| {
            flags.relay_config().validate_local_key(
                secure_mode
                    .as_ref()
                    .and_then(|mode| mode.local_public_key.as_deref()),
            )
        })
        .and_then(|_| {
            super::control_config::validate_camouflage_listeners(
                &flags,
                self.config.get_listeners().as_deref().unwrap_or_default(),
            )
        }) {
            tracing::error!(?error, "rejected invalid runtime flags");
            return;
        }
        let policy = UnderlayPolicy::with_rules(
            &flags.underlay_interfaces,
            &flags.underlay_addresses,
            &flags.underlay_deny_interfaces,
            &flags.underlay_deny_cidrs,
        )
        .expect("underlay policy was validated");
        let policy_changed = **self.underlay_policy.load() != policy;
        let mut paths = self.path_runtimes.lock().unwrap();
        self.config.set_flags(flags.clone());
        self.process_memory_governor.configure(flags.memory_bytes());
        self.feature_flags.store(Self::derive_feature_flags(
            &flags,
            self.interface_adapter,
            self.base_feature_flags.load(),
        ));
        self.underlay_policy.store(Arc::new(policy));
        if policy_changed && let Some(ip_collector) = self.ip_collector.lock().unwrap().as_ref() {
            ip_collector.invalidate_cache();
        }
        self.transit_budget
            .lock()
            .unwrap()
            .update(flags.relay_config());
        self.receive_budget
            .lock()
            .unwrap()
            .update(&crate::proto::common::RelayConfig {
                transit_bps_limit: flags.receive_bps(),
                ..Default::default()
            });
        // Publish the fast-path flag after the budget accepts the new limit.
        self.receive_limited
            .store(flags.receive_bps().is_some(), Ordering::Release);
        let flags = Arc::new(flags);
        paths.retain(|path| {
            let Some(path) = path.upgrade() else {
                return false;
            };
            path.refresh(&flags);
            true
        });
        self.flags.store(flags);
        drop(paths);
        self.issue_event(GlobalCtxEvent::ConfigPatched);
    }

    pub fn get_underlay_policy(&self) -> Arc<UnderlayPolicy> {
        self.underlay_policy.load_full()
    }

    pub fn flags_arc(&self) -> Arc<Flags> {
        self.flags.load_full()
    }

    pub(crate) fn register_path_runtime(&self, path: &Arc<crate::peers::path_policy::PathRuntime>) {
        // Registration and mutation share this lock. A new runtime cannot
        // miss a configuration or address update.
        let mut paths = self.path_runtimes.lock().unwrap();
        path.set_local_ipv4(self.get_ipv4().map(|address| address.address()));
        path.refresh(&self.flags_arc());
        paths.retain(|path| path.strong_count() != 0);
        paths.push(Arc::downgrade(path));
    }

    pub(crate) fn admit_transit(
        &self,
        packet: &crate::tunnel::packet_def::ZCPacket,
        network: &str,
        destination: PeerId,
    ) -> bool {
        use super::stats_manager::{LabelSet, LabelType, MetricName};
        if let Some(parent) = self.transit_parent.upgrade() {
            return parent.admit_transit(packet, network, destination);
        }
        let flags = self.flags_arc();
        let relay = flags.relay_config();
        let reason = if relay.transit() == crate::proto::common::TransitPolicy::Deny {
            Some("deny")
        } else if network != self.get_network_identity().network_name
            && !relay.permits_foreign_network(network)
        {
            Some("network")
        } else if relay.transit_bps_limit.is_some()
            && !self
                .transit_budget
                .lock()
                .unwrap()
                .consume(packet.tunnel_payload().len())
        {
            Some("budget")
        } else {
            None
        };
        let labels = LabelSet::new()
            .with_label_type(LabelType::NetworkName(network.to_owned()))
            .with_label_type(LabelType::DstPeerId(destination));
        if let Some(reason) = reason {
            self.stats_manager()
                .get_counter(
                    MetricName::RelayDrops,
                    labels.with_label_type(LabelType::ErrorType(reason.to_owned())),
                )
                .inc();
            return false;
        }
        self.stats_manager()
            .get_counter(MetricName::RelayBytes, labels)
            .add(packet.tunnel_payload().len() as u64);
        true
    }

    pub(crate) async fn pace_receive(&self, mut bytes: usize) {
        let parent = self.transit_parent.upgrade();
        let context = parent.as_deref().unwrap_or(self);
        if bytes == 0 || !context.receive_limited.load(Ordering::Acquire) {
            return;
        }
        while bytes > 0 {
            let (consumed, delay) = context.receive_budget.lock().unwrap().receive_chunk(bytes);
            bytes -= consumed;
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
    }

    pub(crate) fn record_unavailable_transit_drop(&self, packets: u64) {
        use super::stats_manager::{LabelSet, LabelType, MetricName};
        if let Some(parent) = self.transit_parent.upgrade() {
            parent.record_unavailable_transit_drop(packets);
            return;
        }
        // Missing destinations cannot create packet-controlled metric labels.
        self.stats_manager()
            .get_counter(
                MetricName::RelayDrops,
                LabelSet::new().with_label_type(LabelType::ErrorType("unavailable_path".into())),
            )
            .add(packets);
    }

    pub fn get_128_key(&self) -> [u8; 16] {
        let mut key = [0u8; 16];
        let secret = self
            .config
            .get_network_identity()
            .network_secret
            .unwrap_or_default();
        // fill key according to network secret
        let mut hasher = DefaultHasher::new();
        hasher.write(secret.as_bytes());
        key[0..8].copy_from_slice(&hasher.finish().to_be_bytes());
        hasher.write(&key[0..8]);
        key[8..16].copy_from_slice(&hasher.finish().to_be_bytes());
        hasher.write(&key[0..16]);
        key
    }

    pub fn get_256_key(&self) -> [u8; 32] {
        let mut key = [0u8; 32];
        let secret = self
            .config
            .get_network_identity()
            .network_secret
            .unwrap_or_default();
        // fill key according to network secret
        let mut hasher = DefaultHasher::new();
        hasher.write(secret.as_bytes());
        hasher.write(b"lowertier-256bit-key"); // 添加固定盐值以区分128位和256位密钥

        // 生成32字节密钥
        for i in 0..4 {
            let chunk_start = i * 8;
            let chunk_end = chunk_start + 8;
            hasher.write(&key[0..chunk_start]);
            hasher.write(&[i as u8]); // 添加索引以确保每个8字节块都不同
            key[chunk_start..chunk_end].copy_from_slice(&hasher.finish().to_be_bytes());
        }
        key
    }

    pub fn enable_exit_node(&self) -> bool {
        self.flags.load().enable_exit_node
    }

    pub fn proxy_forward_by_system(&self) -> bool {
        self.flags.load().proxy_forward_by_system
    }

    /// Return whether the instance omits a kernel TUN device.
    ///
    /// Userspace and none modes use packet consumers without a kernel TUN device.
    pub fn no_tun(&self) -> bool {
        self.flags.load().tun_mode() != crate::common::config::TunMode::Kernel
    }

    pub fn get_feature_flags(&self) -> PeerFeatureFlag {
        self.feature_flags.load()
    }

    /// Replace the runtime/base advertised flags as a complete snapshot.
    ///
    /// This is intended for foreign scoped contexts that inherit an already
    /// computed feature-flag snapshot from their parent. Most callers should use
    /// a narrower setter so they do not accidentally overwrite unrelated runtime
    /// state.
    pub fn set_base_advertised_feature_flags(&self, feature_flags: PeerFeatureFlag) {
        self.base_feature_flags.store(feature_flags);
        let flags = self.flags.load();
        self.feature_flags.store(Self::apply_required_feature_flags(
            flags.as_ref(),
            feature_flags,
        ));
    }

    /// Set the runtime subnet-delegation-provider advertised bit without touching
    /// config-derived feature flags.
    pub fn set_delegation_provider_feature_flag(&self, enabled: bool) -> bool {
        let mut base_feature_flags = self.base_feature_flags.load();
        base_feature_flags.delegation_provider = enabled;
        self.base_feature_flags.store(base_feature_flags);

        let mut feature_flags = self.feature_flags.load();
        if feature_flags.delegation_provider == enabled {
            return false;
        }

        feature_flags.delegation_provider = enabled;
        self.feature_flags.store(feature_flags);
        true
    }

    pub fn stats_manager(&self) -> &Arc<StatsManager> {
        &self.stats_manager
    }

    pub fn dataplane_telemetry(&self) -> &Arc<DataplaneTelemetry> {
        &self.dataplane_telemetry
    }

    pub fn get_acl_filter(&self) -> &Arc<AclFilter> {
        &self.acl_filter
    }

    pub fn get_credential_manager(&self) -> &Arc<CredentialManager> {
        &self.credential_manager
    }

    /// Check if a public key is trusted using two-level lookup:
    /// 1. Route-sync propagated trusted_keys (lock-free)
    /// 2. Local credential_manager
    pub fn is_pubkey_trusted(&self, pubkey: &[u8], network_name: &str) -> bool {
        // First level: check route-sync propagated keys (lock-free)
        if self.trusted_keys.verify_trusted_key(pubkey, network_name) {
            return true;
        }

        // Second level: check local credential_manager if in the same network
        if network_name == self.get_network_name() {
            return self.credential_manager.is_pubkey_trusted(pubkey);
        }

        false
    }

    pub fn is_pubkey_trusted_with_source(
        &self,
        pubkey: &[u8],
        network_name: &str,
        source: TrustedKeySource,
    ) -> bool {
        self.trusted_keys
            .verify_trusted_key_with_source(pubkey, network_name, Some(source))
    }

    /// Atomically replace all route-sync trusted keys with a new set
    /// Called by peer route layer after each route update
    pub fn update_trusted_keys(&self, keys: TrustedKeyMap, network_name: &str) {
        self.trusted_keys.update_trusted_keys(network_name, keys);
    }

    pub fn remove_trusted_keys(&self, network_name: &str) {
        self.trusted_keys.remove_trusted_keys(network_name);
    }

    pub fn list_trusted_keys(&self, network_name: &str) -> Vec<(Vec<u8>, TrustedKeyMetadata)> {
        self.trusted_keys.list_trusted_keys(network_name)
    }

    pub fn get_acl_groups(&self, peer_id: PeerId) -> Vec<PeerGroupInfo> {
        use std::collections::HashSet;
        self.config
            .get_acl()
            .and_then(|acl| acl.acl_v1)
            .and_then(|acl_v1| acl_v1.group)
            .map_or_else(Vec::new, |group| {
                let memberships: HashSet<_> = group.members.iter().collect();
                group
                    .declares
                    .iter()
                    .filter(|g| memberships.contains(&g.group_name))
                    .map(|g| {
                        PeerGroupInfo::generate_with_proof(
                            g.group_name.clone(),
                            g.group_secret.clone(),
                            peer_id,
                        )
                    })
                    .collect()
            })
    }

    pub fn get_acl_group_declarations(&self) -> Vec<GroupIdentity> {
        self.config
            .get_acl()
            .and_then(|acl| acl.acl_v1)
            .and_then(|acl_v1| acl_v1.group)
            .map_or_else(Vec::new, |group| group.declares.to_vec())
    }

    pub fn p2p_only(&self) -> bool {
        !self.flags.load().relay_config().can_use_relays()
    }

    pub fn latency_first(&self) -> bool {
        self.flags.load().relay_config().policy() == crate::proto::common::RelayPolicy::Latency
    }

    pub fn speed_first(&self) -> bool {
        self.flags.load().relay_config().policy() == crate::proto::common::RelayPolicy::Goodput
    }

    pub fn speed_probes_enabled(&self) -> bool {
        self.flags.load().relay_config().probe_budget_bps > 0
    }

    fn is_port_in_running_listeners(&self, port: u16, is_udp: bool) -> bool {
        self.running_listeners
            .lock()
            .unwrap()
            .iter()
            .any(|x| x.port() == Some(port) && matches_protocol!(x, Protocol::UDP) == is_udp)
    }

    #[tracing::instrument(ret, skip(self))]
    pub fn should_deny_proxy(&self, dst_addr: &SocketAddr, is_udp: bool) -> bool {
        let port = dst_addr.port();
        if !self.is_port_in_running_listeners(port, is_udp)
            && (is_udp || !protected_port::is_protected_tcp_port(port))
        {
            return false;
        }

        let _g = self.net_ns.guard();
        let ip = dst_addr.ip();
        let dst_is_local_et_ip = self.is_ip_local_virtual_ip(&ip);
        // Known virtual addresses need no operating system ownership probe.
        let dst_is_local_phy_ip =
            !dst_is_local_et_ip && std::net::UdpSocket::bind(SocketAddr::new(ip, 0)).is_ok();

        tracing::trace!(
            "check should_deny_proxy: dst_addr={}, dst_is_local_et_ip={}, dst_is_local_phy_ip={}, is_udp={}",
            dst_addr,
            dst_is_local_et_ip,
            dst_is_local_phy_ip,
            is_udp
        );

        dst_is_local_et_ip || dst_is_local_phy_ip
    }
}

#[cfg(test)]
pub mod tests {
    #[test]
    fn network_changes_coalesce_without_losing_major_transitions() {
        let ctx = get_mock_global_ctx();
        let mut changes = ctx.network_changes();
        for major in [false, true, false] {
            ctx.issue_event(GlobalCtxEvent::NetworkChanged { major, reason: "test".into() });
            assert!(changes.has_changed().unwrap());
        }
        assert_eq!(*changes.borrow_and_update(), 1);
        assert!(!changes.has_changed().unwrap());
    }

    #[test]
    fn linux_interface_mode_drives_advertised_capabilities() {
        let mut flags = crate::common::config::gen_default_flags();
        for (config, env, ethernet) in [
            ("auto", None, false),
            ("tap", None, true),
            ("auto", Some("tap"), true),
            ("tap", Some("tun"), false),
            ("tun", Some("tap"), true),
            ("tun", None, false),
        ] {
            flags.interface_mode = config.to_owned();
            let adapter = InterfaceAdapter::linux(&flags, env).unwrap();
            let features = GlobalCtx::derive_feature_flags(&flags, adapter, Default::default());
            assert_eq!(features.ethernet_input, ethernet);
            assert!(features.hybrid_l3);
            assert!(!features.bridge_input);
        }
        flags.interface_mode = "auto".into();
        flags.enable_bridge = true;
        assert!(InterfaceAdapter::linux(&flags, Some("tun")).is_err());
        assert!(InterfaceAdapter::linux(&flags, Some("auto")).is_err());
        let tap = InterfaceAdapter::linux(&flags, None).unwrap();
        assert!(GlobalCtx::derive_feature_flags(&flags, tap, Default::default()).bridge_input);
    }

    pub(crate) fn process_memory_configuration_cases() {
        use super::*;
        let mib = 1024 * 1024;
        let governor = Arc::new(ProcessMemoryGovernor::with_limit(64 * mib));
        governor.configure(Some(128 * mib as u64));
        assert_eq!(governor.limit(), 128 * mib);
        governor.configure(Some(256 * mib as u64));
        assert_eq!(governor.limit(), 128 * mib);
        let permit = governor.try_reserve_owned(64 * mib).unwrap();
        governor.configure(Some(32 * mib as u64));
        governor.configure(None);
        assert_eq!(governor.limit(), 32 * mib);
        assert_eq!(governor.retained(), 64 * mib);
        assert!(governor.try_reserve_owned(1).is_none());
        governor.record_connection_refusal("quic test");
        assert_eq!(governor.refused.load(Ordering::Relaxed), 1);
        drop(permit);
        assert_eq!(governor.retained(), 0);
        assert!(governor.try_reserve_owned(32 * mib).is_some());
    }

    use crate::{
        common::{config::TomlConfigLoader, stun::MockStunInfoCollector},
        proto::common::NatType,
    };

    use super::*;

    #[tokio::test]
    async fn repeated_multicast_reports_refresh_the_expiry_deadline() {
        let context = get_mock_global_ctx_with_network(None);
        let group: IpAddr = "239.1.2.3".parse().unwrap();
        let reporter = MulticastReporterKey {
            source_mac: [2, 0, 0, 0, 0, 1],
            source_ip: Some("10.0.0.1".parse().unwrap()),
            ..MulticastReporterKey::default()
        };
        let update = [(reporter, group, true)];
        let now = Instant::now();
        let refreshed = now + Duration::from_secs(10);
        assert!(context.update_multicast_memberships(&update, now));
        assert!(!context.update_multicast_memberships(&update, refreshed));
        assert_eq!(
            context.multicast_membership_next_expiry(),
            Some(refreshed + MULTICAST_MEMBERSHIP_TTL)
        );
        assert!(!context.expire_multicast_memberships(now + MULTICAST_MEMBERSHIP_TTL));
        assert!(context.get_multicast_groups().contains(&group));
        assert!(context.expire_multicast_memberships(refreshed + MULTICAST_MEMBERSHIP_TTL));
        assert!(!context.get_multicast_groups().contains(&group));
    }

    pub fn get_mock_global_ctx_with_network(
        network_identy: Option<NetworkIdentity>,
    ) -> ArcGlobalCtx {
        let config_fs = TomlConfigLoader::default();
        config_fs.set_inst_name(format!("test_{}", config_fs.get_id()));
        let network_identity = network_identy.unwrap_or_else(|| {
            NetworkIdentity::new("default".to_owned(), "test-default-root".to_owned())
        });
        config_fs.set_network_identity(network_identity);

        let ctx = Arc::new(GlobalCtx::new(config_fs));
        ctx.replace_stun_info_collector(Box::new(MockStunInfoCollector {
            udp_nat_type: NatType::Unknown,
        }));
        ctx
    }

    /// Create a mock context with an explicit signed credential bundle.
    pub fn get_mock_credential_global_ctx(network_name: impl Into<String>) -> ArcGlobalCtx {
        let network_name = network_name.into();
        let config_fs = TomlConfigLoader::default();
        config_fs.set_inst_name(format!("test_{}", config_fs.get_id()));

        let issuer = CredentialManager::new_with_network(
            None,
            network_name.clone(),
            Some("test-credential-issuer"),
        );
        let (_, encoded_bundle) = issuer
            .generate_credential_bundle(
                Vec::new(),
                false,
                Vec::new(),
                Duration::from_secs(3600),
                None,
                true,
            )
            .expect("test credential issuer must sign a bundle");
        let bundle = CredentialManager::parse_credential_bundle(&encoded_bundle)
            .expect("test credential bundle must decode");
        config_fs.set_network_identity(
            crate::common::config::NetworkIdentity::new_credential_with_root_fingerprint(
                network_name,
                &bundle.root_fingerprint,
            )
            .expect("test credential root fingerprint must be valid"),
        );
        config_fs.set_secure_mode(Some(SecureModeConfig {
            enabled: true,
            local_private_key: None,
            local_public_key: None,
            credential_bundle: Some(encoded_bundle),
            credential_root_fingerprint: bundle.root_fingerprint,
            credential_certificate: bundle
                .certificate
                .map(|certificate| prost::Message::encode_to_vec(&certificate))
                .unwrap_or_default(),
        }));

        let ctx = Arc::new(GlobalCtx::new(config_fs));
        ctx.replace_stun_info_collector(Box::new(MockStunInfoCollector {
            udp_nat_type: NatType::Unknown,
        }));
        ctx
    }

    pub fn get_mock_global_ctx() -> ArcGlobalCtx {
        get_mock_global_ctx_with_network(None)
    }
}

/// Derive a deterministic RFC 4193 ULA `/64` address for a node within a mesh network.
///
/// Every node in the same network shares the same `/64` prefix (`fdXX:XXXX:XXXX:XXXX::/64`)
/// unless a custom `/64` `prefix_override` is supplied, and receives a stable 64-bit
/// interface identifier derived from its node identity seed.
pub fn derive_mesh_ipv6_ula(
    network_name: &str,
    node_seed: &[u8],
    prefix_override: Option<cidr::Ipv6Cidr>,
) -> cidr::Ipv6Inet {
    use sha2::Digest;

    let mut bytes = [0u8; 16];
    if let Some(prefix) = prefix_override.filter(|p| p.network_length() == 64) {
        bytes[..8].copy_from_slice(&prefix.first_address().octets()[..8]);
    } else {
        let mut prefix_hasher = Sha256::new();
        prefix_hasher.update(b"lowertier:intra-ipv6:prefix:v1\0");
        prefix_hasher.update(network_name.as_bytes());
        let prefix_digest = prefix_hasher.finalize();
        bytes[0] = 0xfd;
        bytes[1..8].copy_from_slice(&prefix_digest[..7]);
    }

    let mut host_hasher = Sha256::new();
    host_hasher.update(b"lowertier:intra-ipv6:host:v1\0");
    host_hasher.update(network_name.as_bytes());
    host_hasher.update(b"\0");
    host_hasher.update(node_seed);
    let host_digest = host_hasher.finalize();
    bytes[8..16].copy_from_slice(&host_digest[..8]);
    // Avoid reserved all-zeros (subnet-router anycast) and all-ones interface IDs.
    if bytes[8..16] == [0u8; 8] || bytes[8..16] == [0xffu8; 8] {
        bytes[15] = 1;
    }

    cidr::Ipv6Inet::new(std::net::Ipv6Addr::from(bytes), 64).expect("valid /64 ULA")
}

#[cfg(test)]
mod intra_ipv6_tests {
    use super::*;
    use crate::common::config::TomlConfigLoader;

    #[test]
    fn derive_mesh_ipv6_ula_shares_prefix_and_separates_nodes() {
        let a = derive_mesh_ipv6_ula("lt-", b"node-a-pubkey", None);
        let b = derive_mesh_ipv6_ula("lt-", b"node-b-pubkey", None);
        let other_net = derive_mesh_ipv6_ula("office", b"node-a-pubkey", None);

        assert_eq!(a.network_length(), 64);
        assert_eq!(a.address().octets()[0], 0xfd);
        assert_eq!(a.network(), b.network());
        assert_ne!(a.address(), b.address());
        assert_ne!(a.network(), other_net.network());
        assert_eq!(a, derive_mesh_ipv6_ula("lt-", b"node-a-pubkey", None));

        let custom: cidr::Ipv6Cidr = "fd12:3456:789a::/64".parse().unwrap();
        let joined = derive_mesh_ipv6_ula("lt-", b"node-a-pubkey", Some(custom));
        assert_eq!(joined.network(), custom);
        assert_eq!(&joined.address().octets()[8..], &a.address().octets()[8..]);
    }

    #[test]
    fn resolve_auto_ipv6_respects_explicit_static_and_off() {
        let cfg = TomlConfigLoader::new_from_str(
            "[network]\nname = \"mesh\"\nsecret = \"secret\"\n[address]\nipv4 = \"10.44.0.1/24\"\n",
        )
        .unwrap();
        let ctx = GlobalCtx::new(cfg);
        let auto = ctx.resolve_auto_ipv6(None).expect("auto ULA expected");
        ctx.set_auto_ipv6(Some(auto));
        assert_eq!(ctx.get_ipv6(), Some(auto));
        assert!(!ctx.has_explicit_ipv6());

        let cfg_off = TomlConfigLoader::new_from_str(
            "[network]\nname = \"mesh\"\nsecret = \"secret\"\n[address]\nipv4 = \"10.44.0.1/24\"\nipv6 = \"off\"\n",
        )
        .unwrap();
        let ctx_off = GlobalCtx::new(cfg_off);
        assert_eq!(ctx_off.resolve_auto_ipv6(None), None);
        assert_eq!(ctx_off.get_ipv6(), None);

        let cfg_static = TomlConfigLoader::new_from_str(
            "[network]\nname = \"mesh\"\nsecret = \"secret\"\n[address]\nipv4 = \"10.44.0.1/24\"\nipv6 = \"fd00:1::1/64\"\n",
        )
        .unwrap();
        let ctx_static = GlobalCtx::new(cfg_static);
        assert_eq!(ctx_static.resolve_auto_ipv6(None), None);
        assert_eq!(
            ctx_static.get_ipv6(),
            Some("fd00:1::1/64".parse().unwrap())
        );
        assert!(ctx_static.has_explicit_ipv6());

        let cfg_l2 = TomlConfigLoader::new_from_str(
            "[network]\nname = \"mesh\"\nsecret = \"secret\"\n",
        )
        .unwrap();
        let ctx_l2 = GlobalCtx::new(cfg_l2);
        assert_eq!(ctx_l2.resolve_auto_ipv6(None), None);
    }
}
