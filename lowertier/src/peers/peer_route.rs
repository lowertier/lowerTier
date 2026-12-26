use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt::Debug,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use arc_swap::ArcSwap;
use cidr::{IpCidr, Ipv4Cidr, Ipv6Cidr};
use crossbeam::atomic::AtomicCell;
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use ordered_hash_map::OrderedHashMap;
use parking_lot::{RwLock, lock_api::RwLockUpgradableReadGuard};
use petgraph::{
    Directed,
    algo::dijkstra,
    graph::{Graph, NodeIndex},
    visit::{EdgeRef, IntoNodeReferences},
};
use prefix_trie::PrefixMap;
use prost::Message;
use prost_reflect::{DynamicMessage, ReflectMessage};
use quanta::Instant;
use sha2::Sha256;
use tokio::{
    select,
    sync::{Mutex, Notify},
    task::{JoinHandle, JoinSet},
};

use crate::{
    common::{
        PeerId,
        config::NetworkIdentity,
        constants::LOWTIER_VERSION,
        global_ctx::{ArcGlobalCtx, GlobalCtxEvent, ProcessMemoryGovernor},
        shrink_dashmap,
        stats_manager::{LabelSet, LabelType, MetricName},
        stun::StunInfoCollectorTrait,
    },
    peers::route_trait::{
        AuthenticatedRoutePeerEvidence, BridgeRoutePeerEvidence, ForwardingDecisionSnapshot,
        ForwardingDecisionSnapshotHandle, ForwardingDecisionSnapshotSource, ForwardingNextHop,
        OriginAuthPublication, Route, RouteInterface, RouteInterfaceBox,
    },
    proto::{
        acl::GroupIdentity,
        common::{Ipv4Inet, NatType, StunInfo},
        peer_rpc::{
            DelegatedLeaseAdvertisement, DelegatedPoolAdvertisement, ForeignNetworkRouteInfoEntry,
            ForeignNetworkRouteInfoKey, PeerGroupInfo, PeerIdVersion, PeerIdentityType,
            PeerRouteRpc, PeerRouteRpcClientFactory, PeerRouteRpcServer, RouteForeignNetworkInfos,
            RouteForeignNetworkSummary, RoutePeerInfo, RoutePeerInfos, SecureAuthLevel,
            SubnetDelegationRpcServer, SyncRouteInfoError, SyncRouteInfoRequest,
            SyncRouteInfoResponse, TrustedCredentialPubkey, TrustedCredentialPubkeyProof,
            route_foreign_network_infos, route_foreign_network_summary,
            sync_route_info_request::ConnInfo,
        },
        rpc_types::{
            self,
            controller::{BaseController, Controller},
        },
    },
    use_global_var,
};

use super::{
    graph_algo::{dijkstra_with_first_hop, dijkstra_with_first_hop_filtered},
    peer_rpc::PeerRpcManager,
    route_trait::{
        DefaultRouteCostCalculator, ForeignNetworkRouteInfoMap, NextHopPolicy, RouteCostCalculator,
        RouteCostCalculatorInterface, RouteQuality,
    },
    service_route::{ServiceRoute, ServiceRouteAction, ServiceRouteSnapshot},
    subnet_delegation::{
        ClientLease, DelegationPeerRouteInfo, LocalPoolSnapshot, SubnetDelegationRouteControl,
        SubnetDelegationService, SubnetDelegationSyncTrigger,
    },
};
use crate::peers::PUBLIC_SERVER_HOSTNAME_PREFIX;

use crate::proto::common::TimestampExt;
use atomic_shim::AtomicU64;
use prost_wkt_types::Timestamp;

static UPDATE_PEER_INFO_PERIOD: Duration = Duration::from_secs(3600);
static REMOVE_DEAD_PEER_INFO_AFTER: Duration = Duration::from_secs(3660);

// if a peer is unreachable for `REMOVE_UNREACHABLE_PEER_INFO_AFTER` time, we can remove it because
// 1. all the route-sync sessions between two zone are already destroy, new created session will resend the peer info.
// 2. all the dst_saved_peer_info_version in all sessions already remove the peer info, the peer info will be propagated
//    in another zone when two zone restore the conneciton.
static REMOVE_UNREACHABLE_PEER_INFO_AFTER: Duration = Duration::from_secs(90);

static LAST_INCARNATION_STARTED_UNIX_MS: AtomicU64 = AtomicU64::new(0);

fn next_incarnation_started_unix_ms() -> u64 {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let now_ms = u64::try_from(now_ms).unwrap_or(u64::MAX).max(1);
    let previous = LAST_INCARNATION_STARTED_UNIX_MS
        .try_update(Ordering::AcqRel, Ordering::Acquire, |prev| {
            Some(if now_ms > prev {
                now_ms
            } else {
                prev.saturating_add(1)
            })
        })
        .unwrap_or(0);
    if now_ms > previous {
        now_ms
    } else {
        previous.saturating_add(1)
    }
}

// Bound decoded route state before graph construction and bitmap scanning.
const MAX_ROUTE_SYNC_PEERS: usize = 4096;
// Keep dense topology rebuilds inside the process memory contract.
const MAX_ROUTE_SYNC_EDGES: usize = 32_768;
const MAX_ROUTE_SYNC_EDGES_PER_SOURCE: usize = 1024;
// Bound repeated group proofs and foreign-network records in one sync request.
const MAX_ROUTE_SYNC_GROUPS_PER_PEER: usize = 256;
const MAX_ROUTE_SYNC_MULTICAST_GROUPS_PER_PEER: usize = 256;
const MAX_ROUTE_SYNC_FOREIGN_NETWORK_INFOS: usize = 1024;
const MAX_ROUTE_SYNC_CREDENTIAL_PROOFS_PER_PEER: usize = 256;
const MAX_ROUTE_SYNC_CREDENTIAL_BYTES_PER_PROOF: usize = 16 * 1024;
const MAX_ROUTE_SYNC_CREDENTIAL_BYTES_PER_REQUEST: usize = 1024 * 1024;
const MAX_ROUTE_SYNC_RAW_REQUEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_ROUTE_SYNC_RAW_PEER_INFO_BYTES: usize = 64 * 1024;
const ROUTE_PEER_RETAINED_OVERHEAD_BYTES: usize = 512;
const ROUTE_PEER_RETAINED_EXPANSION_FACTOR: usize = 4;
const MAX_ROUTE_SYNC_PROXY_CIDRS_PER_PEER: usize = 256;
const MAX_ROUTE_SYNC_TEXT_BYTES: usize = 256;
const MAX_ROUTE_SYNC_CREDENTIAL_HMAC_BYTES: usize = 32;
const MAX_ROUTE_SYNC_CREDENTIAL_SIGNATURE_BYTES: usize = 64;
const ROUTE_CREDENTIAL_ID_BYTES: usize = 16;
// Bound structural route work before policy construction. This protects the
// previous complete snapshot from adversarial dense topology input.
const MAX_ROUTE_REBUILD_WORK: usize = 8_000_000;

fn credential_is_current(
    credential: &TrustedCredentialPubkey,
    manager: &crate::peers::credential_manager::CredentialManager,
    now: i64,
) -> bool {
    credential.expiry_unix > now
        && credential.certificate_id.len() == ROUTE_CREDENTIAL_ID_BYTES
        && credential.certificate_id.iter().any(|byte| *byte != 0)
        && !manager.is_certificate_id_revoked(&credential.certificate_id)
}

const BRIDGE_ATTESTATION_PROTOCOL_VERSION: u32 = 1;
const BRIDGE_ATTESTATION_DOMAIN: &[u8] = b"lowertier bridge attestation v1";
const BRIDGE_ATTESTATION_LIFETIME: Duration = Duration::from_secs(120);
const BRIDGE_ATTESTATION_REFRESH: Duration = Duration::from_secs(60);
const BRIDGE_ATTESTATION_CLOCK_SKEW: Duration = Duration::from_secs(10);
const BRIDGE_ATTESTATION_MAX_DEADLINE: Duration = Duration::from_secs(130);

fn unix_time_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
}

fn bridge_attestation_payload(
    network_name: &str,
    peer_id: PeerId,
    noise_static_pubkey: &[u8],
    bridge_input: bool,
    issued_unix_ms: u64,
    expiry_unix_ms: u64,
) -> Option<Vec<u8>> {
    if noise_static_pubkey.len() != 32 {
        return None;
    }
    let network_name = network_name.as_bytes();
    let network_name_len = u32::try_from(network_name.len()).ok()?;

    let mut payload = Vec::with_capacity(
        BRIDGE_ATTESTATION_DOMAIN.len()
            + std::mem::size_of::<u32>()
            + std::mem::size_of::<u32>()
            + network_name.len()
            + std::mem::size_of::<PeerId>()
            + noise_static_pubkey.len()
            + 1
            + std::mem::size_of::<u64>() * 2,
    );
    payload.extend_from_slice(BRIDGE_ATTESTATION_DOMAIN);
    payload.extend_from_slice(&BRIDGE_ATTESTATION_PROTOCOL_VERSION.to_be_bytes());
    payload.extend_from_slice(&network_name_len.to_be_bytes());
    payload.extend_from_slice(network_name);
    payload.extend_from_slice(&peer_id.to_be_bytes());
    payload.extend_from_slice(noise_static_pubkey);
    payload.push(u8::from(bridge_input));
    payload.extend_from_slice(&issued_unix_ms.to_be_bytes());
    payload.extend_from_slice(&expiry_unix_ms.to_be_bytes());
    Some(payload)
}

fn generate_bridge_attestation_hmac(
    network_secret: &str,
    network_name: &str,
    peer_id: PeerId,
    noise_static_pubkey: &[u8],
    bridge_input: bool,
    issued_unix_ms: u64,
    expiry_unix_ms: u64,
) -> Option<Vec<u8>> {
    if network_secret.is_empty() {
        return None;
    }
    let payload = bridge_attestation_payload(
        network_name,
        peer_id,
        noise_static_pubkey,
        bridge_input,
        issued_unix_ms,
        expiry_unix_ms,
    )?;
    let mut mac = Hmac::<Sha256>::new_from_slice(network_secret.as_bytes()).ok()?;
    mac.update(&payload);
    Some(mac.finalize().into_bytes().to_vec())
}

fn verify_bridge_attestation_hmac(
    network_secret: &str,
    network_name: &str,
    peer_id: PeerId,
    noise_static_pubkey: &[u8],
    bridge_input: bool,
    issued_unix_ms: u64,
    expiry_unix_ms: u64,
    proof: &[u8],
) -> bool {
    if network_secret.is_empty() {
        return false;
    }
    let Some(payload) = bridge_attestation_payload(
        network_name,
        peer_id,
        noise_static_pubkey,
        bridge_input,
        issued_unix_ms,
        expiry_unix_ms,
    ) else {
        return false;
    };
    let Ok(mut verifier) = Hmac::<Sha256>::new_from_slice(network_secret.as_bytes()) else {
        return false;
    };
    verifier.update(&payload);
    verifier.verify_slice(proof).is_ok()
}

fn bridge_attestation_time_valid(
    now_unix_ms: u64,
    issued_unix_ms: u64,
    expiry_unix_ms: u64,
) -> bool {
    let Some(lifetime) = expiry_unix_ms.checked_sub(issued_unix_ms) else {
        return false;
    };
    let max_lifetime = BRIDGE_ATTESTATION_LIFETIME.as_millis() as u64;
    let max_clock_skew = BRIDGE_ATTESTATION_CLOCK_SKEW.as_millis() as u64;
    expiry_unix_ms > issued_unix_ms
        && lifetime <= max_lifetime
        && issued_unix_ms <= now_unix_ms.saturating_add(max_clock_skew)
        && now_unix_ms <= expiry_unix_ms.saturating_add(max_clock_skew)
}

fn route_info_admin_attestation_capable(info: &RoutePeerInfo) -> bool {
    info.identity_type == PeerIdentityType::Admin as i32 && info.noise_static_pubkey.len() == 32
}

fn route_info_bridge_input(info: &RoutePeerInfo) -> bool {
    info.feature_flag
        .as_ref()
        .is_some_and(|features| features.bridge_input)
}

fn route_info_bridge_capability(info: &RoutePeerInfo) -> bool {
    route_info_admin_attestation_capable(info) && route_info_bridge_input(info)
}

fn clear_bridge_attestation(info: &mut RoutePeerInfo) {
    info.bridge_attestation_hmac.clear();
    info.admin_attestation_signature.clear();
    info.bridge_attestation_issued_unix_ms = 0;
    info.bridge_attestation_expiry_unix_ms = 0;
}

fn refresh_local_bridge_attestation(
    global_ctx: &ArcGlobalCtx,
    info: &mut RoutePeerInfo,
    old: Option<&RoutePeerInfo>,
) {
    if !route_info_admin_attestation_capable(info) {
        clear_bridge_attestation(info);
        return;
    }
    let Some(network_secret) = global_ctx.get_network_identity().network_secret else {
        clear_bridge_attestation(info);
        return;
    };
    let Some(now_unix_ms) = unix_time_ms() else {
        clear_bridge_attestation(info);
        return;
    };
    let bridge_input = route_info_bridge_input(info);
    let credential_manager = global_ctx.get_credential_manager();
    let network_name = global_ctx.get_network_identity().network_name;
    if let Some(old) = old.filter(|old| {
        route_info_admin_attestation_capable(old)
            && old.peer_id == info.peer_id
            && old.noise_static_pubkey == info.noise_static_pubkey
            && route_info_bridge_input(old) == bridge_input
            && old.bridge_attestation_hmac.len() == 32
            && old.admin_attestation_signature.len() == 64
            && old
                .bridge_attestation_issued_unix_ms
                .checked_add(BRIDGE_ATTESTATION_REFRESH.as_millis() as u64)
                .is_some_and(|refresh_at| now_unix_ms < refresh_at)
            && bridge_attestation_time_valid(
                now_unix_ms,
                old.bridge_attestation_issued_unix_ms,
                old.bridge_attestation_expiry_unix_ms,
            )
            && verify_bridge_attestation_hmac(
                &network_secret,
                &network_name,
                old.peer_id,
                &old.noise_static_pubkey,
                bridge_input,
                old.bridge_attestation_issued_unix_ms,
                old.bridge_attestation_expiry_unix_ms,
                &old.bridge_attestation_hmac,
            )
            && bridge_attestation_payload(
                &network_name,
                old.peer_id,
                &old.noise_static_pubkey,
                bridge_input,
                old.bridge_attestation_issued_unix_ms,
                old.bridge_attestation_expiry_unix_ms,
            )
            .is_some_and(|payload| {
                credential_manager.verify_root_payload(&payload, &old.admin_attestation_signature)
            })
    }) {
        info.bridge_attestation_hmac = old.bridge_attestation_hmac.clone();
        info.admin_attestation_signature = old.admin_attestation_signature.clone();
        info.bridge_attestation_issued_unix_ms = old.bridge_attestation_issued_unix_ms;
        info.bridge_attestation_expiry_unix_ms = old.bridge_attestation_expiry_unix_ms;
        return;
    }

    let Some(expiry_unix_ms) =
        now_unix_ms.checked_add(BRIDGE_ATTESTATION_LIFETIME.as_millis() as u64)
    else {
        clear_bridge_attestation(info);
        return;
    };
    let Some(proof) = generate_bridge_attestation_hmac(
        &network_secret,
        &network_name,
        info.peer_id,
        &info.noise_static_pubkey,
        bridge_input,
        now_unix_ms,
        expiry_unix_ms,
    ) else {
        clear_bridge_attestation(info);
        return;
    };
    let signature = bridge_attestation_payload(
        &network_name,
        info.peer_id,
        &info.noise_static_pubkey,
        bridge_input,
        now_unix_ms,
        expiry_unix_ms,
    )
    .and_then(|payload| credential_manager.sign_root_payload(&payload))
    .unwrap_or_default();
    info.bridge_attestation_hmac = proof;
    info.admin_attestation_signature = signature;
    info.bridge_attestation_issued_unix_ms = now_unix_ms;
    info.bridge_attestation_expiry_unix_ms = expiry_unix_ms;
}

type Version = u32;

/// Check if `child` CIDR is a subset of `parent` CIDR.
/// Returns true if `child` is contained within `parent`, or if they are equal.
fn cidr_is_subset(child: &IpCidr, parent: &IpCidr) -> bool {
    match (child, parent) {
        (IpCidr::V4(c), IpCidr::V4(p)) => {
            p.first_address() <= c.first_address() && c.last_address() <= p.last_address()
        }
        (IpCidr::V6(c), IpCidr::V6(p)) => {
            p.first_address() <= c.first_address() && c.last_address() <= p.last_address()
        }
        _ => false, // mixed v4/v6
    }
}

/// Check if `child` CIDR is a subset of `parent` CIDR (both as string representations).
fn cidr_is_subset_str(child: &str, parent: &str) -> bool {
    let Ok(child_cidr) = child.parse::<IpCidr>() else {
        return false;
    };
    let Ok(parent_cidr) = parent.parse::<IpCidr>() else {
        return false;
    };
    cidr_is_subset(&child_cidr, &parent_cidr)
}

/// Patch specific fields in a raw DynamicMessage from a decoded RoutePeerInfo,
/// preserving all other fields (including unknown ones).
fn patch_raw_from_info(raw: &mut DynamicMessage, info: &RoutePeerInfo, fields: &[&str]) {
    let mut decoded_raw = DynamicMessage::new(RoutePeerInfo::default().descriptor());
    decoded_raw.transcode_from(info).unwrap();
    for field_name in fields {
        if let Some(value) = decoded_raw.get_field_by_name(field_name) {
            raw.set_field_by_name(field_name, value.into_owned());
        }
    }
}

fn raw_credential_bytes_from_route_info(
    raw_route_info: &DynamicMessage,
    proof_idx: usize,
) -> Option<Vec<u8>> {
    raw_route_info
        .get_field_by_name("trusted_credential_pubkeys")?
        .as_list()?
        .get(proof_idx)?
        .as_message()?
        .get_field_by_name("credential")?
        .as_message()
        .map(|credential| credential.encode_to_vec())
}

fn raw_credential_certificate_bytes_from_route_info(
    raw_route_info: &DynamicMessage,
    proof_idx: usize,
) -> Option<Vec<u8>> {
    raw_route_info
        .get_field_by_name("trusted_credential_pubkeys")?
        .as_list()?
        .get(proof_idx)?
        .as_message()?
        .get_field_by_name("credential")?
        .as_message()?
        .get_field_by_name("certificate")?
        .as_message()
        .map(|certificate| certificate.encode_to_vec())
}

fn route_peer_inst_id(info: &RoutePeerInfo) -> Option<uuid::Uuid> {
    info.inst_id.map(Into::into)
}

#[derive(Debug, Clone, Copy)]
struct IncarnationCandidate<'a> {
    peer_id: PeerId,
    inst_id: Option<uuid::Uuid>,
    pubkey: &'a [u8],
    is_direct_live: bool,
    incarnation_started_unix_ms: u64,
    last_update: Option<SystemTime>,
}

/// Route entries left behind by earlier runs of an instance. A restarted instance takes a new
/// peer ID under the same instance ID, and its old entry can stay reachable through stale
/// adjacency claims for up to [`REMOVE_DEAD_PEER_INFO_AFTER`]. Group remote entries by
/// `(inst_id, noise_static_pubkey)` so an unrelated key cannot spoof `inst_id` to evict a peer,
/// keep the candidate ranked highest by `(is_direct_live, incarnation_started_unix_ms,
/// last_update, peer_id)`, and drop every other entry that carries this node's own instance ID.
fn superseded_incarnations<'a>(
    my_peer_id: PeerId,
    my_inst_id: uuid::Uuid,
    entries: impl IntoIterator<Item = IncarnationCandidate<'a>>,
) -> Vec<PeerId> {
    #[derive(Clone, Copy)]
    struct KeptCandidate {
        peer_id: PeerId,
        is_direct_live: bool,
        incarnation_started_unix_ms: u64,
        last_update: Option<SystemTime>,
    }

    let mut newest: HashMap<(uuid::Uuid, Vec<u8>), KeptCandidate> = HashMap::new();
    let mut stale = Vec::new();
    for candidate in entries {
        let Some(inst_id) = candidate.inst_id.filter(|id| !id.is_nil()) else {
            continue;
        };
        if inst_id == my_inst_id {
            if candidate.peer_id != my_peer_id {
                stale.push(candidate.peer_id);
            }
            continue;
        }
        let key = (inst_id, candidate.pubkey.to_vec());
        let rank = (
            candidate.is_direct_live,
            candidate.incarnation_started_unix_ms,
            candidate.last_update,
            candidate.peer_id,
        );
        match newest.get_mut(&key) {
            None => {
                newest.insert(
                    key,
                    KeptCandidate {
                        peer_id: candidate.peer_id,
                        is_direct_live: candidate.is_direct_live,
                        incarnation_started_unix_ms: candidate.incarnation_started_unix_ms,
                        last_update: candidate.last_update,
                    },
                );
            }
            Some(kept) => {
                let kept_rank = (
                    kept.is_direct_live,
                    kept.incarnation_started_unix_ms,
                    kept.last_update,
                    kept.peer_id,
                );
                if rank > kept_rank {
                    stale.push(kept.peer_id);
                    *kept = KeptCandidate {
                        peer_id: candidate.peer_id,
                        is_direct_live: candidate.is_direct_live,
                        incarnation_started_unix_ms: candidate.incarnation_started_unix_ms,
                        last_update: candidate.last_update,
                    };
                } else {
                    stale.push(candidate.peer_id);
                }
            }
        }
    }
    stale
}

/// Prune stale incarnations and self-keyed ghost peers before building a route graph so a peer
/// never routes via its own prior incarnation or a ghost carrying this node's static key.
fn prune_stale_topology_peers(
    my_peer_id: PeerId,
    my_inst_id: uuid::Uuid,
    direct_live_peers: &HashSet<PeerId>,
    peer_infos: &mut HashMap<PeerId, RoutePeerInfo>,
) -> HashSet<PeerId> {
    let mut stale: HashSet<PeerId> = superseded_incarnations(
        my_peer_id,
        my_inst_id,
        peer_infos
            .iter()
            .map(|(peer_id, info)| IncarnationCandidate {
                peer_id: *peer_id,
                inst_id: route_peer_inst_id(info),
                pubkey: info.noise_static_pubkey.as_slice(),
                is_direct_live: direct_live_peers.contains(peer_id),
                incarnation_started_unix_ms: info.incarnation_started_unix_ms,
                last_update: info
                    .last_update
                    .and_then(|timestamp| SystemTime::try_from(timestamp).ok()),
            }),
    )
    .into_iter()
    .collect();

    if let Some(my_pubkey) = peer_infos
        .get(&my_peer_id)
        .map(|info| info.noise_static_pubkey.clone())
        .filter(|key| !key.is_empty())
    {
        for (peer_id, info) in peer_infos.iter() {
            if *peer_id != my_peer_id && info.noise_static_pubkey == my_pubkey {
                stale.insert(*peer_id);
            }
        }
    }

    for peer_id in &stale {
        peer_infos.remove(peer_id);
    }
    stale
}

#[derive(Debug, Clone)]
struct AtomicVersion(Arc<AtomicU32>);

impl AtomicVersion {
    fn new() -> Self {
        AtomicVersion(Arc::new(AtomicU32::new(0)))
    }

    fn get(&self) -> Version {
        self.0.load(Ordering::Acquire)
    }

    fn set(&self, version: Version) {
        self.0.store(version, Ordering::Release);
    }

    fn inc(&self) -> Version {
        self.0.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn set_if_larger(&self, version: Version) -> bool {
        // return true if the version is set.
        self.0.fetch_max(version, Ordering::AcqRel) < version
    }
}

impl From<Version> for AtomicVersion {
    fn from(version: Version) -> Self {
        AtomicVersion(Arc::new(AtomicU32::new(version)))
    }
}

fn is_foreign_network_info_newer(
    next: &ForeignNetworkRouteInfoEntry,
    prev: &ForeignNetworkRouteInfoEntry,
) -> Option<bool> {
    Some(
        SystemTime::try_from(next.last_update?).ok()?
            > SystemTime::try_from(prev.last_update?).ok()?,
    )
}

impl RoutePeerInfo {
    fn normalize_multicast_groups(&mut self) {
        self.multicast_groups
            .retain(|group| match group.as_slice() {
                [a, b, c, d] => Ipv4Addr::from([*a, *b, *c, *d]).is_multicast(),
                bytes if bytes.len() == 16 => <[u8; 16]>::try_from(bytes)
                    .ok()
                    .map(Ipv6Addr::from)
                    .is_some_and(|address| address.is_multicast()),
                _ => false,
            });
        self.multicast_groups.sort_unstable();
        self.multicast_groups.dedup();
        self.multicast_groups
            .truncate(MAX_ROUTE_SYNC_MULTICAST_GROUPS_PER_PEER);
    }

    pub fn new() -> Self {
        Self {
            peer_id: 0,
            inst_id: Some(uuid::Uuid::nil().into()),
            cost: 0,
            ipv4_addr: None,
            proxy_cidrs: Vec::new(),
            hostname: None,
            udp_nat_type: 0,
            tcp_nat_type: 0,
            // ensure this is updated when the peer_infos/conn_info/foreign_network lock is acquired.
            // else we may assign a older timestamp than iterate time.
            last_update: None,
            version: 0,
            lowertier_version: LOWTIER_VERSION.to_string(),
            feature_flag: None,
            peer_route_id: 0,
            network_length: 24,
            ipv6_addr: None,
            groups: Vec::new(),

            noise_static_pubkey: Vec::new(),
            trusted_credential_pubkeys: Vec::new(),
            multicast_groups: Vec::new(),
            identity_type: PeerIdentityType::Admin as i32,
            bridge_attestation_hmac: Vec::new(),
            bridge_attestation_issued_unix_ms: 0,
            bridge_attestation_expiry_unix_ms: 0,
            relay_link_cost: Vec::new(),
            incarnation_started_unix_ms: 0,
            offline_retention: None,
            delegated_pools: Vec::new(),
            delegated_leases: Vec::new(),
            admin_attestation_signature: Vec::new(),
        }
    }

    /// Creates a new `RoutePeerInfo` instance with updated information from the given context.
    ///
    /// # Parameters
    /// - `my_peer_id`: The unique identifier for the peer.
    /// - `peer_route_id`: The route identifier associated with the peer.
    /// - `global_ctx`: Reference to the global context containing configuration and state.
    ///
    /// # Returns
    /// A new `RoutePeerInfo` instance initialized with values from the provided context and parameters.
    pub fn new_updated_self(
        my_peer_id: PeerId,
        peer_route_id: u64,
        incarnation_started_unix_ms: u64,
        global_ctx: &ArcGlobalCtx,
        delegated_pools: Vec<DelegatedPoolAdvertisement>,
        delegated_leases: Vec<DelegatedLeaseAdvertisement>,
    ) -> Self {
        let stun_info = global_ctx.get_stun_info_collector().get_stun_info();
        let noise_static_pubkey = global_ctx
            .config
            .get_secure_mode()
            .and_then(|cfg| cfg.public_key().ok())
            .map(|pk| pk.as_bytes().to_vec())
            .unwrap_or_default();
        let identity_type = if global_ctx
            .get_hostname()
            .starts_with(PUBLIC_SERVER_HOSTNAME_PREFIX)
        {
            PeerIdentityType::ForeignRelay
        } else if global_ctx.get_network_identity().network_secret.is_some() {
            PeerIdentityType::Admin
        } else {
            PeerIdentityType::Credential
        };
        let mut feature_flag = global_ctx.get_feature_flags();
        feature_flag.is_credential_peer = matches!(identity_type, PeerIdentityType::Credential);
        if matches!(identity_type, PeerIdentityType::ForeignRelay) {
            feature_flag.ethernet_input = false;
            feature_flag.bridge_input = false;
            feature_flag.multicast_membership = false;
        }
        let proxy_cidrs = if matches!(identity_type, PeerIdentityType::ForeignRelay) {
            Vec::new()
        } else {
            global_ctx
                .config
                .get_proxy_cidrs()
                .iter()
                .map(|x| crate::common::config::format_cidr(x.mapped_cidr.unwrap_or(x.cidr)))
                .collect()
        };
        let groups = if matches!(identity_type, PeerIdentityType::ForeignRelay) {
            Vec::new()
        } else {
            global_ctx.get_acl_groups(my_peer_id)
        };
        let mut info = Self {
            peer_id: my_peer_id,
            inst_id: Some(global_ctx.get_id().into()),
            cost: 0,
            ipv4_addr: global_ctx.get_ipv4().map(|x| x.address().into()),
            proxy_cidrs,
            hostname: Some(global_ctx.get_hostname()),
            udp_nat_type: stun_info.udp_nat_type,
            tcp_nat_type: stun_info.tcp_nat_type,

            // these two fields should not participate in comparison.
            last_update: None,
            version: 0,

            lowertier_version: LOWTIER_VERSION.to_string(),
            feature_flag: Some(feature_flag),
            peer_route_id,
            incarnation_started_unix_ms,
            offline_retention: Some(global_ctx.config.get_offline_retention()),
            network_length: global_ctx
                .get_ipv4()
                .map(|x| x.network_length() as u32)
                .unwrap_or(24),

            ipv6_addr: global_ctx.get_ipv6().map(|x| x.into()),
            delegated_pools: if matches!(identity_type, PeerIdentityType::ForeignRelay) {
                Vec::new()
            } else {
                delegated_pools
            },
            delegated_leases: if matches!(identity_type, PeerIdentityType::ForeignRelay) {
                Vec::new()
            } else {
                delegated_leases
            },

            groups,

            noise_static_pubkey,

            // Only admin nodes (holding network_secret) publish trusted credential pubkeys
            trusted_credential_pubkeys: if matches!(identity_type, PeerIdentityType::Admin)
                && let Some(network_secret) = global_ctx.get_network_identity().network_secret
            {
                global_ctx
                    .get_credential_manager()
                    .get_trusted_pubkeys(&network_secret)
            } else {
                Vec::new()
            },

            multicast_groups: if matches!(identity_type, PeerIdentityType::ForeignRelay) {
                Vec::new()
            } else {
                global_ctx
                    .get_multicast_groups()
                    .into_iter()
                    .map(|address| match address {
                        IpAddr::V4(address) => address.octets().to_vec(),
                        IpAddr::V6(address) => address.octets().to_vec(),
                    })
                    .collect()
            },

            identity_type: identity_type as i32,
            relay_link_cost: global_ctx.get_flags().relay_config().link_cost.clone(),

            ..Default::default()
        };
        refresh_local_bridge_attestation(global_ctx, &mut info, None);
        info
    }

    /// Attempts to update the `new` RoutePeerInfo based on the `old` RoutePeerInfo.
    ///
    /// An update is triggered if any fields in `new` differ from `old`, or if the time since
    /// `old.last_update` exceeds the `UPDATE_PEER_INFO_PERIOD`.
    ///
    /// If an update occurs, `new.last_update` is set to the current time and `new.version` is incremented.
    /// Otherwise, `new.last_update` and `new.version` are copied from `old` without modification.
    ///
    /// Returns `true` if an update was performed (fields changed or periodic update required),
    /// or `false` if no update was necessary.
    pub fn try_update_new_peer_info(old: &RoutePeerInfo, new: &mut RoutePeerInfo) -> bool {
        let need_update_periodically = if let Ok(Ok(d)) =
            SystemTime::try_from(old.last_update.unwrap_or_default()).map(|x| x.elapsed())
        {
            d > UPDATE_PEER_INFO_PERIOD
        } else {
            true
        };

        // these two fields should not participate in comparison.
        new.version = old.version;
        new.last_update = old.last_update;

        if *new != *old || need_update_periodically {
            new.version += 1;
            true
        } else {
            false
        }
    }
}

impl From<RoutePeerInfo> for crate::proto::api::instance::Route {
    fn from(val: RoutePeerInfo) -> Self {
        let network_length = if val.network_length == 0 {
            24
        } else {
            val.network_length
        };
        let peer_identity_type =
            PeerIdentityType::try_from(val.identity_type).unwrap_or(PeerIdentityType::SharedNode);

        crate::proto::api::instance::Route {
            peer_id: val.peer_id,
            ipv4_addr: val.ipv4_addr.map(|ipv4_addr| Ipv4Inet {
                address: Some(ipv4_addr),
                network_length,
            }),
            next_hop_peer_id: 0, // next_hop_peer_id is calculated in RouteTable.
            cost: 0,             // cost is calculated in RouteTable.
            path_latency: 0,     // path_latency is calculated in RouteTable.
            proxy_cidrs: val.proxy_cidrs.clone(),
            hostname: val.hostname.unwrap_or_default(),
            stun_info: {
                let mut stun_info = StunInfo::default();
                if let Ok(udp_nat_type) = NatType::try_from(val.udp_nat_type) {
                    stun_info.set_udp_nat_type(udp_nat_type);
                }
                if let Ok(tcp_nat_type) = NatType::try_from(val.tcp_nat_type) {
                    stun_info.set_tcp_nat_type(tcp_nat_type);
                }
                Some(stun_info)
            },
            inst_id: val.inst_id.map(|x| x.to_string()).unwrap_or_default(),
            version: val.lowertier_version,
            feature_flag: val.feature_flag,

            next_hop_peer_id_latency_first: None,
            cost_latency_first: None,
            path_latency_latency_first: None,

            ipv6_addr: val.ipv6_addr,
            delegated_pools: val.delegated_pools,
            delegated_leases: val.delegated_leases,
            next_hop_peer_id_speed_first: None,
            path_delivery_bps_speed_first: None,
            path_latency_speed_first: None,
            path_len_speed_first: None,
            multicast_groups: val.multicast_groups,
            peer_identity_type: peer_identity_type as i32,
            // RoutePeerInfo is wire data. It does not prove the advertised role.
            // Keep the role for display, but fail closed for authority decisions.
            secure_auth_level: SecureAuthLevel::EncryptedUnauthenticated as i32,
            offline_retention: val.offline_retention,
        }
    }
}

type RouteConnBitmap = crate::proto::peer_rpc::RouteConnBitmap;
type RouteConnPeerList = crate::proto::peer_rpc::RouteConnPeerList;
type PeerConnInfo = crate::proto::peer_rpc::route_conn_peer_list::PeerConnInfo;

impl RouteConnBitmap {
    fn get_bit(&self, idx: usize) -> bool {
        let byte_idx = idx / 8;
        let bit_idx = idx % 8;
        let Some(byte) = self.bitmap.get(byte_idx) else {
            return false;
        };
        ((*byte >> bit_idx) & 1) == 1
    }

    fn get_connected_peers(&self, peer_idx: usize) -> BTreeSet<PeerId> {
        let mut connected_peers = BTreeSet::new();
        for (idx, peer_id_version) in self.peer_ids.iter().enumerate() {
            if self.get_bit(peer_idx * self.peer_ids.len() + idx) {
                connected_peers.insert(peer_id_version.peer_id);
            }
        }
        connected_peers
    }
}

fn bitmap_row_edge_count(
    bitmap: &RouteConnBitmap,
    peer_count: usize,
    source_idx: usize,
) -> Option<usize> {
    if peer_count == 0 {
        return Some(0);
    }
    let row_start = source_idx.checked_mul(peer_count)?;
    let row_end = row_start.checked_add(peer_count)?;
    let first_byte = row_start / 8;
    let last_byte = (row_end - 1) / 8;
    let mut count = 0usize;
    for byte_idx in first_byte..=last_byte {
        let mut byte = *bitmap.bitmap.get(byte_idx)?;
        if byte_idx == first_byte {
            byte &= u8::MAX << (row_start % 8);
        }
        if byte_idx == last_byte {
            let valid_bits = ((row_end - 1) % 8) + 1;
            if valid_bits < 8 {
                byte &= (1u8 << valid_bits) - 1;
            }
        }
        count = count.checked_add(byte.count_ones() as usize)?;
    }
    Some(count)
}

fn validate_route_peer_infos(peer_infos: &[RoutePeerInfo]) -> rpc_types::error::Result<()> {
    if peer_infos.len() > MAX_ROUTE_SYNC_PEERS {
        return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
            "route synchronization contains too many peer infos: {}",
            peer_infos.len()
        )));
    }

    let mut peer_ids = HashSet::with_capacity(peer_infos.len());
    let mut credential_bytes = 0usize;
    for peer_info in peer_infos {
        if !peer_ids.insert(peer_info.peer_id) {
            return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                "route synchronization contains duplicate peer id {}",
                peer_info.peer_id
            )));
        }
        if peer_info.groups.len() > MAX_ROUTE_SYNC_GROUPS_PER_PEER {
            return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                "route synchronization peer {} has too many group declarations: {}",
                peer_info.peer_id,
                peer_info.groups.len()
            )));
        }
        if peer_info.multicast_groups.len() > MAX_ROUTE_SYNC_MULTICAST_GROUPS_PER_PEER {
            return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                "route synchronization peer {} has too many multicast groups: {}",
                peer_info.peer_id,
                peer_info.multicast_groups.len()
            )));
        }
        if peer_info.proxy_cidrs.len() > MAX_ROUTE_SYNC_PROXY_CIDRS_PER_PEER {
            return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                "route synchronization peer {} has too many proxy CIDRs: {}",
                peer_info.peer_id,
                peer_info.proxy_cidrs.len()
            )));
        }
        if peer_info
            .proxy_cidrs
            .iter()
            .any(|cidr| cidr.len() > MAX_ROUTE_SYNC_TEXT_BYTES)
        {
            return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                "route synchronization peer {} has an oversized proxy CIDR",
                peer_info.peer_id
            )));
        }
        if peer_info.lowertier_version.len() > MAX_ROUTE_SYNC_TEXT_BYTES
            || peer_info
                .hostname
                .as_ref()
                .is_some_and(|hostname| hostname.len() > MAX_ROUTE_SYNC_TEXT_BYTES)
            || (!peer_info.noise_static_pubkey.is_empty()
                && peer_info.noise_static_pubkey.len() != 32)
            || (!peer_info.bridge_attestation_hmac.is_empty()
                && peer_info.bridge_attestation_hmac.len() != 32)
            || (!peer_info.admin_attestation_signature.is_empty()
                && peer_info.admin_attestation_signature.len() != 64)
            || peer_info.multicast_groups.iter().any(|group| {
                group.len() != std::mem::size_of::<Ipv4Addr>()
                    && group.len() != std::mem::size_of::<Ipv6Addr>()
            })
        {
            return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                "route synchronization peer {} has an invalid bounded field",
                peer_info.peer_id
            )));
        }
        let mut group_names = HashSet::with_capacity(peer_info.groups.len());
        for group in &peer_info.groups {
            if group.group_name.len() > MAX_ROUTE_SYNC_TEXT_BYTES
                || group.group_proof.len() > MAX_ROUTE_SYNC_CREDENTIAL_SIGNATURE_BYTES
            {
                return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                    "route synchronization peer {} has an oversized group proof",
                    peer_info.peer_id
                )));
            }
            if !group_names.insert(group.group_name.as_str()) {
                return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                    "route synchronization peer {} has duplicate group declaration {}",
                    peer_info.peer_id, group.group_name
                )));
            }
        }
        if peer_info.trusted_credential_pubkeys.len() > MAX_ROUTE_SYNC_CREDENTIAL_PROOFS_PER_PEER {
            return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                "route synchronization peer {} has too many credential proofs: {}",
                peer_info.peer_id,
                peer_info.trusted_credential_pubkeys.len()
            )));
        }
        for proof in &peer_info.trusted_credential_pubkeys {
            if proof.credential_hmac.len() != MAX_ROUTE_SYNC_CREDENTIAL_HMAC_BYTES {
                return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                    "route synchronization peer {} has an invalid credential HMAC length",
                    peer_info.peer_id
                )));
            }
            let Some(credential) = proof.credential.as_ref() else {
                return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                    "route synchronization peer {} has a credential proof without a credential",
                    peer_info.peer_id
                )));
            };
            if credential.pubkey.len() != 32
                || credential.root_public_key.len() != 32
                || credential.root_fingerprint.len() != 32
                || credential.certificate_id.len() != ROUTE_CREDENTIAL_ID_BYTES
                || credential.certificate_id.iter().all(|byte| *byte == 0)
                || credential.network_name.len() > MAX_ROUTE_SYNC_TEXT_BYTES
                || credential.role.len() > MAX_ROUTE_SYNC_TEXT_BYTES
                || credential.groups.len() > MAX_ROUTE_SYNC_GROUPS_PER_PEER
                || credential.allowed_proxy_cidrs.len() > MAX_ROUTE_SYNC_PROXY_CIDRS_PER_PEER
                || credential.certificate_signature.len()
                    != MAX_ROUTE_SYNC_CREDENTIAL_SIGNATURE_BYTES
            {
                return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                    "route synchronization peer {} has an invalid credential shape",
                    peer_info.peer_id
                )));
            }
            if credential
                .groups
                .iter()
                .any(|group| group.len() > MAX_ROUTE_SYNC_TEXT_BYTES)
                || credential
                    .allowed_proxy_cidrs
                    .iter()
                    .any(|cidr| cidr.len() > MAX_ROUTE_SYNC_TEXT_BYTES)
            {
                return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                    "route synchronization peer {} has oversized credential metadata",
                    peer_info.peer_id
                )));
            }
            let Some(certificate) = credential.certificate.as_ref() else {
                return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                    "route synchronization peer {} has no credential certificate",
                    peer_info.peer_id
                )));
            };
            if certificate.network_name.len() > MAX_ROUTE_SYNC_TEXT_BYTES
                || certificate.role.len() > MAX_ROUTE_SYNC_TEXT_BYTES
                || certificate.root_public_key.len() != 32
                || certificate.root_fingerprint.len() != 32
                || certificate.subject_x25519_public_key.len() != 32
                || certificate.certificate_id.len() != ROUTE_CREDENTIAL_ID_BYTES
                || certificate.certificate_id.iter().all(|byte| *byte == 0)
                || certificate.groups.len() > MAX_ROUTE_SYNC_GROUPS_PER_PEER
                || certificate.allowed_proxy_cidrs.len() > MAX_ROUTE_SYNC_PROXY_CIDRS_PER_PEER
                || certificate.signature.len() != MAX_ROUTE_SYNC_CREDENTIAL_SIGNATURE_BYTES
                || certificate
                    .groups
                    .iter()
                    .any(|group| group.len() > MAX_ROUTE_SYNC_TEXT_BYTES)
                || certificate
                    .allowed_proxy_cidrs
                    .iter()
                    .any(|cidr| cidr.len() > MAX_ROUTE_SYNC_TEXT_BYTES)
            {
                return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                    "route synchronization peer {} has an invalid credential certificate",
                    peer_info.peer_id
                )));
            }
            let encoded_len = proof.encoded_len();
            if encoded_len > MAX_ROUTE_SYNC_CREDENTIAL_BYTES_PER_PROOF {
                return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                    "route synchronization peer {} has an oversized credential proof",
                    peer_info.peer_id
                )));
            }
            credential_bytes = credential_bytes.checked_add(encoded_len).ok_or_else(|| {
                rpc_types::error::Error::MalformatRpcPacket(
                    "route synchronization credential size overflow".to_string(),
                )
            })?;
            if credential_bytes > MAX_ROUTE_SYNC_CREDENTIAL_BYTES_PER_REQUEST {
                return Err(rpc_types::error::Error::MalformatRpcPacket(
                    "route synchronization credential data is too large".to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_route_conn_info(conn_info: &ConnInfo) -> rpc_types::error::Result<()> {
    match conn_info {
        ConnInfo::ConnBitmap(bitmap) => {
            let peer_count = bitmap.peer_ids.len();
            if peer_count > MAX_ROUTE_SYNC_PEERS {
                return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                    "route synchronization bitmap contains too many peers: {peer_count}"
                )));
            }

            let mut peer_ids = HashSet::with_capacity(peer_count);
            for peer_id in &bitmap.peer_ids {
                if !peer_ids.insert(peer_id.peer_id) {
                    return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                        "route synchronization bitmap contains duplicate peer id {}",
                        peer_id.peer_id
                    )));
                }
            }

            let edge_bits = peer_count.checked_mul(peer_count).ok_or_else(|| {
                rpc_types::error::Error::MalformatRpcPacket(
                    "route synchronization bitmap edge count overflow".to_string(),
                )
            })?;
            let expected_bytes = edge_bits.div_ceil(8);
            if bitmap.bitmap.len() != expected_bytes {
                return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                    "route synchronization bitmap length {} does not match {} peers",
                    bitmap.bitmap.len(),
                    peer_count
                )));
            }

            if let Some(last_byte) = bitmap.bitmap.last()
                && edge_bits % 8 != 0
            {
                let valid_bits = edge_bits % 8;
                let trailing_bits_mask = !((1u8 << valid_bits) - 1);
                if last_byte & trailing_bits_mask != 0 {
                    return Err(rpc_types::error::Error::MalformatRpcPacket(
                        "route synchronization bitmap has set bits outside its peer matrix"
                            .to_string(),
                    ));
                }
            }

            let mut edge_count = 0usize;
            for source_idx in 0..peer_count {
                let source_edge_count = bitmap_row_edge_count(bitmap, peer_count, source_idx)
                    .ok_or_else(|| {
                        rpc_types::error::Error::MalformatRpcPacket(
                            "route synchronization bitmap row offset overflow".to_string(),
                        )
                    })?;
                if source_edge_count > MAX_ROUTE_SYNC_EDGES_PER_SOURCE {
                    return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                        "route synchronization bitmap source {source_idx} has too many edges: {source_edge_count}"
                    )));
                }
                edge_count = edge_count.checked_add(source_edge_count).ok_or_else(|| {
                    rpc_types::error::Error::MalformatRpcPacket(
                        "route synchronization bitmap edge count overflow".to_string(),
                    )
                })?;
                if edge_count > MAX_ROUTE_SYNC_EDGES {
                    return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                        "route synchronization bitmap contains too many edges: {edge_count}"
                    )));
                }
            }
        }
        ConnInfo::ConnPeerList(list) => {
            let source_count = list.peer_conn_infos.len();
            if source_count > MAX_ROUTE_SYNC_PEERS {
                return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                    "route synchronization list contains too many source peers: {source_count}"
                )));
            }

            let mut source_ids = HashSet::with_capacity(source_count);
            let mut node_ids = HashSet::with_capacity(source_count);
            let mut edge_count = 0usize;
            for source in &list.peer_conn_infos {
                let Some(peer_id) = source.peer_id else {
                    return Err(rpc_types::error::Error::MalformatRpcPacket(
                        "route synchronization list has a missing source peer".to_string(),
                    ));
                };
                if !source_ids.insert(peer_id.peer_id) {
                    return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                        "route synchronization list contains duplicate source peer {}",
                        peer_id.peer_id
                    )));
                }
                node_ids.insert(peer_id.peer_id);

                let connected_count = source.connected_peer_ids.len();
                if connected_count > MAX_ROUTE_SYNC_EDGES_PER_SOURCE {
                    return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                        "route synchronization list has too many connected peers for source {}: {}",
                        peer_id.peer_id, connected_count
                    )));
                }
                edge_count = edge_count.checked_add(connected_count).ok_or_else(|| {
                    rpc_types::error::Error::MalformatRpcPacket(
                        "route synchronization list edge count overflow".to_string(),
                    )
                })?;
                if edge_count > MAX_ROUTE_SYNC_EDGES {
                    return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                        "route synchronization list contains too many edges: {edge_count}"
                    )));
                }

                let mut connected_peer_ids = HashSet::with_capacity(connected_count);
                for connected_peer_id in &source.connected_peer_ids {
                    if !connected_peer_ids.insert(*connected_peer_id) {
                        return Err(rpc_types::error::Error::MalformatRpcPacket(
                            "route synchronization list contains duplicate connected peer id"
                                .to_string(),
                        ));
                    }
                    node_ids.insert(*connected_peer_id);
                }
                if node_ids.len() > MAX_ROUTE_SYNC_PEERS {
                    return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                        "route synchronization list contains too many peer ids: {}",
                        node_ids.len()
                    )));
                }
            }
        }
    }

    Ok(())
}

fn validate_route_foreign_network_info(
    foreign_network: &RouteForeignNetworkInfos,
) -> rpc_types::error::Result<()> {
    if foreign_network.infos.len() > MAX_ROUTE_SYNC_FOREIGN_NETWORK_INFOS {
        return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
            "route synchronization contains too many foreign-network records: {}",
            foreign_network.infos.len()
        )));
    }

    let mut keys = HashSet::with_capacity(foreign_network.infos.len());
    let mut foreign_edge_count = 0usize;
    for item in &foreign_network.infos {
        let Some(key) = item.key.as_ref() else {
            return Err(rpc_types::error::Error::MalformatRpcPacket(
                "route synchronization foreign-network record has no key".to_string(),
            ));
        };
        let Some(value) = item.value.as_ref() else {
            return Err(rpc_types::error::Error::MalformatRpcPacket(
                "route synchronization foreign-network record has no value".to_string(),
            ));
        };
        if value.foreign_peer_ids.len() > MAX_ROUTE_SYNC_EDGES_PER_SOURCE {
            return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                "foreign network {} has too many peer ids: {}",
                key.network_name,
                value.foreign_peer_ids.len()
            )));
        }
        foreign_edge_count = foreign_edge_count
            .checked_add(value.foreign_peer_ids.len())
            .ok_or_else(|| {
                rpc_types::error::Error::MalformatRpcPacket(
                    "foreign-network edge count overflow".to_string(),
                )
            })?;
        if foreign_edge_count > MAX_ROUTE_SYNC_EDGES {
            return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                "route synchronization contains too many foreign-network peer edges: {foreign_edge_count}"
            )));
        }
        if !keys.insert((key.peer_id, key.network_name.clone())) {
            return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                "route synchronization contains duplicate foreign-network key {}:{}",
                key.peer_id, key.network_name
            )));
        }
        if key.network_name.len() > MAX_ROUTE_SYNC_TEXT_BYTES
            || (!value.network_secret_digest.is_empty() && value.network_secret_digest.len() != 32)
            || (!value.owner_noise_static_pubkey.is_empty()
                && value.owner_noise_static_pubkey.len() != 32)
        {
            return Err(rpc_types::error::Error::MalformatRpcPacket(
                "route synchronization foreign-network record has an invalid bounded field"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

fn validate_foreign_relay_conn_scope(
    from_peer_id: PeerId,
    conn_info: &ConnInfo,
) -> rpc_types::error::Result<()> {
    let ConnInfo::ConnPeerList(list) = conn_info else {
        return Err(rpc_types::error::Error::MalformatRpcPacket(
            "foreign relay connection topology must use the peer-list encoding".to_string(),
        ));
    };
    if list.peer_conn_infos.len() != 1 {
        return Err(rpc_types::error::Error::MalformatRpcPacket(
            "foreign relay can assert exactly one connection source".to_string(),
        ));
    }
    let Some(source) = list.peer_conn_infos.first() else {
        unreachable!("length was checked above");
    };
    let Some(peer_id) = source.peer_id else {
        return Err(rpc_types::error::Error::MalformatRpcPacket(
            "foreign relay connection source is missing".to_string(),
        ));
    };
    if peer_id.peer_id != from_peer_id {
        return Err(rpc_types::error::Error::MalformatRpcPacket(
            "foreign relay can assert only its own connection adjacency".to_string(),
        ));
    }
    Ok(())
}

/// Enforce the authenticated sender role before expensive generic validation.
///
/// Restricted roles cannot use a valid record to send a larger topology.
fn validate_route_sync_role_shape(
    from_peer_id: PeerId,
    identity_type: PeerIdentityType,
    peer_infos: Option<&[RoutePeerInfo]>,
    conn_info: Option<&ConnInfo>,
    foreign_network: Option<&RouteForeignNetworkInfos>,
) -> rpc_types::error::Result<()> {
    if !matches!(identity_type, PeerIdentityType::Admin) && foreign_network.is_some() {
        return Err(rpc_types::error::Error::MalformatRpcPacket(
            "only an authenticated admin can send foreign-network route data".to_string(),
        ));
    }

    if matches!(
        identity_type,
        PeerIdentityType::SharedNode | PeerIdentityType::Credential
    ) && let Some(peer_infos) = peer_infos
    {
        if peer_infos.len() != 1 {
            return Err(rpc_types::error::Error::MalformatRpcPacket(
                "restricted route sender must send exactly one peer record".to_string(),
            ));
        }
        if peer_infos[0].peer_id != from_peer_id {
            return Err(rpc_types::error::Error::MalformatRpcPacket(
                "restricted route sender can send only its own peer record".to_string(),
            ));
        }
    }

    match identity_type {
        PeerIdentityType::Admin => {}
        PeerIdentityType::ForeignRelay => {
            if let Some(conn_info) = conn_info {
                validate_foreign_relay_conn_scope(from_peer_id, conn_info)?;
            }
        }
        PeerIdentityType::SharedNode => {
            if conn_info.is_some() {
                return Err(rpc_types::error::Error::MalformatRpcPacket(
                    "shared-node senders cannot assert connection topology".to_string(),
                ));
            }
        }
        PeerIdentityType::Credential => {
            if conn_info.is_some() {
                return Err(rpc_types::error::Error::MalformatRpcPacket(
                    "credential senders cannot assert connection topology".to_string(),
                ));
            }
        }
    }

    Ok(())
}

type Error = SyncRouteInfoError;

#[derive(Debug, Clone)]
struct RouteConnInfo {
    connected_peers: BTreeSet<PeerId>,
    version: AtomicVersion,
    last_update: SystemTime,
}

impl Default for RouteConnInfo {
    fn default() -> Self {
        Self {
            connected_peers: BTreeSet::new(),
            version: AtomicVersion::new(),
            last_update: SystemTime::now(),
        }
    }
}

#[derive(Debug, Default)]
struct InterfacePeerSnapshot {
    generation: u64,
    peers: BTreeSet<PeerId>,

    authenticated: BTreeMap<PeerId, InterfacePeerEvidence>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct InterfacePeerEvidence {
    identity_type: Option<PeerIdentityType>,
    public_key: Option<Vec<u8>>,
    secure_auth_level: Option<SecureAuthLevel>,
}

// constructed with all infos synced from all peers.
struct SyncedRouteInfo {
    /// Network identity used to validate every propagated credential certificate.
    network_name: String,
    credential_manager: Arc<crate::peers::credential_manager::CredentialManager>,
    credential_root_public_key: Vec<u8>,
    credential_root_fingerprint: Vec<u8>,
    /// Serializes topology mutations with forwarding-input capture.
    topology_state_lock: std::sync::Mutex<()>,
    process_memory: Arc<ProcessMemoryGovernor>,
    retained_peer_bytes: std::sync::Mutex<HashMap<PeerId, usize>>,
    retained_peer_bytes_total: AtomicUsize,
    peer_infos: RwLock<OrderedHashMap<PeerId, RoutePeerInfo>>,
    // prost doesn't support unknown fields, so we use DynamicMessage to store raw infos and propagate them to other peers.
    raw_peer_infos: DashMap<PeerId, DynamicMessage>,
    conn_map: RwLock<OrderedHashMap<PeerId, RouteConnInfo>>,
    foreign_network: DashMap<ForeignNetworkRouteInfoKey, ForeignNetworkRouteInfoEntry>,
    group_trust_map: DashMap<PeerId, HashMap<String, Vec<u8>>>,
    group_trust_map_cache: DashMap<PeerId, Arc<Vec<String>>>, // cache for group trust map, should sync with group_trust_map

    // Aggregated trusted credential pubkeys from all admin nodes
    // Maps pubkey bytes -> TrustedCredentialPubkey
    trusted_credential_pubkeys: DashMap<Vec<u8>, TrustedCredentialPubkey>,
    // Tracks the currently accepted peer for non-reusable credentials.
    // Maps credential pubkey bytes -> peer_id.
    non_reusable_credential_owners: DashMap<Vec<u8>, PeerId>,
    // Duplicate non-reusable credential peers are kept for route sync and topology
    // reachability, but excluded from forwarding until owner election selects them.
    suppressed_non_reusable_credential_peers: DashMap<PeerId, ()>,
    // Tracks peer records whose current version was learned through a ForeignRelay
    // (which sanitizes trusted_credential_pubkeys, groups, and proxy_cidrs) so an
    // authoritative same-version record from a same-network Admin can replace it.
    sanitized_foreign_peer_infos: DashMap<PeerId, ()>,
    // Local authentication evidence is the only source for propagated Admin keys.
    locally_authenticated_peers: DashMap<PeerId, AuthenticatedRoutePeerEvidence>,

    version: AtomicVersion,
}

impl Debug for SyncedRouteInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncedRouteInfo")
            .field("peer_infos", &self.peer_infos)
            .field("conn_map", &self.conn_map)
            .field("foreign_network", &self.foreign_network)
            .field("group_trust_map", &self.group_trust_map)
            .field("version", &self.version.get())
            .finish()
    }
}

impl SyncedRouteInfo {
    fn topology_state_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.topology_state_lock.lock().unwrap()
    }

    fn direct_live_peers(&self, my_peer_id: PeerId) -> HashSet<PeerId> {
        let mut live: HashSet<PeerId> = self
            .locally_authenticated_peers
            .iter()
            .map(|entry| *entry.key())
            .collect();
        if let Some(my_conn) = self.conn_map.read().get(&my_peer_id) {
            live.extend(my_conn.connected_peers.iter().copied());
        }
        live
    }

    fn set_peer_groups(&self, peer_id: PeerId, groups: HashMap<String, Vec<u8>>) {
        if groups.is_empty() {
            self.group_trust_map.remove(&peer_id);
            self.group_trust_map_cache.remove(&peer_id);
            return;
        }

        let group_names = groups.keys().cloned().collect();
        self.group_trust_map.insert(peer_id, groups);
        self.group_trust_map_cache
            .insert(peer_id, Arc::new(group_names));
    }

    fn get_proof_groups(&self, peer_id: PeerId) -> HashMap<String, Vec<u8>> {
        self.group_trust_map
            .get(&peer_id)
            .map(|groups| {
                groups
                    .iter()
                    .filter(|(_, proof)| !proof.is_empty())
                    .map(|(group, proof)| (group.clone(), proof.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn set_peer_identity(info: &mut RoutePeerInfo, identity_type: PeerIdentityType) {
        let mut feature_flag = info.feature_flag.unwrap_or_default();
        feature_flag.is_credential_peer = matches!(identity_type, PeerIdentityType::Credential);
        info.feature_flag = Some(feature_flag);
        info.identity_type = identity_type as i32;
    }

    fn sanitize_foreign_relay_feature_flag(info: &mut RoutePeerInfo) {
        let mut feature_flag = info.feature_flag.unwrap_or_default();
        feature_flag.ethernet_input = false;
        feature_flag.bridge_input = false;
        feature_flag.multicast_membership = false;
        info.feature_flag = Some(feature_flag);
        info.multicast_groups.clear();
    }

    fn sanitize_untrusted_role_capabilities(
        info: &mut RoutePeerInfo,
        identity_type: PeerIdentityType,
    ) {
        if matches!(identity_type, PeerIdentityType::Admin) {
            return;
        }
        Self::sanitize_foreign_relay_feature_flag(info);
    }

    fn peer_identity_type(info: &RoutePeerInfo) -> Option<PeerIdentityType> {
        PeerIdentityType::try_from(info.identity_type).ok()
    }

    fn is_credential_peer_info(info: &RoutePeerInfo) -> bool {
        matches!(
            Self::peer_identity_type(info),
            Some(PeerIdentityType::Credential)
        )
    }

    fn credential_is_reusable(info: &TrustedCredentialPubkey) -> bool {
        info.reusable.unwrap_or(true)
    }

    fn credential_proof_is_valid(
        &self,
        raw_route_info: Option<&DynamicMessage>,
        proof_idx: usize,
        proof: &TrustedCredentialPubkeyProof,
        network_secret: Option<&str>,
    ) -> bool {
        let Some(secret) = network_secret.filter(|secret| !secret.is_empty()) else {
            // A credential proof has no trust value without the local secret.
            return false;
        };

        raw_route_info
            .and_then(|raw| raw_credential_bytes_from_route_info(raw, proof_idx))
            .map(|raw_credential_bytes| {
                proof.verify_credential_hmac_with_bytes(&raw_credential_bytes, secret)
            })
            .unwrap_or_else(|| proof.verify_credential_hmac(secret))
    }

    fn normalize_credential_policy(
        &self,
        credential: &TrustedCredentialPubkey,
        now: i64,
    ) -> Option<(TrustedCredentialPubkey, Vec<u8>)> {
        let certificate = credential.certificate.as_ref()?;
        if credential.root_public_key != self.credential_root_public_key
            || credential.root_fingerprint != self.credential_root_fingerprint
            || credential.certificate_id.len() != ROUTE_CREDENTIAL_ID_BYTES
            || credential.certificate_id.iter().all(|byte| *byte == 0)
            || certificate.certificate_id != credential.certificate_id
            || certificate.version != credential.credential_version
            || certificate.network_name != credential.network_name
            || certificate.root_public_key != credential.root_public_key
            || certificate.root_fingerprint != credential.root_fingerprint
            || certificate.subject_x25519_public_key != credential.pubkey
            || certificate.expiry_unix != credential.expiry_unix
            || certificate.role != credential.role
            || certificate.groups != credential.groups
            || certificate.allow_relay != credential.allow_relay
            || certificate.allowed_proxy_cidrs != credential.allowed_proxy_cidrs
            || credential.reusable != Some(certificate.reusable)
            || credential.certificate_signature != certificate.signature
        {
            return None;
        }

        // Certificate verification is manager-owned. Route code only checks the
        // duplicate-field invariant and normalizes from the verified certificate.
        crate::peers::credential_manager::CredentialManager::verify_trusted_credential(
            credential,
            &self.network_name,
            Some(&self.credential_root_fingerprint),
            now,
        )
        .ok()?;
        if !credential_is_current(credential, self.credential_manager.as_ref(), now) {
            return None;
        }

        let mut normalized = credential.clone();
        normalized.credential_version = certificate.version;
        normalized.network_name = certificate.network_name.clone();
        normalized.root_public_key = certificate.root_public_key.clone();
        normalized.root_fingerprint = certificate.root_fingerprint.clone();
        normalized.pubkey = certificate.subject_x25519_public_key.clone();
        normalized.certificate_id = certificate.certificate_id.clone();
        normalized.expiry_unix = certificate.expiry_unix;
        normalized.role = certificate.role.clone();
        normalized.groups = certificate.groups.clone();
        normalized.allow_relay = certificate.allow_relay;
        normalized.allowed_proxy_cidrs = certificate.allowed_proxy_cidrs.clone();
        normalized.reusable = Some(certificate.reusable);
        normalized.certificate_signature = certificate.signature.clone();

        let mut identity = vec![1u8];
        identity.extend_from_slice(&certificate.encode_to_vec());
        Some((normalized, identity))
    }

    fn collect_trusted_credentials(
        &self,
        peer_infos: &OrderedHashMap<PeerId, RoutePeerInfo>,
        network_secret: Option<&str>,
        now: i64,
    ) -> (
        HashMap<Vec<u8>, TrustedCredentialPubkey>,
        HashMap<Vec<u8>, crate::common::global_ctx::TrustedKeyMetadata>,
    ) {
        use crate::common::global_ctx::{TrustedKeyMetadata, TrustedKeySource};

        let mut candidates = BTreeMap::<Vec<u8>, (TrustedCredentialPubkey, Vec<u8>, i64)>::new();
        let mut conflicting_pubkeys = HashSet::new();
        let mut global_trusted_keys = HashMap::new();

        for (peer_id, info) in peer_infos.iter() {
            if !self.is_admin_peer(info) {
                continue;
            }

            let locally_authenticated_admin = self
                .locally_authenticated_peers
                .get(peer_id)
                .is_some_and(|evidence| {
                    evidence.identity_type == PeerIdentityType::Admin
                        && evidence.noise_static_pubkey == info.noise_static_pubkey
                        && evidence.validate_for(*peer_id)
                });
            if locally_authenticated_admin {
                global_trusted_keys.insert(
                    info.noise_static_pubkey.clone(),
                    TrustedKeyMetadata {
                        source: TrustedKeySource::RouteSyncNode,
                        expiry_unix: None,
                    },
                );
            }

            let raw_route_info = self.raw_peer_infos.get(peer_id);
            let raw_route_info = raw_route_info.as_deref();

            for (proof_idx, proof) in info.trusted_credential_pubkeys.iter().enumerate() {
                if !self.credential_proof_is_valid(raw_route_info, proof_idx, proof, network_secret)
                {
                    continue;
                }

                let Some(credential) = proof.credential.as_ref() else {
                    continue;
                };
                let Some((credential, certificate_identity)) =
                    self.normalize_credential_policy(credential, now)
                else {
                    continue;
                };
                let certificate_identity = raw_route_info
                    .and_then(|raw| {
                        raw_credential_certificate_bytes_from_route_info(raw, proof_idx)
                    })
                    .map(|raw_certificate| {
                        let mut identity = vec![1u8];
                        identity.extend_from_slice(&raw_certificate);
                        identity
                    })
                    .unwrap_or(certificate_identity);
                let expiry_unix = credential.expiry_unix;
                match candidates.entry(credential.pubkey.clone()) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert((credential, certificate_identity, expiry_unix));
                    }
                    std::collections::btree_map::Entry::Occupied(entry) => {
                        if entry.get().1 != certificate_identity {
                            conflicting_pubkeys.insert(entry.key().clone());
                        }
                    }
                }
            }
        }

        let mut all_trusted = HashMap::new();
        for (pubkey, (credential, _, expiry_unix)) in candidates {
            if conflicting_pubkeys.contains(&pubkey) {
                continue;
            }
            global_trusted_keys.insert(
                pubkey.clone(),
                TrustedKeyMetadata {
                    source: TrustedKeySource::RouteSyncCredential,
                    expiry_unix: Some(expiry_unix),
                },
            );
            all_trusted.insert(pubkey, credential);
        }

        (all_trusted, global_trusted_keys)
    }

    fn replace_trusted_credential_pubkeys(
        &self,
        all_trusted: &HashMap<Vec<u8>, TrustedCredentialPubkey>,
    ) -> (HashSet<Vec<u8>>, bool) {
        let mut prev_trusted = HashSet::with_capacity(self.trusted_credential_pubkeys.len());
        let mut changed = self.trusted_credential_pubkeys.len() != all_trusted.len();
        for entry in self.trusted_credential_pubkeys.iter() {
            if all_trusted.get(entry.key()) != Some(entry.value()) {
                changed = true;
            }
            prev_trusted.insert(entry.key().clone());
        }

        if changed {
            self.trusted_credential_pubkeys.clear();
            for (pubkey, credential) in all_trusted {
                self.trusted_credential_pubkeys
                    .insert(pubkey.clone(), credential.clone());
            }
        }

        (prev_trusted, changed)
    }

    fn collect_non_reusable_credential_owners<F>(
        &self,
        peer_infos: &OrderedHashMap<PeerId, RoutePeerInfo>,
        all_trusted: &HashMap<Vec<u8>, TrustedCredentialPubkey>,
        mut is_peer_active: F,
    ) -> (HashMap<Vec<u8>, PeerId>, BTreeSet<PeerId>)
    where
        F: FnMut(PeerId) -> bool,
    {
        let mut candidates: BTreeMap<Vec<u8>, BTreeSet<PeerId>> = BTreeMap::new();

        for (peer_id, info) in peer_infos.iter() {
            if info.noise_static_pubkey.is_empty() {
                continue;
            }

            let Some(credential) = all_trusted.get(&info.noise_static_pubkey) else {
                continue;
            };
            if Self::credential_is_reusable(credential) {
                continue;
            }
            if !is_peer_active(*peer_id) {
                continue;
            }

            candidates
                .entry(info.noise_static_pubkey.clone())
                .or_default()
                .insert(*peer_id);
        }

        let mut active_owners = HashMap::new();
        let mut duplicate_untrusted_peers = BTreeSet::new();

        for (pubkey, candidate_peer_ids) in candidates {
            let Some(owner_peer_id) = candidate_peer_ids.iter().next().copied() else {
                continue;
            };
            active_owners.insert(pubkey, owner_peer_id);

            duplicate_untrusted_peers.extend(
                candidate_peer_ids
                    .into_iter()
                    .filter(|peer_id| *peer_id != owner_peer_id),
            );
        }

        (active_owners, duplicate_untrusted_peers)
    }

    fn replace_non_reusable_credential_owners(&self, active_owners: HashMap<Vec<u8>, PeerId>) {
        self.non_reusable_credential_owners
            .retain(|pubkey, _| active_owners.contains_key(pubkey));

        for (pubkey, peer_id) in active_owners {
            self.non_reusable_credential_owners.insert(pubkey, peer_id);
        }
    }

    /// Replace the suppression set while the topology lock is already held.
    ///
    /// Credential verification can hold a peer-info read guard while it updates
    /// suppression. The locked helper avoids taking the topology lock twice.
    fn replace_suppressed_non_reusable_credential_peers_locked(
        &self,
        suppressed_peers: BTreeSet<PeerId>,
    ) -> bool {
        let current: BTreeSet<_> = self
            .suppressed_non_reusable_credential_peers
            .iter()
            .map(|entry| *entry.key())
            .collect();
        if current == suppressed_peers {
            return false;
        }

        self.suppressed_non_reusable_credential_peers
            .retain(|peer_id, _| suppressed_peers.contains(peer_id));

        for peer_id in suppressed_peers {
            self.suppressed_non_reusable_credential_peers
                .insert(peer_id, ());
        }

        self.version.inc();
        true
    }

    fn update_credential_groups(
        &self,
        peer_infos: &OrderedHashMap<PeerId, RoutePeerInfo>,
        all_trusted: &HashMap<Vec<u8>, TrustedCredentialPubkey>,
    ) {
        for (_, info) in peer_infos.iter() {
            if info.noise_static_pubkey.is_empty() {
                continue;
            }

            let Some(credential) = all_trusted.get(&info.noise_static_pubkey) else {
                continue;
            };
            let mut group_map = self.get_proof_groups(info.peer_id);
            for group in &credential.groups {
                group_map.entry(group.clone()).or_default();
            }
            self.set_peer_groups(info.peer_id, group_map);
        }
    }

    fn collect_revoked_credential_peers(
        peer_infos: &OrderedHashMap<PeerId, RoutePeerInfo>,
        prev_trusted: &HashSet<Vec<u8>>,
        all_trusted: &HashMap<Vec<u8>, TrustedCredentialPubkey>,
    ) -> BTreeSet<PeerId> {
        let mut untrusted_peers = BTreeSet::new();

        for (peer_id, info) in peer_infos.iter() {
            if info.noise_static_pubkey.is_empty() || info.version == 0 {
                continue;
            }

            if prev_trusted.contains(&info.noise_static_pubkey)
                && !all_trusted.contains_key(&info.noise_static_pubkey)
            {
                untrusted_peers.insert(*peer_id);
            }
        }

        untrusted_peers
    }

    fn remove_peers<I>(&self, peer_ids: I)
    where
        I: IntoIterator<Item = PeerId>,
    {
        let _topology_guard = self.topology_state_lock();
        self.remove_peers_locked(peer_ids);
    }

    /// Remove peers while the topology lock is already held.
    fn remove_peers_locked<I>(&self, peer_ids: I)
    where
        I: IntoIterator<Item = PeerId>,
    {
        let peer_ids: HashSet<_> = peer_ids.into_iter().collect();
        if peer_ids.is_empty() {
            return;
        }

        for peer_id in &peer_ids {
            tracing::warn!(?peer_id, "remove_peer from synced_route_info");
        }

        {
            let mut peer_infos = self.peer_infos.write();
            let mut conn_map = self.conn_map.write();
            for peer_id in &peer_ids {
                peer_infos.remove(peer_id);
                conn_map.remove(peer_id);
            }
        }

        for peer_id in &peer_ids {
            self.raw_peer_infos.remove(peer_id);
            if let Some(bytes) = self.retained_peer_bytes.lock().unwrap().remove(peer_id) {
                self.retained_peer_bytes_total
                    .fetch_sub(bytes, Ordering::AcqRel);
                self.process_memory.release(bytes);
            }
            self.group_trust_map.remove(peer_id);
            self.group_trust_map_cache.remove(peer_id);
            self.sanitized_foreign_peer_infos.remove(peer_id);
        }
        self.foreign_network
            .retain(|k, _| !peer_ids.contains(&k.peer_id));

        shrink_dashmap(&self.raw_peer_infos, None);
        shrink_dashmap(&self.foreign_network, None);
        shrink_dashmap(&self.group_trust_map, None);
        shrink_dashmap(&self.group_trust_map_cache, None);
        shrink_dashmap(&self.sanitized_foreign_peer_infos, None);

        self.version.inc();
    }

    /// Fill missing peer records while the topology lock is already held.
    fn fill_empty_peer_info_locked(&self, peer_ids: &BTreeSet<PeerId>) -> bool {
        let mut need_inc_version = false;
        for peer_id in peer_ids {
            let guard = self.peer_infos.upgradable_read();
            if !guard.contains_key(peer_id) {
                let mut peer_info = RoutePeerInfo::new();
                let mut guard = RwLockUpgradableReadGuard::upgrade(guard);
                peer_info.last_update = Some(Timestamp::now());
                guard.insert(*peer_id, peer_info);
                need_inc_version = true;
            } else {
                drop(guard);
            }

            let guard = self.conn_map.upgradable_read();
            if !guard.contains_key(peer_id) {
                let mut guard = RwLockUpgradableReadGuard::upgrade(guard);
                guard.insert(*peer_id, RouteConnInfo::default());
                need_inc_version = true;
            } else {
                drop(guard);
            }
        }
        need_inc_version
    }

    fn fill_empty_peer_info(&self, peer_ids: &BTreeSet<PeerId>) {
        if self.fill_empty_peer_info_locked(peer_ids) {
            self.version.inc();
        }
    }

    fn get_peer_info_version_with_default(&self, peer_id: PeerId) -> Version {
        self.peer_infos
            .read()
            .get(&peer_id)
            .map(|x| x.version)
            .unwrap_or(0)
    }

    fn check_duplicate_peer_id(
        &self,
        my_peer_id: PeerId,
        my_peer_route_id: u64,
        dst_peer_id: PeerId,
        dst_peer_route_id: Option<u64>,
        info: &RoutePeerInfo,
    ) -> Result<(), Error> {
        // 1. check if we are duplicated.
        if info.peer_id == my_peer_id {
            if info.peer_route_id != my_peer_route_id
                && info.version > self.get_peer_info_version_with_default(info.peer_id)
            {
                return Err(Error::DuplicatePeerId);
            }
        } else if info.peer_id == dst_peer_id {
            let Some(dst_peer_route_id) = dst_peer_route_id else {
                return Ok(());
            };

            if dst_peer_route_id != info.peer_route_id
                && info.version < self.get_peer_info_version_with_default(info.peer_id)
            {
                // if dst peer send to us with lower version info of dst peer, dst peer id is duplicated
                return Err(Error::DuplicatePeerId);
            }
        }

        Ok(())
    }

    /// Check the complete merged route state before any map mutation.
    ///
    /// Per-request limits do not protect state accumulated across updates.
    fn validate_merged_route_state_locked(
        &self,
        peer_infos: &[RoutePeerInfo],
        conn_info: Option<&ConnInfo>,
    ) -> Result<(), Error> {
        let current_peer_infos = self.peer_infos.read();
        let current_conn_map = self.conn_map.read();
        let mut peer_ids = current_peer_infos.keys().copied().collect::<HashSet<_>>();
        let mut merged_conn = current_conn_map
            .iter()
            .map(|(peer_id, info)| (*peer_id, (info.version.get(), info.connected_peers.clone())))
            .collect::<HashMap<PeerId, (Version, BTreeSet<PeerId>)>>();

        for info in peer_infos {
            peer_ids.insert(info.peer_id);
        }

        let mut add_peer_id = |peer_id: PeerId| -> Result<(), Error> {
            peer_ids.insert(peer_id);
            if peer_ids.len() > MAX_ROUTE_SYNC_PEERS {
                return Err(Error::Stopped);
            }
            Ok(())
        };

        if let Some(conn_info) = conn_info {
            match conn_info {
                ConnInfo::ConnBitmap(bitmap) => {
                    for peer_id in &bitmap.peer_ids {
                        add_peer_id(peer_id.peer_id)?;
                    }
                    for (source_idx, peer_id) in bitmap.peer_ids.iter().enumerate() {
                        let connected_peers = bitmap.get_connected_peers(source_idx);
                        for connected_peer_id in &connected_peers {
                            add_peer_id(*connected_peer_id)?;
                        }
                        let should_replace = merged_conn
                            .get(&peer_id.peer_id)
                            .is_none_or(|(version, _)| peer_id.version > *version);
                        if should_replace {
                            merged_conn.insert(peer_id.peer_id, (peer_id.version, connected_peers));
                        }
                    }
                }
                ConnInfo::ConnPeerList(list) => {
                    for source in &list.peer_conn_infos {
                        let Some(peer_id) = source.peer_id else {
                            return Err(Error::Stopped);
                        };
                        add_peer_id(peer_id.peer_id)?;
                        let connected_peers = source
                            .connected_peer_ids
                            .iter()
                            .copied()
                            .collect::<BTreeSet<_>>();
                        for connected_peer_id in &connected_peers {
                            add_peer_id(*connected_peer_id)?;
                        }
                        let should_replace = merged_conn
                            .get(&peer_id.peer_id)
                            .is_none_or(|(version, _)| peer_id.version > *version);
                        if should_replace {
                            merged_conn.insert(peer_id.peer_id, (peer_id.version, connected_peers));
                        }
                    }
                }
            }
        }

        if peer_ids.len() > MAX_ROUTE_SYNC_PEERS {
            return Err(Error::Stopped);
        }
        let mut edge_count = 0usize;
        for (_, (_, connected_peers)) in merged_conn {
            if connected_peers.len() > MAX_ROUTE_SYNC_EDGES_PER_SOURCE {
                return Err(Error::Stopped);
            }
            edge_count = edge_count
                .checked_add(connected_peers.len())
                .ok_or(Error::Stopped)?;
            if edge_count > MAX_ROUTE_SYNC_EDGES {
                return Err(Error::Stopped);
            }
        }
        Ok(())
    }

    fn route_info_upgrades_sanitized_record(old: &RoutePeerInfo, new: &RoutePeerInfo) -> bool {
        old.version == new.version
            && (old.trusted_credential_pubkeys.len() < new.trusted_credential_pubkeys.len()
                || old.groups.len() < new.groups.len()
                || old.proxy_cidrs.len() < new.proxy_cidrs.len()
                || old.multicast_groups.len() < new.multicast_groups.len()
                || old.delegated_pools.len() < new.delegated_pools.len()
                || old.delegated_leases.len() < new.delegated_leases.len())
    }

    fn route_info_missing_local_unsanitized_fields(
        incoming: &RoutePeerInfo,
        local: &RoutePeerInfo,
    ) -> bool {
        incoming.version == local.version
            && (incoming.trusted_credential_pubkeys != local.trusted_credential_pubkeys
                || incoming.groups != local.groups
                || incoming.proxy_cidrs != local.proxy_cidrs
                || incoming.multicast_groups != local.multicast_groups
                || incoming.delegated_pools != local.delegated_pools
                || incoming.delegated_leases != local.delegated_leases
                || incoming.feature_flag != local.feature_flag)
    }

    fn update_peer_infos_locked(
        &self,
        my_peer_id: PeerId,
        my_peer_route_id: u64,
        dst_peer_id: PeerId,
        peer_infos: &[RoutePeerInfo],
        raw_peer_infos: &[DynamicMessage],
        from_foreign_relay: bool,
    ) -> Result<(), Error> {
        if peer_infos.len() != raw_peer_infos.len() {
            return Err(Error::Stopped);
        }
        let direct_live = self.direct_live_peers(my_peer_id);
        let mut superseded_to_remove: HashSet<PeerId> = HashSet::new();
        let mut need_inc_version = false;
        for (idx, route_info) in peer_infos.iter().enumerate() {
            let Some(raw_route_info) = raw_peer_infos.get(idx) else {
                return Err(Error::Stopped);
            };
            let retained_bytes = route_info
                .encoded_len()
                .saturating_add(raw_route_info.encoded_len())
                .saturating_mul(ROUTE_PEER_RETAINED_EXPANSION_FACTOR)
                .saturating_add(ROUTE_PEER_RETAINED_OVERHEAD_BYTES);
            let mut route_info = route_info.clone();
            route_info.normalize_multicast_groups();
            self.check_duplicate_peer_id(
                my_peer_id,
                my_peer_route_id,
                dst_peer_id,
                if route_info.peer_id == dst_peer_id {
                    self.peer_infos
                        .read()
                        .get(&dst_peer_id)
                        .map(|x| x.peer_route_id)
                } else {
                    None
                },
                &route_info,
            )?;

            let Some(peer_id_raw) = raw_route_info
                .get_field_by_name("peer_id")
                .and_then(|field| field.as_u32())
            else {
                return Err(Error::Stopped);
            };
            if peer_id_raw != route_info.peer_id {
                return Err(Error::Stopped);
            }

            let mut guard = self.peer_infos.write();
            if route_info.peer_id != my_peer_id {
                if let Some(me) = guard.get(&my_peer_id) {
                    let same_pubkey = !me.noise_static_pubkey.is_empty()
                        && route_info.noise_static_pubkey == me.noise_static_pubkey;
                    let same_inst_id = route_peer_inst_id(me)
                        .filter(|id| !id.is_nil())
                        .is_some_and(|my_inst| route_peer_inst_id(&route_info) == Some(my_inst));
                    if same_pubkey || same_inst_id {
                        continue;
                    }
                }
                if let Some(inst_id) = route_peer_inst_id(&route_info).filter(|id| !id.is_nil()) {
                    let incoming_rank = (
                        direct_live.contains(&route_info.peer_id),
                        route_info.incarnation_started_unix_ms,
                    );
                    let mut rejected_as_superseded = false;
                    for (existing_id, existing_info) in guard.iter() {
                        if *existing_id != my_peer_id
                            && *existing_id != route_info.peer_id
                            && existing_info.version != 0
                            && route_peer_inst_id(existing_info) == Some(inst_id)
                            && existing_info.noise_static_pubkey == route_info.noise_static_pubkey
                        {
                            let existing_rank = (
                                direct_live.contains(existing_id),
                                existing_info.incarnation_started_unix_ms,
                            );
                            if incoming_rank < existing_rank {
                                rejected_as_superseded = true;
                                break;
                            }
                            if incoming_rank > existing_rank && !direct_live.contains(existing_id) {
                                superseded_to_remove.insert(*existing_id);
                            }
                        }
                    }
                    if rejected_as_superseded {
                        continue;
                    }
                    superseded_to_remove.remove(&route_info.peer_id);
                }
            }
            // time between peers may not be synchronized, so update last_update to local now.
            // note only last_update with larger version will be updated to local saved peer info.
            route_info.last_update = Some(Timestamp::now());
            let should_replace = guard.get(&route_info.peer_id).is_none_or(|old| {
                route_info.version > old.version
                    || (!from_foreign_relay
                        && route_info.version == old.version
                        && (self
                            .sanitized_foreign_peer_infos
                            .contains_key(&route_info.peer_id)
                            || Self::route_info_upgrades_sanitized_record(old, &route_info)))
            });
            if should_replace {
                let old_bytes = self
                    .retained_peer_bytes
                    .lock()
                    .unwrap()
                    .get(&route_info.peer_id)
                    .copied()
                    .unwrap_or_default();
                let added_bytes = retained_bytes.saturating_sub(old_bytes);
                if added_bytes != 0 && !self.process_memory.reserve(added_bytes) {
                    return Err(Error::Stopped);
                }
                self.raw_peer_infos
                    .insert(route_info.peer_id, raw_route_info.clone());
                let peer_id = route_info.peer_id;
                guard.insert(peer_id, route_info);
                if from_foreign_relay {
                    self.sanitized_foreign_peer_infos.insert(peer_id, ());
                } else {
                    self.sanitized_foreign_peer_infos.remove(&peer_id);
                }
                self.retained_peer_bytes
                    .lock()
                    .unwrap()
                    .insert(peer_id, retained_bytes);
                if retained_bytes >= old_bytes {
                    self.retained_peer_bytes_total
                        .fetch_add(retained_bytes - old_bytes, Ordering::AcqRel);
                } else {
                    let released = old_bytes - retained_bytes;
                    self.retained_peer_bytes_total
                        .fetch_sub(released, Ordering::AcqRel);
                    self.process_memory.release(released);
                }
                need_inc_version = true;
            }
        }
        if !superseded_to_remove.is_empty() {
            self.remove_peers_locked(superseded_to_remove);
            need_inc_version = true;
        }
        if need_inc_version {
            self.version.inc();
        }
        Ok(())
    }

    fn update_conn_info_one_peer(
        &self,
        peer_id_version: &PeerIdVersion,
        connected_peers: BTreeSet<PeerId>,
    ) -> bool {
        let mut guard = self.conn_map.write();
        if guard
            .get_mut(&peer_id_version.peer_id)
            .is_none_or(|old| peer_id_version.version > old.version.get())
        {
            guard.insert(
                peer_id_version.peer_id,
                RouteConnInfo {
                    connected_peers,
                    version: peer_id_version.version.into(),
                    last_update: SystemTime::now(),
                },
            );
            return true;
        }

        false
    }

    fn update_conn_info_with_bitmap(&self, conn_bitmap: &RouteConnBitmap) {
        self.fill_empty_peer_info(&conn_bitmap.peer_ids.iter().map(|x| x.peer_id).collect());

        let mut need_inc_version = false;

        for (peer_idx, peer_id_version) in conn_bitmap.peer_ids.iter().enumerate() {
            let connceted_peers = conn_bitmap.get_connected_peers(peer_idx);
            self.fill_empty_peer_info(&connceted_peers);
            need_inc_version |= self.update_conn_info_one_peer(peer_id_version, connceted_peers);
        }
        if need_inc_version {
            self.version.inc();
        }
    }

    fn update_conn_info_with_list(&self, conn_peer_list: &RouteConnPeerList) {
        let mut need_inc_version = false;

        for peer_conn_info in &conn_peer_list.peer_conn_infos {
            let Some(peer_id_version) = peer_conn_info.peer_id else {
                continue;
            };
            let connected_peers: BTreeSet<PeerId> =
                peer_conn_info.connected_peer_ids.iter().copied().collect();

            self.fill_empty_peer_info(&connected_peers);
            need_inc_version |= self.update_conn_info_one_peer(&peer_id_version, connected_peers);
        }
        if need_inc_version {
            self.version.inc();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn update_peer_infos_and_conn_info_with_authority(
        &self,
        my_peer_id: PeerId,
        my_peer_route_id: u64,
        dst_peer_id: PeerId,
        peer_infos: &[RoutePeerInfo],
        raw_peer_infos: &[DynamicMessage],
        conn_info: Option<&ConnInfo>,
        source_has_topology_authority: bool,
    ) -> Result<bool, Error> {
        self.update_peer_infos_and_conn_info_with_authority_and_source(
            my_peer_id,
            my_peer_route_id,
            dst_peer_id,
            peer_infos,
            raw_peer_infos,
            conn_info,
            source_has_topology_authority,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn update_peer_infos_and_conn_info_with_authority_and_source(
        &self,
        my_peer_id: PeerId,
        my_peer_route_id: u64,
        dst_peer_id: PeerId,
        peer_infos: &[RoutePeerInfo],
        raw_peer_infos: &[DynamicMessage],
        conn_info: Option<&ConnInfo>,
        source_has_topology_authority: bool,
        from_foreign_relay: bool,
    ) -> Result<bool, Error> {
        let _topology_guard = self.topology_state_lock();
        self.validate_merged_route_state_locked(peer_infos, conn_info)?;
        let version_before = self.version.get();
        if !source_has_topology_authority && self.conn_map.write().remove(&dst_peer_id).is_some() {
            self.version.inc();
        }
        self.update_peer_infos_locked(
            my_peer_id,
            my_peer_route_id,
            dst_peer_id,
            peer_infos,
            raw_peer_infos,
            from_foreign_relay,
        )?;
        if let Some(conn_info) = conn_info {
            self.update_conn_info_locked(conn_info);
        }
        Ok(self.version.get() != version_before)
    }

    fn update_conn_info_locked(&self, conn_info: &ConnInfo) {
        match conn_info {
            ConnInfo::ConnBitmap(conn_bitmap) => {
                self.update_conn_info_with_bitmap(conn_bitmap);
            }
            ConnInfo::ConnPeerList(conn_peer_list) => {
                self.update_conn_info_with_list(conn_peer_list);
            }
        }
    }

    fn update_foreign_network(&self, foreign_network: &RouteForeignNetworkInfos) -> bool {
        let _topology_guard = self.topology_state_lock();
        let mut changed = false;
        for item in foreign_network.infos.iter().map(Clone::clone) {
            let Some(key) = item.key else {
                continue;
            };
            let Some(mut entry) = item.value else {
                continue;
            };

            entry.foreign_peer_ids.sort_unstable();
            entry.foreign_peer_ids.dedup();
            entry
                .foreign_peer_ids
                .truncate(MAX_ROUTE_SYNC_EDGES_PER_SOURCE);
            if entry.owner_noise_static_pubkey.len() != 32 {
                entry.owner_noise_static_pubkey.clear();
            }
            entry.last_update = Some(Timestamp::now());

            self.foreign_network
                .entry(key.clone())
                .and_modify(|old_entry| {
                    if entry.version > old_entry.version {
                        *old_entry = entry.clone();
                        changed = true;
                    }
                })
                .or_insert_with(|| {
                    changed = true;
                    entry.clone()
                });
        }
        changed
    }

    fn update_my_peer_info(
        &self,
        my_peer_id: PeerId,
        my_peer_route_id: u64,
        my_incarnation_started_unix_ms: u64,
        global_ctx: &ArcGlobalCtx,
        delegated_pools: Vec<DelegatedPoolAdvertisement>,
        delegated_leases: Vec<DelegatedLeaseAdvertisement>,
    ) -> bool {
        let _topology_guard = self.topology_state_lock();
        let mut new = RoutePeerInfo::new_updated_self(
            my_peer_id,
            my_peer_route_id,
            my_incarnation_started_unix_ms,
            global_ctx,
            delegated_pools,
            delegated_leases,
        );
        let mut guard = self.peer_infos.upgradable_read();
        let old = guard.get(&my_peer_id);
        refresh_local_bridge_attestation(global_ctx, &mut new, old);
        let new_version = old.map(|x| x.version).unwrap_or(0) + 1;
        let need_insert_new = if let Some(old) = old {
            RoutePeerInfo::try_update_new_peer_info(old, &mut new)
        } else {
            true
        };

        if need_insert_new {
            let acl_groups = if old.map(|x| x.groups != new.groups).unwrap_or(true) {
                Some(new.groups.clone())
            } else {
                None
            };

            guard.with_upgraded(|peer_infos| {
                new.last_update = Some(Timestamp::now());
                new.version = new_version;
                peer_infos.insert(my_peer_id, new)
            });
            drop(guard);

            if let Some(acl_groups) = acl_groups {
                self.update_my_group_trusts(my_peer_id, &acl_groups);
            }

            self.version.inc();
            true
        } else {
            false
        }
    }

    /// Update local adjacency while the topology lock is already held.
    fn update_my_conn_info_locked(
        &self,
        my_peer_id: PeerId,
        connected_peers: BTreeSet<PeerId>,
    ) -> bool {
        let mut updated = self.fill_empty_peer_info_locked(&connected_peers);

        let guard = self.conn_map.upgradable_read();
        let my_conn_info = guard.get(&my_peer_id);
        let new_version = my_conn_info.map(|x| x.version.get()).unwrap_or(0) + 1;

        if my_conn_info.is_none_or(|old| old.connected_peers != connected_peers) {
            let mut guard = RwLockUpgradableReadGuard::upgrade(guard);
            guard.insert(
                my_peer_id,
                RouteConnInfo {
                    connected_peers,
                    version: new_version.into(),
                    last_update: SystemTime::now(),
                },
            );
            updated = true;
        }
        updated
    }

    fn update_my_foreign_network(
        &self,
        my_peer_id: PeerId,
        foreign_networks: ForeignNetworkRouteInfoMap,
    ) -> bool {
        let _topology_guard = self.topology_state_lock();
        let now = SystemTime::now();
        let now_version = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs() as Version;
        let mut updated = false;
        for mut item in self
            .foreign_network
            .iter_mut()
            .filter(|x| x.key().peer_id == my_peer_id)
        {
            let (key, entry) = item.pair_mut();
            if let Some(mut new_entry) = foreign_networks.get_mut(key) {
                assert!(!new_entry.foreign_peer_ids.is_empty());
                if let Some(is_newer) = is_foreign_network_info_newer(&new_entry, entry) {
                    let need_renew = is_newer
                        || now
                            .duration_since(entry.last_update.unwrap().try_into().unwrap())
                            .unwrap_or(Duration::from_secs(0))
                            > UPDATE_PEER_INFO_PERIOD;
                    if need_renew {
                        new_entry.version = std::cmp::max(new_entry.version + 1, now_version);
                        *entry = new_entry.clone();
                        updated = true;
                    }
                }
                drop(new_entry);
                foreign_networks.remove(key).unwrap();
            } else if !entry.foreign_peer_ids.is_empty() {
                entry.foreign_peer_ids.clear();
                entry.last_update = Some(Timestamp::now());
                entry.version = std::cmp::max(entry.version + 1, now_version);
                updated = true;
            }
        }

        for item in foreign_networks.iter() {
            assert!(!item.value().foreign_peer_ids.is_empty());
            self.foreign_network
                .entry(item.key().clone())
                .and_modify(|old_entry| {
                    if item.value().version > old_entry.version {
                        *old_entry = item.value().clone();
                    }
                })
                .or_insert_with(|| {
                    let mut v = item.value().clone();
                    v.version = now_version;
                    v
                });
            updated = true;
        }

        if updated {
            self.version.inc();
        }

        updated
    }

    fn get_next_last_sync_succ_timestamp(&self) -> SystemTime {
        let _peer_info_lock = self.peer_infos.read();
        let _conn_info_lock = self.conn_map.read();
        // TODO: add conn and foreign network lock

        SystemTime::now()
    }

    fn verify_and_update_group_trusts(
        &self,
        peer_infos: &[RoutePeerInfo],
        local_group_declarations: &[GroupIdentity],
        trust_admin_groups_without_proof: bool,
    ) {
        let local_group_declarations = local_group_declarations
            .iter()
            .map(|g| (g.group_name.as_str(), g.group_secret.as_str()))
            .collect::<std::collections::HashMap<&str, &str>>();

        let verify_groups = |info: &RoutePeerInfo| -> HashMap<String, Vec<u8>> {
            let mut trusted_groups_for_peer: HashMap<String, Vec<u8>> = HashMap::new();

            for group_proof in &info.groups {
                let name = &group_proof.group_name;
                let proof_bytes = group_proof.group_proof.clone();

                if let Some(&local_secret) =
                    local_group_declarations.get(group_proof.group_name.as_str())
                {
                    if group_proof.verify(local_secret, info.peer_id) {
                        trusted_groups_for_peer.insert(name.clone(), proof_bytes);
                    } else {
                        tracing::warn!(
                            peer_id = info.peer_id,
                            group = %group_proof.group_name,
                            "Group proof verification failed"
                        );
                    }
                }
            }

            if trust_admin_groups_without_proof && self.is_locally_authenticated_admin(info) {
                for group_proof in &info.groups {
                    trusted_groups_for_peer
                        .entry(group_proof.group_name.clone())
                        .or_default();
                }
            }

            trusted_groups_for_peer
        };

        for info in peer_infos {
            match self.group_trust_map.entry(info.peer_id) {
                dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                    let trusted_groups_for_peer = verify_groups(info);

                    if trusted_groups_for_peer.is_empty() {
                        entry.remove();
                        self.group_trust_map_cache.remove(&info.peer_id);
                    } else {
                        let group_names = trusted_groups_for_peer.keys().cloned().collect();
                        self.group_trust_map_cache
                            .insert(info.peer_id, Arc::new(group_names));
                        *entry.get_mut() = trusted_groups_for_peer;
                    }
                }
                dashmap::mapref::entry::Entry::Vacant(entry) => {
                    let trusted_groups_for_peer = verify_groups(info);

                    if !trusted_groups_for_peer.is_empty() {
                        let group_names = trusted_groups_for_peer.keys().cloned().collect();
                        self.group_trust_map_cache
                            .insert(info.peer_id, Arc::new(group_names));
                        entry.insert(trusted_groups_for_peer);
                    }
                }
            }
        }
    }

    fn update_my_group_trusts(&self, my_peer_id: PeerId, groups: &[PeerGroupInfo]) {
        let mut my_group_map = HashMap::new();

        for group in groups.iter() {
            my_group_map.insert(group.group_name.clone(), group.group_proof.clone());
        }

        self.set_peer_groups(my_peer_id, my_group_map);
    }

    fn verify_and_update_credential_trusts_with_active_peers_protecting<F>(
        &self,
        network_secret: Option<&str>,
        is_peer_active: F,
        protected_peer_id: Option<PeerId>,
    ) -> (
        Vec<PeerId>,
        HashMap<Vec<u8>, crate::common::global_ctx::TrustedKeyMetadata>,
        bool,
    )
    where
        F: FnMut(PeerId) -> bool,
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let _topology_guard = self.topology_state_lock();
        let peer_infos = self.peer_infos.read();
        let (all_trusted, global_trusted_keys) =
            self.collect_trusted_credentials(&peer_infos, network_secret, now);
        let (prev_trusted, trusted_changed) = self.replace_trusted_credential_pubkeys(&all_trusted);
        let (active_non_reusable_owners, mut duplicate_untrusted_peers) =
            self.collect_non_reusable_credential_owners(&peer_infos, &all_trusted, is_peer_active);
        if let Some(protected_peer_id) = protected_peer_id {
            duplicate_untrusted_peers.remove(&protected_peer_id);
        }
        self.replace_non_reusable_credential_owners(active_non_reusable_owners);
        let suppressed_changed =
            self.replace_suppressed_non_reusable_credential_peers_locked(duplicate_untrusted_peers);
        self.update_credential_groups(&peer_infos, &all_trusted);

        let mut untrusted_peers =
            Self::collect_revoked_credential_peers(&peer_infos, &prev_trusted, &all_trusted);
        if let Some(protected_peer_id) = protected_peer_id {
            untrusted_peers.remove(&protected_peer_id);
        }

        // Remove untrusted peers from peer_infos so they won't appear in route graph
        if !untrusted_peers.is_empty() {
            drop(peer_infos); // release read lock before writing
            for peer_id in &untrusted_peers {
                tracing::warn!(?peer_id, "removing untrusted peer from route info");
            }
            self.remove_peers_locked(untrusted_peers.iter().copied());
        }

        (
            untrusted_peers.into_iter().collect(),
            global_trusted_keys,
            suppressed_changed || trusted_changed,
        )
    }

    fn is_admin_peer(&self, info: &RoutePeerInfo) -> bool {
        if info.version == 0 {
            return false;
        }
        matches!(
            Self::peer_identity_type(info),
            Some(PeerIdentityType::Admin)
        )
    }

    fn is_locally_authenticated_admin(&self, info: &RoutePeerInfo) -> bool {
        self.locally_authenticated_peers
            .get(&info.peer_id)
            .is_some_and(|evidence| {
                evidence.identity_type == PeerIdentityType::Admin
                    && evidence.noise_static_pubkey == info.noise_static_pubkey
                    && evidence.validate_for(info.peer_id)
            })
    }

    fn get_credential_info_by_pubkey(&self, peer_pubkey: &[u8]) -> Option<TrustedCredentialPubkey> {
        if peer_pubkey.is_empty() {
            return None;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|duration| i64::try_from(duration.as_secs()).ok())
            .unwrap_or(i64::MAX);
        self.trusted_credential_pubkeys
            .get(peer_pubkey)
            .map(|r| r.value().clone())
            .and_then(|credential| {
                self.normalize_credential_policy(&credential, now)
                    .map(|(normalized, _)| normalized)
            })
    }
}

type PeerGraph = Graph<PeerId, usize, Directed>;
type SpeedGraph = Graph<PeerId, SpeedEdge, Directed>;

/// Immutable route topology captured from one topology version.
///
/// This value is independent of route-cost measurements. Cost-only rebuilds
/// derive weighted graphs from this committed topology and never read live
/// topology state.
#[derive(Debug, Clone)]
struct TopologyBuildInput {
    version: Version,
    graph: PeerGraph,
    start_node: NodeIndex,
    peer_infos: Arc<HashMap<PeerId, RoutePeerInfo>>,
    conn_map: Arc<HashMap<PeerId, RouteConnBuildInfo>>,
    suppressed_peer_ids: Arc<HashSet<PeerId>>,
    relay_credential_peers: Arc<HashSet<PeerId>>,
    local_proxy_cidrs: Vec<IpCidr>,
}

/// Immutable route input with calculator-specific edge weights.
#[derive(Debug, Clone)]
struct RouteBuildInput {
    version: Version,
    graph: PeerGraph,
    control_graph: PeerGraph,
    speed_graph: SpeedGraph,
    speed_preparation: Option<WidestPathPreparation>,
    start_node: NodeIndex,
    peer_infos: Arc<HashMap<PeerId, RoutePeerInfo>>,
    _conn_map: Arc<HashMap<PeerId, RouteConnBuildInfo>>,
    suppressed_peer_ids: Arc<HashSet<PeerId>>,
    local_proxy_cidrs: Vec<IpCidr>,
}

impl RouteBuildInput {
    fn control_path(
        &self,
        hop_graph: Option<&PeerGraph>,
        destination: PeerId,
        first: PeerId,
        policy: &str,
        threshold: u64,
        budget: &mut usize,
    ) -> Result<Vec<PeerId>, &'static str> {
        let graph = if policy == "hop" {
            hop_graph.unwrap_or(&self.graph)
        } else {
            &self.graph
        };
        *budget = budget
            .checked_sub(graph.node_count().saturating_mul(4))
            .ok_or("The route work budget is exhausted.")?;
        let find = |peer| {
            graph
                .node_references()
                .find(|(_, id)| **id == peer)
                .map(|(node, _)| node)
        };
        let start = find(first).ok_or("The first hop is absent from the captured graph.")?;
        let destination =
            find(destination).ok_or("The destination is absent from the captured graph.")?;
        if first == graph[self.start_node] {
            return Err("The selected first hop is invalid.");
        }
        let mut labels = vec![None; graph.node_count()];
        let mut predecessors = vec![None; graph.node_count()];
        let mut pending = BTreeSet::new();
        labels[start.index()] = Some((0u64, 0u64));
        pending.insert((0u64, 0u64, graph[start], start.index()));
        while let Some((primary, secondary, _, index)) = pending.pop_first() {
            *budget = budget
                .checked_sub(1)
                .ok_or("The route work budget is exhausted.")?;
            if labels[index] != Some((primary, secondary)) {
                continue;
            }
            if index == destination.index() {
                break;
            }
            let node = NodeIndex::new(index);
            let mut relax = |next: NodeIndex, cost: u64| -> Result<(), &'static str> {
                *budget = budget
                    .checked_sub(1)
                    .ok_or("The route work budget is exhausted.")?;
                if cost == u64::MAX {
                    return Ok(());
                }
                if next == self.start_node {
                    return Ok(());
                }
                let quality = if policy == "hop" {
                    (primary.saturating_add(1), secondary.saturating_add(cost))
                } else {
                    (primary.saturating_add(cost), secondary.saturating_add(1))
                };
                if labels[next.index()].is_none_or(|previous| quality < previous) {
                    if let Some(previous) = labels[next.index()] {
                        pending.remove(&(previous.0, previous.1, graph[next], next.index()));
                    }
                    labels[next.index()] = Some(quality);
                    predecessors[next.index()] = Some(node);
                    pending.insert((quality.0, quality.1, graph[next], next.index()));
                }
                Ok(())
            };
            if policy == "goodput" {
                for edge in self.speed_graph.edges(node) {
                    relax(
                        edge.target(),
                        if edge.weight().delivery_bps >= threshold {
                            edge.weight().latency_ms
                        } else {
                            u64::MAX
                        },
                    )?;
                }
            } else {
                for edge in graph.edges(node) {
                    relax(edge.target(), *edge.weight() as u64)?;
                }
            }
        }
        if labels[destination.index()].is_none() {
            return Err("The selected path is unavailable in the captured graph.");
        }
        let mut path = vec![graph[destination]];
        let mut current = destination;
        let mut visited = HashSet::from([self.start_node, destination]);
        while current != start {
            *budget = budget
                .checked_sub(1)
                .ok_or("The route work budget is exhausted.")?;
            current =
                predecessors[current.index()].ok_or("The captured predecessor is unavailable.")?;
            if !visited.insert(current) {
                return Err("The captured predecessor path contains a loop.");
            }
            path.push(graph[current]);
        }
        path.push(graph[self.start_node]);
        path.reverse();
        Ok(path)
    }
}

#[derive(Debug, Clone)]
struct RouteConnBuildInfo {
    connected_peers: BTreeSet<PeerId>,
}

#[derive(Debug)]
struct SharedRouteMaps {
    peer_infos: Arc<HashMap<PeerId, RoutePeerInfo>>,
    suppressed_peer_ids: Arc<HashSet<PeerId>>,
    ipv4_peer_id_map: Arc<HashMap<Ipv4Addr, PeerId>>,
    ipv6_peer_id_map: Arc<HashMap<Ipv6Addr, PeerId>>,
    cidr_peer_id_map: Arc<PrefixMap<Ipv4Cidr, PeerId>>,
    cidr_v6_peer_id_map: Arc<PrefixMap<Ipv6Cidr, PeerId>>,
    service_routes: Arc<ServiceRouteSnapshot>,
    next_hop_map_version: Version,
}

fn add_authorized_relay_reverse_edges(
    graph: &mut PeerGraph,
    peer_id_to_node_index: &HashMap<PeerId, NodeIndex>,
    peer_infos: &HashMap<PeerId, RoutePeerInfo>,
    conn_map: &HashMap<PeerId, RouteConnBuildInfo>,
    relay_credential_peers: &HashSet<PeerId>,
    suppressed_peer_ids: &HashSet<PeerId>,
) {
    for (source_peer_id, source_conn) in conn_map {
        let source_is_admin = peer_infos
            .get(source_peer_id)
            .and_then(|info| PeerIdentityType::try_from(info.identity_type).ok())
            .is_some_and(|identity| matches!(identity, PeerIdentityType::Admin));
        if !source_is_admin {
            continue;
        }
        let Some(source_node) = peer_id_to_node_index.get(source_peer_id) else {
            continue;
        };
        for destination_peer_id in &source_conn.connected_peers {
            if suppressed_peer_ids.contains(destination_peer_id)
                || !relay_credential_peers.contains(destination_peer_id)
            {
                continue;
            }
            let Some(destination_node) = peer_id_to_node_index.get(destination_peer_id) else {
                continue;
            };
            let has_explicit_reverse = conn_map
                .get(destination_peer_id)
                .is_some_and(|connection| connection.connected_peers.contains(source_peer_id));
            if !has_explicit_reverse {
                graph.add_edge(*destination_node, *source_node, 0);
            }
        }
    }
}

impl TopologyBuildInput {
    #[cfg(test)]
    pub(crate) fn check_deny_transit_routes() {
        struct Measurements;
        impl RouteCostCalculatorInterface for Measurements {
            fn calculate_cost(&self, src: PeerId, dst: PeerId) -> i32 {
                if src == 1 && dst == 2 { 50 } else { 1 }
            }
            fn calculate_delivery_bps(&self, _: PeerId, _: PeerId) -> Option<u64> {
                Some(80_000)
            }
        }
        let mut graph = PeerGraph::new();
        let nodes: Vec<_> = (1..=4).map(|peer| graph.add_node(peer)).collect();
        for (src, dst) in [(0, 1), (1, 0), (1, 2), (0, 3), (3, 2)] {
            graph.add_edge(nodes[src], nodes[dst], 1);
        }
        let infos = (1..=4)
            .map(|peer| {
                (
                    peer,
                    RoutePeerInfo {
                        peer_id: peer,
                        noise_static_pubkey: vec![peer as u8; 32],
                        feature_flag: Some(crate::proto::common::PeerFeatureFlag {
                            relay_semantics_v1: true,
                            deny_transit_data: peer == 1 || peer == 2,
                            ..Default::default()
                        }),
                        identity_type: PeerIdentityType::Admin as i32,
                        ..Default::default()
                    },
                )
            })
            .collect();
        let mut topology = Self {
            version: 1,
            graph,
            start_node: nodes[0],
            peer_infos: Arc::new(infos),
            conn_map: Arc::new(HashMap::new()),
            suppressed_peer_ids: Arc::new(HashSet::new()),
            relay_credential_peers: Arc::new(HashSet::new()),
            local_proxy_cidrs: Vec::new(),
        };
        let input = topology.with_measurements(&Measurements, true, true);
        for policy in [
            NextHopPolicy::LeastHop,
            NextHopPolicy::LeastCost,
            NextHopPolicy::MaxGoodput,
        ] {
            let routes = RouteTable::build_next_hop_map_from_input_checked(&input, policy).unwrap();
            assert_eq!(routes[&3].next_hop_peer_id, 4);
            assert_eq!(routes[&2].next_hop_peer_id, 2);
        }
        Arc::make_mut(&mut topology.peer_infos)
            .get_mut(&4)
            .unwrap()
            .feature_flag
            .as_mut()
            .unwrap()
            .deny_transit_data = true;
        let input = topology.with_measurements(&Measurements, true, true);
        for policy in [
            NextHopPolicy::LeastHop,
            NextHopPolicy::LeastCost,
            NextHopPolicy::MaxGoodput,
        ] {
            assert!(
                !RouteTable::build_next_hop_map_from_input_checked(&input, policy)
                    .unwrap()
                    .contains_key(&3)
            );
        }
        assert!(
            RouteTable::build_next_hop_map_from_input_checked(&input, NextHopPolicy::ControlHop)
                .unwrap()
                .contains_key(&3)
        );
    }

    fn capture(my_peer_id: PeerId, my_inst_id: uuid::Uuid, synced_info: &SyncedRouteInfo) -> Self {
        let (version, mut peer_infos, conn_map, suppressed_peer_ids, direct_live_peers) = {
            let _topology_guard = synced_info.topology_state_lock();
            let version = synced_info.version.get();
            let peer_infos = synced_info
                .peer_infos
                .read()
                .iter()
                .filter(|(_, info)| info.version != 0)
                .map(|(peer_id, info)| (*peer_id, info.clone()))
                .collect::<HashMap<_, _>>();
            let conn_map = synced_info
                .conn_map
                .read()
                .iter()
                .map(|(peer_id, info)| {
                    (
                        *peer_id,
                        RouteConnBuildInfo {
                            connected_peers: info.connected_peers.clone(),
                        },
                    )
                })
                .collect::<HashMap<_, _>>();
            let suppressed_peer_ids = synced_info
                .suppressed_non_reusable_credential_peers
                .iter()
                .map(|entry| *entry.key())
                .collect::<HashSet<_>>();
            let mut direct_live_peers: HashSet<PeerId> = synced_info
                .locally_authenticated_peers
                .iter()
                .map(|entry| *entry.key())
                .collect();
            if let Some(my_conn) = conn_map.get(&my_peer_id) {
                direct_live_peers.extend(my_conn.connected_peers.iter().copied());
            }
            (
                version,
                peer_infos,
                conn_map,
                suppressed_peer_ids,
                direct_live_peers,
            )
        };

        let _stale_peers =
            prune_stale_topology_peers(my_peer_id, my_inst_id, &direct_live_peers, &mut peer_infos);

        let relay_credential_peers = peer_infos
            .iter()
            .filter_map(|(peer_id, info)| {
                SyncedRouteInfo::is_credential_peer_info(info)
                    .then(|| synced_info.get_credential_info_by_pubkey(&info.noise_static_pubkey))
                    .flatten()
                    .is_some_and(|credential| credential.allow_relay)
                    .then_some(*peer_id)
            })
            .collect::<HashSet<_>>();
        let relay_credential_peers = Arc::new(relay_credential_peers);
        let peer_infos = Arc::new(peer_infos);
        let conn_map = Arc::new(conn_map);
        let suppressed_peer_ids = Arc::new(suppressed_peer_ids);
        let mut graph = PeerGraph::new();
        let mut peer_id_to_node_index = HashMap::with_capacity(peer_infos.len());
        let mut start_node = NodeIndex::end();

        for (peer_id, info) in peer_infos.iter() {
            let node_idx = graph.add_node(*peer_id);
            peer_id_to_node_index.insert(*peer_id, node_idx);
            if *peer_id == my_peer_id {
                start_node = node_idx;
            }
            debug_assert_ne!(info.version, 0);
        }

        if start_node != NodeIndex::end() {
            for (src_peer_id, src_node_idx) in &peer_id_to_node_index {
                if *src_peer_id != my_peer_id && suppressed_peer_ids.contains(src_peer_id) {
                    continue;
                }
                let Some(connected_peers) = conn_map.get(src_peer_id) else {
                    continue;
                };
                for dst_peer_id in &connected_peers.connected_peers {
                    let Some(dst_node_idx) = peer_id_to_node_index.get(dst_peer_id) else {
                        continue;
                    };
                    // A zero edge is a topology placeholder. The calculator
                    // applies the current directed cost during derivation.
                    graph.add_edge(*src_node_idx, *dst_node_idx, 0);
                }
            }
            add_authorized_relay_reverse_edges(
                &mut graph,
                &peer_id_to_node_index,
                &peer_infos,
                &conn_map,
                &relay_credential_peers,
                &suppressed_peer_ids,
            );
        }

        let local_proxy_cidrs = peer_infos
            .get(&my_peer_id)
            .into_iter()
            .flat_map(|info| &info.proxy_cidrs)
            .filter_map(|cidr| cidr.parse::<IpCidr>().ok())
            .collect();

        Self {
            version,
            graph,
            start_node,
            peer_infos,
            conn_map,
            suppressed_peer_ids,
            relay_credential_peers,
            local_proxy_cidrs,
        }
    }
}

impl TopologyBuildInput {
    /// Capture each calculator measurement once for this immutable topology.
    ///
    /// The caller holds the calculator write guard for this complete capture.
    /// Cost and delivery callbacks can therefore not observe mixed updates.
    fn with_measurements<T: RouteCostCalculatorInterface + ?Sized>(
        &self,
        cost_calc: &T,
        capture_cost: bool,
        capture_delivery: bool,
    ) -> RouteBuildInput {
        let mut graph = if capture_cost {
            self.graph.clone()
        } else {
            PeerGraph::new()
        };
        let mut speed_graph = if capture_delivery {
            SpeedGraph::with_capacity(self.graph.node_count(), self.graph.edge_count())
        } else {
            SpeedGraph::new()
        };
        if capture_delivery {
            for (node, peer_id) in self.graph.node_references() {
                let speed_node = speed_graph.add_node(*peer_id);
                debug_assert_eq!(speed_node, node);
            }
        }
        for edge in self.graph.edge_references() {
            let edge_id = edge.id();
            let src = edge.source();
            let dst = edge.target();
            let src_peer_id = self.graph[src];
            let dst_peer_id = self.graph[dst];
            let source_denies_transit = src != self.start_node
                && self
                    .peer_infos
                    .get(&src_peer_id)
                    .and_then(|info| info.feature_flag)
                    .is_none_or(|flags| flags.deny_transit_data || !flags.relay_semantics_v1);
            // Least-hop and least-cost rebuilds need an edge weight. A
            // delivery-only rebuild still captures cost for speed latency.
            let raw_cost = if capture_cost || capture_delivery {
                cost_calc.calculate_cost(src_peer_id, dst_peer_id).max(0) as usize
            } else {
                1
            };
            let bias = self
                .peer_infos
                .get(&src_peer_id)
                .and_then(|info| {
                    let dst_key = &self.peer_infos.get(&dst_peer_id)?.noise_static_pubkey;
                    info.relay_link_cost
                        .iter()
                        .take(256)
                        .find(|link| {
                            crate::common::control_config::peer_key(&link.peer)
                                .is_ok_and(|key| key.as_slice() == dst_key)
                        })
                        .map(|link| link.bias_ms as usize)
                })
                .unwrap_or(0);
            let effective_cost = raw_cost.saturating_add(bias).min(i32::MAX as usize);
            if capture_cost {
                *graph
                    .edge_weight_mut(edge_id)
                    .expect("topology edge weight") = effective_cost;
            }

            let source_can_publish_delivery = src == self.start_node
                || self
                    .peer_infos
                    .get(&src_peer_id)
                    .and_then(|info| PeerIdentityType::try_from(info.identity_type).ok())
                    .is_some_and(|identity| matches!(identity, PeerIdentityType::Admin))
                || self.relay_credential_peers.contains(&src_peer_id);
            if capture_delivery && source_can_publish_delivery && !source_denies_transit {
                let Some(delivery_bps) = cost_calc.calculate_delivery_bps(src_peer_id, dst_peer_id)
                else {
                    continue;
                };
                if delivery_bps == 0 {
                    continue;
                }
                speed_graph.add_edge(
                    src,
                    dst,
                    SpeedEdge {
                        delivery_bps,
                        latency_ms: effective_cost as u64,
                    },
                );
            }
        }

        let control_graph = self.graph.clone();
        graph.retain_edges(|graph, edge| {
            let (src, _) = graph.edge_endpoints(edge).expect("topology edge");
            src == self.start_node
                || self
                    .peer_infos
                    .get(&graph[src])
                    .and_then(|info| info.feature_flag)
                    .is_some_and(|flags| flags.relay_semantics_v1 && !flags.deny_transit_data)
        });
        let avoid_cost = |src: NodeIndex| {
            usize::from(
                src != self.start_node
                    && self
                        .peer_infos
                        .get(&self.graph[src])
                        .and_then(|info| info.feature_flag)
                        .is_some_and(|flags| flags.avoid_relay_data),
            )
        };
        let avoid_distances = if graph.node_weight(self.start_node).is_some() {
            dijkstra(&graph, self.start_node, None, |edge| {
                avoid_cost(edge.source())
            })
        } else {
            Default::default()
        };
        let permitted = |src: NodeIndex, dst: NodeIndex| {
            avoid_distances
                .get(&src)
                .zip(avoid_distances.get(&dst))
                .is_some_and(|(a, b)| *a + avoid_cost(src) == *b)
        };
        graph.retain_edges(|graph, edge| {
            let (src, dst) = graph.edge_endpoints(edge).expect("data edge");
            permitted(src, dst)
        });
        speed_graph.retain_edges(|graph, edge| {
            let (src, dst) = graph.edge_endpoints(edge).expect("delivery edge");
            permitted(src, dst)
        });
        let speed_preparation =
            capture_delivery.then(|| prepare_widest_path(&speed_graph, self.start_node));

        RouteBuildInput {
            version: self.version,
            graph,
            control_graph,
            speed_graph,
            speed_preparation,
            start_node: self.start_node,
            peer_infos: self.peer_infos.clone(),
            _conn_map: self.conn_map.clone(),
            suppressed_peer_ids: self.suppressed_peer_ids.clone(),
            local_proxy_cidrs: self.local_proxy_cidrs.clone(),
        }
    }
}

#[cfg(test)]
#[test]
fn deny_transit_removes_data_edges_and_preserves_control_routes() {
    TopologyBuildInput::check_deny_transit_routes();
}

#[cfg(test)]
#[test]
fn automatic_routes_prefer_direct_and_fall_back_after_disconnect() {
    struct Measurements {
        direct_delivery: Option<u64>,
    }
    impl RouteCostCalculatorInterface for Measurements {
        fn calculate_cost(&self, src: PeerId, dst: PeerId) -> i32 {
            if (src, dst) == (1, 2) { 50 } else { 1 }
        }
        fn calculate_delivery_bps(&self, src: PeerId, dst: PeerId) -> Option<u64> {
            if (src, dst) == (1, 2) {
                self.direct_delivery
            } else {
                Some(100_000)
            }
        }
    }
    let mut graph = PeerGraph::new();
    let nodes: Vec<_> = (1..=3).map(|peer| graph.add_node(peer)).collect();
    for (src, dst) in [(0, 1), (1, 0), (0, 2), (2, 0), (1, 2), (2, 1)] {
        graph.add_edge(nodes[src], nodes[dst], 1);
    }
    let infos = (1..=3)
        .map(|peer| {
            (
                peer,
                RoutePeerInfo {
                    peer_id: peer,
                    noise_static_pubkey: vec![peer as u8; 32],
                    identity_type: PeerIdentityType::Admin as i32,
                    feature_flag: Some(crate::proto::common::PeerFeatureFlag {
                        relay_semantics_v1: true,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
        })
        .collect();
    let mut topology = TopologyBuildInput {
        version: 1,
        graph,
        start_node: nodes[0],
        peer_infos: Arc::new(infos),
        conn_map: Arc::new(HashMap::new()),
        suppressed_peer_ids: Arc::new(HashSet::new()),
        relay_credential_peers: Arc::new(HashSet::new()),
        local_proxy_cidrs: Vec::new(),
    };
    for direct_delivery in [Some(1_000), None] {
        let input = topology.with_measurements(&Measurements { direct_delivery }, true, true);
        for policy in [
            NextHopPolicy::LeastHop,
            NextHopPolicy::LeastCost,
            NextHopPolicy::MaxGoodput,
        ] {
            let routes =
                RouteTable::build_next_hop_map_from_input_checked(&input, policy.clone()).unwrap();
            assert_eq!(
                routes[&2].next_hop_peer_id, 2,
                "{policy:?}: a live direct edge must beat a faster relay"
            );
            assert_eq!(routes[&2].path_len, 1);
            assert_eq!(routes[&2].path_latency, 50);
            if policy == NextHopPolicy::MaxGoodput {
                assert_eq!(routes[&2].path_delivery_bps, direct_delivery.unwrap_or(0));
            }
        }
    }
    let direct = topology.graph.find_edge(nodes[0], nodes[1]).unwrap();
    topology.graph.remove_edge(direct);
    topology.version += 1;
    let input = topology.with_measurements(
        &Measurements {
            direct_delivery: Some(1_000),
        },
        true,
        true,
    );
    for policy in [
        NextHopPolicy::LeastHop,
        NextHopPolicy::LeastCost,
        NextHopPolicy::MaxGoodput,
    ] {
        let routes =
            RouteTable::build_next_hop_map_from_input_checked(&input, policy.clone()).unwrap();
        assert_eq!(
            routes[&2].next_hop_peer_id, 3,
            "{policy:?}: relay fallback must remain available"
        );
        assert_eq!(routes[&2].path_len, 2);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SpeedEdge {
    delivery_bps: u64,
    latency_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SpeedPath {
    next_hop_peer_id: PeerId,
    quality: RouteQuality,
}

#[derive(Debug, Clone)]
struct WidestPathPreparation {
    capacities: Vec<u64>,
    destinations: Vec<(u64, NodeIndex)>,
    minimum_delivery_bps: Option<u64>,
    active_edge_count: usize,
    // Work charged while computing capacities and destination eligibility.
    capacity_work: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WidestPathWorkError;

#[derive(Debug, Clone, Copy)]
struct WidestPathWorkBudget {
    used: usize,
    limit: usize,
}

impl WidestPathWorkBudget {
    fn with_used(used: usize, limit: usize) -> Result<Self, WidestPathWorkError> {
        if used > limit {
            return Err(WidestPathWorkError);
        }
        Ok(Self { used, limit })
    }

    fn charge(&mut self, amount: usize) -> Result<(), WidestPathWorkError> {
        let next_used = self.used.checked_add(amount).ok_or(WidestPathWorkError)?;
        if next_used > self.limit {
            return Err(WidestPathWorkError);
        }
        self.used = next_used;
        Ok(())
    }
}

fn widest_path_work_limit(
    node_count: usize,
    edge_count: usize,
) -> Result<usize, WidestPathWorkError> {
    let topology_work = node_count
        .checked_add(edge_count)
        .ok_or(WidestPathWorkError)?;
    let destination_work = topology_work
        .checked_mul(node_count.max(1))
        .ok_or(WidestPathWorkError)?;
    topology_work
        .checked_add(destination_work)
        .and_then(|work| work.checked_mul(4))
        .map(|work| work.min(MAX_ROUTE_REBUILD_WORK))
        .ok_or(WidestPathWorkError)
}

#[derive(Debug, Clone, Copy, Default)]
struct WidestPathWorkStats {
    #[cfg(test)]
    sorted_edge_capacity: usize,
    #[cfg(test)]
    activation_rounds: usize,
    #[cfg(test)]
    activated_edges: usize,
    #[cfg(test)]
    label_relaxations: usize,
    #[cfg(test)]
    scanned_edges: usize,
    #[cfg(test)]
    peak_queue_len: usize,
    #[cfg(test)]
    peak_label_count: usize,
    #[cfg(test)]
    peak_active_edges: usize,
    #[cfg(test)]
    peak_active_outer_capacity: usize,
    #[cfg(test)]
    peak_active_inner_capacity: usize,
    #[cfg(test)]
    finalization_visits: usize,
    #[cfg(test)]
    capacity_edge_scans: usize,
    #[cfg(test)]
    threshold_count: usize,
    #[cfg(test)]
    destination_capacity: usize,
    #[cfg(test)]
    peak_newly_reachable: usize,
    #[cfg(test)]
    peak_queue_capacity: usize,
    #[cfg(test)]
    peak_route_count: usize,
    #[cfg(test)]
    peak_route_capacity: usize,
    #[cfg(test)]
    label_capacity: usize,
    #[cfg(test)]
    finalized_capacity: usize,
    #[cfg(test)]
    widest_capacity_capacity: usize,
}

#[cfg(test)]
impl WidestPathWorkStats {}

#[cfg(test)]
type LabelCount = usize;

#[cfg(not(test))]
#[derive(Default)]
struct LabelCount;

fn prepare_widest_path(graph: &SpeedGraph, start: NodeIndex) -> WidestPathPreparation {
    let mut work_stats = WidestPathWorkStats::default();
    prepare_widest_path_with_stats(graph, start, &mut work_stats)
}

fn prepare_widest_path_with_stats(
    graph: &SpeedGraph,
    start: NodeIndex,
    work_stats: &mut WidestPathWorkStats,
) -> WidestPathPreparation {
    let Ok(work_limit) = widest_path_work_limit(graph.node_count(), graph.edge_count()) else {
        return WidestPathPreparation {
            capacities: vec![0; graph.node_count()],
            destinations: Vec::new(),
            minimum_delivery_bps: None,
            active_edge_count: 0,
            capacity_work: usize::MAX,
        };
    };
    let Ok(mut budget) = WidestPathWorkBudget::with_used(0, work_limit) else {
        unreachable!("zero work must fit the route rebuild budget");
    };
    prepare_widest_path_with_budget(graph, start, work_stats, &mut budget).unwrap_or_else(|_| {
        WidestPathPreparation {
            capacities: vec![0; graph.node_count()],
            destinations: Vec::new(),
            minimum_delivery_bps: None,
            active_edge_count: 0,
            capacity_work: usize::MAX,
        }
    })
}

fn prepare_widest_path_with_budget(
    graph: &SpeedGraph,
    start: NodeIndex,
    work_stats: &mut WidestPathWorkStats,
    budget: &mut WidestPathWorkBudget,
) -> Result<WidestPathPreparation, WidestPathWorkError> {
    if graph.node_weight(start).is_none() {
        return Ok(WidestPathPreparation {
            capacities: Vec::new(),
            destinations: Vec::new(),
            minimum_delivery_bps: None,
            active_edge_count: 0,
            capacity_work: 0,
        });
    }

    let mut capacity_work = 0;
    let capacities =
        widest_capacities_checked(graph, start, work_stats, &mut capacity_work, budget)?;
    budget.charge(capacities.len())?;
    capacity_work = capacity_work
        .checked_add(capacities.len())
        .ok_or(WidestPathWorkError)?;
    let mut destinations = capacities
        .iter()
        .enumerate()
        .filter_map(|(index, capacity)| {
            (*capacity > 0 && index != start.index()).then_some((*capacity, NodeIndex::new(index)))
        })
        .collect::<Vec<_>>();
    destinations.sort_unstable_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| left.1.index().cmp(&right.1.index()))
    });
    budget.charge(destinations.len())?;
    capacity_work = capacity_work
        .checked_add(destinations.len())
        .ok_or(WidestPathWorkError)?;
    #[cfg(test)]
    {
        work_stats.destination_capacity = destinations.capacity();
    }
    let minimum_delivery_bps = destinations.last().map(|destination| destination.0);
    let mut active_edge_count = 0;
    if let Some(minimum_delivery_bps) = minimum_delivery_bps {
        for edge in graph.edge_references() {
            budget.charge(1)?;
            capacity_work = capacity_work.checked_add(1).ok_or(WidestPathWorkError)?;
            if edge.weight().delivery_bps >= minimum_delivery_bps
                && capacities[edge.source().index()] >= minimum_delivery_bps
            {
                active_edge_count += 1;
            }
        }
    }
    Ok(WidestPathPreparation {
        capacities,
        destinations,
        minimum_delivery_bps,
        active_edge_count,
        capacity_work,
    })
}

fn widest_path_with_preparation(
    graph: &SpeedGraph,
    start: NodeIndex,
    preparation: &WidestPathPreparation,
    budget: &mut WidestPathWorkBudget,
    work_stats: &mut WidestPathWorkStats,
) -> Result<HashMap<NodeIndex, SpeedPath>, WidestPathWorkError> {
    if graph.node_weight(start).is_none() || preparation.capacities.len() != graph.node_count() {
        return Ok(HashMap::new());
    }
    let Some(minimum_delivery_bps) = preparation.minimum_delivery_bps else {
        return Ok(HashMap::new());
    };
    let destinations = &preparation.destinations;

    // Sort exact capacities once. Equal capacities activate as one round.
    // Disconnected sources and edges below the last required threshold cannot
    // contribute to any destination route, so skip them before sorting.
    let mut edges = Vec::with_capacity(preparation.active_edge_count);
    for edge in graph.edge_references() {
        budget.charge(1)?;
        let delivery_bps = edge.weight().delivery_bps;
        if delivery_bps >= minimum_delivery_bps
            && preparation.capacities[edge.source().index()] >= minimum_delivery_bps
        {
            edges.push((
                delivery_bps,
                edge.source(),
                edge.target(),
                edge.weight().latency_ms,
            ));
        }
    }
    edges.sort_unstable_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| left.1.index().cmp(&right.1.index()))
            .then_with(|| left.2.index().cmp(&right.2.index()))
            .then_with(|| left.3.cmp(&right.3))
    });
    #[cfg(test)]
    {
        work_stats.sorted_edge_capacity = edges.capacity();
    }

    let mut active_edges: Vec<Vec<(NodeIndex, u64)>> =
        (0..graph.node_count()).map(|_| Vec::new()).collect();
    let mut labels = vec![None; graph.node_count()];
    labels[start.index()] = Some((0, 0, graph[start]));
    #[cfg(test)]
    {
        work_stats.peak_active_outer_capacity = active_edges.capacity();
        work_stats.label_capacity = labels.capacity();
    }
    #[cfg(not(test))]
    let mut label_count = LabelCount::default();
    #[cfg(test)]
    let mut label_count: LabelCount = 1;
    let mut finalized = vec![false; graph.node_count()];
    #[cfg(test)]
    {
        work_stats.finalized_capacity = finalized.capacity();
        work_stats.peak_label_count = label_count;
    }
    let mut pending = BTreeSet::new();
    let mut routes = HashMap::new();
    let mut edge_offset = 0_usize;
    let mut destination_offset = 0_usize;

    while destination_offset < destinations.len() {
        #[cfg(test)]
        {
            work_stats.threshold_count += 1;
        }
        let delivery_bps = destinations[destination_offset].0;
        let mut destination_end = destination_offset + 1;
        while destination_end < destinations.len()
            && destinations[destination_end].0 == delivery_bps
        {
            destination_end += 1;
        }

        let activation_start = edge_offset;
        while edge_offset < edges.len() && edges[edge_offset].0 >= delivery_bps {
            let (_, source, target, latency_ms) = edges[edge_offset];
            budget.charge(1)?;
            let active_adjacency = &mut active_edges[source.index()];
            #[cfg(test)]
            let previous_capacity = active_adjacency.capacity();
            active_adjacency.push((target, latency_ms));
            #[cfg(test)]
            {
                work_stats.peak_active_inner_capacity +=
                    active_adjacency.capacity() - previous_capacity;
            }
            edge_offset += 1;
        }
        #[cfg(test)]
        {
            work_stats.activation_rounds += 1;
            work_stats.activated_edges += edge_offset - activation_start;
            work_stats.peak_active_edges = work_stats.peak_active_edges.max(edge_offset);
        }

        // Seed all newly activated edges. Later relaxations scan every active
        // edge, so paths that become reachable in this round propagate fully.
        let mut newly_reachable = 0_usize;
        for &(_, source, target, latency_ms) in &edges[activation_start..edge_offset] {
            let Some(source_label) = labels[source.index()] else {
                continue;
            };
            let candidate =
                speed_path_label(graph, start, source, target, source_label, latency_ms);
            relax_speed_path(
                &mut labels,
                &mut pending,
                target,
                candidate,
                work_stats,
                &mut newly_reachable,
                &mut label_count,
                budget,
            )?;
        }

        while let Some((latency_ms, hops, first_hop_peer_id, node_index)) = pending.pop_first() {
            budget.charge(1)?;
            let node = NodeIndex::new(node_index);
            if labels[node.index()] != Some((latency_ms, hops, first_hop_peer_id)) {
                continue;
            }
            for &(target, edge_latency_ms) in &active_edges[node.index()] {
                budget.charge(1)?;
                #[cfg(test)]
                {
                    work_stats.scanned_edges += 1;
                }
                let candidate = speed_path_label(
                    graph,
                    start,
                    node,
                    target,
                    (latency_ms, hops, first_hop_peer_id),
                    edge_latency_ms,
                );
                relax_speed_path(
                    &mut labels,
                    &mut pending,
                    target,
                    candidate,
                    work_stats,
                    &mut newly_reachable,
                    &mut label_count,
                    budget,
                )?;
            }
        }

        for &(_, node) in &destinations[destination_offset..destination_end] {
            budget.charge(1)?;
            debug_assert!(!finalized[node.index()]);
            let Some((latency_ms, hops, next_hop_peer_id)) = labels[node.index()] else {
                debug_assert!(false, "widest capacity destination must be reachable");
                continue;
            };
            finalized[node.index()] = true;
            #[cfg(test)]
            {
                work_stats.finalization_visits += 1;
            }
            routes.insert(
                node,
                SpeedPath {
                    next_hop_peer_id,
                    quality: RouteQuality {
                        delivery_bps,
                        latency_ms,
                        hops,
                    },
                },
            );
            #[cfg(test)]
            {
                work_stats.peak_route_count = work_stats.peak_route_count.max(routes.len());
                work_stats.peak_route_capacity =
                    work_stats.peak_route_capacity.max(routes.capacity());
            }
        }
        destination_offset = destination_end;
    }

    Ok(routes)
}

fn widest_capacities_checked(
    graph: &SpeedGraph,
    start: NodeIndex,
    work_stats: &mut WidestPathWorkStats,
    capacity_work: &mut usize,
    budget: &mut WidestPathWorkBudget,
) -> Result<Vec<u64>, WidestPathWorkError> {
    #[cfg(not(test))]
    let _ = work_stats;
    let mut capacities = vec![0_u64; graph.node_count()];
    #[cfg(test)]
    {
        work_stats.widest_capacity_capacity = capacities.capacity();
    }
    let mut pending = BTreeSet::new();
    capacities[start.index()] = u64::MAX;
    pending.insert((u64::MAX, start.index()));

    while let Some((capacity, node_index)) = pending.pop_last() {
        budget.charge(1)?;
        *capacity_work = capacity_work.checked_add(1).ok_or(WidestPathWorkError)?;
        let node = NodeIndex::new(node_index);
        if capacities[node.index()] != capacity {
            continue;
        }
        for edge in graph.edges(node) {
            budget.charge(1)?;
            *capacity_work = capacity_work.checked_add(1).ok_or(WidestPathWorkError)?;
            #[cfg(test)]
            {
                work_stats.capacity_edge_scans += 1;
            }
            let target = edge.target();
            let next_capacity = capacity.min(edge.weight().delivery_bps);
            budget.charge(1)?;
            *capacity_work = capacity_work.checked_add(1).ok_or(WidestPathWorkError)?;
            if next_capacity == 0 || capacities[target.index()] >= next_capacity {
                continue;
            }
            if capacities[target.index()] != 0 {
                pending.remove(&(capacities[target.index()], target.index()));
            }
            capacities[target.index()] = next_capacity;
            pending.insert((next_capacity, target.index()));
        }
    }

    Ok(capacities)
}

fn speed_path_label(
    graph: &SpeedGraph,
    start: NodeIndex,
    source: NodeIndex,
    target: NodeIndex,
    source_label: (u64, usize, PeerId),
    edge_latency_ms: u64,
) -> (u64, usize, PeerId) {
    (
        source_label.0.saturating_add(edge_latency_ms),
        source_label.1.saturating_add(1),
        if source == start {
            graph[target]
        } else {
            source_label.2
        },
    )
}

fn relax_speed_path(
    labels: &mut [Option<(u64, usize, PeerId)>],
    pending: &mut BTreeSet<(u64, usize, PeerId, usize)>,
    target: NodeIndex,
    candidate: (u64, usize, PeerId),
    work_stats: &mut WidestPathWorkStats,
    newly_reachable: &mut usize,
    label_count: &mut LabelCount,
    budget: &mut WidestPathWorkBudget,
) -> Result<(), WidestPathWorkError> {
    budget.charge(1)?;
    #[cfg(not(test))]
    let _ = (newly_reachable, label_count);
    #[cfg(not(test))]
    let _ = work_stats;
    if labels[target.index()].is_some_and(|current| current <= candidate) {
        return Ok(());
    }
    let previous = labels[target.index()];
    let was_unreachable = previous.is_none();
    if let Some((latency_ms, hops, first_hop_peer_id)) = previous {
        pending.remove(&(latency_ms, hops, first_hop_peer_id, target.index()));
    }
    labels[target.index()] = Some(candidate);
    if was_unreachable {
        #[cfg(test)]
        {
            *newly_reachable += 1;
            *label_count += 1;
        }
    }
    pending.insert((candidate.0, candidate.1, candidate.2, target.index()));
    #[cfg(test)]
    {
        work_stats.label_relaxations += 1;
        work_stats.peak_queue_len = work_stats.peak_queue_len.max(pending.len());
        work_stats.peak_queue_capacity = work_stats.peak_queue_capacity.max(pending.len());
        work_stats.peak_label_count = work_stats.peak_label_count.max(*label_count);
        work_stats.peak_newly_reachable = work_stats.peak_newly_reachable.max(*newly_reachable);
    }
    Ok(())
}

type NextHopInfo = ForwardingNextHop;
// dst_peer_id -> (next_hop_peer_id, cost, path_len)
type NextHopMap = DashMap<PeerId, NextHopInfo>;

// computed with SyncedRouteInfo. used to get next hop.
#[derive(Debug)]
struct RouteTable {
    peer_infos: DashMap<PeerId, RoutePeerInfo>,
    next_hop_map: NextHopMap,
    suppressed_peer_ids: DashMap<PeerId, ()>,
    ipv4_peer_id_map: DashMap<Ipv4Addr, PeerIdVersion>,
    ipv6_peer_id_map: DashMap<Ipv6Addr, PeerIdVersion>,
    cidr_peer_id_map: ArcSwap<PrefixMap<Ipv4Cidr, PeerIdVersion>>,
    cidr_v6_peer_id_map: ArcSwap<PrefixMap<Ipv6Cidr, PeerIdVersion>>,
    next_hop_map_version: AtomicVersion,
    shared_maps: std::sync::Mutex<Option<Arc<SharedRouteMaps>>>,
}

impl RouteTable {
    fn new() -> Self {
        RouteTable {
            peer_infos: DashMap::new(),
            next_hop_map: DashMap::new(),
            suppressed_peer_ids: DashMap::new(),
            ipv4_peer_id_map: DashMap::new(),
            ipv6_peer_id_map: DashMap::new(),
            cidr_peer_id_map: ArcSwap::new(Arc::new(PrefixMap::new())),
            cidr_v6_peer_id_map: ArcSwap::new(Arc::new(PrefixMap::new())),
            next_hop_map_version: AtomicVersion::new(),
            shared_maps: std::sync::Mutex::new(None),
        }
    }

    fn shared_maps(&self) -> Option<Arc<SharedRouteMaps>> {
        self.shared_maps.lock().unwrap().clone()
    }

    fn clear_for_version(&self, version: Version) {
        self.peer_infos.clear();
        self.next_hop_map.clear();
        self.suppressed_peer_ids.clear();
        self.ipv4_peer_id_map.clear();
        self.ipv6_peer_id_map.clear();
        self.cidr_peer_id_map.store(Arc::new(PrefixMap::new()));
        self.cidr_v6_peer_id_map.store(Arc::new(PrefixMap::new()));
        *self.shared_maps.lock().unwrap() = None;
        self.next_hop_map_version.set_if_larger(version);
    }

    fn get_next_hop(&self, dst_peer_id: PeerId) -> Option<NextHopInfo> {
        if let Some(shared_maps) = self.shared_maps() {
            if shared_maps.suppressed_peer_ids.contains(&dst_peer_id) {
                return None;
            }
        } else if self.suppressed_peer_ids.contains_key(&dst_peer_id) {
            return None;
        }
        self.get_topology_next_hop(dst_peer_id)
    }

    fn get_topology_next_hop(&self, dst_peer_id: PeerId) -> Option<NextHopInfo> {
        let cur_version = self.next_hop_map_version.get();
        self.next_hop_map.get(&dst_peer_id).and_then(|x| {
            if x.version >= cur_version {
                Some(*x)
            } else {
                None
            }
        })
    }

    fn peer_reachable(&self, peer_id: PeerId) -> bool {
        self.get_next_hop(peer_id).is_some()
    }

    fn gen_next_hop_map_with_least_hop(
        &self,
        graph: &PeerGraph,
        start_node: &NodeIndex,
        version: Version,
    ) {
        if graph.node_weight(*start_node).is_none() {
            tracing::warn!(
                ?start_node,
                version,
                "invalid start node for least-hop route rebuild"
            );
            return;
        }
        let normalize_edge_cost = |_: petgraph::graph::EdgeReference<usize>| 1;
        // Calculate the permitted shortest-hop distance once.
        let path_len_map = dijkstra(&graph, *start_node, None, normalize_edge_cost);
        let (costs, next_hops) = dijkstra_with_first_hop_filtered(graph, *start_node, |edge| {
            let source_distance = path_len_map.get(&edge.source())?;
            let target_distance = path_len_map.get(&edge.target())?;
            let hop_cost = normalize_edge_cost(edge);
            (*source_distance + hop_cost == *target_distance).then_some(*edge.weight())
        });
        self.install_weighted_routes(graph, &costs, &next_hops, version);
    }

    fn gen_next_hop_map_with_least_cost(
        &self,
        graph: &PeerGraph,
        start_node: &NodeIndex,
        version: Version,
    ) {
        if graph.node_weight(*start_node).is_none() {
            tracing::warn!(
                ?start_node,
                version,
                "invalid start node for least-cost route rebuild"
            );
            return;
        }
        let (costs, next_hops) = dijkstra_with_first_hop(&graph, *start_node, |e| *e.weight());
        self.install_weighted_routes(graph, &costs, &next_hops, version);
    }

    fn install_weighted_routes(
        &self,
        graph: &PeerGraph,
        costs: &HashMap<NodeIndex, usize>,
        next_hops: &HashMap<NodeIndex, (NodeIndex, usize)>,
        version: Version,
    ) {
        for (dst, (next_hop, path_len)) in next_hops.iter() {
            let info = NextHopInfo {
                next_hop_peer_id: *graph.node_weight(*next_hop).unwrap(),
                path_delivery_bps: 0,
                path_latency: (*costs.get(dst).unwrap()).min(i32::MAX as usize) as i32,
                path_len: { *path_len },
                version,
            };
            let dst_peer_id = *graph.node_weight(*dst).unwrap();
            self.next_hop_map
                .entry(dst_peer_id)
                .and_modify(|x| {
                    if x.version < version {
                        *x = info;
                    }
                })
                .or_insert(info);
        }

        self.next_hop_map_version.set_if_larger(version);
    }

    fn gen_next_hop_map_with_max_goodput_checked(
        &self,
        graph: &SpeedGraph,
        start_node: &NodeIndex,
        version: Version,
        preparation: &WidestPathPreparation,
        budget: &mut WidestPathWorkBudget,
    ) -> Result<(), WidestPathWorkError> {
        if graph.node_weight(*start_node).is_none() {
            tracing::warn!(
                ?start_node,
                version,
                "invalid start node for maximum-goodput route rebuild"
            );
            return Ok(());
        }
        let mut work_stats = WidestPathWorkStats::default();
        let routes =
            widest_path_with_preparation(graph, *start_node, preparation, budget, &mut work_stats)?;
        for (dst, route) in routes {
            let info = NextHopInfo {
                next_hop_peer_id: route.next_hop_peer_id,
                path_delivery_bps: route.quality.delivery_bps,
                path_latency: route.quality.latency_ms.min(i32::MAX as u64) as i32,
                path_len: route.quality.hops,
                version,
            };
            let dst_peer_id = graph[dst];
            self.next_hop_map
                .entry(dst_peer_id)
                .and_modify(|current| {
                    if current.version < version {
                        *current = info;
                    }
                })
                .or_insert(info);
        }

        self.next_hop_map_version.set_if_larger(version);
        Ok(())
    }

    fn build_next_hop_map_from_input_checked(
        input: &RouteBuildInput,
        policy: NextHopPolicy,
    ) -> Result<HashMap<PeerId, NextHopInfo>, WidestPathWorkError> {
        Self::build_automatic_next_hops(input, policy)
    }

    fn build_automatic_next_hops(
        input: &RouteBuildInput,
        policy: NextHopPolicy,
    ) -> Result<HashMap<PeerId, NextHopInfo>, WidestPathWorkError> {
        let workspace = Self::new();
        workspace.next_hop_map_version.set(input.version);
        if input.start_node != NodeIndex::end() {
            match policy {
                NextHopPolicy::ControlHop => {
                    workspace.gen_next_hop_map_with_least_hop(
                        &input.control_graph,
                        &input.start_node,
                        input.version,
                    );
                }
                NextHopPolicy::LeastHop => {
                    if input.graph.node_count() == 0 {
                        return Ok(HashMap::new());
                    }
                    workspace.gen_next_hop_map_with_least_hop(
                        &input.graph,
                        &input.start_node,
                        input.version,
                    )
                }
                NextHopPolicy::LeastCost => {
                    if input.graph.node_count() == 0 {
                        return Ok(HashMap::new());
                    }
                    workspace.gen_next_hop_map_with_least_cost(
                        &input.graph,
                        &input.start_node,
                        input.version,
                    )
                }
                NextHopPolicy::MaxGoodput => {
                    let graph = &input.speed_graph;
                    if graph.node_count() == 0 {
                        return Ok(HashMap::new());
                    }
                    let preparation = input
                        .speed_preparation
                        .as_ref()
                        .ok_or(WidestPathWorkError)?;
                    let work_limit =
                        widest_path_work_limit(graph.node_count(), graph.edge_count())?;
                    let mut budget =
                        WidestPathWorkBudget::with_used(preparation.capacity_work, work_limit)?;
                    workspace.gen_next_hop_map_with_max_goodput_checked(
                        graph,
                        &input.start_node,
                        input.version,
                        preparation,
                        &mut budget,
                    )?;
                }
            }
        }
        let mut routes: HashMap<_, _> = workspace
            .next_hop_map
            .iter()
            .map(|entry| (*entry.key(), *entry.value()))
            .collect();
        if policy != NextHopPolicy::ControlHop && input.start_node != NodeIndex::end() {
            // Automatic policies rank relays only after a direct edge is
            // unavailable. Keep this in the published maps so packet routing,
            // flow pins, route traces and the GUI use the same decision.
            let direct_graph = if input.graph.node_count() > 0 {
                &input.graph
            } else {
                &input.control_graph
            };
            for edge in direct_graph.edges(input.start_node) {
                let destination = direct_graph[edge.target()];
                if input.suppressed_peer_ids.contains(&destination) {
                    continue;
                }
                routes.insert(
                    destination,
                    NextHopInfo {
                        next_hop_peer_id: destination,
                        path_delivery_bps: 0,
                        path_latency: if input.graph.node_count() > 0 {
                            (*edge.weight()).min(i32::MAX as usize) as i32
                        } else {
                            0
                        },
                        path_len: 1,
                        version: input.version,
                    },
                );
            }
            if policy == NextHopPolicy::MaxGoodput {
                for edge in input.speed_graph.edges(input.start_node) {
                    let destination = input.speed_graph[edge.target()];
                    if let Some(route) = routes.get_mut(&destination)
                        && route.next_hop_peer_id == destination
                        && route.path_len == 1
                    {
                        route.path_delivery_bps = edge.weight().delivery_bps;
                        route.path_latency = edge.weight().latency_ms.min(i32::MAX as u64) as i32;
                    }
                }
            }
        }
        Ok(routes)
    }

    fn build_shared_maps(
        my_peer_id: PeerId,
        input: &RouteBuildInput,
        baseline_next_hops: &HashMap<PeerId, NextHopInfo>,
    ) -> Arc<SharedRouteMaps> {
        let is_reachable = |peer_id: PeerId| {
            !input.suppressed_peer_ids.contains(&peer_id)
                && baseline_next_hops
                    .get(&peer_id)
                    .is_some_and(|route| route.version >= input.version)
        };
        let mut peer_infos = HashMap::new();
        let mut ipv4_peer_id_map = HashMap::new();
        let mut ipv6_peer_id_map = HashMap::new();
        let mut cidr_peer_id_map = PrefixMap::new();
        let mut cidr_v6_peer_id_map = PrefixMap::new();
        let mut service_routes = Vec::new();

        for (peer_id, info) in input.peer_infos.iter() {
            if !is_reachable(*peer_id) {
                continue;
            }

            peer_infos.insert(*peer_id, info.clone());
            let peer_id_and_version = PeerIdVersion {
                peer_id: *peer_id,
                version: input.version,
            };
            let is_new_peer_better = |old_peer: &PeerIdVersion| -> bool {
                if peer_id_and_version.version > old_peer.version {
                    return true;
                }
                if peer_id_and_version.peer_id == old_peer.peer_id {
                    return false;
                }
                let new_path_len = baseline_next_hops
                    .get(peer_id)
                    .map(|route| route.path_len)
                    .unwrap_or(usize::MAX);
                let old_path_len = baseline_next_hops
                    .get(&old_peer.peer_id)
                    .map(|route| route.path_len)
                    .unwrap_or(usize::MAX);
                new_path_len < old_path_len
            };

            if let Some(ipv4_addr) = info.ipv4_addr {
                ipv4_peer_id_map
                    .entry(ipv4_addr.into())
                    .and_modify(|value| {
                        if is_new_peer_better(value) {
                            *value = peer_id_and_version;
                        }
                    })
                    .or_insert(peer_id_and_version);
            }

            if let Some(ipv6_addr) = info.ipv6_addr.and_then(|x| x.address) {
                ipv6_peer_id_map
                    .entry(ipv6_addr.into())
                    .and_modify(|value| {
                        if is_new_peer_better(value) {
                            *value = peer_id_and_version;
                        }
                    })
                    .or_insert(peer_id_and_version);
            }

            for lease in &info.delegated_leases {
                let Ok(cidr) = lease.cidr.parse::<IpCidr>() else {
                    continue;
                };
                match cidr {
                    IpCidr::V4(v4) if v4.network_length() == 32 => {
                        ipv4_peer_id_map
                            .entry(v4.first_address())
                            .and_modify(|value| {
                                if is_new_peer_better(value) {
                                    *value = peer_id_and_version;
                                }
                            })
                            .or_insert(peer_id_and_version);
                    }
                    IpCidr::V6(v6) if v6.network_length() == 128 => {
                        ipv6_peer_id_map
                            .entry(v6.first_address())
                            .and_modify(|value| {
                                if is_new_peer_better(value) {
                                    *value = peer_id_and_version;
                                }
                            })
                            .or_insert(peer_id_and_version);
                    }
                    IpCidr::V4(v4) => {
                        service_routes.push(ServiceRoute {
                            prefix: IpCidr::V4(v4),
                            gateway: *peer_id,
                            preference: 120,
                            metric: 0,
                            path_id: u64::from(*peer_id),
                            action: ServiceRouteAction::Forward,
                        });
                        cidr_peer_id_map
                            .entry(v4)
                            .and_modify(|value| {
                                if *peer_id == my_peer_id || is_new_peer_better(value) {
                                    *value = peer_id_and_version;
                                }
                            })
                            .or_insert(peer_id_and_version);
                    }
                    IpCidr::V6(v6) => {
                        service_routes.push(ServiceRoute {
                            prefix: IpCidr::V6(v6),
                            gateway: *peer_id,
                            preference: 120,
                            metric: 0,
                            path_id: u64::from(*peer_id),
                            action: ServiceRouteAction::Forward,
                        });
                        cidr_v6_peer_id_map
                            .entry(v6)
                            .and_modify(|value| {
                                if *peer_id == my_peer_id || is_new_peer_better(value) {
                                    *value = peer_id_and_version;
                                }
                            })
                            .or_insert(peer_id_and_version);
                    }
                }
            }

            for cidr in &info.proxy_cidrs {
                let Ok(cidr) = cidr.parse::<IpCidr>() else {
                    tracing::warn!("invalid proxy cidr: {:?}, from peer: {:?}", cidr, peer_id);
                    continue;
                };

                if *peer_id != my_peer_id
                    && input
                        .local_proxy_cidrs
                        .iter()
                        .any(|local_cidr| cidr_is_subset(&cidr, local_cidr))
                {
                    tracing::debug!(
                        ?peer_id,
                        ?my_peer_id,
                        ?input.local_proxy_cidrs,
                        ?cidr,
                        "skip remote proxy cidr covered by local announced proxy cidr while building route table"
                    );
                    continue;
                }

                service_routes.push(ServiceRoute {
                    prefix: cidr,
                    gateway: *peer_id,
                    preference: 100,
                    metric: 0,
                    path_id: u64::from(*peer_id),
                    action: ServiceRouteAction::Forward,
                });

                match cidr {
                    IpCidr::V4(cidr) => {
                        cidr_peer_id_map
                            .entry(cidr)
                            .and_modify(|value| {
                                if *peer_id == my_peer_id || is_new_peer_better(value) {
                                    *value = peer_id_and_version;
                                }
                            })
                            .or_insert(peer_id_and_version);
                    }
                    IpCidr::V6(cidr) => {
                        cidr_v6_peer_id_map
                            .entry(cidr)
                            .and_modify(|value| {
                                if *peer_id == my_peer_id || is_new_peer_better(value) {
                                    *value = peer_id_and_version;
                                }
                            })
                            .or_insert(peer_id_and_version);
                    }
                }
            }
        }

        let ipv4_peer_id_map = ipv4_peer_id_map
            .into_iter()
            .map(|(address, peer_id)| (address, peer_id.peer_id))
            .collect();
        let ipv6_peer_id_map = ipv6_peer_id_map
            .into_iter()
            .map(|(address, peer_id)| (address, peer_id.peer_id))
            .collect();
        let cidr_peer_id_map = cidr_peer_id_map
            .into_iter()
            .map(|(cidr, peer_id)| (cidr, peer_id.peer_id))
            .collect();
        let cidr_v6_peer_id_map = cidr_v6_peer_id_map
            .into_iter()
            .map(|(cidr, peer_id)| (cidr, peer_id.peer_id))
            .collect();

        Arc::new(SharedRouteMaps {
            peer_infos: Arc::new(peer_infos),
            suppressed_peer_ids: input.suppressed_peer_ids.clone(),
            ipv4_peer_id_map: Arc::new(ipv4_peer_id_map),
            ipv6_peer_id_map: Arc::new(ipv6_peer_id_map),
            cidr_peer_id_map: Arc::new(cidr_peer_id_map),
            cidr_v6_peer_id_map: Arc::new(cidr_v6_peer_id_map),
            service_routes: Arc::new(ServiceRouteSnapshot::from_routes(
                u64::from(input.version),
                service_routes,
            )),
            next_hop_map_version: input.version,
        })
    }

    fn replace_policy(
        &self,
        next_hops: HashMap<PeerId, NextHopInfo>,
        shared_maps: Arc<SharedRouteMaps>,
    ) {
        self.next_hop_map.clear();
        for (peer_id, next_hop) in next_hops {
            self.next_hop_map.insert(peer_id, next_hop);
        }
        self.next_hop_map_version
            .set(shared_maps.next_hop_map_version);
        self.peer_infos.clear();
        self.suppressed_peer_ids.clear();
        self.ipv4_peer_id_map.clear();
        self.ipv6_peer_id_map.clear();
        self.cidr_peer_id_map.store(Arc::new(PrefixMap::new()));
        self.cidr_v6_peer_id_map.store(Arc::new(PrefixMap::new()));
        *self.shared_maps.lock().unwrap() = Some(shared_maps);
    }

    /// Replace one route policy while retaining the shared topology maps.
    ///
    /// Cost and delivery changes do not change peer reachability or proxy maps.
    /// Reusing the shared maps avoids rebuilding and copying unrelated state.
    fn replace_next_hops(&self, next_hops: HashMap<PeerId, NextHopInfo>, version: Version) {
        self.next_hop_map.clear();
        for (peer_id, next_hop) in next_hops {
            self.next_hop_map.insert(peer_id, next_hop);
        }
        self.next_hop_map_version.set(version);
    }

    fn into_snapshot(&self) -> RouteTableSnapshot {
        let shared_maps = self.shared_maps();
        RouteTableSnapshot {
            peer_infos: shared_maps
                .as_ref()
                .map(|maps| maps.peer_infos.clone())
                .unwrap_or_else(|| {
                    Arc::new(
                        self.peer_infos
                            .iter()
                            .map(|entry| (*entry.key(), entry.value().clone()))
                            .collect(),
                    )
                }),
            next_hop_map: Arc::new(
                self.next_hop_map
                    .iter()
                    .map(|entry| (*entry.key(), *entry.value()))
                    .collect(),
            ),
            suppressed_peer_ids: shared_maps
                .as_ref()
                .map(|maps| maps.suppressed_peer_ids.clone())
                .unwrap_or_else(|| {
                    Arc::new(
                        self.suppressed_peer_ids
                            .iter()
                            .map(|entry| *entry.key())
                            .collect(),
                    )
                }),
            ipv4_peer_id_map: shared_maps
                .as_ref()
                .map(|maps| maps.ipv4_peer_id_map.clone())
                .unwrap_or_else(|| {
                    Arc::new(
                        self.ipv4_peer_id_map
                            .iter()
                            .map(|entry| (*entry.key(), entry.value().peer_id))
                            .collect(),
                    )
                }),
            ipv6_peer_id_map: shared_maps
                .as_ref()
                .map(|maps| maps.ipv6_peer_id_map.clone())
                .unwrap_or_else(|| {
                    Arc::new(
                        self.ipv6_peer_id_map
                            .iter()
                            .map(|entry| (*entry.key(), entry.value().peer_id))
                            .collect(),
                    )
                }),
            cidr_peer_id_map: shared_maps
                .as_ref()
                .map(|maps| maps.cidr_peer_id_map.clone())
                .unwrap_or_else(|| {
                    Arc::new(
                        self.cidr_peer_id_map
                            .load()
                            .iter()
                            .map(|(cidr, peer_id)| (*cidr, peer_id.peer_id))
                            .collect(),
                    )
                }),
            cidr_v6_peer_id_map: shared_maps
                .as_ref()
                .map(|maps| maps.cidr_v6_peer_id_map.clone())
                .unwrap_or_else(|| {
                    Arc::new(
                        self.cidr_v6_peer_id_map
                            .load()
                            .iter()
                            .map(|(cidr, peer_id)| (*cidr, peer_id.peer_id))
                            .collect(),
                    )
                }),
            service_routes: shared_maps
                .as_ref()
                .map(|maps| maps.service_routes.clone())
                .unwrap_or_else(|| Arc::new(ServiceRouteSnapshot::default())),
            next_hop_map_version: self.next_hop_map_version.get(),
        }
    }
}

/// Immutable route data used by one forwarding decision.
#[derive(Debug, Clone)]
struct RouteTableSnapshot {
    peer_infos: Arc<HashMap<PeerId, RoutePeerInfo>>,
    next_hop_map: Arc<HashMap<PeerId, NextHopInfo>>,
    suppressed_peer_ids: Arc<HashSet<PeerId>>,
    ipv4_peer_id_map: Arc<HashMap<Ipv4Addr, PeerId>>,
    ipv6_peer_id_map: Arc<HashMap<Ipv6Addr, PeerId>>,
    cidr_peer_id_map: Arc<PrefixMap<Ipv4Cidr, PeerId>>,
    cidr_v6_peer_id_map: Arc<PrefixMap<Ipv6Cidr, PeerId>>,
    service_routes: Arc<ServiceRouteSnapshot>,
    next_hop_map_version: Version,
}

impl RouteTableSnapshot {
    fn get_next_hop(&self, dst_peer_id: PeerId) -> Option<NextHopInfo> {
        if self.suppressed_peer_ids.contains(&dst_peer_id) {
            return None;
        }
        self.get_topology_next_hop(dst_peer_id)
    }

    fn get_topology_next_hop(&self, dst_peer_id: PeerId) -> Option<NextHopInfo> {
        self.next_hop_map
            .get(&dst_peer_id)
            .copied()
            .filter(|route| route.version >= self.next_hop_map_version)
    }

    fn peer_reachable(&self, peer_id: PeerId) -> bool {
        self.get_next_hop(peer_id).is_some()
    }

    fn get_udp_nat_type(&self, peer_id: PeerId) -> Option<NatType> {
        self.peer_infos
            .get(&peer_id)
            .map(|info| NatType::try_from(info.udp_nat_type).unwrap_or_default())
    }

    fn get_peer_id_for_proxy(&self, ip: &IpAddr) -> Option<PeerId> {
        match ip {
            IpAddr::V4(ipv4) => self
                .cidr_peer_id_map
                .get_lpm(&Ipv4Cidr::new(*ipv4, 32).ok()?)
                .map(|entry| *entry.1),
            IpAddr::V6(ipv6) => self
                .cidr_v6_peer_id_map
                .get_lpm(&Ipv6Cidr::new(*ipv6, 128).ok()?)
                .map(|entry| *entry.1),
        }
    }
}

type SessionId = u64;

type AtomicSessionId = atomic_shim::AtomicU64;

struct SessionTask {
    my_peer_id: PeerId,
    task: Arc<std::sync::Mutex<Option<JoinHandle<()>>>>,
}

impl SessionTask {
    fn new(my_peer_id: PeerId) -> Self {
        SessionTask {
            my_peer_id,
            task: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    fn set_task(&self, task: JoinHandle<()>) {
        if let Some(old) = self.task.lock().unwrap().replace(task) {
            old.abort();
        }
    }

    fn is_running(&self) -> bool {
        if let Some(task) = self.task.lock().unwrap().as_ref() {
            !task.is_finished()
        } else {
            false
        }
    }
}

impl Drop for SessionTask {
    fn drop(&mut self) {
        if let Some(task) = self.task.lock().unwrap().take() {
            task.abort();
        }
        tracing::debug!(my_peer_id = self.my_peer_id, "drop SessionTask");
    }
}

impl Debug for SessionTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionTask")
            .field("is_running", &self.is_running())
            .finish()
    }
}

#[derive(Debug)]
struct VersionAndTouchTime {
    version: AtomicVersion,
    touch_time: AtomicCell<Instant>,
}

impl Default for VersionAndTouchTime {
    fn default() -> Self {
        VersionAndTouchTime {
            version: AtomicVersion::new(),
            touch_time: AtomicCell::new(Instant::now()),
        }
    }
}

impl VersionAndTouchTime {
    fn touch(&self) {
        self.touch_time.store(Instant::now());
    }

    fn get(&self) -> Version {
        self.version.get()
    }

    fn set_if_larger(&self, version: Version) {
        self.version.set_if_larger(version);
    }

    fn is_expired(&self) -> bool {
        self.touch_time.load().elapsed() > Duration::from_secs(60)
    }
}

// if we need to sync route info with one peer, we create a SyncRouteSession with that peer.
#[derive(Debug)]
struct SyncRouteSession {
    dst_peer_id: PeerId,
    dst_saved_peer_info_versions: DashMap<PeerId, VersionAndTouchTime>,
    dst_saved_conn_info_version: DashMap<PeerId, VersionAndTouchTime>,
    dst_saved_foreign_network_versions: DashMap<ForeignNetworkRouteInfoKey, VersionAndTouchTime>,

    // we don't want to send unreachable peer infos / conn infos to peer, so we keep track of them.
    unreachable_peers_for_peer_info: parking_lot::Mutex<BTreeSet<PeerId>>,
    unreachable_peers_for_conn_info: parking_lot::Mutex<BTreeSet<PeerId>>,

    last_sync_succ_timestamp: AtomicCell<Option<SystemTime>>,

    my_session_id: AtomicSessionId,
    dst_session_id: AtomicSessionId,

    // every node should have exactly one initator session to one other non-initiator peer.
    we_are_initiator: AtomicBool,
    dst_is_initiator: AtomicBool,

    need_sync_initiator_info: AtomicBool,

    rpc_tx_count: AtomicU32,
    rpc_rx_count: AtomicU32,

    task: SessionTask,

    lock: parking_lot::Mutex<()>,
}

impl SyncRouteSession {
    fn new(my_peer_id: PeerId, dst_peer_id: PeerId) -> Self {
        SyncRouteSession {
            dst_peer_id,
            dst_saved_peer_info_versions: DashMap::new(),
            dst_saved_conn_info_version: DashMap::new(),
            dst_saved_foreign_network_versions: DashMap::new(),

            unreachable_peers_for_peer_info: parking_lot::Mutex::new(BTreeSet::new()),
            unreachable_peers_for_conn_info: parking_lot::Mutex::new(BTreeSet::new()),

            last_sync_succ_timestamp: AtomicCell::new(None),

            my_session_id: AtomicSessionId::new(rand::random()),
            dst_session_id: AtomicSessionId::new(0),

            we_are_initiator: AtomicBool::new(false),
            dst_is_initiator: AtomicBool::new(false),

            need_sync_initiator_info: AtomicBool::new(false),

            rpc_tx_count: AtomicU32::new(0),
            rpc_rx_count: AtomicU32::new(0),

            task: SessionTask::new(my_peer_id),

            lock: parking_lot::Mutex::new(()),
        }
    }

    fn check_saved_peer_info_update_to_date(&self, peer_id: PeerId, version: Version) -> bool {
        if version == 0 || peer_id == self.dst_peer_id {
            // never send version 0 peer info to dst peer.
            return true;
        }
        self.dst_saved_peer_info_versions
            .get(&peer_id)
            .map(|v| {
                v.touch();
                v.get() >= version
            })
            .unwrap_or(false)
    }

    fn check_saved_conn_version_update_to_date(&self, peer_id: PeerId, version: Version) -> bool {
        if version == 0 || peer_id == self.dst_peer_id {
            // never send version 0 conn bitmap to dst peer.
            return true;
        }
        self.dst_saved_conn_info_version
            .get(&peer_id)
            .map(|v| {
                v.touch();
                v.get() >= version
            })
            .unwrap_or(false)
    }

    fn check_saved_foreign_network_version_update_to_date(
        &self,
        foreign_network_key: &ForeignNetworkRouteInfoKey,
        version: Version,
    ) -> bool {
        if version == 0 || foreign_network_key.peer_id == self.dst_peer_id {
            // never send version 0 foreign network to dst peer.
            return true;
        }

        self.dst_saved_foreign_network_versions
            .get(foreign_network_key)
            .map(|x| {
                x.touch();
                x.get() >= version
            })
            .unwrap_or(false)
    }

    fn update_dst_saved_peer_info_version(&self, infos: &[RoutePeerInfo], dst_peer_id: PeerId) {
        for info in infos.iter() {
            if info.peer_id == dst_peer_id {
                // we never send dst peer info to dst peer, so no need to store it.
                continue;
            }

            self.dst_saved_peer_info_versions
                .entry(info.peer_id)
                .or_default()
                .set_if_larger(info.version);
        }
    }

    fn update_dst_saved_conn_bitmap_version(
        &self,
        conn_bitmap: &RouteConnBitmap,
        dst_peer_id: PeerId,
    ) {
        for peer_id_version in conn_bitmap.peer_ids.iter() {
            if peer_id_version.peer_id == dst_peer_id {
                continue;
            }

            self.dst_saved_conn_info_version
                .entry(peer_id_version.peer_id)
                .or_default()
                .set_if_larger(peer_id_version.version);
        }
    }

    fn update_dst_saved_conn_peer_list_version(
        &self,
        conn_peer_list: &RouteConnPeerList,
        dst_peer_id: PeerId,
    ) {
        for peer_conn_info in &conn_peer_list.peer_conn_infos {
            let Some(peer_id_version) = peer_conn_info.peer_id else {
                continue;
            };
            if peer_id_version.peer_id == dst_peer_id {
                continue;
            }

            self.dst_saved_conn_info_version
                .entry(peer_id_version.peer_id)
                .or_default()
                .set_if_larger(peer_id_version.version);
        }
    }

    fn update_dst_saved_conn_info_version(&self, conn_info: &ConnInfo, dst_peer_id: PeerId) {
        match conn_info {
            ConnInfo::ConnBitmap(conn_bitmap) => {
                self.update_dst_saved_conn_bitmap_version(conn_bitmap, dst_peer_id);
            }
            ConnInfo::ConnPeerList(peer_list) => {
                self.update_dst_saved_conn_peer_list_version(peer_list, dst_peer_id);
            }
        }
    }

    fn update_dst_saved_foreign_network_version(
        &self,
        foreign_network: &RouteForeignNetworkInfos,
        dst_peer_id: PeerId,
    ) {
        for item in foreign_network.infos.iter() {
            let (Some(key), Some(value)) = (item.key.as_ref(), item.value.as_ref()) else {
                continue;
            };
            if key.peer_id == dst_peer_id {
                continue;
            }
            self.dst_saved_foreign_network_versions
                .entry(key.clone())
                .or_default()
                .set_if_larger(value.version);
        }
    }

    fn update_initiator_flag(&self, is_initiator: bool) {
        self.we_are_initiator.store(is_initiator, Ordering::Relaxed);
        self.need_sync_initiator_info.store(true, Ordering::Relaxed);
    }

    // return whether session id is updated
    fn update_dst_session_id(&self, session_id: SessionId) {
        if session_id != self.dst_session_id.load(Ordering::Relaxed) {
            tracing::warn!(?self, ?session_id, "session id mismatch, clear saved info.");
            self.dst_session_id.store(session_id, Ordering::Relaxed);
            self.dst_saved_conn_info_version.clear();
            self.dst_saved_peer_info_versions.clear();
            self.dst_saved_foreign_network_versions.clear();

            // update_dst_session_id is always called with session lock held, so clear
            // last_sync_succ_timestamp and unreachable_peers non-atomic is safe.
            self.last_sync_succ_timestamp.store(None);
            self.unreachable_peers_for_peer_info.lock().clear();
            self.unreachable_peers_for_conn_info.lock().clear();
        }
    }

    fn clean_dst_saved_map(&self) {
        self.dst_saved_peer_info_versions
            .retain(|_, v| !v.is_expired());
        self.dst_saved_peer_info_versions.shrink_to_fit();

        self.dst_saved_conn_info_version
            .retain(|_, v| !v.is_expired());
        self.dst_saved_conn_info_version.shrink_to_fit();

        self.dst_saved_foreign_network_versions
            .retain(|_, v| !v.is_expired());
        self.dst_saved_foreign_network_versions.shrink_to_fit();
    }

    fn accept_sync_reply(
        &self,
        request_session: SessionId,
        reply_session: SessionId,
        scanned_through: SystemTime,
    ) -> bool {
        let current_session = self.dst_session_id.load(Ordering::Relaxed);
        if current_session != request_session && current_session != reply_session {
            return false;
        }
        self.update_dst_session_id(reply_session);
        // A new destination session must scan records omitted from the previous request.
        if request_session == reply_session {
            self.update_last_sync_succ_timestamp(scanned_through);
        }
        true
    }

    fn update_last_sync_succ_timestamp(&self, next_last_sync_succ_timestamp: SystemTime) {
        let _ = self.last_sync_succ_timestamp.fetch_update(|x| {
            if x.is_none_or(|old| old < next_last_sync_succ_timestamp) {
                Some(Some(next_last_sync_succ_timestamp))
            } else {
                None
            }
        });
    }

    fn short_debug_string(&self) -> String {
        format!(
            "session_dst_peer: {:?}, my_session_id: {:?}, dst_session_id: {:?}, we_are_initiator: {:?}, dst_is_initiator: {:?}, rpc_tx_count: {:?}, rpc_rx_count: {:?}, task: {:?}",
            self.dst_peer_id,
            self.my_session_id,
            self.dst_session_id,
            self.we_are_initiator,
            self.dst_is_initiator,
            self.rpc_tx_count,
            self.rpc_rx_count,
            self.task
        )
    }
}

impl Drop for SyncRouteSession {
    fn drop(&mut self) {
        tracing::debug!(?self, "drop SyncRouteSession");
    }
}

/// Immutable forwarding state published as one unit.
#[derive(Debug, Clone)]
struct ForwardingSnapshot {
    hop_graph: Option<Arc<PeerGraph>>,
    relay_policy: String,
    route_input: Option<Arc<RouteBuildInput>>,
    route_input_memory: Option<Arc<crate::common::global_ctx::ProcessMemoryPermit>>,
    generation: u64,
    control_hop: Arc<HashMap<PeerId, ForwardingNextHop>>,
    route_table: Arc<RouteTableSnapshot>,
    route_table_with_cost: Arc<RouteTableSnapshot>,
    route_table_with_speed: Arc<RouteTableSnapshot>,
    forwarding_peers: Arc<super::route_trait::ForwardingPeerTable>,
    foreign_network_owner_map: Arc<HashMap<NetworkIdentity, Vec<PeerId>>>,
    foreign_network_my_peer_id_map: Arc<HashMap<(String, PeerId), PeerId>>,
    decision_snapshot: ForwardingDecisionSnapshotHandle,
}

/// Selects the state that a route rebuild must recompute.
///
/// The domains share one immutable publication. Unchanged components remain
/// behind their existing `Arc` values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RouteRebuildDomains {
    topology: bool,
    cost: bool,
    delivery: bool,
    bridge: bool,
    foreign: bool,
}

impl RouteRebuildDomains {
    fn topology() -> Self {
        Self {
            topology: true,
            cost: true,
            delivery: true,
            bridge: true,
            foreign: true,
        }
    }

    fn cost_and_delivery() -> Self {
        Self {
            cost: true,
            delivery: true,
            ..Self::default()
        }
    }

    fn cost() -> Self {
        Self {
            cost: true,
            ..Self::default()
        }
    }

    fn delivery() -> Self {
        Self {
            delivery: true,
            ..Self::default()
        }
    }

    fn bridge() -> Self {
        Self {
            bridge: true,
            ..Self::default()
        }
    }

    fn foreign() -> Self {
        Self {
            foreign: true,
            ..Self::default()
        }
    }

    fn needs_route_input(self) -> bool {
        self.topology || self.cost || self.delivery
    }

    fn needs_publication(self) -> bool {
        self.topology || self.cost || self.delivery || self.bridge || self.foreign
    }

    fn bits(self) -> u8 {
        u8::from(self.topology)
            | u8::from(self.cost) << 1
            | u8::from(self.delivery) << 2
            | u8::from(self.bridge) << 3
            | u8::from(self.foreign) << 4
    }

    fn from_bits(bits: u8) -> Self {
        Self {
            topology: bits & 1 != 0,
            cost: bits & (1 << 1) != 0,
            delivery: bits & (1 << 2) != 0,
            bridge: bits & (1 << 3) != 0,
            foreign: bits & (1 << 4) != 0,
        }
    }
}

#[derive(Debug, Default)]
struct RouteRebuildWorkCounters {
    topology_rebuilds: AtomicU64,
    least_hop_rebuilds: AtomicU64,
    least_cost_rebuilds: AtomicU64,
    max_goodput_rebuilds: AtomicU64,
    owner_map_rebuilds: AtomicU64,
    bridge_refreshes: AtomicU64,
    snapshot_publications: AtomicU64,
}

struct PeerRouteServiceImpl {
    my_peer_id: PeerId,
    my_peer_route_id: u64,
    my_incarnation_started_unix_ms: u64,
    global_ctx: ArcGlobalCtx,
    sessions: DashMap<PeerId, Arc<SyncRouteSession>>,

    // Keep one shared interface handle. Clone the handle before every await.
    interface: Mutex<Option<Arc<dyn RouteInterface + Send + Sync>>>,
    publish_interface: std::sync::RwLock<Option<Arc<dyn RouteInterface + Send + Sync>>>,

    cost_calculator: std::sync::RwLock<Option<RouteCostCalculator>>,
    route_table: RouteTable,
    route_table_with_cost: RouteTable,
    route_table_with_speed: RouteTable,
    control_hop: std::sync::Mutex<Arc<HashMap<PeerId, ForwardingNextHop>>>,
    committed_topology: std::sync::Mutex<Option<Arc<TopologyBuildInput>>>,
    forwarding_snapshot: ArcSwap<ForwardingSnapshot>,
    forwarding_snapshot_source: std::sync::RwLock<Option<ForwardingDecisionSnapshotSource>>,
    next_forwarding_generation: AtomicU64,
    route_rebuild_lock: std::sync::Mutex<()>,
    pending_route_rebuilds: AtomicU8,
    route_rebuild_notify: Notify,
    authenticated_peers: DashMap<PeerId, AuthenticatedPeerInfo>,
    verified_bridge_attestations: DashMap<PeerId, VerifiedBridgeAttestation>,
    bridge_attestation_next_deadline: std::sync::Mutex<Option<Instant>>,
    foreign_network_owner_map: DashMap<NetworkIdentity, Vec<PeerId>>,
    foreign_network_my_peer_id_map: DashMap<(String, PeerId), PeerId>,
    synced_route_info: SyncedRouteInfo,
    delegation_service: std::sync::Mutex<Weak<SubnetDelegationService>>,
    self_delegated_pools: std::sync::Mutex<Vec<DelegatedPoolAdvertisement>>,
    self_delegated_leases: std::sync::Mutex<Vec<DelegatedLeaseAdvertisement>>,
    cached_interface_peer_snapshot: std::sync::Mutex<Arc<InterfacePeerSnapshot>>,
    interface_peers_generation: AtomicU64,
    applied_interface_peers_generation: AtomicU64,
    route_rebuild_failures: AtomicU8,

    rebuild_work: RouteRebuildWorkCounters,

    last_update_my_foreign_network: AtomicCell<Option<Instant>>,

    peer_info_last_update: AtomicCell<Instant>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AuthenticatedPeerInfo {
    peer_id: PeerId,
    identity_type: PeerIdentityType,
    public_key: Vec<u8>,
    secure_auth_level: SecureAuthLevel,
}

#[derive(Debug, Default)]
struct AuthenticatedPeerSnapshotUpdate {
    changed: bool,
    conflicts: BTreeSet<PeerId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VerifiedBridgeAttestation {
    noise_static_pubkey: Vec<u8>,
    bridge_input: bool,
    hmac: Vec<u8>,
    signature: Vec<u8>,
    issued_unix_ms: u64,
    expiry_unix_ms: u64,
    network_secret_digest: Option<[u8; 32]>,
    root_public_key: [u8; 32],
    deadline: Instant,
}

impl Debug for PeerRouteServiceImpl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerRouteServiceImpl")
            .field("my_peer_id", &self.my_peer_id)
            .field("my_peer_route_id", &self.my_peer_route_id)
            .field(
                "my_incarnation_started_unix_ms",
                &self.my_incarnation_started_unix_ms,
            )
            .field("network", &self.global_ctx.get_network_identity())
            .field("sessions", &self.sessions)
            .field("route_table", &self.route_table)
            .field("route_table_with_cost", &self.route_table_with_cost)
            .field("route_table_with_speed", &self.route_table_with_speed)
            .field("synced_route_info", &self.synced_route_info)
            .field("foreign_network_owner_map", &self.foreign_network_owner_map)
            .field(
                "foreign_network_my_peer_id_map",
                &self.foreign_network_my_peer_id_map,
            )
            .finish()
    }
}

impl PeerRouteServiceImpl {
    fn allocate_forwarding_generation(
        &self,
    ) -> Result<u64, super::route_trait::RouteOriginAuthPublishError> {
        let previous = self
            .next_forwarding_generation
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(1)
            })
            .map_err(|_| {
                super::route_trait::RouteOriginAuthPublishError::AuthGenerationExhausted
            })?;
        previous
            .checked_add(1)
            .ok_or(super::route_trait::RouteOriginAuthPublishError::AuthGenerationExhausted)
    }

    fn new(my_peer_id: PeerId, global_ctx: ArcGlobalCtx) -> Self {
        let credential_manager = global_ctx.get_credential_manager().clone();
        let credential_network_name = global_ctx.get_network_name();
        let credential_root_public_key = credential_manager.root_public_key().to_vec();
        let credential_root_fingerprint = credential_manager.root_fingerprint().to_vec();
        let process_memory = global_ctx.process_memory_governor();
        PeerRouteServiceImpl {
            my_peer_id,
            my_peer_route_id: rand::random(),
            my_incarnation_started_unix_ms: next_incarnation_started_unix_ms(),
            global_ctx,
            sessions: DashMap::new(),

            interface: Mutex::new(None),
            publish_interface: std::sync::RwLock::new(None),

            cost_calculator: std::sync::RwLock::new(Some(Box::new(DefaultRouteCostCalculator))),

            route_table: RouteTable::new(),
            route_table_with_cost: RouteTable::new(),
            route_table_with_speed: RouteTable::new(),
            control_hop: std::sync::Mutex::new(Arc::new(HashMap::new())),
            committed_topology: std::sync::Mutex::new(None),
            forwarding_snapshot: ArcSwap::new(Arc::new(ForwardingSnapshot {
                hop_graph: None,
                relay_policy: "hop".into(),
                route_input: None,
                route_input_memory: None,
                generation: 0,
                control_hop: Arc::new(HashMap::new()),
                route_table: Arc::new(RouteTable::new().into_snapshot()),
                route_table_with_cost: Arc::new(RouteTable::new().into_snapshot()),
                route_table_with_speed: Arc::new(RouteTable::new().into_snapshot()),
                forwarding_peers: Arc::new(super::route_trait::ForwardingPeerTable::default()),
                foreign_network_owner_map: Arc::new(HashMap::new()),
                foreign_network_my_peer_id_map: Arc::new(HashMap::new()),
                decision_snapshot: ForwardingDecisionSnapshot::from_parts(
                    0,
                    Arc::new(super::route_trait::ForwardingPeerTable::default()),
                    Arc::new(HashSet::new()),
                    None,
                    Arc::new(HashMap::new()),
                    Arc::new(HashMap::new()),
                    Arc::new(HashMap::new()),
                    Arc::new(HashMap::new()),
                    Arc::new(HashMap::new()),
                    Arc::new(PrefixMap::new()),
                    Arc::new(PrefixMap::new()),
                ),
            })),
            forwarding_snapshot_source: std::sync::RwLock::new(None),
            next_forwarding_generation: AtomicU64::new(0),
            route_rebuild_lock: std::sync::Mutex::new(()),
            pending_route_rebuilds: AtomicU8::new(0),
            route_rebuild_notify: Notify::new(),
            authenticated_peers: DashMap::new(),
            verified_bridge_attestations: DashMap::new(),
            bridge_attestation_next_deadline: std::sync::Mutex::new(None),
            foreign_network_owner_map: DashMap::new(),
            foreign_network_my_peer_id_map: DashMap::new(),

            synced_route_info: SyncedRouteInfo {
                network_name: credential_network_name,
                credential_manager,
                credential_root_public_key,
                credential_root_fingerprint,
                topology_state_lock: std::sync::Mutex::new(()),
                process_memory,
                retained_peer_bytes: std::sync::Mutex::new(HashMap::new()),
                retained_peer_bytes_total: AtomicUsize::new(0),
                peer_infos: RwLock::new(OrderedHashMap::new()),
                raw_peer_infos: DashMap::new(),
                conn_map: RwLock::new(OrderedHashMap::new()),
                foreign_network: DashMap::new(),
                group_trust_map: DashMap::new(),
                group_trust_map_cache: DashMap::new(),
                trusted_credential_pubkeys: DashMap::new(),
                non_reusable_credential_owners: DashMap::new(),
                suppressed_non_reusable_credential_peers: DashMap::new(),
                sanitized_foreign_peer_infos: DashMap::new(),
                locally_authenticated_peers: DashMap::new(),
                version: AtomicVersion::new(),
            },
            delegation_service: std::sync::Mutex::new(Weak::new()),
            self_delegated_pools: std::sync::Mutex::new(Vec::new()),
            self_delegated_leases: std::sync::Mutex::new(Vec::new()),
            cached_interface_peer_snapshot: std::sync::Mutex::new(Arc::new(
                InterfacePeerSnapshot::default(),
            )),
            interface_peers_generation: AtomicU64::new(1),
            applied_interface_peers_generation: AtomicU64::new(0),
            route_rebuild_failures: AtomicU8::new(0),

            rebuild_work: RouteRebuildWorkCounters::default(),

            last_update_my_foreign_network: AtomicCell::new(None),

            peer_info_last_update: AtomicCell::new(Instant::now()),
        }
    }

    fn forwarding_snapshot(&self) -> Arc<ForwardingSnapshot> {
        self.forwarding_snapshot.load_full()
    }

    fn get_next_hop_with_policy_from_snapshot(
        snapshot: &ForwardingSnapshot,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Option<NextHopInfo> {
        match policy {
            NextHopPolicy::ControlHop => snapshot.control_hop.get(&dst_peer_id).copied(),
            NextHopPolicy::MaxGoodput => snapshot
                .route_table_with_speed
                .get_next_hop(dst_peer_id)
                .or_else(|| snapshot.route_table_with_cost.get_next_hop(dst_peer_id))
                .or_else(|| snapshot.route_table.get_next_hop(dst_peer_id)),
            NextHopPolicy::LeastCost => snapshot
                .route_table_with_cost
                .get_next_hop(dst_peer_id)
                .or_else(|| snapshot.route_table.get_next_hop(dst_peer_id)),
            NextHopPolicy::LeastHop => snapshot.route_table.get_next_hop(dst_peer_id),
        }
    }

    fn set_delegation_service(&self, service: Weak<SubnetDelegationService>) {
        *self.delegation_service.lock().unwrap() = service;
    }

    fn delegation_service(&self) -> Option<Arc<SubnetDelegationService>> {
        self.delegation_service.lock().unwrap().upgrade()
    }

    fn notify_delegation_route_change(&self) -> bool {
        self.delegation_service()
            .map(|service| service.handle_route_change())
            .unwrap_or(false)
    }

    fn get_or_create_session(&self, dst_peer_id: PeerId) -> Arc<SyncRouteSession> {
        self.sessions
            .entry(dst_peer_id)
            .or_insert_with(|| Arc::new(SyncRouteSession::new(self.my_peer_id, dst_peer_id)))
            .value()
            .clone()
    }

    fn get_session(&self, dst_peer_id: PeerId) -> Option<Arc<SyncRouteSession>> {
        self.sessions.get(&dst_peer_id).map(|x| x.value().clone())
    }

    fn remove_session(&self, dst_peer_id: PeerId) {
        self.sessions.remove(&dst_peer_id);
        shrink_dashmap(&self.sessions, None);
    }

    fn collect_direct_live_peers(&self) -> HashSet<PeerId> {
        let mut live = self.synced_route_info.direct_live_peers(self.my_peer_id);
        live.extend(self.sessions.iter().map(|entry| *entry.key()));
        live
    }

    fn authenticated_peer_info(
        peer_id: PeerId,
        identity_type: PeerIdentityType,
        public_key: Vec<u8>,
        secure_auth_level: SecureAuthLevel,
    ) -> Option<AuthenticatedPeerInfo> {
        (public_key.len() == 32
            && AuthenticatedRoutePeerEvidence::is_allowed_role_auth_pair(
                identity_type,
                secure_auth_level,
            ))
        .then_some(AuthenticatedPeerInfo {
            peer_id,
            identity_type,
            public_key,
            secure_auth_level,
        })
    }

    fn secure_auth_level_rank(level: SecureAuthLevel) -> u8 {
        match level {
            SecureAuthLevel::None => 0,
            SecureAuthLevel::EncryptedUnauthenticated => 1,
            SecureAuthLevel::PeerVerified => 2,
            SecureAuthLevel::NetworkSecretConfirmed => 3,
        }
    }

    /// Apply one interface evidence snapshot as one topology mutation.
    fn apply_authenticated_interface_snapshot(
        &self,
        snapshot: &InterfacePeerSnapshot,
    ) -> AuthenticatedPeerSnapshotUpdate {
        let mut candidates = Vec::with_capacity(snapshot.peers.len());
        let mut invalid_peers = BTreeSet::new();
        for peer_id in snapshot.peers.iter().copied() {
            let Some(evidence) = snapshot.authenticated.get(&peer_id) else {
                invalid_peers.insert(peer_id);
                self.mark_interface_peers_dirty();
                tracing::warn!(peer_id, "route session skipped missing peer evidence");
                continue;
            };
            let Some(identity_type) = evidence.identity_type else {
                invalid_peers.insert(peer_id);
                self.mark_interface_peers_dirty();
                tracing::warn!(
                    peer_id,
                    "route session skipped an unknown peer identity type"
                );
                continue;
            };
            let Some(public_key) = evidence.public_key.clone() else {
                invalid_peers.insert(peer_id);
                self.mark_interface_peers_dirty();
                tracing::warn!(peer_id, "route session skipped a peer without a public key");
                continue;
            };
            let secure_auth_level = evidence
                .secure_auth_level
                .unwrap_or(SecureAuthLevel::EncryptedUnauthenticated);
            if let Some(authenticated) =
                Self::authenticated_peer_info(peer_id, identity_type, public_key, secure_auth_level)
            {
                candidates.push(authenticated);
            } else {
                invalid_peers.insert(peer_id);
                self.mark_interface_peers_dirty();
                tracing::warn!(peer_id, "route session skipped invalid peer evidence");
            }
        }

        let mut update =
            self.apply_authenticated_peer_candidates(&candidates, Some(&snapshot.peers));
        update.conflicts.extend(invalid_peers);
        update
    }

    /// Apply authentication candidates without holding topology locks during no-op checks.
    fn apply_authenticated_peer_candidates(
        &self,
        candidates: &[AuthenticatedPeerInfo],
        connected_peers: Option<&BTreeSet<PeerId>>,
    ) -> AuthenticatedPeerSnapshotUpdate {
        let mut update = AuthenticatedPeerSnapshotUpdate::default();
        let mut desired_by_peer = BTreeMap::<PeerId, Option<AuthenticatedPeerInfo>>::new();

        // Compare the complete authentication tuple before taking the topology lock.
        for candidate in candidates {
            if connected_peers.is_some_and(|connected| !connected.contains(&candidate.peer_id)) {
                desired_by_peer.insert(candidate.peer_id, None);
                update.conflicts.insert(candidate.peer_id);
                continue;
            }
            if !candidate.public_key.as_slice().len().eq(&32)
                || !AuthenticatedRoutePeerEvidence::is_allowed_role_auth_pair(
                    candidate.identity_type,
                    candidate.secure_auth_level,
                )
            {
                desired_by_peer.insert(candidate.peer_id, None);
                update.conflicts.insert(candidate.peer_id);
                continue;
            }
            match desired_by_peer.entry(candidate.peer_id) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(Some(candidate.clone()));
                }
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    let differs = entry
                        .get()
                        .as_ref()
                        .is_none_or(|existing| existing != candidate);
                    if differs {
                        entry.insert(None);
                        update.conflicts.insert(candidate.peer_id);
                    }
                }
            }
        }

        let desired = desired_by_peer
            .values()
            .filter_map(Clone::clone)
            .collect::<Vec<_>>();

        let changed_candidates = desired
            .iter()
            .filter(|candidate| {
                self.authenticated_peers
                    .get(&candidate.peer_id)
                    .is_none_or(|existing| {
                        if Self::secure_auth_level_rank(existing.secure_auth_level)
                            > Self::secure_auth_level_rank(candidate.secure_auth_level)
                        {
                            update.conflicts.insert(candidate.peer_id);
                            false
                        } else {
                            *existing != **candidate
                        }
                    })
            })
            .cloned()
            .collect::<Vec<_>>();

        let desired_peer_ids = desired
            .iter()
            .filter(|candidate| !update.conflicts.contains(&candidate.peer_id))
            .map(|candidate| candidate.peer_id)
            .collect::<BTreeSet<_>>();
        let peers_to_revoke = connected_peers.map(|connected| {
            self.authenticated_peers
                .iter()
                .filter_map(|entry| {
                    (!connected.contains(entry.key()) || !desired_peer_ids.contains(entry.key()))
                        .then_some(*entry.key())
                })
                .collect::<Vec<_>>()
        });
        let has_revoke = peers_to_revoke
            .as_ref()
            .is_some_and(|peers| !peers.is_empty());

        let conn_may_change = connected_peers.is_some_and(|connected| {
            self.synced_route_info
                .conn_map
                .read()
                .get(&self.my_peer_id)
                .is_none_or(|old| old.connected_peers != *connected)
        });
        if changed_candidates.is_empty() && !has_revoke && !conn_may_change {
            return update;
        }

        let _topology_guard = self.synced_route_info.topology_state_lock();
        let mut auth_changed = false;
        if let Some(peers_to_revoke) = peers_to_revoke {
            for peer_id in peers_to_revoke {
                if self.authenticated_peers.remove(&peer_id).is_some() {
                    auth_changed = true;
                }
                self.synced_route_info
                    .locally_authenticated_peers
                    .remove(&peer_id);
            }
            shrink_dashmap(&self.authenticated_peers, None);
        }

        {
            let mut peer_infos = self.synced_route_info.peer_infos.write();
            for candidate in changed_candidates {
                if Self::secure_auth_level_rank(
                    self.authenticated_peers
                        .get(&candidate.peer_id)
                        .map(|entry| entry.secure_auth_level)
                        .unwrap_or(SecureAuthLevel::None),
                ) > Self::secure_auth_level_rank(candidate.secure_auth_level)
                {
                    update.conflicts.insert(candidate.peer_id);
                    continue;
                }

                self.authenticated_peers.remove(&candidate.peer_id);
                self.synced_route_info
                    .locally_authenticated_peers
                    .remove(&candidate.peer_id);

                if !peer_infos.contains_key(&candidate.peer_id) {
                    let mut peer_info = RoutePeerInfo::new();
                    peer_info.peer_id = candidate.peer_id;
                    peer_info.last_update = Some(Timestamp::now());
                    peer_infos.insert(candidate.peer_id, peer_info);
                }
                let peer_info = peer_infos
                    .get_mut(&candidate.peer_id)
                    .expect("the authenticated peer entry exists");
                peer_info.last_update = Some(Timestamp::now());
                peer_info.peer_id = candidate.peer_id;
                peer_info.noise_static_pubkey = candidate.public_key.clone();
                SyncedRouteInfo::set_peer_identity(peer_info, candidate.identity_type);
                let features = peer_info.feature_flag.get_or_insert_default();
                features.relay_origin_proof = true;
                SyncedRouteInfo::sanitize_untrusted_role_capabilities(
                    peer_info,
                    candidate.identity_type,
                );
                if !matches!(candidate.identity_type, PeerIdentityType::Admin) {
                    peer_info.proxy_cidrs.clear();
                    peer_info.groups.clear();
                    peer_info.trusted_credential_pubkeys.clear();
                }
                self.authenticated_peers
                    .insert(candidate.peer_id, candidate.clone());
                self.synced_route_info.locally_authenticated_peers.insert(
                    candidate.peer_id,
                    AuthenticatedRoutePeerEvidence {
                        peer_id: candidate.peer_id,
                        identity_type: candidate.identity_type,
                        noise_static_pubkey: candidate.public_key.clone(),
                        secure_auth_level: candidate.secure_auth_level,
                    },
                );
                auth_changed = true;
            }
        }

        if let Some(connected_peers) = connected_peers {
            auth_changed |= self
                .synced_route_info
                .update_my_conn_info_locked(self.my_peer_id, connected_peers.clone());
        }

        if auth_changed {
            self.synced_route_info.version.inc();
            update.changed = true;
        }
        update
    }

    fn list_session_peers(&self) -> Vec<PeerId> {
        self.sessions.iter().map(|x| *x.key()).collect()
    }

    pub fn mark_interface_peers_dirty(&self) {
        self.interface_peers_generation
            .fetch_add(1, Ordering::Relaxed);
    }

    async fn interface_peer_snapshot_uncached(&self) -> InterfacePeerSnapshot {
        let interface = self.interface.lock().await.as_ref().cloned().unwrap();

        let peers: BTreeSet<_> = interface.list_peers().await.into_iter().collect();
        let mut identity_types = BTreeMap::new();
        let mut authenticated = BTreeMap::new();
        for peer_id in peers.iter().copied() {
            let identity_type = interface.get_peer_identity_type(peer_id).await;
            identity_types.insert(peer_id, identity_type);
            authenticated.insert(
                peer_id,
                InterfacePeerEvidence {
                    identity_type,
                    public_key: interface.get_peer_public_key(peer_id).await,
                    secure_auth_level: interface
                        .get_authenticated_peer_secure_auth_level(peer_id)
                        .await,
                },
            );
        }

        InterfacePeerSnapshot {
            generation: 0,
            peers,

            authenticated,
        }
    }

    async fn interface_peer_snapshot(&self) -> Arc<InterfacePeerSnapshot> {
        loop {
            let start_generation = self.interface_peers_generation.load(Ordering::Acquire);
            {
                let cached = self.cached_interface_peer_snapshot.lock().unwrap();
                if cached.generation == start_generation {
                    return cached.clone();
                }
            }

            let mut snapshot = self.interface_peer_snapshot_uncached().await;
            let end_generation = self.interface_peers_generation.load(Ordering::Acquire);
            if start_generation == end_generation {
                snapshot.generation = end_generation;
                let snapshot = Arc::new(snapshot);
                *self.cached_interface_peer_snapshot.lock().unwrap() = snapshot.clone();
                return snapshot;
            }
        }
    }

    async fn get_peer_public_key_from_interface(&self, peer_id: PeerId) -> Option<Vec<u8>> {
        let interface = self.interface.lock().await.as_ref().cloned().unwrap();
        interface.get_peer_public_key(peer_id).await
    }

    fn update_my_peer_info(&self) -> bool {
        let pools = self.self_delegated_pools.lock().unwrap().clone();
        let leases = self.self_delegated_leases.lock().unwrap().clone();
        self.synced_route_info.update_my_peer_info(
            self.my_peer_id,
            self.my_peer_route_id,
            self.my_incarnation_started_unix_ms,
            &self.global_ctx,
            pools,
            leases,
        )
    }

    async fn update_my_conn_info(&self) -> bool {
        let current_generation = self.interface_peers_generation.load(Ordering::Acquire);
        let generation_applied = self
            .applied_interface_peers_generation
            .load(Ordering::Acquire)
            == current_generation;
        if generation_applied {
            let need_periodic_requery = self
                .interface
                .lock()
                .await
                .as_ref()
                .map(|x| x.need_periodic_requery_peers())
                .unwrap_or(false);
            if !need_periodic_requery {
                return false;
            }

            self.mark_interface_peers_dirty();
        }

        let snapshot = self.interface_peer_snapshot().await;
        let generation = snapshot.generation;
        let updated = self
            .apply_authenticated_interface_snapshot(&snapshot)
            .changed;
        self.applied_interface_peers_generation
            .store(generation, Ordering::Release);
        updated
    }

    async fn update_my_foreign_network(&self) -> bool {
        let last_time = self.last_update_my_foreign_network.load();
        if last_time.is_some()
            && last_time.unwrap().elapsed().as_secs()
                < use_global_var!(ROUTE_UPDATE_MY_GLOBAL_FOREIGN_NETWORK_INTERVAL_SEC)
        {
            return false;
        }

        self.last_update_my_foreign_network
            .store(Some(Instant::now()));

        let foreign_networks = self
            .interface
            .lock()
            .await
            .as_ref()
            .unwrap()
            .list_foreign_networks()
            .await;

        // do not need update owner map because we always filter out my peer id.

        self.synced_route_info
            .update_my_foreign_network(self.my_peer_id, foreign_networks)
    }

    fn route_build_work_within_budget(
        build_input: &RouteBuildInput,
        domains: RouteRebuildDomains,
    ) -> bool {
        let policy_count: usize = if domains.topology {
            3
        } else {
            (if domains.cost { 1 } else { 0 }) + (if domains.delivery { 1 } else { 0 })
        };
        let Some(edge_scans) = build_input
            .graph
            .edge_count()
            .checked_add(build_input.speed_graph.edge_count())
        else {
            return false;
        };
        let Some(node_scans) = build_input
            .graph
            .node_count()
            .checked_add(build_input.speed_graph.node_count())
        else {
            return false;
        };
        let Some(policy_factor) = policy_count.checked_mul(2) else {
            return false;
        };
        let Some(node_factor) = policy_count.checked_mul(4) else {
            return false;
        };
        let Some(base_work) = edge_scans
            .checked_mul(policy_factor.max(1))
            .and_then(|work| {
                node_scans
                    .checked_mul(node_factor.max(1))
                    .and_then(|nodes| work.checked_add(nodes))
            })
        else {
            return false;
        };

        let speed_work = if domains.topology || domains.delivery {
            let Some(preparation) = build_input.speed_preparation.as_ref() else {
                return false;
            };
            let speed_graph = &build_input.speed_graph;
            // The checked widest-path builder accounts for threshold-round
            // work while it runs. Preflight charges the one-time scans and
            // destination preparation performed before that builder.
            preparation
                .capacity_work
                .checked_add(speed_graph.edge_count())
                .and_then(|work| work.checked_add(preparation.destinations.len()))
                .unwrap_or(usize::MAX)
        } else {
            0
        };

        base_work
            .checked_add(speed_work)
            .is_some_and(|work| work <= MAX_ROUTE_REBUILD_WORK)
    }

    fn update_route_tables_for_domains(
        &self,
        mut domains: RouteRebuildDomains,
    ) -> Option<(RouteRebuildDomains, RouteBuildInput)> {
        if !domains.needs_route_input() {
            return None;
        }

        let topology = if domains.topology {
            Arc::new(TopologyBuildInput::capture(
                self.my_peer_id,
                self.global_ctx.get_id(),
                &self.synced_route_info,
            ))
        } else {
            let current_version = self.synced_route_info.version.get();
            let committed = self.committed_topology.lock().unwrap().clone();
            if committed
                .as_ref()
                .is_none_or(|topology| topology.version != current_version)
            {
                // A cost update cannot use a stale topology. Escalate to one
                // complete topology capture before any policy is published.
                domains = RouteRebuildDomains::topology();
                let topology = Arc::new(TopologyBuildInput::capture(
                    self.my_peer_id,
                    self.global_ctx.get_id(),
                    &self.synced_route_info,
                ));
                topology
            } else {
                committed.expect("committed topology checked above")
            }
        };

        if domains.topology {
            self.rebuild_work
                .topology_rebuilds
                .fetch_add(1, Ordering::Relaxed);
        }

        // Keep the calculator write guard for the complete route build.
        // A replacement cannot split begin_update from end_update.
        let mut calc_locked = self.cost_calculator.write().unwrap();
        let calculator = calc_locked.as_mut().unwrap();
        calculator.begin_update();

        // Max-goodput needs delivery and latency. Least-cost needs cost.
        // Capture each directed edge once for all active policies.
        let capture_cost = domains.topology || domains.cost || domains.delivery;
        let capture_delivery = domains.topology || domains.delivery;
        let build_input = topology.with_measurements(&**calculator, capture_cost, capture_delivery);

        self.route_rebuild_failures
            .fetch_and(!domains.bits(), Ordering::AcqRel);
        if domains.topology && !Self::route_build_work_within_budget(&build_input, domains) {
            self.route_rebuild_failures
                .fetch_or(RouteRebuildDomains::topology().bits(), Ordering::AcqRel);
            tracing::warn!(
                version = build_input.version,
                nodes = build_input.graph.node_count(),
                edges = build_input.graph.edge_count(),
                speed_edges = build_input.speed_graph.edge_count(),
                limit = MAX_ROUTE_REBUILD_WORK,
                "route rebuild structural work exceeds the configured budget"
            );
            calculator.end_update();
            drop(calc_locked);
            return None;
        }
        if !domains.topology {
            if domains.cost
                && !Self::route_build_work_within_budget(&build_input, RouteRebuildDomains::cost())
            {
                domains.cost = false;
                self.route_rebuild_failures
                    .fetch_or(RouteRebuildDomains::cost().bits(), Ordering::AcqRel);
            }
            if domains.delivery
                && !Self::route_build_work_within_budget(
                    &build_input,
                    RouteRebuildDomains::delivery(),
                )
            {
                domains.delivery = false;
                self.route_rebuild_failures
                    .fetch_or(RouteRebuildDomains::delivery().bits(), Ordering::AcqRel);
            }
            if !domains.needs_route_input() {
                calculator.end_update();
                drop(calc_locked);
                return None;
            }
        }

        // The committed topology remains immutable. If a topology mutation
        // occurred while the calculator ran, discard this derived input and
        // rebuild from a fresh topology before publication.
        if self.synced_route_info.version.get() != topology.version {
            calculator.end_update();
            drop(calc_locked);
            return None;
        }

        if domains.topology {
            let baseline_next_hops = match RouteTable::build_next_hop_map_from_input_checked(
                &build_input,
                NextHopPolicy::LeastHop,
            ) {
                Ok(routes) => routes,
                Err(_) => {
                    self.route_rebuild_failures
                        .fetch_or(RouteRebuildDomains::topology().bits(), Ordering::AcqRel);
                    calculator.end_update();
                    drop(calc_locked);
                    return None;
                }
            };
            let control_next_hops = RouteTable::build_next_hop_map_from_input_checked(
                &build_input,
                NextHopPolicy::ControlHop,
            )
            .expect("hop routes have no widest-path work");
            let cost_next_hops = match RouteTable::build_next_hop_map_from_input_checked(
                &build_input,
                NextHopPolicy::LeastCost,
            ) {
                Ok(routes) => routes,
                Err(_) => {
                    self.route_rebuild_failures
                        .fetch_or(RouteRebuildDomains::topology().bits(), Ordering::AcqRel);
                    calculator.end_update();
                    drop(calc_locked);
                    return None;
                }
            };
            let speed_next_hops = match RouteTable::build_next_hop_map_from_input_checked(
                &build_input,
                NextHopPolicy::MaxGoodput,
            ) {
                Ok(routes) => routes,
                Err(_) => {
                    self.route_rebuild_failures
                        .fetch_or(RouteRebuildDomains::topology().bits(), Ordering::AcqRel);
                    calculator.end_update();
                    drop(calc_locked);
                    return None;
                }
            };
            *self.committed_topology.lock().unwrap() = Some(topology.clone());
            self.rebuild_work
                .least_hop_rebuilds
                .fetch_add(1, Ordering::Relaxed);
            let shared_maps =
                RouteTable::build_shared_maps(self.my_peer_id, &build_input, &control_next_hops);
            *self.control_hop.lock().unwrap() = Arc::new(control_next_hops);

            self.route_table
                .replace_policy(baseline_next_hops, shared_maps.clone());

            self.rebuild_work
                .least_cost_rebuilds
                .fetch_add(1, Ordering::Relaxed);
            self.route_table_with_cost
                .replace_policy(cost_next_hops, shared_maps.clone());

            self.rebuild_work
                .max_goodput_rebuilds
                .fetch_add(1, Ordering::Relaxed);
            self.route_table_with_speed
                .replace_policy(speed_next_hops, shared_maps);
        } else {
            let cost_next_hops = if domains.cost {
                match RouteTable::build_next_hop_map_from_input_checked(
                    &build_input,
                    NextHopPolicy::LeastCost,
                ) {
                    Ok(routes) => Some(routes),
                    Err(_) => {
                        domains.cost = false;
                        self.route_rebuild_failures
                            .fetch_or(RouteRebuildDomains::cost().bits(), Ordering::AcqRel);
                        None
                    }
                }
            } else {
                None
            };
            let speed_next_hops = if domains.delivery {
                match RouteTable::build_next_hop_map_from_input_checked(
                    &build_input,
                    NextHopPolicy::MaxGoodput,
                ) {
                    Ok(routes) => Some(routes),
                    Err(_) => {
                        domains.delivery = false;
                        self.route_rebuild_failures
                            .fetch_or(RouteRebuildDomains::delivery().bits(), Ordering::AcqRel);
                        None
                    }
                }
            } else {
                None
            };
            if domains.cost {
                self.rebuild_work
                    .least_cost_rebuilds
                    .fetch_add(1, Ordering::Relaxed);
                self.route_table_with_cost.replace_next_hops(
                    cost_next_hops.expect("cost routes were built"),
                    build_input.version,
                );
            }
            if domains.delivery {
                self.rebuild_work
                    .max_goodput_rebuilds
                    .fetch_add(1, Ordering::Relaxed);
                self.route_table_with_speed.replace_next_hops(
                    speed_next_hops.expect("speed routes were built"),
                    build_input.version,
                );
            }
        }

        // Validate the topology generation before publishing any derived
        // statistics. A stale policy must not update visible metrics.
        if self.synced_route_info.version.get() != topology.version {
            calculator.end_update();
            drop(calc_locked);
            return None;
        }

        if domains.delivery || domains.topology {
            let network_name = self.global_ctx.get_network_name();
            for route in self.route_table.next_hop_map.iter() {
                let dst_peer_id = *route.key();
                if self.route_table.get_next_hop(dst_peer_id).is_none() {
                    continue;
                }
                let delivery_bps = self
                    .route_table_with_speed
                    .get_next_hop(dst_peer_id)
                    .map(|speed_route| speed_route.path_delivery_bps)
                    .unwrap_or_default();
                let labels = LabelSet::new()
                    .with_label_type(LabelType::NetworkName(network_name.clone()))
                    .with_label_type(LabelType::DstPeerId(dst_peer_id));
                self.global_ctx
                    .stats_manager()
                    .get_counter(MetricName::SpeedSelectedPathDeliveryBps, labels)
                    .set(delivery_bps);
            }
        }

        calculator.end_update();
        Some((domains, build_input))
    }

    fn update_foreign_network_owner_map(&self) {
        self.foreign_network_my_peer_id_map.clear();
        self.foreign_network_owner_map.clear();
        for item in self.synced_route_info.foreign_network.iter() {
            let key = item.key();
            let entry = item.value();
            if key.peer_id == self.my_peer_id
                || !self.route_table.peer_reachable(key.peer_id)
                || entry.foreign_peer_ids.is_empty()
            {
                continue;
            }
            let network_identity = NetworkIdentity {
                network_name: key.network_name.clone(),
                network_secret: None,
                network_secret_digest: Some(
                    entry
                        .network_secret_digest
                        .clone()
                        .try_into()
                        .unwrap_or_default(),
                ),
            };
            self.foreign_network_owner_map
                .entry(network_identity)
                .or_default()
                .push(entry.my_peer_id_for_this_network);

            self.foreign_network_my_peer_id_map.insert(
                (key.network_name.clone(), entry.my_peer_id_for_this_network),
                key.peer_id,
            );
        }
    }

    fn authenticated_foreign_network_peers(
        &self,
        network_identity: &NetworkIdentity,
    ) -> Vec<(PeerId, Vec<u8>)> {
        let Some(expected_digest) = network_identity.network_secret_digest.as_ref() else {
            return Vec::new();
        };
        if expected_digest.iter().all(|byte| *byte == 0) {
            return Vec::new();
        }

        let snapshot = self.forwarding_snapshot();
        let mut bindings = BTreeMap::<PeerId, Option<Vec<u8>>>::new();
        for item in self.synced_route_info.foreign_network.iter() {
            let key = item.key();
            let entry = item.value();
            if key.peer_id == self.my_peer_id
                || key.network_name != network_identity.network_name
                || entry.foreign_peer_ids.is_empty()
                || entry.my_peer_id_for_this_network == 0
                || entry.my_peer_id_for_this_network == self.my_peer_id
                || entry.network_secret_digest.as_slice() != expected_digest.as_slice()
                || entry.owner_noise_static_pubkey.len() != 32
                || !snapshot.route_table.peer_reachable(key.peer_id)
                || snapshot
                    .foreign_network_my_peer_id_map
                    .get(&(key.network_name.clone(), entry.my_peer_id_for_this_network))
                    != Some(&key.peer_id)
            {
                continue;
            }

            let Some(authenticated_owner) = self.authenticated_peers.get(&key.peer_id) else {
                continue;
            };
            if authenticated_owner.identity_type != PeerIdentityType::Admin
                || !AuthenticatedRoutePeerEvidence::is_allowed_role_auth_pair(
                    authenticated_owner.identity_type,
                    authenticated_owner.secure_auth_level,
                )
                || authenticated_owner.public_key.len() != 32
                || authenticated_owner.public_key != entry.owner_noise_static_pubkey
            {
                continue;
            }

            let foreign_peer_id = entry.my_peer_id_for_this_network;
            let owner_key = authenticated_owner.public_key.clone();
            match bindings.entry(foreign_peer_id) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(Some(owner_key));
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    if slot
                        .get()
                        .as_ref()
                        .is_none_or(|existing| *existing != owner_key)
                    {
                        slot.insert(None);
                    }
                }
            }
        }

        bindings
            .into_iter()
            .filter_map(|(peer_id, key)| key.map(|key| (peer_id, key)))
            .collect()
    }

    fn refresh_verified_bridge_attestations(&self, peer_infos: &HashMap<PeerId, RoutePeerInfo>) {
        let now_unix_ms = unix_time_ms();
        let now = Instant::now();
        let network_identity = self.global_ctx.get_network_identity();
        let network_secret = network_identity.network_secret.as_deref();
        let credential_manager = self.global_ctx.get_credential_manager();
        let root_public_key = *credential_manager.root_public_key();
        let has_pinned_root = network_identity.credential_root_fingerprint().is_some()
            && root_public_key.iter().any(|&byte| byte != 0);
        let authority_matches = |cached: &VerifiedBridgeAttestation| {
            if network_secret.is_some() {
                network_identity.network_secret_digest.is_some()
                    && cached.network_secret_digest == network_identity.network_secret_digest
            } else {
                has_pinned_root
                    && cached.network_secret_digest.is_none()
                    && cached.root_public_key == root_public_key
            }
        };

        self.verified_bridge_attestations.retain(|peer_id, cached| {
            let Some(info) = peer_infos.get(peer_id) else {
                return false;
            };
            let Some(now_unix_ms) = now_unix_ms else {
                return false;
            };
            route_info_admin_attestation_capable(info)
                && cached.bridge_input == route_info_bridge_input(info)
                && info.peer_id == *peer_id
                && info.noise_static_pubkey == cached.noise_static_pubkey
                && cached.hmac == info.bridge_attestation_hmac
                && cached.signature == info.admin_attestation_signature
                && cached.issued_unix_ms == info.bridge_attestation_issued_unix_ms
                && cached.expiry_unix_ms == info.bridge_attestation_expiry_unix_ms
                && authority_matches(cached)
                && cached.deadline > now
                && bridge_attestation_time_valid(
                    now_unix_ms,
                    info.bridge_attestation_issued_unix_ms,
                    info.bridge_attestation_expiry_unix_ms,
                )
                && info.bridge_attestation_expiry_unix_ms > now_unix_ms
        });

        if let Some(now_unix_ms) = now_unix_ms
            && (network_secret.is_some() || has_pinned_root)
        {
            for (peer_id, info) in peer_infos {
                let bridge_input = route_info_bridge_input(info);
                let cache_is_current =
                    self.verified_bridge_attestations
                        .get(peer_id)
                        .is_some_and(|cached| {
                            authority_matches(&cached)
                                && cached.bridge_input == bridge_input
                                && cached.noise_static_pubkey == info.noise_static_pubkey
                                && cached.hmac == info.bridge_attestation_hmac
                                && cached.signature == info.admin_attestation_signature
                                && cached.issued_unix_ms == info.bridge_attestation_issued_unix_ms
                                && cached.expiry_unix_ms == info.bridge_attestation_expiry_unix_ms
                                && cached.deadline > now
                        });
                if cache_is_current {
                    continue;
                }
                let time_and_shape_ok = *peer_id != self.my_peer_id
                    && route_info_admin_attestation_capable(info)
                    && info.peer_id == *peer_id
                    && bridge_attestation_time_valid(
                        now_unix_ms,
                        info.bridge_attestation_issued_unix_ms,
                        info.bridge_attestation_expiry_unix_ms,
                    )
                    && info.bridge_attestation_expiry_unix_ms > now_unix_ms;
                let verified = time_and_shape_ok
                    && if let Some(network_secret) = network_secret {
                        info.bridge_attestation_hmac.len() == 32
                            && verify_bridge_attestation_hmac(
                                network_secret,
                                &network_identity.network_name,
                                info.peer_id,
                                &info.noise_static_pubkey,
                                bridge_input,
                                info.bridge_attestation_issued_unix_ms,
                                info.bridge_attestation_expiry_unix_ms,
                                &info.bridge_attestation_hmac,
                            )
                    } else {
                        info.admin_attestation_signature.len() == 64
                            && bridge_attestation_payload(
                                &network_identity.network_name,
                                info.peer_id,
                                &info.noise_static_pubkey,
                                bridge_input,
                                info.bridge_attestation_issued_unix_ms,
                                info.bridge_attestation_expiry_unix_ms,
                            )
                            .is_some_and(|payload| {
                                credential_manager.verify_root_payload(
                                    &payload,
                                    &info.admin_attestation_signature,
                                )
                            })
                    };
                if !verified {
                    self.verified_bridge_attestations.remove(peer_id);
                    continue;
                }

                let remaining =
                    Duration::from_millis(info.bridge_attestation_expiry_unix_ms - now_unix_ms);
                let deadline = now + remaining.min(BRIDGE_ATTESTATION_MAX_DEADLINE);
                self.verified_bridge_attestations.insert(
                    *peer_id,
                    VerifiedBridgeAttestation {
                        noise_static_pubkey: info.noise_static_pubkey.clone(),
                        bridge_input,
                        hmac: info.bridge_attestation_hmac.clone(),
                        signature: info.admin_attestation_signature.clone(),
                        issued_unix_ms: info.bridge_attestation_issued_unix_ms,
                        expiry_unix_ms: info.bridge_attestation_expiry_unix_ms,
                        network_secret_digest: network_identity.network_secret_digest,
                        root_public_key,
                        deadline,
                    },
                );
            }
        } else {
            self.verified_bridge_attestations.clear();
        }

        let next_deadline = self
            .verified_bridge_attestations
            .iter()
            .map(|entry| entry.deadline)
            .min();
        *self.bridge_attestation_next_deadline.lock().unwrap() = next_deadline;
    }

    fn expire_verified_bridge_attestations(&self) -> bool {
        let now = Instant::now();
        let mut expired = false;
        self.verified_bridge_attestations.retain(|_, cached| {
            let keep = cached.deadline > now;
            expired |= !keep;
            keep
        });
        let next_deadline = self
            .verified_bridge_attestations
            .iter()
            .map(|entry| entry.deadline)
            .min();
        *self.bridge_attestation_next_deadline.lock().unwrap() = next_deadline;
        expired
    }

    fn bridge_attestation_sleep_duration_at(&self, now: Instant) -> Duration {
        self.bridge_attestation_next_deadline
            .lock()
            .unwrap()
            .map(|deadline| {
                deadline
                    .saturating_duration_since(now)
                    .min(BRIDGE_ATTESTATION_REFRESH)
            })
            .unwrap_or(BRIDGE_ATTESTATION_REFRESH)
    }

    fn bridge_attestation_sleep_duration(&self) -> Duration {
        self.bridge_attestation_sleep_duration_at(Instant::now())
    }

    /// Publish one complete route-origin authority set for this forwarding
    /// generation. Missing entries revoke stale generic and bridge authority.
    fn publish_route_origin_auth_batch(
        &self,
        route_table: &RouteTableSnapshot,
        generation: u64,
    ) -> Result<(), super::route_trait::RouteOriginAuthPublishError> {
        let Some(source) = self.forwarding_snapshot_source.read().unwrap().clone() else {
            return Ok(());
        };

        // Capture local authentication and credential roots once. Route wire
        // labels do not provide authority, and concurrent updates must not
        // produce a mixed-generation publication.
        let _topology_guard = self.synced_route_info.topology_state_lock();
        let topology_is_current =
            self.synced_route_info.version.get() == route_table.next_hop_map_version;
        let authenticated = self
            .authenticated_peers
            .iter()
            .filter_map(|entry| {
                let info = entry.value();
                let evidence = AuthenticatedRoutePeerEvidence {
                    peer_id: info.peer_id,
                    identity_type: info.identity_type,
                    noise_static_pubkey: info.public_key.clone(),
                    secure_auth_level: info.secure_auth_level,
                };
                evidence
                    .validate_for(*entry.key())
                    .then_some((*entry.key(), evidence))
            })
            .collect::<BTreeMap<PeerId, AuthenticatedRoutePeerEvidence>>();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|duration| i64::try_from(duration.as_secs()).ok())
            .unwrap_or(i64::MAX);
        let trusted_credentials = self
            .synced_route_info
            .trusted_credential_pubkeys
            .iter()
            .filter_map(|entry| {
                let credential = entry.value();
                (entry.key().len() == 32
                    && credential_is_current(
                        credential,
                        self.global_ctx.get_credential_manager(),
                        now_unix,
                    ))
                .then_some(entry.key().clone())
            })
            .collect::<HashSet<Vec<u8>>>();

        let mut publications = BTreeMap::<PeerId, OriginAuthPublication>::new();
        for (peer_id, route_info) in route_table.peer_infos.iter() {
            if *peer_id == self.my_peer_id || !route_table.peer_reachable(*peer_id) {
                continue;
            }
            let generic = if topology_is_current {
                authenticated
                    .get(peer_id)
                    .filter(|evidence| {
                        route_info.noise_static_pubkey == evidence.noise_static_pubkey
                    })
                    .cloned()
                    .or_else(|| {
                        (SyncedRouteInfo::peer_identity_type(route_info)
                            == Some(PeerIdentityType::Credential)
                            && route_info.noise_static_pubkey.len() == 32
                            && trusted_credentials.contains(&route_info.noise_static_pubkey))
                        .then(|| AuthenticatedRoutePeerEvidence {
                            peer_id: *peer_id,
                            identity_type: PeerIdentityType::Credential,
                            noise_static_pubkey: route_info.noise_static_pubkey.clone(),
                            secure_auth_level: SecureAuthLevel::PeerVerified,
                        })
                    })
                    .or_else(|| self.attested_admin_identity_evidence(*peer_id, route_info))
            } else {
                None
            };
            let bridge =
                self.bridge_evidence_for_snapshot(*peer_id, route_info, route_table, generation);
            publications.insert(
                *peer_id,
                OriginAuthPublication {
                    peer_id: *peer_id,
                    generic,
                    bridge,
                    foreign_owner: None,
                },
            );
        }

        if topology_is_current {
            // A virtual foreign relay is authenticated by the parent overlay before
            // it can participate in this foreign route-sync topology. Publish that local
            // PeerVerified identity so RelayPeerMap can run Noise IK and bootstrap
            // the first route-sync exchange. Other unreachable identities remain absent.
            for (peer_id, evidence) in &authenticated {
                if *peer_id == self.my_peer_id
                    || evidence.identity_type != PeerIdentityType::ForeignRelay
                    || evidence.secure_auth_level != SecureAuthLevel::PeerVerified
                {
                    continue;
                }
                publications
                    .entry(*peer_id)
                    .or_insert_with(|| OriginAuthPublication {
                        peer_id: *peer_id,
                        generic: Some(evidence.clone()),
                        bridge: None,
                        foreign_owner: None,
                    });
            }
        }
        let publications = publications.into_values().collect::<Vec<_>>();
        let Some(interface) = self.publish_interface.read().unwrap().as_ref().cloned() else {
            return Ok(());
        };
        let result =
            interface.publish_origin_auth_batch(source.source_token(), generation, &publications);
        if result.is_err() {
            interface.discard_origin_auth_batch(source.source_token(), generation);
        }
        result
    }

    fn publish_forwarding_snapshot_for_domains(
        &self,
        domains: RouteRebuildDomains,
        route_input: Option<&RouteBuildInput>,
    ) -> Result<(), super::route_trait::RouteOriginAuthPublishError> {
        if !domains.needs_publication() {
            return Ok(());
        }
        let previous = self.forwarding_snapshot();
        let route_table = if domains.topology {
            Arc::new(self.route_table.into_snapshot())
        } else {
            previous.route_table.clone()
        };
        let route_table_with_cost = if domains.topology || domains.cost {
            Arc::new(self.route_table_with_cost.into_snapshot())
        } else {
            previous.route_table_with_cost.clone()
        };
        let route_table_with_speed = if domains.topology || domains.delivery {
            Arc::new(self.route_table_with_speed.into_snapshot())
        } else {
            previous.route_table_with_speed.clone()
        };
        let generation = self.allocate_forwarding_generation()?;

        if domains.topology || domains.bridge {
            self.refresh_verified_bridge_attestations(&route_table.peer_infos);
            self.rebuild_work
                .bridge_refreshes
                .fetch_add(1, Ordering::Relaxed);
        }

        let forwarding_peers = if domains.topology || domains.bridge {
            Arc::new(super::route_trait::ForwardingPeerTable::new(
                route_table
                    .peer_infos
                    .iter()
                    .filter_map(|(peer_id, info)| {
                        (*peer_id != self.my_peer_id && route_table.peer_reachable(*peer_id)).then(
                            || {
                                let bridge_evidence = self.bridge_evidence_for_snapshot(
                                    *peer_id,
                                    info,
                                    &route_table,
                                    generation,
                                );
                                super::route_trait::ForwardingPeerInfo {
                                    peer_id: *peer_id,
                                    has_ipv4: info.ipv4_addr.is_some(),
                                    feature_flag: info.feature_flag,
                                    static_pubkey: info
                                        .noise_static_pubkey
                                        .as_slice()
                                        .try_into()
                                        .ok(),
                                    multicast_groups: info.multicast_groups.clone(),
                                    bridge_authorized: bridge_evidence.is_some(),
                                    bridge_authorization_deadline: bridge_evidence
                                        .and_then(|evidence| evidence.deadline),
                                }
                            },
                        )
                    })
                    .collect(),
            ))
        } else {
            previous.forwarding_peers.clone()
        };
        let foreign_network_owner_map = if domains.topology || domains.foreign {
            Arc::new(
                self.foreign_network_owner_map
                    .iter()
                    .map(|entry| (entry.key().clone(), entry.value().clone()))
                    .collect(),
            )
        } else {
            previous.foreign_network_owner_map.clone()
        };
        let foreign_network_my_peer_id_map = if domains.topology || domains.foreign {
            Arc::new(
                self.foreign_network_my_peer_id_map
                    .iter()
                    .map(|entry| (entry.key().clone(), *entry.value()))
                    .collect(),
            )
        } else {
            previous.foreign_network_my_peer_id_map.clone()
        };
        let delegated_ipv4_gateway_peer_id = self
            .delegation_service()
            .and_then(|service| service.delegated_ipv4_gateway_peer_id())
            .filter(|peer_id| {
                (*peer_id == self.my_peer_id || route_table.peer_reachable(*peer_id))
                    && route_table
                        .peer_infos
                        .get(peer_id)
                        .is_some_and(|info| !info.delegated_pools.is_empty())
            });
        let delegated_ipv6_gateway_peer_id = self
            .delegation_service()
            .and_then(|service| service.delegated_ipv6_gateway_peer_id())
            .filter(|peer_id| {
                (*peer_id == self.my_peer_id || route_table.peer_reachable(*peer_id))
                    && route_table
                        .peer_infos
                        .get(peer_id)
                        .is_some_and(|info| !info.delegated_pools.is_empty())
            });

        // Merge any return routes for parent pools of our own active delegated leases.
        let pool_return_routes = self
            .delegation_service()
            .map(|service| service.delegated_pool_return_routes())
            .unwrap_or_default();
        let (service_routes, cidr_v4_map, cidr_v6_map) = if pool_return_routes.is_empty() {
            (
                route_table.service_routes.clone(),
                route_table.cidr_peer_id_map.clone(),
                route_table.cidr_v6_peer_id_map.clone(),
            )
        } else {
            let mut routes_vec = route_table.service_routes.routes().to_vec();
            let mut v4_map = (*route_table.cidr_peer_id_map).clone();
            let mut v6_map = (*route_table.cidr_v6_peer_id_map).clone();
            for (pool_cidr, provider_peer_id) in pool_return_routes {
                if !route_table.peer_reachable(provider_peer_id) {
                    continue;
                }
                routes_vec.push(ServiceRoute {
                    prefix: pool_cidr,
                    gateway: provider_peer_id,
                    preference: 80,
                    metric: 0,
                    path_id: u64::from(provider_peer_id),
                    action: ServiceRouteAction::Forward,
                });
                match pool_cidr {
                    IpCidr::V4(v4) => {
                        v4_map.entry(v4).or_insert(provider_peer_id);
                    }
                    IpCidr::V6(v6) => {
                        v6_map.entry(v6).or_insert(provider_peer_id);
                    }
                }
            }
            (
                Arc::new(ServiceRouteSnapshot::from_routes(generation, routes_vec)),
                Arc::new(v4_map),
                Arc::new(v6_map),
            )
        };

        let control_hop = self.control_hop.lock().unwrap().clone();
        let decision_snapshot = ForwardingDecisionSnapshot::from_parts_with_service_routes(
            generation,
            forwarding_peers.clone(),
            route_table.suppressed_peer_ids.clone(),
            delegated_ipv6_gateway_peer_id,
            route_table.next_hop_map.clone(),
            route_table_with_cost.next_hop_map.clone(),
            route_table_with_speed.next_hop_map.clone(),
            route_table.ipv4_peer_id_map.clone(),
            route_table.ipv6_peer_id_map.clone(),
            cidr_v4_map,
            cidr_v6_map,
            service_routes,
        )
        .with_delegated_ipv4_gateway(delegated_ipv4_gateway_peer_id)
        .with_control_hop(control_hop.clone());

        let has_route_input = route_input.is_some();
        let route_input_memory = if let Some(input) = route_input {
            // Charge cloned graph capacity and request-retained predecessor preparation.
            let previous_input = previous.route_input.as_ref();
            let nodes = input
                .control_graph
                .capacity()
                .0
                .max(input.graph.capacity().0)
                .max(input.speed_graph.capacity().0);
            let edges = input
                .control_graph
                .capacity()
                .1
                .saturating_add(
                    input
                        .graph
                        .capacity()
                        .1
                        .max(previous_input.map_or(0, |input| input.graph.capacity().1)),
                )
                .saturating_add(
                    input
                        .speed_graph
                        .capacity()
                        .1
                        .max(previous_input.map_or(0, |input| input.speed_graph.capacity().1)),
                );
            let hop_edges = if domains.topology {
                input.graph.capacity().1
            } else {
                previous
                    .hop_graph
                    .as_ref()
                    .map_or(0, |graph| graph.capacity().1)
            };
            let bytes = nodes
                .saturating_mul(320)
                .saturating_add(edges.saturating_add(hop_edges).saturating_mul(64));
            self.global_ctx
                .process_memory_governor()
                .try_reserve_owned(bytes)
                .map(Arc::new)
        } else if !domains.topology {
            previous.route_input_memory.clone()
        } else {
            None
        };
        let route_input = route_input
            .filter(|_| route_input_memory.is_some())
            .map(|input| {
                let mut input = input.clone();
                if let Some(previous) = &previous.route_input {
                    if !domains.topology && !domains.cost {
                        input.graph = previous.graph.clone();
                    }
                    if !domains.topology && !domains.delivery {
                        input.speed_graph = previous.speed_graph.clone();
                    }
                }
                Arc::new(input)
            })
            .or_else(|| {
                (!domains.topology && !has_route_input)
                    .then(|| previous.route_input.clone())
                    .flatten()
            });
        let next_snapshot = Arc::new(ForwardingSnapshot {
            hop_graph: if route_input_memory.is_none() {
                None
            } else if domains.topology {
                route_input
                    .as_ref()
                    .map(|input| Arc::new(input.graph.clone()))
            } else {
                previous.hop_graph.clone()
            },
            route_input_memory,
            relay_policy: self
                .global_ctx
                .get_flags()
                .relay_config()
                .policy()
                .as_str_name()
                .into(),
            route_input,
            generation,
            control_hop,
            route_table,
            route_table_with_cost,
            route_table_with_speed,
            forwarding_peers,
            foreign_network_owner_map,
            foreign_network_my_peer_id_map,
            decision_snapshot,
        });
        let source = self.forwarding_snapshot_source.read().unwrap().clone();
        if let Some(source) = source {
            self.publish_route_origin_auth_batch(&next_snapshot.route_table, generation)?;
            if source
                .publish(next_snapshot.decision_snapshot.clone())
                .is_err()
            {
                if let Some(interface) = self.publish_interface.read().unwrap().as_ref().cloned() {
                    interface.discard_origin_auth_batch(source.source_token(), generation);
                }
                return Err(super::route_trait::RouteOriginAuthPublishError::PublicationRejected);
            }
        }
        self.forwarding_snapshot.store(next_snapshot);
        self.rebuild_work
            .snapshot_publications
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Authorize complete Ethernet only from authenticated direct or attested peers.
    ///
    /// Route wire role and capability fields remain untrusted inputs. A static key
    /// in the route record must match local evidence when the route provides one.
    fn is_locally_authenticated_bridge(&self, peer_id: PeerId, route_info: &RoutePeerInfo) -> bool {
        if route_info.peer_id != peer_id || !route_info_bridge_capability(route_info) {
            return false;
        }
        let Some(authenticated) = self
            .authenticated_peers
            .get(&peer_id)
            .map(|entry| entry.value().clone())
        else {
            return false;
        };
        if authenticated.peer_id != peer_id
            || !matches!(authenticated.identity_type, PeerIdentityType::Admin)
            || !matches!(
                authenticated.secure_auth_level,
                SecureAuthLevel::PeerVerified | SecureAuthLevel::NetworkSecretConfirmed
            )
            || authenticated.public_key.len() != 32
        {
            return false;
        }
        route_info.noise_static_pubkey == authenticated.public_key
    }

    fn attested_admin_identity_evidence(
        &self,
        peer_id: PeerId,
        route_info: &RoutePeerInfo,
    ) -> Option<AuthenticatedRoutePeerEvidence> {
        if route_info.peer_id != peer_id || !route_info_admin_attestation_capable(route_info) {
            return None;
        }
        self.verified_bridge_attestations
            .get(&peer_id)
            .and_then(|attestation| {
                let live = attestation.noise_static_pubkey == route_info.noise_static_pubkey
                    && attestation.deadline > Instant::now();
                live.then(|| AuthenticatedRoutePeerEvidence {
                    peer_id,
                    identity_type: PeerIdentityType::Admin,
                    noise_static_pubkey: route_info.noise_static_pubkey.clone(),
                    secure_auth_level: SecureAuthLevel::NetworkSecretConfirmed,
                })
            })
    }

    fn attested_bridge_deadline(
        &self,
        peer_id: PeerId,
        route_info: &RoutePeerInfo,
    ) -> Option<Instant> {
        if route_info.peer_id != peer_id || !route_info_bridge_capability(route_info) {
            return None;
        }
        self.verified_bridge_attestations
            .get(&peer_id)
            .and_then(|attestation| {
                let live = attestation.bridge_input
                    && attestation.noise_static_pubkey == route_info.noise_static_pubkey
                    && attestation.deadline > Instant::now();
                live.then_some(attestation.deadline)
            })
    }

    fn bridge_evidence_for_snapshot(
        &self,
        peer_id: PeerId,
        route_info: &RoutePeerInfo,
        route_table: &RouteTableSnapshot,
        generation: u64,
    ) -> Option<BridgeRoutePeerEvidence> {
        let Some(next_hop) = route_table.get_next_hop(peer_id) else {
            return None;
        };
        if next_hop.next_hop_peer_id == peer_id && next_hop.path_len == 1 {
            self.is_locally_authenticated_bridge(peer_id, route_info)
                .then(|| BridgeRoutePeerEvidence {
                    peer_id,
                    noise_static_pubkey: route_info.noise_static_pubkey.clone(),
                    deadline: None,
                    generation,
                })
        } else {
            self.attested_bridge_deadline(peer_id, route_info)
                .map(|deadline| BridgeRoutePeerEvidence {
                    peer_id,
                    noise_static_pubkey: route_info.noise_static_pubkey.clone(),
                    deadline: Some(deadline),
                    generation,
                })
        }
    }

    fn cost_calculator_update_domains(&self) -> RouteRebuildDomains {
        let calculator = self.cost_calculator.read().unwrap();
        let Some(calculator) = calculator.as_ref() else {
            return RouteRebuildDomains::default();
        };
        RouteRebuildDomains {
            cost: calculator.cost_need_update(),
            delivery: calculator.delivery_need_update(),
            ..RouteRebuildDomains::default()
        }
    }

    fn cost_calculator_next_update_in(&self) -> Option<Duration> {
        self.cost_calculator
            .read()
            .unwrap()
            .as_ref()
            .and_then(|calculator| calculator.next_delivery_update_in())
    }

    fn handle_global_ctx_event(&self, event: &GlobalCtxEvent) {
        if matches!(event, GlobalCtxEvent::ConfigPatched) {
            self.rebuild_domains(RouteRebuildDomains::topology());
        }
        if matches!(
            event,
            GlobalCtxEvent::PeerAdded(_)
                | GlobalCtxEvent::PeerRemoved(_)
                | GlobalCtxEvent::PeerConnAdded(_)
                | GlobalCtxEvent::PeerConnRemoved(_)
        ) {
            self.mark_interface_peers_dirty();
        }
    }

    fn update_route_table_and_cached_local_conn_bitmap(&self) {
        let _rebuild_guard = self.route_rebuild_lock.lock().unwrap();
        self.update_route_table_and_cached_local_conn_bitmap_locked();
    }

    fn update_route_table_and_cached_local_conn_bitmap_locked(&self) {
        self.rebuild_domains_locked(RouteRebuildDomains::topology());
    }

    fn rebuild_domains(&self, domains: RouteRebuildDomains) {
        if !domains.needs_publication() {
            return;
        }
        let _rebuild_guard = self.route_rebuild_lock.lock().unwrap();
        self.rebuild_domains_locked(domains);
    }

    fn request_route_rebuild(&self, domains: RouteRebuildDomains) {
        if !domains.needs_publication() {
            return;
        }
        self.pending_route_rebuilds
            .fetch_or(domains.bits(), Ordering::AcqRel);
        self.route_rebuild_notify.notify_one();
    }

    async fn route_rebuild_worker(self: Arc<Self>) {
        loop {
            self.route_rebuild_notify.notified().await;
            loop {
                let bits = self.pending_route_rebuilds.swap(0, Ordering::AcqRel);
                if bits == 0 {
                    break;
                }
                let domains = RouteRebuildDomains::from_bits(bits);
                self.rebuild_domains(domains);
                if domains.topology {
                    self.notify_delegation_route_change();
                }
            }
        }
    }

    /// Recompute only the requested domains, then publish one coherent snapshot.
    ///
    /// The caller must hold `route_rebuild_lock` when it calls this method.
    fn rebuild_domains_locked(&self, domains: RouteRebuildDomains) {
        if domains.topology {
            self.update_peer_info_last_update();
        }

        let (mut effective_domains, mut build_input) = match self
            .update_route_tables_for_domains(domains)
        {
            Some(result) => {
                self.route_rebuild_failures.swap(0, Ordering::AcqRel);
                result
            }
            None => {
                let failures = self.route_rebuild_failures.swap(0, Ordering::AcqRel);
                if failures & RouteRebuildDomains::topology().bits() != 0 {
                    self.publish_conservative_forwarding_snapshot();
                    return;
                }
                let topology_is_current = self
                    .committed_topology
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|topology| {
                        topology.version == self.synced_route_info.version.get()
                    });
                if topology_is_current {
                    if domains.foreign {
                        self.update_foreign_network_owner_map();
                        self.rebuild_work
                            .owner_map_rebuilds
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    if let Err(error) = self.publish_forwarding_snapshot_for_domains(domains, None)
                    {
                        tracing::warn!(?error, "forwarding snapshot publication rejected");
                    } else if domains.foreign {
                        self.global_ctx
                            .issue_event(GlobalCtxEvent::PeerRoutesUpdated);
                    }
                    return;
                }
                let Some(result) =
                    self.update_route_tables_for_domains(RouteRebuildDomains::topology())
                else {
                    self.route_rebuild_failures.swap(0, Ordering::AcqRel);
                    self.publish_conservative_forwarding_snapshot();
                    return;
                };
                result
            }
        };

        // Sync handlers can update topology while this thread computes owner
        // maps. Do not publish policy and metadata from different topologies.
        if self.synced_route_info.version.get() != build_input.version {
            let Some((fresh_domains, fresh_input)) =
                self.update_route_tables_for_domains(RouteRebuildDomains::topology())
            else {
                self.route_rebuild_failures.swap(0, Ordering::AcqRel);
                self.publish_conservative_forwarding_snapshot();
                return;
            };
            effective_domains = fresh_domains;
            build_input = fresh_input;
        }

        if effective_domains.topology || effective_domains.foreign {
            self.update_foreign_network_owner_map();
            self.rebuild_work
                .owner_map_rebuilds
                .fetch_add(1, Ordering::Relaxed);
        }

        if self.synced_route_info.version.get() != build_input.version {
            // Coalesce another topology rebuild into the periodic update loop.
            self.mark_interface_peers_dirty();
            return;
        }
        if let Err(error) =
            self.publish_forwarding_snapshot_for_domains(effective_domains, Some(&build_input))
        {
            tracing::warn!(?error, "forwarding snapshot publication rejected");
        } else if effective_domains.topology || effective_domains.foreign {
            self.global_ctx
                .issue_event(GlobalCtxEvent::PeerRoutesUpdated);
        }
    }

    fn publish_conservative_forwarding_snapshot(&self) {
        let version = self.synced_route_info.version.get();
        self.route_table.clear_for_version(version);
        self.route_table_with_cost.clear_for_version(version);
        self.route_table_with_speed.clear_for_version(version);
        *self.committed_topology.lock().unwrap() = None;
        self.foreign_network_owner_map.clear();
        self.foreign_network_my_peer_id_map.clear();
        self.verified_bridge_attestations.clear();
        *self.bridge_attestation_next_deadline.lock().unwrap() = None;
        if let Err(error) =
            self.publish_forwarding_snapshot_for_domains(RouteRebuildDomains::topology(), None)
        {
            tracing::warn!(
                ?error,
                "conservative forwarding snapshot publication rejected"
            );
        }
    }

    fn build_route_info(&self, session: &SyncRouteSession) -> Option<Vec<RoutePeerInfo>> {
        let route_snapshot = self.forwarding_snapshot();
        let mut route_infos = Vec::new();
        let peer_infos = self.synced_route_info.peer_infos.read();
        let mut unreachable_peers_for_peer_info = session.unreachable_peers_for_peer_info.lock();
        let last_sync_succ_timestamp = session.last_sync_succ_timestamp.load();
        for (peer_id, peer_info) in peer_infos.iter().rev() {
            // stop iter if last_update of peer info is older than session.last_sync_succ_timestamp
            if let Some(last_update) = peer_info.last_update {
                let Ok(last_update) = SystemTime::try_from(last_update) else {
                    tracing::warn!(
                        peer_id,
                        "skip route info with an invalid last_update timestamp"
                    );
                    continue;
                };
                if last_sync_succ_timestamp.is_some_and(|t| last_update < t) {
                    break;
                }
            }

            if session.check_saved_peer_info_update_to_date(peer_info.peer_id, peer_info.version) {
                continue;
            }

            // do not send unreachable peer info to dst peer.
            if !route_snapshot.control_hop.contains_key(&*peer_id) {
                unreachable_peers_for_peer_info.insert(*peer_id);
                continue;
            }

            // The retry pass owns deferred peers until the destination acknowledges them.
            if !unreachable_peers_for_peer_info.contains(peer_id) {
                route_infos.push(peer_info.clone());
            }
        }

        unreachable_peers_for_peer_info.retain(|peer_id| {
            let Some(peer_info) = peer_infos.get(peer_id) else {
                // if not found in peer info map, forget this peer id.
                return false;
            };

            if session.check_saved_peer_info_update_to_date(*peer_id, peer_info.version) {
                return false;
            }
            if route_snapshot.control_hop.contains_key(&*peer_id) {
                route_infos.push(peer_info.clone());
            }

            // this round rpc may fail, so keep it and remove the id only when it's in dst_saved_map
            true
        });

        if route_infos.is_empty() {
            None
        } else {
            Some(route_infos)
        }
    }

    fn build_conn_peer_list(
        &self,
        session: &SyncRouteSession,
        estimated_size: &mut usize,
    ) -> Option<RouteConnPeerList> {
        let route_snapshot = self.forwarding_snapshot();
        let last_sync_succ_timestamp = session.last_sync_succ_timestamp.load();
        let mut peer_conn_infos = Vec::new();
        *estimated_size = 0;

        let conn_map = self.synced_route_info.conn_map.read();
        let mut unreachable_peers_for_conn_info = session.unreachable_peers_for_conn_info.lock();

        let mut add_to_conn_peer_list = |peer_id: PeerId, conn_info: &RouteConnInfo| {
            peer_conn_infos.push(PeerConnInfo {
                peer_id: Some(PeerIdVersion {
                    peer_id,
                    version: conn_info.version.get(),
                }),
                connected_peer_ids: conn_info.connected_peers.iter().copied().collect(),
            });
            *estimated_size += std::mem::size_of::<PeerIdVersion>()
                + conn_info.connected_peers.len() * std::mem::size_of::<PeerId>();
        };

        for (peer_id, conn_info) in conn_map.iter().rev() {
            // stop iter if last_update of conn info is older than session.last_sync_succ_timestamp
            let last_update = TryInto::<SystemTime>::try_into(conn_info.last_update).unwrap();
            if last_sync_succ_timestamp.is_some_and(|t| last_update < t) {
                break;
            }

            if session.check_saved_conn_version_update_to_date(*peer_id, conn_info.version.get()) {
                continue;
            }

            if !route_snapshot.control_hop.contains_key(&*peer_id) {
                unreachable_peers_for_conn_info.insert(*peer_id);
                continue;
            }

            if !unreachable_peers_for_conn_info.contains(peer_id) {
                add_to_conn_peer_list(*peer_id, conn_info);
            }
        }

        unreachable_peers_for_conn_info.retain(|peer_id| {
            let Some(conn_info) = conn_map.get(peer_id) else {
                // if not found in peer info map, forget this peer id.
                return false;
            };

            if session.check_saved_conn_version_update_to_date(*peer_id, conn_info.version.get()) {
                return false;
            }
            if route_snapshot.control_hop.contains_key(&*peer_id) {
                add_to_conn_peer_list(*peer_id, conn_info);
            }

            // this round rpc may fail, so keep it and remove the id only when it's in dst_saved_map
            true
        });

        if peer_conn_infos.is_empty() {
            return None;
        }

        Some(RouteConnPeerList { peer_conn_infos })
    }

    fn build_foreign_network_info(
        &self,
        session: &SyncRouteSession,
    ) -> Option<RouteForeignNetworkInfos> {
        let mut foreign_networks = RouteForeignNetworkInfos::default();
        for item in self.synced_route_info.foreign_network.iter() {
            if session.check_saved_foreign_network_version_update_to_date(
                item.key(),
                item.value().version,
            ) {
                continue;
            }

            foreign_networks
                .infos
                .push(route_foreign_network_infos::Info {
                    key: Some(item.key().clone()),
                    value: Some(item.value().clone()),
                });
        }

        if foreign_networks.infos.is_empty() {
            None
        } else {
            Some(foreign_networks)
        }
    }

    async fn update_my_infos(&self) -> bool {
        let my_peer_info_updated = self.update_my_peer_info();
        let my_conn_info_updated = self.update_my_conn_info().await;
        let my_foreign_network_updated = self.update_my_foreign_network().await;
        let mut untrusted_changed = false;
        if my_peer_info_updated || my_conn_info_updated {
            // The interface snapshot mutation already changed topology. Reuse one
            // forwarding snapshot for credential owner election instead of rebuilding twice.
            self.update_route_table_and_cached_local_conn_bitmap();
            let untrusted = self.refresh_credential_trusts_with_existing_topology();
            self.disconnect_untrusted_peers(&untrusted).await;
            untrusted_changed = !untrusted.is_empty();
        }

        if my_foreign_network_updated && !(my_peer_info_updated || my_conn_info_updated) {
            self.rebuild_domains(RouteRebuildDomains::foreign());
        }

        let mut delegation_state_updated = false;
        if untrusted_changed || my_peer_info_updated || my_conn_info_updated {
            // `refresh_credential_trusts_with_existing_topology` already rebuilt
            // the route table when `untrusted` or `suppressed_changed` was non-empty.
            delegation_state_updated = self.notify_delegation_route_change();
        }
        if my_peer_info_updated {
            self.update_peer_info_last_update();
        }
        my_peer_info_updated
            || my_conn_info_updated
            || my_foreign_network_updated
            || delegation_state_updated
    }

    async fn refresh_acl_groups(&self) -> bool {
        let my_peer_info_updated = self.update_my_peer_info();
        let trust_admin_groups_without_proof = self
            .global_ctx
            .get_network_identity()
            .network_secret
            .is_none();

        let peer_infos: Vec<_> = self
            .synced_route_info
            .peer_infos
            .read()
            .iter()
            .map(|(_, info)| info.clone())
            .collect();
        self.synced_route_info.verify_and_update_group_trusts(
            &peer_infos,
            &self.global_ctx.get_acl_group_declarations(),
            trust_admin_groups_without_proof,
        );

        let untrusted = self.refresh_credential_trusts_with_current_topology();
        self.disconnect_untrusted_peers(&untrusted).await;

        let mut delegation_state_updated = false;
        if my_peer_info_updated || !untrusted.is_empty() {
            // `refresh_credential_trusts_with_current_topology` already rebuilt
            // before trust evaluation and again whenever `untrusted` was non-empty.
            delegation_state_updated = self.notify_delegation_route_change();
        }
        if my_peer_info_updated {
            self.update_peer_info_last_update();
        }

        my_peer_info_updated || !untrusted.is_empty() || delegation_state_updated
    }

    fn refresh_credential_trusts_with_current_topology(&self) -> Vec<PeerId> {
        let network_identity = self.global_ctx.get_network_identity();

        // Non-reusable credential owner election depends on reachability, so rebuild the
        // route table from the latest synced peer/conn state before checking active peers.
        self.update_route_table_and_cached_local_conn_bitmap();
        self.refresh_credential_trusts_with_existing_topology_inner(network_identity)
    }

    fn refresh_credential_trusts_with_existing_topology(&self) -> Vec<PeerId> {
        let network_identity = self.global_ctx.get_network_identity();
        self.refresh_credential_trusts_with_existing_topology_inner(network_identity)
    }

    fn refresh_credential_trusts_with_existing_topology_inner(
        &self,
        network_identity: NetworkIdentity,
    ) -> Vec<PeerId> {
        let route_snapshot = self.forwarding_snapshot();

        let (untrusted, global_trusted_keys, suppressed_changed) = self
            .synced_route_info
            .verify_and_update_credential_trusts_with_active_peers_protecting(
                network_identity.network_secret.as_deref(),
                |peer_id| {
                    peer_id == self.my_peer_id || route_snapshot.control_hop.contains_key(&peer_id)
                },
                Some(self.my_peer_id),
            );
        self.global_ctx
            .update_trusted_keys(global_trusted_keys, &network_identity.network_name);

        if !untrusted.is_empty() || suppressed_changed {
            self.update_route_table_and_cached_local_conn_bitmap();
        }
        untrusted
    }

    async fn refresh_credential_trusts_and_disconnect(&self) -> bool {
        let untrusted = self.refresh_credential_trusts_with_current_topology();
        self.disconnect_untrusted_peers(&untrusted).await;
        !untrusted.is_empty()
    }

    async fn disconnect_untrusted_peers(&self, untrusted_peers: &[PeerId]) {
        if untrusted_peers.is_empty() {
            return;
        }

        let interface = {
            let guard = self.interface.lock().await;
            guard.as_ref().cloned()
        };
        let Some(interface) = interface else {
            return;
        };

        for peer_id in untrusted_peers {
            tracing::warn!(?peer_id, "disconnecting untrusted peer");
            interface.close_peer(*peer_id).await;
        }
    }

    /// The identity this node presents to any peer, mirrored from
    /// `RoutePeerInfo::new_updated_self`.
    fn local_route_identity_type(&self) -> PeerIdentityType {
        if self
            .global_ctx
            .get_hostname()
            .starts_with(PUBLIC_SERVER_HOSTNAME_PREFIX)
        {
            PeerIdentityType::ForeignRelay
        } else if self
            .global_ctx
            .get_network_identity()
            .network_secret
            .is_some()
        {
            PeerIdentityType::Admin
        } else {
            PeerIdentityType::Credential
        }
    }

    fn build_foreign_relay_conn_info(
        &self,
        session: &SyncRouteSession,
    ) -> Option<crate::proto::peer_rpc::sync_route_info_request::ConnInfo> {
        let conn_map = self.synced_route_info.conn_map.read();
        let conn_info = conn_map.get(&self.my_peer_id)?;
        let route_snapshot = self.forwarding_snapshot();

        // A ForeignRelay owns exactly one advertised topology row. Its logical
        // adjacency includes peers it can currently reach through other relays,
        // allowing a downstream tenant to route A -> R1 -> R2 -> B while R1
        // remains the sole next hop selected by that tenant. No third-party
        // connection source is asserted by this record.
        let mut connected_peer_ids = conn_info.connected_peers.clone();
        for peer_id in route_snapshot.route_table.peer_infos.keys() {
            if *peer_id != self.my_peer_id && route_snapshot.route_table.peer_reachable(*peer_id) {
                connected_peer_ids.insert(*peer_id);
            }
        }

        // Reachability can change without a direct connection mutation. Fold the
        // route topology version into this relay-owned row so those changes are
        // delivered to established synchronization sessions.
        let version = conn_info
            .version
            .get()
            .max(self.synced_route_info.version.get());
        if session.check_saved_conn_version_update_to_date(self.my_peer_id, version) {
            return None;
        }
        Some(
            RouteConnPeerList {
                peer_conn_infos: vec![PeerConnInfo {
                    peer_id: Some(PeerIdVersion {
                        peer_id: self.my_peer_id,
                        version,
                    }),
                    connected_peer_ids: connected_peer_ids.into_iter().collect(),
                }],
            }
            .into(),
        )
    }

    fn restore_forwarded_admin_attestation(&self, info: &mut RoutePeerInfo) {
        let Some(raw_info) = self.synced_route_info.raw_peer_infos.get(&info.peer_id) else {
            return;
        };
        let raw_bytes = raw_info.encode_to_vec();
        let Ok(advertised) = RoutePeerInfo::decode(raw_bytes.as_slice()) else {
            return;
        };
        if advertised.peer_id != info.peer_id
            || advertised.version != info.version
            || advertised.identity_type != PeerIdentityType::Admin as i32
            || advertised.noise_static_pubkey != info.noise_static_pubkey
            || (advertised.bridge_attestation_hmac.len() != 32
                && advertised.admin_attestation_signature.len() != 64)
        {
            return;
        }

        // Restore only fields covered by, or required to verify, the shared-secret
        // or root-signed Admin identity attestation. Other capabilities stay
        // sanitized in the relay's local typed view and in the forwarded typed record.
        SyncedRouteInfo::set_peer_identity(info, PeerIdentityType::Admin);
        info.feature_flag.get_or_insert_default().bridge_input =
            route_info_bridge_input(&advertised);
        info.bridge_attestation_hmac = advertised.bridge_attestation_hmac;
        if advertised.admin_attestation_signature.len() == 64 {
            info.admin_attestation_signature = advertised.admin_attestation_signature;
        }
        info.bridge_attestation_issued_unix_ms = advertised.bridge_attestation_issued_unix_ms;
        info.bridge_attestation_expiry_unix_ms = advertised.bridge_attestation_expiry_unix_ms;
    }

    fn build_sync_request(
        &self,
        session: &SyncRouteSession,
        dst_peer_id: PeerId,
        destination_identity_type: Option<PeerIdentityType>,
    ) -> (
        Option<Vec<RoutePeerInfo>>,
        Option<crate::proto::peer_rpc::sync_route_info_request::ConnInfo>,
        Option<RouteForeignNetworkInfos>,
    ) {
        let route_infos = self.build_route_info(session);
        let local_identity_type = self.local_route_identity_type();
        if local_identity_type == PeerIdentityType::ForeignRelay {
            let route_infos = route_infos.map(|mut infos| {
                for info in &mut infos {
                    if info.peer_id != self.my_peer_id {
                        self.restore_forwarded_admin_attestation(info);
                    }
                }
                infos
            });
            return (
                route_infos,
                self.build_foreign_relay_conn_info(session),
                None,
            );
        }
        // Receivers enforce the sender role shape from the authenticated link
        // scope. An Admin tenant is presented as ForeignRelay/SharedNode on a
        // cross-network link, so it must use the restricted self-only shape.
        let destination_scopes_sender = matches!(
            destination_identity_type,
            Some(PeerIdentityType::ForeignRelay | PeerIdentityType::SharedNode)
        );
        if matches!(local_identity_type, PeerIdentityType::Admin) && !destination_scopes_sender {
            let conn_info = self.build_conn_info(session, dst_peer_id);
            let foreign_network = self.build_foreign_network_info(session);
            return (route_infos, conn_info, foreign_network);
        }
        let route_infos = route_infos.and_then(|infos| {
            let infos = infos
                .into_iter()
                .filter(|info| info.peer_id == self.my_peer_id)
                .collect::<Vec<_>>();
            (!infos.is_empty()).then_some(infos)
        });
        (route_infos, None, None)
    }

    fn build_conn_info(
        &self,
        session: &SyncRouteSession,
        _dst_peer_id: PeerId,
    ) -> Option<crate::proto::peer_rpc::sync_route_info_request::ConnInfo> {
        let mut conn_list_estimated_size = 0;
        self.build_conn_peer_list(session, &mut conn_list_estimated_size)
            .map(Into::into)
    }

    async fn clear_expired_peer(&self) {
        let now = SystemTime::now();
        let direct_live_peers = self.collect_direct_live_peers();
        let route_snapshot = self.forwarding_snapshot();
        let mut to_remove = Vec::new();
        for (peer_id, peer_info) in self.synced_route_info.peer_infos.read().iter() {
            if *peer_id == self.my_peer_id || direct_live_peers.contains(peer_id) {
                continue;
            }
            let Some(last_update) = peer_info
                .last_update
                .and_then(|timestamp| SystemTime::try_from(timestamp).ok())
            else {
                tracing::warn!(
                    peer_id,
                    "remove route info with a missing or invalid last_update timestamp"
                );
                to_remove.push(*peer_id);
                continue;
            };

            if let Ok(d) = now.duration_since(last_update)
                && (d > REMOVE_DEAD_PEER_INFO_AFTER
                    || (d > REMOVE_UNREACHABLE_PEER_INFO_AFTER
                        && !route_snapshot.control_hop.contains_key(&*peer_id)))
            {
                to_remove.push(*peer_id);
            }
        }

        to_remove.extend(
            superseded_incarnations(
                self.my_peer_id,
                self.global_ctx.get_id(),
                self.synced_route_info
                    .peer_infos
                    .read()
                    .iter()
                    .filter(|(peer_id, _)| !to_remove.contains(*peer_id))
                    .map(|(peer_id, info)| IncarnationCandidate {
                        peer_id: *peer_id,
                        inst_id: route_peer_inst_id(info),
                        pubkey: info.noise_static_pubkey.as_slice(),
                        is_direct_live: direct_live_peers.contains(peer_id),
                        incarnation_started_unix_ms: info.incarnation_started_unix_ms,
                        last_update: info
                            .last_update
                            .and_then(|timestamp| SystemTime::try_from(timestamp).ok()),
                    }),
            )
            .into_iter()
            .filter(|peer_id| *peer_id != self.my_peer_id && !direct_live_peers.contains(peer_id)),
        );
        self.synced_route_info
            .remove_peers(to_remove.iter().copied());

        // clear expired foreign network info
        let mut to_remove = Vec::new();
        for item in self.synced_route_info.foreign_network.iter() {
            let Some(since_last_update) = item
                .value()
                .last_update
                .and_then(|x| SystemTime::try_from(x).ok())
                .and_then(|x| now.duration_since(x).ok())
            else {
                to_remove.push(item.key().clone());
                continue;
            };

            if since_last_update > REMOVE_DEAD_PEER_INFO_AFTER {
                to_remove.push(item.key().clone());
            }
        }

        for p in to_remove.iter() {
            self.synced_route_info.foreign_network.remove(p);
        }

        self.refresh_credential_trusts_and_disconnect().await;
    }

    fn build_sync_route_raw_req(
        req: &SyncRouteInfoRequest,
        raw_peer_infos: &DashMap<PeerId, DynamicMessage>,
    ) -> DynamicMessage {
        use prost_reflect::Value;

        // Transcode the request envelope without `peer_infos`, since every
        // entry is populated directly from `raw_peer_infos` right below.
        let envelope = SyncRouteInfoRequest {
            peer_infos: None,
            ..req.clone()
        };
        let mut req_dynamic_msg = DynamicMessage::new(SyncRouteInfoRequest::default().descriptor());
        req_dynamic_msg.transcode_from(&envelope).unwrap();

        let peer_infos = req.peer_infos.as_ref().map(|x| &x.items);
        if let Some(peer_infos) = peer_infos {
            let mut peer_info_raws = Vec::new();
            for peer_info in peer_infos.iter() {
                if let Some(info) = raw_peer_infos.get(&peer_info.peer_id) {
                    peer_info_raws.push(Value::Message(info.clone()));
                } else {
                    let mut p = DynamicMessage::new(RoutePeerInfo::default().descriptor());
                    p.transcode_from(peer_info).unwrap();
                    peer_info_raws.push(Value::Message(p));
                }
            }

            let mut peer_infos = DynamicMessage::new(RoutePeerInfos::default().descriptor());
            peer_infos.set_field_by_name("items", Value::List(peer_info_raws));

            req_dynamic_msg.set_field_by_name("peer_infos", Value::Message(peer_infos));
        }

        req_dynamic_msg
    }

    async fn sync_route_with_peer(
        &self,
        dst_peer_id: PeerId,
        peer_rpc: Arc<PeerRpcManager>,
        sync_as_initiator: bool,
    ) -> bool {
        let destination_identity_type = {
            let interface = self.interface.lock().await.as_ref().cloned();
            match interface {
                Some(interface) => interface.get_peer_identity_type(dst_peer_id).await,
                None => None,
            }
        };
        let Some(session) = self.get_session(dst_peer_id) else {
            // if session not exist, exit the sync loop.
            return true;
        };

        let _session_lock = session.lock.lock();

        let my_peer_id = self.my_peer_id;
        let request_session = session.dst_session_id.load(Ordering::Relaxed);

        let next_last_sync_succ_timestamp =
            self.synced_route_info.get_next_last_sync_succ_timestamp();
        let (peer_infos, conn_info, foreign_network) =
            self.build_sync_request(&session, dst_peer_id, destination_identity_type);
        if peer_infos.is_none()
            && conn_info.is_none()
            && foreign_network.is_none()
            && !session.need_sync_initiator_info.load(Ordering::Relaxed)
            && !(sync_as_initiator && session.we_are_initiator.load(Ordering::Relaxed))
        {
            return true;
        }

        tracing::debug!(
            ?foreign_network,
            "sync_route request need send to peer. my_id {:?}, dst_peer_id: {:?}, peer_infos: {:?}, conn_info: {:?}, synced_route_info: {:?} session: {:?}",
            my_peer_id,
            dst_peer_id,
            peer_infos,
            conn_info,
            self.synced_route_info,
            session
        );

        session
            .need_sync_initiator_info
            .store(false, Ordering::Relaxed);

        let rpc_stub = peer_rpc
            .rpc_client()
            .scoped_client::<PeerRouteRpcClientFactory<BaseController>>(
                self.my_peer_id,
                dst_peer_id,
                self.global_ctx.get_network_name(),
            );

        let sync_route_info_req = SyncRouteInfoRequest {
            my_peer_id,
            my_session_id: session.my_session_id.load(Ordering::Relaxed),
            is_initiator: session.we_are_initiator.load(Ordering::Relaxed),
            peer_infos: peer_infos.clone().map(|x| RoutePeerInfos { items: x }),
            conn_info: conn_info.clone(),
            foreign_network_infos: foreign_network.clone(),
        };

        let mut ctrl = BaseController::default();
        ctrl.set_timeout_ms(3000);
        ctrl.set_raw_input(
            Self::build_sync_route_raw_req(
                &sync_route_info_req,
                &self.synced_route_info.raw_peer_infos,
            )
            .encode_to_vec()
            .into(),
        );

        drop(_session_lock);
        let ret = rpc_stub
            .sync_route_info(ctrl, SyncRouteInfoRequest::default())
            .await;
        let _session_lock = session.lock.lock();

        tracing::debug!(
            "sync_route_info resp: {:?}, req: {:?}, session: {:?}, my_info: {:?}, next_last_sync_succ_timestamp: {:?}",
            ret,
            sync_route_info_req,
            session,
            self.global_ctx.network,
            next_last_sync_succ_timestamp
        );

        match ret.as_ref() {
            Err(e) => {
                tracing::error!(
                    ?ret,
                    ?my_peer_id,
                    ?dst_peer_id,
                    ?e,
                    "sync_route_info failed"
                );
                session
                    .need_sync_initiator_info
                    .store(true, Ordering::Relaxed);
            }
            Ok(resp) => {
                if let Some(err) = resp.error {
                    if err == Error::DuplicatePeerId as i32 {
                        if !self.global_ctx.get_feature_flags().is_public_server {
                            panic!("duplicate peer id");
                        }
                    } else {
                        tracing::error!(?ret, ?my_peer_id, ?dst_peer_id, "sync_route_info failed");
                        session
                            .need_sync_initiator_info
                            .store(true, Ordering::Relaxed);
                    }
                } else {
                    if !session.accept_sync_reply(
                        request_session,
                        resp.session_id,
                        next_last_sync_succ_timestamp,
                    ) {
                        return false;
                    }
                    session.rpc_tx_count.fetch_add(1, Ordering::Relaxed);

                    session
                        .dst_is_initiator
                        .store(resp.is_initiator, Ordering::Relaxed);

                    if let Some(peer_infos) = &peer_infos {
                        session.update_dst_saved_peer_info_version(peer_infos, dst_peer_id);
                    }

                    if let Some(conn_info) = &conn_info {
                        session.update_dst_saved_conn_info_version(conn_info, dst_peer_id);
                    }

                    if let Some(foreign_network) = &foreign_network {
                        session
                            .update_dst_saved_foreign_network_version(foreign_network, dst_peer_id);
                    }
                }
            }
        }
        false
    }

    fn update_peer_info_last_update(&self) {
        tracing::debug!(
            "update_peer_info_last_update, my_peer_id: {:?}, prev: {:?}, new: {:?}",
            self.my_peer_id,
            self.peer_info_last_update.load(),
            Instant::now()
        );
        self.peer_info_last_update.store(Instant::now());
    }

    fn get_peer_info_last_update(&self) -> Instant {
        self.peer_info_last_update.load()
    }

    fn get_peer_groups(&self, peer_id: PeerId) -> Arc<Vec<String>> {
        self.synced_route_info
            .group_trust_map_cache
            .get(&peer_id)
            .map(|groups| groups.value().clone())
            .unwrap_or_default()
    }

    fn clean_dst_saved_map(&self, dst_peer_id: PeerId) {
        let Some(session) = self.get_session(dst_peer_id) else {
            return;
        };

        session.clean_dst_saved_map();
    }
}

impl Drop for PeerRouteServiceImpl {
    fn drop(&mut self) {
        tracing::debug!(?self, "drop PeerRouteServiceImpl");
    }
}

#[derive(Clone)]
struct RouteSessionManager {
    service_impl: Weak<PeerRouteServiceImpl>,
    peer_rpc: Weak<PeerRpcManager>,

    sync_now_broadcast: tokio::sync::broadcast::Sender<()>,
}

impl Debug for RouteSessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteSessionManager")
            .field("dump_sessions", &self.dump_sessions())
            .finish()
    }
}

fn read_wire_varint(input: &[u8], cursor: &mut usize) -> rpc_types::error::Result<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *input.get(*cursor).ok_or_else(|| {
            rpc_types::error::Error::MalformatRpcPacket(
                "route synchronization raw request has a truncated varint".to_string(),
            )
        })?;
        *cursor += 1;
        if shift == 63 && byte > 1 {
            return Err(rpc_types::error::Error::MalformatRpcPacket(
                "route synchronization raw request varint overflows u64".to_string(),
            ));
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(rpc_types::error::Error::MalformatRpcPacket(
        "route synchronization raw request has an oversized varint".to_string(),
    ))
}

fn skip_wire_value(
    input: &[u8],
    cursor: &mut usize,
    wire_type: u64,
) -> rpc_types::error::Result<()> {
    match wire_type {
        0 => {
            read_wire_varint(input, cursor)?;
        }
        1 => {
            *cursor = (*cursor).checked_add(8).ok_or_else(|| {
                rpc_types::error::Error::MalformatRpcPacket(
                    "route synchronization raw request offset overflow".to_string(),
                )
            })?;
        }
        2 => {
            let length = usize::try_from(read_wire_varint(input, cursor)?).map_err(|_| {
                rpc_types::error::Error::MalformatRpcPacket(
                    "route synchronization raw request length is too large".to_string(),
                )
            })?;
            *cursor = (*cursor).checked_add(length).ok_or_else(|| {
                rpc_types::error::Error::MalformatRpcPacket(
                    "route synchronization raw request offset overflow".to_string(),
                )
            })?;
        }
        5 => {
            *cursor = (*cursor).checked_add(4).ok_or_else(|| {
                rpc_types::error::Error::MalformatRpcPacket(
                    "route synchronization raw request offset overflow".to_string(),
                )
            })?;
        }
        _ => {
            return Err(rpc_types::error::Error::MalformatRpcPacket(
                "route synchronization raw request has an unsupported wire type".to_string(),
            ));
        }
    }
    if *cursor > input.len() {
        return Err(rpc_types::error::Error::MalformatRpcPacket(
            "route synchronization raw request has a truncated field".to_string(),
        ));
    }
    Ok(())
}

fn get_raw_peer_infos(input: &[u8]) -> rpc_types::error::Result<Vec<DynamicMessage>> {
    if input.len() > MAX_ROUTE_SYNC_RAW_REQUEST_BYTES {
        return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
            "route synchronization raw request is too large: {}",
            input.len()
        )));
    }

    let mut cursor = 0usize;
    let mut peer_info_bytes = 0usize;
    let mut raw_peer_infos = Vec::new();
    while cursor < input.len() {
        let key = read_wire_varint(input, &mut cursor)?;
        let field_number = key >> 3;
        let wire_type = key & 0x07;
        if field_number == 4 && wire_type == 2 {
            let length = usize::try_from(read_wire_varint(input, &mut cursor)?).map_err(|_| {
                rpc_types::error::Error::MalformatRpcPacket(
                    "route synchronization peer-info container is too large".to_string(),
                )
            })?;
            let end = cursor.checked_add(length).ok_or_else(|| {
                rpc_types::error::Error::MalformatRpcPacket(
                    "route synchronization peer-info container offset overflow".to_string(),
                )
            })?;
            if end > input.len() {
                return Err(rpc_types::error::Error::MalformatRpcPacket(
                    "route synchronization peer-info container is truncated".to_string(),
                ));
            }

            let mut nested = cursor;
            while nested < end {
                let nested_key = read_wire_varint(input, &mut nested)?;
                let nested_field = nested_key >> 3;
                let nested_wire = nested_key & 0x07;
                if nested_field == 1 && nested_wire == 2 {
                    let item_length = usize::try_from(read_wire_varint(input, &mut nested)?)
                        .map_err(|_| {
                            rpc_types::error::Error::MalformatRpcPacket(
                                "route synchronization peer info is too large".to_string(),
                            )
                        })?;
                    if item_length > MAX_ROUTE_SYNC_RAW_PEER_INFO_BYTES {
                        return Err(rpc_types::error::Error::MalformatRpcPacket(
                            "route synchronization peer info exceeds the raw size budget"
                                .to_string(),
                        ));
                    }
                    peer_info_bytes =
                        peer_info_bytes.checked_add(item_length).ok_or_else(|| {
                            rpc_types::error::Error::MalformatRpcPacket(
                                "route synchronization raw peer-info size overflow".to_string(),
                            )
                        })?;
                    if peer_info_bytes > MAX_ROUTE_SYNC_CREDENTIAL_BYTES_PER_REQUEST {
                        return Err(rpc_types::error::Error::MalformatRpcPacket(
                            "route synchronization raw peer-info data is too large".to_string(),
                        ));
                    }
                    nested = nested.checked_add(item_length).ok_or_else(|| {
                        rpc_types::error::Error::MalformatRpcPacket(
                            "route synchronization raw peer-info offset overflow".to_string(),
                        )
                    })?;
                    if nested > end {
                        return Err(rpc_types::error::Error::MalformatRpcPacket(
                            "route synchronization raw peer info is truncated".to_string(),
                        ));
                    }
                    let item_start = nested - item_length;
                    let raw = DynamicMessage::decode(
                        RoutePeerInfo::default().descriptor(),
                        &input[item_start..nested],
                    )
                    .map_err(|error| {
                        rpc_types::error::Error::MalformatRpcPacket(format!(
                            "route synchronization raw peer info decode failed: {error}"
                        ))
                    })?;
                    raw_peer_infos.push(raw);
                    continue;
                }
                skip_wire_value(input, &mut nested, nested_wire)?;
            }
            if nested != end {
                return Err(rpc_types::error::Error::MalformatRpcPacket(
                    "route synchronization peer-info container has a malformed field".to_string(),
                ));
            }
            cursor = end;
        } else {
            skip_wire_value(input, &mut cursor, wire_type)?;
        }
    }
    Ok(raw_peer_infos)
}

#[derive(Clone, Debug, Default)]
struct RouteSyncValidationProof {
    credential: Option<TrustedCredentialPubkey>,
}

#[async_trait::async_trait]
impl PeerRouteRpc for RouteSessionManager {
    type Controller = BaseController;
    async fn sync_route_info(
        &self,
        ctrl: BaseController,
        request: SyncRouteInfoRequest,
    ) -> Result<SyncRouteInfoResponse, rpc_types::error::Error> {
        let from_peer_id = request.my_peer_id;
        let authenticated_peer_id = ctrl.authenticated_peer_id().ok_or_else(|| {
            rpc_types::error::Error::MalformatRpcPacket(
                "route synchronization requires an authenticated peer".to_string(),
            )
        })?;
        if authenticated_peer_id != from_peer_id {
            return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                "route synchronization peer mismatch: authenticated {authenticated_peer_id}, claimed {from_peer_id}"
            )));
        }
        let authenticated_peer_identity_type =
            ctrl.authenticated_peer_identity_type().ok_or_else(|| {
                rpc_types::error::Error::MalformatRpcPacket(
                    "route synchronization requires an authenticated peer role".to_string(),
                )
            })?;
        let from_session_id = request.my_session_id;
        let is_initiator = request.is_initiator;
        let peer_infos = request.peer_infos.map(|x| x.items);
        let conn_info = request.conn_info;
        let foreign_network = request.foreign_network_infos;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(i64::MAX);
        let credential_info = if matches!(
            authenticated_peer_identity_type,
            PeerIdentityType::Credential
        ) {
            let service_impl = self
                .service_impl
                .upgrade()
                .ok_or_else(|| rpc_types::error::Error::Shutdown)?;
            service_impl
                .get_peer_public_key_from_interface(from_peer_id)
                .await
                .and_then(|pubkey| {
                    service_impl
                        .synced_route_info
                        .get_credential_info_by_pubkey(&pubkey)
                })
                .filter(|credential| {
                    credential_is_current(
                        credential,
                        service_impl.global_ctx.get_credential_manager(),
                        now_unix,
                    )
                })
        } else {
            None
        };
        validate_route_sync_role_shape(
            from_peer_id,
            authenticated_peer_identity_type,
            peer_infos.as_deref(),
            conn_info.as_ref(),
            foreign_network.as_ref(),
        )?;
        if let Some(peer_infos) = peer_infos.as_deref() {
            validate_route_peer_infos(peer_infos)?;
        }
        if let Some(conn_info) = conn_info.as_ref() {
            validate_route_conn_info(conn_info)?;
        }
        if let Some(foreign_network) = foreign_network.as_ref() {
            validate_route_foreign_network_info(foreign_network)?;
        }
        let raw_peer_infos = if let Some(peer_infos_ref) = &peer_infos {
            let raw_input = ctrl.get_raw_input().ok_or_else(|| {
                rpc_types::error::Error::MalformatRpcPacket(
                    "route synchronization request has no raw input".to_string(),
                )
            })?;
            let r = get_raw_peer_infos(raw_input.as_ref())?;
            if r.len() != peer_infos_ref.len() {
                return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                    "route synchronization peer info count mismatch: decoded {}, request {}",
                    r.len(),
                    peer_infos_ref.len()
                )));
            }
            for (index, (raw, typed)) in r.iter().zip(peer_infos_ref).enumerate() {
                let Some(raw_peer_id) = raw
                    .get_field_by_name("peer_id")
                    .and_then(|field| field.as_u32())
                else {
                    return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                        "route synchronization raw peer info {index} has no valid peer_id"
                    )));
                };
                if raw_peer_id != typed.peer_id {
                    return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                        "route synchronization raw peer id {raw_peer_id} does not match typed peer id {}",
                        typed.peer_id
                    )));
                }
            }
            Some(r)
        } else {
            None
        };

        let ret = self
            .do_sync_route_info_validated(
                from_peer_id,
                from_session_id,
                is_initiator,
                peer_infos,
                raw_peer_infos,
                conn_info,
                foreign_network,
                authenticated_peer_identity_type,
                RouteSyncValidationProof {
                    credential: credential_info,
                },
            )
            .await;

        Ok(match ret {
            Ok(v) => v,
            Err(e) => SyncRouteInfoResponse {
                error: Some(e as i32),
                ..Default::default()
            },
        })
    }
}

impl RouteSessionManager {
    fn new(service_impl: Arc<PeerRouteServiceImpl>, peer_rpc: Arc<PeerRpcManager>) -> Self {
        RouteSessionManager {
            service_impl: Arc::downgrade(&service_impl),
            peer_rpc: Arc::downgrade(&peer_rpc),

            sync_now_broadcast: tokio::sync::broadcast::channel(100).0,
        }
    }

    async fn session_task(
        peer_rpc: Weak<PeerRpcManager>,
        service_impl: Weak<PeerRouteServiceImpl>,
        dst_peer_id: PeerId,
        mut sync_now: tokio::sync::broadcast::Receiver<()>,
    ) {
        const RETRY_BASE_MS: u64 = 50;
        const RETRY_MAX_MS: u64 = 5000;

        let mut last_sync = Instant::now();
        let mut last_clean_dst_saved_map = Instant::now();
        // Keep retry_delay_ms across outer iterations so that rapid
        // connect/disconnect flaps don't fully reset the backoff.
        let mut retry_delay_ms = RETRY_BASE_MS;
        loop {
            loop {
                let Some(service_impl) = service_impl.clone().upgrade() else {
                    return;
                };

                let Some(peer_rpc) = peer_rpc.clone().upgrade() else {
                    return;
                };

                // if we are initiator, we should ensure the dst has the session.
                let sync_as_initiator = if last_sync.elapsed().as_secs() > 10 {
                    last_sync = Instant::now();
                    true
                } else {
                    false
                };

                if service_impl
                    .sync_route_with_peer(dst_peer_id, peer_rpc.clone(), sync_as_initiator)
                    .await
                {
                    if last_clean_dst_saved_map.elapsed().as_secs() > 60 {
                        last_clean_dst_saved_map = Instant::now();
                        service_impl.clean_dst_saved_map(dst_peer_id);
                    }
                    // Successful sync: decay backoff towards base so the next
                    // real failure still starts at a reasonable level, but
                    // don't fully reset to avoid 50ms bursts during flapping.
                    retry_delay_ms = (retry_delay_ms / 2).max(RETRY_BASE_MS);
                    break;
                }

                drop(service_impl);
                drop(peer_rpc);

                tokio::time::sleep(Duration::from_millis(retry_delay_ms)).await;
                retry_delay_ms = (retry_delay_ms * 2).min(RETRY_MAX_MS);
            }

            sync_now = sync_now.resubscribe();

            select! {
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                ret = sync_now.recv() => if let Err(e) = ret {
                    tracing::debug!(?e, "session_task sync_now recv failed, peer route may exit");
                    break;
                }
            }
        }
    }

    fn stop_session(&self, peer_id: PeerId) -> Result<(), Error> {
        tracing::warn!(?peer_id, "stop route sync session");
        let Some(service_impl) = self.service_impl.upgrade() else {
            return Err(Error::Stopped);
        };
        service_impl.remove_session(peer_id);
        Ok(())
    }

    fn start_session_task(&self, session: &SyncRouteSession) {
        if !session.task.is_running() {
            session.task.set_task(tokio::spawn(Self::session_task(
                self.peer_rpc.clone(),
                self.service_impl.clone(),
                session.dst_peer_id,
                self.sync_now_broadcast.subscribe(),
            )));
        }
    }

    fn get_or_start_session(&self, peer_id: PeerId) -> Result<Arc<SyncRouteSession>, Error> {
        let Some(service_impl) = self.service_impl.upgrade() else {
            return Err(Error::Stopped);
        };

        tracing::info!(?service_impl.my_peer_id, ?peer_id, "start route sync session");

        let session = service_impl.get_or_create_session(peer_id);
        self.start_session_task(&session);
        Ok(session)
    }

    async fn maintain_sessions(&self, service_impl: Arc<PeerRouteServiceImpl>) -> bool {
        let mut cur_dst_peer_id_to_initiate = None;
        let mut next_sleep_ms = 0;
        loop {
            let mut recv = self.sync_now_broadcast.subscribe();
            select! {
                _ = tokio::time::sleep(Duration::from_millis(next_sleep_ms)) => {}
                _ = recv.recv() => {}
            }

            let interface_snapshot = service_impl.interface_peer_snapshot().await;
            let peers = &interface_snapshot.peers;
            let authentication_update = if service_impl
                .applied_interface_peers_generation
                .load(Ordering::Acquire)
                != interface_snapshot.generation
            {
                let update =
                    service_impl.apply_authenticated_interface_snapshot(&interface_snapshot);
                service_impl
                    .applied_interface_peers_generation
                    .store(interface_snapshot.generation, Ordering::Release);
                if update.changed {
                    service_impl.update_route_table_and_cached_local_conn_bitmap();
                }
                update
            } else {
                AuthenticatedPeerSnapshotUpdate::default()
            };
            let session_peers = self.list_session_peer_set();
            for peer_id in session_peers.iter() {
                if !peers.contains(peer_id) {
                    if Some(*peer_id) == cur_dst_peer_id_to_initiate {
                        cur_dst_peer_id_to_initiate = None;
                    }
                    let _ = self.stop_session(*peer_id);
                }
            }

            // find peer_ids that are not initiators.
            let mut initiator_candidates = Vec::new();
            for peer_id in peers.iter().copied() {
                // Step 9a: Filter route sync session candidates based on direct auth level.
                // - Credential nodes only initiate sessions to admin nodes (not other credential nodes)
                // - Admin nodes don't initiate sessions to credential nodes
                let Some(evidence) = interface_snapshot.authenticated.get(&peer_id) else {
                    service_impl.mark_interface_peers_dirty();
                    tracing::warn!(peer_id, "route session skipped missing peer evidence");
                    continue;
                };
                let Some(identity_type) = evidence.identity_type else {
                    service_impl.mark_interface_peers_dirty();
                    tracing::warn!(
                        peer_id,
                        "route session skipped an unknown peer identity type"
                    );
                    continue;
                };
                let Some(public_key) = evidence.public_key.as_ref() else {
                    service_impl.mark_interface_peers_dirty();
                    tracing::warn!(peer_id, "route session skipped a peer without a public key");
                    continue;
                };
                let secure_auth_level = evidence
                    .secure_auth_level
                    .unwrap_or(SecureAuthLevel::EncryptedUnauthenticated);
                let Some(authenticated) = service_impl.authenticated_peers.get(&peer_id) else {
                    tracing::warn!(peer_id, "route session skipped unauthenticated peer");
                    continue;
                };
                if authenticated.identity_type != identity_type
                    || authenticated.public_key != *public_key
                    || authenticated.secure_auth_level != secure_auth_level
                {
                    tracing::warn!(
                        peer_id,
                        "route session rejected conflicting peer authentication"
                    );
                    continue;
                }
                if authentication_update.conflicts.contains(&peer_id) {
                    tracing::warn!(
                        peer_id,
                        "route session rejected conflicting peer authentication"
                    );
                    continue;
                }
                if matches!(identity_type, PeerIdentityType::Credential) {
                    continue;
                }

                let Some(session) = service_impl.get_session(peer_id) else {
                    initiator_candidates.push(peer_id);
                    continue;
                };

                if !session.dst_is_initiator.load(Ordering::Relaxed) {
                    initiator_candidates.push(peer_id);
                }
            }

            if initiator_candidates.is_empty() {
                next_sleep_ms = 1000;
                continue;
            }

            let mut new_initiator_dst = None;
            // if any peer has NoPAT or OpenInternet stun type, we should use it.
            let route_snapshot = service_impl.forwarding_snapshot();
            for peer_id in initiator_candidates.iter() {
                let Some(nat_type) = route_snapshot.route_table.get_udp_nat_type(*peer_id) else {
                    continue;
                };
                if nat_type == NatType::NoPat || nat_type == NatType::OpenInternet {
                    new_initiator_dst = Some(*peer_id);
                    break;
                }
            }
            if new_initiator_dst.is_none() {
                new_initiator_dst = Some(*initiator_candidates.first().unwrap());
            }

            if new_initiator_dst != cur_dst_peer_id_to_initiate {
                tracing::warn!(
                    "new_initiator: {:?}, prev: {:?}, my_id: {:?}",
                    new_initiator_dst,
                    cur_dst_peer_id_to_initiate,
                    service_impl.my_peer_id
                );
                // update initiator flag for previous session
                if let Some(cur_peer_id_to_initiate) = cur_dst_peer_id_to_initiate
                    && let Some(session) = service_impl.get_session(cur_peer_id_to_initiate)
                {
                    session.update_initiator_flag(false);
                }

                cur_dst_peer_id_to_initiate = new_initiator_dst;
                // update initiator flag for new session
                let Ok(session) = self.get_or_start_session(new_initiator_dst.unwrap()) else {
                    tracing::warn!("get_or_start_session failed");
                    continue;
                };
                session.update_initiator_flag(true);
                self.sync_now("update_initiator_flag");
            }

            // clear sessions that are neither dst_initiator or we_are_initiator.
            for peer_id in session_peers.iter() {
                if let Some(session) = service_impl.get_session(*peer_id) {
                    if (session.dst_is_initiator.load(Ordering::Relaxed)
                        || session.we_are_initiator.load(Ordering::Relaxed)
                        || session.need_sync_initiator_info.load(Ordering::Relaxed))
                        && session.task.is_running()
                    {
                        continue;
                    }
                    let _ = self.stop_session(*peer_id);
                }
            }

            next_sleep_ms = 1000;
        }
    }

    fn list_session_peer_set(&self) -> BTreeSet<PeerId> {
        let Some(service_impl) = self.service_impl.upgrade() else {
            return BTreeSet::new();
        };

        service_impl.list_session_peers().into_iter().collect()
    }

    fn dump_sessions(&self) -> Result<String, Error> {
        let Some(service_impl) = self.service_impl.upgrade() else {
            return Err(Error::Stopped);
        };

        let mut ret = format!("my_peer_id: {:?}\n", service_impl.my_peer_id);
        for item in service_impl.sessions.iter() {
            ret += format!(
                "    session: {}, {}\n",
                item.key(),
                item.value().short_debug_string()
            )
            .as_str();
        }

        Ok(ret.to_string())
    }

    fn sync_now(&self, reason: &str) {
        let ret = self.sync_now_broadcast.send(());
        tracing::debug!(?ret, ?reason, "sync_now_broadcast.send");
    }

    fn extract_credential_peer_info(
        &self,
        from_peer_id: PeerId,
        peer_infos: &[RoutePeerInfo],
        raw_peer_infos: &[DynamicMessage],
        credential: &TrustedCredentialPubkey,
    ) -> Option<(RoutePeerInfo, DynamicMessage)> {
        let info_idx = peer_infos.iter().position(|p| p.peer_id == from_peer_id)?;
        if credential.pubkey.len() != 32 {
            return None;
        }
        let mut info = peer_infos[info_idx].clone();
        let mut raw_info = raw_peer_infos[info_idx].clone();
        // The authenticated credential key is the route identity. Do not
        // retain a different key claimed by the route sender.
        info.noise_static_pubkey = credential.pubkey.clone();
        // Credential peers cannot delegate trust to another credential.
        info.trusted_credential_pubkeys.clear();
        let allowed_cidrs = &credential.allowed_proxy_cidrs;
        // Filter proxy_cidrs to only those allowed by credential
        if !allowed_cidrs.is_empty() {
            info.proxy_cidrs.retain(|cidr| {
                allowed_cidrs
                    .iter()
                    .any(|allowed| cidr_is_subset_str(cidr, allowed))
            });
        } else {
            // No allowed_proxy_cidrs → no proxy_cidrs allowed
            info.proxy_cidrs.clear();
        }
        SyncedRouteInfo::set_peer_identity(&mut info, PeerIdentityType::Credential);
        SyncedRouteInfo::sanitize_untrusted_role_capabilities(
            &mut info,
            PeerIdentityType::Credential,
        );
        patch_raw_from_info(
            &mut raw_info,
            &info,
            &[
                "proxy_cidrs",
                "feature_flag",
                "identity_type",
                "noise_static_pubkey",
                "trusted_credential_pubkeys",
            ],
        );
        Some((info, raw_info))
    }

    fn extract_shared_node_peer_info(
        &self,
        from_peer_id: PeerId,
        peer_infos: &[RoutePeerInfo],
        raw_peer_infos: &[DynamicMessage],
    ) -> Option<(RoutePeerInfo, DynamicMessage)> {
        let info_idx = peer_infos.iter().position(|p| p.peer_id == from_peer_id)?;
        let mut info = peer_infos[info_idx].clone();
        let mut raw_info = raw_peer_infos[info_idx].clone();
        info.proxy_cidrs.clear();
        info.groups.clear();
        info.trusted_credential_pubkeys.clear();
        SyncedRouteInfo::set_peer_identity(&mut info, PeerIdentityType::SharedNode);
        SyncedRouteInfo::sanitize_untrusted_role_capabilities(
            &mut info,
            PeerIdentityType::SharedNode,
        );
        // Keep the advertised identity and feature flag in the raw carrier. The
        // local typed view above remains scoped as SharedNode, while a public
        // ForeignRelay can later forward the tenant's independently verifiable
        // Admin attestation to peers that know this network's secret.
        patch_raw_from_info(
            &mut raw_info,
            &info,
            &["proxy_cidrs", "groups", "trusted_credential_pubkeys"],
        );
        Some((info, raw_info))
    }

    fn extract_foreign_relay_peer_infos(
        &self,
        from_peer_id: PeerId,
        peer_infos: &[RoutePeerInfo],
        raw_peer_infos: &[DynamicMessage],
    ) -> (Vec<RoutePeerInfo>, Vec<DynamicMessage>) {
        peer_infos
            .iter()
            .cloned()
            .zip(raw_peer_infos.iter().cloned())
            .map(|(mut info, mut raw_info)| {
                if info.peer_id == from_peer_id {
                    info.proxy_cidrs.clear();
                    info.groups.clear();
                    info.trusted_credential_pubkeys.clear();
                    SyncedRouteInfo::set_peer_identity(&mut info, PeerIdentityType::ForeignRelay);
                    SyncedRouteInfo::sanitize_untrusted_role_capabilities(
                        &mut info,
                        PeerIdentityType::ForeignRelay,
                    );
                    patch_raw_from_info(
                        &mut raw_info,
                        &info,
                        &[
                            "proxy_cidrs",
                            "groups",
                            "trusted_credential_pubkeys",
                            "feature_flag",
                            "multicast_groups",
                            "identity_type",
                        ],
                    );
                }
                (info, raw_info)
            })
            .unzip()
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_sync_route_info_validated(
        &self,
        from_peer_id: PeerId,
        from_session_id: SessionId,
        is_initiator: bool,
        peer_infos: Option<Vec<RoutePeerInfo>>,
        raw_peer_infos: Option<Vec<DynamicMessage>>,
        conn_info: Option<crate::proto::peer_rpc::sync_route_info_request::ConnInfo>,
        foreign_network: Option<RouteForeignNetworkInfos>,
        from_identity_type: PeerIdentityType,
        validation: RouteSyncValidationProof,
    ) -> Result<SyncRouteInfoResponse, Error> {
        let Some(service_impl) = self.service_impl.upgrade() else {
            return Err(Error::Stopped);
        };

        let my_peer_id = service_impl.my_peer_id;
        let session = self.get_or_start_session(from_peer_id)?;
        let from_is_credential = matches!(from_identity_type, PeerIdentityType::Credential);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(i64::MAX);
        let credential_info = if from_is_credential {
            if validation.credential.is_some() {
                validation.credential
            } else {
                service_impl
                    .get_peer_public_key_from_interface(from_peer_id)
                    .await
                    .and_then(|pubkey| {
                        service_impl
                            .synced_route_info
                            .get_credential_info_by_pubkey(&pubkey)
                    })
                    .filter(|credential| {
                        credential_is_current(
                            credential,
                            service_impl.global_ctx.get_credential_manager(),
                            now_unix,
                        )
                    })
            }
        } else {
            None
        };
        if from_is_credential && credential_info.is_none() {
            // no credential found
            return Err(Error::Stopped);
        }

        let _session_lock = session.lock.lock();

        session.rpc_rx_count.fetch_add(1, Ordering::Relaxed);

        session.update_dst_session_id(from_session_id);

        let mut need_update_route_table = false;
        let mut need_reverse_sync = false;
        let mut untrusted_peers = Vec::new();

        if let Some(peer_infos) = &peer_infos {
            let Some(raw_peer_infos) = raw_peer_infos.as_deref() else {
                return Err(Error::Stopped);
            };
            let restricted_info = match from_identity_type {
                PeerIdentityType::Admin => None,
                PeerIdentityType::Credential => self
                    .extract_credential_peer_info(
                        from_peer_id,
                        peer_infos,
                        raw_peer_infos,
                        credential_info.as_ref().unwrap(),
                    )
                    .map(|(info, raw)| (vec![info], vec![raw]))
                    .or_else(|| Some((Vec::new(), Vec::new()))),
                PeerIdentityType::SharedNode => self
                    .extract_shared_node_peer_info(from_peer_id, peer_infos, raw_peer_infos)
                    .map(|(info, raw)| (vec![info], vec![raw]))
                    .or_else(|| Some((Vec::new(), Vec::new()))),
                PeerIdentityType::ForeignRelay => Some(self.extract_foreign_relay_peer_infos(
                    from_peer_id,
                    peer_infos,
                    raw_peer_infos,
                )),
            };
            let (pi, rpi) = restricted_info
                .as_ref()
                .map(|(infos, raw)| (infos.as_slice(), raw.as_slice()))
                .unwrap_or((peer_infos.as_slice(), raw_peer_infos));
            let accept_conn_info = match from_identity_type {
                PeerIdentityType::Admin | PeerIdentityType::ForeignRelay => true,
                PeerIdentityType::Credential | PeerIdentityType::SharedNode => false,
            };
            let foreign_relay_overwrite =
                matches!(from_identity_type, PeerIdentityType::ForeignRelay)
                    && pi.iter().any(|info| {
                        info.peer_id == my_peer_id
                            || (info.peer_id != from_peer_id
                                && service_impl.authenticated_peers.contains_key(&info.peer_id))
                    });
            if foreign_relay_overwrite {
                tracing::warn!(
                    from_peer_id,
                    "foreign relay attempted to overwrite an authenticated local peer"
                );
                need_update_route_table |= service_impl
                    .synced_route_info
                    .update_peer_infos_and_conn_info_with_authority(
                        my_peer_id,
                        service_impl.my_peer_route_id,
                        from_peer_id,
                        &[],
                        &[],
                        None,
                        false,
                    )?;
            } else {
                let from_foreign_relay =
                    matches!(from_identity_type, PeerIdentityType::ForeignRelay);
                let topology_changed = service_impl
                    .synced_route_info
                    .update_peer_infos_and_conn_info_with_authority_and_source(
                        my_peer_id,
                        service_impl.my_peer_route_id,
                        from_peer_id,
                        pi,
                        rpi,
                        accept_conn_info.then_some(conn_info.as_ref()).flatten(),
                        accept_conn_info,
                        from_foreign_relay,
                    )?;
                if !pi.is_empty() {
                    let trust_admin_groups_without_proof = service_impl
                        .global_ctx
                        .get_network_identity()
                        .network_secret
                        .is_none();
                    service_impl
                        .synced_route_info
                        .verify_and_update_group_trusts(
                            pi,
                            &service_impl.global_ctx.get_acl_group_declarations(),
                            trust_admin_groups_without_proof,
                        );
                    if matches!(from_identity_type, PeerIdentityType::Admin) {
                        let local_peer_infos = service_impl.synced_route_info.peer_infos.read();
                        let mut acked_infos = Vec::with_capacity(pi.len());
                        for info in pi {
                            let peer_sent_sanitized_copy = !service_impl
                                .synced_route_info
                                .sanitized_foreign_peer_infos
                                .contains_key(&info.peer_id)
                                && local_peer_infos.get(&info.peer_id).is_some_and(|local| {
                                    SyncedRouteInfo::route_info_missing_local_unsanitized_fields(
                                        info, local,
                                    )
                                });
                            if peer_sent_sanitized_copy {
                                session.dst_saved_peer_info_versions.remove(&info.peer_id);
                                session.last_sync_succ_timestamp.store(None);
                                need_reverse_sync = true;
                            } else {
                                acked_infos.push(info.clone());
                            }
                        }
                        drop(local_peer_infos);
                        session.update_dst_saved_peer_info_version(&acked_infos, from_peer_id);
                    } else {
                        session.update_dst_saved_peer_info_version(pi, from_peer_id);
                    }
                }
                if accept_conn_info && let Some(conn_info) = conn_info.as_ref() {
                    session.update_dst_saved_conn_info_version(conn_info, from_peer_id);
                }
                need_update_route_table |= topology_changed;
            }
        } else if let Some(conn_info) = &conn_info {
            let accept_conn_info = match from_identity_type {
                PeerIdentityType::Admin | PeerIdentityType::ForeignRelay => true,
                PeerIdentityType::Credential | PeerIdentityType::SharedNode => false,
            };
            let topology_changed = service_impl
                .synced_route_info
                .update_peer_infos_and_conn_info_with_authority(
                    my_peer_id,
                    service_impl.my_peer_route_id,
                    from_peer_id,
                    &[],
                    &[],
                    accept_conn_info.then_some(conn_info),
                    accept_conn_info,
                )?;
            if accept_conn_info {
                session.update_dst_saved_conn_info_version(conn_info, from_peer_id);
            }
            need_update_route_table |= topology_changed;
        } else if !matches!(
            from_identity_type,
            PeerIdentityType::Admin | PeerIdentityType::ForeignRelay
        ) {
            need_update_route_table |= service_impl
                .synced_route_info
                .update_peer_infos_and_conn_info_with_authority(
                    my_peer_id,
                    service_impl.my_peer_route_id,
                    from_peer_id,
                    &[],
                    &[],
                    None,
                    false,
                )?;
        }

        if need_update_route_table {
            untrusted_peers = service_impl.refresh_credential_trusts_with_current_topology();
        }

        let mut foreign_network_changed = false;
        if let Some(foreign_network) = &foreign_network {
            if matches!(from_identity_type, PeerIdentityType::Admin) {
                foreign_network_changed = service_impl
                    .synced_route_info
                    .update_foreign_network(foreign_network);
                session.update_dst_saved_foreign_network_version(foreign_network, from_peer_id);
            }
        }

        if foreign_network_changed && !need_update_route_table {
            service_impl.request_route_rebuild(RouteRebuildDomains::foreign());
        }

        tracing::debug!(
            from_peer_id,
            is_initiator,
            peer_info_count = peer_infos.as_ref().map_or(0, Vec::len),
            has_connection_info = conn_info.is_some(),
            route_version = service_impl.synced_route_info.version.get(),
            "handled route synchronization"
        );

        session
            .dst_is_initiator
            .store(is_initiator, Ordering::Relaxed);
        let is_initiator = session.we_are_initiator.load(Ordering::Relaxed);
        let session_id = session.my_session_id.load(Ordering::Relaxed);

        drop(_session_lock);
        service_impl
            .disconnect_untrusted_peers(&untrusted_peers)
            .await;

        // Only trigger reverse sync when we actually received new data that
        // needs to be propagated to other peers.  Previously this was
        // unconditional, which created an A→B→A→B ping-pong storm even when
        // there was nothing new to propagate.
        if need_update_route_table || foreign_network_changed || need_reverse_sync {
            self.sync_now("sync_route_info");
        }

        Ok(SyncRouteInfoResponse {
            is_initiator,
            session_id,
            error: None,
        })
    }
}

struct PeerRouteDelegationHandle {
    service_impl: Weak<PeerRouteServiceImpl>,
}

impl SubnetDelegationRouteControl for PeerRouteDelegationHandle {
    fn my_peer_id(&self) -> PeerId {
        self.service_impl
            .upgrade()
            .map(|service_impl| service_impl.my_peer_id)
            .unwrap_or_default()
    }

    fn peer_route_snapshot(&self) -> Vec<DelegationPeerRouteInfo> {
        let Some(service_impl) = self.service_impl.upgrade() else {
            return Vec::new();
        };

        let snapshot = service_impl.forwarding_snapshot();
        service_impl
            .synced_route_info
            .peer_infos
            .read()
            .iter()
            .map(|(peer_id, info)| DelegationPeerRouteInfo {
                peer_id: *peer_id,
                inst_id: route_peer_inst_id(info),
                peer_key: info.noise_static_pubkey.clone(),
                ipv4_addr: info.ipv4_addr.map(Into::into),
                hostname: info.hostname.clone().unwrap_or_default(),
                advertised_pools: info.delegated_pools.clone(),
                delegated_leases: info.delegated_leases.clone(),
                reachable: *peer_id == service_impl.my_peer_id
                    || snapshot.route_table.peer_reachable(*peer_id),
            })
            .collect()
    }

    fn publish_self_delegation(
        &self,
        pools: Vec<DelegatedPoolAdvertisement>,
        leases: Vec<DelegatedLeaseAdvertisement>,
    ) -> bool {
        let Some(service_impl) = self.service_impl.upgrade() else {
            return false;
        };

        let mut pools_guard = service_impl.self_delegated_pools.lock().unwrap();
        let mut leases_guard = service_impl.self_delegated_leases.lock().unwrap();
        if *pools_guard == pools && *leases_guard == leases {
            return false;
        }
        *pools_guard = pools;
        *leases_guard = leases;
        drop(leases_guard);
        drop(pools_guard);

        let changed = service_impl.update_my_peer_info();
        if changed {
            service_impl.update_route_table_and_cached_local_conn_bitmap();
        }
        changed
    }
}

#[derive(Clone)]
struct PeerRouteDelegationSyncTrigger {
    session_mgr: RouteSessionManager,
}

impl SubnetDelegationSyncTrigger for PeerRouteDelegationSyncTrigger {
    fn sync_now(&self, reason: &str) {
        self.session_mgr.sync_now(reason);
    }
}

pub struct PeerRoute {
    my_peer_id: PeerId,
    global_ctx: ArcGlobalCtx,
    peer_rpc: Weak<PeerRpcManager>,

    service_impl: Arc<PeerRouteServiceImpl>,
    delegation_service: Arc<SubnetDelegationService>,
    session_mgr: RouteSessionManager,

    tasks: std::sync::Mutex<JoinSet<()>>,
}

impl Debug for PeerRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerRoute")
            .field("my_peer_id", &self.my_peer_id)
            .field("service_impl", &self.service_impl)
            .field("session_mgr", &self.session_mgr)
            .finish()
    }
}

impl PeerRoute {
    pub fn new(
        my_peer_id: PeerId,
        global_ctx: ArcGlobalCtx,
        peer_rpc: Arc<PeerRpcManager>,
    ) -> Arc<Self> {
        let service_impl = Arc::new(PeerRouteServiceImpl::new(my_peer_id, global_ctx.clone()));
        let session_mgr = RouteSessionManager::new(service_impl.clone(), peer_rpc.clone());
        let delegation_service = Arc::new(SubnetDelegationService::new(
            global_ctx.clone(),
            Arc::downgrade(&peer_rpc),
            Arc::new(PeerRouteDelegationHandle {
                service_impl: Arc::downgrade(&service_impl),
            }),
            Arc::new(PeerRouteDelegationSyncTrigger {
                session_mgr: session_mgr.clone(),
            }),
        ));
        service_impl.set_delegation_service(Arc::downgrade(&delegation_service));

        Arc::new(PeerRoute {
            my_peer_id,
            global_ctx,
            peer_rpc: Arc::downgrade(&peer_rpc),

            service_impl,
            delegation_service,
            session_mgr,

            tasks: std::sync::Mutex::new(JoinSet::new()),
        })
    }

    async fn clear_expired_peer(service_impl: Arc<PeerRouteServiceImpl>) {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            service_impl.clear_expired_peer().await;
            // TODO: use debug log level for this.
            tracing::debug!(?service_impl, "clear_expired_peer");
        }
    }

    async fn maintain_session_tasks(
        session_mgr: RouteSessionManager,
        service_impl: Arc<PeerRouteServiceImpl>,
    ) {
        session_mgr.maintain_sessions(service_impl).await;
    }

    async fn update_my_peer_info_routine(
        service_impl: Arc<PeerRouteServiceImpl>,
        session_mgr: RouteSessionManager,
    ) {
        let mut global_event_receiver = service_impl.global_ctx.subscribe();
        let mut config_rx = service_impl.global_ctx.config.config_watch();
        service_impl.mark_interface_peers_dirty();
        loop {
            if service_impl.expire_verified_bridge_attestations() {
                service_impl.rebuild_domains(RouteRebuildDomains::bridge());
            }

            if service_impl.update_my_infos().await {
                session_mgr.sync_now("update_my_infos");
            }

            let measurement_domains = service_impl.cost_calculator_update_domains();
            if measurement_domains.needs_publication() {
                tracing::debug!(?measurement_domains, "route measurements need an update");
                service_impl.rebuild_domains(measurement_domains);
            }

            let bridge_attestation_sleep = service_impl.bridge_attestation_sleep_duration();
            let update_sleep = service_impl
                .cost_calculator_next_update_in()
                .map_or(bridge_attestation_sleep, |speed_expiry| {
                    bridge_attestation_sleep.min(speed_expiry)
                })
                .min(Duration::from_secs(5));
            select! {
                changed = config_rx.changed() => {
                    if changed.is_ok()
                        && let Some(svc) = service_impl.delegation_service()
                        && svc.handle_config_or_provider_change()
                    {
                        session_mgr.sync_now("delegation_config_change");
                    }
                }
                ev = global_event_receiver.recv() => {
                    if let Ok(ev_ref) = &ev {
                        service_impl.handle_global_ctx_event(ev_ref);
                        if matches!(ev_ref, GlobalCtxEvent::ConfigPatched) {
                            if let Some(svc) = service_impl.delegation_service() {
                                if svc.handle_config_or_provider_change() {
                                    session_mgr.sync_now("delegation_config_patched");
                                }
                            }
                        }
                    } else {
                        service_impl.mark_interface_peers_dirty();
                        global_event_receiver = global_event_receiver.resubscribe();
                    }
                    tracing::info!(?ev, "global event received in update_my_peer_info_routine");
                }
                _ = tokio::time::sleep(update_sleep) => {}
            }
        }
    }

    async fn start(&self) {
        let Some(peer_rpc) = self.peer_rpc.upgrade() else {
            return;
        };

        // make sure my_peer_id is in the peer_infos.
        self.service_impl.update_my_infos().await;
        self.delegation_service.handle_config_or_provider_change();
        self.delegation_service.handle_route_change();

        peer_rpc.rpc_server().registry().register(
            PeerRouteRpcServer::new(self.session_mgr.clone()),
            &self.global_ctx.get_network_name(),
        );
        peer_rpc.rpc_server().registry().register(
            SubnetDelegationRpcServer::new(self.delegation_service.rpc_server()),
            &self.global_ctx.get_network_name(),
        );

        self.tasks
            .lock()
            .unwrap()
            .spawn(Self::update_my_peer_info_routine(
                self.service_impl.clone(),
                self.session_mgr.clone(),
            ));

        self.tasks
            .lock()
            .unwrap()
            .spawn(self.service_impl.clone().route_rebuild_worker());

        self.tasks
            .lock()
            .unwrap()
            .spawn(Self::maintain_session_tasks(
                self.session_mgr.clone(),
                self.service_impl.clone(),
            ));

        self.tasks
            .lock()
            .unwrap()
            .spawn(Self::clear_expired_peer(self.service_impl.clone()));

        self.tasks
            .lock()
            .unwrap()
            .spawn(self.delegation_service.clone().provider_gc_routine());

        self.tasks
            .lock()
            .unwrap()
            .spawn(self.delegation_service.clone().client_routine());
    }
}

impl Drop for PeerRoute {
    fn drop(&mut self) {
        tracing::debug!(
            self.my_peer_id,
            network = ?self.global_ctx.get_network_identity(),
            service = ?self.service_impl,
            "PeerRoute drop"
        );

        let Some(peer_rpc) = self.peer_rpc.upgrade() else {
            return;
        };

        peer_rpc.rpc_server().registry().unregister(
            PeerRouteRpcServer::new(self.session_mgr.clone()),
            &self.global_ctx.get_network_name(),
        );
        peer_rpc.rpc_server().registry().unregister(
            SubnetDelegationRpcServer::new(self.delegation_service.rpc_server()),
            &self.global_ctx.get_network_name(),
        );
    }
}

impl PeerRoute {
    fn snapshot_routes(
        &self,
        snapshot: &ForwardingSnapshot,
    ) -> Vec<crate::proto::api::instance::Route> {
        let route_table = &snapshot.route_table;
        let route_table_with_cost = &snapshot.route_table_with_cost;
        let route_table_with_speed = &snapshot.route_table_with_speed;
        let mut routes = Vec::new();
        for (peer_id, item) in route_table.peer_infos.iter() {
            if *peer_id == self.my_peer_id {
                continue;
            }
            let Some(next_hop_peer) = route_table.get_next_hop(*peer_id) else {
                continue;
            };
            let next_hop_peer_latency_first = route_table_with_cost.get_next_hop(*peer_id);
            let next_hop_peer_speed = route_table_with_speed.get_next_hop(*peer_id);
            let selected_speed_route = next_hop_peer_speed
                .or(next_hop_peer_latency_first)
                .or(Some(next_hop_peer));
            let mut route: crate::proto::api::instance::Route = item.clone().into();
            route.next_hop_peer_id = next_hop_peer.next_hop_peer_id;
            route.cost = next_hop_peer.path_len as i32;
            route.path_latency = next_hop_peer.path_latency;

            route.next_hop_peer_id_latency_first =
                next_hop_peer_latency_first.map(|x| x.next_hop_peer_id);
            route.cost_latency_first = next_hop_peer_latency_first.map(|x| x.path_len as i32);
            route.path_latency_latency_first = next_hop_peer_latency_first.map(|x| x.path_latency);

            route.next_hop_peer_id_speed_first = selected_speed_route.map(|x| x.next_hop_peer_id);
            route.path_delivery_bps_speed_first = next_hop_peer_speed.map(|x| x.path_delivery_bps);
            route.path_latency_speed_first = selected_speed_route.map(|x| x.path_latency);
            route.path_len_speed_first = selected_speed_route.map(|x| x.path_len as i32);

            route.feature_flag = item.feature_flag;

            // Replace wire role metadata with one locally authenticated snapshot.
            // A missing attestation is not eligible for peer-center authority.
            if let Some(authenticated) = self.service_impl.authenticated_peers.get(peer_id) {
                route.peer_identity_type = authenticated.identity_type as i32;
                route.secure_auth_level = authenticated.secure_auth_level as i32;
            } else {
                route.peer_identity_type = PeerIdentityType::SharedNode as i32;
                route.secure_auth_level = SecureAuthLevel::EncryptedUnauthenticated as i32;
            }

            routes.push(route);
        }
        routes
    }
}

#[async_trait::async_trait]
impl Route for PeerRoute {
    async fn open(&self, interface: RouteInterfaceBox) -> Result<u8, ()> {
        let forwarding_snapshot_source = interface.forwarding_decision_snapshot_source();
        *self
            .service_impl
            .forwarding_snapshot_source
            .write()
            .unwrap() = forwarding_snapshot_source;
        let interface: Arc<dyn RouteInterface + Send + Sync> = Arc::from(interface);
        *self.service_impl.publish_interface.write().unwrap() = Some(interface.clone());
        *self.service_impl.interface.lock().await = Some(interface);
        self.start().await;
        Ok(1)
    }

    async fn close(&self) {
        if let Some(source) = self
            .service_impl
            .forwarding_snapshot_source
            .write()
            .unwrap()
            .take()
        {
            // Revoke route-origin authority before the forwarding source is
            // revoked. An empty publication removes every route grant.
            if let Ok(generation) = self.service_impl.allocate_forwarding_generation() {
                if let Some(interface) = self
                    .service_impl
                    .publish_interface
                    .read()
                    .unwrap()
                    .as_ref()
                    .cloned()
                {
                    let _ =
                        interface.publish_origin_auth_batch(source.source_token(), generation, &[]);
                }
            }
            source.revoke();
        }

        // Dropping sessions aborts their per-peer tasks.
        self.service_impl.sessions.clear();
        *self.service_impl.publish_interface.write().unwrap() = None;
        self.service_impl.interface.lock().await.take();

        let mut tasks = {
            let mut task_set = self.tasks.lock().unwrap();
            std::mem::take(&mut *task_set)
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}

        if let Some(peer_rpc) = self.peer_rpc.upgrade() {
            peer_rpc.rpc_server().registry().unregister(
                PeerRouteRpcServer::new(self.session_mgr.clone()),
                &self.global_ctx.get_network_name(),
            );
            peer_rpc.rpc_server().registry().unregister(
                SubnetDelegationRpcServer::new(self.delegation_service.rpc_server()),
                &self.global_ctx.get_network_name(),
            );
        }
    }

    async fn get_next_hop(&self, dst_peer_id: PeerId) -> Option<PeerId> {
        let snapshot = self.service_impl.forwarding_snapshot();
        let route_table = &snapshot.route_table;
        route_table
            .get_next_hop(dst_peer_id)
            .map(|x| x.next_hop_peer_id)
    }

    async fn get_next_hop_with_policy(
        &self,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Option<PeerId> {
        let snapshot = self.service_impl.forwarding_snapshot();
        PeerRouteServiceImpl::get_next_hop_with_policy_from_snapshot(&snapshot, dst_peer_id, policy)
            .map(|x| x.next_hop_peer_id)
    }

    async fn get_next_hop_with_policy_and_generation(
        &self,
        dst_peer_id: PeerId,
        policy: NextHopPolicy,
    ) -> Option<(PeerId, u64)> {
        let snapshot = self.service_impl.forwarding_snapshot();
        PeerRouteServiceImpl::get_next_hop_with_policy_from_snapshot(&snapshot, dst_peer_id, policy)
            .map(|next_hop| (next_hop.next_hop_peer_id, snapshot.generation))
    }

    async fn list_routes(&self) -> Vec<crate::proto::api::instance::Route> {
        self.snapshot_routes(&self.service_impl.forwarding_snapshot())
    }

    async fn control_routes(
        &self,
        path_peers: &[PeerId],
    ) -> (
        u64,
        String,
        Vec<crate::proto::api::control::v1::RouteSnapshot>,
    ) {
        use crate::proto::api::control::v1::RouteSnapshot;
        let snapshot = self.service_impl.forwarding_snapshot();
        let permission = snapshot
            .route_table
            .peer_infos
            .get(&self.my_peer_id)
            .and_then(|info| info.feature_flag)
            .map_or("unknown", |flags| {
                if flags.deny_transit_data {
                    "deny"
                } else if flags.avoid_relay_data {
                    "avoid"
                } else {
                    "allow"
                }
            })
            .to_owned();
        let policy = snapshot.relay_policy.clone();
        let mut budget = MAX_ROUTE_REBUILD_WORK;
        let mut routes = self.snapshot_routes(&snapshot);
        routes.sort_unstable_by_key(|route| route.peer_id);
        let rows = routes
            .into_iter()
            .map(|route| {
                let measured = snapshot
                    .route_table_with_speed
                    .get_next_hop(route.peer_id)
                    .is_some_and(|hop| hop.path_delivery_bps > 0);
                let effective = if policy == "goodput" && measured {
                    "goodput"
                } else if policy != "hop"
                    && snapshot
                        .route_table_with_cost
                        .get_next_hop(route.peer_id)
                        .is_some()
                {
                    "latency"
                } else {
                    "hop"
                };
                let table = match effective {
                    "goodput" => &snapshot.route_table_with_speed,
                    "latency" => &snapshot.route_table_with_cost,
                    _ => &snapshot.route_table,
                };
                let selected = table
                    .get_next_hop(route.peer_id)
                    .or_else(|| snapshot.route_table.get_next_hop(route.peer_id));
                let mut row = RouteSnapshot {
                    destination: route.peer_id.to_string(),
                    policy: policy.clone(),
                    effective_policy: effective.into(),
                    source: "topology".into(),
                    cost_ms: selected.and_then(|hop| u64::try_from(hop.path_latency).ok()),
                    control_policy: "hop".into(),
                    first_hop_peer_id: selected.map_or(0, |hop| hop.next_hop_peer_id),
                    final_gateway_peer_id: route.peer_id,
                    peer_key: snapshot
                        .route_table
                        .peer_infos
                        .get(&route.peer_id)
                        .map_or_else(Vec::new, |info| info.noise_static_pubkey.clone()),
                    fallback_reason: if policy == "goodput" && effective != "goodput" {
                        "No current delivery measurement is available.".into()
                    } else {
                        String::new()
                    },
                    delivery_bps: (effective == "goodput")
                        .then_some(selected.map_or(0, |hop| hop.path_delivery_bps)),
                    ..Default::default()
                };
                if path_peers.contains(&route.peer_id) {
                    match snapshot
                        .route_input
                        .as_ref()
                        .ok_or("The captured route graph is unavailable.")
                        .and_then(|input| {
                            let hop = selected.ok_or("The selected next hop is unavailable.")?;
                            input.control_path(
                                snapshot.hop_graph.as_deref(),
                                route.peer_id,
                                hop.next_hop_peer_id,
                                effective,
                                hop.path_delivery_bps,
                                &mut budget,
                            )
                        }) {
                        Ok(path) => row.path_peer_ids = path,
                        Err(error) => row.path_error = error.into(),
                    }
                }
                row.route = Some(route);
                row
            })
            .collect();
        (snapshot.generation, permission, rows)
    }

    async fn list_forwarding_peers(&self) -> super::route_trait::ForwardingPeerSnapshot {
        self.service_impl
            .forwarding_snapshot()
            .forwarding_peers
            .clone()
    }

    async fn list_forwarding_peer_capabilities(
        &self,
    ) -> super::route_trait::ForwardingPeerSnapshot {
        self.service_impl
            .forwarding_snapshot()
            .forwarding_peers
            .clone()
    }

    async fn list_forwarding_peer_capabilities_with_generation(
        &self,
    ) -> (u64, super::route_trait::ForwardingPeerSnapshot) {
        let snapshot = self.service_impl.forwarding_snapshot();
        (snapshot.generation, snapshot.forwarding_peers.clone())
    }

    async fn forwarding_decision_snapshot(&self) -> Option<ForwardingDecisionSnapshotHandle> {
        Some(
            self.service_impl
                .forwarding_snapshot()
                .decision_snapshot
                .clone(),
        )
    }

    fn forwarding_generation(&self) -> u64 {
        self.service_impl.forwarding_snapshot().generation
    }

    async fn list_proxy_cidrs(&self) -> BTreeSet<Ipv4Cidr> {
        let my_peer_id = self.my_peer_id;
        self.service_impl
            .forwarding_snapshot()
            .route_table
            .cidr_peer_id_map
            .iter()
            .filter(|(_, pv)| **pv != my_peer_id)
            .map(|(cidr, _)| *cidr)
            .collect()
    }

    async fn list_proxy_cidrs_v6(&self) -> BTreeSet<Ipv6Cidr> {
        let my_peer_id = self.my_peer_id;
        self.service_impl
            .forwarding_snapshot()
            .route_table
            .cidr_v6_peer_id_map
            .iter()
            .filter(|(_, pv)| **pv != my_peer_id)
            .map(|(cidr, _)| *cidr)
            .collect()
    }

    async fn list_delegated_routes(&self) -> BTreeSet<IpCidr> {
        self.delegation_service.list_routes()
    }

    async fn get_my_delegated_addrs(&self) -> Vec<crate::common::global_ctx::DelegatedTunAddr> {
        self.delegation_service.my_delegated_addrs()
    }

    async fn get_my_delegated_pool_advertisements(&self) -> Vec<DelegatedPoolAdvertisement> {
        self.delegation_service.advertised_pools()
    }

    async fn get_my_delegated_lease_advertisements(&self) -> Vec<DelegatedLeaseAdvertisement> {
        self.delegation_service.self_lease_advertisements()
    }

    async fn get_local_delegation_pools(&self) -> Vec<LocalPoolSnapshot> {
        self.delegation_service.local_pools_snapshot()
    }

    async fn get_my_delegated_leases(&self) -> Vec<ClientLease> {
        self.delegation_service.client_leases_snapshot()
    }

    async fn refresh_delegation(&self) {
        if self.delegation_service.handle_config_or_provider_change() {
            self.session_mgr.sync_now("refresh_delegation");
        }
    }

    async fn get_peer_id_by_ipv4(&self, ipv4_addr: &Ipv4Addr) -> Option<PeerId> {
        let snapshot = self.service_impl.forwarding_snapshot();
        let route_table = &snapshot.route_table;
        if let Some(p) = route_table.ipv4_peer_id_map.get(ipv4_addr) {
            return Some(*p);
        }

        // only get peer id for proxy when the dst ipv4 is not in same network with us
        if self
            .global_ctx
            .is_ip_in_same_network(&std::net::IpAddr::V4(*ipv4_addr))
        {
            tracing::trace!(?ipv4_addr, "ipv4 addr is in same network with us");
            return None;
        }

        if let Some(peer_id) = route_table.get_peer_id_for_proxy(&IpAddr::V4(*ipv4_addr)) {
            return Some(peer_id);
        }

        tracing::debug!(?ipv4_addr, "no peer id for ipv4");
        None
    }

    async fn get_peer_id_by_ipv6(&self, ipv6_addr: &Ipv6Addr) -> Option<PeerId> {
        let snapshot = self.service_impl.forwarding_snapshot();
        let route_table = &snapshot.route_table;
        if let Some(p) = route_table.ipv6_peer_id_map.get(ipv6_addr) {
            return Some(*p);
        }

        // only get peer id for proxy when the dst ipv4 is not in same network with us
        if self
            .global_ctx
            .is_ip_in_same_network(&std::net::IpAddr::V6(*ipv6_addr))
        {
            tracing::trace!(?ipv6_addr, "ipv6 addr is in same network with us");
            return None;
        }

        if let Some(peer_id) = route_table.get_peer_id_for_proxy(&IpAddr::V6(*ipv6_addr)) {
            return Some(peer_id);
        }

        tracing::debug!(?ipv6_addr, "no peer id for ipv6");
        None
    }

    async fn set_route_cost_fn(&self, cost_fn: RouteCostCalculator) {
        let _rebuild_guard = self.service_impl.route_rebuild_lock.lock().unwrap();
        *self.service_impl.cost_calculator.write().unwrap() = Some(cost_fn);
        self.service_impl
            .rebuild_domains_locked(RouteRebuildDomains::cost_and_delivery());
    }

    async fn dump(&self) -> String {
        format!("{:#?}", self)
    }

    async fn list_foreign_network_info(&self) -> RouteForeignNetworkInfos {
        let snapshot = self.service_impl.forwarding_snapshot();
        let route_table = &snapshot.route_table;
        let mut foreign_networks = RouteForeignNetworkInfos::default();
        for item in self
            .service_impl
            .synced_route_info
            .foreign_network
            .iter()
            .filter(|x| !x.value().foreign_peer_ids.is_empty())
            .filter(|x| route_table.peer_reachable(x.key().peer_id))
        {
            foreign_networks
                .infos
                .push(route_foreign_network_infos::Info {
                    key: Some(item.key().clone()),
                    value: Some(item.value().clone()),
                });
        }
        foreign_networks
    }

    async fn get_foreign_network_summary(&self) -> RouteForeignNetworkSummary {
        let mut info_map: BTreeMap<PeerId, route_foreign_network_summary::Info> = BTreeMap::new();
        for item in self.service_impl.synced_route_info.foreign_network.iter() {
            let entry = info_map.entry(item.key().peer_id).or_default();
            entry.network_count += 1;
            entry.peer_count += item.value().foreign_peer_ids.len() as u32;
        }
        RouteForeignNetworkSummary { info_map }
    }

    async fn list_authenticated_foreign_network_peers(
        &self,
        network_identity: &NetworkIdentity,
    ) -> Vec<(PeerId, Vec<u8>)> {
        self.service_impl
            .authenticated_foreign_network_peers(network_identity)
    }

    async fn get_authenticated_foreign_origin_owner_key(
        &self,
        network_identity: &NetworkIdentity,
        origin_peer_id: PeerId,
    ) -> Option<Vec<u8>> {
        self.service_impl
            .authenticated_foreign_network_peers(network_identity)
            .into_iter()
            .find_map(|(peer_id, key)| (peer_id == origin_peer_id).then_some(key))
    }

    async fn get_origin_my_peer_id(
        &self,
        network_name: &str,
        foreign_my_peer_id: PeerId,
    ) -> Option<PeerId> {
        self.service_impl
            .forwarding_snapshot()
            .foreign_network_my_peer_id_map
            .get(&(network_name.to_string(), foreign_my_peer_id))
            .copied()
    }

    async fn get_peer_info(&self, peer_id: PeerId) -> Option<RoutePeerInfo> {
        self.service_impl
            .forwarding_snapshot()
            .route_table
            .peer_infos
            .get(&peer_id)
            .cloned()
    }

    async fn get_authenticated_peer_evidence(
        &self,
        peer_id: PeerId,
    ) -> Option<AuthenticatedRoutePeerEvidence> {
        if let Some(authenticated) = self.service_impl.authenticated_peers.get(&peer_id) {
            return Some(AuthenticatedRoutePeerEvidence {
                peer_id,
                identity_type: authenticated.identity_type,
                noise_static_pubkey: authenticated.public_key.clone(),
                secure_auth_level: authenticated.secure_auth_level,
            });
        }

        None
    }

    async fn get_bridge_peer_evidence(&self, peer_id: PeerId) -> Option<BridgeRoutePeerEvidence> {
        let snapshot = self.service_impl.forwarding_snapshot();
        let route_info = snapshot.route_table.peer_infos.get(&peer_id)?;
        self.service_impl.bridge_evidence_for_snapshot(
            peer_id,
            route_info,
            &snapshot.route_table,
            snapshot.generation,
        )
    }

    async fn get_authenticated_peer_info(&self, peer_id: PeerId) -> Option<RoutePeerInfo> {
        let snapshot = self.service_impl.forwarding_snapshot();
        if let Some(authenticated) = self.service_impl.authenticated_peers.get(&peer_id) {
            let mut info = RoutePeerInfo::new();
            info.peer_id = peer_id;
            info.noise_static_pubkey = authenticated.public_key.clone();
            info.identity_type = authenticated.identity_type as i32;
            info.feature_flag = Some(crate::proto::common::PeerFeatureFlag {
                is_credential_peer: matches!(
                    authenticated.identity_type,
                    PeerIdentityType::Credential
                ),
                relay_origin_proof: true,
                ..Default::default()
            });
            return Some(info);
        }

        let info = self
            .service_impl
            .synced_route_info
            .peer_infos
            .read()
            .get(&peer_id)
            .cloned()?;
        if info.noise_static_pubkey.len() != 32
            || !info
                .feature_flag
                .as_ref()
                .is_some_and(|features| features.relay_origin_proof)
            || !snapshot.route_table.peer_reachable(peer_id)
        {
            return None;
        }
        let identity_type = SyncedRouteInfo::peer_identity_type(&info)?;
        if identity_type == PeerIdentityType::Admin
            && self
                .service_impl
                .attested_admin_identity_evidence(peer_id, &info)
                .is_some()
        {
            return Some(info);
        }
        let source = match identity_type {
            PeerIdentityType::Admin => crate::common::global_ctx::TrustedKeySource::RouteSyncNode,
            PeerIdentityType::Credential => {
                crate::common::global_ctx::TrustedKeySource::RouteSyncCredential
            }
            PeerIdentityType::SharedNode => return None,
            PeerIdentityType::ForeignRelay => return None,
        };
        let network_name = self.service_impl.global_ctx.get_network_name();
        self.service_impl
            .global_ctx
            .is_pubkey_trusted_with_source(&info.noise_static_pubkey, &network_name, source)
            .then_some(info)
    }

    async fn get_authenticated_peer_secure_auth_level(
        &self,
        peer_id: PeerId,
    ) -> Option<SecureAuthLevel> {
        if let Some(authenticated) = self.service_impl.authenticated_peers.get(&peer_id) {
            return Some(authenticated.secure_auth_level);
        }

        let snapshot = self.service_impl.forwarding_snapshot();
        let info = self
            .service_impl
            .synced_route_info
            .peer_infos
            .read()
            .get(&peer_id)
            .cloned()?;
        if info.noise_static_pubkey.len() != 32
            || !info
                .feature_flag
                .as_ref()
                .is_some_and(|features| features.relay_origin_proof)
            || !snapshot.route_table.peer_reachable(peer_id)
        {
            return None;
        }
        let identity_type = SyncedRouteInfo::peer_identity_type(&info)?;
        if identity_type == PeerIdentityType::Admin
            && let Some(evidence) = self
                .service_impl
                .attested_admin_identity_evidence(peer_id, &info)
        {
            return Some(evidence.secure_auth_level);
        }
        let source = match identity_type {
            PeerIdentityType::Admin => crate::common::global_ctx::TrustedKeySource::RouteSyncNode,
            PeerIdentityType::Credential => {
                crate::common::global_ctx::TrustedKeySource::RouteSyncCredential
            }
            PeerIdentityType::SharedNode | PeerIdentityType::ForeignRelay => {
                return Some(SecureAuthLevel::EncryptedUnauthenticated);
            }
        };
        let network_name = self.service_impl.global_ctx.get_network_name();
        self.service_impl
            .global_ctx
            .is_pubkey_trusted_with_source(&info.noise_static_pubkey, &network_name, source)
            .then_some(SecureAuthLevel::PeerVerified)
    }

    async fn get_peer_info_last_update_time(&self) -> Instant {
        self.service_impl.get_peer_info_last_update()
    }

    fn get_peer_groups(&self, peer_id: PeerId) -> Arc<Vec<String>> {
        self.service_impl.get_peer_groups(peer_id)
    }

    async fn refresh_acl_groups(&self) {
        if self.service_impl.refresh_acl_groups().await {
            self.session_mgr.sync_now("refresh_acl_groups");
        }
    }
}

#[cfg(test)]
mod incarnation_tests {
    use super::*;

    #[test]
    fn new_destination_session_requires_a_full_scan() {
        let session = SyncRouteSession::new(1, 2);
        let now = SystemTime::now();
        assert!(session.accept_sync_reply(0, 5, now));
        assert_eq!(session.last_sync_succ_timestamp.load(), None);
        assert!(session.accept_sync_reply(5, 5, now));
        assert_eq!(session.last_sync_succ_timestamp.load(), Some(now));
        session.update_dst_session_id(6);
        assert!(!session.accept_sync_reply(5, 5, now));
        assert_eq!(session.dst_session_id.load(Ordering::Relaxed), 6);
        assert!(session.accept_sync_reply(5, 6, now));
        assert_eq!(session.last_sync_succ_timestamp.load(), None);
    }

    #[test]
    fn recovered_peer_is_sent_once_per_attempt_until_acknowledged() {
        let ctx = crate::common::global_ctx::tests::get_mock_global_ctx();
        let service = PeerRouteServiceImpl::new(1, ctx);
        let session = SyncRouteSession::new(1, 2);
        assert!(service.update_my_peer_info());
        service
            .synced_route_info
            .update_my_conn_info_locked(1, BTreeSet::new());

        assert!(service.build_route_info(&session).is_none());
        assert!(service.build_conn_info(&session, 2).is_none());
        let mut snapshot = (*service.forwarding_snapshot()).clone();
        Arc::make_mut(&mut snapshot.control_hop).insert(1, ForwardingNextHop::default());
        service.forwarding_snapshot.store(Arc::new(snapshot));

        let old_infos = service.build_route_info(&session).unwrap();
        let old_conns = service.build_conn_peer_list(&session, &mut 0).unwrap();
        assert_eq!(old_infos.len(), 1);
        assert_eq!(old_conns.peer_conn_infos.len(), 1);
        service
            .synced_route_info
            .peer_infos
            .write()
            .get_mut(&1)
            .unwrap()
            .version += 1;
        service
            .synced_route_info
            .update_my_conn_info_locked(1, BTreeSet::from([2]));
        session.update_dst_saved_peer_info_version(&old_infos, 2);
        session.update_dst_saved_conn_peer_list_version(&old_conns, 2);
        session.update_last_sync_succ_timestamp(SystemTime::now());
        for attempt in 0..2 {
            let infos = service.build_route_info(&session).unwrap();
            let conns = service.build_conn_peer_list(&session, &mut 0).unwrap();
            assert_eq!(infos.len(), 1);
            assert_eq!(infos[0].peer_id, 1);
            assert_eq!(conns.peer_conn_infos.len(), 1);
            assert_eq!(conns.peer_conn_infos[0].peer_id.unwrap().peer_id, 1);
            if attempt == 1 {
                session.update_dst_saved_peer_info_version(&infos, 2);
                session.update_dst_saved_conn_peer_list_version(&conns, 2);
            }
        }
        assert!(service.build_route_info(&session).is_none());
        assert!(service.build_conn_info(&session, 2).is_none());
    }

    fn candidate<'a>(
        peer_id: PeerId,
        inst_id: Option<uuid::Uuid>,
        pubkey: &'a [u8],
        is_direct_live: bool,
        incarnation_started_unix_ms: u64,
        last_update: Option<SystemTime>,
    ) -> IncarnationCandidate<'a> {
        IncarnationCandidate {
            peer_id,
            inst_id,
            pubkey,
            is_direct_live,
            incarnation_started_unix_ms,
            last_update,
        }
    }

    #[test]
    fn superseded_incarnations_keep_the_newest_and_drop_own_ghosts() {
        let me = uuid::Uuid::from_u128(1);
        let other = uuid::Uuid::from_u128(2);
        let at = |seconds| Some(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds));
        let mut stale = superseded_incarnations(
            10,
            me,
            [
                candidate(10, Some(me), b"self-key", false, 0, at(50)),
                candidate(11, Some(me), b"self-key", false, 0, at(60)),
                candidate(20, Some(other), b"other-key", false, 0, at(100)),
                candidate(21, Some(other), b"other-key", false, 0, at(200)),
                candidate(22, Some(other), b"other-key", false, 0, at(150)),
                candidate(30, Some(uuid::Uuid::nil()), b"nil", false, 0, at(1)),
                candidate(31, Some(uuid::Uuid::nil()), b"nil", false, 0, at(2)),
                candidate(40, None, b"none", false, 0, at(1)),
            ],
        );
        stale.sort_unstable();
        assert_eq!(stale, vec![11, 20, 22]);
    }

    #[test]
    fn prune_stale_topology_peers_drops_self_ghosts_and_superseded_peers() {
        let my_inst = uuid::Uuid::from_u128(10);
        let peer_inst = uuid::Uuid::from_u128(20);
        let at =
            |seconds: u64| Some((SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)).into());
        let make = |peer_id: PeerId, inst_id: uuid::Uuid, pubkey: &[u8], seconds: u64| {
            let mut info = RoutePeerInfo::new();
            info.peer_id = peer_id;
            info.inst_id = Some(inst_id.into());
            info.noise_static_pubkey = pubkey.to_vec();
            info.last_update = at(seconds);
            (peer_id, info)
        };
        let mut peer_infos: HashMap<PeerId, RoutePeerInfo> = [
            make(1, my_inst, b"self-key", 100),
            // Old incarnation of self with same inst_id.
            make(2, my_inst, b"self-key", 50),
            // Ghost carrying self's static key even with a different inst_id.
            make(3, uuid::Uuid::from_u128(99), b"self-key", 90),
            // Restarted remote peer: keep 21, drop 20.
            make(20, peer_inst, b"peer-key", 100),
            make(21, peer_inst, b"peer-key", 200),
        ]
        .into_iter()
        .collect();

        let pruned = prune_stale_topology_peers(1, my_inst, &HashSet::new(), &mut peer_infos);
        assert_eq!(pruned, [2, 3, 20].into_iter().collect());
        assert!(peer_infos.contains_key(&1));
        assert!(peer_infos.contains_key(&21));
        assert_eq!(peer_infos.len(), 2);
    }

    #[test]
    fn direct_live_and_newer_incarnation_beat_late_gossip_ghost() {
        let me = uuid::Uuid::from_u128(1);
        let inst_a = uuid::Uuid::from_u128(10);
        let inst_b = uuid::Uuid::from_u128(11);
        let at = |seconds| Some(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds));
        // Case (a): direct-live peer (peer 100) with older last_update and 0 incarnation_started
        // must beat a non-direct late gossip ghost (peer 101) with newer receipt last_update.
        // Case (b): between non-direct candidates for inst_b, higher incarnation_started_unix_ms
        // (peer 201) beats an older incarnation (peer 200) whose gossip arrived later.
        let mut stale = superseded_incarnations(
            1,
            me,
            [
                candidate(100, Some(inst_a), b"key-a", true, 0, at(100)),
                candidate(101, Some(inst_a), b"key-a", false, 500, at(999)),
                candidate(200, Some(inst_b), b"key-b", false, 1_000, at(999)),
                candidate(201, Some(inst_b), b"key-b", false, 2_000, at(200)),
            ],
        );
        stale.sort_unstable();
        assert_eq!(stale, vec![101, 200]);
    }

    #[test]
    fn different_pubkey_cannot_spoof_inst_id_to_evict_peer() {
        let me = uuid::Uuid::from_u128(1);
        let shared_inst = uuid::Uuid::from_u128(20);
        let at = |seconds| Some(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds));
        let stale = superseded_incarnations(
            1,
            me,
            [
                candidate(200, Some(shared_inst), b"victim-key", false, 100, at(10)),
                candidate(
                    201,
                    Some(shared_inst),
                    b"spoofer-key",
                    false,
                    9_999,
                    at(999),
                ),
            ],
        );
        assert!(stale.is_empty());
    }

    #[test]
    fn update_peer_infos_evicts_superseded_ghost_and_rejects_late_zombie_gossip() {
        let my_peer_id = 1;
        let global_ctx = crate::common::global_ctx::tests::get_mock_global_ctx();
        let service_impl = PeerRouteServiceImpl::new(my_peer_id, global_ctx);
        assert!(service_impl.update_my_peer_info());

        let synced = &service_impl.synced_route_info;
        let other_inst = uuid::Uuid::from_u128(0xdead_beef);
        let make_raw = |peer_id: PeerId, incarnation_started_unix_ms: u64, version: u32| {
            let mut info = RoutePeerInfo::new();
            info.peer_id = peer_id;
            info.inst_id = Some(other_inst.into());
            info.noise_static_pubkey = vec![7u8; 32];
            info.incarnation_started_unix_ms = incarnation_started_unix_ms;
            info.version = version;
            let mut raw = DynamicMessage::new(RoutePeerInfo::default().descriptor());
            raw.transcode_from(&info).unwrap();
            (info, raw)
        };

        let (p1, raw_p1) = make_raw(20, 1_000, 1);
        assert!(
            synced
                .update_peer_infos_and_conn_info_with_authority(
                    my_peer_id,
                    service_impl.my_peer_route_id,
                    99,
                    &[p1],
                    &[raw_p1],
                    None,
                    true,
                )
                .unwrap()
        );
        assert!(synced.peer_infos.read().contains_key(&20));

        let (p2, raw_p2) = make_raw(21, 2_000, 1);
        assert!(
            synced
                .update_peer_infos_and_conn_info_with_authority(
                    my_peer_id,
                    service_impl.my_peer_route_id,
                    98,
                    &[p2],
                    &[raw_p2],
                    None,
                    true,
                )
                .unwrap()
        );
        {
            let infos = synced.peer_infos.read();
            assert!(!infos.contains_key(&20));
            assert!(infos.contains_key(&21));
        }

        // Late zombie gossip of P1 must be rejected without re-inserting P1 or evicting P2.
        let (late_p1, raw_late_p1) = make_raw(20, 1_000, 2);
        let changed = synced
            .update_peer_infos_and_conn_info_with_authority(
                my_peer_id,
                service_impl.my_peer_route_id,
                97,
                &[late_p1],
                &[raw_late_p1],
                None,
                true,
            )
            .unwrap();
        assert!(!changed);
        {
            let infos = synced.peer_infos.read();
            assert!(!infos.contains_key(&20));
            assert!(infos.contains_key(&21));
        }
    }

    #[tokio::test]
    async fn credential_node_authenticates_indirect_admin_via_root_signature() {
        use crate::common::config::{ConfigLoader, NetworkIdentity, TomlConfigLoader};
        use crate::proto::common::SecureModeConfig;
        use base64::{Engine as _, prelude::BASE64_STANDARD};

        let make_admin_ctx = |secret: &str| {
            let cfg = TomlConfigLoader::default();
            cfg.set_inst_name(format!("admin_{}", cfg.get_id()));
            cfg.set_network_identity(NetworkIdentity::new("cred-net".into(), secret.into()));
            cfg.set_secure_mode(Some(SecureModeConfig {
                enabled: true,
                local_private_key: Some(BASE64_STANDARD.encode([11u8; 32])),
                local_public_key: Some(BASE64_STANDARD.encode([22u8; 32])),
                credential_bundle: None,
                credential_root_fingerprint: Vec::new(),
                credential_certificate: Vec::new(),
            }));
            Arc::new(crate::common::global_ctx::GlobalCtx::new(cfg))
        };

        let admin_service =
            PeerRouteServiceImpl::new(100, make_admin_ctx("test-credential-issuer"));
        assert!(admin_service.update_my_peer_info());
        let admin_info = admin_service
            .synced_route_info
            .peer_infos
            .read()
            .get(&100)
            .cloned()
            .unwrap();
        assert_eq!(admin_info.bridge_attestation_hmac.len(), 32);
        assert_eq!(admin_info.admin_attestation_signature.len(), 64);

        let cred_ctx = crate::common::global_ctx::tests::get_mock_credential_global_ctx("cred-net");
        let cred_service = PeerRouteServiceImpl::new(200, cred_ctx);

        let mut peer_infos = HashMap::from([(100, admin_info.clone())]);
        cred_service.refresh_verified_bridge_attestations(&peer_infos);
        let evidence = cred_service
            .attested_admin_identity_evidence(100, &admin_info)
            .expect("credential node must authenticate indirect admin via root signature");
        assert_eq!(evidence.identity_type, PeerIdentityType::Admin);
        assert_eq!(evidence.noise_static_pubkey, admin_info.noise_static_pubkey);

        // Second refresh hits the credential-root cache without dropping evidence.
        cred_service.refresh_verified_bridge_attestations(&peer_infos);
        assert!(
            cred_service
                .attested_admin_identity_evidence(100, &admin_info)
                .is_some()
        );

        // Tampering with the root signature must invalidate indirect Admin auth.
        let mut tampered = admin_info.clone();
        tampered.admin_attestation_signature[0] ^= 0x01;
        peer_infos.insert(100, tampered.clone());
        cred_service.refresh_verified_bridge_attestations(&peer_infos);
        assert!(
            cred_service
                .attested_admin_identity_evidence(100, &tampered)
                .is_none()
        );

        // An Admin signed under a different network root must also be rejected.
        let wrong_admin = PeerRouteServiceImpl::new(101, make_admin_ctx("other-secret"));
        assert!(wrong_admin.update_my_peer_info());
        let wrong_info = wrong_admin
            .synced_route_info
            .peer_infos
            .read()
            .get(&101)
            .cloned()
            .unwrap();
        peer_infos.insert(101, wrong_info.clone());
        cred_service.refresh_verified_bridge_attestations(&peer_infos);
        assert!(
            cred_service
                .attested_admin_identity_evidence(101, &wrong_info)
                .is_none()
        );
    }

    #[tokio::test]
    async fn foreign_relay_sanitized_record_upgrades_and_empty_sync_preserves_conn_map() {
        let admin_a_ctx = crate::common::global_ctx::tests::get_mock_global_ctx();
        let admin_c_ctx = crate::common::global_ctx::tests::get_mock_global_ctx();
        let (_, _) = admin_a_ctx
            .get_credential_manager()
            .generate_credential(vec![], false, vec![], Duration::from_secs(3600))
            .unwrap();

        let admin_a = PeerRouteServiceImpl::new(10, admin_a_ctx);
        assert!(admin_a.update_my_peer_info());
        let mut full_admin_a = admin_a
            .synced_route_info
            .peer_infos
            .read()
            .get(&10)
            .cloned()
            .unwrap();
        full_admin_a.version = 2;
        assert!(!full_admin_a.trusted_credential_pubkeys.is_empty());

        let mut sanitized_admin_a = full_admin_a.clone();
        sanitized_admin_a.trusted_credential_pubkeys.clear();

        let encode_raw = |info: &RoutePeerInfo| {
            let mut raw = DynamicMessage::new(RoutePeerInfo::default().descriptor());
            raw.transcode_from(info).unwrap();
            raw
        };

        struct DummyRpcTransport(PeerId);

        #[async_trait::async_trait]
        impl crate::peers::peer_rpc::PeerRpcManagerTransport for DummyRpcTransport {
            fn my_peer_id(&self) -> PeerId {
                self.0
            }

            async fn send(
                &self,
                _msg: crate::tunnel::packet_def::ZCPacket,
                _dst_peer_id: PeerId,
            ) -> Result<(), crate::common::error::Error> {
                Ok(())
            }

            async fn recv(
                &self,
            ) -> Result<crate::tunnel::packet_def::ZCPacket, crate::common::error::Error>
            {
                std::future::pending().await
            }
        }

        let admin_c = Arc::new(PeerRouteServiceImpl::new(20, admin_c_ctx));
        assert!(admin_c.update_my_peer_info());
        let peer_rpc = Arc::new(PeerRpcManager::new(DummyRpcTransport(20)));
        let session_mgr = RouteSessionManager::new(admin_c.clone(), peer_rpc);

        // ForeignRelay (peer 30) advertises sanitized admin_a(v2) and its conn_map row.
        let relay_conn = ConnInfo::ConnPeerList(RouteConnPeerList {
            peer_conn_infos: vec![PeerConnInfo {
                peer_id: Some(PeerIdVersion {
                    peer_id: 30,
                    version: 1,
                }),
                connected_peer_ids: vec![10, 20],
            }],
        });
        assert!(
            admin_c
                .synced_route_info
                .update_peer_infos_and_conn_info_with_authority_and_source(
                    20,
                    admin_c.my_peer_route_id,
                    30,
                    &[sanitized_admin_a.clone()],
                    &[encode_raw(&sanitized_admin_a)],
                    Some(&relay_conn),
                    true,
                    true,
                )
                .unwrap()
        );
        assert!(admin_c.synced_route_info.conn_map.read().contains_key(&30));
        assert!(
            admin_c
                .synced_route_info
                .peer_infos
                .read()
                .get(&10)
                .unwrap()
                .trusted_credential_pubkeys
                .is_empty()
        );

        // Empty heartbeat sync from ForeignRelay must NOT wipe peer 30's conn_map entry.
        session_mgr
            .do_sync_route_info_validated(
                30,
                1,
                false,
                None,
                None,
                None,
                None,
                PeerIdentityType::ForeignRelay,
                RouteSyncValidationProof::default(),
            )
            .await
            .unwrap();
        assert!(
            admin_c.synced_route_info.conn_map.read().contains_key(&30),
            "empty heartbeat sync from ForeignRelay must preserve conn_map"
        );

        // Same-version full record from same-network Admin must replace the sanitized copy.
        assert!(
            admin_c
                .synced_route_info
                .update_peer_infos_and_conn_info_with_authority_and_source(
                    20,
                    admin_c.my_peer_route_id,
                    10,
                    &[full_admin_a.clone()],
                    &[encode_raw(&full_admin_a)],
                    None,
                    true,
                    false,
                )
                .unwrap()
        );
        assert_eq!(
            admin_c
                .synced_route_info
                .peer_infos
                .read()
                .get(&10)
                .unwrap()
                .trusted_credential_pubkeys
                .len(),
            full_admin_a.trusted_credential_pubkeys.len()
        );
    }
}
