//! Trackerless camouflaged mesh peer cache and automatic fallback bootstrapper.
//!
//! When external trackers are unreachable, blocked, or unconfigured, a node that has
//! previously joined a mesh remembers the verified public-IP camouflaged endpoints
//! (`quic://`, `h2://`, `wss://`) of reachable peers learned through authenticated
//! mesh connections and `GetIpListResponse` exchanges. If the node loses all live
//! mesh peers (or boots without reachable trackers), it dials those known public-IP
//! nodes over camouflaged TLS transports (`challenges.cloudflare.com` SNI + HMAC
//! admission secret) and rediscovers the entire mesh via `PeerRoute` and
//! `DirectConnectorManager` without requiring any external tracker.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio_util::task::AbortOnDropHandle;
use url::Host;

use crate::{
    common::{
        config::transport_protocol_enabled,
        global_ctx::ArcGlobalCtx,
        underlay_policy::UnderlayPolicy,
    },
    connector::{manual::ManualConnectorManager, traversal::public_candidate},
    peers::peer_manager::PeerManager,
    proto::peer_rpc::GetIpListResponse,
    tunnel::IpScheme,
};

const MAX_CACHED_MESH_SEEDS: usize = 32;
const MAX_FALLBACK_ACTIVE_SEEDS: usize = 6;
const PERSIST_MIN_INTERVAL: Duration = Duration::from_secs(30);
const BOOTSTRAP_CHECK_INTERVAL: Duration = Duration::from_secs(5);
const HARVEST_INTERVAL: Duration = Duration::from_secs(30);
const SEED_REFRESH_PERSIST_SECS: u64 = 3600;
const SEED_MAX_AGE_SECS: u64 = 30 * 24 * 3600;

/// Provenance tier so verified directly-dialed public servers are never
/// evicted by NATted peers advertising STUN-reflected addresses.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub(crate) enum SeedTier {
    #[default]
    StunReflected = 0,
    DirectInterface = 1,
    Verified = 2,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct PersistedSeed {
    url: String,
    last_seen_unix_secs: u64,
    #[serde(default)]
    tier: SeedTier,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedSeedFile {
    version: u32,
    seeds: Vec<PersistedSeed>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SeedMeta {
    last_seen_unix_secs: u64,
    tier: SeedTier,
}

#[derive(Default)]
struct MeshSeedState {
    /// Camouflaged public peer URL -> provenance tier & unix timestamp seconds last observed.
    seeds: BTreeMap<String, SeedMeta>,
    dirty: bool,
    last_saved: Option<Instant>,
}

pub(crate) struct MeshSeedCache {
    global_ctx: ArcGlobalCtx,
    storage_path: Option<PathBuf>,
    state: Mutex<MeshSeedState>,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn network_cache_filename(global_ctx: &ArcGlobalCtx) -> String {
    let identity = global_ctx.get_network_identity();
    let mut hasher = Sha256::new();
    hasher.update(b"lowertier-mesh-seeds-v1:");
    hasher.update(identity.network_name.as_bytes());
    hasher.update(b":");
    if let Some(secret) = &identity.network_secret {
        hasher.update(secret.as_bytes());
    } else if let Some(secure) = global_ctx.config.get_secure_mode() {
        if let Ok(pk) = secure.public_key() {
            hasher.update(pk.as_bytes());
        }
    }
    let digest = hasher.finalize();
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("mesh-seeds-{hex}.json")
}

fn default_cache_dir() -> Option<PathBuf> {
    #[cfg(any(test, target_os = "ios"))]
    {
        // Tests use explicit temporary paths; iOS PacketTunnel runs inside a
        // tightly sandboxed extension without shared cache directories.
        None
    }
    #[cfg(not(any(test, target_os = "ios")))]
    {
        #[cfg(target_os = "linux")]
        if nix::unistd::geteuid().is_root() {
            return Some(PathBuf::from("/var/lib/lowertier"));
        }
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg).join("lowertier"));
        }
        #[cfg(windows)]
        {
            std::env::var_os("LOCALAPPDATA")
                .filter(|v| !v.is_empty())
                .map(|dir| PathBuf::from(dir).join("LowTier").join("cache"))
        }
        #[cfg(not(windows))]
        {
            let home = PathBuf::from(std::env::var_os("HOME").filter(|v| !v.is_empty())?);
            Some(if cfg!(target_os = "macos") {
                home.join("Library/Caches/lowertier")
            } else {
                home.join(".cache/lowertier")
            })
        }
    }
}

fn is_camouflaged_scheme(scheme: &str) -> bool {
    matches!(scheme, "quic" | "h2" | "wss")
}

fn mapped_port(url: &url::Url) -> Option<u16> {
    url.port()
        .or_else(|| IpScheme::try_from(url).ok().map(IpScheme::default_port))
}

/// Extract a literal IP address from any URL, including non-special schemes
/// (`quic://`, `h2://`) where `url::Url` stores IPv4 literals in `Host::Domain`.
fn url_host_ip(url: &url::Url) -> Option<IpAddr> {
    match url.host()? {
        Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
        Host::Ipv6(ip) => Some(IpAddr::V6(ip)),
        Host::Domain(domain) => domain.trim_matches(['[', ']']).parse::<IpAddr>().ok(),
    }
}

/// Normalize and strictly validate a candidate mesh seed URL so only public-IP
/// (or explicit non-local DNS) camouflaged transport endpoints (`quic`, `h2`, `wss`)
/// are ever cached or dialed — preventing private LAN leakage on roaming devices.
pub(crate) fn sanitize_camouflaged_public_url(
    raw: &url::Url,
    flags: &crate::common::config::Flags,
    policy: &UnderlayPolicy,
) -> Option<url::Url> {
    let scheme = raw.scheme();
    if !is_camouflaged_scheme(scheme) {
        return None;
    }
    let port = mapped_port(raw)?;
    if port == 0 {
        return None;
    }
    if let Some(ip) = url_host_ip(raw) {
        let addr = SocketAddr::new(ip, port);
        if !public_candidate(addr) || !policy.allows_remote(addr.ip()) {
            return None;
        }
    } else if let Some(Host::Domain(domain)) = raw.host() {
        let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
        if policy.strict_deny_active()
            || normalized.is_empty()
            || !normalized.contains('.')
            || normalized == "localhost"
            || normalized.ends_with(".localhost")
            || normalized.ends_with(".local")
            || normalized.ends_with(".internal")
        {
            return None;
        }
    } else {
        return None;
    }
    let mut normalized = raw.clone();
    let _ = normalized.set_username("");
    let _ = normalized.set_password(None);
    normalized.set_fragment(None);
    let _ = normalized.set_port(Some(port));
    if scheme != "wss" {
        normalized.set_path("");
    }
    Some(crate::tunnel::websocket::effective_wss_url(normalized, flags))
}

/// Extract public-IP camouflaged peer endpoints from an authenticated mesh peer's
/// `GetIpListResponse` together with their provenance tier (`DirectInterface` for IPs
/// directly assigned to a host NIC or explicitly bound on a listener; `StunReflected`
/// for STUN-only NAT addresses). Never extracts private/RFC1918/loopback/CGNAT addresses.
pub(crate) fn extract_public_seeds_from_ip_list(
    ip_list: &GetIpListResponse,
    global_ctx: &ArcGlobalCtx,
) -> Vec<(url::Url, SeedTier)> {
    let flags = global_ctx.flags_arc();
    let policy = global_ctx.get_underlay_policy();
    let mut out: BTreeMap<url::Url, SeedTier> = BTreeMap::new();
    let mut record = |url: url::Url, tier: SeedTier| {
        out.entry(url)
            .and_modify(|existing| *existing = (*existing).max(tier))
            .or_insert(tier);
    };

    let direct_v4s: BTreeSet<Ipv4Addr> = ip_list
        .interface_ipv4s
        .iter()
        .map(|ip| Ipv4Addr::from(ip.addr))
        .filter(|ip| public_candidate(SocketAddr::new(IpAddr::V4(*ip), 443)))
        .collect();
    let stun_v4s: BTreeSet<Ipv4Addr> = ip_list
        .public_ipv4
        .iter()
        .map(|ip| Ipv4Addr::from(ip.addr))
        .filter(|ip| {
            !direct_v4s.contains(ip) && public_candidate(SocketAddr::new(IpAddr::V4(*ip), 443))
        })
        .collect();

    let direct_v6s: BTreeSet<Ipv6Addr> = ip_list
        .interface_ipv6s
        .iter()
        .filter_map(|ip| Ipv6Addr::from_str(&ip.to_string()).ok())
        .filter(|ip| {
            !global_ctx.is_ip_lowertier_managed_ipv6(ip)
                && public_candidate(SocketAddr::new(IpAddr::V6(*ip), 443))
        })
        .collect();
    let stun_v6s: BTreeSet<Ipv6Addr> = ip_list
        .public_ipv6
        .iter()
        .filter_map(|ip| Ipv6Addr::from_str(&ip.to_string()).ok())
        .filter(|ip| {
            !direct_v6s.contains(ip)
                && !global_ctx.is_ip_lowertier_managed_ipv6(ip)
                && public_candidate(SocketAddr::new(IpAddr::V6(*ip), 443))
        })
        .collect();

    for raw_listener in &ip_list.listeners {
        let listener: url::Url = raw_listener.clone().into();
        if !is_camouflaged_scheme(listener.scheme())
            || mapped_port(&listener).is_none_or(|port| port == 0)
        {
            continue;
        }
        match url_host_ip(&listener) {
            Some(IpAddr::V4(ip)) if ip.is_unspecified() => {
                for (pub_v4, tier) in direct_v4s
                    .iter()
                    .map(|ip| (*ip, SeedTier::DirectInterface))
                    .chain(stun_v4s.iter().map(|ip| (*ip, SeedTier::StunReflected)))
                {
                    let mut candidate = listener.clone();
                    if candidate.set_host(Some(&pub_v4.to_string())).is_ok()
                        && let Some(clean) =
                            sanitize_camouflaged_public_url(&candidate, &flags, &policy)
                    {
                        record(clean, tier);
                    }
                }
            }
            Some(IpAddr::V6(ip)) if ip.is_unspecified() => {
                for (pub_v6, tier) in direct_v6s
                    .iter()
                    .map(|ip| (*ip, SeedTier::DirectInterface))
                    .chain(stun_v6s.iter().map(|ip| (*ip, SeedTier::StunReflected)))
                {
                    let mut candidate = listener.clone();
                    if candidate.set_host(Some(&format!("[{pub_v6}]"))).is_ok()
                        && let Some(clean) =
                            sanitize_camouflaged_public_url(&candidate, &flags, &policy)
                    {
                        record(clean, tier);
                    }
                }
            }
            _ => {
                if let Some(clean) = sanitize_camouflaged_public_url(&listener, &flags, &policy) {
                    record(clean, SeedTier::DirectInterface);
                }
            }
        }
    }

    out.into_iter().collect()
}

impl MeshSeedCache {
    pub(crate) fn new(global_ctx: ArcGlobalCtx) -> Arc<Self> {
        let storage_path = default_cache_dir().map(|dir| dir.join(network_cache_filename(&global_ctx)));
        Self::new_with_path(global_ctx, storage_path)
    }

    pub(crate) fn new_with_path(
        global_ctx: ArcGlobalCtx,
        storage_path: Option<PathBuf>,
    ) -> Arc<Self> {
        Arc::new(Self {
            global_ctx,
            storage_path,
            state: Mutex::new(MeshSeedState::default()),
        })
    }

    pub(crate) async fn load_persisted(&self) {
        let Some(path) = self.storage_path.clone() else {
            return;
        };
        let loaded = tokio::task::spawn_blocking(move || read_seed_file(&path))
            .await
            .ok()
            .flatten();
        let Some(file) = loaded else {
            return;
        };
        let now = unix_now_secs();
        let flags = self.global_ctx.flags_arc();
        let policy = self.global_ctx.get_underlay_policy();
        let mut state = self.state.lock();
        for entry in file.seeds {
            if now.saturating_sub(entry.last_seen_unix_secs) > SEED_MAX_AGE_SECS {
                continue;
            }
            let Ok(parsed) = url::Url::parse(&entry.url) else {
                continue;
            };
            let Some(clean) = sanitize_camouflaged_public_url(&parsed, &flags, &policy) else {
                continue;
            };
            if let Some(IpAddr::V6(ip)) = url_host_ip(&clean)
                && self.global_ctx.is_ip_lowertier_managed_ipv6(&ip)
            {
                continue;
            }
            let key = clean.to_string();
            let slot = state.seeds.entry(key).or_insert(SeedMeta {
                last_seen_unix_secs: 0,
                tier: SeedTier::StunReflected,
            });
            slot.last_seen_unix_secs = slot.last_seen_unix_secs.max(entry.last_seen_unix_secs);
            slot.tier = slot.tier.max(entry.tier);
        }
        Self::prune_locked(&mut state, now);
    }

    fn prune_locked(state: &mut MeshSeedState, now: u64) {
        state
            .seeds
            .retain(|_, meta| now.saturating_sub(meta.last_seen_unix_secs) <= SEED_MAX_AGE_SECS);
        while state.seeds.len() > MAX_CACHED_MESH_SEEDS {
            // Evict lowest-provenance seeds first (StunReflected before DirectInterface
            // before Verified), then oldest timestamp within the same tier.
            let Some(victim) = state
                .seeds
                .iter()
                .min_by_key(|(_, meta)| (meta.tier, meta.last_seen_unix_secs))
                .map(|(url, _)| url.clone())
            else {
                break;
            };
            state.seeds.remove(&victim);
        }
    }

    pub(crate) fn record_urls_with_tier(
        &self,
        urls: impl IntoIterator<Item = (url::Url, SeedTier)>,
    ) {
        let flags = self.global_ctx.flags_arc();
        let policy = self.global_ctx.get_underlay_policy();
        let now = unix_now_secs();
        let mut dirty_any = false;
        let mut state = self.state.lock();
        for (raw, tier) in urls {
            let Some(clean) = sanitize_camouflaged_public_url(&raw, &flags, &policy) else {
                continue;
            };
            if let Some(IpAddr::V6(ip)) = url_host_ip(&clean)
                && self.global_ctx.is_ip_lowertier_managed_ipv6(&ip)
            {
                continue;
            }
            let key = clean.to_string();
            match state.seeds.entry(key) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(SeedMeta {
                        last_seen_unix_secs: now,
                        tier,
                    });
                    dirty_any = true;
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    let meta = slot.get_mut();
                    let upgraded = tier > meta.tier;
                    if upgraded {
                        meta.tier = tier;
                    }
                    if upgraded || now.saturating_sub(meta.last_seen_unix_secs) >= SEED_REFRESH_PERSIST_SECS
                    {
                        meta.last_seen_unix_secs = now;
                        dirty_any = true;
                    }
                }
            }
        }
        if dirty_any {
            Self::prune_locked(&mut state, now);
            state.dirty = true;
        }
    }

    #[cfg(test)]
    pub(crate) fn record_urls(&self, urls: impl IntoIterator<Item = url::Url>) {
        self.record_urls_with_tier(urls.into_iter().map(|u| (u, SeedTier::Verified)));
    }

    pub(crate) fn record_peer_ip_list(&self, ip_list: &GetIpListResponse) {
        let extracted = extract_public_seeds_from_ip_list(ip_list, &self.global_ctx);
        if !extracted.is_empty() {
            self.record_urls_with_tier(extracted);
        }
    }

    pub(crate) async fn harvest_live_peers(&self, peer_manager: &PeerManager) {
        let peer_map = peer_manager.get_peer_map();
        let peer_ids = peer_map.list_peers();
        let mut harvested = BTreeSet::new();
        for peer_id in peer_ids {
            let Some(conns) = peer_map.list_peer_conns(peer_id).await else {
                continue;
            };
            for conn in conns {
                if conn.is_closed || !conn.is_client {
                    // Only harvest endpoints that actively accept inbound connections
                    // (outbound client connections we successfully dialed).
                    continue;
                }
                let Some(tunnel) = conn.tunnel else {
                    continue;
                };
                if let Some(remote) = tunnel.remote_addr {
                    let url: url::Url = remote.into();
                    harvested.insert(url);
                }
            }
        }
        if !harvested.is_empty() {
            self.record_urls_with_tier(harvested.into_iter().map(|u| (u, SeedTier::Verified)));
        }
    }

    pub(crate) fn ranked_fallback_seeds(&self, limit: usize) -> Vec<url::Url> {
        let flags = self.global_ctx.flags_arc();
        let policy = self.global_ctx.get_underlay_policy();
        let preferred = flags.default_protocol.as_str();
        let mut candidates: Vec<(SeedTier, u8, u64, url::Url)> = {
            let state = self.state.lock();
            state
                .seeds
                .iter()
                .filter_map(|(text, &meta)| {
                    let parsed = url::Url::parse(text).ok()?;
                    if !transport_protocol_enabled(&flags, parsed.scheme()) {
                        return None;
                    }
                    let clean = sanitize_camouflaged_public_url(&parsed, &flags, &policy)?;
                    if matches!(url_host_ip(&clean), Some(IpAddr::V6(_))) && !flags.enable_ipv6 {
                        return None;
                    }
                    let proto_rank = if clean.scheme() == preferred {
                        0
                    } else {
                        match clean.scheme() {
                            "quic" => 1,
                            "h2" => 2,
                            "wss" => 3,
                            _ => 4,
                        }
                    };
                    Some((meta.tier, proto_rank, meta.last_seen_unix_secs, clean))
                })
                .collect()
        };
        // Prefer highest-provenance tier first (Verified > DirectInterface > StunReflected),
        // then most-recently-seen, tie-breaking by preferred protocol.
        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.1.cmp(&b.1))
        });
        // Diversify by host/IP on the first pass so one peer's quic/h2/wss URLs
        // do not crowd out other reachable public nodes in the fallback budget.
        let mut selected = Vec::with_capacity(limit.min(candidates.len()));
        let mut seen_hosts = BTreeSet::new();
        let mut overflow = Vec::new();
        for (_, _, _, url) in candidates {
            if selected.len() >= limit {
                break;
            }
            let host_key = url.host_str().unwrap_or_default().to_ascii_lowercase();
            if seen_hosts.insert(host_key) {
                selected.push(url);
            } else {
                overflow.push(url);
            }
        }
        for url in overflow {
            if selected.len() >= limit {
                break;
            }
            selected.push(url);
        }
        selected
    }

    pub(crate) async fn flush_if_dirty(&self, force: bool) {
        let Some(path) = self.storage_path.clone() else {
            return;
        };
        let snapshot = {
            let mut state = self.state.lock();
            if !state.dirty {
                return;
            }
            if !force
                && state
                    .last_saved
                    .is_some_and(|saved| saved.elapsed() < PERSIST_MIN_INTERVAL)
            {
                return;
            }
            state.dirty = false;
            state.last_saved = Some(Instant::now());
            PersistedSeedFile {
                version: 1,
                seeds: state
                    .seeds
                    .iter()
                    .map(|(url, &meta)| PersistedSeed {
                        url: url.clone(),
                        last_seen_unix_secs: meta.last_seen_unix_secs,
                        tier: meta.tier,
                    })
                    .collect(),
            }
        };
        let log_path = path.clone();
        match tokio::task::spawn_blocking(move || write_seed_file(&path, &snapshot)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                self.state.lock().dirty = true;
                tracing::debug!(?error, path = ?log_path, "failed to persist mesh seeds");
            }
            Err(error) => {
                self.state.lock().dirty = true;
                tracing::debug!(?error, path = ?log_path, "mesh seed persist task failed");
            }
        }
    }

    /// Run background public-peer harvesting and trackerless camouflaged fallback bootstrapping.
    pub(crate) fn start_background_loop(
        self: &Arc<Self>,
        peer_manager: Arc<PeerManager>,
        conn_manager: Arc<ManualConnectorManager>,
    ) -> AbortOnDropHandle<()> {
        let cache = self.clone();
        AbortOnDropHandle::new(tokio::spawn(async move {
            cache.load_persisted().await;
            let mut check = tokio::time::interval(BOOTSTRAP_CHECK_INTERVAL);
            check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_harvest: Option<Instant> = None;
            let mut isolated_ticks: u32 = 0;
            let mut active_fallback: Vec<url::Url> = Vec::new();

            loop {
                check.tick().await;
                let has_live_mesh = !peer_manager.get_peer_map().is_empty();
                if has_live_mesh {
                    if isolated_ticks > 0 || !active_fallback.is_empty() {
                        isolated_ticks = 0;
                        active_fallback.clear();
                        conn_manager.clear_learned_seeds();
                    }
                    if last_harvest.is_none_or(|last| last.elapsed() >= HARVEST_INTERVAL) {
                        last_harvest = Some(Instant::now());
                        cache.harvest_live_peers(&peer_manager).await;
                        cache.flush_if_dirty(false).await;
                    }
                } else {
                    isolated_ticks = isolated_ticks.saturating_add(1);
                    // Wait 1 check interval (5s) if explicit bootstrap peers/trackers are
                    // configured, or activate immediately when no static peers exist.
                    let no_static_peers = cache.global_ctx.config.get_peers().is_empty();
                    if no_static_peers || isolated_ticks >= 2 {
                        let fallback = cache.ranked_fallback_seeds(MAX_FALLBACK_ACTIVE_SEEDS);
                        if fallback != active_fallback {
                            if fallback.is_empty() {
                                conn_manager.clear_learned_seeds();
                            } else {
                                tracing::debug!(
                                    count = fallback.len(),
                                    "activating trackerless camouflaged mesh peer fallback seeds"
                                );
                                conn_manager.sync_learned_seeds(&fallback);
                            }
                            active_fallback = fallback;
                        }
                    }
                }
            }
        }))
    }
}

fn read_seed_file(path: &Path) -> Option<PersistedSeedFile> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut data = Vec::new();
    file.take(256 * 1024 + 1).read_to_end(&mut data).ok()?;
    if data.len() > 256 * 1024 {
        return None;
    }
    let parsed: PersistedSeedFile = serde_json::from_slice(&data).ok()?;
    (parsed.version == 1).then_some(parsed)
}

fn write_seed_file(path: &Path, file: &PersistedSeedFile) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec(file)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".{}.tmp", uuid::Uuid::new_v4()));
    let tmp_path = PathBuf::from(tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let res = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut f = opts.open(&tmp_path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        // Close the handle before renaming so Windows does not fail with ERROR_SHARING_VIOLATION.
        drop(f);
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_private_lan_and_non_camouflaged_endpoints() {
        let ctx = crate::common::global_ctx::tests::get_mock_global_ctx();
        let ip_list = GetIpListResponse {
            public_ipv4: Some(Ipv4Addr::new(198, 51, 100, 10).into()),
            interface_ipv4s: vec![
                Ipv4Addr::new(192, 168, 1, 20).into(),
                Ipv4Addr::new(10, 0, 0, 5).into(),
                Ipv4Addr::new(100, 64, 1, 2).into(),
            ],
            listeners: vec![
                url::Url::parse("quic://0.0.0.0:11010").unwrap().into(),
                url::Url::parse("h2://0.0.0.0:11010").unwrap().into(),
                url::Url::parse("wss://0.0.0.0:443/ws").unwrap().into(),
                url::Url::parse("quic://127.0.0.1:11010").unwrap().into(),
                url::Url::parse("ring://198.51.100.10:11010").unwrap().into(),
                url::Url::parse("quic://192.168.1.20:11010").unwrap().into(),
            ],
            ..Default::default()
        };

        let extracted: Vec<String> = extract_public_seeds_from_ip_list(&ip_list, &ctx)
            .into_iter()
            .map(|(u, _)| u.to_string())
            .collect();
        assert_eq!(
            extracted,
            vec![
                "h2://198.51.100.10:11010",
                "quic://198.51.100.10:11010",
                "wss://198.51.100.10/ws",
            ]
        );
    }

    #[tokio::test]
    async fn persists_and_reloads_public_camouflaged_seeds_with_hashed_filename() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = crate::common::global_ctx::tests::get_mock_global_ctx();
        let filename = network_cache_filename(&ctx);
        assert!(
            !filename.contains(&ctx.get_network_name()),
            "cache filename must not expose plaintext network name"
        );
        let path = dir.path().join(filename);
        let cache = MeshSeedCache::new_with_path(ctx.clone(), Some(path.clone()));
        cache.record_urls([
            url::Url::parse("quic://198.51.100.20:443").unwrap(),
            url::Url::parse("h2://203.0.113.5:443").unwrap(),
            url::Url::parse("quic://192.168.10.5:443").unwrap(), // private, ignored
        ]);
        cache.flush_if_dirty(true).await;
        assert!(path.exists());

        let reloaded = MeshSeedCache::new_with_path(ctx, Some(path));
        reloaded.load_persisted().await;
        let seeds: Vec<String> = reloaded
            .ranked_fallback_seeds(10)
            .into_iter()
            .map(|u| u.to_string())
            .collect();
        assert_eq!(
            seeds,
            vec!["quic://198.51.100.20:443", "h2://203.0.113.5:443"]
        );
    }
}
