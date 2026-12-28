use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::{
    common::{dns::socket_addrs, error::Error, global_ctx::ArcGlobalCtx, idn},
    proto::common::PeerFeatureFlag,
    tunnel::{self, IpScheme, IpVersion, TunnelConnector, TunnelError, tcp::TcpTunnelConnector},
    utils::BoxExt,
};
use rand::seq::SliceRandom;

fn destination_key(
    manager: &crate::peers::peer_manager::PeerManager,
    peer: crate::common::PeerId,
) -> Option<Vec<u8>> {
    let map = manager.get_peer_map();
    map.get_peer_public_key(peer)
        .or_else(|| {
            map.authenticated_route_peer_evidence_from_descriptor(peer)
                .map(|e| e.noise_static_pubkey)
        })
        .filter(|k| k.len() == 32)
}

// Punch sockets have already negotiated their physical address. Only handshake
// fields transfer to this path, never a static port or CDN forwarding.
fn punch_profile(
    manager: &crate::peers::peer_manager::PeerManager,
    peer: crate::common::PeerId,
    profile: Option<crate::proto::peer_rpc::PunchProfile>,
) -> anyhow::Result<crate::proto::peer_rpc::PunchProfile> {
    use base64::Engine as _;
    let mut profile = profile.ok_or_else(|| anyhow::anyhow!("missing rendezvous profile"))?;
    if let Some(key) = destination_key(manager, peer) {
        let key = base64::prelude::BASE64_STANDARD.encode(key);
        let flags = manager.get_global_ctx().flags_arc();
        if let Some(p) = flags
            .camouflage_config()
            .peers
            .iter()
            .find(|p| p.peer == key)
        {
            if let Some(name) = &p.server_name {
                profile.server_name.clone_from(name);
            }
            if let Some(host) = &p.http_host {
                profile.http_host.clone_from(host);
            }
            if let Some(path) = &p.wss_path {
                profile.wss_path.clone_from(path);
            }
        }
    }
    Ok(profile)
}

pub mod direct;
pub mod manual;
pub(crate) mod mesh_seeds;
pub mod quic_hole_punch;
pub(crate) mod retry;
pub mod tcp_hole_punch;
pub mod tracker_discovery;
mod traversal;
mod traversal_resources;

pub(crate) const COLD_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);
/// The first retry after a failed connection attempt. Each further failure doubles the wait up to
/// [`COLD_RETRY_INTERVAL`]. A peer that restarts or a NAT mapping that opens late then costs
/// seconds of relaying instead of the full cold interval.
pub(crate) const FIRST_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);

/// Wait after `failures` consecutive failures: 15 s, 30 s, 60 s, ... capped at the cold interval.
pub(crate) fn retry_backoff(failures: u32) -> std::time::Duration {
    let doublings = failures.saturating_sub(1).min(16);
    FIRST_RETRY_INTERVAL
        .saturating_mul(1 << doublings)
        .min(COLD_RETRY_INTERVAL)
}

/// Consecutive failures per key. A success clears the key; a key quiet for one cold interval
/// after its retry time is forgotten, so the next failure starts from the first interval again.
pub(crate) struct RetryBackoff<K> {
    entries: std::sync::Mutex<std::collections::HashMap<K, (u32, tokio::time::Instant)>>,
}

impl<K: std::hash::Hash + Eq + Clone> Default for RetryBackoff<K> {
    fn default() -> Self {
        Self {
            entries: Default::default(),
        }
    }
}

impl<K: std::hash::Hash + Eq + Clone> RetryBackoff<K> {
    const MAX_ENTRIES: usize = 4096;

    /// Whether the key may be tried now.
    pub(crate) fn ready(&self, key: &K) -> bool {
        let now = tokio::time::Instant::now();
        let mut entries = self.entries.lock().unwrap();
        entries.retain(|_, (_, retry_at)| now < *retry_at + COLD_RETRY_INTERVAL);
        entries
            .get(key)
            .is_none_or(|(_, retry_at)| *retry_at <= now)
    }

    /// Record a failure and return the wait before the next attempt.
    pub(crate) fn fail(&self, key: K) -> std::time::Duration {
        let now = tokio::time::Instant::now();
        let mut entries = self.entries.lock().unwrap();
        if entries.len() >= Self::MAX_ENTRIES && !entries.contains_key(&key) {
            entries.retain(|_, (_, retry_at)| now < *retry_at);
        }
        let failures = entries.get(&key).map_or(0, |(failures, _)| *failures) + 1;
        let wait = retry_backoff(failures);
        entries.insert(key, (failures, now + wait));
        wait
    }

    pub(crate) fn succeed(&self, key: &K) {
        self.entries.lock().unwrap().remove(key);
    }
}

#[cfg(test)]
mod backoff_tests {
    use super::*;

    #[test]
    fn retry_backoff_doubles_to_the_cold_interval() {
        let waits: Vec<u64> = (1..=8)
            .map(|failures| retry_backoff(failures).as_secs())
            .collect();
        assert_eq!(waits, vec![15, 30, 60, 120, 240, 480, 600, 600]);
        assert_eq!(retry_backoff(u32::MAX), COLD_RETRY_INTERVAL);
    }

    #[test]
    fn retry_backoff_clears_on_success_and_forgets_quiet_keys() {
        let backoff = RetryBackoff::<u32>::default();
        let move_retry = |by_past: std::time::Duration| {
            let mut entries = backoff.entries.lock().unwrap();
            let entry = entries.get_mut(&1).unwrap();
            entry.1 = tokio::time::Instant::now() - by_past;
        };
        assert!(backoff.ready(&1));
        assert_eq!(backoff.fail(1).as_secs(), 15);
        assert!(!backoff.ready(&1));
        move_retry(std::time::Duration::ZERO);
        assert!(backoff.ready(&1));
        assert_eq!(backoff.fail(1).as_secs(), 30);
        backoff.succeed(&1);
        assert!(backoff.ready(&1));
        assert_eq!(backoff.fail(1).as_secs(), 15);
        move_retry(COLD_RETRY_INTERVAL + std::time::Duration::from_secs(1));
        assert!(backoff.ready(&1));
        assert_eq!(backoff.fail(1).as_secs(), 15, "a quiet key starts over");
    }
}

#[derive(Debug)]
pub struct BackOff {
    backoffs_ms: Vec<u64>,
    current_idx: usize,
}

impl BackOff {
    pub fn new(backoffs_ms: Vec<u64>) -> Self {
        Self {
            backoffs_ms,
            current_idx: 0,
        }
    }

    pub fn next_backoff(&mut self) -> u64 {
        let backoff = self.backoffs_ms[self.current_idx];
        self.current_idx = (self.current_idx + 1).min(self.backoffs_ms.len() - 1);
        backoff
    }

    pub fn rollback(&mut self) {
        self.current_idx = self.current_idx.saturating_sub(1);
    }

    pub async fn sleep_for_next_backoff(&mut self) {
        let backoff = self.next_backoff();
        if backoff > 0 {
            tokio::time::sleep(tokio::time::Duration::from_millis(backoff)).await;
        }
    }
}

fn url_has_ip_literal_host(url: &url::Url) -> bool {
    url.host_str().is_some_and(|host| {
        host.strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host)
            .parse::<IpAddr>()
            .is_ok()
    })
}

/// Decide whether local policy permits an attempted direct connection.
///
/// Public servers require explicit permission. A peer that requires direct paths can override local off mode.
/// A peer that disables direct paths accepts an attempt only when local policy requires direct paths (`relay.use_relays = false`).
/// Without peer capabilities, every local mode except off permits an attempt.
pub(crate) fn should_try_p2p_with_peer(
    feature_flag: Option<&PeerFeatureFlag>,
    allow_public_server: bool,
    mode: crate::common::config::P2pMode,
    require_p2p: bool,
) -> bool {
    feature_flag
        .map(|flag| {
            (allow_public_server || !flag.is_public_server)
                && (mode != crate::common::config::P2pMode::Off || flag.need_p2p)
                && (!flag.disable_p2p || require_p2p)
        })
        .unwrap_or(mode != crate::common::config::P2pMode::Off)
}

/// Decide whether discovery should start a direct path before traffic arrives.
///
/// Lazy mode waits for traffic unless the remote peer requires a direct path.
/// Other modes retain the admission decision from [`should_try_p2p_with_peer`].
pub(crate) fn should_background_p2p_with_peer(
    feature_flag: Option<&PeerFeatureFlag>,
    allow_public_server: bool,
    mode: crate::common::config::P2pMode,
    require_p2p: bool,
) -> bool {
    should_try_p2p_with_peer(feature_flag, allow_public_server, mode, require_p2p)
        && (mode != crate::common::config::P2pMode::Lazy
            || feature_flag.map(|flag| flag.need_p2p).unwrap_or(false))
}

async fn set_bind_addr_for_peer_connector(
    connector: &mut (impl TunnelConnector + ?Sized),
    is_ipv4: bool,
    global_ctx: &ArcGlobalCtx,
) {
    if cfg!(any(any(
        target_os = "ios",
        all(target_os = "macos", feature = "macos-ne")
    ))) {
        return;
    }

    // A new connection must not bind an address removed since the last cache refresh.
    let ips = global_ctx
        .get_ip_collector()
        .collect_current_bind_addrs()
        .await;
    if is_ipv4 {
        let mut bind_addrs = vec![];
        for ipv4 in ips.interface_ipv4s {
            let ip = std::net::IpAddr::V4(ipv4.into());
            if global_ctx.is_ip_in_same_network(&ip) {
                continue;
            }
            let socket_addr = SocketAddrV4::new(ipv4.into(), 0).into();
            bind_addrs.push(socket_addr);
        }
        connector.set_bind_addrs(bind_addrs);
    } else {
        let mut bind_addrs = vec![];
        for ipv6 in &ips.interface_ipv6s {
            let ipv6 = std::net::Ipv6Addr::from(*ipv6);
            if global_ctx.is_ip_lowertier_managed_ipv6(&ipv6) {
                continue;
            }
            let socket_addr = SocketAddrV6::new(ipv6, 0, 0, 0).into();
            bind_addrs.push(socket_addr);
        }
        connector.set_bind_addrs(bind_addrs);
    }
    let _ = connector;
}

struct ResolvedConnectorAddr {
    addr: SocketAddr,
    ip_version: IpVersion,
}

fn connector_default_port(url: &url::Url) -> Option<u16> {
    IpScheme::try_from(url).ok().map(IpScheme::default_port)
}

fn addr_matches_ip_version(addr: &SocketAddr, ip_version: IpVersion) -> bool {
    match ip_version {
        IpVersion::V4 => addr.is_ipv4(),
        IpVersion::V6 => addr.is_ipv6(),
        IpVersion::Both => true,
    }
}

fn infer_effective_ip_version(addrs: &[SocketAddr], requested_ip_version: IpVersion) -> IpVersion {
    match requested_ip_version {
        IpVersion::Both if addrs.iter().all(SocketAddr::is_ipv4) => IpVersion::V4,
        IpVersion::Both if addrs.iter().all(SocketAddr::is_ipv6) => IpVersion::V6,
        _ => requested_ip_version,
    }
}

async fn lowertier_managed_ipv6_source_for_dst(
    global_ctx: &ArcGlobalCtx,
    dst_addr: SocketAddrV6,
) -> Result<Option<Ipv6Addr>, Error> {
    // Keep NetNSGuard strictly inside a synchronous blocking closure so no
    // Tokio worker OS thread is ever suspended in a foreign network namespace.
    let net_ns = global_ctx.net_ns.clone();
    let local_ip = tokio::task::spawn_blocking(move || -> std::io::Result<Option<Ipv6Addr>> {
        let _g = net_ns.guard();
        let socket = std::net::UdpSocket::bind("[::]:0")?;
        socket.connect(SocketAddr::V6(dst_addr))?;
        Ok(match socket.local_addr()?.ip() {
            IpAddr::V6(ip) => Some(ip),
            IpAddr::V4(_) => None,
        })
    })
    .await
    .map_err(|err| anyhow::anyhow!("ipv6 source check task failed: {err}"))??;

    Ok(local_ip.filter(|ip| global_ctx.is_ip_lowertier_managed_ipv6(ip)))
}

async fn ipv6_connector_reject_reason(
    url: &url::Url,
    global_ctx: &ArcGlobalCtx,
    v6_addr: SocketAddrV6,
    skip_source_validation_errors: bool,
) -> Result<Option<String>, Error> {
    if global_ctx.is_ip_lowertier_managed_ipv6(v6_addr.ip()) {
        return Ok(Some(format!(
            "{} resolves to LowTier-managed IPv6 {}",
            url,
            v6_addr.ip()
        )));
    }

    match lowertier_managed_ipv6_source_for_dst(global_ctx, v6_addr).await {
        Ok(Some(local_ip)) => Ok(Some(format!(
            "{} would use LowTier-managed IPv6 {} as local source for {}",
            url, local_ip, v6_addr
        ))),
        Ok(None) => Ok(None),
        Err(err) if skip_source_validation_errors => Ok(Some(format!(
            "{} IPv6 candidate {} could not be validated: {}",
            url, v6_addr, err
        ))),
        Err(err) => Err(err),
    }
}

async fn resolve_connector_socket_addr(
    url: &url::Url,
    global_ctx: &ArcGlobalCtx,
    ip_version: IpVersion,
) -> Result<ResolvedConnectorAddr, Error> {
    let addrs = socket_addrs(url, || connector_default_port(url))
        .await
        .map_err(|e| {
            TunnelError::InvalidAddr(format!(
                "failed to resolve socket addr, url: {}, error: {}",
                url, e
            ))
        })?;

    let mut usable_addrs = Vec::new();
    let mut rejected_ipv6_reason = None;
    let mut rejected_underlay_reason = None;
    let underlay_policy = global_ctx.get_underlay_policy();
    let skip_source_validation_errors = ip_version == IpVersion::Both;
    for addr in addrs
        .into_iter()
        .filter(|addr| addr_matches_ip_version(addr, ip_version))
    {
        if let Some(rule) = underlay_policy.denied_ip_rule(addr.ip()) {
            rejected_underlay_reason = Some(format!(
                "{} resolves to {} which matches denied underlay CIDR {}",
                url,
                addr.ip(),
                rule
            ));
            continue;
        }

        if let SocketAddr::V6(v6_addr) = addr
            && let Some(reason) = ipv6_connector_reject_reason(
                url,
                global_ctx,
                v6_addr,
                skip_source_validation_errors,
            )
            .await?
        {
            rejected_ipv6_reason = Some(reason);
            continue;
        }

        usable_addrs.push(addr);
    }

    if usable_addrs.is_empty() {
        if let Some(reason) = rejected_underlay_reason {
            return Err(Error::InvalidUrl(reason));
        }
        if let Some(reason) = rejected_ipv6_reason {
            return Err(Error::InvalidUrl(format!(
                "{}, refusing overlay-backed underlay connection",
                reason
            )));
        }

        return Err(Error::TunnelError(TunnelError::NoDnsRecordFound(
            ip_version,
        )));
    }

    let effective_ip_version = infer_effective_ip_version(&usable_addrs, ip_version);

    let addr = usable_addrs
        .choose(&mut rand::thread_rng())
        .copied()
        .ok_or_else(|| Error::TunnelError(TunnelError::NoDnsRecordFound(ip_version)))?;

    Ok(ResolvedConnectorAddr {
        addr,
        ip_version: effective_ip_version,
    })
}

pub async fn create_connector_by_url(
    url: &str,
    global_ctx: &ArcGlobalCtx,
    ip_version: IpVersion,
) -> Result<Box<dyn TunnelConnector + 'static>, Error> {
    let url = url::Url::parse(url).map_err(|_| Error::InvalidUrl(url.to_owned()))?;
    crate::common::config::ensure_transport_protocol_enabled(
        &global_ctx.flags_arc(),
        url.scheme(),
    )?;
    let url = idn::convert_idn_to_ascii(url)?;
    let scheme = IpScheme::try_from(&url)
        .map_err(|_| TunnelError::InvalidProtocol(url.scheme().to_owned()))?;
    let underlay_policy = global_ctx.get_underlay_policy();
    if underlay_policy.strict_deny_active() && !url_has_ip_literal_host(&url) {
        return Err(TunnelError::UnderlayPolicyDenied(format!(
            "strict underlay policy requires a literal IP peer address: {url}"
        ))
        .into());
    }
    let resolved_addr = resolve_connector_socket_addr(&url, global_ctx, ip_version).await?;
    let effective_connector_ip_version = resolved_addr.ip_version;
    let mut connector: Box<dyn TunnelConnector + 'static> = match scheme {
        IpScheme::H2 => {
            let mut connector = TcpTunnelConnector::new(url);
            connector.set_flags(tunnel::stealth_tls::ConnectIpAdmission::stream_flags(
                global_ctx,
            ));
            connector.boxed()
        }
        IpScheme::Quic => tunnel::quic::QuicTunnelConnector::new(url, global_ctx.clone()).boxed(),
        IpScheme::Wss => {
            let mut connector = tunnel::websocket::WsTunnelConnector::new(url);
            connector.set_flags(tunnel::stealth_tls::ConnectIpAdmission::stream_flags(
                global_ctx,
            ));
            connector.boxed()
        }
    };
    connector.set_resolved_addr(resolved_addr.addr);
    connector.set_socket_mark(global_ctx.config.get_flags().socket_mark);
    connector.set_underlay_policy(underlay_policy.clone());
    if global_ctx.config.get_flags().bind_device || underlay_policy.is_active() {
        set_bind_addr_for_peer_connector(&mut connector, resolved_addr.addr.is_ipv4(), global_ctx)
            .await;
    }
    connector.set_ip_version(effective_connector_ip_version);

    let identity = connector.remote_url();
    Ok(Box::new(retry::RetryingConnector {
        inner: connector,
        retries: global_ctx.transport_retries.clone(),
        address: resolved_addr.addr,
        pin: None,
        identity,
    }))
}
