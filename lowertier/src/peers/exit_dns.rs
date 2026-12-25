use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, ensure};
use parking_lot::Mutex;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

#[cfg(any(feature = "socks5", test))]
use crate::proto::peer_rpc::ExitDnsRpcClientFactory;
use crate::{
    common::global_ctx::ArcGlobalCtx,
    proto::{
        peer_rpc::{
            ExitDnsRequest, ExitDnsResponse, ExitDnsRpc, PeerIdentityType, SecureAuthLevel,
        },
        rpc_types::{controller::BaseController, error},
    },
};

impl super::peer_manager::PeerManager {
    #[cfg(any(feature = "socks5", test))]
    pub(crate) fn resolve_proxy_domain(
        &self,
        name: String,
        port: u16,
        connection: u64,
    ) -> futures::future::BoxFuture<'_, anyhow::Result<Option<SocketAddr>>> {
        Box::pin(async move {
            let Some(exit) = self.proxy_dns_exit(connection).await? else {
                return Ok(None);
            };
            let name = idna::domain_to_ascii(&name).context("invalid proxy DNS name")?;
            let manager = self.get_peer_rpc_mgr();
            let client = manager
                .rpc_client()
                .scoped_client::<ExitDnsRpcClientFactory<BaseController>>(
                    self.my_peer_id(),
                    exit,
                    self.get_global_ctx().get_network_name(),
                );
            let response = client
                .resolve(
                    BaseController {
                        timeout_ms: 8000,
                        ..Default::default()
                    },
                    ExitDnsRequest {
                        name,
                        port: u32::from(port),
                    },
                )
                .await
                .context("exit DNS failed")?;
            ensure!(
                response.addresses.len() <= MAX_DNS_ADDRESSES,
                "exit DNS response is too large"
            );
            let address = response
                .addresses
                .into_iter()
                .filter_map(|address| {
                    if address.port != u32::from(port) || address.ip.is_none() {
                        return None;
                    }
                    let address: SocketAddr = address.into();
                    (address.is_ipv4()
                        && !address.ip().is_loopback()
                        && !address.ip().is_unspecified()
                        && !address.ip().is_multicast()
                        && address.ip() != std::net::Ipv4Addr::BROADCAST)
                        .then_some(address)
                })
                .next()
                .context("exit DNS returned no usable IPv4 address")?;
            // The normal dial path still checks the resolved address against routes and ACLs.
            Ok(Some(address))
        })
    }
}

pub(crate) const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DNS_ADDRESSES: usize = 16;
const MAX_CACHE_ENTRIES: usize = 1024;
const FRESH_TTL: Duration = Duration::from_secs(30);
const STALE_TTL: Duration = Duration::from_secs(90);

type InflightResult = Result<Vec<Ipv4Addr>, String>;
#[cfg(test)]
type TestResolver = Arc<dyn Fn(String, u16) -> anyhow::Result<Vec<SocketAddr>> + Send + Sync>;

struct CacheEntry {
    ips: Vec<Ipv4Addr>,
    fresh_until: Instant,
    stale_until: Instant,
    last_used: u64,
}

struct ExitDnsCache {
    entries: HashMap<String, CacheEntry>,
    inflight: HashMap<String, watch::Receiver<Option<InflightResult>>>,
    access_seq: u64,
    max_entries: usize,
    fresh_ttl: Duration,
    stale_ttl: Duration,
}

impl ExitDnsCache {
    fn new(max_entries: usize, fresh_ttl: Duration, stale_ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            inflight: HashMap::new(),
            access_seq: 0,
            max_entries,
            fresh_ttl,
            stale_ttl,
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.access_seq = self.access_seq.wrapping_add(1);
        self.access_seq
    }

    fn insert(&mut self, key: String, ips: Vec<Ipv4Addr>, now: Instant) {
        let cacheable_ips: Vec<Ipv4Addr> = ips.into_iter().filter(|ip| !ip.is_loopback()).collect();
        if cacheable_ips.is_empty() || self.max_entries == 0 {
            return;
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            self.entries.retain(|_, entry| now < entry.stale_until);
            if self.entries.len() >= self.max_entries
                && let Some(lru_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used)
                    .map(|(k, _)| k.clone())
            {
                self.entries.remove(&lru_key);
            }
        }
        let last_used = self.next_seq();
        self.entries.insert(
            key,
            CacheEntry {
                ips: cacheable_ips,
                fresh_until: now + self.fresh_ttl,
                stale_until: now + self.stale_ttl,
                last_used,
            },
        );
    }
}

struct InflightGuard {
    cache: Arc<Mutex<ExitDnsCache>>,
    key: String,
    disarmed: bool,
}

impl InflightGuard {
    fn new(cache: Arc<Mutex<ExitDnsCache>>, key: String) -> Self {
        Self {
            cache,
            key,
            disarmed: false,
        }
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            self.cache.lock().inflight.remove(&self.key);
        }
    }
}

fn normalize_cache_key(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn ips_to_response(ips: &[Ipv4Addr], port: u16) -> ExitDnsResponse {
    ExitDnsResponse {
        addresses: ips
            .iter()
            .map(|&ip| SocketAddr::V4(SocketAddrV4::new(ip, port)).into())
            .collect(),
    }
}

enum LookupAction {
    Hit(Vec<Ipv4Addr>),
    Stale {
        ips: Vec<Ipv4Addr>,
        refresh: Option<(OwnedSemaphorePermit, watch::Sender<Option<InflightResult>>)>,
    },
    Await(watch::Receiver<Option<InflightResult>>),
    SpawnAndAwait {
        slot: OwnedSemaphorePermit,
        tx: watch::Sender<Option<InflightResult>>,
        rx: watch::Receiver<Option<InflightResult>>,
    },
}

#[derive(Clone)]
pub(crate) struct ExitDnsServer {
    context: ArcGlobalCtx,
    slots: Arc<Semaphore>,
    cache: Arc<Mutex<ExitDnsCache>>,
    #[cfg(test)]
    resolver: Option<TestResolver>,
}

impl ExitDnsServer {
    pub(crate) fn new(context: ArcGlobalCtx) -> Self {
        Self {
            context,
            slots: Arc::new(Semaphore::new(16)),
            cache: Arc::new(Mutex::new(ExitDnsCache::new(
                MAX_CACHE_ENTRIES,
                FRESH_TTL,
                STALE_TTL,
            ))),
            #[cfg(test)]
            resolver: None,
        }
    }

    #[cfg(test)]
    fn new_for_test(
        context: ArcGlobalCtx,
        max_entries: usize,
        fresh_ttl: Duration,
        stale_ttl: Duration,
        resolver: TestResolver,
    ) -> Self {
        Self {
            context,
            slots: Arc::new(Semaphore::new(16)),
            cache: Arc::new(Mutex::new(ExitDnsCache::new(
                max_entries,
                fresh_ttl,
                stale_ttl,
            ))),
            resolver: Some(resolver),
        }
    }

    fn run_blocking_lookup(
        context: ArcGlobalCtx,
        name: String,
        port: u16,
        slot: OwnedSemaphorePermit,
        #[cfg(test)] resolver: Option<TestResolver>,
    ) -> tokio::task::JoinHandle<anyhow::Result<Vec<Ipv4Addr>>> {
        tokio::task::spawn_blocking(move || {
            // A timed-out getaddrinfo cannot be canceled. Keep its slot until the worker returns.
            let _slot = slot;
            #[cfg(test)]
            let addresses: Vec<SocketAddr> = if let Some(resolver) = resolver {
                resolver(name, port)?
            } else {
                context
                    .net_ns
                    .run(|| (name.as_str(), port).to_socket_addrs())?
                    .collect()
            };
            #[cfg(not(test))]
            let addresses = context
                .net_ns
                .run(|| (name.as_str(), port).to_socket_addrs())?;

            let mut ips = Vec::new();
            for address in addresses {
                if let SocketAddr::V4(v4) = address {
                    let ip = *v4.ip();
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                    if ips.len() == MAX_DNS_ADDRESSES {
                        break;
                    }
                }
            }
            ensure!(!ips.is_empty(), "exit DNS returned no IPv4 address");
            Ok(ips)
        })
    }

    fn spawn_lookup(
        &self,
        key: String,
        lookup_name: String,
        port: u16,
        slot: OwnedSemaphorePermit,
        tx: watch::Sender<Option<InflightResult>>,
    ) {
        let server = self.clone();
        tokio::spawn(async move {
            let mut guard = InflightGuard::new(server.cache.clone(), key.clone());
            let lookup = Self::run_blocking_lookup(
                server.context.clone(),
                lookup_name,
                port,
                slot,
                #[cfg(test)]
                server.resolver.clone(),
            );
            let outcome: anyhow::Result<Vec<Ipv4Addr>> =
                match tokio::time::timeout(DNS_TIMEOUT, lookup).await {
                    Ok(Ok(res)) => res,
                    Ok(Err(join_err)) => {
                        Err(anyhow::anyhow!(join_err).context("exit DNS worker failed"))
                    }
                    Err(_) => Err(anyhow::anyhow!("exit DNS timed out")),
                };
            let shared = match outcome {
                Ok(ips) => {
                    let mut cache = server.cache.lock();
                    cache.insert(key.clone(), ips.clone(), Instant::now());
                    cache.inflight.remove(&key);
                    guard.disarm();
                    Ok(ips)
                }
                Err(err) => {
                    let mut cache = server.cache.lock();
                    cache.inflight.remove(&key);
                    guard.disarm();
                    Err(err.to_string())
                }
            };
            let _ = tx.send(Some(shared));
        });
    }

    async fn wait_inflight(
        mut rx: watch::Receiver<Option<InflightResult>>,
    ) -> anyhow::Result<Vec<Ipv4Addr>> {
        let shared = tokio::time::timeout(DNS_TIMEOUT, async move {
            loop {
                if let Some(res) = rx.borrow_and_update().clone() {
                    return Ok(res);
                }
                if rx.changed().await.is_err() {
                    return Err(anyhow::anyhow!("exit DNS worker cancelled"));
                }
            }
        })
        .await
        .context("exit DNS timed out")??;
        shared.map_err(anyhow::Error::msg)
    }

    async fn resolve_inner(
        &self,
        controller: BaseController,
        request: ExitDnsRequest,
    ) -> anyhow::Result<ExitDnsResponse> {
        validate_request(&controller, &request)?;
        ensure!(
            self.context.flags_arc().enable_exit_node,
            "exit DNS is disabled"
        );
        let key = normalize_cache_key(&request.name);
        let port = request.port as u16;
        let now = Instant::now();

        let action = {
            let mut cache = self.cache.lock();
            enum CacheState {
                Fresh(Vec<Ipv4Addr>),
                Stale(Vec<Ipv4Addr>),
                Expired,
                Missing,
            }
            let state = match cache.entries.get(&key) {
                Some(entry) if now < entry.fresh_until => CacheState::Fresh(entry.ips.clone()),
                Some(entry) if now < entry.stale_until => CacheState::Stale(entry.ips.clone()),
                Some(_) => CacheState::Expired,
                None => CacheState::Missing,
            };
            match state {
                CacheState::Fresh(ips) => {
                    let seq = cache.next_seq();
                    if let Some(entry) = cache.entries.get_mut(&key) {
                        entry.last_used = seq;
                    }
                    LookupAction::Hit(ips)
                }
                CacheState::Stale(ips) => {
                    let seq = cache.next_seq();
                    if let Some(entry) = cache.entries.get_mut(&key) {
                        entry.last_used = seq;
                    }
                    let refresh = if !cache.inflight.contains_key(&key) {
                        match self.slots.clone().try_acquire_owned() {
                            Ok(slot) => {
                                let (tx, rx) = watch::channel(None);
                                cache.inflight.insert(key.clone(), rx);
                                Some((slot, tx))
                            }
                            Err(_) => None,
                        }
                    } else {
                        None
                    };
                    LookupAction::Stale { ips, refresh }
                }
                CacheState::Expired | CacheState::Missing => {
                    if matches!(state, CacheState::Expired) {
                        cache.entries.remove(&key);
                    }
                    if let Some(rx) = cache.inflight.get(&key).cloned() {
                        LookupAction::Await(rx)
                    } else {
                        // Reject excess requests instead of retaining an unbounded resolver queue.
                        let slot = self
                            .slots
                            .clone()
                            .try_acquire_owned()
                            .context("exit DNS is busy")?;
                        let (tx, rx) = watch::channel(None);
                        cache.inflight.insert(key.clone(), rx.clone());
                        LookupAction::SpawnAndAwait { slot, tx, rx }
                    }
                }
            }
        };

        match action {
            LookupAction::Hit(ips) => Ok(ips_to_response(&ips, port)),
            LookupAction::Stale { ips, refresh } => {
                if let Some((slot, tx)) = refresh {
                    self.spawn_lookup(key, request.name, port, slot, tx);
                }
                Ok(ips_to_response(&ips, port))
            }
            LookupAction::Await(rx) => {
                let ips = Self::wait_inflight(rx).await?;
                Ok(ips_to_response(&ips, port))
            }
            LookupAction::SpawnAndAwait { slot, tx, rx } => {
                self.spawn_lookup(key, request.name, port, slot, tx);
                let ips = Self::wait_inflight(rx).await?;
                Ok(ips_to_response(&ips, port))
            }
        }
    }
}

fn validate_request(controller: &BaseController, request: &ExitDnsRequest) -> anyhow::Result<()> {
    ensure!(
        controller.authenticated_peer_id.is_some()
            && matches!(
                controller.authenticated_peer_identity_type,
                Some(PeerIdentityType::Admin | PeerIdentityType::Credential)
            )
            && matches!(
                controller.authenticated_peer_secure_auth_level,
                Some(SecureAuthLevel::PeerVerified | SecureAuthLevel::NetworkSecretConfirmed)
            ),
        "exit DNS requires an authenticated network peer"
    );
    let name = request.name.strip_suffix('.').unwrap_or(&request.name);
    ensure!(
        !name.is_empty()
            && name.len() <= 253
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            }),
        "invalid exit DNS name"
    );
    ensure!((1..=65535).contains(&request.port), "invalid exit DNS port");
    Ok(())
}

#[async_trait::async_trait]
impl ExitDnsRpc for ExitDnsServer {
    type Controller = BaseController;

    async fn resolve(
        &self,
        controller: BaseController,
        request: ExitDnsRequest,
    ) -> error::Result<ExitDnsResponse> {
        self.resolve_inner(controller, request)
            .await
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        peers::tests::{connect_peer_manager, create_mock_peer_manager_secure, wait_route_appear},
        proto::{
            common::{PathGroup, PathPolicy, PathRule, PathStage},
            peer_rpc::ExitDnsRpcServer,
        },
    };

    #[tokio::test]
    async fn exit_dns_requires_admission_and_exit_service() {
        let context = crate::common::global_ctx::tests::get_mock_global_ctx();
        let server = ExitDnsServer::new(context.clone());
        let request = ExitDnsRequest {
            name: "localhost".into(),
            port: 80,
        };
        assert!(
            server
                .resolve(BaseController::default(), request.clone())
                .await
                .is_err()
        );
        let controller = BaseController {
            authenticated_peer_id: Some(7),
            authenticated_peer_identity_type: Some(PeerIdentityType::Admin),
            authenticated_peer_secure_auth_level: Some(SecureAuthLevel::NetworkSecretConfirmed),
            ..Default::default()
        };
        assert!(
            server
                .resolve(controller.clone(), request.clone())
                .await
                .is_err()
        );
        let mut flags = context.get_flags();
        flags.enable_exit_node = true;
        context.set_flags(flags);
        let response = server.resolve(controller.clone(), request).await.unwrap();
        assert!(response.addresses.iter().all(|address| {
            let address: SocketAddr = (*address).into();
            address.is_ipv4() && address.ip().is_loopback() && address.port() == 80
        }));
        for name in ["", "bad name", "-bad.test", "bad..test"] {
            assert!(
                server
                    .resolve(
                        controller.clone(),
                        ExitDnsRequest {
                            name: name.into(),
                            port: 80,
                        }
                    )
                    .await
                    .is_err()
            );
        }
        let _slots = server.slots.acquire_many(16).await.unwrap();
        assert!(
            server
                .resolve(
                    controller,
                    ExitDnsRequest {
                        name: "localhost".into(),
                        port: 80,
                    }
                )
                .await
                .unwrap_err()
                .to_string()
                .contains("busy")
        );
    }

    #[derive(Clone)]
    struct RemoteDns {
        reject: Arc<std::sync::atomic::AtomicBool>,
        answer: SocketAddr,
    }

    #[async_trait::async_trait]
    impl ExitDnsRpc for RemoteDns {
        type Controller = BaseController;
        async fn resolve(
            &self,
            controller: BaseController,
            request: ExitDnsRequest,
        ) -> error::Result<ExitDnsResponse> {
            validate_request(&controller, &request)?;
            assert_eq!(request.name, "exit-only.invalid");
            if self.reject.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(anyhow::anyhow!("test exit DNS refused").into());
            }
            Ok(ExitDnsResponse {
                addresses: vec![self.answer.into()],
            })
        }
    }

    #[tokio::test]
    async fn proxy_dns_uses_authenticated_exit_and_never_falls_back_on_failure() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let a = create_mock_peer_manager_secure("exit-dns".into(), "secret".into()).await;
            let b = create_mock_peer_manager_secure("exit-dns".into(), "secret".into()).await;
            a.get_global_ctx()
                .set_ipv4(Some("10.42.0.1/24".parse().unwrap()));
            b.get_global_ctx()
                .set_ipv4(Some("10.42.0.2/24".parse().unwrap()));
            let mut flags = b.get_global_ctx().get_flags();
            flags.enable_exit_node = true;
            b.get_global_ctx().set_flags(flags);
            let reject = Arc::new(std::sync::atomic::AtomicBool::new(false));
            b.get_peer_rpc_mgr().rpc_server().registry().register(
                ExitDnsRpcServer::new(RemoteDns {
                    reject: reject.clone(),
                    answer: "192.0.2.17:443".parse().unwrap(),
                }),
                "exit-dns",
            );
            connect_peer_manager(a.clone(), b.clone()).await;
            wait_route_appear(a.clone(), b.clone()).await.unwrap();
            let mut flags = a.get_global_ctx().get_flags();
            flags.path_policy = Some(PathPolicy {
                group: Vec::new(),
                path: vec![PathRule {
                    to: "internet".into(),
                    gateway: Some(PathStage {
                        nodes: vec!["10.42.0.2".into()],
                        ..Default::default()
                    }),
                    strict: true,
                    ..Default::default()
                }],
            });
            a.get_global_ctx().set_flags(flags);
            assert_eq!(
                a.resolve_proxy_domain("exit-only.invalid".into(), 443, 7)
                    .await
                    .unwrap(),
                Some("192.0.2.17:443".parse().unwrap())
            );
            reject.store(true, std::sync::atomic::Ordering::Relaxed);
            assert!(
                a.resolve_proxy_domain("exit-only.invalid".into(), 443, 7)
                    .await
                    .is_err()
            );
            let mut flags = a.get_global_ctx().get_flags();
            flags.path_policy.as_mut().unwrap().path[0].gateway = Some(PathStage {
                nodes: vec!["10.42.0.99".into()],
                ..Default::default()
            });
            a.get_global_ctx().set_flags(flags);
            assert!(
                a.resolve_proxy_domain("exit-only.invalid".into(), 443, 7)
                    .await
                    .is_err()
            );
            let mut flags = a.get_global_ctx().get_flags();
            reject.store(false, std::sync::atomic::Ordering::Relaxed);
            let c = create_mock_peer_manager_secure("exit-dns".into(), "secret".into()).await;
            c.get_global_ctx().set_ipv4(Some("10.42.0.3/24".parse().unwrap()));
            let mut c_flags = c.get_global_ctx().get_flags();
            c_flags.enable_exit_node = true;
            c.get_global_ctx().set_flags(c_flags);
            c.get_peer_rpc_mgr().rpc_server().registry().register(
                ExitDnsRpcServer::new(RemoteDns { reject: reject.clone(), answer: "192.0.2.18:443".parse().unwrap() }),
                "exit-dns",
            );
            connect_peer_manager(a.clone(), c.clone()).await;
            wait_route_appear(a.clone(), c.clone()).await.unwrap();
            flags.path_policy = Some(PathPolicy {
                group: vec![PathGroup {
                    name: "exits".into(),
                    nodes: vec!["10.42.0.2".into(), "10.42.0.3".into()],
                    mode: "flow".into(),
                    weights: Vec::new(),
                }],
                path: vec![PathRule {
                    to: "internet".into(),
                    gateway: Some(PathStage {
                        nodes: vec!["exits".into()],
                        ..Default::default()
                    }),
                    strict: true,
                    ..Default::default()
                }],
            });
            a.get_global_ctx().set_flags(flags.clone());
            for flow in 0..16 {
                let answer = a.resolve_proxy_domain("exit-only.invalid".into(), 443, flow).await.unwrap().unwrap();
                let expected = if answer.ip() == "192.0.2.17".parse::<std::net::IpAddr>().unwrap() { b.my_peer_id() } else { c.my_peer_id() };
                assert!(matches!(a.plan_user_route(answer.ip(), flow).await.unwrap(),
                    super::super::peer_manager::UserRoutePlan::Overlay { peer_ids, is_exit_node: true } if peer_ids == [expected]));
            }
            flags.path_policy = None;
            a.get_global_ctx().set_flags(flags);
            assert_eq!(
                a.resolve_proxy_domain("exit-only.invalid".into(), 443, 7)
                    .await
                    .unwrap(),
                None
            );
        })
        .await
        .unwrap();
    }

    fn authenticated_controller() -> BaseController {
        BaseController {
            authenticated_peer_id: Some(7),
            authenticated_peer_identity_type: Some(PeerIdentityType::Admin),
            authenticated_peer_secure_auth_level: Some(SecureAuthLevel::NetworkSecretConfirmed),
            ..Default::default()
        }
    }

    fn exit_enabled_context() -> ArcGlobalCtx {
        let context = crate::common::global_ctx::tests::get_mock_global_ctx();
        let mut flags = context.get_flags();
        flags.enable_exit_node = true;
        context.set_flags(flags);
        context
    }

    fn response_addrs(response: ExitDnsResponse) -> Vec<SocketAddr> {
        response.addresses.into_iter().map(Into::into).collect()
    }

    #[tokio::test]
    async fn exit_dns_cache_hit_normalizes_name_and_maps_port_without_re_resolving() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cloned = calls.clone();
        let server = ExitDnsServer::new_for_test(
            exit_enabled_context(),
            MAX_CACHE_ENTRIES,
            FRESH_TTL,
            STALE_TTL,
            Arc::new(move |name, port| {
                calls_cloned.fetch_add(1, Ordering::SeqCst);
                let ip = if normalize_cache_key(&name) == "loop.test" {
                    Ipv4Addr::LOCALHOST
                } else {
                    Ipv4Addr::new(203, 0, 113, 10)
                };
                Ok(vec![SocketAddr::V4(SocketAddrV4::new(ip, port))])
            }),
        );
        let controller = authenticated_controller();

        let first = server
            .resolve(
                controller.clone(),
                ExitDnsRequest {
                    name: "Example.COM.".into(),
                    port: 443,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            response_addrs(first),
            vec!["203.0.113.10:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Cache hit with normalized lowercase name (no trailing dot) and different port avoids resolver.
        let second = server
            .resolve(
                controller.clone(),
                ExitDnsRequest {
                    name: "example.com".into(),
                    port: 8080,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            response_addrs(second),
            vec!["203.0.113.10:8080".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Loopback addresses are never cached.
        let _ = server
            .resolve(
                controller.clone(),
                ExitDnsRequest {
                    name: "loop.test".into(),
                    port: 80,
                },
            )
            .await
            .unwrap();
        let _ = server
            .resolve(
                controller,
                ExitDnsRequest {
                    name: "loop.test".into(),
                    port: 80,
                },
            )
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn exit_dns_singleflight_coalesces_concurrent_requests() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc,
        };

        let calls = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let started_tx = Arc::new(Mutex::new(Some(started_tx)));
        let release_rx = Arc::new(Mutex::new(release_rx));
        let calls_cloned = calls.clone();

        let server = ExitDnsServer::new_for_test(
            exit_enabled_context(),
            MAX_CACHE_ENTRIES,
            FRESH_TTL,
            STALE_TTL,
            Arc::new(move |_name, port| {
                calls_cloned.fetch_add(1, Ordering::SeqCst);
                if let Some(tx) = started_tx.lock().take() {
                    let _ = tx.send(());
                }
                let _ = release_rx.lock().recv();
                Ok(vec![SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(198, 51, 100, 42),
                    port,
                ))])
            }),
        );
        let controller = authenticated_controller();

        // Launch 24 concurrent callers (> 16 semaphore slots) for the same host with varying case/dot/port.
        let mut handles = Vec::with_capacity(24);
        for i in 0..24u16 {
            let server = server.clone();
            let controller = controller.clone();
            let port = 1000 + i;
            let name = match i % 3 {
                0 => "burst.example.com".to_string(),
                1 => "BURST.EXAMPLE.COM.".to_string(),
                _ => "Burst.Example.Com".to_string(),
            };
            handles.push(tokio::spawn(async move {
                let res = server
                    .resolve(
                        controller,
                        ExitDnsRequest {
                            name,
                            port: u32::from(port),
                        },
                    )
                    .await
                    .unwrap();
                (port, response_addrs(res))
            }));
        }

        // Wait for the single leader lookup to start, yield briefly so followers attach, then release.
        tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        release_tx.send(()).unwrap();

        for handle in handles {
            let (port, addrs) = handle.await.unwrap();
            assert_eq!(
                addrs,
                vec![SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(198, 51, 100, 42),
                    port
                ))]
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn exit_dns_stale_while_revalidate_returns_immediately_and_refreshes_in_background() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc,
        };

        let calls = Arc::new(AtomicUsize::new(0));
        let (refresh_started_tx, refresh_started_rx) = mpsc::channel::<()>();
        let (refresh_release_tx, refresh_release_rx) = mpsc::channel::<()>();
        let refresh_started_tx = Arc::new(Mutex::new(Some(refresh_started_tx)));
        let refresh_release_rx = Arc::new(Mutex::new(refresh_release_rx));
        let calls_cloned = calls.clone();

        let server = ExitDnsServer::new_for_test(
            exit_enabled_context(),
            MAX_CACHE_ENTRIES,
            Duration::from_millis(40),
            Duration::from_millis(600),
            Arc::new(move |_name, port| {
                let n = calls_cloned.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    Ok(vec![SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::new(203, 0, 113, 1),
                        port,
                    ))])
                } else {
                    if let Some(tx) = refresh_started_tx.lock().take() {
                        let _ = tx.send(());
                    }
                    let _ = refresh_release_rx.lock().recv();
                    Ok(vec![SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::new(203, 0, 113, 2),
                        port,
                    ))])
                }
            }),
        );
        let controller = authenticated_controller();

        let first = server
            .resolve(
                controller.clone(),
                ExitDnsRequest {
                    name: "swr.example.test".into(),
                    port: 443,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            response_addrs(first),
            vec!["203.0.113.1:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Advance into the stale window (past fresh_ttl = 40ms, within stale_ttl = 600ms).
        tokio::time::sleep(Duration::from_millis(60)).await;

        // Even while the background refresh is blocked, both stale callers return immediately
        // with the cached stale IP and only ONE background refresh is spawned.
        let stale_1 = tokio::time::timeout(
            Duration::from_millis(100),
            server.resolve(
                controller.clone(),
                ExitDnsRequest {
                    name: "swr.example.test".into(),
                    port: 443,
                },
            ),
        )
        .await
        .expect("stale hit must return immediately")
        .unwrap();
        assert_eq!(
            response_addrs(stale_1),
            vec!["203.0.113.1:443".parse::<SocketAddr>().unwrap()]
        );

        let stale_2 = tokio::time::timeout(
            Duration::from_millis(100),
            server.resolve(
                controller.clone(),
                ExitDnsRequest {
                    name: "swr.example.test".into(),
                    port: 8443,
                },
            ),
        )
        .await
        .expect("second stale hit must also return immediately")
        .unwrap();
        assert_eq!(
            response_addrs(stale_2),
            vec!["203.0.113.1:8443".parse::<SocketAddr>().unwrap()]
        );

        // Wait for the background refresh worker to enter the resolver, then let it finish.
        tokio::task::spawn_blocking(move || refresh_started_rx.recv().unwrap())
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        refresh_release_tx.send(()).unwrap();

        // Poll briefly until the refreshed entry is installed.
        let mut refreshed = false;
        for _ in 0..40 {
            let res = server
                .resolve(
                    controller.clone(),
                    ExitDnsRequest {
                        name: "swr.example.test".into(),
                        port: 443,
                    },
                )
                .await
                .unwrap();
            if response_addrs(res) == vec!["203.0.113.2:443".parse::<SocketAddr>().unwrap()] {
                refreshed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(refreshed, "background refresh should update cached entry");
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Stale hit also succeeds without failing with "busy" when all 16 semaphore slots are full.
        tokio::time::sleep(Duration::from_millis(60)).await;
        let _slots = server.slots.acquire_many(16).await.unwrap();
        let stale_when_busy = server
            .resolve(
                controller,
                ExitDnsRequest {
                    name: "swr.example.test".into(),
                    port: 443,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            response_addrs(stale_when_busy),
            vec!["203.0.113.2:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn exit_dns_cache_evicts_expired_before_lru_at_capacity() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cloned = calls.clone();
        let server = ExitDnsServer::new_for_test(
            exit_enabled_context(),
            3,
            Duration::from_secs(30),
            Duration::from_secs(90),
            Arc::new(move |name, port| {
                calls_cloned.fetch_add(1, Ordering::SeqCst);
                let octet = match name.as_str() {
                    "a.test" => 1,
                    "b.test" => 2,
                    "c.test" => 3,
                    "d.test" => 4,
                    _ => 9,
                };
                Ok(vec![SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(192, 0, 2, octet),
                    port,
                ))])
            }),
        );
        let controller = authenticated_controller();

        for name in ["a.test", "b.test", "c.test"] {
            server
                .resolve(
                    controller.clone(),
                    ExitDnsRequest {
                        name: name.into(),
                        port: 80,
                    },
                )
                .await
                .unwrap();
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // Touch a.test so b.test becomes the LRU entry.
        server
            .resolve(
                controller.clone(),
                ExitDnsRequest {
                    name: "a.test".into(),
                    port: 80,
                },
            )
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // Inserting d.test at capacity (3) must evict LRU b.test, keeping a.test and c.test.
        server
            .resolve(
                controller.clone(),
                ExitDnsRequest {
                    name: "d.test".into(),
                    port: 80,
                },
            )
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert_eq!(server.cache.lock().entries.len(), 3);

        for cached in ["a.test", "c.test", "d.test"] {
            server
                .resolve(
                    controller.clone(),
                    ExitDnsRequest {
                        name: cached.into(),
                        port: 80,
                    },
                )
                .await
                .unwrap();
        }
        assert_eq!(calls.load(Ordering::SeqCst), 4);

        // b.test was evicted so resolving it triggers a fresh lookup.
        server
            .resolve(
                controller.clone(),
                ExitDnsRequest {
                    name: "b.test".into(),
                    port: 80,
                },
            )
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 5);

        // Now verify expired entries are evicted before any live LRU entry (even if the expired
        // entry was the most recently used).
        let mut cache = ExitDnsCache::new(3, Duration::from_secs(30), Duration::from_secs(90));
        let t0 = Instant::now();
        cache.insert("a.test".into(), vec![Ipv4Addr::new(192, 0, 2, 11)], t0);
        cache.insert(
            "b.test".into(),
            vec![Ipv4Addr::new(192, 0, 2, 12)],
            t0 + Duration::from_secs(40),
        );
        cache.insert(
            "c.test".into(),
            vec![Ipv4Addr::new(192, 0, 2, 13)],
            t0 + Duration::from_secs(40),
        );
        // Mark a.test as MRU so b.test is LRU, while a.test expires earlier (at t0 + 90s).
        let seq = cache.next_seq();
        cache.entries.get_mut("a.test").unwrap().last_used = seq;
        // At t0 + 100s, a.test is expired (>= 90s) while b.test and c.test are still live (< 130s).
        cache.insert(
            "d.test".into(),
            vec![Ipv4Addr::new(192, 0, 2, 14)],
            t0 + Duration::from_secs(100),
        );
        let mut keys: Vec<String> = cache.entries.keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, vec!["b.test", "c.test", "d.test"]);
    }

    #[tokio::test]
    async fn exit_dns_enforces_auth_and_exit_node_flag_even_when_cached() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let context = exit_enabled_context();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cloned = calls.clone();
        let server = ExitDnsServer::new_for_test(
            context.clone(),
            MAX_CACHE_ENTRIES,
            FRESH_TTL,
            STALE_TTL,
            Arc::new(move |_name, port| {
                calls_cloned.fetch_add(1, Ordering::SeqCst);
                Ok(vec![SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(203, 0, 113, 55),
                    port,
                ))])
            }),
        );
        let controller = authenticated_controller();

        // Populate cache while authenticated and exit node is enabled.
        let cached = server
            .resolve(
                controller.clone(),
                ExitDnsRequest {
                    name: "cached.example.test".into(),
                    port: 443,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            response_addrs(cached),
            vec!["203.0.113.55:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Unauthenticated peer must be rejected even though entry is cached.
        assert!(
            server
                .resolve(
                    BaseController::default(),
                    ExitDnsRequest {
                        name: "cached.example.test".into(),
                        port: 443,
                    },
                )
                .await
                .is_err()
        );

        // Invalid port must still be rejected even though entry is cached.
        assert!(
            server
                .resolve(
                    controller.clone(),
                    ExitDnsRequest {
                        name: "cached.example.test".into(),
                        port: 0,
                    },
                )
                .await
                .is_err()
        );

        // Disabling enable_exit_node must reject cached entries immediately.
        let mut flags = context.get_flags();
        flags.enable_exit_node = false;
        context.set_flags(flags);
        let err = server
            .resolve(
                controller,
                ExitDnsRequest {
                    name: "cached.example.test".into(),
                    port: 443,
                },
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("disabled"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
