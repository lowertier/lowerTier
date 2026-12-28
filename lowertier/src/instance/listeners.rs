use std::{
    collections::HashMap,
    fmt::Debug,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
    sync::{Arc, Weak},
};

use anyhow::Context;
use async_trait::async_trait;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use crate::{
    common::{
        error::Error,
        global_ctx::{ArcGlobalCtx, GlobalCtxEvent},
        netns::NetNS,
        underlay_policy::UnderlayPolicy,
    },
    peers::peer_manager::PeerManager,
    tunnel::{self, IpScheme, Tunnel, TunnelListener, tcp::TcpTunnelListener},
    utils::BoxExt,
};

fn expand_strict_listener_urls(
    listener: &url::Url,
    allowed_ipv4s: &[Ipv4Addr],
    allowed_ipv6s: &[Ipv6Addr],
    policy: &UnderlayPolicy,
) -> Result<Vec<(url::Url, bool)>, Error> {
    if !policy.strict_deny_active() && !policy.has_address_rules() {
        return Ok(vec![(listener.clone(), true)]);
    }

    let host = listener
        .host_str()
        .and_then(|host| IpAddr::from_str(host).ok())
        .ok_or_else(|| {
            tunnel::TunnelError::UnderlayPolicyDenied(format!(
                "underlay policy requires an IP listener host: {listener}"
            ))
        })?;

    if !host.is_unspecified() {
        let address_is_allowed = match host {
            IpAddr::V4(addr) => {
                policy.allows_local_ip(host)
                    && (!policy.has_interface_rules() || allowed_ipv4s.contains(&addr))
            }
            IpAddr::V6(addr) => {
                policy.allows_local_ip(host)
                    && (!policy.has_interface_rules() || allowed_ipv6s.contains(&addr))
            }
        };
        if address_is_allowed {
            return Ok(vec![(listener.clone(), true)]);
        }
        return Err(tunnel::TunnelError::UnderlayPolicyDenied(format!(
            "listener address {host} is denied or is not in the configured underlay policy"
        ))
        .into());
    }

    // Expanding 0.0.0.0 binds allowed IPv4 sources strictly (or keeps 0.0.0.0 if
    // only IPv6 bind addresses are constrained without strict deny rules) and adds
    // allowed IPv6 sources (or [::] if IPv6 is automatic without strict deny) as
    // best-effort companions so dual-stack underlay works regardless of `tun.ipv6`.
    let constrain_v4 = policy.strict_deny_active() || !policy.allowed_ipv4_addrs().is_empty();
    let constrain_v6 = policy.strict_deny_active() || !policy.allowed_ipv6_addrs().is_empty();
    let mut addresses = Vec::new();
    match host {
        IpAddr::V4(_) => {
            if constrain_v4 {
                addresses.extend(allowed_ipv4s.iter().copied().map(|ip| (IpAddr::V4(ip), true)));
            } else {
                addresses.push((IpAddr::V4(Ipv4Addr::UNSPECIFIED), true));
            }
            if constrain_v6 {
                addresses.extend(
                    allowed_ipv6s
                        .iter()
                        .copied()
                        .map(|ip| (IpAddr::V6(ip), false)),
                );
            } else {
                addresses.push((IpAddr::V6(Ipv6Addr::UNSPECIFIED), false));
            }
        }
        IpAddr::V6(_) => {
            if constrain_v6 {
                addresses.extend(allowed_ipv6s.iter().copied().map(|ip| (IpAddr::V6(ip), true)));
            } else {
                addresses.push((IpAddr::V6(Ipv6Addr::UNSPECIFIED), true));
            }
        }
    }

    let urls = addresses
        .into_iter()
        .map(|(address, must_succ)| {
            let mut expanded = listener.clone();
            expanded.set_ip_host(address).map_err(|_| {
                Error::InvalidUrl(format!(
                    "failed to bind strict listener {listener} to {address}"
                ))
            })?;
            Ok((expanded, must_succ))
        })
        .collect::<Result<Vec<_>, Error>>()?;

    if urls.is_empty() {
        return Err(tunnel::TunnelError::UnderlayPolicyDenied(format!(
            "no allowed local source address is available for listener {listener}"
        ))
        .into());
    }

    Ok(urls)
}

fn effective_listener_port(url: &url::Url) -> Option<u16> {
    url.port()
        .or_else(|| IpScheme::try_from(url).ok().map(IpScheme::default_port))
}

fn companion_ipv6_listener_url(listener: &url::Url, configured: &[url::Url]) -> Option<url::Url> {
    let host = listener
        .host_str()
        .and_then(|host| IpAddr::from_str(host).ok())?;
    if !matches!(host, IpAddr::V4(v4) if v4.is_unspecified()) {
        return None;
    }
    let port = effective_listener_port(listener);
    let already_has_v6 = configured.iter().any(|existing| {
        existing.scheme() == listener.scheme()
            && effective_listener_port(existing) == port
            && matches!(existing.host(), Some(url::Host::Ipv6(_)))
    });
    if already_has_v6 {
        return None;
    }
    let mut v6 = listener.clone();
    v6.set_ip_host(IpAddr::V6(Ipv6Addr::UNSPECIFIED)).ok()?;
    Some(v6)
}

fn is_optional_ipv6_unavailable(error: &tunnel::TunnelError) -> bool {
    let tunnel::TunnelError::IOError(io_err) = error else {
        return false;
    };
    if matches!(
        io_err.kind(),
        std::io::ErrorKind::AddrNotAvailable
            | std::io::ErrorKind::AddrInUse
            | std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::Unsupported
    ) {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = io_err.raw_os_error() {
        return matches!(
            code,
            nix::libc::EAFNOSUPPORT
                | nix::libc::EPROTONOSUPPORT
                | nix::libc::EADDRNOTAVAIL
                | nix::libc::EADDRINUSE
        );
    }
    false
}

pub fn create_listener_by_url(
    l: &url::Url,
    global_ctx: ArcGlobalCtx,
) -> Result<Box<dyn TunnelListener>, Error> {
    create_listener_by_url_with_v6_only(l, global_ctx, false)
}

fn create_listener_by_url_with_v6_only(
    l: &url::Url,
    global_ctx: ArcGlobalCtx,
    only_v6: bool,
) -> Result<Box<dyn TunnelListener>, Error> {
    use crate::common::config::ConfigLoader;
    crate::common::config::ensure_transport_protocol_enabled(&global_ctx.flags_arc(), l.scheme())?;
    let socket_mark = global_ctx.config.get_flags().socket_mark;
    let scheme = IpScheme::try_from(l)?;
    Ok(match scheme {
        IpScheme::H2 => {
            let mut l = TcpTunnelListener::new(l.clone());
            l.set_socket_mark(socket_mark);
            l.set_underlay_policy(global_ctx.get_underlay_policy());
            l.set_global_ctx(&global_ctx);
            l.boxed()
        }
        IpScheme::Quic => {
            // QUIC reads socket_mark from global_ctx in QuicEndpointManager
            let mut l = tunnel::quic::QuicTunnelListener::new(l.clone(), global_ctx.clone());
            l.set_only_v6(only_v6);
            l.boxed()
        }
        IpScheme::Wss => {
            let mut l = tunnel::websocket::WsTunnelListener::new(l.clone());
            l.set_global_ctx(&global_ctx);
            l.set_socket_mark(socket_mark);
            l.boxed()
        }
    })
}

#[async_trait]
pub trait TunnelHandlerForListener {
    async fn handle_tunnel(&self, tunnel: Box<dyn Tunnel>) -> Result<(), Error>;
}

#[async_trait]
impl TunnelHandlerForListener for PeerManager {
    #[tracing::instrument]
    async fn handle_tunnel(&self, tunnel: Box<dyn Tunnel>) -> Result<(), Error> {
        self.add_tunnel_as_server(tunnel, true).await
    }
}

pub trait ListenerCreatorTrait: Fn() -> Box<dyn TunnelListener> + Send + Sync {}
impl<T: Send + Sync> ListenerCreatorTrait for T where T: Fn() -> Box<dyn TunnelListener> + Send {}
pub type ListenerCreator = Box<dyn ListenerCreatorTrait>;

const MAX_CONCURRENT_EXTERNAL_HANDSHAKES: usize = 32;
const MAX_CONCURRENT_HANDSHAKES_PER_LISTENER: usize = 16;
const MAX_CONCURRENT_HANDSHAKES_PER_SOURCE: usize = 4;

#[derive(Debug)]
struct HandshakeAdmission {
    global: Arc<Semaphore>,
    sources: std::sync::Mutex<HashMap<String, usize>>,
}

impl HandshakeAdmission {
    fn new() -> Self {
        Self {
            global: Arc::new(Semaphore::new(MAX_CONCURRENT_EXTERNAL_HANDSHAKES)),
            sources: std::sync::Mutex::new(HashMap::new()),
        }
    }

    fn try_reserve(
        self: &Arc<Self>,
        listener: &Arc<Semaphore>,
        source: String,
    ) -> Option<HandshakePermit> {
        let global = self.global.clone().try_acquire_owned().ok()?;
        let listener = listener.clone().try_acquire_owned().ok()?;
        let mut sources = self.sources.lock().unwrap();
        let count = sources.entry(source.clone()).or_default();
        if *count >= MAX_CONCURRENT_HANDSHAKES_PER_SOURCE {
            return None;
        }
        *count += 1;
        Some(HandshakePermit {
            source,
            admission: self.clone(),
            _global: global,
            _listener: listener,
        })
    }

    fn release(&self, source: &str) {
        let mut sources = self.sources.lock().unwrap();
        let remove = if let Some(count) = sources.get_mut(source) {
            *count = count.saturating_sub(1);
            *count == 0
        } else {
            false
        };
        if remove {
            sources.remove(source);
        }
    }
}

#[derive(Debug)]
struct HandshakePermit {
    source: String,
    admission: Arc<HandshakeAdmission>,
    _global: OwnedSemaphorePermit,
    _listener: OwnedSemaphorePermit,
}

impl Drop for HandshakePermit {
    fn drop(&mut self) {
        self.admission.release(&self.source);
    }
}

fn handshake_source(info: &crate::proto::common::TunnelInfo) -> String {
    let Some(remote) = info.remote_addr.as_ref() else {
        return "unknown".to_string();
    };
    url::Url::try_from(remote.clone())
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_else(|| remote.to_string())
}

#[derive(Clone)]
struct ListenerFactory {
    creator_fn: Arc<ListenerCreator>,
    must_succ: bool,
}

pub struct ListenerManager<H> {
    global_ctx: ArcGlobalCtx,
    net_ns: NetNS,
    listeners: Vec<ListenerFactory>,
    peer_manager: Weak<H>,
    handshake_admission: Arc<HandshakeAdmission>,

    tasks: JoinSet<()>,
}

impl<H: TunnelHandlerForListener + Send + Sync + 'static + Debug> ListenerManager<H> {
    pub fn new(global_ctx: ArcGlobalCtx, peer_manager: Arc<H>) -> Self {
        Self {
            global_ctx: global_ctx.clone(),
            net_ns: global_ctx.net_ns.clone(),
            listeners: Vec::new(),
            peer_manager: Arc::downgrade(&peer_manager),
            handshake_admission: Arc::new(HandshakeAdmission::new()),
            tasks: JoinSet::new(),
        }
    }

    pub async fn prepare_listeners(&mut self) -> Result<(), Error> {
        let policy = self.global_ctx.get_underlay_policy();
        let expand_listeners = policy.strict_deny_active() || policy.has_address_rules();
        let (allowed_ipv4s, allowed_ipv6s) = if expand_listeners {
            let addresses = self
                .global_ctx
                .get_ip_collector()
                .collect_current_bind_addrs()
                .await;
            (
                addresses
                    .interface_ipv4s
                    .into_iter()
                    .map(Into::into)
                    .collect::<Vec<Ipv4Addr>>(),
                addresses
                    .interface_ipv6s
                    .into_iter()
                    .map(Into::into)
                    .collect::<Vec<Ipv6Addr>>(),
            )
        } else {
            (Vec::new(), Vec::new())
        };

        let configured_listeners = self.global_ctx.config.get_listener_uris();
        for l in configured_listeners.iter() {
            let l = l.clone();

            if expand_listeners {
                let strict_listeners =
                    expand_strict_listener_urls(&l, &allowed_ipv4s, &allowed_ipv6s, &policy)?;
                for (strict_listener, must_succ) in strict_listeners {
                    if !must_succ
                        && matches!(strict_listener.host(), Some(url::Host::Ipv6(v6)) if v6.is_unspecified())
                        && companion_ipv6_listener_url(&l, &configured_listeners).is_none()
                    {
                        continue;
                    }
                    let only_v6 = !must_succ
                        && matches!(strict_listener.host(), Some(url::Host::Ipv6(_)));
                    if must_succ {
                        create_listener_by_url_with_v6_only(
                            &strict_listener,
                            self.global_ctx.clone(),
                            only_v6,
                        )?;
                    } else if create_listener_by_url_with_v6_only(
                        &strict_listener,
                        self.global_ctx.clone(),
                        only_v6,
                    )
                    .is_err()
                    {
                        continue;
                    }
                    let ctx = self.global_ctx.clone();
                    self.add_listener(
                        move || {
                            create_listener_by_url_with_v6_only(
                                &strict_listener,
                                ctx.clone(),
                                only_v6,
                            )
                            .unwrap()
                        },
                        must_succ,
                    )
                    .await?;
                }
                continue;
            }

            let Ok(_) = create_listener_by_url(&l, self.global_ctx.clone()) else {
                let msg = format!("failed to get listener by url: {}, maybe not supported", l);
                self.global_ctx
                    .issue_event(GlobalCtxEvent::ListenerAddFailed(l.clone(), msg));
                continue;
            };
            let ctx = self.global_ctx.clone();

            let listener = l.clone();
            self.add_listener(
                move || create_listener_by_url(&listener, ctx.clone()).unwrap(),
                true,
            )
            .await?;

            // Listening on 0.0.0.0 also binds a best-effort IPV6_V6ONLY companion
            // on [::] so IPv6 underlay transport works out of the box on dual-stack
            // hosts regardless of overlay `tun.ipv6`, while remaining harmless on
            // IPv4-only hosts.
            if let Some(v6_listener) = companion_ipv6_listener_url(&l, &configured_listeners)
                && create_listener_by_url_with_v6_only(&v6_listener, self.global_ctx.clone(), true)
                    .is_ok()
            {
                let ctx = self.global_ctx.clone();
                self.add_listener(
                    move || {
                        create_listener_by_url_with_v6_only(&v6_listener, ctx.clone(), true)
                            .unwrap()
                    },
                    false,
                )
                .await?;
            }
        }

        Ok(())
    }

    pub async fn add_listener<C: ListenerCreatorTrait + 'static>(
        &mut self,
        creator: C,
        must_succ: bool,
    ) -> Result<(), Error> {
        self.listeners.push(ListenerFactory {
            creator_fn: Arc::new(Box::new(creator)),
            must_succ,
        });
        Ok(())
    }

    #[tracing::instrument(skip(creator))]
    async fn run_listener(
        creator: Arc<ListenerCreator>,
        must_succ: bool,
        peer_manager: Weak<H>,
        global_ctx: ArcGlobalCtx,
        handshake_admission: Arc<HandshakeAdmission>,
    ) {
        let listener_admission = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES_PER_LISTENER));
        let mut err_count = 0;
        loop {
            let mut l = (creator)();
            let _g = global_ctx.net_ns.guard();
            match l.listen().await {
                Ok(_) => {
                    err_count = 0;
                    global_ctx.add_running_listener(l.local_url());
                    global_ctx.issue_event(GlobalCtxEvent::ListenerAdded(l.local_url()));
                }
                Err(e) => {
                    if !must_succ && err_count == 0 && is_optional_ipv6_unavailable(&e) {
                        tracing::info!(
                            ?e,
                            url = %l.local_url(),
                            "optional IPv6 companion listener unavailable; continuing without it"
                        );
                        return;
                    }
                    tracing::error!(?e, ?l, "listener listen error");
                    global_ctx.issue_event(GlobalCtxEvent::ListenerAddFailed(
                        l.local_url(),
                        format!("error: {:?}, retry listen later...", e),
                    ));
                    err_count += 1;
                    if err_count > 5 {
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
            }
            loop {
                let ret = match l.accept().await {
                    Ok(ret) => ret,
                    Err(e) => {
                        global_ctx.issue_event(GlobalCtxEvent::ListenerAcceptFailed(
                            l.local_url(),
                            format!("error: {:?}, retry listen later...", e),
                        ));
                        tracing::error!(?e, ?l, "listener accept error");
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        break;
                    }
                };
                let tunnel_info = ret.info().unwrap();
                let admission = if l.local_url().scheme() == "ring" {
                    None
                } else {
                    match handshake_admission
                        .try_reserve(&listener_admission, handshake_source(&tunnel_info))
                    {
                        Some(permit) => Some(permit),
                        None => {
                            tracing::warn!(
                                ?l,
                                "drop accepted tunnel because handshake admission is full"
                            );
                            continue;
                        }
                    }
                };

                global_ctx.issue_event(GlobalCtxEvent::ConnectionAccepted(
                    tunnel_info
                        .local_addr
                        .clone()
                        .unwrap_or_default()
                        .to_string(),
                    tunnel_info
                        .remote_addr
                        .clone()
                        .unwrap_or_default()
                        .to_string(),
                ));
                tracing::info!(ret = ?ret, "conn accepted");
                let peer_manager = peer_manager.clone();
                let global_ctx = global_ctx.clone();
                tokio::spawn(async move {
                    let _admission = admission;
                    let Some(peer_manager) = peer_manager.upgrade() else {
                        tracing::error!("peer manager is gone, cannot handle tunnel");
                        return;
                    };
                    let server_ret = peer_manager.handle_tunnel(ret).await;
                    if let Err(e) = &server_ret {
                        global_ctx.issue_event(GlobalCtxEvent::ConnectionError(
                            tunnel_info.local_addr.unwrap_or_default().to_string(),
                            tunnel_info.remote_addr.unwrap_or_default().to_string(),
                            e.to_string(),
                        ));
                        tracing::error!(error = ?e, "handle conn error");
                    }
                });
            }
        }
    }

    pub async fn run(&mut self) -> Result<(), Error> {
        for listener in &self.listeners {
            if listener.must_succ {
                // try listen once
                let mut l = (listener.creator_fn)();
                let _g = self.net_ns.guard();
                l.listen()
                    .await
                    .with_context(|| format!("failed to listen on {}", l.local_url()))?;
            }

            self.tasks.spawn(Self::run_listener(
                listener.creator_fn.clone(),
                listener.must_succ,
                self.peer_manager.clone(),
                self.global_ctx.clone(),
                self.handshake_admission.clone(),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::config::ConfigLoader as _;

    #[test]
    fn companion_ipv6_expands_unspecified_v4_and_avoids_duplicates() {
        let configured: Vec<url::Url> = vec![
            "quic://0.0.0.0:11012".parse().unwrap(),
            "h2://0.0.0.0:11010".parse().unwrap(),
            "wss://0.0.0.0:11011".parse().unwrap(),
            "wss://[::]:11011".parse().unwrap(),
            "quic://127.0.0.1:11013".parse().unwrap(),
        ];
        assert_eq!(
            companion_ipv6_listener_url(&configured[0], &configured),
            Some("quic://[::]:11012".parse().unwrap())
        );
        assert_eq!(
            companion_ipv6_listener_url(&configured[1], &configured),
            Some("h2://[::]:11010".parse().unwrap())
        );
        assert_eq!(
            companion_ipv6_listener_url(&configured[2], &configured),
            None,
            "explicit IPv6 listener on the same scheme+port must not be duplicated"
        );
        assert_eq!(
            companion_ipv6_listener_url(&configured[4], &configured),
            None,
            "specific IPv4 addresses must not synthesize [::]"
        );

        let policy = UnderlayPolicy::new(&["tailscale0".into()], &[]).unwrap();
        let expanded = expand_strict_listener_urls(
            &configured[0],
            &["10.44.0.21".parse().unwrap()],
            &["2001:db8::21".parse().unwrap()],
            &policy,
        )
        .unwrap();
        assert_eq!(
            expanded,
            vec![
                ("quic://10.44.0.21:11012".parse().unwrap(), true),
                (
                    "quic://[2001:db8::21]:11012"
                        .parse()
                        .unwrap(),
                    false
                ),
            ]
        );

        // Explicit IPv4-only bind address binds IPv4 strictly while keeping automatic IPv6 companion.
        let v4_bind =
            UnderlayPolicy::with_rules(&[], &["10.44.0.21".into()], &[], &[]).unwrap();
        let expanded_v4 = expand_strict_listener_urls(
            &configured[0],
            &["10.44.0.21".parse().unwrap()],
            &[],
            &v4_bind,
        )
        .unwrap();
        assert_eq!(
            expanded_v4,
            vec![
                ("quic://10.44.0.21:11012".parse().unwrap(), true),
                ("quic://[::]:11012".parse().unwrap(), false),
            ]
        );

        // Dual-stack bind addresses expand both IPv4 and IPv6 strictly to the chosen IPs.
        let dual_bind = UnderlayPolicy::with_rules(
            &[],
            &[
                "10.44.0.21".into(),
                "2001:db8::21".into(),
            ],
            &[],
            &[],
        )
        .unwrap();
        let expanded_dual = expand_strict_listener_urls(
            &configured[0],
            &["10.44.0.21".parse().unwrap()],
            &["2001:db8::21".parse().unwrap()],
            &dual_bind,
        )
        .unwrap();
        assert_eq!(
            expanded_dual,
            vec![
                ("quic://10.44.0.21:11012".parse().unwrap(), true),
                (
                    "quic://[2001:db8::21]:11012"
                        .parse()
                        .unwrap(),
                    false
                ),
            ]
        );
    }

    #[tokio::test]
    async fn ipv4_and_ipv6_listeners_share_same_port_and_accept_ipv6_transports() {
        let server_peer = crate::peers::tests::create_mock_peer_manager_secure(
            "ipv6-underlay-net".into(),
            "ipv6-underlay-secret".into(),
        )
        .await;
        let client_peer = crate::peers::tests::create_mock_peer_manager_secure(
            "ipv6-underlay-net".into(),
            "ipv6-underlay-secret".into(),
        )
        .await;

        let tcp_probe = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let h2_port = tcp_probe.local_addr().unwrap().port();
        drop(tcp_probe);
        let wss_probe = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let wss_port = wss_probe.local_addr().unwrap().port();
        drop(wss_probe);
        let quic_probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let quic_port = quic_probe.local_addr().unwrap().port();
        drop(quic_probe);

        server_peer.get_global_ctx().config.set_listeners(vec![
            format!("h2://0.0.0.0:{h2_port}").parse().unwrap(),
            format!("wss://0.0.0.0:{wss_port}").parse().unwrap(),
            format!("quic://0.0.0.0:{quic_port}").parse().unwrap(),
        ]);

        let mut manager = ListenerManager::new(server_peer.get_global_ctx(), server_peer.clone());
        manager.prepare_listeners().await.unwrap();
        assert_eq!(
            manager.listeners.len(),
            6,
            "each 0.0.0.0 listener must register an IPv6 companion"
        );
        manager.run().await.unwrap();

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let running = server_peer.get_global_ctx().get_running_listeners();
                let has_all_v6 = [
                    format!("h2://[::]:{h2_port}"),
                    format!("wss://[::]:{wss_port}/lowertier-transport"),
                    format!("quic://[::]:{quic_port}"),
                ]
                .iter()
                .all(|expected| running.iter().any(|url| url.as_str() == expected));
                let has_all_v4 = [
                    format!("h2://0.0.0.0:{h2_port}"),
                    format!("wss://0.0.0.0:{wss_port}/lowertier-transport"),
                    format!("quic://0.0.0.0:{quic_port}"),
                ]
                .iter()
                .all(|expected| running.iter().any(|url| url.as_str() == expected));
                if has_all_v4 && has_all_v6 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "all IPv4 and IPv6 companion listeners should start on shared ports; got {:?}",
                server_peer.get_global_ctx().get_running_listeners()
            )
        });

        // Verify live client->server connections over IPv6 ([::1]) across all 3 transports.
        for (scheme, port) in [("h2", h2_port), ("wss", wss_port), ("quic", quic_port)] {
            let url = format!("{scheme}://[::1]:{port}");
            let connector = crate::connector::create_connector_by_url(
                &url,
                &client_peer.get_global_ctx(),
                tunnel::IpVersion::V6,
            )
            .await
            .unwrap();
            let tunnel = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client_peer.connect_tunnel(connector),
            )
            .await
            .unwrap()
            .unwrap();
            let (peer_id, _conn_id) = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client_peer.add_client_tunnel(tunnel, true),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(peer_id, server_peer.my_peer_id(), "IPv6 {scheme} handshake");
            assert!(
                client_peer.has_live_peer_connection_for_protocol(server_peer.my_peer_id(), scheme),
                "client should hold live IPv6 {scheme} connection"
            );
        }
    }
}
