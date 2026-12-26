use std::collections::HashSet;
#[cfg(target_os = "linux")]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::sync::Arc;

#[cfg(target_os = "linux")]
use anyhow::Context;
#[cfg(target_os = "linux")]
use cidr::{IpCidr, Ipv4Cidr, Ipv6Cidr, Ipv6Inet};
#[cfg(target_os = "linux")]
use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteType};
use tokio_util::sync::CancellationToken;

#[cfg(target_os = "linux")]
use crate::common::ifcfg::{
    add_ipv4_arp_proxy, add_ipv6_ndp_proxy, get_interface_index, list_ipv4_arp_proxy,
    list_ipv4_route_messages, list_ipv6_ndp_proxy, list_ipv6_route_messages, remove_ipv4_arp_proxy,
    remove_ipv6_ndp_proxy,
};
use crate::common::{
    config::DelegatePoolConfig,
    error::Error,
    global_ctx::{ArcGlobalCtx, GlobalCtxEvent},
    netns::NetNS,
};

const RECONCILE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

#[cfg(target_os = "linux")]
fn is_global_routable_ipv6(prefix: Ipv6Cidr) -> bool {
    let addr = prefix.first_address();
    !addr.is_loopback()
        && !addr.is_multicast()
        && !addr.is_unicast_link_local()
        && !addr.is_unique_local()
        && !addr.is_unspecified()
}

pub(super) fn validate_delegation_config(global_ctx: &ArcGlobalCtx) -> Result<(), Error> {
    let pools = global_ctx.config.get_delegate_pools();
    crate::common::config::validate_delegate_pools(&pools).map_err(Error::from)
}

#[cfg(target_os = "linux")]
fn read_linux_proc_bool(path: &Path) -> Result<bool, Error> {
    let value = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    match value.trim() {
        "0" => Ok(false),
        "1" => Ok(true),
        other => Err(anyhow::anyhow!("unexpected value '{}' in {}", other, path.display()).into()),
    }
}

#[cfg(target_os = "linux")]
fn write_linux_proc_bool(path: &Path, enabled: bool) -> Result<(), Error> {
    let value = if enabled { "1\n" } else { "0\n" };
    std::fs::write(path, value).with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn ensure_linux_forwarding(ipv4: bool, ipv6: bool) -> Result<(), Error> {
    if ipv4 {
        let p = Path::new("/proc/sys/net/ipv4/ip_forward");
        if !read_linux_proc_bool(p)? {
            write_linux_proc_bool(p, true)?;
        }
    }
    if ipv6 {
        for path in [
            Path::new("/proc/sys/net/ipv6/conf/all/forwarding"),
            Path::new("/proc/sys/net/ipv6/conf/default/forwarding"),
        ] {
            if !read_linux_proc_bool(path)? {
                write_linux_proc_bool(path, true)?;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
struct DetectedIpv6Route {
    dst: Option<Ipv6Cidr>,
    src: Option<Ipv6Cidr>,
    ifindex: Option<u32>,
    kind: RouteType,
}

#[cfg(target_os = "linux")]
fn detect_ipv6_routes() -> Result<Vec<DetectedIpv6Route>, Error> {
    let routes = list_ipv6_route_messages().with_context(|| "failed to query linux ipv6 routes")?;
    Ok(routes
        .into_iter()
        .map(|message| {
            let dst = message.attributes.iter().find_map(|attr| match attr {
                RouteAttribute::Destination(RouteAddress::Inet6(addr)) => {
                    Ipv6Cidr::new(*addr, message.header.destination_prefix_length).ok()
                }
                _ => None,
            });
            let src = message.attributes.iter().find_map(|attr| match attr {
                RouteAttribute::Source(RouteAddress::Inet6(addr)) => {
                    Ipv6Cidr::new(*addr, message.header.source_prefix_length).ok()
                }
                _ => None,
            });
            let ifindex = message.attributes.iter().find_map(|attr| match attr {
                RouteAttribute::Oif(idx) => Some(*idx),
                _ => None,
            });
            DetectedIpv6Route {
                dst,
                src,
                ifindex,
                kind: message.header.kind,
            }
        })
        .collect())
}

#[cfg(target_os = "linux")]
fn is_v6_default(dst: Option<Ipv6Cidr>) -> bool {
    dst.is_none() || dst == Some(Ipv6Cidr::new(Ipv6Addr::UNSPECIFIED, 0).unwrap())
}

#[cfg(target_os = "linux")]
fn detect_auto_ipv6_prefix_linux(routes: &[DetectedIpv6Route]) -> Option<Ipv6Cidr> {
    let loopback_ifindex = get_interface_index("lo").ok()?;
    // 1. Prefer ISP PD delegated prefix from source-specific default route
    if let Some(prefix) = routes
        .iter()
        .filter_map(|route| {
            if !is_v6_default(route.dst) || route.kind != RouteType::Unicast {
                return None;
            }
            let prefix = route.src?;
            let wan_ifindex = route.ifindex?;
            if !is_global_routable_ipv6(prefix) {
                return None;
            }
            let delegated = routes.iter().any(|cand| {
                cand.dst == Some(prefix)
                    && cand.ifindex.is_some()
                    && cand.ifindex != Some(wan_ifindex)
                    && cand.ifindex != Some(loopback_ifindex)
                    && cand.kind == RouteType::Unicast
            });
            delegated.then_some(prefix)
        })
        .min_by_key(|p| p.network_length())
    {
        return Some(prefix);
    }

    // 2. Fallback: global unicast prefix on default-route interface (SLAAC / IA_NA)
    let wan_ifindices: BTreeSet<u32> = routes
        .iter()
        .filter(|r| is_v6_default(r.dst) && r.kind == RouteType::Unicast)
        .filter_map(|r| r.ifindex)
        .collect();
    if wan_ifindices.is_empty() {
        return None;
    }
    let ifaddrs = nix::ifaddrs::getifaddrs().ok()?;
    use nix::sys::socket::{AddressFamily, SockaddrLike};
    ifaddrs
        .filter_map(|iface| {
            let addr = iface.address?;
            let mask = iface.netmask?;
            if addr.family()? != AddressFamily::Inet6 {
                return None;
            }
            let ifindex = get_interface_index(&iface.interface_name).ok()?;
            if !wan_ifindices.contains(&ifindex) {
                return None;
            }
            let ip = addr.as_sockaddr_in6()?.ip();
            let mask_ip = mask.as_sockaddr_in6()?.ip();
            let prefix_len =
                pnet::ipnetwork::ip_mask_to_prefix(std::net::IpAddr::V6(mask_ip)).ok()?;
            if prefix_len == 0 || prefix_len > 64 {
                return None;
            }
            let prefix = Ipv6Inet::new(ip, prefix_len).ok()?.network();
            is_global_routable_ipv6(prefix).then_some((prefix.network_length(), ifindex, prefix))
        })
        .min_by_key(|(len, idx, _)| (*len, *idx))
        .map(|(_, _, prefix)| prefix)
}

#[cfg(target_os = "linux")]
fn find_interface_for_v6_prefix(prefix: Ipv6Cidr, tun_iface: &str) -> Option<String> {
    use nix::sys::socket::{AddressFamily, SockaddrLike};
    let ifaddrs = nix::ifaddrs::getifaddrs().ok()?;
    ifaddrs
        .filter_map(|iface| {
            if iface.interface_name == tun_iface || iface.interface_name == "lo" {
                return None;
            }
            let addr = iface.address?;
            let mask = iface.netmask?;
            if addr.family()? != AddressFamily::Inet6 {
                return None;
            }
            let ip = addr.as_sockaddr_in6()?.ip();
            let mask_ip = mask.as_sockaddr_in6()?.ip();
            let plen = pnet::ipnetwork::ip_mask_to_prefix(std::net::IpAddr::V6(mask_ip)).ok()?;
            let iface_cidr = Ipv6Inet::new(ip, plen).ok()?.network();
            let matches = (iface_cidr.contains(&prefix.first_address())
                && iface_cidr.contains(&prefix.last_address()))
                || prefix.contains(&ip);
            matches.then_some((plen, iface.interface_name))
        })
        .min_by_key(|(plen, _)| *plen)
        .map(|(_, name)| name)
}

#[cfg(target_os = "linux")]
fn find_interface_for_v4_prefix(prefix: Ipv4Cidr, tun_iface: &str) -> Option<String> {
    use nix::sys::socket::{AddressFamily, SockaddrLike};
    let ifaddrs = nix::ifaddrs::getifaddrs().ok()?;
    ifaddrs
        .filter_map(|iface| {
            if iface.interface_name == tun_iface || iface.interface_name == "lo" {
                return None;
            }
            let addr = iface.address?;
            let mask = iface.netmask?;
            if addr.family()? != AddressFamily::Inet {
                return None;
            }
            let ip = addr.as_sockaddr_in()?.ip();
            let mask_ip = mask.as_sockaddr_in()?.ip();
            let plen = pnet::ipnetwork::ip_mask_to_prefix(std::net::IpAddr::V4(mask_ip)).ok()?;
            let iface_cidr = cidr::Ipv4Inet::new(ip, plen).ok()?.network();
            let matches = (iface_cidr.contains(&prefix.first_address())
                && iface_cidr.contains(&prefix.last_address()))
                || prefix.contains(&ip);
            matches.then_some((plen, iface.interface_name))
        })
        .min_by_key(|(plen, _)| *plen)
        .map(|(_, name)| name)
}

#[cfg(target_os = "linux")]
fn is_missing_netlink_object(err: &Error) -> bool {
    match err {
        Error::IOError(err) => {
            err.kind() == std::io::ErrorKind::NotFound
                || matches!(
                    err.raw_os_error(),
                    Some(nix::libc::ESRCH | nix::libc::ENODEV | nix::libc::ENXIO)
                )
        }
        _ => false,
    }
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct NeighborProxyRuntime {
    ndp_applied: BTreeMap<String, BTreeSet<Ipv6Addr>>,
    arp_applied: BTreeMap<String, BTreeSet<Ipv4Addr>>,
}

#[cfg(target_os = "linux")]
impl NeighborProxyRuntime {
    async fn reconcile(&mut self, global_ctx: &ArcGlobalCtx, pools: Vec<DelegatePoolConfig>) {
        let has_proxy_pool = pools.iter().any(|p| {
            p.proxy_arp
                || p.proxy_ndp.unwrap_or(true)
                    && (p.is_auto_ipv6() || p.parsed_cidr().is_some_and(|c| c.is_ipv6()))
        });
        if !has_proxy_pool && self.ndp_applied.is_empty() && self.arp_applied.is_empty() {
            return;
        }
        let Some(tun_iface) = global_ctx.get_tun_device_name() else {
            return;
        };
        let net_ns = global_ctx.net_ns.clone();
        let auto_v6 = global_ctx.get_resolved_auto_ipv6_prefix();
        let mut state = std::mem::take(self);
        match tokio::task::spawn_blocking(move || {
            state.reconcile_blocking(&net_ns, &tun_iface, auto_v6, &pools);
            state
        })
        .await
        {
            Ok(updated) => *self = updated,
            Err(err) => {
                tracing::warn!(?err, "delegation neighbor proxy reconcile task failed");
            }
        }
    }

    fn reconcile_blocking(
        &mut self,
        net_ns: &NetNS,
        tun_iface: &str,
        auto_v6: Option<Ipv6Cidr>,
        pools: &[DelegatePoolConfig],
    ) {
        let _g = net_ns.guard();
        let Ok(tun_ifindex) = get_interface_index(tun_iface) else {
            return;
        };

        let mut wanted_ndp: BTreeMap<String, BTreeSet<Ipv6Addr>> = BTreeMap::new();
        let mut wanted_arp: BTreeMap<String, BTreeSet<Ipv4Addr>> = BTreeMap::new();

        let v6_tun_hosts: BTreeSet<Ipv6Addr> = list_ipv6_route_messages()
            .unwrap_or_default()
            .into_iter()
            .filter(|r| {
                r.header.destination_prefix_length == 128
                    && r.header.kind == RouteType::Unicast
                    && r.attributes
                        .iter()
                        .any(|a| matches!(a, RouteAttribute::Oif(idx) if *idx == tun_ifindex))
            })
            .filter_map(|r| {
                r.attributes.into_iter().find_map(|a| match a {
                    RouteAttribute::Destination(RouteAddress::Inet6(addr)) => Some(addr),
                    _ => None,
                })
            })
            .filter(|addr| !addr.is_unicast_link_local())
            .collect();

        let v4_tun_hosts: BTreeSet<Ipv4Addr> = list_ipv4_route_messages()
            .unwrap_or_default()
            .into_iter()
            .filter(|r| {
                r.header.destination_prefix_length == 32
                    && r.header.kind == RouteType::Unicast
                    && r.attributes
                        .iter()
                        .any(|a| matches!(a, RouteAttribute::Oif(idx) if *idx == tun_ifindex))
            })
            .filter_map(|r| {
                r.attributes.into_iter().find_map(|a| match a {
                    RouteAttribute::Destination(RouteAddress::Inet(addr)) => Some(addr),
                    _ => None,
                })
            })
            .collect();

        for pool in pools {
            let resolved = if pool.is_auto_ipv6() {
                auto_v6.map(IpCidr::V6)
            } else {
                pool.parsed_cidr()
            };
            match resolved {
                Some(IpCidr::V6(v6)) => {
                    let want_ndp = pool
                        .proxy_ndp
                        .unwrap_or_else(|| is_global_routable_ipv6(v6));
                    if want_ndp && let Some(iface) = find_interface_for_v6_prefix(v6, tun_iface) {
                        let path = Path::new("/proc/sys/net/ipv6/conf")
                            .join(&iface)
                            .join("proxy_ndp");
                        let _ = write_linux_proc_bool(&path, true);
                        let entry = wanted_ndp.entry(iface).or_default();
                        for addr in &v6_tun_hosts {
                            if v6.contains(addr) {
                                entry.insert(*addr);
                            }
                        }
                    }
                }
                Some(IpCidr::V4(v4)) if pool.proxy_arp => {
                    if let Some(iface) = find_interface_for_v4_prefix(v4, tun_iface) {
                        let path = Path::new("/proc/sys/net/ipv4/conf")
                            .join(&iface)
                            .join("proxy_arp");
                        let _ = write_linux_proc_bool(&path, true);
                        let entry = wanted_arp.entry(iface).or_default();
                        for addr in &v4_tun_hosts {
                            if v4.contains(addr) {
                                entry.insert(*addr);
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        // Sync NDP proxy entries
        let all_ndp_ifaces: BTreeSet<String> = self
            .ndp_applied
            .keys()
            .chain(wanted_ndp.keys())
            .cloned()
            .collect();
        for iface in all_ndp_ifaces {
            let wanted = wanted_ndp.remove(&iface).unwrap_or_default();
            let applied = self.ndp_applied.entry(iface.clone()).or_default();
            let current = match list_ipv6_ndp_proxy(&iface) {
                Ok(c) => c,
                Err(err) if is_missing_netlink_object(&err) => {
                    applied.clear();
                    continue;
                }
                Err(_) => continue,
            };
            for addr in wanted.difference(&current) {
                if add_ipv6_ndp_proxy(&iface, *addr).is_ok() {
                    applied.insert(*addr);
                }
            }
            let stale: Vec<Ipv6Addr> = applied.difference(&wanted).copied().collect();
            for addr in stale {
                if !current.contains(&addr) || remove_ipv6_ndp_proxy(&iface, addr).is_ok() {
                    applied.remove(&addr);
                }
            }
        }
        self.ndp_applied.retain(|_, set| !set.is_empty());

        // Sync ARP proxy entries
        let all_arp_ifaces: BTreeSet<String> = self
            .arp_applied
            .keys()
            .chain(wanted_arp.keys())
            .cloned()
            .collect();
        for iface in all_arp_ifaces {
            let wanted = wanted_arp.remove(&iface).unwrap_or_default();
            let applied = self.arp_applied.entry(iface.clone()).or_default();
            let current = match list_ipv4_arp_proxy(&iface) {
                Ok(c) => c,
                Err(err) if is_missing_netlink_object(&err) => {
                    applied.clear();
                    continue;
                }
                Err(_) => continue,
            };
            for addr in wanted.difference(&current) {
                if add_ipv4_arp_proxy(&iface, *addr).is_ok() {
                    applied.insert(*addr);
                }
            }
            let stale: Vec<Ipv4Addr> = applied.difference(&wanted).copied().collect();
            for addr in stale {
                if !current.contains(&addr) || remove_ipv4_arp_proxy(&iface, addr).is_ok() {
                    applied.remove(&addr);
                }
            }
        }
        self.arp_applied.retain(|_, set| !set.is_empty());
    }

    async fn cleanup(self, net_ns: NetNS) {
        if self.ndp_applied.is_empty() && self.arp_applied.is_empty() {
            return;
        }
        let _ = tokio::task::spawn_blocking(move || {
            let _g = net_ns.guard();
            for (iface, addrs) in self.ndp_applied {
                for addr in addrs {
                    let _ = remove_ipv6_ndp_proxy(&iface, addr);
                }
            }
            for (iface, addrs) in self.arp_applied {
                for addr in addrs {
                    let _ = remove_ipv4_arp_proxy(&iface, addr);
                }
            }
        })
        .await;
    }
}

#[cfg(not(target_os = "linux"))]
#[derive(Default)]
struct NeighborProxyRuntime;

#[cfg(not(target_os = "linux"))]
impl NeighborProxyRuntime {
    async fn reconcile(&mut self, _global_ctx: &ArcGlobalCtx, _pools: Vec<DelegatePoolConfig>) {}
    async fn cleanup(self, _net_ns: NetNS) {}
}

fn pools_need_periodic_reconcile(pools: &[DelegatePoolConfig]) -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    pools
        .iter()
        .any(|p| p.is_auto_ipv6() || p.proxy_arp || p.proxy_ndp.unwrap_or(false))
}

pub(super) async fn reconcile_delegation_provider_runtime(global_ctx: &ArcGlobalCtx) -> bool {
    let pools = global_ctx.config.get_delegate_pools();
    let active_names: HashSet<String> = pools
        .iter()
        .map(DelegatePoolConfig::effective_name)
        .collect();
    global_ctx.retain_delegation_pool_statuses(&active_names);

    if pools.is_empty() {
        let prefix_changed = global_ctx.set_resolved_auto_ipv6_prefix(None);
        let flag_changed = global_ctx.set_delegation_provider_feature_flag(false);
        return prefix_changed || flag_changed;
    }

    #[cfg(target_os = "linux")]
    let (resolved_auto, forwarding_error) = {
        let wants_auto_v6 = pools.iter().any(DelegatePoolConfig::is_auto_ipv6);
        let has_v4 = pools
            .iter()
            .any(|p| p.parsed_cidr().is_some_and(|c| c.is_ipv4()));
        let has_v6 = wants_auto_v6
            || pools
                .iter()
                .any(|p| p.parsed_cidr().is_some_and(|c| c.is_ipv6()));
        if has_v4 || has_v6 || wants_auto_v6 {
            let net_ns = global_ctx.net_ns.clone();
            tokio::task::spawn_blocking(move || {
                let _g = net_ns.guard();
                let forwarding_error = ensure_linux_forwarding(has_v4, has_v6)
                    .err()
                    .map(|err| err.to_string());
                let resolved_auto = if wants_auto_v6 {
                    detect_ipv6_routes()
                        .ok()
                        .and_then(|routes| detect_auto_ipv6_prefix_linux(&routes))
                } else {
                    None
                };
                (resolved_auto, forwarding_error)
            })
            .await
            .unwrap_or((None, None))
        } else {
            (None, None)
        }
    };
    #[cfg(not(target_os = "linux"))]
    let resolved_auto = None;

    let prefix_changed = global_ctx.set_resolved_auto_ipv6_prefix(resolved_auto);
    let mut any_active = false;
    for pool in &pools {
        let name = pool.effective_name();
        if pool.is_auto_ipv6() {
            if !cfg!(target_os = "linux") {
                global_ctx.set_delegation_pool_status(
                    name,
                    "error".into(),
                    "cidr = \"auto\" requires Linux; specify an explicit IPv4 or IPv6 CIDR on this platform".into(),
                );
                continue;
            }
            if let Some(prefix) = resolved_auto {
                any_active = true;
                #[cfg(target_os = "linux")]
                let detail = forwarding_error
                    .clone()
                    .unwrap_or_else(|| format!("Auto-detected {prefix}"));
                #[cfg(not(target_os = "linux"))]
                let detail = format!("Auto-detected {prefix}");
                global_ctx.set_delegation_pool_status(name, "active".into(), detail);
            } else {
                global_ctx.set_delegation_pool_status(
                    name,
                    "pending".into(),
                    "No globally routable IPv6 prefix detected on this host".into(),
                );
            }
        } else if pool.parsed_cidr().is_some() {
            any_active = true;
            #[cfg(target_os = "linux")]
            let detail = forwarding_error.clone().unwrap_or_default();
            #[cfg(not(target_os = "linux"))]
            let detail = String::new();
            global_ctx.set_delegation_pool_status(name, "active".into(), detail);
        } else {
            global_ctx.set_delegation_pool_status(
                name,
                "error".into(),
                format!("Invalid CIDR \"{}\"", pool.cidr),
            );
        }
    }

    let flag_changed = global_ctx.set_delegation_provider_feature_flag(any_active);
    prefix_changed || flag_changed
}

pub(super) struct DelegationProviderReconcileTask {
    cancel_token: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
}

impl DelegationProviderReconcileTask {
    pub(super) async fn shutdown(self) {
        self.cancel_token.cancel();
        let _ = self.handle.await;
    }
}

pub(super) fn run_delegation_provider_reconcile_task(
    global_ctx: &ArcGlobalCtx,
) -> DelegationProviderReconcileTask {
    let weak_ctx = Arc::downgrade(global_ctx);
    let cancel_token = CancellationToken::new();
    let task_cancel = cancel_token.clone();
    let mut config_rx = global_ctx.config.config_watch();
    let handle = tokio::spawn(async move {
        let Some(initial) = weak_ctx.upgrade() else {
            return;
        };
        let net_ns = initial.net_ns.clone();
        let mut events = initial.subscribe();
        drop(initial);
        let mut proxy_runtime = NeighborProxyRuntime::default();

        loop {
            let Some(ctx) = weak_ctx.upgrade() else {
                break;
            };
            let _ = reconcile_delegation_provider_runtime(&ctx).await;
            let pools = ctx.config.get_delegate_pools();
            let periodic = pools_need_periodic_reconcile(&pools);
            proxy_runtime.reconcile(&ctx, pools).await;
            drop(ctx);

            if periodic {
                let timer = tokio::time::sleep(RECONCILE_INTERVAL);
                tokio::pin!(timer);
                tokio::select! {
                    _ = task_cancel.cancelled() => break,
                    _ = &mut timer => {}
                    changed = config_rx.changed() => {
                        if changed.is_err() { break; }
                    }
                    recv = events.recv() => match recv {
                        Ok(
                            GlobalCtxEvent::ConfigPatched
                            | GlobalCtxEvent::TunDeviceReady(_)
                            | GlobalCtxEvent::TunDeviceError(_)
                            | GlobalCtxEvent::DelegatedRoutesUpdated(_, _),
                        ) => {}
                        Ok(_) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            events = events.resubscribe();
                        }
                    }
                }
            } else {
                // Zero idle wakeups when no Linux auto-prefix or proxy ARP/NDP is configured.
                tokio::select! {
                    _ = task_cancel.cancelled() => break,
                    changed = config_rx.changed() => {
                        if changed.is_err() { break; }
                    }
                    recv = events.recv() => match recv {
                        Ok(
                            GlobalCtxEvent::ConfigPatched
                            | GlobalCtxEvent::TunDeviceReady(_)
                            | GlobalCtxEvent::TunDeviceError(_)
                            | GlobalCtxEvent::DelegatedRoutesUpdated(_, _),
                        ) => {}
                        Ok(_) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            events = events.resubscribe();
                        }
                    }
                }
            }
        }
        proxy_runtime.cleanup(net_ns).await;
    });

    DelegationProviderReconcileTask {
        cancel_token,
        handle,
    }
}
