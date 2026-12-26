use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::Deref,
    sync::Arc,
};

use arc_swap::ArcSwap;
#[cfg(target_os = "windows")]
use network_interface::{
    Addr as SystemAddr, NetworkInterface as SystemNetworkInterface, NetworkInterfaceConfig,
};
use pnet::datalink::NetworkInterface;
#[cfg(target_os = "windows")]
use pnet::{ipnetwork::IpNetwork, util::MacAddr};
use tokio::{
    sync::{Mutex, RwLock},
    task::JoinSet,
};

use crate::proto::peer_rpc::GetIpListResponse;

use super::{netns::NetNS, stun::StunInfoCollectorTrait, underlay_policy::UnderlayPolicy};

pub const CACHED_IP_LIST_TIMEOUT_SEC: u64 = 60;

pub(crate) fn local_mapped_addrs(
    local: SocketAddr,
    mappings: &[SocketAddr],
) -> impl Iterator<Item = SocketAddr> + '_ {
    // A local NAT can change the port while retaining an address assigned to this host.
    mappings
        .iter()
        .copied()
        .filter(move |mapped| mapped.ip() == local.ip() && mapped.port() != 0 && *mapped != local)
}

fn allowed_interface_ips(
    interfaces: &[NetworkInterface],
    policy: &UnderlayPolicy,
) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();

    for interface in interfaces {
        if !policy.allows_interface(&interface.name) {
            tracing::debug!(interface = %interface.name, "underlay policy removed interface");
            continue;
        }

        for network in &interface.ips {
            let addr = network.ip();
            if !policy.allows_ip(addr) {
                tracing::debug!(interface = %interface.name, %addr, "underlay policy removed address");
                continue;
            }

            match addr {
                IpAddr::V4(addr)
                    if !addr.is_loopback()
                        && !addr.is_multicast()
                        && !addr.is_unspecified()
                        && !ipv4.contains(&addr) =>
                {
                    ipv4.push(addr);
                }
                IpAddr::V6(addr)
                    if !addr.is_loopback()
                        && !addr.is_multicast()
                        && !addr.is_unspecified()
                        && !addr.is_unicast_link_local()
                        && !ipv6.contains(&addr) =>
                {
                    ipv6.push(addr);
                }
                _ => {}
            }
        }
    }

    (ipv4, ipv6)
}

fn prioritize_default_source<T: Ord>(addrs: &mut Vec<T>, default: Option<T>) {
    addrs.sort_unstable();
    addrs.dedup();
    if let Some(primary) = default {
        if let Some(pos) = addrs.iter().position(|addr| *addr == primary) {
            addrs.remove(pos);
        }
        addrs.insert(0, primary);
    }
}

fn fallback_source_allowed(
    addr: IpAddr,
    interfaces: &[NetworkInterface],
    policy: &UnderlayPolicy,
) -> bool {
    let interface = interfaces
        .iter()
        .find(|interface| interface.ips.iter().any(|network| network.ip() == addr))
        .map(|interface| interface.name.as_str());
    policy.allows_local_endpoint(interface, addr)
}

struct InterfaceFilter {
    // Mobile interface filtering accepts all interfaces without inspecting their data.
    #[cfg_attr(
        any(target_os = "ios", all(target_os = "macos", feature = "macos-ne")),
        allow(dead_code)
    )]
    iface: NetworkInterface,
}

#[cfg(any(target_os = "linux", test))]
fn linux_underlay_interface(iface: &NetworkInterface, is_tun_tap: bool) -> bool {
    // Point-to-point links can carry the WAN. Names and hardware types do not establish reachability.
    !iface.is_loopback()
        && iface.is_up()
        && iface.flags & 0x10000 != 0 // Linux IFF_LOWER_UP.
        && !is_tun_tap
        && iface.ips.iter().any(|network| {
            let ip = network.ip();
            !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
        })
}

#[cfg(any(target_os = "ios", all(target_os = "macos", feature = "macos-ne")))]
impl InterfaceFilter {
    async fn filter_iface(&self) -> bool {
        true
    }
}

#[cfg(target_os = "linux")]
impl InterfaceFilter {
    async fn is_tun_tap_device(&self) -> bool {
        let path = format!("/sys/class/net/{}/tun_flags", self.iface.name);
        tokio::fs::metadata(&path).await.is_ok()
    }

    async fn has_valid_ip(&self) -> bool {
        self.iface
            .ips
            .iter()
            .map(|ip| ip.ip())
            .any(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
    }

    async fn filter_iface(&self) -> bool {
        tracing::trace!(
            "filter linux iface: {:?}, is_point_to_point: {}, is_loopback: {}, is_up: {}, is_lower_up: {}, is_tun: {}, has_valid_ip: {}",
            self.iface,
            self.iface.is_point_to_point(),
            self.iface.is_loopback(),
            self.iface.is_up(),
            self.iface.is_lower_up(),
            self.is_tun_tap_device().await,
            self.has_valid_ip().await
        );

        linux_underlay_interface(&self.iface, self.is_tun_tap_device().await)
    }
}

// Cache for networksetup command output
#[cfg(all(target_os = "macos", not(feature = "macos-ne")))]
static NETWORKSETUP_CACHE: std::sync::OnceLock<Mutex<(String, std::time::Instant)>> =
    std::sync::OnceLock::new();

#[cfg(any(
    all(target_os = "macos", not(feature = "macos-ne")),
    target_os = "freebsd"
))]
impl InterfaceFilter {
    #[cfg(all(target_os = "macos", not(feature = "macos-ne")))]
    async fn get_networksetup_output() -> String {
        use anyhow::Context;
        use std::time::{Duration, Instant};
        let cache = NETWORKSETUP_CACHE.get_or_init(|| Mutex::new((String::new(), Instant::now())));
        let mut cache_guard = cache.lock().await;

        // Check if cache is still valid (less than 1 minute old)
        if cache_guard.1.elapsed() < Duration::from_secs(60) && !cache_guard.0.is_empty() {
            return cache_guard.0.clone();
        }

        // Cache is expired or empty, fetch new data
        let stdout = tokio::process::Command::new("networksetup")
            .args(["-listallhardwareports"])
            .output()
            .await
            .with_context(|| "Failed to execute networksetup command")
            .and_then(|output| {
                std::str::from_utf8(&output.stdout)
                    .map(|s| s.to_string())
                    .with_context(|| "Failed to convert networksetup output to string")
            })
            .unwrap_or_else(|e| {
                tracing::error!("Failed to execute networksetup command: {:?}", e);
                String::new()
            });

        // Update cache
        cache_guard.0 = stdout.clone();
        cache_guard.1 = Instant::now();

        stdout
    }

    #[cfg(all(target_os = "macos", not(feature = "macos-ne")))]
    async fn is_interface_physical(&self) -> bool {
        let interface_name = &self.iface.name;
        let stdout = Self::get_networksetup_output().await;

        let lines: Vec<&str> = stdout.lines().collect();

        for i in 0..lines.len() {
            let line = lines[i];

            if line.contains("Device:") && line.contains(interface_name) {
                let next_line = lines[i + 1];
                return !next_line.contains("Virtual Interface");
            }
        }

        false
    }

    #[cfg(target_os = "freebsd")]
    async fn is_interface_physical(&self) -> bool {
        // if mac addr is not zero, then it's physical interface
        self.iface.mac.map(|mac| !mac.is_zero()).unwrap_or(false)
    }

    async fn filter_iface(&self) -> bool {
        !self.iface.is_point_to_point()
            && !self.iface.is_loopback()
            && self.iface.is_up()
            && self.is_interface_physical().await
    }
}

#[cfg(target_os = "windows")]
impl InterfaceFilter {
    async fn filter_iface(&self) -> bool {
        tracing::debug!(
            "iface_name: {:?}, p2p: {:?}, is_up: {:?}, iface: {:?}",
            self.iface.name,
            self.iface.is_point_to_point(),
            self.iface.is_up(),
            self.iface
        );
        !self.iface.is_point_to_point()
            && !self.iface.is_loopback()
            && self
                .iface
                .ips
                .iter()
                .map(|ip| ip.ip())
                .any(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
            && self.iface.mac.map(|mac| !mac.is_zero()).unwrap_or(false)
    }
}

pub async fn local_ipv4() -> std::io::Result<std::net::Ipv4Addr> {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    socket.connect("8.8.8.8:80").await?;
    let addr = socket.local_addr()?;
    match addr.ip() {
        std::net::IpAddr::V4(ip) => Ok(ip),
        std::net::IpAddr::V6(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "no ipv4 address",
        )),
    }
}

pub async fn local_ipv6() -> std::io::Result<std::net::Ipv6Addr> {
    let socket = tokio::net::UdpSocket::bind("[::]:0").await?;
    socket
        .connect("[2001:4860:4860:0000:0000:0000:0000:8888]:80")
        .await?;
    let addr = socket.local_addr()?;
    match addr.ip() {
        std::net::IpAddr::V6(ip) => Ok(ip),
        std::net::IpAddr::V4(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "no ipv4 address",
        )),
    }
}

pub struct IPCollector {
    cached_ip_list: Arc<RwLock<GetIpListResponse>>,
    collect_ip_task: Mutex<JoinSet<()>>,
    net_ns: NetNS,
    stun_info_collector: Arc<Box<dyn StunInfoCollectorTrait>>,
    underlay_policy: Arc<ArcSwap<UnderlayPolicy>>,
}

impl IPCollector {
    pub(crate) async fn collect_current_bind_addrs(&self) -> GetIpListResponse {
        Self::do_collect_local_ip_addrs(self.net_ns.clone(), self.underlay_policy.load_full()).await
    }

    pub(crate) async fn collect_current_interface_addrs(&self) -> GetIpListResponse {
        let interfaces = Self::collect_interfaces(self.net_ns.clone(), true).await;
        let (ipv4, ipv6) = allowed_interface_ips(&interfaces, &self.underlay_policy.load_full());
        GetIpListResponse {
            interface_ipv4s: ipv4.into_iter().map(Into::into).collect(),
            interface_ipv6s: ipv6.into_iter().map(Into::into).collect(),
            ..Default::default()
        }
    }

    pub fn new<T: StunInfoCollectorTrait + 'static>(
        net_ns: NetNS,
        stun_info_collector: T,
        underlay_policy: Arc<ArcSwap<UnderlayPolicy>>,
    ) -> Self {
        Self {
            cached_ip_list: Arc::new(RwLock::new(GetIpListResponse::default())),
            collect_ip_task: Mutex::new(JoinSet::new()),
            net_ns,
            stun_info_collector: Arc::new(Box::new(stun_info_collector)),
            underlay_policy,
        }
    }

    pub async fn collect_ip_addrs(&self) -> GetIpListResponse {
        let mut task = self.collect_ip_task.lock().await;
        if task.is_empty() {
            let cached_ip_list = self.cached_ip_list.clone();
            *cached_ip_list.write().await = Self::do_collect_local_ip_addrs(
                self.net_ns.clone(),
                self.underlay_policy.load_full(),
            )
            .await;
            let net_ns = self.net_ns.clone();
            let stun_info_collector = self.stun_info_collector.clone();
            let cached_ip_list = self.cached_ip_list.clone();
            let underlay_policy = self.underlay_policy.clone();
            task.spawn(async move {
                let mut last_fetch_iface_time = std::time::Instant::now();
                loop {
                    let mut refreshed_ifaces =
                        if last_fetch_iface_time.elapsed().as_secs() > CACHED_IP_LIST_TIMEOUT_SEC {
                            last_fetch_iface_time = std::time::Instant::now();
                            Some(
                                Self::do_collect_local_ip_addrs(
                                    net_ns.clone(),
                                    underlay_policy.load_full(),
                                )
                                .await,
                            )
                        } else {
                            None
                        };

                    let stun_info = stun_info_collector.get_stun_info();
                    let mut public_v4 = None;
                    let mut public_v6 = None;
                    for ip in stun_info.public_ip.iter() {
                        let Ok(ip_addr) = ip.parse::<IpAddr>() else {
                            continue;
                        };
                        if !underlay_policy.load().allows_ip(ip_addr) {
                            tracing::debug!(%ip_addr, "underlay policy removed STUN address");
                            continue;
                        }

                        match ip_addr {
                            IpAddr::V4(v) => public_v4 = Some(v.into()),
                            IpAddr::V6(v) => public_v6 = Some(v.into()),
                        }
                    }

                    {
                        let mut guard = cached_ip_list.write().await;
                        if let Some(mut ifaces) = refreshed_ifaces.take() {
                            ifaces.public_ipv4 = public_v4.or(guard.public_ipv4);
                            ifaces.public_ipv6 = public_v6.or(guard.public_ipv6);
                            *guard = ifaces;
                        } else {
                            if let Some(v) = public_v4 {
                                guard.public_ipv4 = Some(v);
                            }
                            if let Some(v) = public_v6 {
                                guard.public_ipv6 = Some(v);
                            }
                        }
                    }

                    let (has_v4, has_v6) = {
                        let guard = cached_ip_list.read().await;
                        tracing::debug!(
                            "got public ip: {:?}, {:?}",
                            guard.public_ipv4,
                            guard.public_ipv6
                        );
                        (guard.public_ipv4.is_some(), guard.public_ipv6.is_some())
                    };

                    let sleep_sec = if has_v4 || has_v6 {
                        CACHED_IP_LIST_TIMEOUT_SEC
                    } else {
                        3
                    };
                    tokio::time::sleep(std::time::Duration::from_secs(sleep_sec)).await;
                }
            });
        }

        self.cached_ip_list.read().await.deref().clone()
    }

    pub async fn collect_interfaces(net_ns: NetNS, filter: bool) -> Vec<NetworkInterface> {
        let _g = net_ns.guard();
        #[cfg(target_os = "windows")]
        let ifaces = Self::collect_interfaces_windows();
        #[cfg(not(target_os = "windows"))]
        let ifaces = pnet::datalink::interfaces();
        let mut ret = vec![];
        for iface in ifaces {
            let f = InterfaceFilter {
                iface: iface.clone(),
            };

            if filter && !f.filter_iface().await {
                continue;
            }

            ret.push(iface);
        }

        ret
    }

    #[cfg(target_os = "windows")]
    fn collect_interfaces_windows() -> Vec<NetworkInterface> {
        match SystemNetworkInterface::show() {
            Ok(ifaces) => ifaces
                .into_iter()
                .map(Self::convert_windows_interface)
                .collect(),
            Err(e) => {
                tracing::warn!(
                    ?e,
                    "failed to enumerate interfaces via network-interface, falling back to pnet"
                );
                match std::panic::catch_unwind(pnet::datalink::interfaces) {
                    Ok(ifaces) => ifaces,
                    Err(_) => {
                        tracing::error!(
                            "failed to enumerate interfaces via both network-interface and pnet"
                        );
                        Vec::new()
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    fn convert_windows_interface(iface: SystemNetworkInterface) -> NetworkInterface {
        let mac = iface.mac_addr.as_deref().and_then(|mac| {
            mac.parse::<MacAddr>()
                .map_err(|e| {
                    tracing::debug!(iface = %iface.name, mac, ?e, "failed to parse interface mac")
                })
                .ok()
        });

        let ips = iface
            .addr
            .into_iter()
            .filter_map(Self::convert_windows_interface_addr)
            .collect();

        NetworkInterface {
            name: iface.name,
            description: String::new(),
            index: iface.index,
            mac,
            ips,
            // pnet does not populate Windows flags either, so keep the existing semantics.
            flags: 0,
        }
    }

    #[cfg(target_os = "windows")]
    fn convert_windows_interface_addr(addr: SystemAddr) -> Option<IpNetwork> {
        match addr {
            SystemAddr::V4(addr) => {
                let netmask = addr
                    .netmask
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::new(255, 255, 255, 255)));
                IpNetwork::with_netmask(IpAddr::V4(addr.ip), netmask)
                    .map_err(|e| {
                        tracing::debug!(ip = %addr.ip, ?addr.netmask, ?e, "failed to convert ipv4")
                    })
                    .ok()
            }
            SystemAddr::V6(addr) => {
                let netmask = addr
                    .netmask
                    .map(IpAddr::V6)
                    .unwrap_or(IpAddr::V6(std::net::Ipv6Addr::from(u128::MAX)));
                IpNetwork::with_netmask(IpAddr::V6(addr.ip), netmask)
                    .map_err(|e| {
                        tracing::debug!(ip = %addr.ip, ?addr.netmask, ?e, "failed to convert ipv6")
                    })
                    .ok()
            }
        }
    }

    #[tracing::instrument(skip(net_ns, policy))]
    async fn do_collect_local_ip_addrs(
        net_ns: NetNS,
        policy: Arc<UnderlayPolicy>,
    ) -> GetIpListResponse {
        let mut ret = GetIpListResponse::default();

        let ipv4_interfaces = Self::collect_interfaces(net_ns.clone(), true).await;
        let all_interfaces = Self::collect_interfaces(net_ns.clone(), false).await;
        let (mut ipv4, _) = allowed_interface_ips(&ipv4_interfaces, &policy);
        let (_, mut ipv6) = allowed_interface_ips(&all_interfaces, &policy);

        let _g = net_ns.guard();
        let default_v4 = match local_ipv4().await {
            Ok(v4_addr) => {
                tracing::trace!("got local ipv4: {}", v4_addr);
                fallback_source_allowed(v4_addr.into(), &all_interfaces, &policy).then_some(v4_addr)
            }
            Err(_) => None,
        };
        prioritize_default_source(&mut ipv4, default_v4);

        let default_v6 = match local_ipv6().await {
            Ok(v6_addr) => {
                tracing::trace!("got local ipv6: {}", v6_addr);
                fallback_source_allowed(v6_addr.into(), &all_interfaces, &policy).then_some(v6_addr)
            }
            Err(_) => None,
        };
        prioritize_default_source(&mut ipv6, default_v6);

        ret.interface_ipv4s = ipv4.into_iter().map(Into::into).collect();
        ret.interface_ipv6s = ipv6.into_iter().map(Into::into).collect();

        ret
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::underlay_policy::UnderlayPolicy;
    use pnet::ipnetwork::IpNetwork;

    #[test]
    fn mapped_port_binding_requires_the_same_local_address() {
        let local = "192.0.2.1:40000".parse().unwrap();
        let mappings = [
            local,
            "192.0.2.1:50000".parse().unwrap(),
            "198.51.100.1:50000".parse().unwrap(),
            "192.0.2.1:0".parse().unwrap(),
        ];
        assert_eq!(
            local_mapped_addrs(local, &mappings).collect::<Vec<_>>(),
            vec![mappings[1]]
        );
    }

    #[test]
    fn point_to_point_candidates_do_not_depend_on_interface_names() {
        let mut interface = iface("arbitrary-wan-name", &["192.0.2.2/32"]);
        interface.flags = 0x1 | 0x10 | 0x10000; // IFF_UP, IFF_POINTOPOINT, IFF_LOWER_UP.
        assert!(linux_underlay_interface(&interface, false));
        interface.name = "renamed-uplink".to_owned();
        assert!(linux_underlay_interface(&interface, false));
        assert!(!linux_underlay_interface(&interface, true));
    }

    #[test]
    fn unavailable_links_are_not_underlay_candidates() {
        let mut interface = iface("arbitrary-uplink", &["192.0.2.2/32"]);
        assert!(!linux_underlay_interface(&interface, false));
        interface.flags = 0x1 | 0x10000;
        assert!(linux_underlay_interface(&interface, false));
        interface.flags |= 0x8; // IFF_LOOPBACK.
        assert!(!linux_underlay_interface(&interface, false));
        interface.flags = 0x1 | 0x10000;
        interface.ips.clear();
        assert!(!linux_underlay_interface(&interface, false));
    }

    #[test]
    fn explicit_underlay_rules_still_exclude_ppp_and_tailscale() {
        let interfaces = [
            iface("pppoe-wan", &["192.0.2.2/32"]),
            iface("tailscale0", &["100.64.0.2/32"]),
        ];
        let policy =
            UnderlayPolicy::new(&["tailscale0".to_owned()], &["100.64.0.0/10".to_owned()]).unwrap();
        assert_eq!(
            allowed_interface_ips(&interfaces, &policy).0,
            vec!["192.0.2.2".parse::<Ipv4Addr>().unwrap()]
        );
        let policy =
            UnderlayPolicy::new(&["pppoe-wan".to_owned(), "tailscale0".to_owned()], &[]).unwrap();
        assert!(allowed_interface_ips(&interfaces, &policy).0.is_empty());
    }

    #[test]
    fn default_route_source_is_ordered_first_ahead_of_secondary_nics() {
        let mut mac_nics = vec![
            Ipv4Addr::new(172, 25, 3, 114), // Wi-Fi
            Ipv4Addr::new(172, 25, 3, 118), // Gigabit Ethernet (default route)
        ];
        prioritize_default_source(&mut mac_nics, Some(Ipv4Addr::new(172, 25, 3, 118)));
        assert_eq!(
            mac_nics,
            vec![
                Ipv4Addr::new(172, 25, 3, 118),
                Ipv4Addr::new(172, 25, 3, 114),
            ]
        );

        let mut router_nics = vec![
            Ipv4Addr::new(58, 147, 224, 220), // secondary PPPoE
            Ipv4Addr::new(192, 168, 64, 23),  // primary wan0 (default route)
            Ipv4Addr::new(172, 16, 0, 2),
        ];
        prioritize_default_source(&mut router_nics, Some(Ipv4Addr::new(192, 168, 64, 23)));
        assert_eq!(
            router_nics,
            vec![
                Ipv4Addr::new(192, 168, 64, 23),
                Ipv4Addr::new(58, 147, 224, 220),
                Ipv4Addr::new(172, 16, 0, 2),
            ]
        );
    }

    fn iface(name: &str, ips: &[&str]) -> NetworkInterface {
        NetworkInterface {
            name: name.to_string(),
            description: String::new(),
            index: 1,
            mac: None,
            ips: ips
                .iter()
                .map(|ip| ip.parse::<IpNetwork>().unwrap())
                .collect(),
            flags: 0,
        }
    }
}
