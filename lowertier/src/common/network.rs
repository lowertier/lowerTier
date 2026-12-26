use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::Deref,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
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
    let mut ordered: Vec<&NetworkInterface> = interfaces
        .iter()
        .filter(|interface| {
            let allowed = policy.allows_interface(&interface.name);
            if !allowed {
                tracing::debug!(interface = %interface.name, "underlay policy removed interface");
            }
            allowed
        })
        .collect();
    if !policy.allowed_interfaces().is_empty() {
        ordered.sort_by_key(|interface| {
            (
                policy.interface_rank(&interface.name).unwrap_or(usize::MAX),
                interface.name.as_str(),
            )
        });
    }

    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();

    for interface in ordered {
        for network in &interface.ips {
            let addr = network.ip();
            if !policy.allows_local_ip(addr) {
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

    if !policy.allowed_ipv4_addrs().is_empty() {
        let mut ranked_v4 = Vec::with_capacity(policy.allowed_ipv4_addrs().len());
        for &target in policy.allowed_ipv4_addrs() {
            if ipv4.contains(&target) {
                ranked_v4.push(target);
            } else if policy.allowed_interfaces().is_empty()
                && !interfaces.iter().any(|iface| {
                    iface
                        .ips
                        .iter()
                        .any(|net| net.ip() == IpAddr::V4(target))
                })
            {
                // Keep manually configured bind IPs not belonging to a denied interface
                // (e.g. aliases or pre-configured addresses).
                ranked_v4.push(target);
            }
        }
        ipv4 = ranked_v4;
    }

    if !policy.allowed_ipv6_addrs().is_empty() {
        let mut ranked_v6 = Vec::with_capacity(policy.allowed_ipv6_addrs().len());
        for &target in policy.allowed_ipv6_addrs() {
            if ipv6.contains(&target) {
                ranked_v6.push(target);
            } else if policy.allowed_interfaces().is_empty()
                && !interfaces.iter().any(|iface| {
                    iface
                        .ips
                        .iter()
                        .any(|net| net.ip() == IpAddr::V6(target))
                })
            {
                ranked_v6.push(target);
            }
        }
        ipv6 = ranked_v6;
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
    primary_local_ips: Arc<ArcSwap<(Option<Ipv4Addr>, Option<Ipv6Addr>)>>,
    cached_inventory: Arc<
        RwLock<Option<(std::time::Instant, u64, Vec<crate::proto::api::instance::NetworkInterfaceInfo>)>>,
    >,
    collect_ip_task: Mutex<JoinSet<()>>,
    net_ns: NetNS,
    stun_info_collector: Arc<Box<dyn StunInfoCollectorTrait>>,
    underlay_policy: Arc<ArcSwap<UnderlayPolicy>>,
    policy_epoch: Arc<AtomicU64>,
    cached_epoch: Arc<AtomicU64>,
}

impl IPCollector {
    pub(crate) fn invalidate_cache(&self) {
        self.policy_epoch.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn primary_local_ips(&self) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
        **self.primary_local_ips.load()
    }

    fn update_primary_local_ips(
        slot: &ArcSwap<(Option<Ipv4Addr>, Option<Ipv6Addr>)>,
        list: &GetIpListResponse,
    ) {
        let v4 = list.interface_ipv4s.first().copied().map(Ipv4Addr::from);
        let v6 = list.interface_ipv6s.first().copied().map(Ipv6Addr::from);
        slot.store(Arc::new((v4, v6)));
    }

    pub(crate) async fn collect_current_bind_addrs(&self) -> GetIpListResponse {
        let list =
            Self::do_collect_local_ip_addrs(self.net_ns.clone(), self.underlay_policy.load_full())
                .await;
        Self::update_primary_local_ips(&self.primary_local_ips, &list);
        list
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

    /// Return eligible host interfaces with their IPv4/IPv6 addresses and OS default-route flag
    /// so the CLI and Web UI can present an interactive outgoing interface picker and ranker.
    pub(crate) async fn collect_interface_inventory(
        &self,
    ) -> Vec<crate::proto::api::instance::NetworkInterfaceInfo> {
        let current_epoch = self.policy_epoch.load(Ordering::Acquire);
        {
            let guard = self.cached_inventory.read().await;
            if let Some((fetched_at, epoch, items)) = guard.as_ref()
                && *epoch == current_epoch
                && fetched_at.elapsed() < std::time::Duration::from_secs(5)
            {
                return items.clone();
            }
        }
        let interfaces = Self::collect_interfaces(self.net_ns.clone(), true).await;
        let (default_v4, default_v6) = Self::detect_default_local_ips(self.net_ns.clone()).await;
        let mut items = Vec::new();
        for iface in interfaces {
            let mut v4s = Vec::new();
            let mut v6s = Vec::new();
            let mut is_default = false;
            for network in &iface.ips {
                match network.ip() {
                    IpAddr::V4(addr)
                        if !addr.is_loopback()
                            && !addr.is_multicast()
                            && !addr.is_unspecified() =>
                    {
                        if default_v4 == Some(addr) {
                            is_default = true;
                        }
                        let text = addr.to_string();
                        if !v4s.contains(&text) {
                            v4s.push(text);
                        }
                    }
                    IpAddr::V6(addr)
                        if !addr.is_loopback()
                            && !addr.is_multicast()
                            && !addr.is_unspecified()
                            && !addr.is_unicast_link_local() =>
                    {
                        if default_v6 == Some(addr) {
                            is_default = true;
                        }
                        let text = addr.to_string();
                        if !v6s.contains(&text) {
                            v6s.push(text);
                        }
                    }
                    _ => {}
                }
            }
            if v4s.is_empty() && v6s.is_empty() {
                continue;
            }
            let is_up = iface.is_up();
            items.push(crate::proto::api::instance::NetworkInterfaceInfo {
                name: iface.name,
                ipv4_addrs: v4s,
                ipv6_addrs: v6s,
                is_default,
                is_up,
            });
        }
        items.sort_by(|a, b| {
            b.is_default
                .cmp(&a.is_default)
                .then_with(|| a.name.cmp(&b.name))
        });
        *self.cached_inventory.write().await =
            Some((std::time::Instant::now(), current_epoch, items.clone()));
        items
    }

    pub fn new<T: StunInfoCollectorTrait + 'static>(
        net_ns: NetNS,
        stun_info_collector: T,
        underlay_policy: Arc<ArcSwap<UnderlayPolicy>>,
    ) -> Self {
        Self {
            cached_ip_list: Arc::new(RwLock::new(GetIpListResponse::default())),
            primary_local_ips: Arc::new(ArcSwap::from_pointee((None, None))),
            cached_inventory: Arc::new(RwLock::new(None)),
            collect_ip_task: Mutex::new(JoinSet::new()),
            net_ns,
            stun_info_collector: Arc::new(Box::new(stun_info_collector)),
            underlay_policy,
            policy_epoch: Arc::new(AtomicU64::new(0)),
            cached_epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    pub async fn collect_ip_addrs(&self) -> GetIpListResponse {
        let mut task = self.collect_ip_task.lock().await;
        let current_epoch = self.policy_epoch.load(Ordering::Acquire);
        if task.is_empty() {
            let cached_ip_list = self.cached_ip_list.clone();
            let initial = Self::do_collect_local_ip_addrs(
                self.net_ns.clone(),
                self.underlay_policy.load_full(),
            )
            .await;
            Self::update_primary_local_ips(&self.primary_local_ips, &initial);
            *cached_ip_list.write().await = initial;
            self.cached_epoch.store(current_epoch, Ordering::Release);
            let net_ns = self.net_ns.clone();
            let stun_info_collector = self.stun_info_collector.clone();
            let cached_ip_list = self.cached_ip_list.clone();
            let primary_local_ips = self.primary_local_ips.clone();
            let underlay_policy = self.underlay_policy.clone();
            let policy_epoch = self.policy_epoch.clone();
            let cached_epoch = self.cached_epoch.clone();
            task.spawn(async move {
                let mut last_fetch_iface_time = std::time::Instant::now();
                loop {
                    let target_epoch = policy_epoch.load(Ordering::Acquire);
                    let policy_dirty = cached_epoch.load(Ordering::Acquire) != target_epoch;
                    let mut refreshed_ifaces = if policy_dirty
                        || last_fetch_iface_time.elapsed().as_secs() > CACHED_IP_LIST_TIMEOUT_SEC
                    {
                        last_fetch_iface_time = std::time::Instant::now();
                        cached_epoch.store(target_epoch, Ordering::Release);
                        let list = Self::do_collect_local_ip_addrs(
                            net_ns.clone(),
                            underlay_policy.load_full(),
                        )
                        .await;
                        Self::update_primary_local_ips(&primary_local_ips, &list);
                        Some(list)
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
        } else if self.cached_epoch.load(Ordering::Acquire) != current_epoch {
            // Policy changed live: refresh interface addresses immediately while preserving STUN IPs.
            let mut refreshed = Self::do_collect_local_ip_addrs(
                self.net_ns.clone(),
                self.underlay_policy.load_full(),
            )
            .await;
            Self::update_primary_local_ips(&self.primary_local_ips, &refreshed);
            let mut guard = self.cached_ip_list.write().await;
            refreshed.public_ipv4 = guard.public_ipv4;
            refreshed.public_ipv6 = guard.public_ipv6;
            *guard = refreshed;
            self.cached_epoch.store(current_epoch, Ordering::Release);
        }

        self.cached_ip_list.read().await.deref().clone()
    }

    async fn collect_raw_interfaces(net_ns: NetNS) -> Vec<NetworkInterface> {
        tokio::task::spawn_blocking(move || {
            let _g = net_ns.guard();
            #[cfg(target_os = "windows")]
            {
                Self::collect_interfaces_windows()
            }
            #[cfg(not(target_os = "windows"))]
            {
                pnet::datalink::interfaces()
            }
        })
        .await
        .unwrap_or_default()
    }

    async fn detect_default_local_ips(
        net_ns: NetNS,
    ) -> (Option<std::net::Ipv4Addr>, Option<std::net::Ipv6Addr>) {
        tokio::task::spawn_blocking(move || {
            let _g = net_ns.guard();
            let v4 = std::net::UdpSocket::bind("0.0.0.0:0")
                .and_then(|s| {
                    s.connect("8.8.8.8:80")?;
                    s.local_addr()
                })
                .ok()
                .and_then(|addr| match addr.ip() {
                    IpAddr::V4(ip) => Some(ip),
                    IpAddr::V6(_) => None,
                });
            let v6 = std::net::UdpSocket::bind("[::]:0")
                .and_then(|s| {
                    s.connect("[2001:4860:4860:0000:0000:0000:0000:8888]:80")?;
                    s.local_addr()
                })
                .ok()
                .and_then(|addr| match addr.ip() {
                    IpAddr::V6(ip) => Some(ip),
                    IpAddr::V4(_) => None,
                });
            (v4, v6)
        })
        .await
        .unwrap_or((None, None))
    }

    async fn filter_interfaces(ifaces: &[NetworkInterface]) -> Vec<NetworkInterface> {
        let mut ret = Vec::with_capacity(ifaces.len());
        for iface in ifaces {
            let f = InterfaceFilter {
                iface: iface.clone(),
            };
            if f.filter_iface().await {
                ret.push(iface.clone());
            }
        }
        ret
    }

    pub async fn collect_interfaces(net_ns: NetNS, filter: bool) -> Vec<NetworkInterface> {
        let ifaces = Self::collect_raw_interfaces(net_ns).await;
        if !filter {
            return ifaces;
        }
        Self::filter_interfaces(&ifaces).await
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

        // Enumerate OS interfaces once; apply the IPv4 interface filter only
        // when neither `underlay.interfaces` nor IPv4 `underlay.addresses` is set
        // (otherwise preserve exact user rank).
        let all_interfaces = Self::collect_raw_interfaces(net_ns.clone()).await;
        let auto_v4 =
            policy.allowed_interfaces().is_empty() && policy.allowed_ipv4_addrs().is_empty();
        let auto_v6 =
            policy.allowed_interfaces().is_empty() && policy.allowed_ipv6_addrs().is_empty();
        let filtered_v4_interfaces = if auto_v4 {
            Some(Self::filter_interfaces(&all_interfaces).await)
        } else {
            None
        };
        let v4_source_ifaces = filtered_v4_interfaces
            .as_deref()
            .unwrap_or(&all_interfaces);
        let (mut ipv4, _) = allowed_interface_ips(v4_source_ifaces, &policy);
        let (_, mut ipv6) = allowed_interface_ips(&all_interfaces, &policy);

        if auto_v4 || auto_v6 {
            let (raw_v4, raw_v6) = Self::detect_default_local_ips(net_ns).await;
            if auto_v4 {
                let default_v4 = raw_v4.filter(|v4_addr| {
                    tracing::trace!("got local ipv4: {}", v4_addr);
                    fallback_source_allowed((*v4_addr).into(), &all_interfaces, &policy)
                });
                prioritize_default_source(&mut ipv4, default_v4);
            }
            if auto_v6 {
                let default_v6 = raw_v6.filter(|v6_addr| {
                    tracing::trace!("got local ipv6: {}", v6_addr);
                    fallback_source_allowed((*v6_addr).into(), &all_interfaces, &policy)
                });
                prioritize_default_source(&mut ipv6, default_v6);
            }
        }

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
            Ipv4Addr::new(10, 44, 0, 14), // Wi-Fi
            Ipv4Addr::new(10, 44, 0, 18), // Gigabit Ethernet (default route)
        ];
        prioritize_default_source(&mut mac_nics, Some(Ipv4Addr::new(10, 44, 0, 18)));
        assert_eq!(
            mac_nics,
            vec![
                Ipv4Addr::new(10, 44, 0, 18),
                Ipv4Addr::new(10, 44, 0, 14),
            ]
        );

        let mut router_nics = vec![
            Ipv4Addr::new(192, 0, 2, 20), // secondary PPPoE
            Ipv4Addr::new(203, 0, 113, 23),  // primary wan0 (default route)
            Ipv4Addr::new(172, 16, 0, 2),
        ];
        prioritize_default_source(&mut router_nics, Some(Ipv4Addr::new(203, 0, 113, 23)));
        assert_eq!(
            router_nics,
            vec![
                Ipv4Addr::new(203, 0, 113, 23),
                Ipv4Addr::new(192, 0, 2, 20),
                Ipv4Addr::new(172, 16, 0, 2),
            ]
        );
    }

    #[test]
    fn ranked_underlay_interfaces_filter_and_preserve_exact_user_order() {
        let interfaces = [
            iface("en0", &["10.44.0.18/16"]),
            iface("en1", &["10.44.0.14/16"]),
            iface("pppoe0", &["192.0.2.20/32"]),
        ];

        // Single interface selection excludes all others.
        let single = UnderlayPolicy::with_allowed(&["en0".into()], &[], &[]).unwrap();
        assert_eq!(
            allowed_interface_ips(&interfaces, &single).0,
            vec![Ipv4Addr::new(10, 44, 0, 18)]
        );

        // Multiple ranked interfaces strictly follow user rank order, excluding unselected ones.
        let ranked =
            UnderlayPolicy::with_allowed(&["en1".into(), "pppoe0".into()], &[], &[]).unwrap();
        assert_eq!(
            allowed_interface_ips(&interfaces, &ranked).0,
            vec![
                Ipv4Addr::new(10, 44, 0, 14),
                Ipv4Addr::new(192, 0, 2, 20),
            ]
        );
    }

    #[test]
    fn underlay_addresses_filters_and_ranks_ipv4_and_ipv6_independently() {
        let interfaces = [
            iface("en0", &["10.44.0.18/16", "2001:db8:1::10/64"]),
            iface("en1", &["10.44.0.14/16", "2001:db8:2::20/64"]),
            iface("tailscale0", &["100.64.0.2/32"]),
        ];

        // Selecting IPv4 locks IPv4 in user rank order while keeping IPv6 automatic.
        let v4_only = UnderlayPolicy::with_rules(
            &[],
            &["10.44.0.14".into(), "10.44.0.18".into()],
            &["tailscale0".into()],
            &[],
        )
        .unwrap();
        let (v4, v6) = allowed_interface_ips(&interfaces, &v4_only);
        assert_eq!(
            v4,
            vec![Ipv4Addr::new(10, 44, 0, 14), Ipv4Addr::new(10, 44, 0, 18)]
        );
        assert_eq!(v6.len(), 2);

        // Selecting IPv6 locks IPv6 while keeping IPv4 automatic; manual custom IPs pass if not denied.
        let v6_and_manual = UnderlayPolicy::with_rules(
            &[],
            &["2001:db8:2::20".into(), "2001:db8:9::99".into()],
            &["tailscale0".into()],
            &[],
        )
        .unwrap();
        let (v4, v6) = allowed_interface_ips(&interfaces, &v6_and_manual);
        assert_eq!(v4.len(), 2);
        assert_eq!(
            v6,
            vec![
                "2001:db8:2::20".parse::<Ipv6Addr>().unwrap(),
                "2001:db8:9::99".parse::<Ipv6Addr>().unwrap(),
            ]
        );

        // An address assigned to a denied interface must never be emitted even if listed.
        let denied_iface_ip = UnderlayPolicy::with_rules(
            &[],
            &["100.64.0.2".into()],
            &["tailscale0".into()],
            &[],
        )
        .unwrap();
        assert!(allowed_interface_ips(&interfaces, &denied_iface_ip).0.is_empty());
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
