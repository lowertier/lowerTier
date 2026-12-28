use std::{
    hash::Hasher,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use anyhow::Context;
use ariadne::{CharSet, Config as AriadneConfig, IndexType, Label, Report, ReportKind, Source};
use base64::{Engine as _, prelude::BASE64_STANDARD};
use clap::ValueEnum;
use clap::builder::PossibleValue;
use prost::Message;
#[cfg(test)]
use prost_reflect::{DynamicMessage, ReflectMessage, SerializeOptions};
use serde::{Deserialize, Serialize};
use strum::{Display, EnumString, VariantArray};
use tokio::io::AsyncReadExt as _;

use crate::{
    common::{stun::StunInfoCollector, underlay_policy::UnderlayPolicy},
    instance::dns_server::DEFAULT_DNS_ZONE,
    peers::credential_manager::CredentialManager,
    proto::{
        acl::Acl,
        common::{PortForwardConfigPb, SecureModeConfig, SocketType},
        peer_rpc::CredentialBundle,
    },
    tunnel::{IpScheme, generate_digest_from_str},
};

use super::control_config::{CamouflageConfig, RelayConfig};
use super::env_parser;

pub type Flags = crate::proto::common::FlagsInConfig;
pub use crate::proto::common::flags_in_config::{P2pMode, TunMode};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectParallelMode {
    Auto,
    On,
    Off,
}

impl Flags {
    pub fn direct_parallel_mode(&self) -> DirectParallelMode {
        match self.direct_parallel.as_str() {
            "on" => DirectParallelMode::On,
            "off" => DirectParallelMode::Off,
            _ => DirectParallelMode::Auto,
        }
    }
}

pub fn gen_default_flags() -> Flags {
    Flags {
        default_protocol: "quic".to_string(),
        h2_tcp_proxy: "off".to_string(),
        quic_tcp_proxy: "auto".to_string(),
        direct_parallel: "auto".to_string(),
        enabled_protocols: Vec::new(),
        dev_name: "".to_string(),
        enable_ipv6: true,
        mtu: 1380,
        enable_exit_node: false,
        proxy_forward_by_system: false,
        tun_mode: TunMode::Kernel as i32,
        p2p_mode: P2pMode::On as i32,
        relay_all_peer_rpc: false,
        disable_tcp_hole_punching: false,
        disable_udp_hole_punching: false,
        threads: 2,
        bind_device: true,
        accept_dns: false,
        private_mode: false,
        encryption_algorithm: EncryptionAlgorithm::default().to_string(),
        disable_sym_hole_punching: false,
        tld_dns_zone: DEFAULT_DNS_ZONE.to_string(),

        enable_udp_broadcast_relay: false,
        socket_mark: None,
        underlay_interfaces: Vec::new(),
        underlay_addresses: Vec::new(),
        underlay_deny_interfaces: Vec::new(),
        underlay_deny_cidrs: Vec::new(),
        quic_initial_receive_window: 2 * 1024 * 1024,
        quic_receive_window: 4 * 1024 * 1024,
        l2_fdb_capacity: 16_384,
        l2_fdb_age_seconds: 300,
        l2_flood_bytes_per_second: 64 * 1024 * 1024,
        enable_bridge: false,
        interface_mode: "auto".to_owned(),
        l2_max_macs_per_peer: 256,
        l2_mac_move_hold_seconds: 5,
        l2_allowed_vlans: Vec::new(),
        l2_allowed_ether_types: Vec::new(),
        relay: None,
        path_policy: None,
        camouflage: None,
        limits: None,
    }
}

/// Check at resource creation, outside the established packet fast path.
pub fn transport_protocol_enabled(flags: &Flags, protocol: &str) -> bool {
    flags.enabled_protocols.is_empty()
        || flags
            .enabled_protocols
            .iter()
            .any(|enabled| enabled == protocol)
}

pub(crate) const TRANSPORT_PROTOCOLS: [&str; 3] = ["quic", "h2", "wss"];

pub(crate) fn hole_punch_protocol_enabled(flags: &Flags, protocol: &str) -> bool {
    transport_protocol_enabled(flags, protocol)
        && match protocol {
            "quic" => !flags.disable_udp_hole_punching,
            "h2" | "wss" => !flags.disable_tcp_hole_punching,
            _ => false,
        }
}

pub fn ensure_transport_protocol_enabled(flags: &Flags, protocol: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        matches!(protocol, "quic" | "h2" | "wss"),
        "unsupported transport {protocol:?}; expected quic, h2, or wss"
    );
    anyhow::ensure!(
        transport_protocol_enabled(flags, protocol),
        "transport {protocol:?} is disabled by transport.protocols"
    );
    Ok(())
}

pub fn validate_flags(flags: &Flags) -> anyhow::Result<()> {
    validate_flags_with_network_secret(flags, false)
}

pub fn validate_flags_with_network_secret(
    flags: &Flags,
    has_network_secret: bool,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        matches!(flags.interface_mode.as_str(), "auto" | "tun" | "tap"),
        "network.interface_mode must be auto, tun or tap"
    );
    anyhow::ensure!(
        flags.interface_mode != "tun" || !flags.enable_bridge,
        "network.interface_mode=tun conflicts with l2.bridge=true"
    );
    #[cfg(target_os = "linux")]
    InterfaceAdapter::validate_override(flags, InterfaceAdapter::linux_override()?)?;
    anyhow::ensure!(flags.threads >= 1, "node.threads must be at least 1");
    TunMode::try_from(flags.tun_mode).map_err(|_| anyhow::anyhow!("tun.mode is invalid"))?;
    P2pMode::try_from(flags.p2p_mode).map_err(|_| anyhow::anyhow!("nat.p2p is invalid"))?;
    anyhow::ensure!(
        matches!(flags.h2_tcp_proxy.as_str(), "off" | "on" | "auto"),
        "transport.h2.tcp_proxy must be off, on, or auto"
    );
    anyhow::ensure!(
        matches!(flags.quic_tcp_proxy.as_str(), "off" | "on" | "auto"),
        "transport.quic.tcp_proxy must be off, on, or auto"
    );
    anyhow::ensure!(
        matches!(flags.direct_parallel.as_str(), "auto" | "on" | "off"),
        "transport.parallel must be auto, on, or off"
    );
    anyhow::ensure!(
        flags
            .memory_bytes()
            .is_none_or(|bytes| bytes > 0 && usize::try_from(bytes).is_ok()),
        "limits.memory_bytes must be positive and fit the platform address space"
    );
    anyhow::ensure!(
        flags.receive_bps() != Some(0),
        "limits.receive_bps must be positive"
    );
    for (index, protocol) in flags.enabled_protocols.iter().enumerate() {
        anyhow::ensure!(
            matches!(protocol.as_str(), "quic" | "h2" | "wss"),
            "invalid transport.protocols entry {protocol:?}; expected quic, h2, or wss"
        );
        anyhow::ensure!(
            !flags.enabled_protocols[..index].contains(protocol),
            "duplicate transport.protocols entry {protocol:?}"
        );
    }
    ensure_transport_protocol_enabled(flags, &flags.default_protocol)?;
    UnderlayPolicy::with_rules(
        &flags.underlay_interfaces,
        &flags.underlay_addresses,
        &flags.underlay_deny_interfaces,
        &flags.underlay_deny_cidrs,
    )?;
    flags
        .encryption_algorithm
        .parse::<EncryptionAlgorithm>()
        .map_err(|_| {
            anyhow::anyhow!(
                "unsupported network.cipher {:?}",
                flags.encryption_algorithm
            )
        })?;
    flags.relay_config().validate()?;
    flags
        .camouflage_config()
        .validate_with_network_secret(has_network_secret)?;
    if let Some(policy) = &flags.path_policy {
        crate::peers::path_policy::PathPolicy::compile(policy)?;
    }
    if !(1..=1_048_576).contains(&flags.l2_fdb_capacity) {
        anyhow::bail!("l2.fdb_capacity must be between 1 and 1048576");
    }
    if !(1..=86_400).contains(&flags.l2_fdb_age_seconds) {
        anyhow::bail!("l2.fdb_age must be between 1 and 86400 seconds");
    }
    if flags.l2_max_macs_per_peer > flags.l2_fdb_capacity {
        anyhow::bail!("l2.max_macs_per_peer must not exceed l2.fdb_capacity");
    }
    if flags.l2_mac_move_hold_seconds > flags.l2_fdb_age_seconds {
        anyhow::bail!("l2.mac_move_hold must not exceed l2.fdb_age");
    }
    if flags.l2_allowed_vlans.len() > 4095
        || flags.l2_allowed_vlans.iter().any(|value| *value > 4094)
    {
        anyhow::bail!("l2.vlans must contain at most 4095 VLAN IDs from 0 through 4094");
    }
    if flags.l2_allowed_ether_types.len() > 256
        || flags
            .l2_allowed_ether_types
            .iter()
            .any(|value| !(0x0600..=0xffff).contains(value))
    {
        anyhow::bail!("l2.ether_types must contain at most 256 EtherTypes from 1536 through 65535");
    }

    match flags.default_protocol.as_str() {
        "quic" | "h2" | "wss" => {}
        protocol => {
            anyhow::bail!(
                "unsupported transport.prefer {protocol:?}; expected \"quic\", \"h2\", or \"wss\""
            )
        }
    }

    const MAX_QUIC_VARINT: u64 = (1_u64 << 62) - 1;
    if flags.quic_initial_receive_window == 0 || flags.quic_initial_receive_window > MAX_QUIC_VARINT
    {
        anyhow::bail!(
            "transport.quic.initial_receive_window must be between 1 and {MAX_QUIC_VARINT}"
        );
    }
    if flags.quic_receive_window < flags.quic_initial_receive_window
        || flags.quic_receive_window > MAX_QUIC_VARINT
    {
        anyhow::bail!(
            "transport.quic.receive_window must be at least transport.quic.initial_receive_window and no more than {MAX_QUIC_VARINT}"
        );
    }
    Ok(())
}

pub fn parse_proxy_listener_url(value: &str, scheme: &str) -> anyhow::Result<url::Url> {
    let authority = value.trim();
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        anyhow::bail!("proxy listener must use the form host:port");
    }

    let port_text = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once("]:")
            .map(|(_, port)| port)
            .ok_or_else(|| anyhow::anyhow!("proxy listener must include a port"))?
    } else {
        authority
            .rsplit_once(':')
            .map(|(_, port)| port)
            .ok_or_else(|| anyhow::anyhow!("proxy listener must include a port"))?
    };
    port_text
        .parse::<u16>()
        .with_context(|| format!("invalid proxy listener port: {port_text}"))?;

    let url: url::Url = format!("{scheme}://{authority}")
        .parse()
        .with_context(|| format!("invalid {scheme} proxy listener: {authority}"))?;
    if url.host_str().is_none() {
        anyhow::bail!("proxy listener must include a host");
    }
    Ok(url)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceAdapter {
    Tun,
    Tap,
}

impl InterfaceAdapter {
    pub(crate) fn resolve(mode: &str, bridge: bool, supports_tap: bool) -> Self {
        if supports_tap && (mode == "tap" || (mode == "auto" && bridge)) {
            Self::Tap
        } else {
            Self::Tun
        }
    }

    #[cfg(target_os = "linux")]
    fn linux_override() -> anyhow::Result<Option<&'static str>> {
        static MODE: std::sync::OnceLock<Option<std::ffi::OsString>> = std::sync::OnceLock::new();
        MODE.get_or_init(|| std::env::var_os("LOWTIER_INTERFACE_MODE"))
            .as_deref()
            .map(|s| {
                s.to_str()
                    .ok_or_else(|| anyhow::anyhow!("invalid LOWTIER_INTERFACE_MODE"))
            })
            .transpose()
    }

    #[cfg(any(target_os = "linux", test))]
    fn validate_override(flags: &Flags, mode: Option<&str>) -> anyhow::Result<()> {
        anyhow::ensure!(
            matches!(mode, None | Some("tun" | "tap")),
            "LOWTIER_INTERFACE_MODE must be tun or tap"
        );
        anyhow::ensure!(
            mode != Some("tun") || !flags.enable_bridge,
            "LOWTIER_INTERFACE_MODE=tun conflicts with l2.bridge=true"
        );
        Ok(())
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn linux(flags: &Flags, mode: Option<&str>) -> anyhow::Result<Self> {
        Self::validate_override(flags, mode)?;
        Ok(Self::resolve(
            mode.unwrap_or(&flags.interface_mode),
            flags.enable_bridge,
            true,
        ))
    }

    pub(crate) fn for_startup(_flags: &Flags) -> Self {
        #[cfg(target_os = "linux")]
        return Self::linux(
            _flags,
            Self::linux_override().expect("validated environment"),
        )
        .expect("validated interface mode");
        #[cfg(not(target_os = "linux"))]
        Self::resolve(
            &_flags.interface_mode,
            _flags.enable_bridge,
            cfg!(target_os = "freebsd"),
        )
    }

    pub fn uses_native_ethernet(self) -> bool {
        match self {
            Self::Tap => true,
            Self::Tun => false,
        }
    }

    pub fn allows_bridge_input(self, enable_bridge: bool) -> bool {
        self.uses_native_ethernet() && enable_bridge
    }
}

// Generated typed comparisons keep reflection metadata out of normal config dumping.
include!(concat!(env!("OUT_DIR"), "/flags_diff.rs"));

#[cfg(test)]
fn flags_to_dynamic_message(flags: &Flags) -> DynamicMessage {
    let mut message = DynamicMessage::new(flags.descriptor());
    message
        .transcode_from(flags)
        .expect("FlagsInConfig should transcode to DynamicMessage");
    message
}

#[cfg(test)]
fn flags_to_full_json_map(flags: &DynamicMessage) -> serde_json::Map<String, serde_json::Value> {
    let options = SerializeOptions::new()
        .use_proto_field_name(true)
        .skip_default_fields(false);

    match flags
        .serialize_with_options(serde_json::value::Serializer, &options)
        .expect("FlagsInConfig should serialize to JSON")
    {
        serde_json::Value::Object(map) => map,
        _ => unreachable!("FlagsInConfig should serialize to a JSON object"),
    }
}

#[cfg(test)]
fn reflected_flags_diff_from_default(flags: &Flags) -> serde_json::Map<String, serde_json::Value> {
    let default_flags = gen_default_flags();
    let default_message = flags_to_dynamic_message(&default_flags);
    let current_message = flags_to_dynamic_message(flags);
    let default_map = flags_to_full_json_map(&default_message);
    let current_map = flags_to_full_json_map(&current_message);

    current_message
        .descriptor()
        .fields()
        .filter(|field| {
            !matches!(
                field.name(),
                "relay" | "camouflage" | "limits" | "path_policy"
            )
        })
        .filter_map(|field| {
            let key = field.name();
            let value_changed = default_map.get(key) != current_map.get(key);
            let presence_changed =
                default_message.has_field(&field) != current_message.has_field(&field);
            if value_changed || presence_changed {
                current_map
                    .get(key)
                    .map(|value| (key.to_string(), value.clone()))
            } else {
                None
            }
        })
        .collect()
}

fn mapped_listener_allows_implicit_port(url: &url::Url) -> bool {
    IpScheme::try_from(url).is_ok()
}

pub fn validate_mapped_listener_url(url: &url::Url) -> Result<(), anyhow::Error> {
    if url.port().is_none() && !mapped_listener_allows_implicit_port(url) {
        anyhow::bail!("mapped listener port is missing: {}", url);
    }

    Ok(())
}

pub fn parse_mapped_listener_urls(
    mapped_listeners: &[String],
) -> Result<Vec<url::Url>, anyhow::Error> {
    mapped_listeners
        .iter()
        .map(|s| {
            let url: url::Url = s
                .parse()
                .with_context(|| format!("mapped listener is not a valid url: {}", s))?;
            validate_mapped_listener_url(&url)?;
            Ok(url)
        })
        .collect()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Display, EnumString, VariantArray)]
#[strum(ascii_case_insensitive)]
pub enum EncryptionAlgorithm {
    #[strum(serialize = "aes-gcm")]
    AesGcm,
    #[strum(serialize = "aes-256-gcm")]
    Aes256Gcm,
    #[strum(serialize = "chacha20-poly1305")]
    #[default]
    ChaCha20Poly1305,
}

impl ValueEnum for EncryptionAlgorithm {
    fn value_variants<'a>() -> &'a [Self] {
        Self::VARIANTS
    }

    fn from_str(input: &str, _ignore_case: bool) -> Result<Self, String> {
        input
            .parse()
            .map_err(|_| format!("'{}' is not a valid encryption algorithm", input))
    }

    fn to_possible_value(&self) -> Option<PossibleValue> {
        Some(PossibleValue::new(self.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct TrackerDiscoveryConfig {
    #[serde(default)]
    pub trackers: Vec<url::Url>,
    #[serde(default)]
    pub private_trackers: Vec<url::Url>,
    pub bind: Option<std::net::SocketAddr>,
    pub advertise: Option<std::net::SocketAddr>,
}

#[auto_impl::auto_impl(Box, &)]
pub trait ConfigLoader: Send + Sync {
    fn get_gui_config(&self) -> GuiConfig {
        GuiConfig::default()
    }
    fn get_control_token_file(&self) -> Option<PathBuf> {
        None
    }
    fn get_tracker_discovery(&self) -> Option<TrackerDiscoveryConfig> {
        None
    }
    fn get_id(&self) -> uuid::Uuid;
    fn set_id(&self, id: uuid::Uuid);

    fn get_hostname(&self) -> String;
    fn set_hostname(&self, name: Option<String>);

    fn get_offline_retention(&self) -> i64 {
        DEFAULT_OFFLINE_RETENTION
    }
    fn get_peer_notes(&self) -> Vec<PeerNote> {
        Vec::new()
    }

    fn get_inst_name(&self) -> String;
    fn set_inst_name(&self, name: String);

    fn get_netns(&self) -> Option<String>;
    fn set_netns(&self, ns: Option<String>);

    fn get_ipv4(&self) -> Option<cidr::Ipv4Inet>;
    fn set_ipv4(&self, addr: Option<cidr::Ipv4Inet>);

    fn get_ipv6(&self) -> Option<cidr::Ipv6Inet>;
    fn set_ipv6(&self, addr: Option<cidr::Ipv6Inet>);
    fn is_ipv6_disabled(&self) -> bool {
        false
    }

    fn get_accept_delegated(&self) -> bool;
    fn set_accept_delegated(&self, enabled: bool);

    fn get_delegate_pools(&self) -> Vec<DelegatePoolConfig>;
    fn set_delegate_pools(&self, pools: Vec<DelegatePoolConfig>);

    fn get_dhcp(&self) -> bool;
    fn set_dhcp(&self, dhcp: bool);

    fn add_proxy_cidr(
        &self,
        cidr: cidr::IpCidr,
        mapped_cidr: Option<cidr::IpCidr>,
    ) -> Result<(), anyhow::Error>;
    fn remove_proxy_cidr(&self, cidr: cidr::IpCidr);
    fn clear_proxy_cidrs(&self);
    fn set_proxy_cidrs(&self, proxy_cidrs: Vec<ProxyNetworkConfig>);
    fn get_proxy_cidrs(&self) -> Vec<ProxyNetworkConfig>;
    fn config_watch(&self) -> tokio::sync::watch::Receiver<u64>;

    fn get_network_identity(&self) -> NetworkIdentity;
    fn set_network_identity(&self, identity: NetworkIdentity);

    fn get_listener_uris(&self) -> Vec<url::Url>;

    fn get_peers(&self) -> Vec<PeerConfig>;
    fn set_peers(&self, peers: Vec<PeerConfig>);

    fn get_listeners(&self) -> Option<Vec<url::Url>>;
    fn set_listeners(&self, listeners: Vec<url::Url>);

    fn get_mapped_listeners(&self) -> Vec<url::Url>;
    fn set_mapped_listeners(&self, listeners: Option<Vec<url::Url>>);

    fn get_flags(&self) -> Flags;
    fn set_flags(&self, flags: Flags);

    fn get_routes(&self) -> Option<Vec<cidr::IpCidr>>;
    fn set_routes(&self, routes: Option<Vec<cidr::IpCidr>>);

    fn get_socks5_portal(&self) -> Option<url::Url>;
    fn set_socks5_portal(&self, addr: Option<url::Url>);

    fn get_outbound_http_proxy(&self) -> Option<url::Url>;
    fn set_outbound_http_proxy(&self, addr: Option<url::Url>);

    fn get_port_forwards(&self) -> Vec<PortForwardConfig>;
    fn set_port_forwards(&self, forwards: Vec<PortForwardConfig>);

    fn get_acl(&self) -> Option<Acl>;
    fn set_acl(&self, acl: Option<Acl>);

    fn get_tcp_whitelist(&self) -> Vec<String>;
    fn set_tcp_whitelist(&self, whitelist: Vec<String>);

    fn get_udp_whitelist(&self) -> Vec<String>;
    fn set_udp_whitelist(&self, whitelist: Vec<String>);

    fn get_stun_servers(&self) -> Option<Vec<String>>;
    fn get_tcp_stun_servers(&self) -> Option<Vec<String>>;
    fn set_stun_servers(&self, servers: Option<Vec<String>>);

    fn get_stun_servers_v6(&self) -> Option<Vec<String>>;
    fn set_stun_servers_v6(&self, servers: Option<Vec<String>>);

    fn get_secure_mode(&self) -> Option<SecureModeConfig>;
    fn set_secure_mode(&self, secure_mode: Option<SecureModeConfig>);

    fn get_credential_file(&self) -> Option<std::path::PathBuf> {
        None
    }
    fn set_credential_file(&self, _path: Option<std::path::PathBuf>) {}

    fn dump(&self) -> String;
}

pub trait LoggingConfigLoader {
    fn get_file_logger_config(&self) -> FileLoggerConfig;

    fn get_console_logger_config(&self) -> ConsoleLoggerConfig;
}

pub type NetworkSecretDigest = [u8; 32];
const CREDENTIAL_MODE_MARKER: NetworkSecretDigest = [0_u8; 32];

#[derive(Clone, Deserialize, Serialize)]
pub struct NetworkIdentity {
    pub network_name: String,
    pub network_secret: Option<String>,
    #[serde(skip)]
    pub network_secret_digest: Option<NetworkSecretDigest>,
}

impl std::fmt::Debug for NetworkIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NetworkIdentity")
            .field("network_name", &self.network_name)
            .field(
                "network_secret",
                &self.network_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "network_secret_digest",
                &self.network_secret_digest.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Eq, PartialEq, Hash)]
struct NetworkIdentityWithOnlyDigest {
    network_name: String,
    network_secret_digest: Option<NetworkSecretDigest>,
}

impl From<NetworkIdentity> for NetworkIdentityWithOnlyDigest {
    fn from(identity: NetworkIdentity) -> Self {
        if identity.network_secret_digest.is_some() {
            Self {
                network_name: identity.network_name,
                network_secret_digest: identity.network_secret_digest,
            }
        } else if identity.network_secret.is_some() {
            let mut network_secret_digest = [0u8; 32];
            generate_digest_from_str(
                &identity.network_name,
                identity.network_secret.as_ref().unwrap(),
                &mut network_secret_digest,
            );
            Self {
                network_name: identity.network_name,
                network_secret_digest: Some(network_secret_digest),
            }
        } else {
            Self {
                network_name: identity.network_name,
                network_secret_digest: None,
            }
        }
    }
}

impl PartialEq for NetworkIdentity {
    fn eq(&self, other: &Self) -> bool {
        let self_with_digest = NetworkIdentityWithOnlyDigest::from(self.clone());
        let other_with_digest = NetworkIdentityWithOnlyDigest::from(other.clone());
        self_with_digest == other_with_digest
    }
}

impl Eq for NetworkIdentity {}

impl std::hash::Hash for NetworkIdentity {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let self_with_digest = NetworkIdentityWithOnlyDigest::from(self.clone());
        self_with_digest.hash(state);
    }
}

impl NetworkIdentity {
    pub fn new(network_name: String, network_secret: String) -> Self {
        if network_secret.is_empty() {
            return Self {
                network_name,
                network_secret: None,
                network_secret_digest: None,
            };
        }
        let mut network_secret_digest = [0u8; 32];
        generate_digest_from_str(&network_name, &network_secret, &mut network_secret_digest);

        NetworkIdentity {
            network_name,
            network_secret: Some(network_secret),
            network_secret_digest: Some(network_secret_digest),
        }
    }

    /// Create a NetworkIdentity for a credential node (no network_secret).
    /// The node identifies by network_name only and authenticates via credential keypair.
    pub fn new_credential(network_name: String) -> Self {
        NetworkIdentity {
            network_name,
            network_secret: None,
            network_secret_digest: Some(CREDENTIAL_MODE_MARKER),
        }
    }

    /// Create credential identity with its pinned certificate root fingerprint.
    pub fn new_credential_with_root_fingerprint(
        network_name: String,
        root_fingerprint: &[u8],
    ) -> anyhow::Result<Self> {
        let network_secret_digest: NetworkSecretDigest = root_fingerprint
            .try_into()
            .map_err(|_| anyhow::anyhow!("credential root fingerprint must be 32 bytes"))?;
        if network_secret_digest.iter().all(|byte| *byte == 0) {
            return Err(anyhow::anyhow!(
                "credential root fingerprint must not be all zero"
            ));
        }
        Ok(NetworkIdentity {
            network_name,
            network_secret: None,
            network_secret_digest: Some(network_secret_digest),
        })
    }

    pub fn credential_root_fingerprint(&self) -> Option<&[u8; 32]> {
        if self.network_secret.is_none() {
            self.network_secret_digest
                .as_ref()
                .filter(|fingerprint| **fingerprint != CREDENTIAL_MODE_MARKER)
        } else {
            None
        }
    }

    /// True when this identity explicitly marks credential mode (no shared
    /// secret, all-zero marker digest). A secret-less identity carrying a
    /// real digest is not credential mode: it is either a credential
    /// identity with a pinned root, or the digest-only view of a
    /// shared-secret network as advertised to foreign peers.
    pub(crate) fn is_credential_marker(&self) -> bool {
        self.network_secret.is_none() && self.network_secret_digest == Some(CREDENTIAL_MODE_MARKER)
    }
}

impl Default for NetworkIdentity {
    fn default() -> Self {
        Self {
            network_name: "default".to_owned(),
            network_secret: None,
            network_secret_digest: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct PeerConfig {
    pub uri: url::Url,
    pub peer_public_key: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProxyNetworkConfig {
    pub cidr: cidr::IpCidr, // the IPv4 or IPv6 CIDR of the exported subnet
    pub mapped_cidr: Option<cidr::IpCidr>, // allow remap the subnet CIDR to another same-family CIDR
    pub allow: Option<Vec<String>>,
}

/// One IPv4 or IPv6 address/prefix delegation pool from `[[delegate]]`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DelegatePoolConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// IPv4/IPv6 CIDR (e.g. "192.168.50.0/24", "2001:db8:abcd::/64") or "auto" for Linux ISP IPv6.
    pub cidr: String,
    /// Prefix length delegated per peer. Defaults to 32 (IPv4) or 128 (IPv6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_len: Option<u8>,
    /// CIDRs or host IPs excluded from automatic allocation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Allow automatic leasing to unpinned peers that accept delegations.
    #[serde(default)]
    pub auto: bool,
    /// Route default internet traffic through this provider for peers holding a lease from this pool.
    #[serde(default)]
    pub default_route: bool,
    /// Enable Linux NDP proxy for delegated IPv6 /128 addresses. Defaults to true for global IPv6 pools.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_ndp: Option<bool>,
    /// Enable Linux ARP proxy for delegated IPv4 /32 addresses.
    #[serde(default)]
    pub proxy_arp: bool,
    /// Static per-peer pins in "<peer_ref>=<ip_or_cidr>" format.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assignments: Vec<String>,
}

impl DelegatePoolConfig {
    pub fn effective_name(&self) -> String {
        self.name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| self.cidr.trim())
            .to_owned()
    }

    pub fn is_auto_ipv6(&self) -> bool {
        self.cidr.trim().eq_ignore_ascii_case("auto")
    }

    pub fn parsed_cidr(&self) -> Option<cidr::IpCidr> {
        if self.is_auto_ipv6() {
            None
        } else {
            self.cidr.trim().parse().ok()
        }
    }

    pub fn default_unit_prefix_len_for(cidr: cidr::IpCidr) -> u8 {
        match cidr {
            cidr::IpCidr::V4(_) => 32,
            cidr::IpCidr::V6(_) => 128,
        }
    }

    pub fn unit_prefix_len_for(&self, resolved_cidr: cidr::IpCidr) -> u8 {
        self.prefix_len
            .unwrap_or_else(|| Self::default_unit_prefix_len_for(resolved_cidr))
    }

    pub fn parse_ip_or_cidr(
        text: &str,
        default_prefix_len: Option<u8>,
    ) -> anyhow::Result<cidr::IpCidr> {
        let trimmed = text.trim();
        if let Ok(cidr) = trimmed.parse::<cidr::IpCidr>() {
            return Ok(cidr);
        }
        let ip: std::net::IpAddr = trimmed
            .parse()
            .with_context(|| format!("invalid IP address or CIDR \"{trimmed}\""))?;
        let len = default_prefix_len.unwrap_or(match ip {
            std::net::IpAddr::V4(_) => 32,
            std::net::IpAddr::V6(_) => 128,
        });
        cidr::IpCidr::new(ip, len).with_context(|| format!("invalid prefix length /{len} for {ip}"))
    }

    pub fn parse_assignment(
        entry: &str,
        default_prefix_len: u8,
    ) -> anyhow::Result<(String, cidr::IpCidr)> {
        let (peer_ref, value) = entry.rsplit_once('=').with_context(|| {
            format!("delegation assignment \"{entry}\" must use <peer>=<ip_or_cidr>")
        })?;
        let peer_ref = peer_ref.trim();
        anyhow::ensure!(
            !peer_ref.is_empty(),
            "delegation assignment \"{entry}\" is missing a peer reference"
        );
        let cidr = Self::parse_ip_or_cidr(value, Some(default_prefix_len))?;
        Ok((peer_ref.to_owned(), cidr))
    }
}

pub fn format_cidr(cidr: cidr::IpCidr) -> String {
    match cidr {
        cidr::IpCidr::V4(v4) => format!("{}/{}", v4.first_address(), v4.network_length()),
        cidr::IpCidr::V6(v6) => format!("{}/{}", v6.first_address(), v6.network_length()),
    }
}

pub fn cidr_contains_cidr(outer: cidr::IpCidr, inner: cidr::IpCidr) -> bool {
    match (outer, inner) {
        (cidr::IpCidr::V4(o), cidr::IpCidr::V4(i)) => {
            o.contains(&i.first_address()) && o.contains(&i.last_address())
        }
        (cidr::IpCidr::V6(o), cidr::IpCidr::V6(i)) => {
            o.contains(&i.first_address()) && o.contains(&i.last_address())
        }
        _ => false,
    }
}

pub fn validate_proxy_networks(networks: &[ProxyNetworkConfig]) -> anyhow::Result<()> {
    for (index, net) in networks.iter().enumerate() {
        if let Some(mapped) = net.mapped_cidr {
            anyhow::ensure!(
                net.cidr.is_ipv4() == mapped.is_ipv4(),
                "export[{index}]: cidr ({}) and mapped_cidr ({}) must have the same IP family",
                net.cidr,
                mapped
            );
            anyhow::ensure!(
                net.cidr.network_length() == mapped.network_length(),
                "export[{index}]: cidr ({}) and mapped_cidr ({}) must have the same prefix length",
                net.cidr,
                mapped
            );
        }
    }
    Ok(())
}

pub fn validate_delegate_pools(pools: &[DelegatePoolConfig]) -> anyhow::Result<()> {
    anyhow::ensure!(pools.len() <= 64, "delegate permits at most 64 pools");
    let mut names = std::collections::HashSet::new();
    for (index, pool) in pools.iter().enumerate() {
        let name = pool.effective_name();
        anyhow::ensure!(!name.is_empty(), "delegate[{index}]: cidr is required");
        anyhow::ensure!(
            name.len() <= 64,
            "delegate[{index}]: pool name must be at most 64 characters"
        );
        anyhow::ensure!(
            names.insert(name.clone()),
            "delegate[{index}]: duplicate pool name \"{name}\""
        );
        if pool.is_auto_ipv6() {
            let unit_len = pool.prefix_len.unwrap_or(128);
            anyhow::ensure!(
                (1..=128).contains(&unit_len),
                "delegate[{index}]: prefix_len must be between 1 and 128 for auto IPv6"
            );
            for exclude in &pool.exclude {
                let parsed = DelegatePoolConfig::parse_ip_or_cidr(exclude, None)
                    .with_context(|| format!("delegate[{index}].exclude"))?;
                anyhow::ensure!(
                    parsed.is_ipv6(),
                    "delegate[{index}].exclude: \"{exclude}\" must be IPv6 for auto IPv6 pool"
                );
            }
            for assignment in &pool.assignments {
                let (_, parsed) = DelegatePoolConfig::parse_assignment(assignment, unit_len)
                    .with_context(|| format!("delegate[{index}].assignments"))?;
                anyhow::ensure!(
                    parsed.is_ipv6(),
                    "delegate[{index}].assignments: \"{assignment}\" must be IPv6 for auto IPv6 pool"
                );
            }
            continue;
        }
        let cidr: cidr::IpCidr =
            pool.cidr.trim().parse().with_context(|| {
                format!("delegate[{index}].cidr: invalid CIDR \"{}\"", pool.cidr)
            })?;
        let max_bits = if cidr.is_ipv4() { 32 } else { 128 };
        let unit_len = pool.prefix_len.unwrap_or(max_bits);
        anyhow::ensure!(
            unit_len >= cidr.network_length() && unit_len <= max_bits,
            "delegate[{index}].prefix_len ({unit_len}) must be between {} and {max_bits} for {}",
            cidr.network_length(),
            cidr
        );
        for exclude in &pool.exclude {
            let parsed = DelegatePoolConfig::parse_ip_or_cidr(exclude, None)
                .with_context(|| format!("delegate[{index}].exclude"))?;
            anyhow::ensure!(
                parsed.is_ipv4() == cidr.is_ipv4(),
                "delegate[{index}].exclude: \"{exclude}\" does not match pool IP family"
            );
        }
        let mut seen_peers = std::collections::HashSet::new();
        let mut seen_cidrs = std::collections::HashSet::new();
        for assignment in &pool.assignments {
            let (peer_ref, assigned) = DelegatePoolConfig::parse_assignment(assignment, unit_len)
                .with_context(|| format!("delegate[{index}].assignments"))?;
            anyhow::ensure!(
                cidr_contains_cidr(cidr, assigned),
                "delegate[{index}].assignments: {assigned} is outside pool {cidr}"
            );
            anyhow::ensure!(
                seen_peers.insert(peer_ref.clone()),
                "delegate[{index}].assignments: duplicate peer \"{peer_ref}\""
            );
            anyhow::ensure!(
                seen_cidrs.insert(assigned),
                "delegate[{index}].assignments: duplicate address/prefix {assigned}"
            );
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Default)]
pub struct FileLoggerConfig {
    pub level: Option<String>,
    pub file: Option<String>,
    pub dir: Option<String>,
    pub size_mb: Option<u64>,
    pub count: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Default)]
pub struct ConsoleLoggerConfig {
    pub level: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, derive_builder::Builder)]
pub struct LoggingConfig {
    #[builder(setter(into, strip_option), default = None)]
    pub file_logger: Option<FileLoggerConfig>,
    #[builder(setter(into, strip_option), default = None)]
    pub console_logger: Option<ConsoleLoggerConfig>,
}

impl LoggingConfigLoader for &LoggingConfig {
    fn get_file_logger_config(&self) -> FileLoggerConfig {
        self.file_logger.clone().unwrap_or_default()
    }

    fn get_console_logger_config(&self) -> ConsoleLoggerConfig {
        self.console_logger.clone().unwrap_or_default()
    }
}

/// Local display settings for one peer, keyed by its public key.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PeerNote {
    pub peer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_retention: Option<i64>,
}

pub const DEFAULT_OFFLINE_RETENTION: i64 = 7 * 86_400;
pub const MAX_OFFLINE_RETENTION: i64 = 365 * 86_400;

pub fn validate_offline_retention(seconds: i64) -> anyhow::Result<()> {
    anyhow::ensure!(
        (-1..=MAX_OFFLINE_RETENTION).contains(&seconds),
        "offline retention must be -1 (keep), 0 (temporary), or up to 31536000 seconds"
    );
    Ok(())
}

fn validate_notes(notes: &[PeerNote]) -> anyhow::Result<()> {
    anyhow::ensure!(notes.len() <= 1024, "note permits 1024 entries");
    for (index, note) in notes.iter().enumerate() {
        if let Some(seconds) = note.offline_retention {
            validate_offline_retention(seconds)?;
        }
        anyhow::ensure!(!note.peer.trim().is_empty(), "note.peer is empty");
        anyhow::ensure!(
            !notes[..index].iter().any(|other| other.peer == note.peer),
            "duplicate note.peer {}",
            note.peer
        );
        anyhow::ensure!(
            note.name
                .as_ref()
                .is_none_or(|name| name.chars().count() <= 64),
            "note.name permits 64 characters"
        );
        anyhow::ensure!(
            note.text
                .as_ref()
                .is_none_or(|text| text.chars().count() <= 2000),
            "note.text permits 2000 characters"
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Hash)]
pub struct PortForwardConfig {
    pub bind_addr: SocketAddr,
    pub dst_addr: SocketAddr,
    pub proto: String,
}

impl From<PortForwardConfigPb> for PortForwardConfig {
    fn from(config: PortForwardConfigPb) -> Self {
        PortForwardConfig {
            bind_addr: config.bind_addr.unwrap_or_default().into(),
            dst_addr: config.dst_addr.unwrap_or_default().into(),
            proto: match SocketType::try_from(config.socket_type) {
                Ok(SocketType::Tcp) => "tcp".to_string(),
                Ok(SocketType::Udp) => "udp".to_string(),
                _ => "tcp".to_string(),
            },
        }
    }
}

impl From<PortForwardConfig> for PortForwardConfigPb {
    fn from(val: PortForwardConfig) -> Self {
        PortForwardConfigPb {
            bind_addr: Some(val.bind_addr.into()),
            dst_addr: Some(val.dst_addr.into()),
            socket_type: match val.proto.to_lowercase().as_str() {
                "tcp" => SocketType::Tcp as i32,
                "udp" => SocketType::Udp as i32,
                _ => SocketType::Tcp as i32,
            },
        }
    }
}

pub fn process_secure_mode_cfg(mut user_cfg: SecureModeConfig) -> anyhow::Result<SecureModeConfig> {
    if !user_cfg.enabled {
        return Ok(user_cfg);
    }

    if let Some(bundle_text) = user_cfg.credential_bundle.clone() {
        let bundle = CredentialManager::parse_credential_bundle(&bundle_text)
            .map_err(|error| anyhow::anyhow!("invalid credential bundle: {error}"))?;
        let verified = CredentialManager::verify_credential_bundle(
            &bundle_text,
            &bundle.network_name,
            &bundle.root_public_key,
            crate::peers::credential_manager::current_unix_timestamp(),
        )
        .map_err(|error| anyhow::anyhow!("invalid credential certificate: {error}"))?;
        return normalize_verified_credential_bundle_cfg(user_cfg, &verified);
    }

    let private_key = if user_cfg.local_private_key.is_none() {
        // if no private key, generate random one
        let private = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
        user_cfg.local_private_key = Some(BASE64_STANDARD.encode(private.clone().as_bytes()));
        private
    } else {
        // check if private key is valid
        user_cfg.private_key()?
    };

    let public = x25519_dalek::PublicKey::from(&private_key);

    match user_cfg.local_public_key {
        None => {
            user_cfg.local_public_key = Some(BASE64_STANDARD.encode(public.as_bytes()));
        }
        Some(ref user_pub) => {
            let public = user_cfg.public_key()?;
            if *user_pub != BASE64_STANDARD.encode(public.as_bytes()) {
                return Err(anyhow::anyhow!(
                    "local public key {} does not match generated public key {}",
                    user_pub,
                    BASE64_STANDARD.encode(public.as_bytes())
                ));
            }
        }
    }

    Ok(user_cfg)
}

/// Normalize a secure mode configuration after the caller verifies its bundle.
pub(crate) fn normalize_verified_credential_bundle_cfg(
    mut user_cfg: SecureModeConfig,
    bundle: &CredentialBundle,
) -> anyhow::Result<SecureModeConfig> {
    if bundle.x25519_private_key.len() != 32 {
        return Err(anyhow::anyhow!(
            "credential bundle private key must be 32 bytes"
        ));
    }
    if bundle.root_public_key.len() != 32 || bundle.root_fingerprint.len() != 32 {
        return Err(anyhow::anyhow!(
            "credential bundle root metadata must be 32 bytes"
        ));
    }
    let private_bytes: [u8; 32] = bundle
        .x25519_private_key
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("credential bundle private key is invalid"))?;
    let private_key = x25519_dalek::StaticSecret::from(private_bytes);
    let public_key = x25519_dalek::PublicKey::from(&private_key);
    if let Some(local_private_key) = user_cfg.local_private_key.as_deref() {
        let expected = BASE64_STANDARD.encode(private_key.as_bytes());
        if local_private_key != expected {
            return Err(anyhow::anyhow!(
                "credential bundle private key does not match local_private_key"
            ));
        }
    }
    if let Some(local_public_key) = user_cfg.local_public_key.as_deref() {
        let expected = BASE64_STANDARD.encode(public_key.as_bytes());
        if local_public_key != expected {
            return Err(anyhow::anyhow!(
                "credential bundle public key does not match local_public_key"
            ));
        }
    }
    user_cfg.local_private_key = Some(BASE64_STANDARD.encode(private_key.as_bytes()));
    user_cfg.local_public_key = Some(BASE64_STANDARD.encode(public_key.as_bytes()));
    if !user_cfg.credential_root_fingerprint.is_empty()
        && user_cfg.credential_root_fingerprint != bundle.root_fingerprint
    {
        return Err(anyhow::anyhow!(
            "credential bundle root fingerprint does not match the pinned root"
        ));
    }
    user_cfg.credential_root_fingerprint = bundle.root_fingerprint.clone();
    user_cfg.credential_certificate = bundle
        .certificate
        .as_ref()
        .map(Message::encode_to_vec)
        .unwrap_or_default();
    user_cfg.credential_bundle = Some(CredentialManager::encode_credential_bundle(bundle));
    Ok(user_cfg)
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct TomlPathGroup {
    pub name: String,
    #[serde(default)]
    pub nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weights: Vec<u32>,
}

impl From<&TomlPathGroup> for crate::proto::common::PathGroup {
    fn from(group: &TomlPathGroup) -> Self {
        Self {
            name: group.name.clone(),
            nodes: group.nodes.clone(),
            mode: group.mode.clone(),
            weights: group.weights.clone(),
        }
    }
}

impl From<crate::proto::common::PathGroup> for TomlPathGroup {
    fn from(group: crate::proto::common::PathGroup) -> Self {
        Self {
            name: group.name,
            nodes: group.nodes,
            mode: group.mode,
            weights: group.weights,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum TomlStage {
    Single(String),
    Inline(Vec<String>),
    Detailed {
        #[serde(default)]
        nodes: Vec<String>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        mode: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        weights: Vec<u32>,
    },
}

impl From<&TomlStage> for crate::proto::common::PathStage {
    fn from(stage: &TomlStage) -> Self {
        match stage {
            TomlStage::Single(node) => Self {
                nodes: vec![node.clone()],
                mode: String::new(),
                weights: Vec::new(),
            },
            TomlStage::Inline(nodes) => Self {
                nodes: nodes.clone(),
                mode: String::new(),
                weights: Vec::new(),
            },
            TomlStage::Detailed {
                nodes,
                mode,
                weights,
            } => Self {
                nodes: nodes.clone(),
                mode: mode.clone(),
                weights: weights.clone(),
            },
        }
    }
}

impl From<crate::proto::common::PathStage> for TomlStage {
    fn from(stage: crate::proto::common::PathStage) -> Self {
        if stage.mode.is_empty() && stage.weights.is_empty() {
            if stage.nodes.len() == 1 {
                return Self::Single(stage.nodes.into_iter().next().unwrap());
            }
            return Self::Inline(stage.nodes);
        }
        Self::Detailed {
            nodes: stage.nodes,
            mode: stage.mode,
            weights: stage.weights,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct TomlPathRule {
    pub to: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layers: Vec<TomlStage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<TomlStage>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strict: bool,
}

impl From<&TomlPathRule> for crate::proto::common::PathRule {
    fn from(rule: &TomlPathRule) -> Self {
        Self {
            to: rule.to.clone(),
            mode: rule.mode.clone(),
            layers: rule.layers.iter().map(Into::into).collect(),
            gateway: rule.gateway.as_ref().map(Into::into),
            strict: rule.strict,
        }
    }
}

impl From<crate::proto::common::PathRule> for TomlPathRule {
    fn from(rule: crate::proto::common::PathRule) -> Self {
        Self {
            to: rule.to,
            mode: rule.mode,
            layers: rule.layers.into_iter().map(Into::into).collect(),
            gateway: rule.gateway.map(Into::into),
            strict: rule.strict,
        }
    }
}

/// Read supplied flag fields over application defaults without retaining a second flag map.
///
/// Explicit zero and false values replace defaults. Missing fields keep application defaults.
/// Generated protobuf flag serializers always produce a JSON object.
fn deserialize_flags<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Flags, D::Error> {
    let supplied = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
    let mut defaults =
        serde_json::to_value(gen_default_flags()).map_err(serde::de::Error::custom)?;
    defaults
        .as_object_mut()
        .expect("protobuf flags serialize as an object")
        .extend(supplied);
    serde_json::from_value(defaults).map_err(serde::de::Error::custom)
}

/// Serialize only values that differ from application defaults.
fn serialize_flags<S: serde::Serializer>(flags: &Flags, serializer: S) -> Result<S::Ok, S::Error> {
    flags_diff_from_default(flags).serialize(serializer)
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
struct Config {
    enabled: Option<bool>,
    control: Option<ControlConfig>,
    gui: Option<GuiConfig>,
    relay: Option<RelayConfig>,
    camouflage: Option<CamouflageConfig>,
    limits: Option<crate::common::control_config::LimitsConfig>,
    discovery: Option<TrackerDiscoveryConfig>,
    netns: Option<String>,
    hostname: Option<String>,
    offline_retention: Option<i64>,
    instance_name: Option<String>,
    instance_id: Option<uuid::Uuid>,
    ipv4: Option<String>,
    ipv6: Option<String>,
    accept_delegated: Option<bool>,
    delegate: Option<Vec<DelegatePoolConfig>>,
    dhcp: Option<bool>,
    network_identity: Option<NetworkIdentity>,
    listeners: Option<Vec<url::Url>>,
    mapped_listeners: Option<Vec<url::Url>>,
    /// Multipath groups and paths. The runtime copy lives in `Flags::path_policy`.
    group: Option<Vec<TomlPathGroup>>,
    path: Option<Vec<TomlPathRule>>,
    /// Local names and notes for peers. Only the management interface reads them.
    note: Option<Vec<PeerNote>>,

    peer: Option<Vec<PeerConfig>>,
    proxy_network: Option<Vec<ProxyNetworkConfig>>,

    routes: Option<Vec<cidr::IpCidr>>,

    socks5_proxy: Option<url::Url>,

    outbound_http_proxy: Option<url::Url>,

    port_forward: Option<Vec<PortForwardConfig>>,

    secure_mode: Option<SecureModeConfig>,

    #[serde(
        default = "gen_default_flags",
        deserialize_with = "deserialize_flags",
        serialize_with = "serialize_flags"
    )]
    flags: Flags,

    acl: Option<Acl>,

    tcp_whitelist: Option<Vec<String>>,
    udp_whitelist: Option<Vec<String>>,
    stun_servers: Option<Vec<String>>,
    tcp_stun_servers: Option<Vec<String>>,
    stun_servers_v6: Option<Vec<String>>,

    credential_file: Option<PathBuf>,
    network_secret_file: Option<PathBuf>,
    private_key_file: Option<PathBuf>,
    log: Option<LogConfig>,
    #[serde(
        flatten,
        default,
        skip_serializing_if = "std::collections::HashMap::is_empty"
    )]
    unknown_keys: std::collections::HashMap<String, toml::Value>,
}

fn format_toml_parse_error(source_name: &str, config_str: &str, error: &toml::de::Error) -> String {
    let message = format!("failed to parse config TOML from {source_name}");

    let Some(span) = error.span() else {
        return format!("{message}\ndetail: {error}");
    };

    let mut output = Vec::new();
    let report = Report::build(ReportKind::Error, (source_name, span.clone()))
        .with_config(
            AriadneConfig::default()
                .with_color(false)
                .with_char_set(CharSet::Ascii)
                .with_index_type(IndexType::Byte),
        )
        .with_message(&message)
        .with_label(Label::new((source_name, span)).with_message(error.message()))
        .finish();

    if report
        .write((source_name, Source::from(config_str)), &mut output)
        .is_ok()
    {
        String::from_utf8_lossy(&output).into_owned()
    } else {
        format!("{message}\ndetail: {error}")
    }
}

#[derive(Debug, Clone)]
pub struct TomlConfigLoader {
    config: Arc<Mutex<Config>>,
    config_watch: Arc<tokio::sync::watch::Sender<u64>>,
}

/// Process-wide management settings from `[control]`.
#[derive(Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConfig {
    pub portal: Option<String>,
    pub portal_allow: Option<Vec<String>>,
    pub token_file: Option<PathBuf>,
    pub token_group: Option<String>,
    pub default: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub keys: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub groups: std::collections::BTreeMap<String, Vec<String>>,
    pub secret: Option<String>,
    pub secret_file: Option<PathBuf>,
    #[serde(skip)]
    pub(crate) resolved_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant: Vec<crate::rpc_service::control::policy::Grant>,
}

impl std::fmt::Debug for ControlConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlConfig")
            .field("default", &self.default)
            .field("allow", &self.allow)
            .field("keys", &self.keys)
            .field("groups", &self.groups)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field("grant", &self.grant)
            .finish_non_exhaustive()
    }
}

/// Browser interface served on loopback and this instance's overlay address, from `[gui]`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GuiConfig {
    pub enabled: Option<bool>,
    pub port: Option<u16>,
    pub loopback_port: Option<u16>,
    pub key_file: Option<PathBuf>,
    pub allow: Option<Vec<String>>,
    pub open: Option<Vec<String>>,
}

/// Process-wide logging settings from `[log]`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    pub console: Option<String>,
    pub file: Option<String>,
    pub dir: Option<String>,
    pub max_size_mb: Option<u64>,
    pub max_files: Option<usize>,
}

impl LoggingConfigLoader for &LogConfig {
    fn get_console_logger_config(&self) -> ConsoleLoggerConfig {
        ConsoleLoggerConfig {
            level: self.console.clone(),
        }
    }

    fn get_file_logger_config(&self) -> FileLoggerConfig {
        FileLoggerConfig {
            level: self.file.clone(),
            file: None,
            dir: self.dir.clone(),
            size_mb: self.max_size_mb,
            count: self.max_files,
        }
    }
}

fn read_secret_file(path: &std::path::Path, option: &str) -> anyhow::Result<String> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("{option}: cannot read {}", path.display()))?;
    let text = text.trim_end_matches(['\r', '\n']);
    anyhow::ensure!(!text.is_empty(), "{option}: {} is empty", path.display());
    Ok(text.to_owned())
}

impl Default for TomlConfigLoader {
    fn default() -> Self {
        TomlConfigLoader::new_from_str("").unwrap()
    }
}

impl TomlConfigLoader {
    fn bump_watch(&self) {
        self.config_watch.send_modify(|v| *v = v.wrapping_add(1));
    }

    pub(crate) fn snapshot(&self) -> Self {
        let (tx, _) = tokio::sync::watch::channel(0u64);
        Self {
            config: Arc::new(Mutex::new(self.config.lock().unwrap().clone())),
            config_watch: Arc::new(tx),
        }
    }

    pub(crate) fn runtime_projection(
        public: &toml::Table,
        active: &Self,
        desired: &Self,
    ) -> anyhow::Result<Self> {
        let internal = super::config_schema::to_internal(public)?;
        let config: Config = toml::Value::Table(internal).try_into()?;
        let cached = active.config.lock().unwrap().clone();
        Self::new_from_config_cached(config, Some(&cached), Some(&desired.get_control_config()))
    }

    pub(crate) fn replace_active(&self, candidate: &Self) {
        let config = candidate.config.lock().unwrap().clone();
        *self.config.lock().unwrap() = config;
        self.bump_watch();
    }
    pub fn new_from_str(config_str: &str) -> Result<Self, anyhow::Error> {
        Self::new_from_str_with_source("inline config", config_str)
    }

    pub fn new(config_path: &PathBuf) -> Result<Self, anyhow::Error> {
        let config_str = std::fs::read_to_string(config_path)
            .with_context(|| format!("failed to read config file: {}", config_path.display()))?;

        let source_name = config_path.display().to_string();
        Self::new_from_str_with_source(&source_name, &config_str)
    }

    pub(crate) fn new_from_str_with_source(
        source_name: &str,
        config_str: &str,
    ) -> Result<Self, anyhow::Error> {
        Self::new_from_str_with_sets(source_name, config_str, &[])
    }

    /// Load TOML text and apply `PATH=VALUE` overrides in order.
    pub fn new_from_str_with_sets(
        source_name: &str,
        config_str: &str,
        sets: &[String],
    ) -> Result<Self, anyhow::Error> {
        // The report already contains the parser's message and location.
        let mut public = config_str.parse::<toml::Table>().map_err(|err| {
            anyhow::anyhow!(format_toml_parse_error(source_name, config_str, &err))
        })?;
        for assignment in sets {
            super::config_schema::apply_set(&mut public, assignment)?;
        }
        Self::new_from_table(source_name, &public)
    }

    /// Load a public sectioned table.
    pub fn new_from_table(source_name: &str, public: &toml::Table) -> Result<Self, anyhow::Error> {
        let internal = super::config_schema::to_internal(public)
            .with_context(|| format!("failed to load config from {source_name}"))?;
        let config: Config = toml::Value::Table(internal)
            .try_into()
            .with_context(|| format!("failed to load config from {source_name}"))?;
        anyhow::ensure!(
            config.unknown_keys.is_empty(),
            "unknown configuration keys: {:?}",
            config.unknown_keys.keys()
        );

        Self::new_from_config(config)
            .map_err(|err| anyhow::anyhow!("failed to load config from {source_name}: {err:#}"))
    }

    fn new_from_config(config: Config) -> Result<Self, anyhow::Error> {
        Self::new_from_config_cached(config, None, None)
    }

    fn new_from_config_cached(
        mut config: Config,
        cached: Option<&Config>,
        control_cache: Option<&ControlConfig>,
    ) -> Result<Self, anyhow::Error> {
        if let Some(control) = config.control.as_mut() {
            if let Some(path) = &control.secret_file {
                anyhow::ensure!(
                    control.secret.is_none(),
                    "Use control.secret or control.secret_file, not both"
                );
                control.resolved_secret = Some(
                    match control_cache
                        .filter(|previous| previous.secret_file.as_ref() == Some(path))
                    {
                        Some(previous) => previous
                            .secret_value()?
                            .context("The cached control secret is missing")?,
                        None => read_secret_file(path, "control.secret_file")?,
                    },
                );
            }
            control.validate()?;
        }
        if let Some(path) = &config.network_secret_file {
            let secret = match cached
                .filter(|previous| previous.network_secret_file.as_ref() == Some(path))
                .and_then(|previous| previous.network_identity.as_ref()?.network_secret.clone())
            {
                Some(secret) => secret,
                None => read_secret_file(path, "network.secret_file")?,
            };
            config
                .network_identity
                .get_or_insert_with(NetworkIdentity::default)
                .network_secret = Some(secret);
        }
        if let Some(path) = &config.private_key_file {
            // Active sessions retain their loaded key until the instance restarts.
            let key = match cached
                .filter(|previous| previous.private_key_file.as_ref() == Some(path))
                .and_then(|previous| previous.secure_mode.as_ref()?.local_private_key.clone())
            {
                Some(key) => key,
                None => read_secret_file(path, "identity.private_key_file")?,
            };
            let secure_mode = config.secure_mode.get_or_insert_with(Default::default);
            secure_mode.enabled = true;
            secure_mode.local_private_key = Some(key);
        }
        let mut flags = config.flags.clone();
        flags.relay = config.relay.clone();
        flags.camouflage = config.camouflage.clone();
        flags.limits = config.limits.clone();
        flags.path_policy = (config.group.is_some() || config.path.is_some()).then(|| {
            crate::proto::common::PathPolicy {
                group: config
                    .group
                    .as_ref()
                    .map(|groups| groups.iter().map(Into::into).collect())
                    .unwrap_or_default(),
                path: config
                    .path
                    .as_ref()
                    .map(|paths| paths.iter().map(Into::into).collect())
                    .unwrap_or_default(),
            }
        });
        let has_network_secret = config
            .network_identity
            .as_ref()
            .and_then(|identity| identity.network_secret.as_deref())
            .is_some_and(|secret| !secret.is_empty());
        validate_flags_with_network_secret(&flags, has_network_secret)
            .map_err(|err| anyhow::anyhow!("invalid flags: {err:#}"))?;
        validate_proxy_networks(config.proxy_network.as_deref().unwrap_or_default())?;
        validate_delegate_pools(config.delegate.as_deref().unwrap_or_default())?;
        validate_notes(config.note.as_deref().unwrap_or_default())?;
        validate_offline_retention(
            config
                .offline_retention
                .unwrap_or(DEFAULT_OFFLINE_RETENTION),
        )?;
        crate::common::control_config::validate_camouflage_listeners(
            &flags,
            config.listeners.as_deref().unwrap_or_default(),
        )?;
        // Reject contradictory listeners and bootstrap peers before runtime startup.
        for listener in config
            .listeners
            .iter()
            .flatten()
            .chain(config.mapped_listeners.iter().flatten())
        {
            ensure_transport_protocol_enabled(&flags, listener.scheme())?;
            crate::common::destination::Destination::parse(listener)?;
        }
        for peer in config.peer.iter().flatten() {
            ensure_transport_protocol_enabled(&flags, peer.uri.scheme())?;
            crate::common::destination::Destination::parse(&peer.uri)?;
        }
        config.flags = flags;
        config.secure_mode = config
            .secure_mode
            .map(process_secure_mode_cfg)
            .transpose()
            .context("failed to configure secure mode")?;
        config.flags.relay_config().validate_local_key(
            config
                .secure_mode
                .as_ref()
                .and_then(|mode| mode.local_public_key.as_deref()),
        )?;
        let has_network_identity = config.network_identity.is_some();

        if config
            .network_identity
            .as_ref()
            .and_then(|identity| identity.network_secret.as_deref())
            .is_some_and(|secret| !secret.is_empty())
            && config
                .secure_mode
                .as_ref()
                .and_then(|secure_mode| secure_mode.credential_bundle.as_ref())
                .is_some()
        {
            return Err(anyhow::anyhow!(
                "network secret and credential bundle cannot be used together"
            ));
        }

        let (tx, _) = tokio::sync::watch::channel(0u64);
        let config = TomlConfigLoader {
            config: Arc::new(Mutex::new(config)),
            config_watch: Arc::new(tx),
        };

        let old_ns = config.get_network_identity();

        // Detect credential mode from the absence of a usable network secret.
        let is_credential = has_network_identity
            && old_ns
                .network_secret
                .as_deref()
                .is_none_or(|s| s.is_empty());

        if is_credential {
            let secure_mode = config
                .get_secure_mode()
                .filter(|secure_mode| secure_mode.enabled)
                .ok_or_else(|| anyhow::anyhow!("credential mode requires enabled secure mode"))?;
            if secure_mode.credential_bundle.is_none() {
                return Err(anyhow::anyhow!(
                    "credential mode requires a signed credential bundle"
                ));
            }
            let bundle = CredentialManager::verify_credential_bundle_for_network(
                secure_mode
                    .credential_bundle
                    .as_deref()
                    .expect("credential bundle was checked"),
                &old_ns.network_name,
                (!secure_mode.credential_root_fingerprint.is_empty())
                    .then_some(secure_mode.credential_root_fingerprint.as_slice()),
                crate::peers::credential_manager::current_unix_timestamp(),
            )
            .map_err(|error| anyhow::anyhow!("invalid credential bundle: {error}"))?;
            config.set_network_identity(NetworkIdentity::new_credential_with_root_fingerprint(
                old_ns.network_name.clone(),
                &bundle.root_fingerprint,
            )?);
        } else if !has_network_identity
            && old_ns.network_secret.as_deref().is_none_or(str::is_empty)
        {
            config.set_network_identity(NetworkIdentity {
                network_name: old_ns.network_name,
                network_secret: None,
                network_secret_digest: None,
            });
        } else {
            let network_name = old_ns.network_name;
            let network_secret = old_ns
                .network_secret
                .filter(|secret| !secret.is_empty())
                .ok_or_else(|| anyhow::anyhow!("network secret must not be empty"))?;
            config.set_network_identity(NetworkIdentity::new(network_name, network_secret));
        }

        Ok(config)
    }
}

impl TomlConfigLoader {
    pub fn get_control_config(&self) -> ControlConfig {
        self.config
            .lock()
            .unwrap()
            .control
            .clone()
            .unwrap_or_default()
    }

    pub fn get_enabled(&self) -> bool {
        self.config.lock().unwrap().enabled.unwrap_or(true)
    }

    pub(crate) fn set_enabled(&self, enabled: bool) {
        self.config.lock().unwrap().enabled = Some(enabled);
    }

    pub fn get_gui_config(&self) -> GuiConfig {
        self.config.lock().unwrap().gui.clone().unwrap_or_default()
    }

    pub fn get_log_config(&self) -> LogConfig {
        self.config.lock().unwrap().log.clone().unwrap_or_default()
    }
}

impl ConfigLoader for TomlConfigLoader {
    fn get_gui_config(&self) -> GuiConfig {
        TomlConfigLoader::get_gui_config(self)
    }

    fn get_control_token_file(&self) -> Option<PathBuf> {
        self.config
            .lock()
            .unwrap()
            .control
            .as_ref()
            .and_then(|control| control.token_file.clone())
    }
    fn get_inst_name(&self) -> String {
        self.config
            .lock()
            .unwrap()
            .instance_name
            .clone()
            .unwrap_or("default".to_string())
    }

    fn set_inst_name(&self, name: String) {
        self.config.lock().unwrap().instance_name = Some(name);
    }

    fn get_hostname(&self) -> String {
        let hostname = self.config.lock().unwrap().hostname.clone();

        match hostname {
            Some(hostname) => {
                let hostname = hostname
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(32)
                    .collect::<String>();

                if !hostname.is_empty() {
                    self.set_hostname(Some(hostname.clone()));
                    hostname
                } else {
                    self.set_hostname(None);
                    gethostname::gethostname().to_string_lossy().to_string()
                }
            }
            None => gethostname::gethostname().to_string_lossy().to_string(),
        }
    }

    fn set_hostname(&self, name: Option<String>) {
        self.config.lock().unwrap().hostname = name;
    }

    fn get_offline_retention(&self) -> i64 {
        self.config
            .lock()
            .unwrap()
            .offline_retention
            .unwrap_or(DEFAULT_OFFLINE_RETENTION)
    }

    fn get_peer_notes(&self) -> Vec<PeerNote> {
        self.config.lock().unwrap().note.clone().unwrap_or_default()
    }

    fn get_netns(&self) -> Option<String> {
        self.config.lock().unwrap().netns.clone()
    }

    fn set_netns(&self, ns: Option<String>) {
        self.config.lock().unwrap().netns = ns;
    }

    fn get_ipv4(&self) -> Option<cidr::Ipv4Inet> {
        let locked_config = self.config.lock().unwrap();
        locked_config
            .ipv4
            .as_ref()
            .and_then(|s| s.parse().ok())
            .map(|c: cidr::Ipv4Inet| {
                if c.network_length() == 32 {
                    cidr::Ipv4Inet::new(c.address(), 24).unwrap()
                } else {
                    c
                }
            })
    }

    fn set_ipv4(&self, addr: Option<cidr::Ipv4Inet>) {
        self.config.lock().unwrap().ipv4 = addr.map(|addr| addr.to_string());
    }

    fn get_ipv6(&self) -> Option<cidr::Ipv6Inet> {
        let locked_config = self.config.lock().unwrap();
        locked_config.ipv6.as_ref().and_then(|s| s.parse().ok())
    }

    fn set_ipv6(&self, addr: Option<cidr::Ipv6Inet>) {
        self.config.lock().unwrap().ipv6 = addr.map(|addr| addr.to_string());
    }

    fn is_ipv6_disabled(&self) -> bool {
        self.config
            .lock()
            .unwrap()
            .ipv6
            .as_deref()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("off"))
    }

    fn get_accept_delegated(&self) -> bool {
        self.config
            .lock()
            .unwrap()
            .accept_delegated
            .unwrap_or_default()
    }

    fn set_accept_delegated(&self, enabled: bool) {
        self.config.lock().unwrap().accept_delegated = Some(enabled);
        self.bump_watch();
    }

    fn get_delegate_pools(&self) -> Vec<DelegatePoolConfig> {
        self.config
            .lock()
            .unwrap()
            .delegate
            .clone()
            .unwrap_or_default()
    }

    fn set_delegate_pools(&self, pools: Vec<DelegatePoolConfig>) {
        self.config.lock().unwrap().delegate = (!pools.is_empty()).then_some(pools);
        self.bump_watch();
    }

    fn get_dhcp(&self) -> bool {
        self.config.lock().unwrap().dhcp.unwrap_or_default()
    }

    fn set_dhcp(&self, dhcp: bool) {
        self.config.lock().unwrap().dhcp = Some(dhcp);
    }

    fn add_proxy_cidr(
        &self,
        cidr: cidr::IpCidr,
        mapped_cidr: Option<cidr::IpCidr>,
    ) -> Result<(), anyhow::Error> {
        let mut locked_config = self.config.lock().unwrap();
        if locked_config.proxy_network.is_none() {
            locked_config.proxy_network = Some(vec![]);
        }
        if let Some(mapped_cidr) = mapped_cidr.as_ref() {
            if cidr.is_ipv4() != mapped_cidr.is_ipv4() {
                return Err(anyhow::anyhow!(
                    "Mapped CIDR must have the same IP family as the original CIDR: {} vs {}",
                    cidr,
                    mapped_cidr
                ));
            }
            if cidr.network_length() != mapped_cidr.network_length() {
                return Err(anyhow::anyhow!(
                    "Mapped CIDR must have the same network length as the original CIDR: {} != {}",
                    cidr.network_length(),
                    mapped_cidr.network_length()
                ));
            }
        }
        // insert if no duplicate
        if !locked_config
            .proxy_network
            .as_ref()
            .unwrap()
            .iter()
            .any(|c| c.cidr == cidr && c.mapped_cidr == mapped_cidr)
        {
            locked_config
                .proxy_network
                .as_mut()
                .unwrap()
                .push(ProxyNetworkConfig {
                    cidr,
                    mapped_cidr,
                    allow: None,
                });
        }
        drop(locked_config);
        self.bump_watch();
        Ok(())
    }

    fn remove_proxy_cidr(&self, cidr: cidr::IpCidr) {
        let mut locked_config = self.config.lock().unwrap();
        if let Some(proxy_cidrs) = &mut locked_config.proxy_network {
            proxy_cidrs.retain(|c| c.cidr != cidr);
        }
        drop(locked_config);
        self.bump_watch();
    }

    fn clear_proxy_cidrs(&self) {
        let mut locked_config = self.config.lock().unwrap();
        locked_config.proxy_network = None;
        drop(locked_config);
        self.bump_watch();
    }

    fn set_proxy_cidrs(&self, proxy_cidrs: Vec<ProxyNetworkConfig>) {
        let mut locked_config = self.config.lock().unwrap();
        locked_config.proxy_network = (!proxy_cidrs.is_empty()).then_some(proxy_cidrs);
        drop(locked_config);
        self.bump_watch();
    }

    fn get_proxy_cidrs(&self) -> Vec<ProxyNetworkConfig> {
        self.config
            .lock()
            .unwrap()
            .proxy_network
            .as_ref()
            .cloned()
            .unwrap_or_default()
    }

    fn config_watch(&self) -> tokio::sync::watch::Receiver<u64> {
        self.config_watch.subscribe()
    }

    fn get_id(&self) -> uuid::Uuid {
        let mut locked_config = self.config.lock().unwrap();
        match locked_config.instance_id {
            Some(id) => id,
            None => {
                let id = uuid::Uuid::new_v4();
                locked_config.instance_id = Some(id);
                id
            }
        }
    }

    fn set_id(&self, id: uuid::Uuid) {
        self.config.lock().unwrap().instance_id = Some(id);
    }

    fn get_network_identity(&self) -> NetworkIdentity {
        self.config
            .lock()
            .unwrap()
            .network_identity
            .clone()
            .unwrap_or_default()
    }

    fn set_network_identity(&self, identity: NetworkIdentity) {
        self.config.lock().unwrap().network_identity = Some(identity);
    }

    fn get_listener_uris(&self) -> Vec<url::Url> {
        self.config
            .lock()
            .unwrap()
            .listeners
            .clone()
            .unwrap_or_default()
    }

    fn get_peers(&self) -> Vec<PeerConfig> {
        self.config.lock().unwrap().peer.clone().unwrap_or_default()
    }

    fn set_peers(&self, peers: Vec<PeerConfig>) {
        self.config.lock().unwrap().peer = (!peers.is_empty()).then_some(peers);
    }

    fn get_listeners(&self) -> Option<Vec<url::Url>> {
        self.config.lock().unwrap().listeners.clone()
    }

    fn set_listeners(&self, listeners: Vec<url::Url>) {
        self.config.lock().unwrap().listeners = Some(listeners);
    }

    fn get_mapped_listeners(&self) -> Vec<url::Url> {
        self.config
            .lock()
            .unwrap()
            .mapped_listeners
            .clone()
            .unwrap_or_default()
    }

    fn set_mapped_listeners(&self, listeners: Option<Vec<url::Url>>) {
        self.config.lock().unwrap().mapped_listeners = listeners;
    }

    fn get_flags(&self) -> Flags {
        self.config.lock().unwrap().flags.clone()
    }

    fn set_flags(&self, flags: Flags) {
        self.config.lock().unwrap().flags = flags;
    }

    fn get_routes(&self) -> Option<Vec<cidr::IpCidr>> {
        self.config.lock().unwrap().routes.clone()
    }

    fn set_routes(&self, routes: Option<Vec<cidr::IpCidr>>) {
        self.config.lock().unwrap().routes = routes;
        self.bump_watch();
    }

    fn get_socks5_portal(&self) -> Option<url::Url> {
        self.config.lock().unwrap().socks5_proxy.clone()
    }

    fn set_socks5_portal(&self, addr: Option<url::Url>) {
        self.config.lock().unwrap().socks5_proxy = addr;
    }

    fn get_outbound_http_proxy(&self) -> Option<url::Url> {
        self.config.lock().unwrap().outbound_http_proxy.clone()
    }

    fn set_outbound_http_proxy(&self, addr: Option<url::Url>) {
        self.config.lock().unwrap().outbound_http_proxy = addr;
    }

    fn get_port_forwards(&self) -> Vec<PortForwardConfig> {
        self.config
            .lock()
            .unwrap()
            .port_forward
            .clone()
            .unwrap_or_default()
    }

    fn set_port_forwards(&self, forwards: Vec<PortForwardConfig>) {
        self.config.lock().unwrap().port_forward = Some(forwards);
    }

    fn get_acl(&self) -> Option<Acl> {
        self.config.lock().unwrap().acl.clone()
    }

    fn set_acl(&self, acl: Option<Acl>) {
        self.config.lock().unwrap().acl = acl;
    }

    fn get_tcp_whitelist(&self) -> Vec<String> {
        self.config
            .lock()
            .unwrap()
            .tcp_whitelist
            .clone()
            .unwrap_or_default()
    }

    fn set_tcp_whitelist(&self, whitelist: Vec<String>) {
        self.config.lock().unwrap().tcp_whitelist = Some(whitelist);
    }

    fn get_udp_whitelist(&self) -> Vec<String> {
        self.config
            .lock()
            .unwrap()
            .udp_whitelist
            .clone()
            .unwrap_or_default()
    }

    fn set_udp_whitelist(&self, whitelist: Vec<String>) {
        self.config.lock().unwrap().udp_whitelist = Some(whitelist);
    }

    fn get_stun_servers(&self) -> Option<Vec<String>> {
        self.config.lock().unwrap().stun_servers.clone()
    }

    fn get_tracker_discovery(&self) -> Option<TrackerDiscoveryConfig> {
        self.config.lock().unwrap().discovery.clone()
    }

    fn get_tcp_stun_servers(&self) -> Option<Vec<String>> {
        self.config.lock().unwrap().tcp_stun_servers.clone()
    }

    fn set_stun_servers(&self, servers: Option<Vec<String>>) {
        self.config.lock().unwrap().stun_servers = servers;
    }

    fn get_stun_servers_v6(&self) -> Option<Vec<String>> {
        self.config.lock().unwrap().stun_servers_v6.clone()
    }

    fn set_stun_servers_v6(&self, servers: Option<Vec<String>>) {
        self.config.lock().unwrap().stun_servers_v6 = servers;
    }

    fn get_secure_mode(&self) -> Option<SecureModeConfig> {
        self.config.lock().unwrap().secure_mode.clone()
    }

    fn set_secure_mode(&self, secure_mode: Option<SecureModeConfig>) {
        self.config.lock().unwrap().secure_mode = secure_mode;
    }

    fn get_credential_file(&self) -> Option<PathBuf> {
        self.config.lock().unwrap().credential_file.clone()
    }

    fn set_credential_file(&self, path: Option<PathBuf>) {
        self.config.lock().unwrap().credential_file = path;
    }

    fn dump(&self) -> String {
        let mut config = self.config.lock().unwrap().clone();
        let flags = &config.flags;
        config.relay = flags.relay.clone();
        config.camouflage = flags.camouflage.clone();
        config.limits = flags.limits.clone();
        let policy = flags.path_policy.clone().unwrap_or_default();
        config.group =
            (!policy.group.is_empty()).then(|| policy.group.into_iter().map(Into::into).collect());
        config.path =
            (!policy.path.is_empty()).then(|| policy.path.into_iter().map(Into::into).collect());
        if config.network_identity.as_ref().is_some_and(|identity| {
            identity.network_secret.is_none()
                && identity.credential_root_fingerprint().is_none()
                && identity.network_name == NetworkIdentity::default().network_name
        }) {
            config.network_identity = None;
        }
        if config.stun_servers == Some(StunInfoCollector::get_default_servers()) {
            config.stun_servers = None;
        }
        if config.stun_servers_v6 == Some(StunInfoCollector::get_default_servers_v6()) {
            config.stun_servers_v6 = None;
        }
        // Secrets loaded from files stay in their files.
        if config.network_secret_file.is_some()
            && let Some(identity) = config.network_identity.as_mut()
        {
            identity.network_secret = None;
        }
        if config.private_key_file.is_some()
            && let Some(secure_mode) = config.secure_mode.as_mut()
        {
            secure_mode.local_private_key = None;
        }
        let internal = toml::Table::try_from(&config).expect("configuration serializes to TOML");
        toml::to_string_pretty(&super::config_schema::to_public(&internal)).unwrap()
    }
}

#[derive(Clone, Copy, Default)]
pub struct ConfigFilePermission(u8);
impl ConfigFilePermission {
    pub const READ_ONLY: u8 = 1 << 0;
    pub const NO_DELETE: u8 = 1 << 1;

    pub fn with_flag(self, flag: u8) -> Self {
        Self(self.0 | flag)
    }
    pub fn remove_flag(self, flag: u8) -> Self {
        Self(self.0 & !flag)
    }
    pub fn has_flag(&self, flag: u8) -> bool {
        (self.0 & flag) != 0
    }
}
impl From<u8> for ConfigFilePermission {
    fn from(value: u8) -> Self {
        ConfigFilePermission(value)
    }
}
impl From<u32> for ConfigFilePermission {
    fn from(value: u32) -> Self {
        ConfigFilePermission(value as u8)
    }
}
impl From<ConfigFilePermission> for u8 {
    fn from(value: ConfigFilePermission) -> Self {
        value.0
    }
}
impl From<ConfigFilePermission> for u32 {
    fn from(value: ConfigFilePermission) -> Self {
        value.0 as u32
    }
}
impl std::fmt::Debug for ConfigFilePermission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut flags = vec![];
        if self.has_flag(ConfigFilePermission::READ_ONLY) {
            flags.push("READ_ONLY");
        } else {
            flags.push("EDITABLE");
        }
        if self.has_flag(ConfigFilePermission::NO_DELETE) {
            flags.push("NO_DELETE");
        } else {
            flags.push("DELETABLE");
        }
        write!(f, "{}", flags.join("|"))
    }
}

#[derive(Debug, Clone)]
pub struct ConfigFileControl {
    pub path: Option<PathBuf>,
    pub permission: ConfigFilePermission,
    pub(crate) expected_exists: bool,
    pub(crate) reload_enabled: bool,
}

impl ConfigFileControl {
    pub const STATIC_CONFIG: ConfigFileControl = Self {
        path: None,
        expected_exists: false,
        reload_enabled: true,
        permission: ConfigFilePermission(
            ConfigFilePermission::READ_ONLY | ConfigFilePermission::NO_DELETE,
        ),
    };

    pub fn new(path: Option<PathBuf>, permission: ConfigFilePermission) -> Self {
        let expected_exists = path.as_ref().is_some_and(|path| path.exists());
        ConfigFileControl {
            path,
            permission,
            expected_exists,
            reload_enabled: true,
        }
    }

    pub async fn from_path(path: PathBuf) -> Self {
        let read_only = if let Ok(metadata) = tokio::fs::metadata(&path).await {
            metadata.permissions().readonly()
        } else {
            true
        };
        Self::new(
            Some(path),
            if read_only {
                ConfigFilePermission(ConfigFilePermission::READ_ONLY)
            } else {
                ConfigFilePermission(0)
            },
        )
    }

    pub fn is_read_only(&self) -> bool {
        self.permission.has_flag(ConfigFilePermission::READ_ONLY)
    }
    pub fn set_read_only(&mut self, read_only: bool) {
        if read_only {
            self.permission = self.permission.with_flag(ConfigFilePermission::READ_ONLY);
        } else {
            self.permission = self.permission.remove_flag(ConfigFilePermission::READ_ONLY);
        }
    }

    pub fn is_no_delete(&self) -> bool {
        self.permission.has_flag(ConfigFilePermission::NO_DELETE)
    }
    pub fn set_no_delete(&mut self, no_delete: bool) {
        if no_delete {
            self.permission = self.permission.with_flag(ConfigFilePermission::NO_DELETE);
        } else {
            self.permission = self.permission.remove_flag(ConfigFilePermission::NO_DELETE);
        }
    }

    pub fn is_deletable(&self) -> bool {
        !self.is_no_delete()
    }
}

/// Load a config file, or stdin for `-`, expanding `${VAR}` references and applying `sets`.
/// Files with environment references or overrides are never written back.
pub async fn load_config_from_file(
    config_file: &PathBuf,
    config_dir: Option<&PathBuf>,
    sets: &[String],
) -> Result<(TomlConfigLoader, ConfigFileControl), anyhow::Error> {
    if config_file.as_os_str() == "-" {
        let mut stdin = String::new();
        _ = tokio::io::stdin()
            .read_to_string(&mut stdin)
            .await
            .context("failed to read config from stdin")?;
        let config = TomlConfigLoader::new_from_str_with_sets("stdin", &stdin, sets)?;
        return Ok((config, ConfigFileControl::STATIC_CONFIG));
    }

    let config_str = tokio::fs::read_to_string(config_file)
        .await
        .with_context(|| format!("failed to read config file: {}", config_file.display()))?;

    let (expanded_config_str, uses_env_vars) = env_parser::expand_env_vars(&config_str);

    if uses_env_vars {
        tracing::info!(
            "Environment variables detected and expanded in config file: {:?}",
            config_file
        );
    }

    let source_name = config_file.display().to_string();
    let config =
        TomlConfigLoader::new_from_str_with_sets(&source_name, &expanded_config_str, sets)?;

    let mut control = ConfigFileControl::from_path(config_file.clone()).await;

    if uses_env_vars || !sets.is_empty() {
        control.reload_enabled = sets.is_empty();
        control.set_read_only(true);
        control.set_no_delete(true);
        tracing::info!(
            "Config file {:?} uses environment variables, marked as READ_ONLY and NO_DELETE",
            config_file
        );
    } else if control.is_read_only() {
        control.set_no_delete(true);
    } else if let Some(config_dir) = config_dir {
        if let Some(config_file_dir) = config_file.parent() {
            // if the config file is in the config dir and named as the instance id, it can be saved remotely
            if config_file_dir == config_dir
                && config_file.file_stem() == Some(config.get_id().to_string().as_ref())
                && config_file.extension() == Some(std::ffi::OsStr::new("toml"))
            {
                control.set_no_delete(false);
            } else {
                control.set_no_delete(true);
            }
        }
    } else {
        control.set_no_delete(true);
    }

    Ok((config, control))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::tests::{remove_env_var, set_env_var};
    use std::io::Write;
    use std::path::PathBuf;
    use tempfile::NamedTempFile;

    #[test]
    fn configuration_cases_encryption() {
        encryption_default_is_chacha20_poly1305();
        encryption_accepts_only_the_standard_chacha_name();
        encryption_rejects_xor_as_an_algorithm();
    }

    fn encryption_default_is_chacha20_poly1305() {
        assert_eq!(
            EncryptionAlgorithm::default().to_string(),
            "chacha20-poly1305"
        );
    }

    fn encryption_accepts_only_the_standard_chacha_name() {
        let standard: EncryptionAlgorithm = "chacha20-poly1305".parse().unwrap();

        assert_eq!(standard.to_string(), "chacha20-poly1305");
        assert!("chacha20".parse::<EncryptionAlgorithm>().is_err());
    }

    fn encryption_rejects_xor_as_an_algorithm() {
        assert!("xor".parse::<EncryptionAlgorithm>().is_err());
    }

    #[test]
    fn configuration_cases_errors() {
        invalid_toml_error_includes_location_and_source_line();
        invalid_file_toml_error_includes_config_source();
        invalid_stdin_toml_error_includes_config_source_in_display();
        invalid_toml_error_handles_non_ascii_before_error();
        invalid_toml_error_handles_non_ascii_before_error_on_same_line();
        invalid_file_flags_error_includes_config_source_in_display();
    }

    fn invalid_toml_error_includes_location_and_source_line() {
        let error = TomlConfigLoader::new_from_str("[address]\ndhcp = yes").unwrap_err();
        let display = error.to_string();

        assert!(display.contains("failed to parse config TOML"));
        assert!(display.contains("inline config"));
        assert!(display.contains("dhcp = yes"));
        assert!(display.contains("inline config:2:8"));
        assert!(display.contains("invalid string"));
        assert!(!display.contains("<unknown>"));
        let error = TomlConfigLoader::new_from_str("[address]\ndhcp = \"yes\"").unwrap_err();
        assert!(format!("{error:#}").contains("address.dhcp: expected bool, found string"));
    }

    fn invalid_file_toml_error_includes_config_source() {
        let mut config_file = NamedTempFile::new().unwrap();
        writeln!(config_file, "[address]\ndhcp = yes").unwrap();

        let error = TomlConfigLoader::new(&config_file.path().to_path_buf()).unwrap_err();
        let error = error.to_string();

        assert!(error.contains(config_file.path().to_string_lossy().as_ref()));
        assert!(error.contains("failed to parse config TOML"));
        assert!(error.contains("dhcp = yes"));
        assert!(error.contains("invalid string"));
        assert!(!error.contains("<unknown>"));
    }

    fn invalid_stdin_toml_error_includes_config_source_in_display() {
        let error = TomlConfigLoader::new_from_str_with_source("stdin", "[address]\ndhcp = yes")
            .unwrap_err()
            .to_string();

        assert!(error.contains("stdin"));
        assert!(error.contains("failed to parse config TOML"));
        assert!(error.contains("dhcp = yes"));
        assert!(error.contains("invalid string"));
        assert!(!error.contains("<unknown>"));
    }

    fn invalid_toml_error_handles_non_ascii_before_error() {
        let error = TomlConfigLoader::new_from_str("[node]\nhostname = \"节点\"\ndhcp = yes")
            .unwrap_err()
            .to_string();

        assert!(error.contains("dhcp = yes"));
        assert!(error.contains("invalid string"));
    }

    fn invalid_toml_error_handles_non_ascii_before_error_on_same_line() {
        let error = TomlConfigLoader::new_from_str("hostname = \"节点\" dhcp = \"yes\"")
            .unwrap_err()
            .to_string();

        assert!(error.contains("failed to parse config TOML"));
        assert!(error.contains("inline config:1:"));
        assert!(error.contains("hostname = \"节点\" dhcp = \"yes\""));
        assert!(error.contains("expected newline"));
        assert!(!error.contains("<unknown>"));
    }

    fn invalid_file_flags_error_includes_config_source_in_display() {
        let mut config_file = NamedTempFile::new().unwrap();
        writeln!(config_file, "[underlay]").unwrap();
        writeln!(config_file, "socket_mark = \"bad\"").unwrap();

        let error = TomlConfigLoader::new(&config_file.path().to_path_buf()).unwrap_err();

        let display = error.to_string();
        assert!(display.contains(config_file.path().to_string_lossy().as_ref()));
        assert!(display.contains("failed to load config"));

        // with_context preserves the cause chain so callers can inspect the root reason.
        let chain: Vec<String> = error.chain().map(|e| e.to_string()).collect();
        assert!(
            chain
                .iter()
                .any(|m| m.contains("underlay.socket_mark: expected integer"))
        );
    }

    #[test]
    fn configuration_cases_flags() {
        socket_mark_config_file_roundtrip_none_some_and_zero();
        quic_decoy_requires_and_accepts_complete_routing_configuration();
        rejects_an_unknown_encryption_algorithm();
        relay_probes_require_a_valid_budget_and_interval();
        crate::common::transit_budget::check_budget_units();
        crate::common::control_config::tests::rejects_legacy_control_keys_with_replacement_names();
        automatic_adapter_uses_the_platform_capability();
        rejects_removed_transport_schemes();
        rejects_removed_fec_options();
        underlay_and_quic_flags_roundtrip_through_toml();
        rejects_invalid_l2_flags();
        dump_preserves_flags_that_differ_from_lowertier_defaults();
        test_ipv6_public_addr_config_roundtrip();
    }

    fn socket_mark_config_file_roundtrip_none_some_and_zero() {
        // Omitting the flag leaves socket_mark unset (None) -> SO_MARK untouched.
        let cfg = TomlConfigLoader::new_from_str(
            r#"
[network]
name = "n"
secret = "s"
"#,
        )
        .unwrap();
        assert_eq!(cfg.get_flags().socket_mark, None);

        // socket_mark = 0 is a legitimate value distinct from "unset".
        let cfg = TomlConfigLoader::new_from_str(
            r#"
[network]
name = "n"
secret = "s"

[underlay]
socket_mark = 0
"#,
        )
        .unwrap();
        assert_eq!(cfg.get_flags().socket_mark, Some(0));

        // A non-zero mark round-trips as Some(v).
        let cfg = TomlConfigLoader::new_from_str(
            r#"
[network]
name = "n"
secret = "s"

[underlay]
socket_mark = 66
"#,
        )
        .unwrap();
        assert_eq!(cfg.get_flags().socket_mark, Some(66));

        // set_flags(None) must serialize back through gen_config without
        // resurrecting a value (guards the flag default merge against dropping
        // the key when the serialized default is null).
        cfg.set_flags(Flags {
            socket_mark: None,
            ..cfg.get_flags()
        });
        assert_eq!(cfg.get_flags().socket_mark, None);
    }

    fn quic_decoy_requires_and_accepts_complete_routing_configuration() {
        let mut flags = gen_default_flags();
        flags.camouflage_config_mut().server_names = vec!["challenges.cloudflare.com".to_owned()];
        flags
            .camouflage_config_mut()
            .set_decoy_upstream("challenges.cloudflare.com:443".to_owned());

        let error = validate_flags(&flags).unwrap_err();
        assert!(error.to_string().contains("camouflage.admission_secret"));

        flags.camouflage_config_mut().admission_secret = "routing-test-secret-material".to_owned();
        validate_flags(&flags).unwrap();

        flags.camouflage_config_mut().sni_routing = true;
        validate_flags(&flags).unwrap();
        flags.camouflage_config_mut().decoy_upstream = None;
        let error = validate_flags(&flags).unwrap_err();
        assert!(error.to_string().contains("camouflage.sni_routing"));
    }

    fn rejects_an_unknown_encryption_algorithm() {
        let mut flags = gen_default_flags();
        flags.encryption_algorithm = "unknown-cipher".to_owned();

        let error = validate_flags(&flags).unwrap_err();

        assert!(error.to_string().contains("unsupported network.cipher"));
    }

    fn relay_probes_require_a_valid_budget_and_interval() {
        let mut flags = gen_default_flags();
        flags.relay_config_mut().policy = crate::proto::common::RelayPolicy::Goodput as i32;
        let error = validate_flags(&flags).unwrap_err();
        assert!(error.to_string().contains("relay.probe_budget_bps"));

        flags.relay_config_mut().probe_budget_bps = 1;
        flags.relay_config_mut().probe_interval_seconds = Some(0);
        let error = validate_flags(&flags).unwrap_err();
        assert!(error.to_string().contains("relay.probe_interval_seconds"));
        flags.relay_config_mut().probe_interval_seconds = Some(300);
        validate_flags(&flags).unwrap();
        flags.relay_config_mut().probe_interval_seconds = Some(301);
        let error = validate_flags(&flags).unwrap_err();
        assert!(error.to_string().contains("relay.probe_interval_seconds"));
    }

    fn automatic_adapter_uses_the_platform_capability() {
        use InterfaceAdapter::{Tap, Tun};
        for supported in [false, true] {
            let ethernet = if supported { Tap } else { Tun };
            assert_eq!(InterfaceAdapter::resolve("auto", false, supported), Tun);
            assert_eq!(InterfaceAdapter::resolve("auto", true, supported), ethernet);
            assert_eq!(InterfaceAdapter::resolve("tap", false, supported), ethernet);
            assert_eq!(InterfaceAdapter::resolve("tun", false, supported), Tun);
        }
    }

    fn rejects_removed_transport_schemes() {
        for scheme in ["udp", "ws", "ring", "wg", "unknown"] {
            for text in [
                format!("[transport]\nlisten = [\"{scheme}://127.0.0.1:11010\"]"),
                format!("[transport]\nadvertise = [\"{scheme}://127.0.0.1:11010\"]"),
                format!("[[peer]]\nuri = \"{scheme}://127.0.0.1:11010\""),
            ] {
                let error = TomlConfigLoader::new_from_str(&text).unwrap_err();
                assert!(format!("{error:#}").contains("unsupported transport"));
            }
        }
        for scheme in ["quic", "h2", "wss"] {
            TomlConfigLoader::new_from_str(&format!(
                "[transport]\nlisten = [\"{scheme}://127.0.0.1:11010\"]"
            ))
            .unwrap();
        }
    }

    fn underlay_and_quic_flags_roundtrip_through_toml() {
        for retired in [
            "[flags]\nl2_flood_bps = 1234\n",
            "[flags]\nl2_flood_bps = 1234\nl2_flood_bytes_per_second = 5678\n",
        ] {
            let error = TomlConfigLoader::new_from_str(retired).unwrap_err();
            let message = format!("{error:#}");
            assert!(
                message.contains(
                    "\"flags.l2_flood_bps\" was renamed to \"l2.flood_bytes_per_second\""
                )
            );
        }
        let cfg = TomlConfigLoader::new_from_str(
            r#"
[l2]
fdb_capacity = 32768
fdb_age = 600
flood_bytes_per_second = 134217728

[underlay]
deny_interfaces = ["utun5"]
deny_cidrs = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]

[transport.quic]
initial_receive_window = 8388608
receive_window = 33554432
"#,
        )
        .unwrap();
        let flags = cfg.get_flags();

        assert_eq!(flags.l2_fdb_capacity, 32_768);
        assert_eq!(flags.l2_fdb_age_seconds, 600);
        assert_eq!(flags.l2_flood_bytes_per_second, 134_217_728);
        assert_eq!(flags.underlay_deny_interfaces, ["utun5"]);
        assert_eq!(
            flags.underlay_deny_cidrs,
            ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]
        );
        assert_eq!(flags.quic_initial_receive_window, 8_388_608);
        assert_eq!(flags.quic_receive_window, 33_554_432);

        let dumped = cfg.dump();
        let reloaded = TomlConfigLoader::new_from_str(&dumped).unwrap();
        assert_eq!(reloaded.get_flags(), flags);
    }

    fn rejects_removed_fec_options() {
        for option in [
            "quic_datagram_fec_parity",
            "quic_datagram_alternate_path_parity",
        ] {
            let error =
                TomlConfigLoader::new_from_str(&format!("[flags]\n{option} = 0\n")).unwrap_err();
            assert!(format!("{error:#}").contains(&format!("\"flags.{option}\" was removed")));
        }
    }

    fn rejects_invalid_l2_flags() {
        for (key, value) in [
            ("fdb_capacity", "0"),
            ("fdb_capacity", "1048577"),
            ("fdb_age", "0"),
            ("fdb_age", "86401"),
        ] {
            let err =
                TomlConfigLoader::new_from_str(&format!("[l2]\n{key} = {value}\n")).unwrap_err();
            assert!(
                err.to_string().contains(key),
                "expected error for {key}={value}, got {err}"
            );
        }
    }

    fn dump_preserves_flags_that_differ_from_lowertier_defaults() {
        let cfg = TomlConfigLoader::default();
        let mut flags = gen_default_flags();
        flags.dev_name = "lt_test".to_string();
        flags.disable_tcp_hole_punching = true;
        flags.disable_sym_hole_punching = true;
        flags.threads = 1;
        flags.bind_device = false;
        flags.enable_ipv6 = false;
        flags.relay_config_mut().transit_networks = ("".to_string())
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        flags.mtu = 0;
        flags.socket_mark = Some(0);
        cfg.set_flags(flags);

        let dumped = cfg.dump();

        assert!(dumped.contains("name = \"lt_test\""));
        assert!(dumped.contains("tcp_punch = false"));
        assert!(dumped.contains("symmetric_punch = false"));
        assert!(dumped.contains("threads = 1"));
        assert!(dumped.contains("bind_device = false"));
        assert!(dumped.contains("ipv6 = false"));
        assert!(dumped.contains("mtu = 0"));
        assert!(dumped.contains("socket_mark = 0"));

        let reloaded = TomlConfigLoader::new_from_str(&dumped).unwrap();
        let reloaded_flags = reloaded.get_flags();
        assert_eq!(reloaded_flags.dev_name, "lt_test");
        assert!(reloaded_flags.disable_tcp_hole_punching);
        assert!(reloaded_flags.disable_sym_hole_punching);
        assert_eq!(reloaded_flags.threads, 1);
        assert!(!reloaded_flags.bind_device);
        assert!(!reloaded_flags.enable_ipv6);
        assert!(reloaded_flags.relay_config().transit_networks.is_empty());
        assert_eq!(reloaded_flags.mtu, 0);
        assert_eq!(reloaded_flags.socket_mark, Some(0));
    }

    #[test]
    fn test_stun_servers_config() {
        let config = TomlConfigLoader::default();
        let stun_servers = config.get_stun_servers();
        assert!(stun_servers.is_none());

        // Test setting custom stun servers
        let custom_servers = vec!["txt:stun.example.invalid".to_string()];
        config.set_stun_servers(Some(custom_servers.clone()));

        let retrieved_servers = config.get_stun_servers();
        assert_eq!(retrieved_servers.unwrap(), custom_servers);
        test_stun_servers_toml_parsing();
    }

    fn test_stun_servers_toml_parsing() {
        let config_str = r#"
[node]
instance_name = "test"

[nat]
stun = ["stun.l.google.com:19302", "stun1.l.google.com:19302", "txt:stun.example.invalid"]
stun_tcp = ["192.0.2.1:3478"]
"#;

        let config = TomlConfigLoader::new_from_str(config_str).unwrap();
        let stun_servers = config.get_stun_servers().unwrap();

        assert_eq!(stun_servers.len(), 3);
        assert_eq!(stun_servers[0], "stun.l.google.com:19302");
        assert_eq!(stun_servers[1], "stun1.l.google.com:19302");
        assert_eq!(stun_servers[2], "txt:stun.example.invalid");
        assert_eq!(
            config.get_tcp_stun_servers().unwrap(),
            vec!["192.0.2.1:3478"]
        );
        let reloaded = TomlConfigLoader::new_from_str(&config.dump()).unwrap();
        assert_eq!(
            reloaded.get_tcp_stun_servers(),
            config.get_tcp_stun_servers()
        );
    }

    #[test]
    fn configuration_cases_listeners() {
        userspace_proxy_addresses_round_trip_through_toml();
        test_parse_mapped_listener_urls_allows_wss_without_port();
        test_parse_mapped_listener_urls_allows_tcp_without_port();
        test_parse_mapped_listener_urls_requires_port_for_non_ip_scheme();
    }

    #[test]
    fn peer_notes_round_trip_and_reject_duplicates() {
        let text = r#"
[[note]]
peer = "a2V5LWE="
name = "build box"
text = "Rack 2"
"#;
        let config = TomlConfigLoader::new_from_str(text).unwrap();
        let reloaded = TomlConfigLoader::new_from_str(&config.dump()).unwrap();
        assert!(reloaded.dump().contains("Rack 2"), "{}", reloaded.dump());
        let duplicate = format!("{text}\n[[note]]\npeer = \"a2V5LWE=\"\n");
        assert!(TomlConfigLoader::new_from_str(&duplicate).is_err());
    }

    fn userspace_proxy_addresses_round_trip_through_toml() {
        let config = TomlConfigLoader::new_from_str(
            r#"
[proxy]
socks5 = "socks5://127.0.0.1:1055"
http = "http://localhost:1055"
"#,
        )
        .unwrap();

        assert_eq!(
            config.get_socks5_portal().unwrap().as_str(),
            "socks5://127.0.0.1:1055"
        );
        assert_eq!(
            config.get_outbound_http_proxy().unwrap().as_str(),
            "http://localhost:1055/"
        );

        let reloaded = TomlConfigLoader::new_from_str(&config.dump()).unwrap();
        assert_eq!(
            reloaded.get_outbound_http_proxy(),
            config.get_outbound_http_proxy()
        );
    }

    #[test]
    fn configuration_cases_credentials() {
        test_toml_credential_mode_omits_network_secret();
        test_toml_secure_mode_without_network_identity_uses_no_secret();
        credential_startup_rejects_a_mismatched_pinned_root();
        config_rejects_a_network_secret_with_a_credential_bundle();
        credential_identity_rejects_an_all_zero_root_fingerprint();
        secure_mode_from_toml_generates_a_key_pair();
    }

    fn test_toml_credential_mode_omits_network_secret() {
        for network_secret in ["", r#"secret = """#] {
            let result = TomlConfigLoader::new_from_str(&format!(
                r#"
[network]
name = "credential-network"
{network_secret}

[identity]
"#
            ));
            assert!(result.is_err());
        }
    }

    fn test_toml_secure_mode_without_network_identity_uses_no_secret() {
        let config = TomlConfigLoader::new_from_str(
            r#"

"#,
        )
        .unwrap();

        let identity = config.get_network_identity();
        assert_eq!(identity.network_name, "default");
        assert_eq!(identity.network_secret, None);
        assert!(identity.network_secret_digest.is_none());
    }

    fn credential_startup_rejects_a_mismatched_pinned_root() {
        let issuer =
            CredentialManager::new_with_network(None, "credential-network", Some("secret"));
        let (_, encoded_bundle) = issuer
            .generate_credential_bundle(
                Vec::new(),
                false,
                Vec::new(),
                std::time::Duration::from_secs(3600),
                None,
                true,
            )
            .unwrap();
        let secure_mode = SecureModeConfig {
            enabled: true,
            local_private_key: None,
            local_public_key: None,
            credential_bundle: Some(encoded_bundle),
            credential_root_fingerprint: vec![7; 32],
            credential_certificate: Vec::new(),
        };

        assert!(process_secure_mode_cfg(secure_mode).is_err());
    }

    fn config_rejects_a_network_secret_with_a_credential_bundle() {
        let issuer = CredentialManager::new_with_network(None, "mixed-network", Some("secret"));
        let (_, encoded_bundle) = issuer
            .generate_credential_bundle(
                Vec::new(),
                false,
                Vec::new(),
                std::time::Duration::from_secs(3600),
                None,
                true,
            )
            .unwrap();
        let config = format!(
            r#"
[network]
name = "mixed-network"
secret = "network-secret"
credential = "{encoded_bundle}"
"#
        );

        assert!(TomlConfigLoader::new_from_str(&config).is_err());
    }

    fn credential_identity_rejects_an_all_zero_root_fingerprint() {
        assert!(
            NetworkIdentity::new_credential_with_root_fingerprint(
                "credential-network".to_owned(),
                &[0; 32],
            )
            .is_err()
        );
    }

    fn secure_mode_from_toml_generates_a_key_pair() {
        let private = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public = x25519_dalek::PublicKey::from(&private);
        let config = TomlConfigLoader::new_from_str(&format!(
            "[identity]\nprivate_key = \"{}\"\n",
            BASE64_STANDARD.encode(private.as_bytes())
        ))
        .unwrap();

        let secure_mode = config.get_secure_mode().unwrap();
        assert_eq!(
            secure_mode.local_public_key.as_deref(),
            Some(BASE64_STANDARD.encode(public.as_bytes()).as_str())
        );
        // The identity is written back in the public layout.
        assert!(config.dump().contains("[identity]"));
    }

    fn test_parse_mapped_listener_urls_allows_wss_without_port() {
        let parsed = parse_mapped_listener_urls(&["wss://example.com/path".to_string()]).unwrap();

        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].scheme(), "wss");
        assert_eq!(parsed[0].port(), None);
    }

    fn test_parse_mapped_listener_urls_allows_tcp_without_port() {
        let parsed = parse_mapped_listener_urls(&["h2://127.0.0.1".to_string()]).unwrap();

        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].scheme(), "h2");
        assert_eq!(parsed[0].port(), None);
    }

    fn test_parse_mapped_listener_urls_requires_port_for_non_ip_scheme() {
        let err = parse_mapped_listener_urls(&["https://peer-id".to_string()]).unwrap_err();

        assert!(err.to_string().contains("mapped listener port is missing"));
    }

    #[test]
    fn configuration_cases_acl() {
        test_acl_toml_rule_uses_defaults_for_omitted_fields();
        test_acl_toml_group_can_omit_declares_or_members();
    }

    fn test_acl_toml_rule_uses_defaults_for_omitted_fields() {
        use crate::proto::acl::{Action, ChainType, Protocol};

        let config_str = r#"
[[acl.acl_v1.chains]]
name = "subnet_proxy_protect"
chain_type = 3
enabled = true
default_action = 2

[[acl.acl_v1.chains.rules]]
name = "allow_my_devices"
priority = 1000
action = 1
source_ips = ["10.172.192.2/32"]
protocol = 5
enabled = true
"#;

        let config = TomlConfigLoader::new_from_str(config_str).unwrap();
        let acl = config.get_acl().unwrap();
        let acl_v1 = acl.acl_v1.unwrap();
        let chain = &acl_v1.chains[0];
        let rule = &chain.rules[0];

        assert_eq!(chain.chain_type, ChainType::Forward as i32);
        assert_eq!(chain.default_action, Action::Drop as i32);
        assert_eq!(rule.action, Action::Allow as i32);
        assert_eq!(rule.protocol, Protocol::Any as i32);
        assert_eq!(rule.source_ips, vec!["10.172.192.2/32"]);
        assert!(rule.ports.is_empty());
        assert!(rule.source_ports.is_empty());
        assert!(rule.destination_ips.is_empty());
        assert!(rule.source_groups.is_empty());
        assert!(rule.destination_groups.is_empty());
        assert_eq!(rule.rate_limit, 0);
        assert_eq!(rule.burst_limit, 0);
        assert!(!rule.stateful);
    }

    fn test_acl_toml_group_can_omit_declares_or_members() {
        let declares_only = r#"
[acl.acl_v1.group]

[[acl.acl_v1.group.declares]]
group_name = "admin"
group_secret = "admin-pw"
"#;
        let config = TomlConfigLoader::new_from_str(declares_only).unwrap();
        let group = config.get_acl().unwrap().acl_v1.unwrap().group.unwrap();
        assert_eq!(group.declares.len(), 1);
        assert!(group.members.is_empty());

        let members_only = r#"
[acl.acl_v1.group]
members = ["admin"]
"#;
        let config = TomlConfigLoader::new_from_str(members_only).unwrap();
        let group = config.get_acl().unwrap().acl_v1.unwrap().group.unwrap();
        assert!(group.declares.is_empty());
        assert_eq!(group.members, vec!["admin"]);
    }

    fn test_ipv6_public_addr_config_roundtrip() {
        let config = TomlConfigLoader::default();
        config.set_accept_delegated(true);
        config.set_delegate_pools(vec![
            DelegatePoolConfig {
                name: Some("wan-v6".into()),
                cidr: "2001:db8:100::/64".into(),
                prefix_len: Some(128),
                exclude: vec!["2001:db8:100::1/128".into()],
                auto: true,
                default_route: true,
                proxy_ndp: Some(true),
                proxy_arp: false,
                assignments: vec!["peerA=2001:db8:100::10/128".into()],
            },
            DelegatePoolConfig {
                name: Some("lan-v4".into()),
                cidr: "192.168.50.0/24".into(),
                prefix_len: Some(32),
                exclude: vec!["192.168.50.1/32".into()],
                auto: false,
                default_route: false,
                proxy_ndp: None,
                proxy_arp: true,
                assignments: vec!["peerA=192.168.50.10/32".into()],
            },
        ]);
        config
            .add_proxy_cidr("fd00:10::/64".parse().unwrap(), None)
            .unwrap();

        assert!(config.get_accept_delegated());
        assert_eq!(config.get_delegate_pools().len(), 2);

        let dumped = config.dump();
        let loaded = TomlConfigLoader::new_from_str(&dumped).unwrap();
        assert!(loaded.get_accept_delegated());
        assert_eq!(loaded.get_delegate_pools(), config.get_delegate_pools());
        assert_eq!(loaded.get_proxy_cidrs(), config.get_proxy_cidrs());
    }

    #[tokio::test]
    async fn full_example_test() {
        let config_str = r#"
[node]
instance_name = "default"
instance_id = "87ede5a2-9c3d-492d-9bbe-989b9d07e742"

[address]
ipv4 = "10.144.144.10"

[transport]
listen = ["h2://0.0.0.0:11010", "quic://0.0.0.0:11012"]

[routes]
manual = ["192.168.0.0/16"]

[network]
name = "default"
secret = "test-secret"

[[peer]]
uri = "h2://public.kkrainbow.top:11010"

[[peer]]
uri = "quic://192.168.94.33:11012"

[[export]]
cidr = "10.147.223.0/24"
allow = ["tcp", "udp", "icmp"]

[[export]]
cidr = "10.1.1.0/24"
allow = ["tcp", "icmp"]

[[forward]]
bind = "0.0.0.0:11011"
dest = "192.168.94.33:11011"
proto = "tcp"
"#;
        let ret = TomlConfigLoader::new_from_str(config_str);
        if let Err(e) = &ret {
            println!("{}", e);
        } else {
            println!("{:?}", ret.as_ref().unwrap());
        }
        assert!(ret.is_ok());

        let ret = ret.unwrap();
        assert_eq!("10.144.144.10/24", ret.get_ipv4().unwrap().to_string());

        assert_eq!(
            vec!["h2://0.0.0.0:11010", "quic://0.0.0.0:11012"],
            ret.get_listener_uris()
                .iter()
                .map(|u| u.to_string())
                .collect::<Vec<String>>()
        );

        assert_eq!(
            vec![PortForwardConfig {
                bind_addr: "0.0.0.0:11011".parse().unwrap(),
                dst_addr: "192.168.94.33:11011".parse().unwrap(),
                proto: "tcp".to_string(),
            }],
            ret.get_port_forwards()
        );
        println!("{}", ret.dump());
    }

    /// 配置文件环境变量解析功能的集成测试
    ///
    /// 测试范围：
    /// 1. 配置加载功能测试（环境变量替换、权限标记）
    /// 2. RPC API 安全测试（只读配置保护）
    /// 3. CLI 参数测试（--disable-env-parsing 开关）
    /// 4. 多实例隔离测试
    /// 5. 实际配置字段测试（network_secret、peer.uri 等）
    /// 配置加载功能测试（环境变量替换、权限标记）
    ///
    /// 验证：
    /// - 环境变量能正确替换到配置中
    /// - 包含环境变量的配置文件自动标记为只读和禁止删除
    #[tokio::test]
    async fn test_env_var_expansion_and_readonly_flag() {
        // 设置测试环境变量
        set_env_var("TEST_SECRET", "my-test-secret-123");
        set_env_var("TEST_NETWORK", "test-network");

        // 创建临时配置文件，包含环境变量占位符
        let mut temp_file = NamedTempFile::new().unwrap();
        let config_content = r#"
[node]
instance_name = "test-instance"

[network]
name = "${TEST_NETWORK}"
secret = "${TEST_SECRET}"
"#;
        temp_file.write_all(config_content.as_bytes()).unwrap();
        temp_file.flush().unwrap();

        let config_path = PathBuf::from(temp_file.path());

        // 加载配置（启用环境变量解析）
        let (config, control) = load_config_from_file(&config_path, None, &[])
            .await
            .unwrap();

        // 验证环境变量已被替换
        let network_identity = config.get_network_identity();
        assert_eq!(network_identity.network_name, "test-network");
        assert_eq!(
            network_identity.network_secret.as_ref().unwrap(),
            "my-test-secret-123"
        );

        // 验证权限标记：包含环境变量的配置应被标记为只读和禁止删除
        assert!(
            control.is_read_only(),
            "Config with env vars should be marked as READ_ONLY"
        );
        assert!(
            control.is_no_delete(),
            "Config with env vars should be marked as NO_DELETE"
        );

        // 清理环境变量
        remove_env_var("TEST_SECRET");
        remove_env_var("TEST_NETWORK");
    }

    /// RPC API 安全测试（只读配置保护）
    ///
    /// 验证：
    /// - 只读配置不会通过 RPC API 暴露给远程调用
    /// - 这需要测试 get_network_instance_config 拒绝返回只读配置
    ///
    /// 注：这个测试验证权限标记的正确设置，实际的 RPC API 保护已在
    /// `lowertier/src/rpc_service/instance_manage.rs` 中实现
    #[tokio::test]
    async fn test_readonly_config_api_protection() {
        set_env_var("API_TEST_SECRET", "secret-value");

        // 创建包含环境变量的配置
        let mut temp_file = NamedTempFile::new().unwrap();
        let config_content = r#"
[node]
instance_name = "api-test"

[network]
name = "api-network"
secret = "${API_TEST_SECRET}"
"#;
        temp_file.write_all(config_content.as_bytes()).unwrap();
        temp_file.flush().unwrap();

        let config_path = PathBuf::from(temp_file.path());

        // 加载配置
        let (_config, control) = load_config_from_file(&config_path, None, &[])
            .await
            .unwrap();

        // 验证只读标记已设置（这是 RPC API 保护的前提）
        assert!(
            control.is_read_only(),
            "Config should be marked as READ_ONLY for RPC protection"
        );
        assert!(
            control.permission.has_flag(ConfigFilePermission::READ_ONLY),
            "Permission flag should be set correctly"
        );

        remove_env_var("API_TEST_SECRET");
    }

    /// 多实例隔离测试
    ///
    /// 验证：
    /// - 不同实例可以使用不同的环境变量值
    /// - 环境变量在运行时被解析，支持动态切换
    #[tokio::test]
    async fn test_multiple_instances_with_different_env_vars() {
        // 实例1：使用第一组环境变量
        set_env_var("INSTANCE_SECRET", "instance1-secret");
        set_env_var("INSTANCE_NAME", "instance-one");

        let mut temp_file1 = NamedTempFile::new().unwrap();
        let config_content = r#"
[node]
instance_name = "${INSTANCE_NAME}"

[network]
name = "multi-test"
secret = "${INSTANCE_SECRET}"
"#;
        temp_file1.write_all(config_content.as_bytes()).unwrap();
        temp_file1.flush().unwrap();

        let config_path1 = PathBuf::from(temp_file1.path());
        let (config1, _) = load_config_from_file(&config_path1, None, &[])
            .await
            .unwrap();

        // 验证实例1的配置
        assert_eq!(config1.get_inst_name(), "instance-one");
        assert_eq!(
            config1
                .get_network_identity()
                .network_secret
                .as_ref()
                .unwrap(),
            "instance1-secret"
        );

        // 实例2：修改环境变量后加载同一模板
        set_env_var("INSTANCE_SECRET", "instance2-secret");
        set_env_var("INSTANCE_NAME", "instance-two");

        let mut temp_file2 = NamedTempFile::new().unwrap();
        temp_file2.write_all(config_content.as_bytes()).unwrap();
        temp_file2.flush().unwrap();

        let config_path2 = PathBuf::from(temp_file2.path());
        let (config2, _) = load_config_from_file(&config_path2, None, &[])
            .await
            .unwrap();

        // 验证实例2使用了不同的环境变量值
        assert_eq!(config2.get_inst_name(), "instance-two");
        assert_eq!(
            config2
                .get_network_identity()
                .network_secret
                .as_ref()
                .unwrap(),
            "instance2-secret"
        );

        // 验证两个实例的配置确实不同
        assert_ne!(config1.get_inst_name(), config2.get_inst_name());
        assert_ne!(
            config1.get_network_identity().network_secret,
            config2.get_network_identity().network_secret
        );

        // 清理
        remove_env_var("INSTANCE_SECRET");
        remove_env_var("INSTANCE_NAME");
    }

    /// 实际配置字段测试（network_secret、peer.uri 等）
    ///
    /// 验证：
    /// - network_secret 字段支持环境变量
    /// - peer.uri 字段支持环境变量
    /// - listeners 字段支持环境变量
    /// - 其他实际使用的配置字段
    #[tokio::test]
    async fn test_real_config_fields_expansion() {
        // 设置各种实际场景的环境变量
        set_env_var("LOWERTIER_TEST_SECRET", "production-secret-key");
        set_env_var("PEER_HOST", "peer.example.com");
        set_env_var("PEER_PORT", "11011");
        set_env_var("LISTEN_PORT", "11010");
        set_env_var("NETWORK_NAME", "prod-network");

        // 创建包含多个实际字段的完整配置
        let mut temp_file = NamedTempFile::new().unwrap();
        let config_content = r#"
[node]
instance_name = "production"

[address]
ipv4 = "10.144.144.1"

[transport]
listen = ["h2://0.0.0.0:${LISTEN_PORT}"]

[network]
name = "${NETWORK_NAME}"
secret = "${LOWERTIER_TEST_SECRET}"

[[peer]]
uri = "h2://${PEER_HOST}:${PEER_PORT}"
"#;
        temp_file.write_all(config_content.as_bytes()).unwrap();
        temp_file.flush().unwrap();

        let config_path = PathBuf::from(temp_file.path());

        let (config, control) = load_config_from_file(&config_path, None, &[])
            .await
            .unwrap();

        // 验证 network_identity 字段
        let identity = config.get_network_identity();
        assert_eq!(identity.network_name, "prod-network");
        assert_eq!(
            identity.network_secret.as_ref().unwrap(),
            "production-secret-key"
        );

        // 验证 listeners 字段
        let listeners = config.get_listener_uris();
        assert_eq!(listeners.len(), 1);
        assert_eq!(listeners[0].to_string(), "h2://0.0.0.0:11010");

        // 验证 peer 字段
        let peers = config.get_peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].uri.to_string(), "h2://peer.example.com:11011");

        // 验证配置被正确标记
        assert!(control.is_read_only());
        assert!(control.is_no_delete());

        // 清理环境变量
        remove_env_var("LOWERTIER_TEST_SECRET");
        remove_env_var("PEER_HOST");
        remove_env_var("PEER_PORT");
        remove_env_var("LISTEN_PORT");
        remove_env_var("NETWORK_NAME");
    }

    /// 带默认值的环境变量
    ///
    /// 验证：
    /// - ${VAR:-default} 语法在变量未定义时使用默认值
    #[tokio::test]
    async fn test_env_var_with_default_value() {
        // 确保变量未定义
        remove_env_var("UNDEFINED_PORT");
        remove_env_var("UNDEFINED_SECRET");

        let mut temp_file = NamedTempFile::new().unwrap();
        let config_content = r#"
[node]
instance_name = "default-test"

[transport]
listen = ["h2://0.0.0.0:${UNDEFINED_PORT:-11010}"]

[network]
name = "test"
secret = "${UNDEFINED_SECRET:-default-secret}"
"#;
        temp_file.write_all(config_content.as_bytes()).unwrap();
        temp_file.flush().unwrap();

        let config_path = PathBuf::from(temp_file.path());

        let (config, _) = load_config_from_file(&config_path, None, &[])
            .await
            .unwrap();

        // 验证使用了默认值
        assert_eq!(
            config
                .get_network_identity()
                .network_secret
                .as_ref()
                .unwrap(),
            "default-secret"
        );
        assert_eq!(
            config.get_listener_uris()[0].to_string(),
            "h2://0.0.0.0:11010"
        );
    }

    /// 环境变量未定义且无默认值的情况
    ///
    /// 验证：
    /// - 未定义的环境变量保持原样（shellexpand 的默认行为）
    #[tokio::test]
    async fn test_undefined_env_var_without_default() {
        remove_env_var("COMPLETELY_UNDEFINED");

        let mut temp_file = NamedTempFile::new().unwrap();
        let config_content = r#"
[node]
instance_name = "undefined-test"

[network]
name = "test"
secret = "${COMPLETELY_UNDEFINED}"
"#;
        temp_file.write_all(config_content.as_bytes()).unwrap();
        temp_file.flush().unwrap();

        let config_path = PathBuf::from(temp_file.path());
        let (config, control) = load_config_from_file(&config_path, None, &[])
            .await
            .unwrap();

        // 验证变量保持原样
        assert_eq!(
            config
                .get_network_identity()
                .network_secret
                .as_ref()
                .unwrap(),
            "${COMPLETELY_UNDEFINED}"
        );

        // 注意：由于没有实际替换发生，控制标记不应因环境变量而设置
        // 但会因为其他原因（如没有 config_dir）被标记为 NO_DELETE
        // 这里我们主要验证 NO_DELETE 标记的逻辑
        // 由于没有 config_dir，文件会被标记为 NO_DELETE，但不是因为环境变量
        assert!(control.is_no_delete());
    }

    /// 布尔类型环境变量
    ///
    /// 验证：
    /// - 布尔类型的环境变量能正确解析和反序列化
    /// - TOML 解析器能将字符串 "true"/"false" 转换为布尔值
    #[tokio::test]
    async fn test_boolean_type_env_vars() {
        // 设置布尔类型的环境变量
        set_env_var("ENABLE_DHCP", "true");
        set_env_var("ACCEPT_DNS", "false");
        set_env_var("ENABLE_IPV6", "true");

        let mut temp_file = NamedTempFile::new().unwrap();
        let config_content = r#"
[node]
instance_name = "bool-test"

[address]
dhcp = ${ENABLE_DHCP}

[network]
name = "test"
secret = "secret"

[tun]
ipv6 = ${ENABLE_IPV6}

[dns]
accept = ${ACCEPT_DNS}
"#;
        temp_file.write_all(config_content.as_bytes()).unwrap();
        temp_file.flush().unwrap();

        let config_path = PathBuf::from(temp_file.path());
        let (config, control) = load_config_from_file(&config_path, None, &[])
            .await
            .unwrap();

        // 验证布尔值被正确解析
        assert!(config.get_dhcp(), "dhcp should be true");

        let flags = config.get_flags();
        assert!(!flags.accept_dns, "accept_dns should be false");
        assert!(flags.enable_ipv6, "enable_ipv6 should be true");

        // 验证使用环境变量的配置被标记为只读
        assert!(control.is_read_only());
        assert!(control.is_no_delete());

        // 清理
        remove_env_var("ENABLE_DHCP");
        remove_env_var("ACCEPT_DNS");
        remove_env_var("ENABLE_IPV6");
    }

    /// 数字类型环境变量
    ///
    /// 验证：
    /// - 数字类型（整数、端口号）的环境变量能正确解析和反序列化
    /// - TOML 解析器能将字符串 "1380" 转换为整数
    #[tokio::test]
    async fn test_numeric_type_env_vars() {
        // 设置数字类型的环境变量
        set_env_var("MTU_VALUE", "1400");
        set_env_var("THREAD_COUNT", "4");

        let mut temp_file = NamedTempFile::new().unwrap();
        let config_content = r#"
[node]
instance_name = "numeric-test"
threads = ${THREAD_COUNT}

[network]
name = "test"
secret = "secret"

[tun]
mtu = ${MTU_VALUE}
"#;
        temp_file.write_all(config_content.as_bytes()).unwrap();
        temp_file.flush().unwrap();

        let config_path = PathBuf::from(temp_file.path());
        let (config, control) = load_config_from_file(&config_path, None, &[])
            .await
            .unwrap();

        // 验证数字值被正确解析
        let flags = config.get_flags();
        assert_eq!(flags.mtu, 1400, "mtu should be 1400");
        assert_eq!(flags.threads, 4, "threads should be 4");

        // 验证使用环境变量的配置被标记为只读
        assert!(control.is_read_only());
        assert!(control.is_no_delete());

        // 清理
        remove_env_var("MTU_VALUE");
        remove_env_var("THREAD_COUNT");
    }

    /// 混合类型环境变量
    ///
    /// 验证：
    /// - 字符串、布尔、数字类型的环境变量可以同时使用
    /// - 所有类型都能正确解析和反序列化
    /// - 模拟真实的复杂配置场景
    #[tokio::test]
    async fn test_mixed_type_env_vars() {
        // 设置不同类型的环境变量
        set_env_var("MIXED_SECRET", "mixed-secret-key");
        set_env_var("MIXED_NETWORK", "production");
        set_env_var("MIXED_DHCP", "true");
        set_env_var("MIXED_MTU", "1500");
        set_env_var("MIXED_ACCEPT_DNS", "true");
        set_env_var("MIXED_LISTEN_PORT", "12345");

        let mut temp_file = NamedTempFile::new().unwrap();
        let config_content = r#"
[node]
instance_name = "mixed-test"

[address]
ipv4 = "10.0.0.1"
dhcp = ${MIXED_DHCP}

[transport]
listen = ["h2://0.0.0.0:${MIXED_LISTEN_PORT}"]

[network]
name = "${MIXED_NETWORK}"
secret = "${MIXED_SECRET}"

[tun]
mtu = ${MIXED_MTU}

[dns]
accept = ${MIXED_ACCEPT_DNS}
"#;
        temp_file.write_all(config_content.as_bytes()).unwrap();
        temp_file.flush().unwrap();

        let config_path = PathBuf::from(temp_file.path());
        let (config, control) = load_config_from_file(&config_path, None, &[])
            .await
            .unwrap();

        // 验证字符串类型
        let identity = config.get_network_identity();
        assert_eq!(identity.network_name, "production");
        assert_eq!(
            identity.network_secret.as_ref().unwrap(),
            "mixed-secret-key"
        );

        // 验证布尔类型
        assert!(config.get_dhcp());

        let flags = config.get_flags();
        assert!(flags.accept_dns);

        // 验证数字类型
        assert_eq!(flags.mtu, 1500);

        // 验证 URL 中的端口号（数字）
        let listeners = config.get_listener_uris();
        assert_eq!(listeners.len(), 1);
        assert_eq!(listeners[0].to_string(), "h2://0.0.0.0:12345");

        // 验证配置被标记为只读
        assert!(control.is_read_only());
        assert!(control.is_no_delete());

        // 清理
        remove_env_var("MIXED_SECRET");
        remove_env_var("MIXED_NETWORK");
        remove_env_var("MIXED_DHCP");
        remove_env_var("MIXED_MTU");
        remove_env_var("MIXED_ACCEPT_DNS");
        remove_env_var("MIXED_LISTEN_PORT");
    }
}

#[cfg(test)]
mod protocol_memory_tests {
    use super::*;

    #[test]
    fn configuration_cases_protocols() {
        #[cfg(not(any(target_os = "ios", feature = "macos-ne")))]
        crate::common::global_ctx::tests::process_memory_configuration_cases();
        use crate::common::global_ctx::process_memory_limit;
        let mib = 1024_u64 * 1024;
        for (physical, expected) in [
            (0, 16),
            (512 * mib, 32),
            (8192 * mib, 512),
            (32768 * mib, 1024),
        ] {
            assert_eq!(
                process_memory_limit(physical, None, false),
                expected * mib as usize
            );
        }
        assert_eq!(
            process_memory_limit(8192 * mib, Some(12 * mib), false),
            12 * mib as usize
        );
        assert_eq!(
            process_memory_limit(0, Some(2048 * mib), false),
            2048 * mib as usize
        );
        assert_eq!(
            process_memory_limit(32768 * mib, None, true),
            16 * mib as usize
        );
        assert_eq!(
            process_memory_limit(0, Some(2048 * mib), true),
            16 * mib as usize
        );
        assert_eq!(
            process_memory_limit(0, Some(8 * mib), true),
            8 * mib as usize
        );
        assert!(TomlConfigLoader::new_from_str("[limits]\nmemory_bytes = 0\n").is_err());
        let config = TomlConfigLoader::new_from_str("[limits]\nmemory_bytes = 67108864\n").unwrap();
        assert_eq!(config.get_flags().memory_bytes(), Some(64 * mib));
        assert_eq!(
            TomlConfigLoader::new_from_str(&config.dump())
                .unwrap()
                .get_flags()
                .memory_bytes(),
            Some(64 * mib)
        );
        empty_protocol_allowlist_enables_current_transports();
        allowlist_rejects_typos_duplicates_and_disabled_default();
        disabled_listener_and_bootstrap_are_rejected_before_startup();
        allowlist_round_trips_through_config();
    }

    fn empty_protocol_allowlist_enables_current_transports() {
        let mut flags = gen_default_flags();
        for protocol in ["quic", "h2", "wss"] {
            assert!(transport_protocol_enabled(&flags, protocol));
        }
        for protocol in ["quic", "h2", "wss"] {
            flags.default_protocol = protocol.into();
            flags.enabled_protocols = vec![protocol.into()];
            validate_flags(&flags).unwrap();
            for other in ["quic", "h2", "wss"] {
                assert_eq!(transport_protocol_enabled(&flags, other), other == protocol);
            }
        }
    }
    fn allowlist_rejects_typos_duplicates_and_disabled_default() {
        let mut flags = gen_default_flags();
        for values in [
            vec!["udp"],
            vec!["QUIC"],
            vec!["quic", "quic"],
            vec!["h2"],
            vec!["tcp"],
        ] {
            flags.enabled_protocols = values.into_iter().map(String::from).collect();
            assert!(validate_flags(&flags).is_err());
        }
        flags.enabled_protocols = vec!["quic".into(), "h2".into()];
        validate_flags(&flags).unwrap();
    }
    fn disabled_listener_and_bootstrap_are_rejected_before_startup() {
        for prefix in [
            "listen = [\"h2://127.0.0.1:0\"]\n",
            "advertise = [\"wss://127.0.0.1:443\"]\n",
            "peer = [{ uri = \"wss://unresolved.invalid:443\" }]\n",
        ] {
            let text = if prefix.starts_with("peer") {
                format!("{prefix}[transport]\nprefer = \"quic\"\nprotocols = [\"quic\"]\n")
            } else {
                format!("[transport]\nprefer = \"quic\"\nprotocols = [\"quic\"]\n{prefix}")
            };
            let error = TomlConfigLoader::new_from_str(&text).unwrap_err();
            assert!(format!("{error:#}").contains("disabled by transport.protocols"));
        }
    }

    fn allowlist_round_trips_through_config() {
        let config = TomlConfigLoader::new_from_str(
            "[transport]\nprefer = \"wss\"\nprotocols = [\"wss\"]\n",
        )
        .unwrap();
        assert_eq!(config.get_flags().enabled_protocols, ["wss"]);
        let restored = TomlConfigLoader::new_from_str(&config.dump()).unwrap();
        assert_eq!(restored.get_flags().enabled_protocols, ["wss"]);
        let config = TomlConfigLoader::new_from_str(
            "[transport]\nprefer = \"h2\"\nprotocols = [\"h2\"]\nlisten = [\"h2://127.0.0.1:0\"]\n",
        )
        .unwrap();
        assert_eq!(config.get_flags().default_protocol, "h2");
        assert_eq!(config.get_flags().enabled_protocols, ["h2"]);
        let restored = TomlConfigLoader::new_from_str(&config.dump()).unwrap();
        assert_eq!(restored.get_listener_uris()[0].scheme(), "h2");
        for text in [
            "[transport]\nprefer = \"tcp\"\n",
            "[transport]\nlisten = [\"tcp://127.0.0.1:0\"]\n",
            "[[peer]]\nuri = \"tcp://127.0.0.1:11010\"\n",
        ] {
            assert!(TomlConfigLoader::new_from_str(text).is_err(), "{text}");
        }
    }
}

#[cfg(test)]
mod flag_codegen_tests {
    use super::*;
    use prost_reflect::{Kind, Value};

    #[test]
    fn generated_config_diff_matches_reflection_for_every_field() {
        let default_message = flags_to_dynamic_message(&gen_default_flags());
        let schema = default_message.descriptor();
        for field in schema.fields() {
            let mut values = vec![field.default_value()];
            let boundary_values = match field.kind() {
                Kind::Bool => vec![Value::Bool(false), Value::Bool(true)],
                Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => {
                    vec![Value::I32(i32::MIN), Value::I32(i32::MAX)]
                }
                Kind::Uint32 | Kind::Fixed32 => vec![Value::U32(u32::MAX)],
                Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => {
                    vec![Value::I64(i64::MIN), Value::I64(i64::MAX)]
                }
                Kind::Uint64 | Kind::Fixed64 => vec![Value::U64(u64::MAX)],
                Kind::String => vec![Value::String("modified \" value".into())],
                Kind::Enum(e) => e
                    .values()
                    .map(|v| Value::EnumNumber(v.number()))
                    .chain([Value::EnumNumber(i32::MAX)])
                    .collect(),
                Kind::Message(descriptor) => {
                    let mut message = prost_reflect::DynamicMessage::new(descriptor);
                    let fields: Vec<_> = message.descriptor().fields().collect();
                    for nested in fields {
                        if !nested.is_list() && nested.kind() == Kind::Uint64 {
                            message.set_field(&nested, Value::U64(u64::MAX));
                        }
                    }
                    vec![Value::Message(message)]
                }
                other => panic!("uncovered flag type {other:?}"),
            };
            if field.is_list() {
                values.push(Value::List(boundary_values));
            } else {
                values.extend(boundary_values);
            }
            for value in values {
                let mut message = default_message.clone();
                message.set_field(&field, value);
                let flags: Flags = message.transcode_to().unwrap();
                assert_eq!(
                    flags_diff_from_default(&flags),
                    reflected_flags_diff_from_default(&flags),
                    "{}",
                    field.full_name()
                );
            }
        }
        assert!(flags_diff_from_default(&gen_default_flags()).is_empty());
        assert_eq!(
            flags_diff_from_default(&Flags::default()),
            reflected_flags_diff_from_default(&Flags::default())
        );
    }

    #[test]
    fn typed_config_diff_preserves_zero_presence_and_explicit_false() {
        let mut flags = gen_default_flags();
        flags.socket_mark = Some(0);
        flags.enable_ipv6 = false;
        flags.mtu = 0;
        let result = flags_diff_from_default(&flags);
        assert_eq!(result.get("socket_mark"), Some(&serde_json::json!(0)));
        assert_eq!(result.get("enable_ipv6"), Some(&serde_json::json!(false)));
        assert_eq!(result.get("mtu"), Some(&serde_json::json!(0)));
        assert_eq!(result.len(), 3);
    }
}
