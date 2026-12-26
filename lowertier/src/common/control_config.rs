use std::sync::LazyLock;

use base64::{Engine as _, prelude::BASE64_STANDARD};

use crate::common::config::Flags;
pub use crate::proto::common::{
    CamouflageConfig, DecoyUpstream, LimitsConfig, RelayConfig, RelayLinkCost, RelayPolicy,
    TransitPolicy,
};

// WSS accepts one serialized overlay packet up to this existing receive bound.
pub(crate) const MAX_TRANSIT_PACKET_BYTES: u64 = crate::tunnel::tcp_lanes::MAX_PENDING_BYTES as u64;

pub const DEFAULT_MAX_DIRECT_PEERS: u32 = 32;

impl Flags {
    pub(crate) fn memory_bytes(&self) -> Option<u64> {
        self.limits.as_ref().and_then(|limits| limits.memory_bytes)
    }

    pub fn receive_bps(&self) -> Option<u64> {
        self.limits.as_ref().and_then(|limits| limits.receive_bps)
    }

    pub fn max_direct_peers(&self) -> Option<u32> {
        self.limits
            .as_ref()
            .and_then(|limits| limits.max_direct_peers)
    }

    pub fn effective_max_direct_peers(&self) -> Option<u32> {
        match self.max_direct_peers() {
            Some(0) => None,
            Some(limit) => Some(limit),
            None => Some(DEFAULT_MAX_DIRECT_PEERS),
        }
    }
    pub fn relay_config(&self) -> &RelayConfig {
        static DEFAULT: LazyLock<RelayConfig> = LazyLock::new(RelayConfig::default);
        self.relay.as_ref().unwrap_or(&DEFAULT)
    }

    pub fn relay_config_mut(&mut self) -> &mut RelayConfig {
        self.relay.get_or_insert_with(RelayConfig::default)
    }

    pub fn camouflage_config(&self) -> &CamouflageConfig {
        static DEFAULT: LazyLock<CamouflageConfig> = LazyLock::new(CamouflageConfig::default);
        self.camouflage.as_ref().unwrap_or(&DEFAULT)
    }

    pub fn camouflage_config_mut(&mut self) -> &mut CamouflageConfig {
        self.camouflage
            .get_or_insert_with(CamouflageConfig::default)
    }
}

pub fn peer_key(value: &str) -> anyhow::Result<[u8; 32]> {
    BASE64_STANDARD
        .decode(value)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("peer public key must contain 32 bytes"))
}

impl RelayConfig {
    pub(crate) fn validate_local_key(&self, local_key: Option<&str>) -> anyhow::Result<()> {
        let Some(local_key) = local_key else {
            return Ok(());
        };
        let local_key = peer_key(local_key)?;
        for link in &self.link_cost {
            anyhow::ensure!(
                peer_key(&link.peer)? != local_key,
                "relay.link_cost cannot reference the local peer key"
            );
        }
        Ok(())
    }
    pub fn can_use_relays(&self) -> bool {
        self.use_relays.unwrap_or(true)
    }

    pub fn probe_interval(&self) -> u64 {
        self.probe_interval_seconds.unwrap_or(30)
    }

    pub fn permits_foreign_network(&self, name: &str) -> bool {
        self.transit_networks
            .iter()
            .any(|pattern| wildmatch::WildMatch::new(pattern).matches(name))
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.link_cost.len() <= 256,
            "relay.link_cost permits 256 entries"
        );
        RelayPolicy::try_from(self.policy)?;
        TransitPolicy::try_from(self.transit)?;
        anyhow::ensure!(
            self.policy() != RelayPolicy::Goodput || self.probe_budget_bps > 0,
            "relay.policy=goodput requires a positive relay.probe_budget_bps"
        );
        if self.probe_budget_bps > 0 {
            anyhow::ensure!(
                (1..=300).contains(&self.probe_interval()),
                "relay.probe_interval_seconds must be between 1 and 300"
            );
        }
        if let Some(bits) = self.transit_bps_limit {
            anyhow::ensure!(bits > 0, "relay.transit_bps_limit must be positive");
        }
        if let Some(burst) = self.transit_burst_bytes {
            anyhow::ensure!(
                self.transit_bps_limit.is_some()
                    && burst >= MAX_TRANSIT_PACKET_BYTES
                    && burst <= u64::MAX / 8,
                "relay.transit_burst_bytes requires a limit and at least {MAX_TRANSIT_PACKET_BYTES} bytes for a maximum frame"
            );
        }
        for (index, link) in self.link_cost.iter().enumerate() {
            peer_key(&link.peer)?;
            anyhow::ensure!(
                link.bias_ms <= i32::MAX as u32,
                "relay.link_cost.bias_ms exceeds the route cost range"
            );
            anyhow::ensure!(
                !self.link_cost[..index]
                    .iter()
                    .any(|entry| entry.peer == link.peer),
                "duplicate relay.link_cost peer"
            );
        }
        anyhow::ensure!(
            self.transit_networks
                .iter()
                .all(|name| !name.is_empty() && !name.contains(char::is_whitespace)),
            "relay.transit_networks must contain nonempty network name patterns"
        );
        Ok(())
    }
}

pub const DEFAULT_CAMOUFLAGE_SERVER_NAME: &str = "challenges.cloudflare.com";
pub const DEFAULT_CAMOUFLAGE_DECOY_UPSTREAM: &str = "challenges.cloudflare.com:443";

impl CamouflageConfig {
    pub fn set_decoy_upstream(&mut self, address: String) {
        self.decoy_upstream = Some(DecoyUpstream {
            tcp: address.clone(),
            udp: address,
        });
    }

    pub fn tcp_decoy(&self) -> &str {
        self.decoy_upstream
            .as_ref()
            .map_or("", |upstream| upstream.tcp.as_str())
    }

    pub fn udp_decoy(&self) -> &str {
        self.decoy_upstream
            .as_ref()
            .map_or("", |upstream| upstream.udp.as_str())
    }

    pub fn has_decoy(&self) -> bool {
        !self.tcp_decoy().is_empty() || !self.udp_decoy().is_empty()
    }

    pub fn has_server_names(&self) -> bool {
        !self.server_names.is_empty()
    }

    /// Return whether default decoy forwarding applies when no decoy or TLS site is configured.
    pub fn uses_default_decoy(&self) -> bool {
        self.website_root.is_empty()
            && self.tls_cert.is_empty()
            && self.tls_key.is_empty()
            && !self.has_decoy()
            && !self.has_server_names()
    }

    /// Return configured SNI names, defaulting to `challenges.cloudflare.com` so TLS SNI is always required.
    pub fn effective_server_names(&self) -> Vec<String> {
        if self.has_server_names() {
            self.server_names.clone()
        } else {
            vec![DEFAULT_CAMOUFLAGE_SERVER_NAME.to_owned()]
        }
    }

    /// Return the configured peer SNI or the default camouflage SNI (`challenges.cloudflare.com`).
    pub fn effective_server_name_for(&self, remote: std::net::IpAddr) -> &str {
        self.server_name_for(remote)
            .unwrap_or(DEFAULT_CAMOUFLAGE_SERVER_NAME)
    }

    /// Return the configured TCP decoy upstream or the default upstream when permitted.
    pub fn effective_tcp_decoy(&self, allow_default: bool) -> &str {
        let configured = self.tcp_decoy();
        if !configured.is_empty() {
            configured
        } else if allow_default && self.uses_default_decoy() {
            DEFAULT_CAMOUFLAGE_DECOY_UPSTREAM
        } else {
            ""
        }
    }

    /// Return the configured UDP decoy upstream or the default upstream when permitted.
    pub fn effective_udp_decoy(&self, allow_default: bool) -> &str {
        let configured = self.udp_decoy();
        if !configured.is_empty() {
            configured
        } else if allow_default && self.uses_default_decoy() {
            DEFAULT_CAMOUFLAGE_DECOY_UPSTREAM
        } else {
            ""
        }
    }

    /// The server name a client presents to `remote`. One destination always gets the same
    /// name, so its SNI, HTTP authority, and certificate agree across reconnects; different
    /// destinations spread across the list.
    pub fn server_name_for(&self, remote: std::net::IpAddr) -> Option<&str> {
        use std::hash::{Hash as _, Hasher as _};
        match self.server_names.len() {
            0 => None,
            1 => Some(&self.server_names[0]),
            count => {
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                remote.hash(&mut hasher);
                Some(&self.server_names[(hasher.finish() % count as u64) as usize])
            }
        }
    }

    /// Whether a TLS server name from a client is one of the configured names.
    pub fn serves_name(&self, name: &str) -> bool {
        self.server_names
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(name))
    }

    pub fn websocket_path(&self) -> &str {
        if self.wss_path.is_empty() {
            "/ws"
        } else {
            &self.wss_path
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        self.validate_with_network_secret(false)
    }

    /// Validate camouflage configuration, allowing decoy forwarding to reuse `network.secret`.
    pub fn validate_with_network_secret(&self, has_network_secret: bool) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.tls_cert.is_empty() == self.tls_key.is_empty(),
            "camouflage.tls_cert and camouflage.tls_key must be configured together"
        );
        anyhow::ensure!(
            self.tls_cert.is_empty() || self.has_server_names(),
            "camouflage.server_names is required with a TLS certificate"
        );
        anyhow::ensure!(
            !self.sni_routing || self.has_decoy(),
            "camouflage.sni_routing requires camouflage.decoy_upstream"
        );
        anyhow::ensure!(
            !self.has_server_names() || !self.website_root.is_empty() || self.has_decoy(),
            "camouflage.website_root is required with camouflage.server_names"
        );
        anyhow::ensure!(
            self.server_names.len() <= 64,
            "camouflage.server_names permits 64 names"
        );
        for (index, name) in self.server_names.iter().enumerate() {
            anyhow::ensure!(
                rustls::pki_types::ServerName::try_from(name.as_str()).is_ok_and(
                    |parsed| matches!(parsed, rustls::pki_types::ServerName::DnsName(_))
                ),
                "camouflage.server_names: {name:?} is not a DNS name"
            );
            anyhow::ensure!(
                !self.server_names[..index]
                    .iter()
                    .any(|other| other.eq_ignore_ascii_case(name)),
                "camouflage.server_names lists {name:?} twice"
            );
        }
        let path = self.websocket_path();
        anyhow::ensure!(
            path.starts_with('/')
                && path != "/"
                && path.len() <= 256
                && !path.contains(['?', '#'])
                && !path.chars().any(|c| c.is_whitespace() || c.is_control()),
            "camouflage.wss_path must be a non-root absolute URL path without a query, for example /ws or /assets/live"
        );
        anyhow::ensure!(
            self.admission_secret.is_empty() || self.admission_secret.len() >= 16,
            "camouflage.admission_secret must contain at least 16 bytes"
        );
        if self.has_decoy() {
            let valid_secret = self.admission_secret.len() >= 16
                || (self.admission_secret.is_empty() && has_network_secret);
            anyhow::ensure!(
                valid_secret,
                "camouflage.decoy_upstream requires camouflage.admission_secret"
            );
            for address in [self.tcp_decoy(), self.udp_decoy()]
                .into_iter()
                .filter(|address| !address.is_empty())
            {
                let endpoint = url::Url::parse(&format!("tcp://{address}"))?;
                anyhow::ensure!(
                    endpoint.port().is_some()
                        && endpoint.username().is_empty()
                        && endpoint.password().is_none()
                        && endpoint.query().is_none()
                        && endpoint.fragment().is_none()
                        && matches!(endpoint.path(), "" | "/"),
                    "camouflage.decoy_upstream must contain only a host and port"
                );
            }
        }
        anyhow::ensure!(
            self.website_root.is_empty() || std::path::Path::new(&self.website_root).is_dir(),
            "camouflage.website_root must be an existing directory"
        );
        if !self.http_host.is_empty() {
            self.http_host.parse::<http::uri::Authority>()?;
        }
        for cidr in &self.trusted_proxy_cidrs {
            cidr.parse::<cidr::IpCidr>()?;
        }
        anyhow::ensure!(
            self.trusted_proxy_cidrs.len() <= 64,
            "camouflage.trusted_proxy_cidrs permits at most 64 entries"
        );
        Ok(())
    }
}

pub(crate) fn validate_camouflage_listeners(
    flags: &Flags,
    listeners: &[url::Url],
) -> anyhow::Result<()> {
    for listener in listeners {
        if matches!(listener.scheme(), "wss" | "h2" | "quic") {
            crate::tunnel::tcp_lanes::requested(listener)?;
        }
        let address = match listener.scheme() {
            "h2" => flags.camouflage_config().tcp_decoy(),
            "quic" => flags.camouflage_config().udp_decoy(),
            _ => continue,
        };
        if address.is_empty() {
            continue;
        }
        let upstream = url::Url::parse(&format!("tcp://{address}"))?;
        let same_host = upstream.host_str() == listener.host_str()
            || (listener.host_str().is_some_and(|host| {
                host.parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_unspecified())
            }) && upstream.host_str().is_some_and(|host| {
                host == "localhost"
                    || host
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            }));
        anyhow::ensure!(
            !(same_host && upstream.port() == listener.port()),
            "camouflage.decoy_upstream cannot forward to its own listener"
        );
    }
    Ok(())
}

impl std::fmt::Debug for CamouflageConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CamouflageConfig")
            .field("server_names", &self.server_names)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("admission_secret", &"[REDACTED]")
            .field("website_root", &self.website_root)
            .field("decoy_upstream", &self.decoy_upstream)
            .field("sni_routing", &self.sni_routing)
            .field("wss_path", &self.wss_path)
            .field("http_host", &self.http_host)
            .field("trusted_proxy_cidrs", &self.trusted_proxy_cidrs)
            .finish()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) fn rejects_legacy_control_keys_with_replacement_names() {
        let error = crate::common::config::TomlConfigLoader::new_from_str(
            "[flags]\nlatency_first = true\n",
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("relay.policy"), "{error:#}");
        use crate::common::config::ConfigLoader;
        let config = crate::common::config::TomlConfigLoader::new_from_str(
            r#"
[relay]
policy = "latency"
use_relays = false
transit = "deny"
transit_networks = ["foreign-*"]
transit_bps_limit = 1
transit_burst_bytes = 262144
[limits]
receive_bps = 7
max_direct_peers = 16
[camouflage]
wss_path = "/vpn"
http_host = "example.test"
trusted_proxy_cidrs = ["127.0.0.1/32"]
"#,
        )
        .unwrap();
        let flags = config.get_flags();
        assert_eq!(flags.relay_config().policy(), super::RelayPolicy::Latency);
        assert!(!flags.relay_config().can_use_relays());
        assert_eq!(flags.relay_config().transit(), super::TransitPolicy::Deny);
        assert_eq!(flags.relay_config().transit_bps_limit, Some(1));
        assert_eq!(flags.receive_bps(), Some(7));
        assert_eq!(flags.max_direct_peers(), Some(16));
        assert_eq!(flags.effective_max_direct_peers(), Some(16));
        let mut unlimited = flags.clone();
        unlimited.limits.as_mut().unwrap().max_direct_peers = Some(0);
        assert_eq!(unlimited.effective_max_direct_peers(), None);
        let mut defaulted = flags.clone();
        defaulted.limits.as_mut().unwrap().max_direct_peers = None;
        assert_eq!(
            defaulted.effective_max_direct_peers(),
            Some(super::DEFAULT_MAX_DIRECT_PEERS)
        );
        assert_eq!(flags.camouflage_config().websocket_path(), "/vpn");
        let reloaded =
            crate::common::config::TomlConfigLoader::new_from_str(&config.dump()).unwrap();
        assert_eq!(reloaded.get_flags(), flags);
    }

    #[test]
    fn default_camouflage_and_network_secret_validation() {
        use crate::common::config::{ConfigLoader, TomlConfigLoader};

        let plain = super::CamouflageConfig::default();
        assert!(plain.uses_default_decoy());
        assert_eq!(
            plain.effective_server_names(),
            vec![super::DEFAULT_CAMOUFLAGE_SERVER_NAME.to_owned()]
        );
        assert_eq!(
            plain.effective_server_name_for("10.0.0.1".parse().unwrap()),
            super::DEFAULT_CAMOUFLAGE_SERVER_NAME
        );
        assert_eq!(
            plain.effective_tcp_decoy(true),
            super::DEFAULT_CAMOUFLAGE_DECOY_UPSTREAM
        );
        assert_eq!(
            plain.effective_udp_decoy(true),
            super::DEFAULT_CAMOUFLAGE_DECOY_UPSTREAM
        );
        assert_eq!(plain.effective_tcp_decoy(false), "");
        assert_eq!(plain.effective_udp_decoy(false), "");

        let website = super::CamouflageConfig {
            website_root: "/var/www/lowertier".to_owned(),
            ..Default::default()
        };
        assert!(!website.uses_default_decoy());
        assert_eq!(
            website.effective_server_names(),
            vec![super::DEFAULT_CAMOUFLAGE_SERVER_NAME.to_owned()]
        );
        assert_eq!(website.effective_tcp_decoy(true), "");
        assert_eq!(website.effective_udp_decoy(true), "");

        let root_ws_path = super::CamouflageConfig {
            wss_path: "/".to_owned(),
            ..Default::default()
        };
        assert!(root_ws_path.validate_with_network_secret(true).is_err());
        assert_eq!(
            website.effective_server_name_for("10.0.0.1".parse().unwrap()),
            super::DEFAULT_CAMOUFLAGE_SERVER_NAME
        );

        let mut decoy_only = super::CamouflageConfig::default();
        decoy_only.set_decoy_upstream(super::DEFAULT_CAMOUFLAGE_DECOY_UPSTREAM.to_owned());
        assert!(decoy_only.validate_with_network_secret(true).is_ok());
        assert!(decoy_only.validate_with_network_secret(false).is_err());

        let loaded = TomlConfigLoader::new_from_str(
            r#"
[network]
name = "mesh"
secret = "0123456789abcdef"

[camouflage.decoy_upstream]
tcp = "127.0.0.1:443"
udp = "127.0.0.1:443"
"#,
        )
        .unwrap();
        assert_eq!(
            loaded.get_flags().camouflage_config().tcp_decoy(),
            "127.0.0.1:443"
        );
    }
}
