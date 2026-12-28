//! Public listener metadata and outbound overrides. Never serialize a listener config into a URL.
use super::control_config::{CamouflageConfig, DEFAULT_CAMOUFLAGE_SERVER_NAME};
use anyhow::{Result, ensure};
use url::Url;

pub(crate) fn validate_name(name: &str) -> Result<()> {
    ensure!(
        matches!(
            rustls::pki_types::ServerName::try_from(name),
            Ok(rustls::pki_types::ServerName::DnsName(_))
        ),
        "invalid destination SNI"
    );
    Ok(())
}
pub(crate) fn validate_host(host: &str) -> Result<()> {
    let authority = host.parse::<http::uri::Authority>()?;
    ensure!(
        !host.contains('@')
            && !authority.host().is_empty()
            && (authority.host() == host || authority.port_u16().is_some()),
        "invalid HTTP authority"
    );
    Ok(())
}
pub(crate) fn validate_path(path: &str) -> Result<()> {
    ensure!(
        path.starts_with('/')
            && path != "/"
            && path.len() <= 256
            && !path.contains(['?', '#', '\\'])
            && !path.chars().any(|c| c.is_whitespace() || c.is_control()),
        "camouflage.wss_path must be a non-root absolute URL path without a query"
    );
    let mut u = Url::parse("wss://localhost")?;
    u.set_path(path);
    ensure!(
        u.path() == path,
        "camouflage.wss_path must be URL encoded and normalized"
    );
    Ok(())
}

pub(crate) struct Destination {
    pub name: String,
    pub host: String,
    pub sni_routing: bool,
    pub webpki: bool,
}
impl Default for Destination {
    fn default() -> Self {
        Self {
            name: DEFAULT_CAMOUFLAGE_SERVER_NAME.into(),
            host: DEFAULT_CAMOUFLAGE_SERVER_NAME.into(),
            sni_routing: false,
            webpki: false,
        }
    }
}
impl Destination {
    pub fn parse(url: &Url) -> Result<Self> {
        if url.scheme() == "wss" && url.path() != "/" {
            validate_path(url.path())?;
        }
        let mut name = None;
        let mut host = None;
        let mut routing = None;
        let mut via = None;
        let mut webpki = false;
        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "sni" => {
                    validate_name(&v)?;
                    ensure!(name.replace(v.into_owned()).is_none(), "duplicate sni");
                }
                "host" => {
                    validate_host(&v)?;
                    ensure!(host.replace(v.into_owned()).is_none(), "duplicate host");
                }
                "sni_routing" => {
                    let b = match v.as_ref() {
                        "true" | "1" => true,
                        "false" | "0" => false,
                        _ => anyhow::bail!("invalid sni_routing"),
                    };
                    ensure!(routing.replace(b).is_none(), "duplicate sni_routing");
                }
                "webpki" => {
                    ensure!(v == "1" && !webpki, "invalid webpki");
                    webpki = true;
                }
                "via" => {
                    ensure!(
                        url.scheme() == "wss"
                            && matches!(v.to_ascii_lowercase().as_str(), "cdn" | "proxy")
                            && via.replace(true).is_none(),
                        "invalid via"
                    );
                }
                _ => {}
            }
        }
        let name = name.unwrap_or_else(|| {
            via.and_then(|_| crate::tunnel::stealth_tls::url_dns_host(url))
                .unwrap_or(DEFAULT_CAMOUFLAGE_SERVER_NAME)
                .to_owned()
        });
        Ok(Self {
            webpki,
            host: host.unwrap_or_else(|| name.clone()),
            name,
            sni_routing: routing.unwrap_or(false),
        })
    }
}

fn set(url: &mut Url, key: &str, value: Option<&str>) {
    let pairs: Vec<_> = url
        .query_pairs()
        .filter(|(k, _)| k != key)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    url.set_query(None);
    if !pairs.is_empty() {
        url.query_pairs_mut().extend_pairs(pairs);
    }
    if let Some(v) = value {
        url.query_pairs_mut().append_pair(key, v);
    }
}

pub(crate) fn public_url(mut url: Url) -> Option<Url> {
    if !matches!(url.scheme(), "h2" | "quic" | "wss") {
        return None;
    }
    url.set_password(None).ok()?;
    url.set_username("").ok()?;
    url.set_fragment(None);
    if url.scheme() != "wss" {
        url.set_path("");
    }
    let pairs: Vec<_> = url
        .query_pairs()
        .filter(|(k, _)| {
            matches!(
                k.as_ref(),
                "sni" | "host" | "sni_routing" | "via" | "lanes" | "webpki"
            )
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    url.set_query(None);
    if !pairs.is_empty() {
        url.query_pairs_mut().extend_pairs(pairs);
    }
    Destination::parse(&url).ok()?;
    Some(url)
}
impl CamouflageConfig {
    fn advertises_webpki(&self) -> bool {
        !self.tls_cert.is_empty() || (self.has_server_names() && !self.has_decoy())
    }
    pub(crate) fn punch_profile(&self) -> crate::proto::peer_rpc::PunchProfile {
        crate::proto::peer_rpc::PunchProfile {
            server_name: self.server_names.first().cloned().unwrap_or_default(),
            http_host: self.http_host.clone(),
            wss_path: self.websocket_path().into(),
            webpki: self.advertises_webpki(),
        }
    }
    pub(crate) fn advertise(&self, url: Url) -> Option<Url> {
        let mut u = public_url(url)?;
        if u.scheme() == "wss" && u.path() == "/" {
            u.set_path(self.websocket_path());
        }
        for (k, v) in [
            ("webpki", self.advertises_webpki().then_some("1")),
            ("sni", self.server_names.first().map(String::as_str)),
            (
                "host",
                (!self.http_host.is_empty()).then_some(self.http_host.as_str()),
            ),
            ("sni_routing", self.sni_routing.then_some("true")),
        ] {
            if let Some(v) = v
                && !u.query_pairs().any(|(key, _)| key == k)
            {
                set(&mut u, k, Some(v));
            }
        }
        Some(u)
    }
    pub(crate) fn override_url(&self, u: &mut Url, key: &str) {
        let Some(p) = self.peers.iter().find(|p| p.peer == key) else {
            return;
        };
        if let Some(port) = p.port {
            let _ = u.set_port(Some(port as u16));
        }
        if let Some(v) = &p.server_name {
            set(u, "sni", Some(v));
        }
        if let Some(v) = &p.http_host {
            set(u, "host", Some(v));
        }
        if let Some(v) = p.sni_routing {
            set(u, "sni_routing", Some(if v { "1" } else { "0" }));
        }
        if u.scheme() == "wss" {
            if let Some(v) = &p.wss_path {
                u.set_path(v);
            }
            if let Some(v) = p.via_cdn {
                set(u, "via", v.then_some("cdn"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::config::{ConfigLoader, TomlConfigLoader};
    #[test]
    fn advertised_metadata_is_public_and_independent_of_the_dialer() {
        let c = CamouflageConfig {
            server_names: vec!["relay.invalid".into()],
            http_host: "authority.invalid".into(),
            sni_routing: true,
            wss_path: "/relay".into(),
            admission_secret: "never-publish-me".into(),
            tls_key: "/private/key".into(),
            ..Default::default()
        };
        let url = c
            .advertise(
                "wss://user:password@192.0.2.1:11012/?via=cdn&token=secret#private"
                    .parse()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(
            url.as_str(),
            "wss://192.0.2.1:11012/relay?via=cdn&webpki=1&sni=relay.invalid&host=authority.invalid&sni_routing=true"
        );
        let d = Destination::parse(&url).unwrap();
        assert_eq!(d.name, "relay.invalid");
        assert!(d.sni_routing);
        let h = c
            .advertise(
                "h2://192.0.2.1:11012/private?sni=explicit.invalid"
                    .parse()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(h.path(), "");
        assert_eq!(Destination::parse(&h).unwrap().name, "explicit.invalid");
    }
    #[test]
    fn pinned_destination_replaces_advertised_fields() {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let raw = format!(
            r#"[[camouflage.peers]]
peer = "{key}"
port = 443
server_name = "challenges.cloudflare.com"
http_host = "authority.invalid"
wss_path = "/custom"
sni_routing = false
via_cdn = false
"#
        );
        let cfg = TomlConfigLoader::new_from_str(&raw).unwrap();
        let saved = cfg.dump();
        let cfg = TomlConfigLoader::new_from_str(&saved).unwrap();
        let flags = cfg.get_flags();
        let mut u: Url =
            "wss://192.0.2.3:11012/remote?sni=remote.invalid&via=cdn&sni_routing=1&lanes=2"
                .parse()
                .unwrap();
        let orig = u.clone();
        flags.camouflage_config().override_url(&mut u, "unknown");
        assert_eq!(u, orig);
        flags.camouflage_config().override_url(&mut u, key);
        assert_eq!(
            u.as_str(),
            "wss://192.0.2.3/custom?lanes=2&sni=challenges.cloudflare.com&host=authority.invalid&sni_routing=0"
        );
        for bad in [
            raw.repeat(2),
            raw.replace("443", "65536"),
            raw.replace("/custom", "/"),
            raw.replace(key, "bad"),
        ] {
            assert!(TomlConfigLoader::new_from_str(&bad).is_err());
        }
    }
}

#[cfg(test)]
#[test]
fn reject_ambiguous_transport_options() {
    for q in [
        "sni=bad%20name",
        "host=private@host",
        "host=test:99999",
        "sni_routing=maybe",
        "sni=a&sni=b",
        "webpki=0",
        "via=unknown",
    ] {
        let url = Url::parse(&format!("wss://192.0.2.2:443/?{q}")).unwrap();
        assert!(Destination::parse(&url).is_err(), "{q}");
    }
}

impl crate::proto::peer_rpc::PunchProfile {
    pub(crate) fn apply_to(&self, url: &mut Url) -> Result<()> {
        if !self.server_name.is_empty() {
            validate_name(&self.server_name)?;
            set(url, "sni", Some(&self.server_name));
        }
        if !self.http_host.is_empty() {
            validate_host(&self.http_host)?;
            set(url, "host", Some(&self.http_host));
        }
        if url.scheme() == "wss" {
            validate_path(&self.wss_path)?;
            url.set_path(&self.wss_path);
        }
        if self.webpki {
            set(url, "webpki", Some("1"));
        }
        Ok(())
    }
}
