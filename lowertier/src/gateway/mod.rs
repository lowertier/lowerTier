use arc_swap::ArcSwap;
use prefix_trie::PrefixMap;
use std::sync::Arc;
use tokio_util::task::AbortOnDropHandle;

use crate::common::{config::ProxyNetworkConfig, global_ctx::ArcGlobalCtx};

pub mod icmp_proxy;
pub mod ip_reassembler;
pub mod tcp_proxy;
#[cfg(feature = "smoltcp")]
pub mod tokio_smoltcp;
pub mod udp_proxy;

#[cfg(feature = "socks5")]
pub mod fast_socks5;
#[cfg(feature = "socks5")]
pub mod http_proxy;
#[cfg(feature = "socks5")]
pub mod socks5;

pub(crate) mod transport_proxy;

#[derive(Debug, Default, PartialEq, Eq)]
struct CidrMappings {
    v4: PrefixMap<cidr::Ipv4Cidr, cidr::Ipv4Cidr>,
    v6: PrefixMap<cidr::Ipv6Cidr, cidr::Ipv6Cidr>,
}

fn cidr_mappings(cidrs: &[ProxyNetworkConfig]) -> CidrMappings {
    let mut v4 = PrefixMap::new();
    let mut v6 = PrefixMap::new();
    for entry in cidrs {
        match (entry.cidr, entry.mapped_cidr.unwrap_or(entry.cidr)) {
            (cidr::IpCidr::V4(real), cidr::IpCidr::V4(mapped)) => {
                if let Some(existing_real) = v4.get_mut(&mapped) {
                    if mapped != real {
                        *existing_real = real;
                    }
                } else {
                    v4.insert(mapped, real);
                }
            }
            (cidr::IpCidr::V6(real), cidr::IpCidr::V6(mapped)) => {
                if let Some(existing_real) = v6.get_mut(&mapped) {
                    if mapped != real {
                        *existing_real = real;
                    }
                } else {
                    v6.insert(mapped, real);
                }
            }
            _ => {}
        }
    }
    CidrMappings { v4, v6 }
}

#[derive(Debug)]
pub(crate) struct CidrSet {
    cidr_set: Arc<ArcSwap<CidrMappings>>,
    _updater: AbortOnDropHandle<()>,
}

impl CidrSet {
    pub fn new(global_ctx: ArcGlobalCtx) -> Arc<Self> {
        global_ctx
            .proxy_cidrs
            .get_or_init(|| {
                let mut config_rx = global_ctx.config.config_watch();
                let mut last_cidrs = global_ctx.config.get_proxy_cidrs();
                let cidr_set = Arc::new(ArcSwap::from_pointee(cidr_mappings(&last_cidrs)));
                let snapshot = cidr_set.clone();
                let context = Arc::downgrade(&global_ctx);
                let updater = tokio::spawn(async move {
                    while config_rx.changed().await.is_ok() {
                        let Some(context) = context.upgrade() else {
                            break;
                        };
                        let cidrs = context.config.get_proxy_cidrs();
                        if cidrs != last_cidrs {
                            snapshot.store(Arc::new(cidr_mappings(&cidrs)));
                            last_cidrs = cidrs;
                        }
                    }
                });
                Arc::new(Self {
                    cidr_set,
                    _updater: AbortOnDropHandle::new(updater),
                })
            })
            .clone()
    }

    pub fn contains_v4(&self, ipv4: std::net::Ipv4Addr, real_ip: &mut std::net::Ipv4Addr) -> bool {
        let s = self.cidr_set.load();
        if s.v4.is_empty() {
            return false;
        }
        let key = cidr::Ipv4Cidr::new(ipv4, 32).unwrap();
        if let Some((cidr, real_cidr)) = s.v4.get_lpm(&key) {
            if cidr != real_cidr {
                let origin_network_bits = real_cidr.first().address().to_bits();
                let network_mask = cidr.mask().to_bits();

                let mut converted_ip = ipv4.to_bits();
                converted_ip &= !network_mask;
                converted_ip |= origin_network_bits;

                *real_ip = std::net::Ipv4Addr::from(converted_ip);
            } else {
                *real_ip = ipv4;
            }
            return true;
        }
        false
    }

    #[allow(dead_code)]
    pub fn contains_v6(&self, ipv6: std::net::Ipv6Addr, real_ip: &mut std::net::Ipv6Addr) -> bool {
        let s = self.cidr_set.load();
        if s.v6.is_empty() {
            return false;
        }
        let key = cidr::Ipv6Cidr::new(ipv6, 128).unwrap();
        if let Some((cidr, real_cidr)) = s.v6.get_lpm(&key) {
            if cidr != real_cidr {
                let origin_network_bits = real_cidr.first().address().to_bits();
                let network_mask = cidr.mask().to_bits();
                let converted = (ipv6.to_bits() & !network_mask) | origin_network_bits;
                *real_ip = std::net::Ipv6Addr::from(converted);
            } else {
                *real_ip = ipv6;
            }
            return true;
        }
        false
    }

    pub fn is_empty(&self) -> bool {
        let s = self.cidr_set.load();
        s.v4.is_empty() && s.v6.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mappings_from_pairs(
        v4_pairs: impl IntoIterator<Item = (cidr::Ipv4Cidr, cidr::Ipv4Cidr)>,
        v6_pairs: impl IntoIterator<Item = (cidr::Ipv6Cidr, cidr::Ipv6Cidr)>,
    ) -> CidrMappings {
        CidrMappings {
            v4: PrefixMap::from_iter(v4_pairs),
            v6: PrefixMap::from_iter(v6_pairs),
        }
    }

    #[tokio::test]
    async fn cidr_mapping_snapshot_consistency() {
        let global_ctx = Arc::new(crate::common::global_ctx::GlobalCtx::new(
            crate::common::config::TomlConfigLoader::default(),
        ));
        let set = CidrSet::new(global_ctx);
        let mapped: cidr::Ipv4Cidr = "172.20.0.0/16".parse().unwrap();
        let old_real: cidr::Ipv4Cidr = "10.20.0.0/16".parse().unwrap();
        let new_real: cidr::Ipv4Cidr = "10.30.0.0/16".parse().unwrap();
        let v6_mapped: cidr::Ipv6Cidr = "fd20:1::/64".parse().unwrap();
        let v6_real: cidr::Ipv6Cidr = "fd10:1::/64".parse().unwrap();
        let cidrs = vec![
            ProxyNetworkConfig {
                cidr: old_real.into(),
                mapped_cidr: Some(mapped.into()),
                allow: None,
            },
            ProxyNetworkConfig {
                cidr: new_real.into(),
                mapped_cidr: Some(mapped.into()),
                allow: None,
            },
            ProxyNetworkConfig {
                cidr: mapped.into(),
                mapped_cidr: Some(mapped.into()),
                allow: None,
            },
            ProxyNetworkConfig {
                cidr: v6_real.into(),
                mapped_cidr: Some(v6_mapped.into()),
                allow: None,
            },
        ];
        assert_eq!(
            cidr_mappings(&cidrs),
            mappings_from_pairs([(mapped, new_real)], [(v6_mapped, v6_real)])
        );
        set.cidr_set.store(Arc::new(mappings_from_pairs(
            [(mapped, old_real)],
            [(v6_mapped, v6_real)],
        )));
        let old_snapshot = set.cidr_set.load_full();
        let mappings = set.cidr_set.clone();
        let writer = std::thread::spawn(move || {
            for index in 0..10_000 {
                let real = if index % 2 == 0 { old_real } else { new_real };
                mappings.store(Arc::new(mappings_from_pairs(
                    [(mapped, real)],
                    [(v6_mapped, v6_real)],
                )));
            }
        });
        let ip = "172.20.0.5".parse().unwrap();
        for _ in 0..10_000 {
            let mut real = ip;
            assert!(set.contains_v4(ip, &mut real));
            assert!(
                real == std::net::Ipv4Addr::new(10, 20, 0, 5)
                    || real == std::net::Ipv4Addr::new(10, 30, 0, 5)
            );
        }
        let v6_ip: std::net::Ipv6Addr = "fd20:1::42".parse().unwrap();
        let mut real_v6 = v6_ip;
        assert!(set.contains_v6(v6_ip, &mut real_v6));
        assert_eq!(real_v6, "fd10:1::42".parse::<std::net::Ipv6Addr>().unwrap());
        writer.join().unwrap();
        assert_eq!(old_snapshot.v4, PrefixMap::from_iter([(mapped, old_real)]));
    }

    #[tokio::test]
    async fn cidr_set_prefers_longest_prefix_match() {
        let global_ctx = Arc::new(crate::common::global_ctx::GlobalCtx::new(
            crate::common::config::TomlConfigLoader::default(),
        ));
        let set = CidrSet::new(global_ctx);

        let v4_broad_mapped: cidr::Ipv4Cidr = "172.20.0.0/16".parse().unwrap();
        let v4_broad_real: cidr::Ipv4Cidr = "10.20.0.0/16".parse().unwrap();
        let v4_specific_mapped: cidr::Ipv4Cidr = "172.20.5.0/24".parse().unwrap();
        let v4_specific_real: cidr::Ipv4Cidr = "10.99.5.0/24".parse().unwrap();
        let v4_host: cidr::Ipv4Cidr = "172.20.5.7/32".parse().unwrap();

        let v6_broad_mapped: cidr::Ipv6Cidr = "fd20:1::/48".parse().unwrap();
        let v6_broad_real: cidr::Ipv6Cidr = "fd10:1::/48".parse().unwrap();
        let v6_specific_mapped: cidr::Ipv6Cidr = "fd20:1:0:5::/64".parse().unwrap();
        let v6_specific_real: cidr::Ipv6Cidr = "fd99:1:0:5::/64".parse().unwrap();

        // Check both broad-first and specific-first insertion orders.
        for broad_first in [true, false] {
            let mut entries = vec![
                ProxyNetworkConfig {
                    cidr: v4_broad_real.into(),
                    mapped_cidr: Some(v4_broad_mapped.into()),
                    allow: None,
                },
                ProxyNetworkConfig {
                    cidr: v4_specific_real.into(),
                    mapped_cidr: Some(v4_specific_mapped.into()),
                    allow: None,
                },
                ProxyNetworkConfig {
                    cidr: v4_host.into(),
                    mapped_cidr: None,
                    allow: None,
                },
                ProxyNetworkConfig {
                    cidr: v6_broad_real.into(),
                    mapped_cidr: Some(v6_broad_mapped.into()),
                    allow: None,
                },
                ProxyNetworkConfig {
                    cidr: v6_specific_real.into(),
                    mapped_cidr: Some(v6_specific_mapped.into()),
                    allow: None,
                },
            ];
            if !broad_first {
                entries.reverse();
            }
            set.cidr_set.store(Arc::new(cidr_mappings(&entries)));
            assert!(!set.is_empty());

            // IPv4 /24 beats /16, /32 beats /24, /16 catches the rest, unmatched returns false.
            let mut out_v4 = std::net::Ipv4Addr::UNSPECIFIED;
            assert!(set.contains_v4(std::net::Ipv4Addr::new(172, 20, 5, 42), &mut out_v4));
            assert_eq!(out_v4, std::net::Ipv4Addr::new(10, 99, 5, 42));

            assert!(set.contains_v4(std::net::Ipv4Addr::new(172, 20, 5, 7), &mut out_v4));
            assert_eq!(out_v4, std::net::Ipv4Addr::new(172, 20, 5, 7));

            assert!(set.contains_v4(std::net::Ipv4Addr::new(172, 20, 6, 42), &mut out_v4));
            assert_eq!(out_v4, std::net::Ipv4Addr::new(10, 20, 6, 42));

            assert!(!set.contains_v4(std::net::Ipv4Addr::new(172, 21, 5, 42), &mut out_v4));

            // IPv6 /64 beats /48, /48 catches the rest, unmatched returns false.
            let mut out_v6 = std::net::Ipv6Addr::UNSPECIFIED;
            assert!(set.contains_v6("fd20:1:0:5::42".parse().unwrap(), &mut out_v6));
            assert_eq!(
                out_v6,
                "fd99:1:0:5::42".parse::<std::net::Ipv6Addr>().unwrap()
            );

            assert!(set.contains_v6("fd20:1:0:6::42".parse().unwrap(), &mut out_v6));
            assert_eq!(
                out_v6,
                "fd10:1:0:6::42".parse::<std::net::Ipv6Addr>().unwrap()
            );

            assert!(!set.contains_v6("fd20:1:1::1".parse().unwrap(), &mut out_v6));
        }
    }

    #[tokio::test]
    async fn proxy_protocols_share_initial_and_updated_cidr_mappings() {
        use crate::common::{
            config::{ConfigLoader, TomlConfigLoader},
            global_ctx::GlobalCtx,
        };

        let config = TomlConfigLoader::default();
        let mapped: cidr::IpCidr = "172.20.0.0/16".parse().unwrap();
        let real: cidr::IpCidr = "10.20.0.0/16".parse().unwrap();
        config.add_proxy_cidr(real, Some(mapped)).unwrap();
        let context = Arc::new(GlobalCtx::new(config));
        let tcp = CidrSet::new(context.clone());
        let udp = CidrSet::new(context.clone());
        assert!(Arc::ptr_eq(&tcp, &udp));
        let ip = "172.20.0.5".parse().unwrap();
        let mut translated = ip;
        assert!(tcp.contains_v4(ip, &mut translated));
        assert_eq!(
            translated,
            "10.20.0.5".parse::<std::net::Ipv4Addr>().unwrap()
        );

        let other = Arc::new(GlobalCtx::new(TomlConfigLoader::default()));
        let other_set = CidrSet::new(other);
        assert!(!Arc::ptr_eq(&tcp, &other_set));
        assert!(other_set.is_empty());

        context.config.clear_proxy_cidrs();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while !tcp.is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(udp.is_empty());
        let weak = Arc::downgrade(&context);
        drop(context);
        assert!(
            weak.upgrade().is_none(),
            "The updater must not retain the instance"
        );
    }
}
