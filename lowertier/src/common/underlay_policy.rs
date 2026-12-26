use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use anyhow::{Context, Result};
use cidr::IpCidr;

/// Selection, ranking, and deny rules for LowTier's local underlay interfaces and IP paths.
///
/// - `allowed_interfaces` is an optional ordered allowlist of outgoing interface names
///   (index 0 = highest priority rank). When empty, all non-denied interfaces are allowed
///   with the OS default route prioritized.
/// - `allowed_addresses` is an optional ordered allowlist of concrete local IPv4 and/or IPv6
///   bind addresses in priority rank order. IPv4 and IPv6 selections act independently:
///   configuring IPv4 address(es) locks IPv4 binding to those addresses while leaving IPv6
///   automatic unless IPv6 address(es) are also configured (and vice versa).
/// - CIDR rules apply symmetrically to local source addresses and remote destinations.
///   Interface names are exact matches so platform naming remains explicit and predictable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnderlayPolicy {
    allowed_interfaces: Vec<String>,
    allowed_addresses: Vec<IpAddr>,
    allowed_ipv4_addrs: Vec<Ipv4Addr>,
    allowed_ipv6_addrs: Vec<Ipv6Addr>,
    denied_interfaces: BTreeSet<String>,
    denied_cidrs: Vec<IpCidr>,
}

impl UnderlayPolicy {
    pub fn new(denied_interfaces: &[String], denied_cidrs: &[String]) -> Result<Self> {
        Self::with_rules(&[], &[], denied_interfaces, denied_cidrs)
    }

    pub fn with_allowed(
        allowed_interfaces: &[String],
        denied_interfaces: &[String],
        denied_cidrs: &[String],
    ) -> Result<Self> {
        Self::with_rules(allowed_interfaces, &[], denied_interfaces, denied_cidrs)
    }

    pub fn with_rules(
        allowed_interfaces: &[String],
        allowed_addresses: &[String],
        denied_interfaces: &[String],
        denied_cidrs: &[String],
    ) -> Result<Self> {
        let mut seen = BTreeSet::new();
        let mut allowed = Vec::with_capacity(allowed_interfaces.len());
        for name in allowed_interfaces {
            let trimmed = name.trim();
            anyhow::ensure!(
                !trimmed.is_empty(),
                "underlay.interfaces entries must be non-empty interface names"
            );
            anyhow::ensure!(
                seen.insert(trimmed.to_owned()),
                "duplicate underlay.interfaces entry {trimmed:?}"
            );
            allowed.push(trimmed.to_owned());
        }
        let denied_interfaces: BTreeSet<String> = denied_interfaces.iter().cloned().collect();
        for name in &allowed {
            anyhow::ensure!(
                !denied_interfaces.contains(name),
                "interface {name:?} cannot appear in both underlay.interfaces and underlay.deny_interfaces"
            );
        }
        let denied_cidrs = denied_cidrs
            .iter()
            .map(|rule| {
                IpCidr::from_str(rule)
                    .with_context(|| format!("invalid underlay deny CIDR: {rule}"))
            })
            .collect::<Result<Vec<_>>>()?;

        let mut seen_addrs = BTreeSet::new();
        let mut parsed_addrs = Vec::with_capacity(allowed_addresses.len());
        let mut allowed_ipv4_addrs = Vec::new();
        let mut allowed_ipv6_addrs = Vec::new();
        for raw in allowed_addresses {
            let trimmed = raw.trim();
            anyhow::ensure!(
                !trimmed.is_empty(),
                "underlay.addresses entries must be non-empty IPv4 or IPv6 addresses"
            );
            let addr = IpAddr::from_str(trimmed)
                .with_context(|| format!("invalid underlay.addresses IP address: {trimmed:?}"))?;
            anyhow::ensure!(
                !addr.is_unspecified() && !addr.is_multicast(),
                "underlay.addresses entry {addr} must be a unicast bind address"
            );
            if let IpAddr::V6(v6) = addr {
                anyhow::ensure!(
                    !v6.is_unicast_link_local(),
                    "underlay.addresses entry {addr} must not be a link-local IPv6 address"
                );
            }
            anyhow::ensure!(
                seen_addrs.insert(addr),
                "duplicate underlay.addresses entry {addr}"
            );
            if let Some(cidr) = denied_cidrs.iter().find(|cidr| match (cidr, addr) {
                (IpCidr::V4(cidr), IpAddr::V4(addr)) => cidr.contains(&addr),
                (IpCidr::V6(cidr), IpAddr::V6(addr)) => cidr.contains(&addr),
                _ => false,
            }) {
                anyhow::bail!(
                    "address {addr} in underlay.addresses matches underlay.deny_cidrs rule {cidr}"
                );
            }
            parsed_addrs.push(addr);
            match addr {
                IpAddr::V4(v4) => allowed_ipv4_addrs.push(v4),
                IpAddr::V6(v6) => allowed_ipv6_addrs.push(v6),
            }
        }

        Ok(Self {
            allowed_interfaces: allowed,
            allowed_addresses: parsed_addrs,
            allowed_ipv4_addrs,
            allowed_ipv6_addrs,
            denied_interfaces,
            denied_cidrs,
        })
    }

    /// True when any interface/address allow/rank rule or deny rule is configured.
    pub fn is_active(&self) -> bool {
        !self.allowed_interfaces.is_empty()
            || !self.allowed_addresses.is_empty()
            || self.strict_deny_active()
    }

    /// True only when strict anti-leak deny rules (`deny_interfaces` or `deny_cidrs`)
    /// are configured (which additionally prohibit DNS resolution and wildcard listeners).
    pub fn strict_deny_active(&self) -> bool {
        !self.denied_interfaces.is_empty() || !self.denied_cidrs.is_empty()
    }

    pub fn allowed_interfaces(&self) -> &[String] {
        &self.allowed_interfaces
    }

    pub fn allowed_addresses(&self) -> &[IpAddr] {
        &self.allowed_addresses
    }

    pub fn allowed_ipv4_addrs(&self) -> &[Ipv4Addr] {
        &self.allowed_ipv4_addrs
    }

    pub fn allowed_ipv6_addrs(&self) -> &[Ipv6Addr] {
        &self.allowed_ipv6_addrs
    }

    pub fn has_address_rules(&self) -> bool {
        !self.allowed_addresses.is_empty()
    }

    pub fn has_address_rules_for(&self, addr: IpAddr) -> bool {
        match addr {
            IpAddr::V4(_) => !self.allowed_ipv4_addrs.is_empty(),
            IpAddr::V6(_) => !self.allowed_ipv6_addrs.is_empty(),
        }
    }

    pub fn address_rank(&self, addr: IpAddr) -> Option<usize> {
        match addr {
            IpAddr::V4(v4) => self.allowed_ipv4_addrs.iter().position(|item| *item == v4),
            IpAddr::V6(v6) => self.allowed_ipv6_addrs.iter().position(|item| *item == v6),
        }
    }

    pub fn interface_rank(&self, name: &str) -> Option<usize> {
        self.allowed_interfaces
            .iter()
            .position(|allowed| allowed == name)
    }

    pub fn allows_interface(&self, name: &str) -> bool {
        !self.denied_interfaces.contains(name)
            && (self.allowed_interfaces.is_empty()
                || self
                    .allowed_interfaces
                    .iter()
                    .any(|allowed| allowed == name))
    }

    pub fn denied_interface_rule<'a>(&'a self, name: &'a str) -> Option<&'a str> {
        if let Some(rule) = self.denied_interfaces.get(name) {
            return Some(rule.as_str());
        }
        if !self.allowed_interfaces.is_empty()
            && !self
                .allowed_interfaces
                .iter()
                .any(|allowed| allowed == name)
        {
            return Some(name);
        }
        None
    }

    pub fn has_interface_rules(&self) -> bool {
        !self.allowed_interfaces.is_empty() || !self.denied_interfaces.is_empty()
    }

    pub fn allows_ip(&self, addr: IpAddr) -> bool {
        self.denied_ip_rule(addr).is_none()
    }

    pub fn allows_local_ip(&self, addr: IpAddr) -> bool {
        if !self.allows_ip(addr) {
            return false;
        }
        match addr {
            IpAddr::V4(v4) => {
                self.allowed_ipv4_addrs.is_empty() || self.allowed_ipv4_addrs.contains(&v4)
            }
            IpAddr::V6(v6) => {
                self.allowed_ipv6_addrs.is_empty() || self.allowed_ipv6_addrs.contains(&v6)
            }
        }
    }

    pub fn denied_ip_rule(&self, addr: IpAddr) -> Option<&IpCidr> {
        self.denied_cidrs.iter().find(|cidr| match (cidr, addr) {
            (IpCidr::V4(cidr), IpAddr::V4(addr)) => cidr.contains(&addr),
            (IpCidr::V6(cidr), IpAddr::V6(addr)) => cidr.contains(&addr),
            _ => false,
        })
    }

    pub fn allows_local_endpoint(&self, interface: Option<&str>, addr: IpAddr) -> bool {
        let interface_allowed = interface
            .map(|name| self.allows_interface(name))
            .unwrap_or_else(|| !self.has_interface_rules());
        interface_allowed && self.allows_local_ip(addr)
    }

    pub fn allows_remote(&self, addr: IpAddr) -> bool {
        self.allows_ip(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_interfaces_supports_single_multiple_and_ranked_selection() {
        let single = UnderlayPolicy::with_allowed(&["en0".into()], &[], &[]).unwrap();
        assert!(single.is_active());
        assert!(!single.strict_deny_active());
        assert!(single.has_interface_rules());
        assert!(single.allows_interface("en0"));
        assert!(!single.allows_interface("en1"));
        assert_eq!(single.interface_rank("en0"), Some(0));
        assert_eq!(single.interface_rank("en1"), None);
        assert_eq!(single.denied_interface_rule("en0"), None);
        assert_eq!(single.denied_interface_rule("en1"), Some("en1"));

        let ranked =
            UnderlayPolicy::with_allowed(&["wan0".into(), "pppoe0".into()], &[], &[]).unwrap();
        assert_eq!(ranked.interface_rank("wan0"), Some(0));
        assert_eq!(ranked.interface_rank("pppoe0"), Some(1));
        assert!(!ranked.allows_interface("eth2"));
        assert!(ranked.allows_local_endpoint(Some("pppoe0"), "192.0.2.20".parse().unwrap()));
        assert!(!ranked.allows_local_endpoint(Some("eth2"), "10.0.0.2".parse().unwrap()));

        assert!(UnderlayPolicy::with_allowed(&["en0".into(), "en0".into()], &[], &[]).is_err());
        assert!(UnderlayPolicy::with_allowed(&["".into()], &[], &[]).is_err());
        assert!(UnderlayPolicy::with_allowed(&["en0".into()], &["en0".into()], &[]).is_err());
    }

    #[test]
    fn allowed_addresses_supports_per_family_and_dual_stack_bind_selection() {
        let v4_only =
            UnderlayPolicy::with_rules(&[], &["192.0.2.10".into(), "192.0.2.20".into()], &[], &[])
                .unwrap();
        assert!(v4_only.is_active());
        assert!(!v4_only.strict_deny_active());
        assert!(v4_only.has_address_rules());
        assert!(v4_only.has_address_rules_for("192.0.2.10".parse().unwrap()));
        assert!(!v4_only.has_address_rules_for("2001:db8::1".parse().unwrap()));
        assert!(v4_only.allows_local_ip("192.0.2.10".parse().unwrap()));
        assert!(!v4_only.allows_local_ip("198.51.100.1".parse().unwrap()));
        // Leaving IPv6 unset keeps IPv6 automatic, and remote IPs remain unrestricted.
        assert!(v4_only.allows_local_ip("2001:db8::1".parse().unwrap()));
        assert!(v4_only.allows_remote("198.51.100.1".parse().unwrap()));
        assert_eq!(v4_only.address_rank("192.0.2.10".parse().unwrap()), Some(0));
        assert_eq!(v4_only.address_rank("192.0.2.20".parse().unwrap()), Some(1));

        let dual = UnderlayPolicy::with_rules(
            &[],
            &["192.0.2.10".into(), "2001:db8::10".into(), "2001:db8::20".into()],
            &[],
            &[],
        )
        .unwrap();
        assert!(dual.allows_local_ip("192.0.2.10".parse().unwrap()));
        assert!(!dual.allows_local_ip("192.0.2.11".parse().unwrap()));
        assert!(dual.allows_local_ip("2001:db8::10".parse().unwrap()));
        assert!(dual.allows_local_ip("2001:db8::20".parse().unwrap()));
        assert!(!dual.allows_local_ip("2001:db8::30".parse().unwrap()));
        assert_eq!(dual.address_rank("2001:db8::20".parse().unwrap()), Some(1));

        // Validation catches invalid, unspecified, link-local, canonical duplicate, and denied CIDRs.
        assert!(UnderlayPolicy::with_rules(&[], &["not-an-ip".into()], &[], &[]).is_err());
        assert!(UnderlayPolicy::with_rules(&[], &["0.0.0.0".into()], &[], &[]).is_err());
        assert!(UnderlayPolicy::with_rules(&[], &["::".into()], &[], &[]).is_err());
        assert!(UnderlayPolicy::with_rules(&[], &["fe80::1".into()], &[], &[]).is_err());
        assert!(UnderlayPolicy::with_rules(&[], &["224.0.0.1".into()], &[], &[]).is_err());
        assert!(
            UnderlayPolicy::with_rules(&[], &["2001:db8::01".into(), "2001:db8::1".into()], &[], &[])
                .is_err()
        );
        assert!(
            UnderlayPolicy::with_rules(&[], &["100.64.1.2".into()], &[], &["100.64.0.0/10".into()])
                .is_err()
        );
    }
}
