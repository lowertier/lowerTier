use std::{collections::BTreeSet, net::IpAddr, str::FromStr};

use anyhow::{Context, Result};
use cidr::IpCidr;

/// Selection, ranking, and deny rules for LowTier's local underlay interfaces and IP paths.
///
/// `allowed_interfaces` is an optional ordered allowlist of outgoing interface names
/// (index 0 = highest priority rank). When empty, all non-denied interfaces are allowed
/// with the OS default route prioritized. CIDR rules apply symmetrically to local source
/// addresses and remote destinations. Interface names are exact matches so platform naming
/// remains explicit and predictable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnderlayPolicy {
    allowed_interfaces: Vec<String>,
    denied_interfaces: BTreeSet<String>,
    denied_cidrs: Vec<IpCidr>,
}

impl UnderlayPolicy {
    pub fn new(denied_interfaces: &[String], denied_cidrs: &[String]) -> Result<Self> {
        Self::with_allowed(&[], denied_interfaces, denied_cidrs)
    }

    pub fn with_allowed(
        allowed_interfaces: &[String],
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

        Ok(Self {
            allowed_interfaces: allowed,
            denied_interfaces,
            denied_cidrs,
        })
    }

    /// True when any interface allow/rank rule or deny rule is configured.
    pub fn is_active(&self) -> bool {
        !self.allowed_interfaces.is_empty() || self.strict_deny_active()
    }

    /// True only when strict anti-leak deny rules (`deny_interfaces` or `deny_cidrs`)
    /// are configured (which additionally prohibit DNS resolution and wildcard listeners).
    pub fn strict_deny_active(&self) -> bool {
        !self.denied_interfaces.is_empty() || !self.denied_cidrs.is_empty()
    }

    pub fn allowed_interfaces(&self) -> &[String] {
        &self.allowed_interfaces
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
        interface_allowed && self.allows_ip(addr)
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
            UnderlayPolicy::with_allowed(&["wan0".into(), "pppoe-bbd".into()], &[], &[]).unwrap();
        assert_eq!(ranked.interface_rank("wan0"), Some(0));
        assert_eq!(ranked.interface_rank("pppoe-bbd"), Some(1));
        assert!(!ranked.allows_interface("eth2"));
        assert!(ranked.allows_local_endpoint(Some("pppoe-bbd"), "58.147.224.220".parse().unwrap()));
        assert!(!ranked.allows_local_endpoint(Some("eth2"), "10.0.0.2".parse().unwrap()));

        assert!(UnderlayPolicy::with_allowed(&["en0".into(), "en0".into()], &[], &[]).is_err());
        assert!(UnderlayPolicy::with_allowed(&["".into()], &[], &[]).is_err());
        assert!(UnderlayPolicy::with_allowed(&["en0".into()], &["en0".into()], &[]).is_err());
    }
}
