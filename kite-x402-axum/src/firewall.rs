//! IP access control and firewall protection for x402 payment services.
//!
//! Provides allowlist and denylist enforcement with exact IP and CIDR prefix
//! matching to protect upstream resources and facilitator endpoints from malicious callers.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, RwLock};

/// The outcome of an IP firewall evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpFilterAction {
    /// The IP is allowed through.
    Allow,
    /// The IP is denied.
    Deny,
}

/// A single firewall filtering rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallRule {
    /// Matches an exact IPv4 or IPv6 address.
    Exact(IpAddr),
    /// Matches an IPv4 CIDR subnet (network address and prefix length 0..=32).
    SubnetV4 {
        /// Network address of the subnet.
        network: Ipv4Addr,
        /// Prefix length; values above 32 are clamped to 32 when matching.
        prefix: u8,
    },
}

impl FirewallRule {
    /// Creates a CIDR subnet rule for IPv4.
    #[must_use]
    pub fn subnet_v4(network: Ipv4Addr, prefix: u8) -> Self {
        Self::SubnetV4 {
            network,
            prefix: prefix.min(32),
        }
    }

    /// Checks if a client IP matches this rule.
    ///
    /// IPv6 peers that carry an IPv4-mapped address (`::ffff:a.b.c.d`, what a
    /// dual-stack listener reports for IPv4 callers) are compared as their
    /// IPv4 address, so an allow-list entry for `a.b.c.d` keeps working when
    /// the process binds `[::]` instead of `0.0.0.0`.
    #[must_use]
    pub fn matches(&self, client_ip: &IpAddr) -> bool {
        let client_ip = canonical_ip(*client_ip);
        match (self, client_ip) {
            (Self::Exact(rule_ip), ip) => canonical_ip(*rule_ip) == ip,
            (Self::SubnetV4 { network, prefix }, IpAddr::V4(client_v4)) => {
                if *prefix == 0 {
                    return true;
                }
                // The public variant can bypass subnet_v4; keep its clamping policy.
                let mask = u32::MAX << (32 - (*prefix).min(32));
                let net_u32 = u32::from(*network) & mask;
                let client_u32 = u32::from(client_v4) & mask;
                net_u32 == client_u32
            }
            _ => false,
        }
    }
}

/// Collapses an IPv4-mapped IPv6 address to the IPv4 address it carries.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Configuration settings for the IP firewall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpFirewallConfig {
    /// Default action when an IP matches neither allowlist nor denylist.
    pub default_action: IpFilterAction,
    /// Allow rules. A deny rule still wins over this list: matching an allow
    /// rule cannot re-admit an address the denylist blocks. Once this list is
    /// non-empty, an address matching none of its rules is denied.
    pub allow_rules: Vec<FirewallRule>,
    /// Deny rules.
    pub deny_rules: Vec<FirewallRule>,
}

impl Default for IpFirewallConfig {
    fn default() -> Self {
        Self {
            default_action: IpFilterAction::Allow,
            allow_rules: Vec::new(),
            deny_rules: Vec::new(),
        }
    }
}

/// Thread-safe IP firewall evaluator.
#[derive(Debug, Clone)]
pub struct IpFirewall {
    config: Arc<RwLock<IpFirewallConfig>>,
}

impl IpFirewall {
    /// Creates a new firewall with the given configuration.
    #[must_use]
    pub fn new(config: IpFirewallConfig) -> Self {
        Self {
            config: Arc::new(RwLock::new(config)),
        }
    }

    /// Evaluates whether an incoming IP is allowed or denied.
    #[must_use]
    pub fn evaluate(&self, ip: &IpAddr) -> IpFilterAction {
        let config = self.config.read().expect("firewall rwlock poisoned");

        // 1. Explicit deny rules always take immediate precedence
        for rule in &config.deny_rules {
            if rule.matches(ip) {
                return IpFilterAction::Deny;
            }
        }

        // 2. If allow rules exist, IP must match at least one allow rule
        if !config.allow_rules.is_empty() {
            for rule in &config.allow_rules {
                if rule.matches(ip) {
                    return IpFilterAction::Allow;
                }
            }
            return IpFilterAction::Deny;
        }

        // 3. Fall back to default policy
        config.default_action
    }

    /// Helper that returns true if the IP is allowed.
    #[must_use]
    pub fn is_allowed(&self, ip: &IpAddr) -> bool {
        self.evaluate(ip) == IpFilterAction::Allow
    }

    /// Adds a rule to the denylist.
    pub fn deny(&self, rule: FirewallRule) {
        let mut config = self.config.write().expect("firewall rwlock poisoned");
        config.deny_rules.push(rule);
    }

    /// Adds a rule to the allowlist.
    pub fn allow(&self, rule: FirewallRule) {
        let mut config = self.config.write().expect("firewall rwlock poisoned");
        config.allow_rules.push(rule);
    }
}

impl Default for IpFirewall {
    fn default() -> Self {
        Self::new(IpFirewallConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::test_util::Rng;
    use std::net::{IpAddr, Ipv4Addr};

    /// Bit-by-bit reference for subnet membership.
    fn shares_prefix(a: Ipv4Addr, b: Ipv4Addr, prefix: u8) -> bool {
        (0..u32::from(prefix.min(32)))
            .all(|bit| (u32::from(a) >> (31 - bit)) & 1 == (u32::from(b) >> (31 - bit)) & 1)
    }

    #[test]
    fn random_rules_agree_with_a_bitwise_reference() {
        let mut rng = Rng::new(0xf1e);
        for _ in 0..20_000 {
            let network = Ipv4Addr::from(rng.next_u64() as u32);
            // Flip at most one bit so that both verdicts are common.
            let client = if rng.chance(4) {
                network
            } else {
                Ipv4Addr::from(u32::from(network) ^ (1 << rng.below(32)))
            };
            // Built directly so that out-of-range prefixes are covered too.
            let prefix = rng.below(41) as u8;
            let rule = FirewallRule::SubnetV4 { network, prefix };
            let expected = shares_prefix(network, client, prefix);
            for ip in [IpAddr::V4(client), IpAddr::V6(client.to_ipv6_mapped())] {
                assert_eq!(rule.matches(&ip), expected, "{network}/{prefix} {ip}");

                // A deny rule wins over an allow rule for the same address.
                let firewall = IpFirewall::default();
                firewall.allow(FirewallRule::Exact(ip));
                assert!(firewall.is_allowed(&ip));
                firewall.deny(rule.clone());
                assert_eq!(firewall.is_allowed(&ip), !expected);
            }
        }
    }
}
