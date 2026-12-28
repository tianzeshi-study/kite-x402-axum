//! Regression coverage for public IPv4 firewall rule construction.

use std::net::{IpAddr, Ipv4Addr};

use kite_x402_axum::{FirewallRule, IpFilterAction, IpFirewall, IpFirewallConfig};

#[test]
fn direct_subnet_rules_clamp_oversized_prefixes_to_single_hosts() {
    let network = Ipv4Addr::new(192, 0, 2, 1);
    let same = IpAddr::V4(network);
    let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    for prefix in [33, 64, u8::MAX] {
        let rule = FirewallRule::SubnetV4 { network, prefix };
        assert!(rule.matches(&same), "prefix {prefix} must match its host");
        assert!(
            !rule.matches(&other),
            "prefix {prefix} must not widen access"
        );
        assert!(!rule.matches(&IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)));
    }
}

#[test]
fn oversized_prefixes_preserve_firewall_policy_and_shared_lock() {
    let host = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let neighbor = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let rule = FirewallRule::SubnetV4 {
        network: Ipv4Addr::new(192, 0, 2, 1),
        prefix: u8::MAX,
    };
    let firewall = IpFirewall::new(IpFirewallConfig {
        allow_rules: vec![rule.clone()],
        ..Default::default()
    });
    let shared = firewall.clone();
    assert_eq!(firewall.evaluate(&host), IpFilterAction::Allow);
    assert_eq!(shared.evaluate(&neighbor), IpFilterAction::Deny);
    shared.deny(rule);
    assert_eq!(firewall.evaluate(&host), IpFilterAction::Deny);
}

#[test]
fn valid_subnet_boundaries_keep_their_matching_behavior() {
    let network = Ipv4Addr::new(192, 0, 2, 1);
    let same = IpAddr::V4(network);
    let adjacent = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0));
    let outside = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    for prefix in [0, 1, 24, 31, 32] {
        let rule = FirewallRule::SubnetV4 { network, prefix };
        assert!(rule.matches(&same));
        assert_eq!(rule.matches(&adjacent), prefix != 32);
        assert_eq!(rule.matches(&outside), prefix <= 1);
    }
}

/// A dual-stack listener reports IPv4 callers as `::ffff:a.b.c.d`. An
/// allow-list written with plain IPv4 addresses must still match them, in both
/// directions, or binding `[::]` silently denies every allowed client.
#[test]
fn ipv4_mapped_peers_match_ipv4_rules() {
    let v4: IpAddr = Ipv4Addr::new(127, 0, 0, 1).into();
    let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();

    assert!(FirewallRule::Exact(v4).matches(&mapped));
    assert!(FirewallRule::Exact(mapped).matches(&v4));
    assert!(FirewallRule::subnet_v4(Ipv4Addr::new(127, 0, 0, 0), 8).matches(&mapped));

    let firewall = IpFirewall::new(IpFirewallConfig {
        allow_rules: vec![FirewallRule::Exact(v4)],
        ..Default::default()
    });
    assert_eq!(firewall.evaluate(&mapped), IpFilterAction::Allow);
}

/// Mapping only collapses `::ffff:0:0/96`; native IPv6 addresses must stay
/// distinct from IPv4, otherwise an IPv4 allow rule would admit `::1`.
#[test]
fn native_ipv6_is_not_treated_as_ipv4() {
    let loopback_v6 = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
    let firewall = IpFirewall::new(IpFirewallConfig {
        allow_rules: vec![FirewallRule::Exact(Ipv4Addr::LOCALHOST.into())],
        ..Default::default()
    });
    assert_eq!(firewall.evaluate(&loopback_v6), IpFilterAction::Deny);
    assert!(!FirewallRule::Exact(Ipv4Addr::LOCALHOST.into()).matches(&loopback_v6));

    let subnet = FirewallRule::subnet_v4(Ipv4Addr::new(127, 0, 0, 0), 8);
    assert!(!subnet.matches(&loopback_v6));
}

/// Deny rules are evaluated before allow rules, so a matching allow rule cannot
/// re-admit a blocked address. `IpFirewallConfig::allow_rules` documented the
/// opposite ("takes precedence over denylist when present"), which is the
/// dangerous direction to misread: an operator carving a blocked host back in
/// with a narrow allow entry would rely on a rule that never runs.
#[test]
fn deny_rules_win_over_allow_rules_in_either_order() {
    let blocked: IpAddr = Ipv4Addr::new(10, 0, 0, 7).into();
    let allowed: IpAddr = Ipv4Addr::new(10, 0, 0, 8).into();
    // One subnet allow rule matches both hosts; one exact deny carves out one.
    let subnet = FirewallRule::subnet_v4(Ipv4Addr::new(10, 0, 0, 0), 24);
    let carve_out = FirewallRule::Exact(blocked);

    let deny_first = IpFirewall::new(IpFirewallConfig {
        deny_rules: vec![carve_out.clone()],
        allow_rules: vec![subnet.clone()],
        ..Default::default()
    });
    let allow_first = IpFirewall::new(IpFirewallConfig {
        allow_rules: vec![subnet],
        deny_rules: vec![carve_out],
        ..Default::default()
    });

    for firewall in [&deny_first, &allow_first] {
        assert_eq!(firewall.evaluate(&blocked), IpFilterAction::Deny);
        assert_eq!(firewall.evaluate(&allowed), IpFilterAction::Allow);
    }
}

/// Subnet rules must apply the same mapping as exact rules: a `/24` written for
/// IPv4 should admit the mapped form of its members, and must never widen to
/// native IPv6 addresses that merely share the trailing bits.
#[test]
fn ipv4_mapped_peers_respect_subnet_boundaries() {
    let subnet = FirewallRule::subnet_v4(Ipv4Addr::new(192, 0, 2, 0), 24);
    let mapped_member: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
    let mapped_outside: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
    let native_v6: IpAddr = "2001:db8::192.0.2.7".parse().unwrap();

    assert!(subnet.matches(&mapped_member));
    assert!(!subnet.matches(&mapped_outside));
    assert!(!subnet.matches(&native_v6));

    let firewall = IpFirewall::new(IpFirewallConfig {
        allow_rules: vec![subnet],
        ..Default::default()
    });
    assert_eq!(firewall.evaluate(&mapped_member), IpFilterAction::Allow);
    assert_eq!(firewall.evaluate(&mapped_outside), IpFilterAction::Deny);
    assert_eq!(firewall.evaluate(&native_v6), IpFilterAction::Deny);
}

/// A deny rule written for an IPv4 host must also block that host when it
/// arrives through a dual-stack listener, otherwise the carve-out is bypassed
/// simply by binding `[::]`.
#[test]
fn deny_rules_apply_to_ipv4_mapped_peers() {
    let mapped_blocked: IpAddr = "::ffff:10.0.0.7".parse().unwrap();
    let mapped_allowed: IpAddr = "::ffff:10.0.0.8".parse().unwrap();

    let firewall = IpFirewall::new(IpFirewallConfig {
        allow_rules: vec![FirewallRule::subnet_v4(Ipv4Addr::new(10, 0, 0, 0), 24)],
        deny_rules: vec![FirewallRule::Exact(Ipv4Addr::new(10, 0, 0, 7).into())],
        ..Default::default()
    });

    assert_eq!(firewall.evaluate(&mapped_blocked), IpFilterAction::Deny);
    assert_eq!(firewall.evaluate(&mapped_allowed), IpFilterAction::Allow);
}
