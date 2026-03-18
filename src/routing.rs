use crate::config::{DefaultRoute, RouteAction, RouteProtocol, RoutingRuleConfig};
use anyhow::{bail, Context, Result};
use ipnet::IpNet;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy)]
pub enum RoutingTarget<'a> {
    Domain(&'a str),
    Ip(IpAddr),
}

#[derive(Debug, Clone)]
pub struct RoutingPolicy {
    default_action: RouteAction,
    rules: Vec<CompiledRule>,
}

impl RoutingPolicy {
    pub fn compile(
        default_route: DefaultRoute,
        rules: &[RoutingRuleConfig],
        upstream_available: bool,
    ) -> Result<Self> {
        let default_action = match default_route {
            DefaultRoute::Auto => {
                if upstream_available {
                    RouteAction::Upstream
                } else {
                    RouteAction::Direct
                }
            }
            DefaultRoute::Direct => RouteAction::Direct,
            DefaultRoute::Upstream => {
                if !upstream_available {
                    bail!("default_route=upstream requires upstream_socks5");
                }

                RouteAction::Upstream
            }
        };

        let mut compiled_rules = Vec::with_capacity(rules.len());
        for rule in rules {
            if matches!(rule.action, RouteAction::Upstream) && !upstream_available {
                let name = rule.name.as_deref().unwrap_or("unnamed rule");
                bail!("routing rule {name:?} requires upstream_socks5");
            }

            compiled_rules.push(CompiledRule::compile(rule)?);
        }

        Ok(Self {
            default_action,
            rules: compiled_rules,
        })
    }

    pub fn decide(&self, target: RoutingTarget<'_>, protocol: RouteProtocol) -> RouteAction {
        self.rules
            .iter()
            .find(|rule| rule.matches(target, protocol))
            .map(|rule| rule.action)
            .unwrap_or(self.default_action)
    }

    pub fn default_action(&self) -> RouteAction {
        self.default_action
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
}

#[derive(Debug, Clone)]
struct CompiledRule {
    action: RouteAction,
    protocols: Vec<RouteProtocol>,
    domains: Vec<DomainPattern>,
    cidrs: Vec<IpNet>,
}

impl CompiledRule {
    fn compile(rule: &RoutingRuleConfig) -> Result<Self> {
        if rule.domains.is_empty() && rule.cidrs.is_empty() {
            let name = rule.name.as_deref().unwrap_or("unnamed rule");
            bail!("routing rule {name:?} must include at least one domain or cidr");
        }

        let mut domains = Vec::with_capacity(rule.domains.len());
        for entry in &rule.domains {
            domains.push(parse_domain_pattern(entry)?);
        }

        let mut cidrs = Vec::with_capacity(rule.cidrs.len());
        for entry in &rule.cidrs {
            let value = entry.trim();
            if value.is_empty() {
                continue;
            }

            let cidr = value
                .parse::<IpNet>()
                .with_context(|| format!("invalid routing cidr {value:?}"))?;
            cidrs.push(cidr);
        }

        if domains.is_empty() && cidrs.is_empty() {
            let name = rule.name.as_deref().unwrap_or("unnamed rule");
            bail!("routing rule {name:?} has no usable domain or cidr entries");
        }

        Ok(Self {
            action: rule.action,
            protocols: rule.protocols.clone(),
            domains,
            cidrs,
        })
    }

    fn matches(&self, target: RoutingTarget<'_>, protocol: RouteProtocol) -> bool {
        if !self.protocols.is_empty() && !self.protocols.contains(&protocol) {
            return false;
        }

        match target {
            RoutingTarget::Domain(host) => {
                let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
                self.domains.iter().any(|pattern| pattern.matches(&host))
            }
            RoutingTarget::Ip(ip) => self.cidrs.iter().any(|cidr| cidr.contains(&ip)),
        }
    }
}

#[derive(Debug, Clone)]
enum DomainPattern {
    Exact(String),
    Suffix(String),
}

impl DomainPattern {
    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Exact(expected) => host == expected,
            Self::Suffix(suffix) => host == suffix || host.ends_with(&format!(".{suffix}")),
        }
    }
}

fn parse_domain_pattern(raw: &str) -> Result<DomainPattern> {
    let value = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty() {
        bail!("routing domain pattern must not be empty");
    }

    if value == "*" {
        bail!("routing domain pattern '*' is too broad; use default_route instead");
    }

    if let Some(suffix) = value.strip_prefix("*.") {
        if suffix.is_empty() || suffix.contains('*') {
            bail!("invalid routing domain pattern {raw:?}");
        }

        return Ok(DomainPattern::Suffix(suffix.to_string()));
    }

    if let Some(suffix) = value.strip_prefix('.') {
        if suffix.is_empty() || suffix.contains('*') {
            bail!("invalid routing domain pattern {raw:?}");
        }

        return Ok(DomainPattern::Suffix(suffix.to_string()));
    }

    if value.contains('*') {
        bail!("routing domain pattern {raw:?} supports wildcards only as '*.example.com'");
    }

    Ok(DomainPattern::Exact(value))
}

#[cfg(test)]
mod tests {
    use super::{RoutingPolicy, RoutingTarget};
    use crate::config::{DefaultRoute, RouteAction, RouteProtocol, RoutingRuleConfig};
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn auto_defaults_to_direct_without_upstream() {
        let policy = RoutingPolicy::compile(DefaultRoute::Auto, &[], false)
            .expect("expected policy to compile");

        assert_eq!(
            policy.decide(RoutingTarget::Domain("example.com"), RouteProtocol::Tcp),
            RouteAction::Direct
        );
    }

    #[test]
    fn auto_defaults_to_upstream_when_available() {
        let policy = RoutingPolicy::compile(DefaultRoute::Auto, &[], true)
            .expect("expected policy to compile");

        assert_eq!(
            policy.decide(RoutingTarget::Domain("example.com"), RouteProtocol::Tcp),
            RouteAction::Upstream
        );
    }

    #[test]
    fn rules_match_domain_suffixes() {
        let policy = RoutingPolicy::compile(
            DefaultRoute::Direct,
            &[RoutingRuleConfig {
                name: Some("discord".to_string()),
                domains: vec!["*.discord.com".to_string()],
                cidrs: Vec::new(),
                protocols: vec![RouteProtocol::Tcp],
                action: RouteAction::Upstream,
            }],
            true,
        )
        .expect("expected policy to compile");

        assert_eq!(
            policy.decide(RoutingTarget::Domain("gateway.discord.com"), RouteProtocol::Tcp),
            RouteAction::Upstream
        );
        assert_eq!(
            policy.decide(RoutingTarget::Domain("example.com"), RouteProtocol::Tcp),
            RouteAction::Direct
        );
    }

    #[test]
    fn rules_match_cidrs() {
        let policy = RoutingPolicy::compile(
            DefaultRoute::Direct,
            &[RoutingRuleConfig {
                name: Some("private".to_string()),
                domains: Vec::new(),
                cidrs: vec!["10.0.0.0/8".to_string()],
                protocols: vec![RouteProtocol::Udp],
                action: RouteAction::Direct,
            }],
            true,
        )
        .expect("expected policy to compile");

        assert_eq!(
            policy.decide(
                RoutingTarget::Ip(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
                RouteProtocol::Udp,
            ),
            RouteAction::Direct
        );
    }

    #[test]
    fn upstream_rule_requires_upstream_config() {
        let error = RoutingPolicy::compile(
            DefaultRoute::Direct,
            &[RoutingRuleConfig {
                name: Some("blocked".to_string()),
                domains: vec!["blocked.example".to_string()],
                cidrs: Vec::new(),
                protocols: Vec::new(),
                action: RouteAction::Upstream,
            }],
            false,
        )
        .expect_err("expected upstream rule without upstream to fail");

        assert!(error.to_string().contains("requires upstream_socks5"));
    }
}