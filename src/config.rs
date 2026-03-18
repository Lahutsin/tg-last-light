use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

pub const APP_NAME: &str = "tg2l";
pub const DEFAULT_DC_IPS: [&str; 2] = ["2:149.154.167.220", "4:149.154.167.220"];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum DefaultRoute {
    #[default]
    Auto,
    Direct,
    Upstream,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RouteAction {
    Direct,
    Upstream,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RouteProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoutingRuleConfig {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub protocols: Vec<RouteProtocol>,
    pub action: RouteAction,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamSocks5Config {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

impl UpstreamSocks5Config {
    pub fn normalize(&mut self) {
        self.host = self.host.trim().to_string();

        if self.username.as_deref().is_some_and(|value| value.is_empty()) {
            self.username = None;
        }

        if self.password.as_deref().is_some_and(|value| value.is_empty()) {
            self.password = None;
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.host.is_empty() {
            bail!("upstream_socks5.host must not be empty");
        }
        if self.port == 0 {
            bail!("upstream_socks5.port must be greater than zero");
        }
        if self.password.is_some() && self.username.is_none() {
            bail!("upstream_socks5.password requires upstream_socks5.username");
        }

        Ok(())
    }

    pub fn endpoint(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_dc_ip_entries")]
    pub dc_ip: Vec<String>,
    #[serde(default)]
    pub verbose: bool,
    #[serde(default)]
    pub upstream_socks5: Option<UpstreamSocks5Config>,
    #[serde(default)]
    pub default_route: DefaultRoute,
    #[serde(default)]
    pub routing_rules: Vec<RoutingRuleConfig>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            dc_ip: default_dc_ip_entries(),
            verbose: false,
            upstream_socks5: None,
            default_route: DefaultRoute::Auto,
            routing_rules: Vec::new(),
        }
    }
}

impl AppConfig {
    pub fn normalize(&mut self) {
        if self.host.trim().is_empty() {
            self.host = default_host();
        }
        if self.port == 0 {
            self.port = default_port();
        }
        if self.dc_ip.is_empty() {
            self.dc_ip = default_dc_ip_entries();
        }
        if let Some(upstream) = self.upstream_socks5.as_mut() {
            upstream.normalize();
        }
        for rule in &mut self.routing_rules {
            if let Some(name) = rule.name.as_mut() {
                *name = name.trim().to_string();
                if name.is_empty() {
                    rule.name = None;
                }
            }
            rule.domains = rule
                .domains
                .iter()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .collect();
            rule.cidrs = rule
                .cidrs
                .iter()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .collect();
        }
    }

    pub fn tg_url(&self) -> String {
        format!("tg://socks?server={}&port={}", self.host, self.port)
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(upstream) = &self.upstream_socks5 {
            upstream.validate()?;
        }

        crate::routing::RoutingPolicy::compile(
            self.default_route,
            &self.routing_rules,
            self.upstream_socks5.is_some(),
        )?;

        Ok(())
    }
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

fn default_port() -> u16 {
    1080
}

fn default_dc_ip_entries() -> Vec<String> {
    DEFAULT_DC_IPS
        .iter()
        .map(|entry| (*entry).to_string())
        .collect()
}

pub fn default_config_path() -> PathBuf {
    dirs::config_dir()
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."))
        .join(APP_NAME)
        .join("config.json")
}

pub fn load_or_create(path: &Path) -> Result<AppConfig> {
    if path.exists() {
        load(path)
    } else {
        let config = AppConfig::default();
        save(path, &config)?;
        Ok(config)
    }
}

pub fn load(path: &Path) -> Result<AppConfig> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let mut config: AppConfig = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse {}", path.display()))?;
    config.normalize();
    config.validate()?;
    Ok(config)
}

pub fn save(path: &Path, config: &AppConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }

    let json = serde_json::to_string_pretty(config)?;
    fs::write(path, format!("{json}\n"))
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

pub fn parse_dc_ip_entries(entries: &[String]) -> Result<BTreeMap<u8, Ipv4Addr>> {
    let mut dc_map = BTreeMap::new();

    for entry in entries {
        let Some((dc_str, ip_str)) = entry.split_once(':') else {
            bail!("Invalid --dc-ip format {entry:?}, expected DC:IP");
        };

        let dc: u8 = dc_str
            .parse()
            .with_context(|| format!("Invalid DC in {entry:?}"))?;
        if !(1..=5).contains(&dc) {
            bail!("Invalid --dc-ip {entry:?}: DC must be in range 1..=5");
        }

        let ip: Ipv4Addr = ip_str
            .parse()
            .with_context(|| format!("Invalid IPv4 address in {entry:?}"))?;
        if dc_map.insert(dc, ip).is_some() {
            bail!("Duplicate --dc-ip entry for DC {dc}");
        }
    }

    if dc_map.is_empty() {
        bail!("At least one DC mapping is required");
    }

    Ok(dc_map)
}

pub fn parse_upstream_socks5_endpoint(value: &str) -> Result<UpstreamSocks5Config> {
    let value = value.trim();
    if value.is_empty() {
        bail!("upstream SOCKS5 endpoint must not be empty");
    }

    let (host, port_str) = if let Some(rest) = value.strip_prefix('[') {
        let Some((host, port_str)) = rest.split_once("]:") else {
            bail!("invalid upstream SOCKS5 endpoint {value:?}, expected [HOST]:PORT");
        };
        (host, port_str)
    } else {
        let Some((host, port_str)) = value.rsplit_once(':') else {
            bail!("invalid upstream SOCKS5 endpoint {value:?}, expected HOST:PORT");
        };
        (host, port_str)
    };

    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid upstream SOCKS5 port in {value:?}"))?;

    let config = UpstreamSocks5Config {
        host: host.to_string(),
        port,
        username: None,
        password: None,
    };
    config.validate()?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::{
        parse_dc_ip_entries, parse_upstream_socks5_endpoint, AppConfig, DefaultRoute,
        RouteAction, RoutingRuleConfig, DEFAULT_DC_IPS, UpstreamSocks5Config,
    };

    #[test]
    fn default_config_matches_expected_defaults() {
        let config = AppConfig::default();
        assert_eq!(config.host, "127.0.0.1");
        assert_eq!(config.port, 1080);
        assert_eq!(config.dc_ip, DEFAULT_DC_IPS.map(str::to_string).to_vec());
        assert!(!config.verbose);
        assert_eq!(config.default_route, DefaultRoute::Auto);
        assert!(config.routing_rules.is_empty());
    }

    #[test]
    fn dc_ip_entries_are_parsed() {
        let dc_map = parse_dc_ip_entries(&[
            "2:149.154.167.220".to_string(),
            "4:149.154.167.220".to_string(),
        ])
        .expect("expected valid DC mappings");

        assert_eq!(dc_map.len(), 2);
        assert_eq!(dc_map[&2].to_string(), "149.154.167.220");
        assert_eq!(dc_map[&4].to_string(), "149.154.167.220");
    }

    #[test]
    fn invalid_dc_ip_entry_is_rejected() {
        let error = parse_dc_ip_entries(&["9:not-an-ip".to_string()])
            .expect_err("expected invalid DC mapping to fail");

        assert!(error.to_string().contains("range 1..=5"));
    }

    #[test]
    fn duplicate_dc_ip_entries_are_rejected() {
        let error = parse_dc_ip_entries(&[
            "2:149.154.167.220".to_string(),
            "2:149.154.167.221".to_string(),
        ])
        .expect_err("expected duplicate DC mapping to fail");

        assert!(error.to_string().contains("Duplicate --dc-ip entry"));
    }

    #[test]
    fn upstream_endpoint_is_parsed() {
        let upstream = parse_upstream_socks5_endpoint("proxy.example.com:1080")
            .expect("expected valid upstream endpoint");

        assert_eq!(upstream.host, "proxy.example.com");
        assert_eq!(upstream.port, 1080);
    }

    #[test]
    fn upstream_password_requires_username() {
        let error = UpstreamSocks5Config {
            host: "127.0.0.1".to_string(),
            port: 1080,
            username: None,
            password: Some("secret".to_string()),
        }
        .validate()
        .expect_err("expected password without username to fail");

        assert!(error
            .to_string()
            .contains("password requires upstream_socks5.username"));
    }

    #[test]
    fn upstream_default_route_requires_upstream() {
        let config = AppConfig {
            default_route: DefaultRoute::Upstream,
            ..AppConfig::default()
        };

        let error = config.validate().expect_err("expected missing upstream to fail");
        assert!(error.to_string().contains("default_route=upstream"));
    }

    #[test]
    fn upstream_rule_requires_upstream() {
        let config = AppConfig {
            routing_rules: vec![RoutingRuleConfig {
                name: Some("blocked".to_string()),
                domains: vec!["blocked.example".to_string()],
                cidrs: Vec::new(),
                protocols: Vec::new(),
                action: RouteAction::Upstream,
            }],
            ..AppConfig::default()
        };

        let error = config.validate().expect_err("expected missing upstream to fail");
        assert!(error.to_string().contains("requires upstream_socks5"));
    }
}
