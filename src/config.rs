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
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            dc_ip: default_dc_ip_entries(),
            verbose: false,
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
    }

    pub fn tg_url(&self) -> String {
        format!("tg://socks?server={}&port={}", self.host, self.port)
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

#[cfg(test)]
mod tests {
    use super::{parse_dc_ip_entries, AppConfig, DEFAULT_DC_IPS};

    #[test]
    fn default_config_matches_expected_defaults() {
        let config = AppConfig::default();
        assert_eq!(config.host, "127.0.0.1");
        assert_eq!(config.port, 1080);
        assert_eq!(config.dc_ip, DEFAULT_DC_IPS.map(str::to_string).to_vec());
        assert!(!config.verbose);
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
}
