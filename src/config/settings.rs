//! Resolvers, timeouts and what to check

use crate::utils::ConfigError;
use serde::Deserialize;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// DNS provider configuration
#[derive(Debug, Clone, Deserialize)]
pub struct DnsProvider {
    pub name: String,
    /// Empty means the computer's own resolver
    #[serde(default)]
    pub servers: Vec<IpAddr>,
    #[serde(default)]
    pub description: String,
}

/// SSL/TLS settings
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SslSettings {
    pub connect_timeout_secs: u64,
    /// Longest the full protocol and cipher scan may take
    pub scan_budget_secs: u64,
    pub check_legacy_protocols: bool,
    pub ocsp_timeout_secs: u64,
    pub check_revocation: bool,
}

impl Default for SslSettings {
    fn default() -> Self {
        Self {
            connect_timeout_secs: 10,
            scan_budget_secs: 30,
            check_legacy_protocols: true,
            ocsp_timeout_secs: 5,
            check_revocation: true,
        }
    }
}

/// WHOIS settings
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct WhoisSettings {
    pub timeout_secs: u64,
    pub retry_count: u32,
    pub backoff_base_ms: u64,
}

impl Default for WhoisSettings {
    fn default() -> Self {
        Self {
            timeout_secs: 10,
            retry_count: 2,
            backoff_base_ms: 1000,
        }
    }
}

/// Application settings. Anything left out of the file keeps its default.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub dns_providers: Vec<DnsProvider>,
    pub ssl: SslSettings,
    pub whois: WhoisSettings,
}

impl Default for Settings {
    fn default() -> Self {
        let provider = |name: &str, servers: &[[u8; 4]], description: &str| DnsProvider {
            name: name.to_string(),
            servers: servers.iter().map(|ip| IpAddr::from(*ip)).collect(),
            description: description.to_string(),
        };
        Self {
            dns_providers: vec![
                provider("System", &[], "System default DNS resolver"),
                provider("Google", &[[8, 8, 8, 8], [8, 8, 4, 4]], "Google Public DNS"),
                provider(
                    "Cloudflare",
                    &[[1, 1, 1, 1], [1, 0, 0, 1]],
                    "Cloudflare DNS",
                ),
                provider(
                    "OpenDNS",
                    &[[208, 67, 222, 222], [208, 67, 220, 220]],
                    "Cisco OpenDNS",
                ),
            ],
            ssl: SslSettings::default(),
            whois: WhoisSettings::default(),
        }
    }
}

/// Where the user's own settings live, unless `SSL_TOOLKIT_HOME` moves them
pub fn user_file() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("SSL_TOOLKIT_HOME") {
        return Some(PathBuf::from(home).join("config.toml"));
    }
    Some(dirs::config_dir()?.join("ssl-toolkit").join("config.toml"))
}

impl Settings {
    /// Load the file asked for, or the user's own, or the defaults.
    ///
    /// A file that was asked for must exist. The current directory is never
    /// searched, so a cloned repository cannot change what the tool does.
    pub fn load(asked: Option<&Path>) -> Result<Self, ConfigError> {
        match asked {
            Some(path) if path.is_dir() => Self::load_from_file(path.join("default.toml")),
            Some(path) => Self::load_from_file(path),
            None => match user_file().filter(|p| p.exists()) {
                Some(path) => Self::load_from_file(path),
                None => Ok(Self::default()),
            },
        }
    }

    /// Load settings from a specific file
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let content = std::fs::read_to_string(path).map_err(|_| ConfigError::FileNotFound {
            path: path.display().to_string(),
        })?;
        toml::from_str(&content).map_err(|e| ConfigError::ParseError {
            message: format!("{}: {e}", path.display()),
        })
    }

    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.ssl.connect_timeout_secs.max(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_file_matches_the_built_in_defaults() {
        let file: Settings = toml::from_str(include_str!("../../config/default.toml")).unwrap();
        assert_eq!(format!("{file:?}"), format!("{:?}", Settings::default()));
    }

    #[test]
    fn a_partial_file_keeps_the_other_defaults() {
        let s: Settings = toml::from_str("[ssl]\nconnect_timeout_secs = 3").unwrap();
        assert_eq!(s.ssl.connect_timeout_secs, 3);
        assert!(s.ssl.check_revocation);
        assert_eq!(s.dns_providers.len(), 4);
    }

    #[test]
    fn a_missing_file_is_an_error() {
        assert!(Settings::load(Some(Path::new("/no/such/file.toml"))).is_err());
    }
}
