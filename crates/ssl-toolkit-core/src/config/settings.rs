//! Resolvers, timeouts and what to check

use crate::utils::{ConfigError, files};
use serde::Deserialize;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, value};

/// DNS provider configuration
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DnsProvider {
    pub name: String,
    /// Empty means the computer's own resolver
    #[serde(default)]
    pub servers: Vec<IpAddr>,
    #[serde(default)]
    pub description: String,
}

impl DnsProvider {
    /// Read what someone typed: an address, with a name before it or without
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (name, ip) = text.rsplit_once(char::is_whitespace).unwrap_or(("", text));
        let server: IpAddr = ip
            .parse()
            .map_err(|_| format!("\"{ip}\" is not an IP address"))?;
        let name = match name.trim() {
            "" => server.to_string(),
            name => name.to_string(),
        };
        Ok(Self {
            name,
            servers: vec![server],
            description: String::new(),
        })
    }

    fn table(&self) -> Table {
        let mut t = Table::new();
        t["name"] = value(&self.name);
        t["servers"] = value(
            self.servers
                .iter()
                .map(|s| s.to_string())
                .collect::<Array>(),
        );
        if !self.description.is_empty() {
            t["description"] = value(&self.description);
        }
        t
    }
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
    pub enabled: bool,
    pub timeout_secs: u64,
    pub retry_count: u32,
    pub backoff_base_ms: u64,
}

impl Default for WhoisSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            timeout_secs: 10,
            retry_count: 2,
            backoff_base_ms: 1000,
        }
    }
}

/// Whether the desktop app is light or dark
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

impl Appearance {
    pub const ALL: [Appearance; 3] = [Appearance::System, Appearance::Light, Appearance::Dark];

    pub fn label(self) -> &'static str {
        match self {
            Appearance::System => "System",
            Appearance::Light => "Light",
            Appearance::Dark => "Dark",
        }
    }
}

/// Settings for the desktop app alone
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DesktopSettings {
    pub appearance: Appearance,
    /// Look for a new release when the app opens, and once a day
    pub check_for_updates: bool,
}

impl Default for DesktopSettings {
    fn default() -> Self {
        Self {
            appearance: Appearance::System,
            check_for_updates: true,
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
    pub desktop: DesktopSettings,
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
            desktop: DesktopSettings::default(),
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

    /// Put what the settings page can change into a file: the timeout, the
    /// resolvers, WHOIS, the appearance and updates. Only lines that differ are
    /// touched, so comments and everything else stay. A file with a mistake in
    /// it is left alone.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        // Someone may keep the real file elsewhere, with a link to it here.
        let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let mistake = |e: &dyn std::fmt::Display| {
            format!(
                "{} has a mistake in it. Correct that first. {e}",
                path.display()
            )
        };
        let old: Settings = toml::from_str(&text).map_err(|e| mistake(&e))?;
        let mut doc: DocumentMut = text.parse().map_err(|e| mistake(&e))?;

        if old.ssl.connect_timeout_secs != self.ssl.connect_timeout_secs {
            let secs = i64::try_from(self.ssl.connect_timeout_secs).unwrap_or(i64::MAX);
            set(&mut doc, "ssl", "connect_timeout_secs", value(secs));
        }
        if old.whois.enabled != self.whois.enabled {
            set(&mut doc, "whois", "enabled", value(self.whois.enabled));
        }
        if old.desktop.appearance != self.desktop.appearance {
            let word = self.desktop.appearance.label().to_lowercase();
            set(&mut doc, "desktop", "appearance", value(word));
        }
        if old.desktop.check_for_updates != self.desktop.check_for_updates {
            let on = self.desktop.check_for_updates;
            set(&mut doc, "desktop", "check_for_updates", value(on));
        }
        if old.dns_providers != self.dns_providers {
            if self.dns_providers == Self::default().dns_providers {
                doc.remove("dns_providers");
            } else {
                let mut all = ArrayOfTables::new();
                for p in &self.dns_providers {
                    all.push(p.table());
                }
                doc.insert("dns_providers", Item::ArrayOfTables(all));
            }
        }

        let new = doc.to_string();
        if new == text {
            return Ok(());
        }
        // Never leave a file that could not be read again.
        toml::from_str::<Settings>(&new).map_err(|e| mistake(&e))?;
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder).map_err(|e| format!("{}: {e}", folder.display()))?;
        }
        files::save(&path, new.as_bytes(), false, true).map_err(|e| e.to_string())
    }

    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.ssl.connect_timeout_secs.max(1))
    }
}

/// Change one value, keeping any comment beside it
fn set(doc: &mut DocumentMut, table: &str, key: &str, mut new: Item) {
    let table = doc.entry(table).or_insert(Item::Table(Table::new()));
    let old = table.get(key).and_then(Item::as_value).map(|v| v.decor());
    if let (Some(old), Some(new)) = (old, new.as_value_mut()) {
        *new.decor_mut() = old.clone();
    }
    match table.get_mut(key) {
        Some(at) => *at = new,
        None => table[key] = new,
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
    fn saving_changes_only_what_differs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new").join("config.toml");
        let mut s = Settings::default();
        s.save(&path).unwrap();
        assert!(!path.exists(), "nothing differs, so nothing is written");

        s.whois.enabled = false;
        s.save(&path).unwrap();
        assert!(!Settings::load(Some(&path)).unwrap().whois.enabled);

        let text = "# Mine\n[ssl]\nconnect_timeout_secs = 3 # quick\nscan_budget_secs = 90\n\n[other]\nkept = true\n";
        std::fs::write(&path, text).unwrap();
        let mut s = Settings::load(Some(&path)).unwrap();
        s.ssl.connect_timeout_secs = 20;
        s.desktop.appearance = Appearance::Dark;
        s.save(&path).unwrap();
        let new = std::fs::read_to_string(&path).unwrap();
        assert!(new.starts_with(&text.replace("= 3 #", "= 20 #")), "{new}");
        assert!(new.contains("[desktop]\nappearance = \"dark\""), "{new}");
    }

    #[test]
    fn resolvers_are_saved_and_put_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[ssl]\nscan_budget_secs = 90\n").unwrap();
        let mut s = Settings::load(Some(&path)).unwrap();
        s.dns_providers.truncate(2);
        s.dns_providers.push(DnsProvider {
            name: "Office \"A\"".into(),
            servers: vec!["10.0.0.53".parse().unwrap(), "fd00::53".parse().unwrap()],
            description: String::new(),
        });
        s.save(&path).unwrap();
        let read = Settings::load(Some(&path)).unwrap();
        assert_eq!(read.dns_providers, s.dns_providers);
        assert_eq!(read.ssl.scan_budget_secs, 90);
        s.dns_providers = Settings::default().dns_providers;
        s.save(&path).unwrap();
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains("dns_providers")
        );
    }

    #[test]
    fn a_file_with_a_mistake_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[ssl\n").unwrap();
        let mut s = Settings::default();
        s.whois.enabled = false;
        assert!(s.save(&path).unwrap_err().contains("mistake"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[ssl\n");
    }

    #[test]
    fn a_missing_file_is_an_error() {
        assert!(Settings::load(Some(Path::new("/no/such/file.toml"))).is_err());
    }
}
