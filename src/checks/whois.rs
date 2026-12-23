//! WHOIS lookup functionality
//!
//! Performs WHOIS queries for domain registration information using
//! the `whois-rust` crate with the node-whois servers.json database.

use crate::utils::WhoisError;
use std::time::Duration;
use whois_rust::{WhoIs, WhoIsLookupOptions};

/// Embedded node-whois servers.json for comprehensive TLD coverage
const SERVERS_JSON: &str = include_str!("servers.json");

/// WHOIS lookup result
#[derive(Debug, Clone, serde::Serialize)]
pub struct WhoisInfo {
    /// Domain registrar
    pub registrar: Option<String>,
    /// Creation date
    pub created: Option<String>,
    /// Expiration date
    pub expires: Option<String>,
    /// Last updated
    pub updated: Option<String>,
    /// Nameservers
    pub nameservers: Vec<String>,
    /// Domain status
    pub status: Vec<String>,
    /// Raw WHOIS response
    #[serde(skip)]
    pub raw: String,
}

/// WHOIS checker
pub struct WhoisChecker {
    timeout: Duration,
    retry_count: u32,
    backoff_base: Duration,
}

impl WhoisChecker {
    /// Create a new WHOIS checker
    pub fn new(timeout: Duration, retry_count: u32, backoff_base: Duration) -> Self {
        Self {
            timeout,
            retry_count,
            backoff_base,
        }
    }

    /// Perform a WHOIS lookup for the given domain.
    /// Automatically extracts the registered domain (strips subdomains like www.).
    pub async fn lookup(&self, domain: &str) -> Result<WhoisInfo, WhoisError> {
        let domain = crate::dns::registered_domain(domain);
        let mut last_error = None;

        for attempt in 0..self.retry_count.max(1) {
            if attempt > 0 {
                // Exponential backoff
                let delay = self.backoff_base * 2u32.pow(attempt - 1);
                tokio::time::sleep(delay).await;
            }

            match self.do_lookup(&domain).await {
                Ok(info) => return Ok(info),
                // A server that did not answer in time will not do so now either.
                Err(e @ WhoisError::Timeout { .. }) => return Err(e),
                Err(e) => {
                    last_error = Some(e);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| WhoisError::LookupFailed {
            domain,
            message: "Unknown error".to_string(),
        }))
    }

    async fn do_lookup(&self, domain: &str) -> Result<WhoisInfo, WhoisError> {
        let domain_owned = domain.to_string();
        let timeout = self.timeout;

        let raw = tokio::time::timeout(timeout, async {
            let domain_clone = domain_owned.clone();
            let timeout_ms = timeout.as_millis() as u64;
            tokio::task::spawn_blocking(move || {
                let whois =
                    WhoIs::from_string(SERVERS_JSON).map_err(|e| WhoisError::LookupFailed {
                        domain: domain_clone.clone(),
                        message: format!("Failed to load WHOIS servers: {}", e),
                    })?;

                let mut options = WhoIsLookupOptions::from_string(&domain_clone).map_err(|e| {
                    WhoisError::LookupFailed {
                        domain: domain_clone.clone(),
                        message: format!("Invalid domain: {}", e),
                    }
                })?;
                options.timeout = Some(Duration::from_millis(timeout_ms));

                whois.lookup(options).map_err(|e| WhoisError::LookupFailed {
                    domain: domain_clone,
                    message: e.to_string(),
                })
            })
            .await
            .map_err(|e| WhoisError::LookupFailed {
                domain: domain_owned.clone(),
                message: format!("Task join error: {}", e),
            })?
        })
        .await
        .map_err(|_| WhoisError::Timeout {
            domain: domain.to_string(),
        })??;

        let info = build_whois_info(&raw);
        Ok(info)
    }
}

/// Build WhoisInfo by parsing the raw WHOIS response
fn build_whois_info(raw: &str) -> WhoisInfo {
    let mut info = WhoisInfo {
        registrar: None,
        created: None,
        expires: None,
        updated: None,
        nameservers: Vec::new(),
        status: Vec::new(),
        raw: raw.to_string(),
    };

    // Nominet (.uk) puts the registrar on its own line, indented under the heading:
    //     Registrar:
    //         Example Ltd [Tag = EX]
    let mut under_registrar: Option<usize> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_lowercase();

        let indent = line.len() - line.trim_start().len();
        if let Some(heading) = under_registrar {
            if trimmed.is_empty() {
                under_registrar = None;
            } else if indent > heading {
                let name = trimmed.strip_prefix("Name:").unwrap_or(trimmed);
                let name = name.split("[Tag").next().unwrap_or(name).trim();
                if info.registrar.is_none() && !name.is_empty() {
                    info.registrar = Some(name.to_string());
                }
                continue;
            } else {
                under_registrar = None;
            }
        }

        // Registrar (single-line formats)
        if info.registrar.is_none()
            && (lower.starts_with("registrar:")
                || lower.starts_with("registrar name:")
                || lower.starts_with("sponsoring registrar:"))
        {
            let val = extract_full_value(trimmed).filter(|s| !s.is_empty());
            if val.is_some() {
                info.registrar = val;
            } else if lower == "registrar:" {
                under_registrar = Some(indent);
            }
        }

        // Creation date
        if info.created.is_none()
            && (lower.starts_with("creation date:")
                || lower.starts_with("created:")
                || lower.starts_with("created on:")
                || lower.starts_with("registration date:")
                || lower.starts_with("registered on:"))
        {
            info.created = extract_full_value(trimmed).filter(|s| !s.is_empty());
        }

        // Expiration date
        if info.expires.is_none()
            && (lower.starts_with("registry expiry date:")
                || lower.starts_with("registrar registration expiration date:")
                || lower.starts_with("expiration date:")
                || lower.starts_with("expires:")
                || lower.starts_with("expires on:")
                || lower.starts_with("expiry date:"))
        {
            info.expires = extract_full_value(trimmed).filter(|s| !s.is_empty());
        }

        // Updated date
        if info.updated.is_none()
            && (lower.starts_with("updated date:")
                || lower.starts_with("last updated:")
                || lower.starts_with("last modified:"))
        {
            info.updated = extract_full_value(trimmed).filter(|s| !s.is_empty());
        }

        // Nameservers
        if (lower.starts_with("name server:") || lower.starts_with("nserver:"))
            && let Some(ns) = extract_value(trimmed)
        {
            let ns = ns.to_lowercase();
            if !ns.is_empty() && !info.nameservers.contains(&ns) {
                info.nameservers.push(ns);
            }
        }

        // Domain status
        if lower.starts_with("domain status:") || lower.starts_with("status:") {
            // Codes are followed by a link that explains them.
            let code =
                extract_value(trimmed).and_then(|v| v.split_whitespace().next().map(String::from));
            if let Some(status) = code
                && !status.is_empty()
                && !info.status.contains(&status)
            {
                info.status.push(status);
            }
        }
    }

    info
}

/// Extract value after the first colon (first segment only)
fn extract_value(line: &str) -> Option<String> {
    line.split(':').nth(1).map(|v| v.trim().to_string())
}

/// Extract full value after the first colon (preserving colons in timestamps)
fn extract_full_value(line: &str) -> Option<String> {
    let pos = line.find(':')?;
    Some(line[pos + 1..].trim().to_string())
}

impl Default for WhoisChecker {
    fn default() -> Self {
        Self::new(Duration::from_secs(10), 2, Duration::from_millis(1000))
    }
}

impl WhoisInfo {
    /// Days until the registration runs out, where the date can be read
    pub fn days_until_expiry(&self) -> Option<i64> {
        let date = read_date(self.expires.as_deref()?)?;
        Some((date - chrono::Utc::now().date_naive()).num_days())
    }
}

/// Registries write dates in many ways
fn read_date(text: &str) -> Option<chrono::NaiveDate> {
    let day = text.split(['T', ' ']).next()?;
    ["%Y-%m-%d", "%d-%b-%Y", "%Y.%m.%d", "%d.%m.%Y", "%Y/%m/%d"]
        .iter()
        .find_map(|f| chrono::NaiveDate::parse_from_str(day, f).ok())
}

/// A registry's date in one style, or as it was if it makes no sense
pub fn tidy_date(text: &str) -> String {
    read_date(text).map_or_else(|| text.to_string(), |d| d.format("%-d %b %Y").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_both_common_layouts() {
        let gtld = build_whois_info(
            "Registrar: Example, Inc.\nRegistry Expiry Date: 2099-08-13T04:00:00Z\nName Server: A.NS.EXAMPLE\nDomain Status: ok https://icann.org/epp#ok\n",
        );
        assert_eq!(gtld.registrar.as_deref(), Some("Example, Inc."));
        assert_eq!(gtld.status, ["ok"]);
        assert_eq!(gtld.nameservers, ["a.ns.example"]);
        assert!(gtld.days_until_expiry().unwrap() > 20_000);
        let uk = build_whois_info(
            "    Registrar:\n        Example Ltd [Tag = EX]\n\n    Relevant dates:\n        Registered on: 26-Nov-1996\n        Expiry date:  26-Nov-2099\n",
        );
        assert_eq!(uk.registrar.as_deref(), Some("Example Ltd"));
        assert!(uk.days_until_expiry().unwrap() > 20_000);
    }
}
