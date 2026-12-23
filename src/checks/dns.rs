//! Resolve a name with several providers side by side

use crate::config::settings::DnsProvider;
use crate::dns::client::{Client, Failure};
use crate::models::DnsResult;
use hickory_resolver::proto::rr::RecordType;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

/// DNS checker that resolves domains using multiple providers
pub struct DnsChecker {
    providers: Vec<DnsProvider>,
    timeout: Duration,
}

impl DnsChecker {
    /// Create a new DNS checker with the given providers
    pub fn new(providers: Vec<DnsProvider>) -> Self {
        Self {
            providers,
            timeout: Duration::from_secs(5),
        }
    }

    /// Set the query timeout
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Ask every provider at once. Results keep the providers' order.
    pub async fn resolve_all(&self, domain: &str) -> Vec<DnsResult> {
        let mut tasks = JoinSet::new();
        for (i, provider) in self.providers.iter().cloned().enumerate() {
            let (domain, timeout) = (domain.to_string(), self.timeout);
            tasks.spawn(async move { (i, resolve(&domain, provider, timeout).await) });
        }
        let mut results = tasks.join_all().await;
        results.sort_by_key(|r| r.0);
        results.into_iter().map(|r| r.1).collect()
    }
}

async fn resolve(domain: &str, provider: DnsProvider, timeout: Duration) -> DnsResult {
    let started = Instant::now();
    let found = if provider.servers.is_empty() {
        // The operating system's own lookup, which knows about the hosts file,
        // VPNs and split DNS.
        match tokio::time::timeout(timeout, tokio::net::lookup_host((domain, 0))).await {
            Ok(Ok(list)) => Ok(list.map(|a| a.ip()).collect()),
            Ok(Err(_)) => Err("the name does not resolve".to_string()),
            Err(_) => Err(Failure::TimedOut.to_string()),
        }
    } else {
        let client = Client::new(&provider.servers, timeout);
        let (a, aaaa) = tokio::join!(
            client.ask(domain, RecordType::A),
            client.ask(domain, RecordType::AAAA)
        );
        match (a, aaaa) {
            (Err(e), Err(_)) => Err(e.to_string()),
            (a, aaaa) => Ok([a, aaaa]
                .into_iter()
                .flatten()
                .flat_map(|r| r.addresses())
                .collect::<Vec<IpAddr>>()),
        }
    };
    match found {
        Ok(mut ips) if !ips.is_empty() => {
            ips.sort();
            ips.dedup();
            DnsResult::success(provider.name, ips, started.elapsed())
        }
        Ok(_) => DnsResult::failure(
            provider.name,
            "no address records".into(),
            started.elapsed(),
        ),
        Err(e) => DnsResult::failure(provider.name, e, started.elapsed()),
    }
}
