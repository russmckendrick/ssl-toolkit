//! DNS: a small client, a troubleshooting report, and the records that protect TLS
//!
//! Queries are sent directly rather than through a resolver library, because
//! troubleshooting needs what a resolver hides: which server answered, whether
//! it was authoritative, and the exact error code.

pub mod client;
pub mod question;
pub mod report;
pub mod security;

use hickory_resolver::proto::rr::RecordType;
use std::str::FromStr;

pub use client::{Client, Failure, Reply};
pub use report::{DnsReport, troubleshoot};
pub use security::{CaaPolicy, DaneStatus, DnsSecurity, DnssecStatus};

/// The part of a name someone registered, such as example.co.uk for
/// www.example.co.uk
pub fn registered_domain(host: &str) -> String {
    let host = host.trim_end_matches('.').to_lowercase();
    psl::domain_str(&host).unwrap_or(&host).to_string()
}

/// Read a record type, such as `MX`, in any case
pub fn record_type(text: &str) -> Result<RecordType, String> {
    RecordType::from_str(&text.trim().to_uppercase())
        .map_err(|_| format!("\"{text}\" is not a DNS record type"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn registered_domains() {
        for (host, want) in [
            ("www.russ.fm", "russ.fm"),
            ("a.b.example.co.uk.", "example.co.uk"),
            ("Example.COM", "example.com"),
            // Ends with "co.uk" without being under it
            ("www.tesco.uk", "tesco.uk"),
            ("localhost", "localhost"),
        ] {
            assert_eq!(super::registered_domain(host), want);
        }
    }
}
