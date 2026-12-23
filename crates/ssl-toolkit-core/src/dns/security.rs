//! The DNS records that protect TLS: CAA, DNSSEC and DANE

use super::client::{Client, Failure};
use super::registered_domain;
use hickory_resolver::proto::rr::rdata::tlsa::{Matching, Selector};
use hickory_resolver::proto::rr::{RData, RecordType};
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};
use std::net::IpAddr;
use x509_parser::prelude::*;

#[derive(Debug, Clone, Serialize)]
pub struct CaaPolicy {
    /// The name the policy was found on
    pub found_at: String,
    /// CAs allowed to issue. Empty means none may.
    pub issuers: Vec<String>,
    /// Whether the current certificate's CA is on the list, where that is known
    pub allows_current: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DnssecStatus {
    /// Signed, and a validating resolver agrees
    Valid,
    /// Signed, but no resolver confirmed the signatures
    Unconfirmed,
    /// Signed, but the parent zone does not vouch for it
    NotLinked,
    /// Signed wrongly, so validating resolvers refuse to answer
    Broken,
    Unsigned,
    /// Could not be looked up
    Unknown,
}

impl DnssecStatus {
    pub fn describe(self) -> &'static str {
        match self {
            DnssecStatus::Valid => "Signed and valid",
            DnssecStatus::Unconfirmed => "Signed, not confirmed by a resolver",
            DnssecStatus::NotLinked => "Signed, but the parent zone has no DS record",
            DnssecStatus::Broken => "Broken: validating resolvers refuse to answer",
            DnssecStatus::Unsigned => "Not signed",
            DnssecStatus::Unknown => "Could not be checked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DaneStatus {
    /// A TLSA record matches the certificate the server sent
    Match,
    /// There are TLSA records and none match, so strict clients will not connect
    Mismatch,
    /// No TLSA records
    None,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsSecurity {
    pub caa: Option<CaaPolicy>,
    pub dnssec: DnssecStatus,
    pub dane: DaneStatus,
}

/// The CAA name each big CA uses, by the organisation in its certificates
const CA_NAMES: &[(&str, &[&str])] = &[
    ("Let's Encrypt", &["letsencrypt.org"]),
    ("Google Trust Services", &["pki.goog"]),
    (
        "Amazon",
        &[
            "amazon.com",
            "amazontrust.com",
            "awstrust.com",
            "amazonaws.com",
        ],
    ),
    (
        "DigiCert",
        &[
            "digicert.com",
            "digicert.ne.jp",
            "cybertrust.ne.jp",
            "symantec.com",
        ],
    ),
    (
        "Sectigo",
        &[
            "sectigo.com",
            "comodoca.com",
            "comodo.com",
            "usertrust.com",
            "trust-provider.com",
        ],
    ),
    ("ZeroSSL", &["sectigo.com", "zerossl.com"]),
    ("GlobalSign", &["globalsign.com"]),
    ("SSL Corp", &["ssl.com"]),
    ("GoDaddy", &["godaddy.com", "starfieldtech.com"]),
    ("Entrust", &["entrust.net", "affirmtrust.com"]),
    ("Buypass", &["buypass.com", "buypass.no"]),
];

/// The name to put in a CAA record for a CA
pub fn caa_name(issuer_org: &str) -> Option<&'static str> {
    let (_, names) = CA_NAMES.iter().find(|(ca, _)| issuer_org.contains(ca))?;
    names.first().copied()
}

pub async fn check(
    client: &Client,
    validating: &[IpAddr],
    host: &str,
    port: u16,
    issuer_org: &str,
    chain: &[Vec<u8>],
) -> DnsSecurity {
    let (caa, dnssec, dane) = tokio::join!(
        caa(client, host, issuer_org),
        dnssec(client, validating, host),
        dane(client, host, port, chain),
    );
    DnsSecurity { caa, dnssec, dane }
}

/// The closest CAA policy, looking from the name itself up to its domain
async fn caa(client: &Client, host: &str, issuer_org: &str) -> Option<CaaPolicy> {
    let mut name = host;
    loop {
        if let Ok(reply) = client.ask(name, RecordType::CAA).await {
            let records = reply.records(RecordType::CAA);
            if !records.is_empty() {
                let issuers: Vec<String> = records
                    .iter()
                    .filter_map(|(_, d)| match d {
                        RData::CAA(c) if c.tag.eq_ignore_ascii_case("issue") => {
                            let value = String::from_utf8_lossy(&c.value);
                            let ca = value.split(';').next().unwrap_or("").trim().to_lowercase();
                            (!ca.is_empty()).then_some(ca)
                        }
                        _ => None,
                    })
                    .collect();
                let restricts = records.iter().any(
                    |(_, d)| matches!(d, RData::CAA(c) if c.tag.eq_ignore_ascii_case("issue")),
                );
                return Some(CaaPolicy {
                    found_at: name.to_string(),
                    allows_current: if restricts {
                        allows(&issuers, issuer_org)
                    } else {
                        Some(true)
                    },
                    issuers,
                });
            }
        }
        name = name
            .split_once('.')
            .map(|(_, up)| up)
            .filter(|up| up.contains('.'))?;
    }
}

fn allows(issuers: &[String], org: &str) -> Option<bool> {
    let org = org.to_lowercase();
    let (_, names) = CA_NAMES
        .iter()
        .find(|(o, _)| org.contains(&o.to_lowercase()))?;
    Some(issuers.iter().any(|i| names.contains(&i.as_str())))
}

async fn dnssec(client: &Client, validating: &[IpAddr], host: &str) -> DnssecStatus {
    if host.parse::<IpAddr>().is_ok() || !host.contains('.') {
        return DnssecStatus::Unknown;
    }
    let domain = registered_domain(host);
    let strict = Client::new(validating, client.timeout);
    let relaxed = Client {
        ignore_dnssec: true,
        ..client.clone()
    };
    let (ds, key, answer) = tokio::join!(
        relaxed.ask(&domain, RecordType::DS),
        relaxed.ask(&domain, RecordType::DNSKEY),
        strict.ask(host, RecordType::A),
    );
    let (Ok(ds), Ok(key)) = (ds, key) else {
        return DnssecStatus::Unknown;
    };
    let linked = !ds.records(RecordType::DS).is_empty();
    let signed = !key.records(RecordType::DNSKEY).is_empty();
    match (linked, signed, answer) {
        (false, false, _) => DnssecStatus::Unsigned,
        (false, true, _) => DnssecStatus::NotLinked,
        (true, _, Err(Failure::Server(c))) if c == "SERVFAIL" => DnssecStatus::Broken,
        (true, _, Ok(r)) if r.validated() => DnssecStatus::Valid,
        (true, _, _) => DnssecStatus::Unconfirmed,
    }
}

async fn dane(client: &Client, host: &str, port: u16, chain: &[Vec<u8>]) -> DaneStatus {
    if host.parse::<IpAddr>().is_ok() {
        return DaneStatus::None;
    }
    let Ok(reply) = client
        .ask(&format!("_{port}._tcp.{host}"), RecordType::TLSA)
        .await
    else {
        return DaneStatus::None;
    };
    let records = reply.records(RecordType::TLSA);
    if records.is_empty() {
        return DaneStatus::None;
    }
    let matched = records.iter().any(|(_, d)| match d {
        RData::TLSA(t) => {
            // Usage 1 and 3 pin the server's own certificate, 0 and 2 one above it.
            let own = u8::from(t.cert_usage) % 2 == 1;
            let range = if own {
                0..chain.len().min(1)
            } else {
                0..chain.len()
            };
            chain[range]
                .iter()
                .any(|der| tlsa_matches(der, t.selector, t.matching, &t.cert_data))
        }
        _ => false,
    });
    if matched {
        DaneStatus::Match
    } else {
        DaneStatus::Mismatch
    }
}

fn tlsa_matches(der: &[u8], selector: Selector, matching: Matching, want: &[u8]) -> bool {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return false;
    };
    let data = match selector {
        Selector::Full => der,
        Selector::Spki => cert.public_key().raw,
        _ => return false,
    };
    match matching {
        Matching::Raw => data == want,
        Matching::Sha256 => Sha256::digest(data)[..] == *want,
        Matching::Sha512 => Sha512::digest(data)[..] == *want,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caa_knows_the_big_cas_and_admits_when_it_does_not() {
        let le = vec!["letsencrypt.org".to_string()];
        assert_eq!(allows(&le, "Let's Encrypt"), Some(true));
        assert_eq!(allows(&le, "DigiCert Inc"), Some(false));
        assert_eq!(allows(&le, "Some Regional CA"), None);
    }

    #[test]
    fn tlsa_pins() {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["a.example".into()]).unwrap();
        let der = cert.self_signed(&key).unwrap().der().to_vec();
        let (_, parsed) = X509Certificate::from_der(&der).unwrap();
        let spki = Sha256::digest(parsed.public_key().raw);
        assert!(tlsa_matches(&der, Selector::Spki, Matching::Sha256, &spki));
        assert!(tlsa_matches(&der, Selector::Full, Matching::Raw, &der));
        assert!(!tlsa_matches(&der, Selector::Full, Matching::Sha256, &spki));
    }
}
