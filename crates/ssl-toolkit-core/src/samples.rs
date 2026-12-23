//! Made-up results, for tests here and in the crates that show them

use crate::assess::{Facts, Issue, assess, clients};
use crate::cert_ops::create::{Order, self_signed};
use crate::checks::CertificateChecker;
use crate::models::TlsProtocol::*;
use crate::models::*;
use crate::runner::{Scan, Target};
use crate::store::Snapshot;
use chrono::Utc;

/// A server with nothing wrong
pub fn perfect() -> Facts {
    Facts {
        host: "example.com".into(),
        issuer_org: "Let's Encrypt".into(),
        rsa: false,
        server: None,
        versions: vec![Tls13, Tls12],
        suites: vec![(0x1301, vec![Tls13]), (0xC02B, vec![Tls12])],
        dh_bits: None,
        post_quantum: true,
        compression: false,
        secure_renegotiation: true,
        expired: false,
        not_yet_valid: false,
        host_matches: true,
        trust: TrustStatus::Trusted,
        revoked: false,
        key_proven: true,
        weak_key: false,
        weak_signature: false,
        renewal_due: false,
        web: true,
        hsts_age: Some(63_072_000),
        redirects: Some(true),
        dns_checked: true,
        has_caa: true,
        caa_blocks: false,
        dnssec_broken: false,
        dane_mismatch: false,
    }
}

/// A server that has not been looked after
pub fn dated() -> Facts {
    Facts {
        versions: vec![Tls12, Tls11, Tls10],
        suites: vec![
            (0xC02F, vec![Tls12]),
            (0xC013, vec![Tls12, Tls11, Tls10]),
            (0x002F, vec![Tls12, Tls11, Tls10]),
            (0x000A, vec![Tls10]),
        ],
        hsts_age: None,
        has_caa: false,
        ..perfect()
    }
}

/// A made-up scan of a dated server, with awkward text in it
pub fn sample() -> Scan {
    let order = Order {
        names: vec!["example.com".into(), "www.example.com".into()],
        organisation: Some("A <b>bold</b> | firm".into()),
        ..Default::default()
    };
    let der = ::pem::parse(self_signed(&order, 90).unwrap().document)
        .unwrap()
        .into_contents();
    let chain = vec![CertificateChecker::new().parse_certificate(&der).unwrap()];
    let facts = dated();
    let suites: Vec<CipherSuite> = facts
        .suites
        .iter()
        .map(|(id, v)| CipherSuite {
            versions: v.clone(),
            ..CipherSuite::from_id(*id)
        })
        .collect();
    let ip = "192.0.2.1".parse().unwrap();
    let tls = SslInfo {
        ip,
        port: 443,
        protocol: TlsProtocol::Tls12,
        cipher_suite: suites[0].name.clone(),
        negotiated_group: Some("X25519".into()),
        alpn: Some("h2".into()),
        supported_protocols: TlsProtocol::ALL
            .into_iter()
            .map(|p| ProtocolSupport {
                protocol: p,
                supported: facts.versions.contains(&p),
                preferred: false,
            })
            .collect(),
        cipher_suites: suites,
        key_groups: vec![],
        dh_bits: None,
        server_cipher_order: Some(true),
        scan_complete: true,
        certificate_chain: vec![der],
        secure_renegotiation: Some(true),
        compression: false,
        ocsp_stapling: false,
        ocsp_response: vec![],
        trust_verified: true,
        trust: TrustStatus::Trusted,
        key_proven: Some(true),
        handshake_ms: 12.0,
    };
    Scan {
        target: Target::parse("example.com").unwrap(),
        ip: Some(ip),
        started: chrono::Utc::now(),
        took_ms: 900.0,
        dns: vec![DnsResult::success(
            "System".into(),
            vec![ip],
            std::time::Duration::ZERO,
        )],
        connect_ms: Some(10.0),
        stopped: None,
        starttls: None,
        tls: Some(tls),
        chain,
        http: None,
        http_error: None,
        dns_security: None,
        whois: None,
        whois_error: None,
        comparison: CertComparison::new(),
        clients: clients::simulate(&facts.suites),
        assessment: Some(assess(&facts)),
        facts: Some(facts),
    }
}

/// A past result
pub fn snapshot(target: &str, score: u32) -> Snapshot {
    Snapshot {
        at: Utc::now(),
        target: target.into(),
        grade: Grade::from_score(score),
        score,
        ip: None,
        error: None,
        versions: vec![TlsProtocol::Tls13],
        suites: vec![0x1301],
        post_quantum: true,
        subject: Some(target.into()),
        issuer: Some("Test CA".into()),
        issuer_org: Some("Test Trust".into()),
        key: Some("ECDSA P-256".into()),
        thumbprint: Some("AA:BB".into()),
        expires: Some(Utc::now() + chrono::Duration::days(60)),
        hsts: true,
        problems: vec![Issue::NoCaa],
    }
}
