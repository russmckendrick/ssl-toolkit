//! Save results to a file: HTML, Markdown, JSON, a calendar, or PEM

pub mod calendar;
pub mod html;
pub mod json;
pub mod markdown;
pub mod pem;

use crate::runner::Scan;
use crate::utils::files;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Html,
    Markdown,
    Json,
    Calendar,
    Pem,
}

impl Format {
    pub const ALL: [Format; 5] = [
        Format::Html,
        Format::Markdown,
        Format::Json,
        Format::Calendar,
        Format::Pem,
    ];

    /// Chosen by the file's extension. A name without one gets HTML.
    pub fn for_path(path: &Path) -> anyhow::Result<Self> {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("html")
            .to_lowercase();
        Ok(match ext.as_str() {
            "html" | "htm" => Format::Html,
            "md" | "markdown" => Format::Markdown,
            "json" => Format::Json,
            "ics" => Format::Calendar,
            "pem" | "crt" => Format::Pem,
            _ => anyhow::bail!("cannot write .{ext} files. Use .html, .md, .json, .ics or .pem"),
        })
    }

    pub fn extension(self) -> &'static str {
        match self {
            Format::Html => "html",
            Format::Markdown => "md",
            Format::Json => "json",
            Format::Calendar => "ics",
            Format::Pem => "pem",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Format::Html => "HTML report",
            Format::Markdown => "Markdown report",
            Format::Json => "JSON data",
            Format::Calendar => "Renewal reminders",
            Format::Pem => "Certificate chain",
        }
    }
}

/// Turn a scan into the contents of a file
pub fn render(scan: &Scan, format: Format) -> anyhow::Result<String> {
    let cert = || {
        scan.certificate().ok_or_else(|| {
            anyhow::anyhow!("there is no certificate to export, because the check stopped early")
        })
    };
    Ok(match format {
        Format::Html => html::scan(scan)?,
        Format::Markdown => markdown::scan(scan),
        Format::Json => json::scan(scan)?,
        Format::Calendar => calendar::reminders(&scan.target.label(), cert()?),
        Format::Pem => {
            cert()?;
            pem::chain(&scan.chain)
        }
    })
}

pub fn save(scan: &Scan, path: &Path, force: bool) -> anyhow::Result<()> {
    let text = render(scan, Format::for_path(path)?)?;
    Ok(files::save(path, text.as_bytes(), false, force)?)
}

/// A file name for a host, with characters that some systems refuse taken out
pub fn file_name(target: &str, format: Format) -> String {
    let safe: String = target
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{}.{}", safe.trim_matches(['_', '.']), format.extension())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::assess::{assess, clients, tests::dated};
    use crate::cert_ops::create::{Order, self_signed};
    use crate::checks::CertificateChecker;
    use crate::models::*;
    use crate::runner::Target;

    /// A made-up scan of a dated server, with awkward text in it
    pub(crate) fn sample() -> Scan {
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

    #[test]
    fn every_format_renders_and_is_picked_by_extension() {
        let scan = sample();
        for f in Format::ALL {
            let name = file_name(&scan.target.label(), f);
            assert_eq!(Format::for_path(Path::new(&name)).unwrap(), f);
            assert!(!render(&scan, f).unwrap().is_empty());
        }
        assert!(Format::for_path(Path::new("report.pdf")).is_err());
        assert_eq!(file_name("[::1]:8443", Format::Pem), "1__8443.pem");
    }

    #[test]
    fn a_scan_that_stopped_early_still_makes_a_report() {
        let mut scan = sample();
        scan.stopped = Some((crate::runner::Stage::Connect, "connection refused".into()));
        (scan.tls, scan.assessment, scan.facts) = (None, None, None);
        scan.chain.clear();
        for f in [Format::Html, Format::Markdown, Format::Json] {
            assert!(render(&scan, f).unwrap().contains("connection refused"));
        }
        assert!(render(&scan, Format::Pem).is_err());
    }
}
