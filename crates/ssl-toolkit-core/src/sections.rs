//! Results as titled sections, shared by the terminal, Markdown and JSON output

use crate::dns::{DaneStatus, DnsReport, DnssecStatus};
use crate::models::*;
use crate::runner::{Scan, Stage};
use std::path::Path;

/// Every section of a scan, in reading order
pub fn all(scan: &Scan) -> Vec<TestResult> {
    [
        dns(scan),
        tcp(scan),
        tls(scan),
        certificate(scan),
        http(scan),
        dns_security(scan),
        whois(scan),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn pair(k: &str, v: impl Into<String>) -> (String, String) {
    (k.to_string(), v.into())
}

/// Some headers run to thousands of characters. JSON output has them in full.
fn shorten(text: &str, to: usize) -> String {
    match text.char_indices().nth(to) {
        Some((end, _)) => format!("{}…", text[..end].trim_end()),
        None => text.to_string(),
    }
}

fn yes(b: bool) -> &'static str {
    if b { "Yes" } else { "No" }
}

pub fn date(t: chrono::DateTime<chrono::Utc>) -> String {
    t.format("%-d %b %Y").to_string()
}

/// "61 days left", "Expired 3 days ago"
pub fn days_left(cert: &CertificateInfo) -> String {
    let days = cert.days_until_expiry();
    let s = |n: i64| if n == 1 { "" } else { "s" };
    if cert.is_not_yet_valid() {
        "Not valid yet".into()
    } else if cert.is_expired() {
        match -days {
            0 => "Expired today".into(),
            n => format!("Expired {n} day{} ago", s(n)),
        }
    } else if days == 0 {
        "Expires today".into()
    } else {
        format!("{days} day{} left", s(days))
    }
}

fn stopped_at(scan: &Scan, stage: Stage) -> Option<&str> {
    scan.stopped
        .as_ref()
        .filter(|s| s.0 == stage)
        .map(|s| s.1.as_str())
}

pub fn dns(scan: &Scan) -> Option<TestResult> {
    if scan.dns.is_empty() {
        return None;
    }
    let good = scan.dns.iter().filter(|d| d.is_success()).count();
    let status = match good {
        0 => CheckStatus::Fail,
        n if n == scan.dns.len() => CheckStatus::Pass,
        _ => CheckStatus::Warning,
    };
    let rows = scan.dns.iter().map(resolver_row).collect();
    Some(
        TestResult::new(
            "DNS Resolution",
            status,
            format!("{good} of {} resolvers found an address", scan.dns.len()),
        )
        .with_detail(DetailSection::table(None, resolver_headers(), rows)),
    )
}

fn resolver_headers() -> Vec<String> {
    ["Resolver", "Answer", "Time"].map(String::from).to_vec()
}

fn resolver_row(d: &DnsResult) -> Vec<String> {
    let answer = match &d.error {
        Some(e) => e.clone(),
        None => join(d.addresses.iter()),
    };
    vec![
        d.provider.clone(),
        answer,
        format!("{:.0} ms", d.query_time.as_secs_f64() * 1000.0),
    ]
}

fn join<T: ToString>(items: impl Iterator<Item = T>) -> String {
    items.map(|i| i.to_string()).collect::<Vec<_>>().join(", ")
}

pub fn tcp(scan: &Scan) -> Option<TestResult> {
    let ip = scan.ip?;
    let port = scan.target.port;
    Some(match (stopped_at(scan, Stage::Connect), scan.connect_ms) {
        (Some(why), _) => TestResult::new("TCP Connectivity", CheckStatus::Fail, why),
        (None, ms) => TestResult::new(
            "TCP Connectivity",
            CheckStatus::Pass,
            format!(
                "Connected to {ip} port {port} in {:.0} ms",
                ms.unwrap_or(0.0)
            ),
        ),
    })
}

pub fn tls(scan: &Scan) -> Option<TestResult> {
    if let Some(why) = stopped_at(scan, Stage::Handshake) {
        return Some(TestResult::new("SSL/TLS Protocol", CheckStatus::Fail, why));
    }
    let t = scan.tls.as_ref()?;
    let status = if t.cipher_suites.iter().any(|c| !c.is_secure) || t.supports(TlsProtocol::Ssl30) {
        CheckStatus::Fail
    } else if t
        .supported_protocols
        .iter()
        .any(|p| p.supported && p.protocol.is_deprecated())
        || t.cipher_suites.iter().any(|c| c.has_weakness)
        || !t.scan_complete
    {
        CheckStatus::Warning
    } else {
        CheckStatus::Pass
    };
    let versions = t
        .supported_protocols
        .iter()
        .filter(|p| p.supported)
        .map(|p| p.protocol);
    let mut pairs = vec![
        pair("Protocol", t.protocol.to_string()),
        pair("Cipher Suite", t.cipher_suite.clone()),
        pair(
            "Key exchange",
            t.negotiated_group
                .clone()
                .unwrap_or_else(|| "RSA or finite field".into()),
        ),
        pair("Accepted versions", join(versions)),
        pair(
            "Accepted groups",
            if t.key_groups.is_empty() {
                "None found".into()
            } else {
                join(t.key_groups.iter().map(|g| &g.name))
            },
        ),
        pair("Post-quantum", yes(t.post_quantum())),
    ];
    if let Some(p) = &t.alpn {
        pairs.push(pair("Application protocol", p.clone()));
    }
    if let Some(bits) = t.dh_bits {
        pairs.push(pair("Diffie-Hellman prime", format!("{bits} bits")));
    }
    if let Some(order) = t.server_cipher_order {
        pairs.push(pair(
            "Cipher order",
            if order {
                "Server decides"
            } else {
                "Client decides"
            },
        ));
    }
    pairs.push(pair(
        "Safe renegotiation",
        t.secure_renegotiation.map_or("Not known", yes),
    ));
    pairs.push(pair("Compression", yes(t.compression)));
    let rows = t
        .cipher_suites
        .iter()
        .map(|c| {
            vec![
                c.name.clone(),
                c.strength.label().to_string(),
                join(c.versions.iter().map(|v| v.to_string().replace("TLS ", ""))),
            ]
        })
        .collect();
    let agreed = format!(
        "{} with {}",
        t.protocol,
        crate::tls::suites::short_name(&t.cipher_suite)
    );
    let old: Vec<TlsProtocol> = t
        .supported_protocols
        .iter()
        .filter(|p| p.supported && p.protocol.is_deprecated())
        .map(|p| p.protocol)
        // The one in use has already been named.
        .filter(|p| *p != t.protocol)
        .collect();
    let broken = t.cipher_suites.iter().filter(|c| !c.is_secure).count();
    let weak = t.cipher_suites.iter().filter(|c| c.has_weakness).count();
    let but = match (broken, old.is_empty(), weak) {
        (1.., true, _) => ", but broken ciphers are on too".into(),
        (1.., false, _) => format!(", but broken ciphers and {} are on too", join(old.iter())),
        (0, false, _) => format!(
            ", but {} on too",
            join(old.iter()) + if old.len() == 1 { " is" } else { " are" }
        ),
        (0, true, 1..) => ", but weak ciphers are on too".into(),
        _ => String::new(),
    };
    let mut out = TestResult::new("SSL/TLS Protocol", status, agreed + &but)
        .with_detail(DetailSection::key_value(None, pairs))
        .with_detail(DetailSection::table(
            Some("Accepted cipher suites".into()),
            ["Suite", "Strength", "TLS versions"]
                .map(String::from)
                .to_vec(),
            rows,
        ));
    if !t.scan_complete {
        out = out.with_step(TestStep::warning(
            "The scan did not finish",
            "The server stopped answering, so there may be more than is listed",
        ));
    }
    Some(out)
}

/// The identity and lifetime of one certificate
pub fn certificate_details(info: &CertificateInfo) -> Vec<(String, String)> {
    vec![
        pair("Subject", info.subject.clone()),
        pair("Issuer", info.issuer.clone()),
        pair("Valid From", date(info.not_before)),
        pair(
            "Valid Until",
            format!("{} ({})", date(info.not_after), days_left(info)),
        ),
        pair("Key", info.key_label()),
        pair("Signature", info.signature_algorithm.clone()),
        pair("Serial", info.serial.clone()),
        pair("SHA-256", info.thumbprint.clone()),
    ]
}

pub fn chain_kind(i: usize, info: &CertificateInfo) -> CertificateType {
    match i {
        0 => CertificateType::Leaf,
        _ if info.is_self_signed => CertificateType::Root,
        _ => CertificateType::Intermediate,
    }
}

pub fn certificate(scan: &Scan) -> Option<TestResult> {
    let cert = scan.certificate()?;
    let t = scan.tls.as_ref()?;
    let host = &scan.target.host;
    let mut steps = Vec::new();
    let mut check = |good: bool, yes: String, no: String, why: String| {
        steps.push(if good {
            TestStep::pass(yes)
        } else {
            TestStep::fail(no, why)
        });
    };
    check(
        cert.is_time_valid(),
        format!("In date, {}", days_left(cert).to_lowercase()),
        "Not in date".into(),
        days_left(cert),
    );
    check(
        cert.matches_hostname(host),
        format!("Covers {host}"),
        format!("Does not cover {host}"),
        format!("Only {}", cert.san.join(", ")),
    );
    match &t.trust {
        TrustStatus::Trusted => steps.push(TestStep::pass("Leads to a trusted root")),
        TrustStatus::Incomplete => steps.push(TestStep::warning(
            "Intermediate certificate missing",
            "It was found by following the link in the certificate",
        )),
        other => steps.push(TestStep::fail("Not trusted", other.to_string())),
    }
    if t.key_proven == Some(false) {
        steps.push(TestStep::fail(
            "Wrong private key",
            "The server could not prove it holds the key",
        ));
    }
    if cert.renewal_due() {
        steps.push(TestStep::warning(
            "Should have been renewed",
            days_left(cert),
        ));
    }
    match cert.revocation.as_ref().map(|r| (&r.status, r)) {
        Some((RevocationStatus::Good, r)) => {
            steps.push(TestStep::pass(format!("Not revoked ({})", r.method)));
        }
        Some((s @ RevocationStatus::Revoked { .. }, _)) => {
            steps.push(TestStep::fail(s.to_string(), "Its CA has withdrawn it"));
        }
        _ => {}
    }
    let has = |s| steps.iter().any(|x| x.status == s);
    let status = if has(CheckStatus::Fail) {
        CheckStatus::Fail
    } else if has(CheckStatus::Warning) {
        CheckStatus::Warning
    } else {
        CheckStatus::Pass
    };
    let summary = steps
        .iter()
        .find(|s| s.status == CheckStatus::Fail)
        .map_or_else(|| days_left(cert), |s| s.description.clone());
    let mut out = TestResult::new("Certificate Validity", status, summary)
        .with_detail(DetailSection::key_value(None, certificate_details(cert)))
        .with_detail(DetailSection::list(
            Some("Subject Alternative Names".into()),
            cert.san.clone(),
        ))
        .with_detail(DetailSection::certificate_chain(
            scan.chain
                .iter()
                .enumerate()
                .map(|(i, c)| CertificateSummary {
                    cert_type: chain_kind(i, c),
                    subject_cn: c.subject_cn(),
                    issuer_cn: c.issuer_cn(),
                    valid_from: date(c.not_before),
                    valid_until: date(c.not_after),
                    days_until_expiry: c.days_until_expiry(),
                    is_valid: c.is_time_valid(),
                })
                .collect(),
        ));
    if let Some(r) = &cert.revocation {
        out = out.with_detail(DetailSection::key_value(
            Some("Revocation Status".into()),
            revocation(r),
        ));
    }
    if scan.comparison.entries.len() > 1 {
        out = out.with_detail(DetailSection::table(
            Some("Certificate on each address".into()),
            ["Address", "Certificate", "Expires in"]
                .map(String::from)
                .to_vec(),
            scan.comparison.entries.iter().map(comparison_row).collect(),
        ));
    }
    out.test_steps = steps;
    Some(out)
}

pub fn comparison_row(e: &CertComparisonEntry) -> Vec<String> {
    let (what, days) = match &e.error {
        Some(error) => (error.clone(), "-".into()),
        None if e.is_different => ("Different".into(), format!("{} days", e.days_until_expiry)),
        None => ("Same".into(), format!("{} days", e.days_until_expiry)),
    };
    vec![e.ip.to_string(), what, days]
}

pub fn revocation(r: &RevocationInfo) -> Vec<(String, String)> {
    let mut pairs = vec![
        pair("Status", r.status.to_string()),
        pair("Checked with", r.method.to_string()),
    ];
    if let RevocationStatus::Revoked {
        revocation_date: Some(d),
        ..
    } = &r.status
    {
        pairs.push(pair("Revoked on", d.clone()));
    }
    for (k, v) in [
        ("Source", &r.source_url),
        ("Answer from", &r.this_update),
        ("Good until", &r.next_update),
    ] {
        if let Some(v) = v {
            pairs.push(pair(k, v.clone()));
        }
    }
    if let Some(n) = r.crl_entries {
        pairs.push(pair("Entries in the list", n.to_string()));
    }
    pairs
}

/// An HSTS policy in words
/// What a server does well, for one with nothing left to fix. Only what was
/// seen to be true is here.
pub fn strengths(scan: &Scan) -> Vec<String> {
    let (Some(facts), Some(tls)) = (&scan.facts, &scan.tls) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut add = |hit: bool, text: &str| {
        if hit {
            out.push(text.to_string());
        }
    };
    let only = facts.versions.as_slice();
    add(only == [TlsProtocol::Tls13], "Only TLS 1.3, the newest");
    add(
        only == [TlsProtocol::Tls13, TlsProtocol::Tls12],
        "Only TLS 1.3 and 1.2",
    );
    let strong = facts.live_suites().iter().all(|id| {
        crate::tls::suites::describe(*id).strength == crate::tls::suites::Strength::Strong
    });
    add(strong && tls.scan_complete, "Every cipher is strong");
    add(tls.post_quantum(), "Ready for quantum computers");
    let revocation = scan.certificate().and_then(|c| c.revocation.as_ref());
    let good = revocation.is_some_and(|r| matches!(r.status, RevocationStatus::Good));
    add(tls.trust == TrustStatus::Trusted, "A trusted certificate");
    add(good, "Not revoked by its CA");
    add(
        facts.hsts_age.is_some_and(|a| a > 0),
        "Browsers insist on HTTPS",
    );
    add(facts.has_caa, "Limits who can issue for it");
    let dnssec = scan.dns_security.as_ref().map(|d| d.dnssec);
    add(dnssec == Some(DnssecStatus::Valid), "Signed DNS records");
    out
}

pub fn hsts(h: Option<&crate::checks::http::Hsts>) -> String {
    let Some(h) = h else { return "Not set".into() };
    let mut text = crate::dns::report::span(h.max_age.min(u32::MAX.into()) as u32);
    if h.include_subdomains {
        text += ", with subdomains";
    }
    if h.preloadable() {
        text += ", can be preloaded";
    }
    text
}

pub fn http(scan: &Scan) -> Option<TestResult> {
    if let Some(e) = &scan.http_error {
        return Some(TestResult::new(
            "HTTP Security",
            CheckStatus::Warning,
            e.clone(),
        ));
    }
    let h = scan.http.as_ref()?;
    let versions = [(true, "1.1"), (h.http2, "2"), (h.http3, "3")];
    let versions = join(versions.iter().filter(|v| v.0).map(|v| v.1));
    let redirect = match &h.redirect {
        Some(r) if r.reaches_https => "Goes to HTTPS",
        Some(_) => "Stays on plain HTTP",
        None => "Port 80 does not answer",
    };
    let good = h.hsts.is_some() && h.redirect.as_ref().is_none_or(|r| r.reaches_https);
    let rows = h
        .headers
        .iter()
        .map(|x| {
            vec![
                x.name.clone(),
                x.value
                    .as_deref()
                    .map_or("Not set".into(), |v| shorten(v, 100)),
                x.purpose.clone(),
            ]
        })
        .collect();
    let mut pairs = vec![
        pair("Status", h.status.to_string()),
        pair("HTTP versions", versions),
        pair("HSTS", hsts(h.hsts.as_ref())),
        pair("Port 80", redirect),
    ];
    if let Some(s) = &h.server {
        pairs.push(pair("Server", s.clone()));
    }
    Some(
        TestResult::new(
            "HTTP Security",
            if good {
                CheckStatus::Pass
            } else {
                CheckStatus::Warning
            },
            if good {
                "Visitors are kept on HTTPS"
            } else {
                "Visitors can end up on plain HTTP"
            },
        )
        .with_detail(DetailSection::key_value(None, pairs))
        .with_detail(DetailSection::table(
            Some("Security headers".into()),
            ["Header", "Value", "What it does"]
                .map(String::from)
                .to_vec(),
            rows,
        )),
    )
}

/// A CAA policy in words
pub fn caa(d: &crate::dns::DnsSecurity) -> String {
    match &d.caa {
        None => "Not set, so any CA may issue".into(),
        Some(c) if c.issuers.is_empty() => format!("No CA may issue (set on {})", c.found_at),
        Some(c) => format!("{} (set on {})", c.issuers.join(", "), c.found_at),
    }
}

pub fn dane(d: DaneStatus) -> &'static str {
    match d {
        DaneStatus::Match => "TLSA record matches the certificate",
        DaneStatus::Mismatch => "TLSA record is for a different certificate",
        DaneStatus::None => "No TLSA record",
    }
}

pub fn dns_security(scan: &Scan) -> Option<TestResult> {
    let d = scan.dns_security.as_ref()?;
    let blocked = d
        .caa
        .as_ref()
        .is_some_and(|c| c.allows_current == Some(false));
    let (status, summary) = if matches!(d.dnssec, DnssecStatus::Broken | DnssecStatus::NotLinked) {
        (CheckStatus::Warning, d.dnssec.describe())
    } else if d.dane == DaneStatus::Mismatch {
        (CheckStatus::Warning, dane(d.dane))
    } else if blocked {
        (
            CheckStatus::Warning,
            "CAA does not allow the CA that issued this certificate",
        )
    } else {
        (CheckStatus::Pass, "No problems found")
    };
    Some(
        TestResult::new("DNS Security", status, summary).with_detail(DetailSection::key_value(
            None,
            vec![
                pair("CAA", caa(d)),
                pair("DNSSEC", d.dnssec.describe()),
                pair("DANE", dane(d.dane)),
            ],
        )),
    )
}

pub fn whois(scan: &Scan) -> Option<TestResult> {
    if let Some(e) = &scan.whois_error {
        return Some(TestResult::new(
            "WHOIS Lookup",
            CheckStatus::Warning,
            e.clone(),
        ));
    }
    let w = scan.whois.as_ref()?;
    let mut pairs = Vec::new();
    for (k, v) in [
        ("Registrar", &w.registrar),
        ("Created", &w.created),
        ("Expires", &w.expires),
        ("Updated", &w.updated),
    ] {
        if let Some(v) = v {
            let dated = k != "Registrar";
            pairs.push(pair(
                k,
                if dated {
                    crate::checks::whois::tidy_date(v)
                } else {
                    v.clone()
                },
            ));
        }
    }
    if !w.nameservers.is_empty() {
        pairs.push(pair("Name servers", w.nameservers.join(", ")));
    }
    if !w.status.is_empty() {
        pairs.push(pair("Status", w.status.join(", ")));
    }
    let soon = w.days_until_expiry().filter(|d| *d < 30);
    let summary = match (soon, &w.registrar) {
        (Some(d), _) => format!("The registration runs out in {d} days"),
        (None, Some(r)) => format!("Registered with {r}"),
        (None, None) => "The registry gave no details".into(),
    };
    let status = if soon.is_some() || pairs.is_empty() {
        CheckStatus::Warning
    } else {
        CheckStatus::Pass
    };
    Some(
        TestResult::new("WHOIS Lookup", status, summary)
            .with_detail(DetailSection::key_value(None, pairs)),
    )
}

/// One certificate read from a file
pub fn certificate_file(path: &Path, format: &str, info: &CertificateInfo) -> TestResult {
    let status = if info.is_expired() {
        CheckStatus::Fail
    } else if info.is_not_yet_valid() || info.renewal_due() {
        CheckStatus::Warning
    } else {
        CheckStatus::Pass
    };
    let mut pairs = vec![pair("File", format!("{} ({format})", path.display()))];
    pairs.extend(certificate_details(info));
    pairs.push(pair("Self-signed", yes(info.is_self_signed)));
    pairs.push(pair("Can sign others", yes(info.is_ca)));
    for (k, list) in [
        ("Key usage", &info.key_usage),
        ("Extended key usage", &info.extended_key_usage),
    ] {
        if !list.is_empty() {
            pairs.push(pair(k, list.join(", ")));
        }
    }
    let mut out = TestResult::new(
        format!("Certificate: {}", info.subject_cn()),
        status,
        days_left(info),
    )
    .with_detail(DetailSection::key_value(
        Some("Certificate Details".into()),
        pairs,
    ));
    if !info.san.is_empty() {
        out = out.with_detail(DetailSection::list(
            Some("Subject Alternative Names".into()),
            info.san.clone(),
        ));
    }
    out
}

/// A DNS troubleshooting report
pub fn dns_report(r: &DnsReport) -> TestResult {
    let mut out = TestResult::new(
        format!("DNS: {}", r.name),
        r.status(),
        // The findings below say it all.
        "",
    );
    for f in &r.findings {
        out = out.with_step(TestStep {
            description: f.title.clone(),
            status: f.status,
            details: (!f.detail.is_empty()).then(|| f.detail.clone()),
        });
    }
    let headers = |h: &[&str]| h.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    if !r.records.is_empty() {
        out = out.with_detail(DetailSection::table(
            Some("Records".into()),
            headers(&["Type", "TTL", "Value"]),
            r.records
                .iter()
                .map(|x| {
                    vec![
                        x.kind.clone(),
                        crate::dns::report::span(x.ttl),
                        x.value.clone(),
                    ]
                })
                .collect(),
        ));
    }
    if !r.resolvers.is_empty() {
        out = out.with_detail(DetailSection::table(
            Some("Resolvers".into()),
            resolver_headers(),
            r.resolvers.iter().map(resolver_row).collect(),
        ));
    }
    if !r.name_servers.is_empty() {
        out = out.with_detail(DetailSection::table(
            Some(format!(
                "Name servers for {}",
                r.zone.as_deref().unwrap_or("?")
            )),
            headers(&["Server", "Answer", "Zone version", "Time"]),
            r.name_servers.iter().map(name_server_row).collect(),
        ));
    }
    if !r.reverse.is_empty() {
        out = out.with_detail(DetailSection::table(
            Some("Reverse lookups".into()),
            headers(&["Address", "Name", "Leads back"]),
            r.reverse
                .iter()
                .map(|v| {
                    let name = if v.names.is_empty() {
                        "None".into()
                    } else {
                        v.names.join(", ")
                    };
                    vec![v.ip.to_string(), name, yes(v.confirmed).into()]
                })
                .collect(),
        ));
    }
    out
}

pub fn name_server_row(n: &crate::dns::report::NameServer) -> Vec<String> {
    let answer = match &n.error {
        Some(e) => e.clone(),
        None if n.addresses.is_empty() => "No address".into(),
        None => join(n.addresses.iter()),
    };
    vec![
        n.name.clone(),
        answer,
        n.serial.map_or("-".into(), |s| s.to_string()),
        n.ms.map_or("-".into(), |m| format!("{m:.0} ms")),
    ]
}
