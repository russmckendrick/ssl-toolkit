//! Run every check on one server, as many at once as their order allows

use crate::assess::{self, Assessment, Facts, clients};
use crate::checks::http::{self, HttpInfo};
use crate::checks::ocsp::signed_by;
use crate::checks::whois::WhoisInfo;
use crate::checks::{CertificateChecker, DnsChecker, OcspChecker, TcpChecker, WhoisChecker};
use crate::config::Settings;
use crate::dns::{self, DnsSecurity, DnssecStatus, security};
use crate::models::*;
use crate::tls::handshake::{self, Dialer, Handshake};
use crate::tls::{ScanEvent, StartTls, scan};
use chrono::{DateTime, Utc};
use rustls::RootCertStore;
use serde::Serialize;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

/// Ports that speak TLS from the first byte but are not websites
const NOT_WEB: &[u16] = &[
    465, 563, 636, 853, 989, 990, 992, 993, 994, 995, 3269, 5061, 5223, 5671, 6380, 6697, 8883,
];

/// The server to check
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Target {
    pub host: String,
    pub port: u16,
    /// Go straight to this address instead of asking DNS
    pub ip: Option<IpAddr>,
}

impl Target {
    /// Read what someone typed or pasted: a name, a name and port, or a URL.
    /// Names in other scripts are turned into their ASCII form.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let bad = || format!("\"{text}\" is not a host name or address");
        if text.is_empty() || text.contains(char::is_whitespace) {
            return Err(bad());
        }
        let rest = text.split_once("://").map_or(text, |(_, r)| r);
        let rest = match rest.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => format!("[{ip}]"),
            Err(_) => rest.to_string(),
        };
        let url = reqwest::Url::parse(&format!("https://{rest}")).map_err(|_| bad())?;
        let host = url.host_str().ok_or_else(bad)?;
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.');
        if host.is_empty() {
            return Err(bad());
        }
        Ok(Self {
            host: host.to_string(),
            port: url.port().unwrap_or(443),
            ip: None,
        })
    }

    /// The host, with the port when it is not 443
    pub fn label(&self) -> String {
        match (self.port, self.host.contains(':')) {
            (443, _) => self.host.clone(),
            (p, true) => format!("[{}]:{p}", self.host),
            (p, false) => format!("{}:{p}", self.host),
        }
    }
}

/// How to check
#[derive(Clone)]
pub struct Options {
    pub settings: Settings,
    pub timeout: Duration,
    pub whois: bool,
    pub roots: Arc<RootCertStore>,
    /// Protocol to switch to TLS from. Worked out from the port if not given.
    pub starttls: Option<StartTls>,
}

/// The steps shown while a scan runs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Stage {
    Dns,
    Connect,
    Handshake,
    Protocols,
    Revocation,
    Http,
    DnsSecurity,
    Whois,
}

impl Stage {
    pub const ALL: [Stage; 8] = [
        Stage::Dns,
        Stage::Connect,
        Stage::Handshake,
        Stage::Protocols,
        Stage::Revocation,
        Stage::Http,
        Stage::DnsSecurity,
        Stage::Whois,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Stage::Dns => "Look up the name",
            Stage::Connect => "Connect",
            Stage::Handshake => "Shake hands",
            Stage::Protocols => "Try every version and cipher",
            Stage::Revocation => "Check for revocation",
            Stage::Http => "Read HTTP headers",
            Stage::DnsSecurity => "Check CAA, DNSSEC and DANE",
            Stage::Whois => "Look up the registration",
        }
    }
}

/// Progress of a scan
#[derive(Debug, Clone)]
pub enum Event {
    Started(Stage),
    /// A step ended. `None` means it could not be done.
    Finished(Stage, Option<CheckStatus>, String),
    Address(IpAddr),
    Tls(ScanEvent),
    /// What the first handshake settled on
    Agreed {
        protocol: TlsProtocol,
        suite: u16,
        group: Option<String>,
        alpn: Option<String>,
        certificate_bytes: usize,
    },
    /// Names in the certificate chain, leaf first
    Chain(Vec<String>),
}

pub type Notify = Arc<dyn Fn(Event) + Send + Sync>;

/// Everything learned about one server
#[derive(Debug, Clone, Serialize)]
pub struct Scan {
    pub target: Target,
    pub ip: Option<IpAddr>,
    pub started: DateTime<Utc>,
    pub took_ms: f64,
    pub dns: Vec<DnsResult>,
    pub connect_ms: Option<f64>,
    /// Where and why the scan stopped early
    pub stopped: Option<(Stage, String)>,
    pub starttls: Option<StartTls>,
    pub tls: Option<SslInfo>,
    /// The certificates the server sent, its own first
    pub chain: Vec<CertificateInfo>,
    pub http: Option<HttpInfo>,
    pub http_error: Option<String>,
    pub dns_security: Option<DnsSecurity>,
    pub whois: Option<WhoisInfo>,
    pub whois_error: Option<String>,
    /// Certificates on the name's other addresses
    pub comparison: CertComparison,
    #[serde(skip)]
    pub facts: Option<Facts>,
    pub assessment: Option<Assessment>,
    pub clients: Vec<clients::Outcome>,
}

impl Scan {
    fn new(target: Target, options: &Options) -> Self {
        Self {
            ip: target.ip.or_else(|| target.host.parse().ok()),
            starttls: options.starttls.or_else(|| StartTls::for_port(target.port)),
            target,
            started: Utc::now(),
            took_ms: 0.0,
            dns: Vec::new(),
            connect_ms: None,
            stopped: None,
            tls: None,
            chain: Vec::new(),
            http: None,
            http_error: None,
            dns_security: None,
            whois: None,
            whois_error: None,
            comparison: CertComparison::new(),
            facts: None,
            assessment: None,
            clients: Vec::new(),
        }
    }

    pub fn certificate(&self) -> Option<&CertificateInfo> {
        self.chain.first()
    }

    pub fn grade(&self) -> Grade {
        self.assessment.as_ref().map_or(Grade::F, |a| a.grade)
    }

    pub fn score(&self) -> u32 {
        self.assessment.as_ref().map_or(0, |a| a.score)
    }

    /// The result used for the exit code. Web headers and DNS hardening are
    /// reported and graded, but do not change it.
    pub fn status(&self) -> CheckStatus {
        use assess::Issue::*;
        let Some(a) = &self.assessment else {
            return CheckStatus::Fail;
        };
        if self.stopped.is_some() || a.grade == Grade::F {
            return CheckStatus::Fail;
        }
        let core = a.problems.iter().filter(|p| {
            !matches!(
                p.issue,
                NoHsts | ShortHsts | NoRedirect | NoCaa | CaaBlocks | DnssecBroken | DaneMismatch
            )
        });
        let mut worst = CheckStatus::Pass;
        if self.dns.iter().any(|d| !d.is_success()) || self.comparison.has_differences {
            worst = CheckStatus::Warning;
        }
        for p in core {
            match p.status {
                CheckStatus::Fail => return CheckStatus::Fail,
                CheckStatus::Warning => worst = CheckStatus::Warning,
                CheckStatus::Pass => {}
            }
        }
        worst
    }
}

/// Check one server. A crash only spoils this result, not the ones beside it.
pub async fn run(target: Target, options: Arc<Options>, notify: Notify) -> Scan {
    let blank = Scan::new(target.clone(), &options);
    // Dropping the set stops the work, so a check can still be cancelled.
    let mut work = tokio::task::JoinSet::new();
    work.spawn(async move { run_here(target, &options, notify).await });
    match work.join_next().await {
        Some(Ok(scan)) => scan,
        _ => Scan {
            stopped: Some((
                Stage::Handshake,
                "this server's answer broke the check, which is a bug in ssl-toolkit".into(),
            )),
            ..blank
        },
    }
}

async fn run_here(target: Target, options: &Options, notify: Notify) -> Scan {
    let started = Instant::now();
    let mut scan = Scan::new(target, options);
    let named = scan.target.host.parse::<IpAddr>().is_err() && scan.target.host.contains('.');
    let host = scan.target.host.clone();
    let registration = async {
        if options.whois && named {
            Some(look_up_registration(&host, options, &notify).await)
        } else {
            None
        }
    };
    let (stopped, registration) = tokio::join!(check(&mut scan, options, &notify), registration);
    match registration {
        Some(Ok(info)) => scan.whois = Some(info),
        Some(Err(e)) => scan.whois_error = Some(e),
        None => {}
    }
    if let Err((stage, why)) = stopped {
        notify(Event::Finished(stage, Some(CheckStatus::Fail), why.clone()));
        scan.stopped = Some((stage, why));
    }
    scan.took_ms = ms(started.elapsed());
    scan
}

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 100_000.0).round() / 100.0
}

type Stopped = (Stage, String);

async fn check(scan: &mut Scan, options: &Options, notify: &Notify) -> Result<(), Stopped> {
    let ip = find_address(scan, options, notify).await?;
    scan.ip = Some(ip);
    notify(Event::Address(ip));
    let Target { host, port, .. } = scan.target.clone();

    notify(Event::Started(Stage::Connect));
    let connected = TcpChecker::new(options.timeout)
        .check(ip, port)
        .await
        .map_err(|e| (Stage::Connect, e.to_string()))?;
    scan.connect_ms = Some(ms(connected));
    notify(Event::Finished(
        Stage::Connect,
        Some(CheckStatus::Pass),
        format!("{} in {:.0} ms", ip, ms(connected)),
    ));

    notify(Event::Started(Stage::Handshake));
    let mut dialer = Dialer::new(&host, ip, port, scan.starttls, options.timeout);
    let hello = match handshake::handshake(&dialer).await {
        Ok(h) => h,
        // One lost packet should not fail a whole scan.
        Err(_) => handshake::handshake(&dialer)
            .await
            .map_err(|e| (Stage::Handshake, e.to_string()))?,
    };
    let checker = CertificateChecker::new();
    let mut chain = Vec::new();
    for der in &hello.chain {
        match checker.parse_certificate(der) {
            Ok(c) => chain.push(c),
            Err(e) if chain.is_empty() => return Err((Stage::Handshake, e.to_string())),
            Err(e) => tracing::debug!("skipping an unreadable certificate: {e}"),
        }
    }
    let Some(leaf) = chain.first().cloned() else {
        return Err((Stage::Handshake, "the server sent no certificate".into()));
    };
    notify(Event::Agreed {
        protocol: hello.protocol,
        suite: hello.cipher_suite,
        group: hello.group.clone(),
        alpn: hello.alpn.clone(),
        certificate_bytes: hello.chain.iter().map(Vec::len).sum(),
    });
    notify(Event::Chain(chain.iter().map(|c| c.subject_cn()).collect()));
    notify(Event::Finished(
        Stage::Handshake,
        Some(CheckStatus::Pass),
        format!(
            "{} with {}",
            hello.protocol,
            CipherSuite::from_id(hello.cipher_suite).short_name()
        ),
    ));

    // The rest do not depend on each other.
    dialer.deadline =
        Some(Instant::now() + Duration::from_secs(options.settings.ssl.scan_budget_secs));
    let web = scan.starttls.is_none() && !NOT_WEB.contains(&port);
    let others: Vec<IpAddr> = scan
        .dns
        .iter()
        .flat_map(|d| d.addresses.iter().copied())
        .filter(|a| *a != ip)
        .collect();
    let (outcome, trusted, http, dns_security, comparison) = tokio::join!(
        try_everything(&dialer, &hello, options, notify),
        judge_certificate(&hello, &leaf, options, notify),
        read_headers(web, &hello, &dialer, notify),
        check_dns_security(&hello, &leaf, &dialer, notify),
        compare_addresses(&dialer, &leaf, others),
    );
    let (trust, revocation) = trusted;
    chain[0].revocation = revocation;
    let tls = describe(&dialer, hello, outcome, trust);

    (scan.http, scan.http_error) = http;
    scan.dns_security = dns_security;
    scan.comparison = comparison;
    let facts = Facts::new(
        &host,
        &tls,
        &chain[0],
        scan.http.as_ref(),
        scan.dns_security.as_ref(),
    );
    scan.clients = clients::simulate(&facts.suites);
    scan.assessment = Some(assess::assess(&facts));
    scan.facts = Some(facts);
    scan.tls = Some(tls);
    scan.chain = chain;
    Ok(())
}

async fn find_address(
    scan: &mut Scan,
    options: &Options,
    notify: &Notify,
) -> Result<IpAddr, Stopped> {
    if let Some(ip) = scan.ip {
        notify(Event::Finished(
            Stage::Dns,
            None,
            "Skipped, using the address given".into(),
        ));
        return Ok(ip);
    }
    notify(Event::Started(Stage::Dns));
    scan.dns = DnsChecker::new(options.settings.dns_providers.clone())
        .with_timeout(options.timeout.min(Duration::from_secs(5)))
        .resolve_all(&scan.target.host)
        .await;
    let good = scan.dns.iter().filter(|d| d.is_success()).count();
    // This computer's own answer first, as that is where a browser would go.
    let Some(ip) = scan.dns.iter().find_map(|d| d.first_address()) else {
        let why = scan.dns.iter().find_map(|d| d.error.clone());
        return Err((Stage::Dns, why.unwrap_or_else(|| "no address found".into())));
    };
    let all = good == scan.dns.len();
    notify(Event::Finished(
        Stage::Dns,
        Some(if all {
            CheckStatus::Pass
        } else {
            CheckStatus::Warning
        }),
        format!("{good} of {} resolvers answered", scan.dns.len()),
    ));
    Ok(ip)
}

async fn try_everything(
    dialer: &Dialer,
    hello: &Handshake,
    options: &Options,
    notify: &Notify,
) -> scan::ScanOutcome {
    notify(Event::Started(Stage::Protocols));
    let relay = |e| notify(Event::Tls(e));
    let out = scan::scan(
        dialer,
        (hello.protocol, hello.cipher_suite),
        options.settings.ssl.check_legacy_protocols,
        &relay,
    )
    .await;
    let old = out.versions.iter().any(|v| v.is_deprecated());
    notify(Event::Finished(
        Stage::Protocols,
        Some(if old || !out.complete {
            CheckStatus::Warning
        } else {
            CheckStatus::Pass
        }),
        format!(
            "{} versions, {} ciphers{}",
            out.versions.len(),
            out.suites.len(),
            if out.complete {
                ""
            } else {
                " (cut short by the server)"
            }
        ),
    ));
    out
}

/// The certificate that signed the first one, wherever it is in the chain
fn issuer_of(chain: &[Vec<u8>]) -> Option<&Vec<u8>> {
    let (leaf, rest) = chain.split_first()?;
    rest.iter().find(|c| signed_by(leaf, c))
}

async fn judge_certificate(
    hello: &Handshake,
    leaf: &CertificateInfo,
    options: &Options,
    notify: &Notify,
) -> (TrustStatus, Option<RevocationInfo>) {
    notify(Event::Started(Stage::Revocation));
    let settings = &options.settings.ssl;
    let checker = OcspChecker::new(Duration::from_secs(settings.ocsp_timeout_secs.max(1)));
    let mut trust = handshake::judge_trust(&hello.chain, None, &options.roots);
    // If the server left out an intermediate, fetch it the way a browser would.
    let mut fetched = None;
    if matches!(trust, TrustStatus::UnknownIssuer | TrustStatus::Invalid(_))
        && issuer_of(&hello.chain).is_none()
        && let Some(url) = &leaf.issuer_url
    {
        fetched = checker.fetch_issuer(url).await.ok();
        trust = handshake::judge_trust(&hello.chain, fetched.as_deref(), &options.roots);
    }
    if !settings.check_revocation {
        notify(Event::Finished(
            Stage::Revocation,
            None,
            "Turned off in settings".into(),
        ));
        return (trust, None);
    }
    let fetched = fetched.filter(|f| signed_by(&leaf.raw_der, f));
    let issuer = issuer_of(&hello.chain).or(fetched.as_ref());
    let info = revocation(&checker, hello, leaf, issuer).await;
    let status = match info.status {
        RevocationStatus::Good => Some(CheckStatus::Pass),
        RevocationStatus::Revoked { .. } => Some(CheckStatus::Fail),
        RevocationStatus::Unknown { .. } => None,
    };
    notify(Event::Finished(
        Stage::Revocation,
        status,
        info.status.to_string(),
    ));
    (trust, Some(info))
}

async fn revocation(
    checker: &OcspChecker,
    hello: &Handshake,
    leaf: &CertificateInfo,
    issuer: Option<&Vec<u8>>,
) -> RevocationInfo {
    let none = |why: &str| RevocationInfo::unknown(RevocationCheckMethod::None, None, why);
    if leaf.is_self_signed {
        return none("self-signed certificates cannot be revoked");
    }
    let Some(issuer) = issuer else {
        return none("the issuer's certificate is missing");
    };
    let mut last = None;
    if !hello.ocsp_response.is_empty() {
        match checker.check_stapled(&hello.ocsp_response, &leaf.raw_der, issuer) {
            Ok(info) => return info,
            Err(e) => last = Some((RevocationCheckMethod::OcspStapled, None, e)),
        }
    }
    if let Some(url) = &leaf.ocsp_responder_url {
        match checker.check_direct(&leaf.raw_der, issuer, url).await {
            Ok(info) => return info,
            Err(e) => last = Some((RevocationCheckMethod::OcspDirect, Some(url.clone()), e)),
        }
    }
    for url in leaf
        .crl_distribution_points
        .iter()
        .filter(|u| u.starts_with("http"))
        .take(2)
    {
        match checker.check_crl(&leaf.raw_der, issuer, url).await {
            Ok(info) => return info,
            Err(e) => last = Some((RevocationCheckMethod::Crl, Some(url.clone()), e)),
        }
    }
    match last {
        Some((method, url, e)) => RevocationInfo::unknown(method, url, e.to_string()),
        None => none("the certificate does not say where to check"),
    }
}

async fn read_headers(
    web: bool,
    hello: &Handshake,
    dialer: &Dialer,
    notify: &Notify,
) -> (Option<HttpInfo>, Option<String>) {
    if !web {
        notify(Event::Finished(Stage::Http, None, "Not a website".into()));
        return (None, None);
    }
    notify(Event::Started(Stage::Http));
    let http2 = hello.alpn.as_deref() == Some("h2");
    match http::check(&dialer.host, dialer.ip, dialer.port, http2, dialer.timeout).await {
        Ok(info) => {
            let good = info.hsts.is_some();
            notify(Event::Finished(
                Stage::Http,
                Some(if good {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Warning
                }),
                format!(
                    "HTTP {}, {}",
                    info.status,
                    if good { "HSTS on" } else { "no HSTS" }
                ),
            ));
            (Some(info), None)
        }
        Err(e) => {
            tracing::debug!("HTTP check failed: {e:#}");
            let why = "The server did not answer an HTTP request".to_string();
            notify(Event::Finished(Stage::Http, None, why.clone()));
            (None, Some(why))
        }
    }
}

async fn check_dns_security(
    hello: &Handshake,
    leaf: &CertificateInfo,
    dialer: &Dialer,
    notify: &Notify,
) -> Option<DnsSecurity> {
    if dialer.host.parse::<IpAddr>().is_ok() || !dialer.host.contains('.') {
        notify(Event::Finished(
            Stage::DnsSecurity,
            None,
            "Needs a public name".into(),
        ));
        return None;
    }
    notify(Event::Started(Stage::DnsSecurity));
    let timeout = dialer.timeout.min(Duration::from_secs(4));
    let validating = [IpAddr::from([1, 1, 1, 1]), IpAddr::from([8, 8, 8, 8])];
    let found = security::check(
        &dns::Client::system(timeout),
        &validating,
        &dialer.host,
        dialer.port,
        &leaf.issuer_org(),
        &hello.chain,
    )
    .await;
    let status = match found.dnssec {
        DnssecStatus::Broken | DnssecStatus::NotLinked => CheckStatus::Warning,
        _ => CheckStatus::Pass,
    };
    let caa = if found.caa.is_some() {
        "CAA set"
    } else {
        "no CAA"
    };
    let dnssec = if found.dnssec == DnssecStatus::Valid {
        "DNSSEC valid"
    } else {
        "no DNSSEC"
    };
    let note = match status {
        CheckStatus::Pass => format!("{caa}, {dnssec}"),
        _ => found.dnssec.describe().to_string(),
    };
    notify(Event::Finished(Stage::DnsSecurity, Some(status), note));
    Some(found)
}

/// Fetch the certificate from the name's other addresses, to spot one that
/// was missed when it was last replaced
async fn compare_addresses(
    dialer: &Dialer,
    leaf: &CertificateInfo,
    others: Vec<IpAddr>,
) -> CertComparison {
    let mut out = CertComparison::new();
    out.set_reference(dialer.ip, leaf);
    let mut tasks = JoinSet::new();
    let mut seen = std::collections::BTreeSet::new();
    for ip in others.into_iter().filter(|ip| seen.insert(*ip)).take(8) {
        let d = Dialer::new(
            &dialer.host,
            ip,
            dialer.port,
            dialer.starttls,
            dialer.timeout,
        );
        tasks.spawn(async move { (ip, handshake::handshake(&d).await) });
    }
    let mut results = tasks.join_all().await;
    results.sort_by_key(|r| r.0);
    // Many networks have no IPv6. That is not the server's fault, so say nothing.
    let ipv6 = results.iter().any(|(ip, r)| ip.is_ipv6() && r.is_ok());
    for (ip, result) in results {
        let cert = result.map_err(|e| e.to_string()).and_then(|h| {
            let der = h.chain.first().ok_or("no certificate")?;
            CertificateChecker::new()
                .parse_certificate(der)
                .map_err(|e| e.to_string())
        });
        match cert {
            Ok(c) => out.compare(ip, &c),
            Err(_) if ip.is_ipv6() && !ipv6 => {}
            Err(e) => out.add_error(ip, e),
        }
    }
    out.generate_summary();
    out
}

async fn look_up_registration(
    host: &str,
    options: &Options,
    notify: &Notify,
) -> Result<WhoisInfo, String> {
    notify(Event::Started(Stage::Whois));
    let s = &options.settings.whois;
    let checker = WhoisChecker::new(
        Duration::from_secs(s.timeout_secs.max(1)),
        s.retry_count,
        Duration::from_millis(s.backoff_base_ms),
    );
    match checker.lookup(host).await {
        Ok(info) => {
            let soon = info.days_until_expiry().is_some_and(|d| d < 30);
            let note = match (info.days_until_expiry(), &info.registrar) {
                (Some(d), _) => format!("Registered for {d} more days"),
                (None, Some(r)) => format!("Registered with {r}"),
                (None, None) => "No registrar listed".into(),
            };
            let status = if soon {
                CheckStatus::Warning
            } else {
                CheckStatus::Pass
            };
            notify(Event::Finished(Stage::Whois, Some(status), note));
            Ok(info)
        }
        Err(e) => {
            notify(Event::Finished(Stage::Whois, None, "No answer".into()));
            Err(e.to_string())
        }
    }
}

fn describe(
    dialer: &Dialer,
    hello: Handshake,
    scan: scan::ScanOutcome,
    trust: TrustStatus,
) -> SslInfo {
    let mut versions = scan.versions;
    if !versions.contains(&hello.protocol) {
        versions.push(hello.protocol);
    }
    let mut suites = scan.suites;
    if !suites.iter().any(|s| s.id == hello.cipher_suite) {
        let mut suite = CipherSuite::from_id(hello.cipher_suite);
        suite.versions.push(hello.protocol);
        suites.push(suite);
    }
    SslInfo {
        ip: dialer.ip,
        port: dialer.port,
        protocol: hello.protocol,
        cipher_suite: CipherSuite::from_id(hello.cipher_suite).name,
        negotiated_group: hello.group,
        alpn: hello.alpn,
        supported_protocols: TlsProtocol::ALL
            .into_iter()
            .map(|p| ProtocolSupport {
                protocol: p,
                supported: versions.contains(&p),
                preferred: p == hello.protocol,
            })
            .collect(),
        cipher_suites: suites,
        key_groups: scan.groups,
        dh_bits: scan.dh_bits,
        server_cipher_order: scan.server_order,
        scan_complete: scan.complete,
        certificate_chain: hello.chain,
        secure_renegotiation: scan.secure_renegotiation,
        compression: scan.compression,
        ocsp_stapling: !hello.ocsp_response.is_empty(),
        ocsp_response: hello.ocsp_response,
        trust_verified: trust == TrustStatus::Trusted,
        trust,
        key_proven: hello.key_proven,
        handshake_ms: ms(hello.elapsed),
    }
}

#[cfg(test)]
mod tests {
    use super::Target;

    #[test]
    fn targets_are_read_however_they_are_written() {
        for (text, host, port) in [
            ("Example.com", "example.com", 443),
            ("https://example.com/a?b=c", "example.com", 443),
            ("example.com:8443", "example.com", 8443),
            ("http://example.com:8080/", "example.com", 8080),
            ("example.com.", "example.com", 443),
            ("münchen.example", "xn--mnchen-3ya.example", 443),
            ("192.0.2.1:993", "192.0.2.1", 993),
            ("2001:db8::1", "2001:db8::1", 443),
            ("[2001:db8::1]:8443", "2001:db8::1", 8443),
        ] {
            let t = Target::parse(text).unwrap();
            assert_eq!((t.host.as_str(), t.port), (host, port), "{text}");
            assert_eq!(Target::parse(&t.label()).unwrap(), t);
        }
        for bad in ["", "two words", "https://", "a:99999"] {
            assert!(Target::parse(bad).is_err(), "{bad}");
        }
    }
}
