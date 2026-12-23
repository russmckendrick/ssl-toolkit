//! JSON for scripts
//!
//! The keys from the first version are still here: `domain`, `ip`, `port`,
//! `grade`, `score`, `report` and `cert_comparison`. Everything else is new.

use crate::brand;
use crate::models::TestResult;
use crate::runner::Scan;
use crate::sections;
use serde::Serialize;

#[derive(Serialize)]
struct Tool {
    name: &'static str,
    version: &'static str,
    url: &'static str,
}

#[derive(Serialize)]
struct Report {
    domain: String,
    ip: String,
    port: u16,
    grade: crate::models::Grade,
    score: u32,
    dns_result: Option<TestResult>,
    tcp_result: Option<TestResult>,
    ssl_result: Option<TestResult>,
    certificate_result: Option<TestResult>,
    whois_result: Option<TestResult>,
    http_result: Option<TestResult>,
    dns_security_result: Option<TestResult>,
    timestamp: chrono::DateTime<chrono::Utc>,
}

#[derive(Serialize)]
struct Output<'a> {
    tool: Tool,
    domain: String,
    ip: String,
    port: u16,
    grade: &'static str,
    score: u32,
    status: crate::models::CheckStatus,
    /// Why the check stopped, if it did
    error: Option<&'a str>,
    report: Report,
    cert_comparison: &'a crate::models::CertComparison,
    details: &'a Scan,
}

fn output(scan: &Scan) -> Output<'_> {
    let ip = scan.ip.map(|i| i.to_string()).unwrap_or_default();
    Output {
        tool: Tool {
            name: brand::NAME,
            version: brand::VERSION,
            url: brand::URL,
        },
        domain: scan.target.host.clone(),
        ip: ip.clone(),
        port: scan.target.port,
        grade: scan.grade().as_str(),
        score: scan.score(),
        status: scan.status(),
        error: scan.stopped.as_ref().map(|s| s.1.as_str()),
        report: Report {
            domain: scan.target.host.clone(),
            ip,
            port: scan.target.port,
            grade: scan.grade(),
            score: scan.score(),
            dns_result: sections::dns(scan),
            tcp_result: sections::tcp(scan),
            ssl_result: sections::tls(scan),
            certificate_result: sections::certificate(scan),
            whois_result: sections::whois(scan),
            http_result: sections::http(scan),
            dns_security_result: sections::dns_security(scan),
            timestamp: scan.started,
        },
        cert_comparison: &scan.comparison,
        details: scan,
    }
}

pub fn scan(scan: &Scan) -> serde_json::Result<String> {
    serde_json::to_string_pretty(&output(scan))
}

pub fn scans(scans: &[Scan]) -> serde_json::Result<String> {
    serde_json::to_string_pretty(&scans.iter().map(output).collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    #[test]
    fn keeps_the_keys_scripts_already_use() {
        let text = super::scan(&crate::export::tests::sample()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        for key in [
            "domain",
            "ip",
            "port",
            "grade",
            "score",
            "report",
            "cert_comparison",
        ] {
            assert!(!v[key].is_null(), "{key}");
        }
        for key in [
            "dns_result",
            "tcp_result",
            "ssl_result",
            "certificate_result",
            "timestamp",
        ] {
            assert!(!v["report"][key].is_null(), "{key}");
        }
        assert_eq!(v["details"]["tls"]["cipher_suites"][0]["is_secure"], true);
    }
}
