//! Self-contained HTML reports: no scripts, no fonts or images to download

use crate::assess::fixes::{self, Server};
use crate::assess::{Assessment, Issue, what_if};
use crate::brand;
use crate::export::{Format, calendar, file_name, pem};
use crate::models::*;
use crate::runner::Scan;
use crate::sections;
use crate::tls::suites::Strength;
use base64::{Engine, engine::general_purpose::STANDARD};
use minijinja::{Environment, Value, context};

const TEMPLATE: &str = include_str!("../../templates/report.html");

fn tone(s: CheckStatus) -> &'static str {
    match s {
        CheckStatus::Pass => "pass",
        CheckStatus::Warning => "warn",
        CheckStatus::Fail => "fail",
    }
}

fn score_tone(score: u32) -> &'static str {
    tone(Grade::from_score(score).status())
}

/// The lockup as two SVG paths, one for each colour
fn logo() -> Value {
    let (mut client, mut server, mut width) = (String::new(), String::new(), 0);
    for (y, row) in brand::LOCKUP.lines().enumerate() {
        width = row.len();
        for (x, c) in row.chars().enumerate() {
            match c {
                'B' => server += &format!("M{x} {y}h1v1h-1z"),
                'A' | 'W' => client += &format!("M{x} {y}h1v1h-1z"),
                _ => {}
            }
        }
    }
    context! { client, server, width }
}

fn page(title: &str, heading: &str, when: String, more: Value) -> anyhow::Result<String> {
    let mut env = Environment::new();
    // The name ends in .html, which turns on escaping. Much of the text comes
    // from servers.
    env.add_template("report.html", TEMPLATE)?;
    Ok(env.get_template("report.html")?.render(context! {
        title, heading, when,
        version => brand::VERSION,
        url => brand::URL,
        favicon => STANDARD.encode(brand::ICON_SVG),
        logo => logo(),
        ..more
    })?)
}

fn section(r: &TestResult) -> Value {
    let details: Vec<Value> = r
        .details
        .iter()
        .map(|d| match d {
            DetailSection::KeyValue { title, pairs } => context! { title, pairs },
            DetailSection::Table {
                title,
                headers,
                rows,
            } => context! { title, headers, rows },
            DetailSection::List { title, items } => context! { title, items },
            DetailSection::Text { title, content } => context! { title, text => content },
            DetailSection::CertificateChain { certificates } => context! {
                title => "Chain",
                items => certificates.iter().map(|c| &c.subject_cn).collect::<Vec<_>>(),
            },
        })
        .collect();
    context! {
        title => r.title,
        status => tone(r.status),
        summary => r.summary,
        steps => steps(&r.test_steps),
        details,
    }
}

fn steps(list: &[TestStep]) -> Vec<Value> {
    list.iter()
        .map(|s| context! { status => tone(s.status), description => s.description, details => s.details })
        .collect()
}

fn now() -> String {
    chrono::Utc::now()
        .format("%-d %B %Y, %H:%M UTC")
        .to_string()
}

/// A report made only of sections, for certificate files and DNS
pub fn results(heading: &str, results: &[TestResult]) -> anyhow::Result<String> {
    let sections: Vec<Value> = results.iter().map(section).collect();
    page(heading, heading, now(), context! { sections })
}

/// One sentence that sums up a scan
pub fn verdict(scan: &Scan) -> String {
    let Some(a) = &scan.assessment else {
        let why = scan.stopped.as_ref().map_or("unknown", |s| s.1.as_str());
        return format!("The check could not finish: {why}.");
    };
    let count = |s| a.problems.iter().filter(|p| p.status == s).count();
    let things = |n: usize| {
        if n == 1 {
            "One thing needs".into()
        } else {
            format!("{n} things need")
        }
    };
    match (count(CheckStatus::Fail), count(CheckStatus::Warning)) {
        (0, 0) => "Set up well. Nothing needs fixing.".into(),
        (0, n) if a.grade >= Grade::D => format!("Badly out of date. {} attention.", things(n)),
        (0, n) => format!("Safe to use. {} attention.", things(n)),
        (n, _) => format!("{} fixing now.", things(n)),
    }
}

pub fn scan(scan: &Scan) -> anyhow::Result<String> {
    let label = scan.target.label();
    let when = scan.started.format("%-d %B %Y, %H:%M UTC").to_string();
    let a = scan.assessment.clone().unwrap_or_else(|| Assessment {
        grade: Grade::F,
        score: 0,
        categories: Vec::new(),
        problems: Vec::new(),
    });

    let mut start = 0.0;
    let arcs: Vec<Value> = a
        .categories
        .iter()
        .map(|c| {
            let weight = f64::from(c.category.weight());
            let arc = context! {
                name => c.category.label(),
                score => c.score,
                tone => score_tone(c.score),
                start => start + 0.75,
                length => weight - 1.5,
                filled => (weight - 1.5) * f64::from(c.score) / 100.0,
            };
            start += weight;
            arc
        })
        .collect();
    let problems: Vec<Value> = a
        .problems
        .iter()
        .map(|p| context! { status => tone(p.status), title => p.title, why => p.why, gain => p.gain })
        .collect();
    let issues: Vec<Issue> = a.problems.iter().map(|p| p.issue).collect();
    let configs: Vec<Value> = scan
        .facts
        .iter()
        .flat_map(|f| Server::ALL.map(|s| (s, fixes::config(s, f, &issues))))
        .filter(|(_, lines)| !lines.is_empty())
        .map(|(s, lines)| context! { server => s.label(), text => lines.join("\n") })
        .collect();
    let best = scan
        .facts
        .as_ref()
        .map_or(a.grade, |f| what_if(f, &issues).grade);

    let mut view = context! {
        grade => a.grade.as_str(),
        score => a.score,
        tone => tone(a.grade.status()),
        best => best.as_str(),
        verdict => verdict(scan),
        arcs, problems, configs,
    };
    let mut downloads = Vec::new();
    if let (Some(t), Some(cert)) = (&scan.tls, scan.certificate()) {
        view = context! { ..tls_view(scan, t), ..cert_view(scan, cert), ..view };
        for (format, kind, text) in [
            (
                Format::Pem,
                "application/x-pem-file",
                pem::chain(&scan.chain),
            ),
            (
                Format::Calendar,
                "text/calendar",
                calendar::reminders(&label, cert),
            ),
        ] {
            downloads.push(context! {
                name => file_name(&label, format),
                label => format.label(),
                data => STANDARD.encode(text),
                kind,
            });
        }
    }
    // TLS and the certificate have their own layouts above, when they exist.
    let sections: Vec<Value> = [
        sections::dns(scan),
        sections::tcp(scan),
        if scan.tls.is_none() {
            sections::tls(scan)
        } else {
            None
        },
        sections::http(scan),
        sections::dns_security(scan),
        sections::whois(scan),
    ]
    .iter()
    .flatten()
    .map(section)
    .collect();
    page(
        &format!("{label}: {}", a.grade),
        &label,
        when,
        context! { scan => view, sections, downloads },
    )
}

fn tls_view(scan: &Scan, t: &SslInfo) -> Value {
    let versions: Vec<Value> = t
        .supported_protocols
        .iter()
        .map(|p| {
            let (tone, note) = match (p.supported, p.protocol.is_secure()) {
                (true, true) => ("pass", "On"),
                (true, false) => ("fail", "On, turn it off"),
                (false, true) if p.protocol == TlsProtocol::Tls13 => ("warn", "Off, turn it on"),
                (false, _) => ("none", "Off"),
            };
            context! { name => p.protocol.to_string(), tone, note }
        })
        .collect();
    let suites: Vec<Value> = t
        .cipher_suites
        .iter()
        .map(|c| {
            let versions: Vec<String> = c.versions.iter().map(|v| v.to_string()).collect();
            context! {
                name => c.name,
                strength => c.strength.label(),
                tone => match c.strength {
                    Strength::Strong => "pass",
                    Strength::Weak => "warn",
                    Strength::Insecure => "fail",
                },
                versions => versions.join(", "),
            }
        })
        .collect();
    // The rows that the layout above does not already show.
    let pairs = sections::tls(scan)
        .into_iter()
        .flat_map(|r| r.details)
        .find_map(|d| match d {
            DetailSection::KeyValue { pairs, .. } => Some(
                pairs
                    .into_iter()
                    .filter(|(k, _)| {
                        !["Protocol", "Cipher Suite", "Accepted versions"].contains(&k.as_str())
                    })
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        });
    let clients: Vec<Value> = scan
        .clients
        .iter()
        .map(|c| match &c.agreed {
            Some((v, suite)) => context! {
                name => c.client,
                tone => if v.is_secure() { "pass" } else { "warn" },
                result => format!("{v}, {suite}"),
            },
            None => context! {
                name => c.client,
                tone => "fail",
                result => format!("Cannot connect: {}", c.reason.as_deref().unwrap_or("unknown")),
            },
        })
        .collect();
    context! {
        versions, suites, clients,
        tls => pairs,
        complete => t.scan_complete,
        agreed => format!("{} and {}", t.protocol, crate::tls::suites::short_name(&t.cipher_suite)),
    }
}

fn cert_view(scan: &Scan, cert: &CertificateInfo) -> Value {
    let r = sections::certificate(scan);
    let status = r.as_ref().map_or(CheckStatus::Fail, |r| r.status);
    let total = (cert.not_after - cert.not_before).num_seconds().max(1) as f64;
    let used = (chrono::Utc::now() - cert.not_before).num_seconds() as f64 / total * 100.0;
    let chain: Vec<Value> = scan
        .chain
        .iter()
        .enumerate()
        .map(|(i, c)| {
            context! {
                name => c.subject_cn(),
                kind => sections::chain_kind(i, c).label(),
                issuer => c.issuer_cn(),
                days => sections::days_left(c).to_lowercase(),
            }
        })
        .collect();
    let addresses = (scan.comparison.entries.len() > 1).then(|| {
        context! {
            headers => ["Address", "Certificate", "Expires in"],
            rows => scan.comparison.entries.iter().map(sections::comparison_row).collect::<Vec<_>>(),
        }
    });
    context! {
        chain, addresses,
        revocation => cert.revocation.as_ref().map(sections::revocation),
        cert => context! {
            status => tone(status),
            tone => tone(if cert.is_expired() {
                CheckStatus::Fail
            } else if cert.renewal_due() {
                CheckStatus::Warning
            } else {
                CheckStatus::Pass
            }),
            summary => r.as_ref().map(|r| &r.summary),
            steps => r.as_ref().map(|r| steps(&r.test_steps)),
            used => used.clamp(0.0, 100.0).round(),
            from => sections::date(cert.not_before),
            until => sections::date(cert.not_after),
            pairs => sections::certificate_details(cert),
            names => cert.san,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_loads_nothing_and_escapes_what_servers_say() {
        let html = scan(&crate::export::tests::sample()).unwrap();
        assert!(!html.contains("<b>bold</b>"));
        assert!(html.contains("&lt;b&gt;bold"));
        for bad in [
            "<script",
            "@import",
            "fonts.googleapis",
            "src=\"http",
            "url(",
        ] {
            assert!(!html.contains(bad), "{bad}");
        }
        assert!(html.contains("What to fix") && html.contains("ssl_protocols"));
        assert!(html.contains("download=\"example.com.ics\""));
    }

    #[test]
    fn section_only_reports_work() {
        let r = TestResult::new("Chain Validation", CheckStatus::Pass, "Fine <i>");
        let html = results("chain.pem", &[r]).unwrap();
        assert!(html.contains("Chain Validation") && html.contains("&lt;i&gt;"));
    }
}
