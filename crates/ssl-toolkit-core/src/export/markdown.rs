//! Markdown, for issues and wikis

use crate::assess::fixes::{self, Server};
use crate::brand;
use crate::models::{CheckStatus, DetailSection, TestResult};
use crate::runner::Scan;
use crate::sections;

/// Stop text from a server being read as formatting or HTML
fn plain(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '\r' | '\n' => out.push(' '),
            '|' | '<' | '>' | '*' | '_' | '`' | '[' | ']' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

fn icon(s: CheckStatus) -> &'static str {
    match s {
        CheckStatus::Pass => "✅",
        CheckStatus::Warning => "⚠️",
        CheckStatus::Fail => "❌",
    }
}

fn table(out: &mut String, headers: &[String], rows: &[Vec<String>]) {
    let line = |cells: &[String]| {
        format!(
            "| {} |\n",
            cells
                .iter()
                .map(|c| plain(c))
                .collect::<Vec<_>>()
                .join(" | ")
        )
    };
    *out += &line(headers);
    *out += &format!("|{}\n", " --- |".repeat(headers.len()));
    for r in rows {
        *out += &line(r);
    }
    out.push('\n');
}

pub fn scan(scan: &Scan) -> String {
    let mut out = format!(
        "# {}: {}\n\n{} out of 100, checked {}\n\n",
        plain(&scan.target.label()),
        scan.grade(),
        scan.score(),
        scan.started.format("%-d %B %Y at %H:%M UTC")
    );
    if let Some(a) = &scan.assessment
        && !a.problems.is_empty()
    {
        out += "## What to fix\n\n";
        for p in &a.problems {
            let gain = if p.gain > 0 {
                format!(" (+{})", p.gain)
            } else {
                String::new()
            };
            let icon = if p.status == CheckStatus::Pass {
                "💡"
            } else {
                icon(p.status)
            };
            out += &format!(
                "- {icon} **{}**{gain}: {}\n",
                plain(&p.title),
                plain(&p.why)
            );
        }
        out.push('\n');
        if let Some(f) = &scan.facts {
            let issues: Vec<_> = a.problems.iter().map(|p| p.issue).collect();
            let [server, ..] = Server::order(f);
            let kind = match server {
                Server::Cloudflare => "text".into(),
                other => other.label().to_lowercase(),
            };
            out += &format!("Settings for {}:\n\n```{kind}\n", server.label());
            out += &fixes::config(server, f, &issues).join("\n");
            out += "\n```\n\n";
        }
    }
    out + &body(&sections::all(scan))
}

/// Any list of results, under a title
pub fn results(title: &str, results: &[TestResult]) -> String {
    format!("# {}\n\n{}", plain(title), body(results))
}

fn body(results: &[TestResult]) -> String {
    let mut out = String::new();
    for r in results {
        out += &format!(
            "## {} {}\n\n{}\n\n",
            icon(r.status),
            plain(&r.title),
            plain(&r.summary)
        );
        for s in &r.test_steps {
            let why = s
                .details
                .as_ref()
                .map(|d| format!(": {}", plain(d)))
                .unwrap_or_default();
            out += &format!("- {} {}{why}\n", icon(s.status), plain(&s.description));
        }
        if !r.test_steps.is_empty() {
            out.push('\n');
        }
        for d in &r.details {
            detail(&mut out, d);
        }
    }
    out + &format!("---\n\n{}\n", brand::byline())
}

fn detail(out: &mut String, d: &DetailSection) {
    let mut heading = |t: &Option<String>| {
        if let Some(t) = t {
            *out += &format!("### {}\n\n", plain(t));
        }
    };
    match d {
        DetailSection::KeyValue { title, pairs } => {
            heading(title);
            let rows: Vec<_> = pairs
                .iter()
                .map(|(k, v)| vec![k.clone(), v.clone()])
                .collect();
            table(out, &["".into(), "".into()], &rows);
        }
        DetailSection::Table {
            title,
            headers,
            rows,
        } => {
            heading(title);
            table(out, headers, rows);
        }
        DetailSection::List { title, items } => {
            heading(title);
            for i in items {
                *out += &format!("- {}\n", plain(i));
            }
            out.push('\n');
        }
        DetailSection::Text { title, content } => {
            heading(title);
            *out += &format!("{}\n\n", plain(content));
        }
        DetailSection::CertificateChain { certificates } => {
            heading(&Some("Chain".into()));
            for (i, c) in certificates.iter().enumerate() {
                *out += &format!(
                    "{}. {} ({}, until {})\n",
                    i + 1,
                    plain(&c.subject_cn),
                    c.cert_type.label().to_lowercase(),
                    c.valid_until
                );
            }
            out.push('\n');
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn text_from_the_server_cannot_break_the_page() {
        let text = super::scan(&crate::samples::sample());
        assert!(text.contains("## What to fix") && text.contains("ssl_protocols"));
        assert!(!text.contains("<b>"));
        assert!(text.contains(r"\<b\>bold\</b\> \| firm"));
    }
}
