//! Save results to a file: HTML, Markdown, JSON, a calendar, or PEM

pub mod art;
pub mod calendar;
pub mod html;
pub mod json;
pub mod markdown;
pub mod pem;

use crate::models::TestResult;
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

/// Turn sections that are not a scan, such as a DNS report, into a file
pub fn results(path: &Path, title: &str, results: &[TestResult]) -> anyhow::Result<String> {
    Ok(match Format::for_path(path)? {
        Format::Html => html::results(title, results)?,
        Format::Markdown => markdown::results(title, results),
        Format::Json => serde_json::to_string_pretty(results)?,
        f => anyhow::bail!(
            "this cannot be saved as .{}. Use .html, .md or .json",
            f.extension()
        ),
    })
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
mod tests {
    use super::*;
    use crate::samples::sample;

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
