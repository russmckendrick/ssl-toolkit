//! What each command does. Every one returns the exit code.

use super::args::*;
use super::print::{self, Progress, emit};
use crate::assess::fixes;
use crate::cert_ops::{chain_verify, convert, create, key_match, reader};
use crate::checks::CertificateChecker;
use crate::config::Settings;
use crate::dns;
use crate::export::{self, Format, html, markdown};
use crate::models::*;
use crate::runner::{self, Options, Scan, Target};
use crate::sections;
use crate::store::{self, Snapshot, Store};
use crate::tls::handshake;
use crate::utils::{CertFileError, files};
use anyhow::{Context, Result, bail};
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

pub const OK: u8 = 0;
pub const WARNINGS: u8 = 1;
pub const FAILED: u8 = 2;

/// Settings and trusted roots, from the options given
pub fn options(c: &Common) -> Result<Options> {
    let mut settings = Settings::load(c.config.as_deref())?;
    if let Some(t) = c.timeout {
        settings.ssl.connect_timeout_secs = t;
        settings.ssl.ocsp_timeout_secs = settings.ssl.ocsp_timeout_secs.min(t);
        settings.whois.timeout_secs = settings.whois.timeout_secs.min(t);
    }
    Ok(Options {
        timeout: settings.connect_timeout(),
        whois: !c.skip_whois,
        roots: handshake::trust_store(c.ca_file.as_deref())
            .with_context(|| "could not use the CA file".to_string())?,
        starttls: c.starttls,
        settings,
    })
}

pub fn target(text: &str) -> Result<Target> {
    Target::parse(text).map_err(anyhow::Error::msg)
}

fn code(s: CheckStatus) -> u8 {
    match s {
        CheckStatus::Pass => OK,
        CheckStatus::Warning => WARNINGS,
        CheckStatus::Fail => FAILED,
    }
}

/// The exit code for a scan. Thresholds, when set, take the place of warnings.
fn verdict(scan: &Scan, c: &Common) -> u8 {
    if c.fail_under.is_none() && c.expires_within.is_none() {
        return code(scan.status());
    }
    // Grades are ordered best first.
    let low = c.fail_under.is_some_and(|g| scan.grade() > g);
    let soon = c.expires_within.is_some_and(|days| {
        scan.certificate()
            .is_none_or(|cert| cert.days_until_expiry() < days)
    });
    if low || soon || scan.stopped.is_some() {
        FAILED
    } else {
        OK
    }
}

fn remember(scan: &Scan, c: &Common) {
    if !c.no_history
        && let Err(e) = Store::open().record(&Snapshot::from(scan))
    {
        eprintln!("The result was not added to the history: {e}");
    }
}

/// Tell someone where a file went, on standard error so output stays clean
fn saved(path: &Path) {
    eprintln!("Saved {}", path.display());
}

/// Check one server
pub async fn check(cli: &Cli) -> Result<u8> {
    let c = &cli.common;
    let Some(domain) = &cli.domain else {
        bail!("give a server to check, such as: ssl-toolkit -d example.com");
    };
    let mut target = target(domain)?;
    target.port = cli.port.unwrap_or(target.port);
    target.ip = cli.ip;
    // Fail before the wait, not after it.
    if let Some(path) = &c.output {
        Format::for_path(path)?;
        if path.exists() && !c.force {
            bail!(
                "{} already exists. Use --force to replace it",
                path.display()
            );
        }
    }
    let options = options(c)?;
    let scan = {
        let progress = Progress::new("Starting");
        runner::run(target, Arc::new(options), progress.notify()).await
    };
    remember(&scan, c);
    if c.json {
        emit(&(export::json::scan(&scan)? + "\n"));
    } else if cli.quiet {
        emit(&format!("{}\n", scan.grade()));
    } else {
        emit(&print::scan(&scan, c.verbose));
    }
    if let Some(path) = &c.output {
        export::save(&scan, path, c.force)?;
        saved(path);
    }
    Ok(verdict(&scan, c))
}

/// Check many servers, a few at a time. Results keep the order given.
async fn check_all(targets: Vec<Target>, c: &Common, parallel: u8) -> Result<Vec<Scan>> {
    let options = Arc::new(options(c)?);
    let progress = Progress::new("Starting");
    let total = targets.len();
    let mut waiting = targets.into_iter().enumerate();
    let mut running = JoinSet::new();
    let mut done = Vec::new();
    loop {
        while running.len() < usize::from(parallel)
            && let Some((i, t)) = waiting.next()
        {
            let options = options.clone();
            running.spawn(async move { (i, runner::run(t, options, Arc::new(|_| ())).await) });
        }
        progress.say(format!("Checked {} of {total}", done.len()));
        match running.join_next().await {
            Some(result) => {
                let (i, scan) = result?;
                remember(&scan, c);
                done.push((i, scan));
            }
            None => break,
        }
    }
    done.sort_by_key(|d| d.0);
    Ok(done.into_iter().map(|d| d.1).collect())
}

fn report_all(scans: &[Scan], c: &Common) -> Result<u8> {
    if c.json {
        emit(&(export::json::scans(scans)? + "\n"));
    } else if c.verbose {
        emit(
            &scans
                .iter()
                .map(|s| print::scan(s, true))
                .collect::<String>(),
        );
    } else {
        let list: Vec<Snapshot> = scans.iter().map(Snapshot::from).collect();
        emit(&(print::header("Results") + "\n" + &print::snapshots(&list, false) + "\n"));
    }
    if let Some(path) = &c.output {
        let text = match Format::for_path(path)? {
            Format::Json => export::json::scans(scans)?,
            Format::Html | Format::Markdown => {
                let title = format!("{} servers", scans.len());
                let results: Vec<TestResult> = scans.iter().map(summary).collect();
                render_results(path, &title, &results)?
            }
            f => bail!(
                "{} files hold one server. Use .html, .md or .json",
                f.extension()
            ),
        };
        files::save(path, text.as_bytes(), false, c.force)?;
        saved(path);
    }
    Ok(scans.iter().map(|s| verdict(s, c)).max().unwrap_or(OK))
}

/// A whole scan as one section, for reports on several servers
fn summary(s: &Scan) -> TestResult {
    let mut r = TestResult::new(
        format!("{}: {}", s.target.label(), s.grade()),
        s.grade().status(),
        html::verdict(s),
    );
    for p in s.assessment.iter().flat_map(|a| &a.problems) {
        r = r.with_step(TestStep {
            description: p.title.clone(),
            status: p.status,
            details: Some(p.why.clone()),
        });
    }
    match s.certificate() {
        Some(cert) => r.with_detail(DetailSection::key_value(
            None,
            sections::certificate_details(cert),
        )),
        None => r,
    }
}

pub async fn scan(args: &ScanArgs, c: &Common) -> Result<u8> {
    let mut text = args.hosts.join("\n");
    if let Some(path) = &args.file {
        let mut more = String::new();
        if path.as_os_str() == "-" {
            std::io::stdin().read_to_string(&mut more)?;
        } else {
            more = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
        }
        text = text + "\n" + &more;
    }
    let (targets, bad) = store::read_targets(&text);
    if !bad.is_empty() {
        bail!("not host names: {}", bad.join(", "));
    }
    if targets.is_empty() {
        bail!("there are no servers in the list");
    }
    report_all(&check_all(targets, c, args.parallel).await?, c)
}

pub async fn dns(args: &DnsArgs, c: &Common) -> Result<u8> {
    let options = options(c)?;
    let kinds = if args.kinds.is_empty() {
        dns::report::USUAL
            .iter()
            .filter_map(|k| record_type(k).ok())
            .collect()
    } else {
        args.kinds.clone()
    };
    // Accept a pasted URL here too, but leave names like _dmarc.example.com be.
    let name = match args.name.contains("://") {
        true => target(&args.name)?.host,
        false => args.name.clone(),
    };
    let report = {
        let _progress = Progress::new(&format!("Looking up {name}"));
        let timeout = options.timeout.min(Duration::from_secs(5));
        dns::troubleshoot(
            &name,
            &kinds,
            args.server,
            &options.settings.dns_providers,
            timeout,
        )
        .await
    };
    let result = sections::dns_report(&report);
    let json = || serde_json::to_string_pretty(&report);
    if c.json {
        emit(&(json()? + "\n"));
    } else {
        emit(&format!("\n{}", print::section(&result)));
    }
    if let Some(path) = &c.output {
        let text = match Format::for_path(path)? {
            Format::Json => json()?,
            _ => render_results(path, &result.title, std::slice::from_ref(&result))?,
        };
        files::save(path, text.as_bytes(), false, c.force)?;
        saved(path);
    }
    Ok(code(report.status()))
}

pub async fn compare(left: &str, right: &str, c: &Common) -> Result<u8> {
    let scans = check_all(vec![target(left)?, target(right)?], c, 2).await?;
    let (a, b) = (Snapshot::from(&scans[0]), Snapshot::from(&scans[1]));
    let rows = store::compare(&a, &b);
    if c.json {
        emit(&(serde_json::to_string_pretty(&rows)? + "\n"));
    } else {
        let title = format!("{} and {}", a.target, b.target);
        emit(
            &(print::header(&title)
                + "\n"
                + &print::comparison(&a.target, &b.target, &rows)
                + "\n"),
        );
    }
    Ok(if scans.iter().any(|s| s.stopped.is_some()) {
        FAILED
    } else {
        OK
    })
}

pub async fn fix(host: &str, server: fixes::Server, c: &Common) -> Result<u8> {
    let scan = check_all(vec![target(host)?], c, 1).await?.remove(0);
    let (Some(a), Some(f)) = (&scan.assessment, &scan.facts) else {
        bail!("{}", html::verdict(&scan));
    };
    let issues: Vec<_> = a.problems.iter().map(|p| p.issue).collect();
    let lines = fixes::config(server, f, &issues);
    if lines.is_empty() {
        eprintln!("Nothing to fix on {}.", scan.target.label());
    } else {
        let after = crate::assess::what_if(f, &issues);
        let label = scan.target.label();
        eprintln!(
            "{} for {label}: {} becomes {}\n",
            server.label(),
            a.grade,
            after.grade
        );
        emit(&(lines.join("\n") + "\n"));
    }
    Ok(OK)
}

pub async fn watch(action: &WatchAction, c: &Common) -> Result<u8> {
    let store = Store::open();
    match action {
        WatchAction::Add { hosts } => {
            for host in hosts
                .iter()
                .map(|h| target(h))
                .collect::<Result<Vec<_>>>()?
            {
                let word = if store.watch(&host)? {
                    "Watching"
                } else {
                    "Already watching"
                };
                eprintln!("{word} {}", host.label());
            }
        }
        WatchAction::Remove { hosts } => {
            for host in hosts
                .iter()
                .map(|h| target(h))
                .collect::<Result<Vec<_>>>()?
            {
                if !store.unwatch(&host)? {
                    bail!("{} is not on the watchlist", host.label());
                }
                eprintln!("No longer watching {}", host.label());
            }
        }
        WatchAction::List => {
            let history = store.history(None);
            let list = store.watchlist();
            let known: Vec<Snapshot> = list
                .iter()
                .filter_map(|t| history.iter().find(|s| s.target == t.label()).cloned())
                .collect();
            if c.json {
                let names: Vec<String> = list.iter().map(Target::label).collect();
                let json = serde_json::json!({ "watching": names, "last_results": known });
                emit(&(serde_json::to_string_pretty(&json)? + "\n"));
                return Ok(OK);
            }
            if list.is_empty() {
                eprintln!(
                    "The watchlist is empty. Add a server with: ssl-toolkit watch add example.com"
                );
                return Ok(OK);
            }
            let mut text = print::header("Watchlist") + "\n";
            if !known.is_empty() {
                text += &print::snapshots(&known, true);
            }
            for t in list
                .iter()
                .filter(|t| !known.iter().any(|s| s.target == t.label()))
            {
                text += &format!("  · {} has not been checked yet\n", t.label());
            }
            emit(&(text + "\n"));
        }
        WatchAction::Check { parallel } => {
            let list = store.watchlist();
            if list.is_empty() {
                bail!(
                    "the watchlist is empty. Add a server with: ssl-toolkit watch add example.com"
                );
            }
            return report_all(&check_all(list, c, *parallel).await?, c);
        }
    }
    Ok(OK)
}

pub fn history(host: Option<&str>, clear: bool, c: &Common) -> Result<u8> {
    let store = Store::open();
    let label = host.map(target).transpose()?.map(|t| t.label());
    if clear {
        let n = store.forget(label.as_deref())?;
        eprintln!("Deleted {n} result{}", if n == 1 { "" } else { "s" });
        return Ok(OK);
    }
    let list = store.history(label.as_deref());
    if c.json {
        emit(&(serde_json::to_string_pretty(&list)? + "\n"));
    } else if list.is_empty() {
        eprintln!("There are no past results yet.");
    } else {
        let mut text = print::header("History") + "\n" + &print::snapshots(&list, true) + "\n";
        // For one host, show what changed since the time before.
        if let (Some(_), [new, old, ..]) = (&label, list.as_slice()) {
            let rows = store::compare(old, new);
            let changed: Vec<_> = rows.into_iter().filter(|r| !r.same).collect();
            if changed.is_empty() {
                text += "  Nothing changed between the last two checks.\n\n";
            } else {
                text += &(print::comparison("Before", "Latest", &changed) + "\n");
            }
        }
        emit(&text);
    }
    Ok(OK)
}

pub fn cert(action: &CertAction, c: &Common) -> Result<u8> {
    match action {
        CertAction::Info(a) => cert_info(a, c),
        CertAction::Verify(a) => cert_verify(a, c),
        CertAction::Convert(a) => cert_convert(a, c),
        CertAction::Create(a) => cert_create(a, c),
    }
}

/// Run something that may need a password, asking for one if it fails without
fn with_password<T>(
    given: Option<&str>,
    path: &Path,
    f: impl Fn(Option<&str>) -> Result<T, CertFileError>,
) -> Result<T> {
    match f(given) {
        Err(CertFileError::Pkcs12Error { .. })
            // In the full-screen interface the form has a field for it.
            if given.is_none()
                && !crossterm::terminal::is_raw_mode_enabled().unwrap_or(false)
                && std::io::stdin().is_terminal()
                && std::io::stderr().is_terminal() =>
        {
            eprint!("Password for {}: ", path.display());
            let password = console::Term::stderr().read_secure_line()?;
            Ok(f(Some(&password))?)
        }
        r => Ok(r?),
    }
}

/// Print results, and save them if asked
fn finish(title: &str, results: &[TestResult], c: &Common) -> Result<()> {
    if c.json {
        emit(&(serde_json::to_string_pretty(results)? + "\n"));
    } else {
        emit(&format!(
            "\n{}",
            results.iter().map(print::section).collect::<String>()
        ));
    }
    if let Some(path) = &c.output {
        files::save(
            path,
            render_results(path, title, results)?.as_bytes(),
            false,
            c.force,
        )?;
        saved(path);
    }
    Ok(())
}

fn render_results(path: &Path, title: &str, results: &[TestResult]) -> Result<String> {
    Ok(match Format::for_path(path)? {
        Format::Html => html::results(title, results)?,
        Format::Markdown => markdown::results(title, results),
        Format::Json => serde_json::to_string_pretty(results)?,
        f => bail!(
            "this cannot be saved as .{}. Use .html, .md or .json",
            f.extension()
        ),
    })
}

/// Read every certificate in some files
pub fn inspect(
    files: &[PathBuf],
    password: Option<&str>,
) -> Result<(Vec<TestResult>, Vec<CertificateInfo>)> {
    let checker = CertificateChecker::new();
    let (mut results, mut infos) = (Vec::new(), Vec::new());
    for path in files {
        let file = with_password(password, path, |p| reader::read_file(path, p))?;
        if file.certificates.is_empty() {
            bail!("there is no certificate in {}", path.display());
        }
        for der in &file.certificates {
            let info = checker.parse_certificate(der)?;
            results.push(sections::certificate_file(
                path,
                &file.format.to_string(),
                &info,
            ));
            infos.push(info);
        }
    }
    Ok((results, infos))
}

fn cert_info(a: &CertInfoArgs, c: &Common) -> Result<u8> {
    let (results, infos) = inspect(&a.files, a.password.as_deref())?;
    // Scripts get the certificate itself rather than the text about it.
    if c.json {
        emit(&(serde_json::to_string_pretty(&infos)? + "\n"));
        return Ok(OK);
    }
    match &c.output {
        Some(path) if Format::for_path(path)? == Format::Calendar => {
            finish(
                "",
                &results,
                &Common {
                    output: None,
                    ..c.clone()
                },
            )?;
            let first = &infos[0];
            let text = export::calendar::reminders(&first.subject_cn(), first);
            files::save(path, text.as_bytes(), false, c.force)?;
            saved(path);
        }
        _ => finish(&names(&a.files), &results, c)?,
    }
    Ok(OK)
}

fn names(files: &[PathBuf]) -> String {
    let list: Vec<String> = files
        .iter()
        .map(|f| {
            f.file_name()
                .unwrap_or(f.as_os_str())
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    list.join(", ")
}

/// Whether a key belongs to a certificate
pub fn verify_pair(cert: &Path, key: &Path) -> Result<TestResult> {
    let certs = reader::read_certificates(cert, None)?;
    let key_info = key_match::read_private_key(key)?;
    let same = key_match::keys_match(&certs[0], &key_info)?;
    let (status, summary) = match same {
        true => (CheckStatus::Pass, "The private key and certificate match"),
        false => (
            CheckStatus::Fail,
            "The private key does NOT match the certificate",
        ),
    };
    let pairs = vec![
        ("Certificate".to_string(), cert.display().to_string()),
        (
            "Private key".to_string(),
            format!("{} ({})", key.display(), key_info.key_type),
        ),
    ];
    Ok(TestResult::new("Key Pair Verification", status, summary)
        .with_detail(DetailSection::key_value(None, pairs)))
}

/// Whether the certificates in a file form a chain
pub fn verify_chain(
    path: &Path,
    host: Option<&str>,
    roots: &rustls::RootCertStore,
) -> Result<TestResult> {
    let certs = reader::read_certificates(path, None)?;
    let v = chain_verify::verify_chain(&certs, host, roots)?;
    let status = if v.is_valid {
        CheckStatus::Pass
    } else {
        CheckStatus::Fail
    };
    let mut r = TestResult::new("Chain Validation", status, v.summary);
    r.test_steps = v
        .steps
        .into_iter()
        .map(|s| TestStep {
            description: s.description,
            status: s.status,
            details: s.details,
        })
        .collect();
    Ok(r)
}

fn cert_verify(a: &CertVerifyArgs, c: &Common) -> Result<u8> {
    let mut results = Vec::new();
    if let (Some(cert), Some(key)) = (&a.cert, &a.key) {
        results.push(verify_pair(cert, key)?);
    }
    if let Some(chain) = &a.chain {
        let roots = handshake::trust_store(c.ca_file.as_deref())?;
        results.push(verify_chain(chain, a.hostname.as_deref(), &roots)?);
    }
    finish("Certificate check", &results, c)?;
    let failed = results.iter().any(|r| r.status == CheckStatus::Fail);
    Ok(if failed { FAILED } else { OK })
}

fn cert_convert(a: &CertConvertArgs, c: &Common) -> Result<u8> {
    let input = a
        .input
        .as_ref()
        .or(a.cert.as_ref())
        .context("give a file to convert")?;
    let to = a.to.into();
    let made = with_password(a.password.as_deref(), input, |p| {
        convert::convert(input, a.key.as_deref(), to, p)
    })?;
    let output = c
        .output
        .clone()
        .unwrap_or_else(|| convert::default_output_path(input, to));
    files::save(&output, &made.bytes, made.private, c.force)?;
    if c.json {
        emit(
            &(serde_json::json!({ "output": output, "private": made.private }).to_string() + "\n"),
        );
        return Ok(OK);
    }
    emit(&format!(
        "{} Saved {}\n",
        print::icon(CheckStatus::Pass),
        output.display()
    ));
    if made.private {
        eprintln!("It holds a private key, so only you can read it.");
    }
    if let Some(note) = made.note {
        eprintln!("{note}.");
    }
    Ok(OK)
}

/// A file name for a host name, which may be a wildcard or an address
pub fn base_name(host: &str) -> PathBuf {
    PathBuf::from(
        host.trim()
            .trim_start_matches("*.")
            .replace(['/', '\\', ':'], "_"),
    )
}

/// Make the files for `cert create`. Returns where they went, key first.
pub fn create_files(
    order: &create::Order,
    days: Option<u32>,
    base: &Path,
    force: bool,
) -> Result<(PathBuf, PathBuf)> {
    // Not `with_extension`, which would eat the end of "example.com".
    let named = |suffix: &str| {
        let mut name = base.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    };
    let (key, document) = (
        named(".key"),
        named(if days.is_some() { ".pem" } else { ".csr" }),
    );
    // Check both first, so a clash does not leave half a pair behind.
    if let Some(taken) = [&key, &document].into_iter().find(|p| p.exists() && !force) {
        bail!(
            "{} already exists. Use --force to replace it",
            taken.display()
        );
    }
    let made = match days {
        Some(d) => create::self_signed(order, d)?,
        None => create::signing_request(order)?,
    };
    files::save(&key, made.key.as_bytes(), true, force)?;
    files::save(&document, made.document.as_bytes(), false, force)?;
    Ok((key, document))
}

fn cert_create(a: &CertCreateArgs, c: &Common) -> Result<u8> {
    let order = create::Order {
        names: a.names.clone(),
        organisation: a.org.clone(),
        key_type: a.key_type,
    };
    let base = c.output.clone().unwrap_or_else(|| base_name(&a.names[0]));
    let (key, document) = create_files(&order, a.self_signed.then_some(a.days), &base, c.force)?;
    if c.json {
        emit(&(serde_json::json!({ "key": key, "document": document }).to_string() + "\n"));
        return Ok(OK);
    }
    let tick = print::icon(CheckStatus::Pass);
    let kind = if a.self_signed {
        "self-signed certificate"
    } else {
        "signing request, to send to a CA"
    };
    emit(&format!(
        "{tick} {} ({} private key, keep it secret)\n{tick} {} ({kind})\n",
        key.display(),
        a.key_type.label(),
        document.display()
    ));
    Ok(OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds_replace_warnings() {
        let mut scan = crate::export::tests::sample();
        let plain = Common::default();
        assert_ne!(verdict(&scan, &plain), OK);
        let limit = |g, d| Common {
            fail_under: g,
            expires_within: d,
            ..Default::default()
        };
        assert_eq!(verdict(&scan, &limit(Some(Grade::F), None)), OK);
        assert_eq!(verdict(&scan, &limit(Some(Grade::A), None)), FAILED);
        assert_eq!(verdict(&scan, &limit(None, Some(14))), OK);
        assert_eq!(verdict(&scan, &limit(None, Some(120))), FAILED);
        scan.stopped = Some((crate::runner::Stage::Connect, "refused".into()));
        assert_eq!(verdict(&scan, &limit(Some(Grade::F), None)), FAILED);
    }

    #[test]
    fn creating_keeps_dots_in_names_and_never_leaves_half_a_pair() {
        let dir = tempfile::tempdir().unwrap();
        let order = create::Order {
            names: vec!["example.com".into()],
            ..Default::default()
        };
        let base = dir.path().join("example.com");
        let (key, doc) = create_files(&order, None, &base, false).unwrap();
        assert!(key.ends_with("example.com.key") && doc.ends_with("example.com.csr"));
        std::fs::remove_file(&key).unwrap();
        assert!(create_files(&order, None, &base, false).is_err());
        assert!(!key.exists());
    }
}
