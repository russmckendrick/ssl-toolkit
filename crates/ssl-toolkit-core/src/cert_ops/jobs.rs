//! Whole jobs on certificate files, for any interface to run

use super::{chain_verify, create, key_match, reader};
use crate::checks::CertificateChecker;
use crate::models::*;
use crate::sections;
use crate::utils::files;
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

/// Every certificate in a file that has been read
pub fn describe(
    path: &Path,
    file: &reader::Contents,
) -> Result<Vec<(TestResult, CertificateInfo)>> {
    if file.certificates.is_empty() {
        bail!("there is no certificate in {}", path.display());
    }
    let checker = CertificateChecker::new();
    let format = file.format.to_string();
    file.certificates
        .iter()
        .map(|der| {
            let info = checker.parse_certificate(der)?;
            Ok((sections::certificate_file(path, &format, &info), info))
        })
        .collect()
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

#[cfg(test)]
mod tests {
    use super::*;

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
