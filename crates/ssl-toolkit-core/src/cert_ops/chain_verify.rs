//! Check that the certificates in a file form a working chain

use crate::checks::CertificateChecker;
use crate::models::{CertificateInfo, CheckStatus, TrustStatus};
use crate::tls::handshake;
use crate::utils::CertFileError;
use rustls::RootCertStore;
use x509_parser::prelude::*;

/// Result of chain validation
#[derive(Debug)]
pub struct ChainValidationResult {
    /// Whether the overall chain is valid
    pub is_valid: bool,
    /// Individual step results
    pub steps: Vec<ChainStep>,
    /// Summary message
    pub summary: String,
}

/// A single step in chain validation
#[derive(Debug)]
pub struct ChainStep {
    pub description: String,
    /// `Warning` is worth knowing, but does not make the chain invalid
    pub status: CheckStatus,
    pub details: Option<String>,
}

/// Validate a certificate chain, leaf first.
///
/// Checks that each certificate is in date and signed by the next, that the
/// leaf covers `hostname`, and whether the chain leads to a trusted root. A
/// chain from a private CA is still valid, so trust is only reported.
pub fn verify_chain(
    certs_der: &[Vec<u8>],
    hostname: Option<&str>,
    roots: &RootCertStore,
) -> Result<ChainValidationResult, CertFileError> {
    let unreadable = |i: usize, e: String| CertFileError::ChainError {
        message: format!("certificate {} cannot be read: {e}", i + 1),
    };
    let checker = CertificateChecker::new();
    let mut infos: Vec<CertificateInfo> = Vec::new();
    let mut parsed: Vec<X509Certificate> = Vec::new();
    for (i, der) in certs_der.iter().enumerate() {
        infos.push(
            checker
                .parse_certificate(der)
                .map_err(|e| unreadable(i, e.to_string()))?,
        );
        parsed.push(
            X509Certificate::from_der(der)
                .map_err(|e| unreadable(i, e.to_string()))?
                .1,
        );
    }
    let Some(leaf) = infos.first() else {
        return Err(CertFileError::ChainError {
            message: "there are no certificates in the chain".to_string(),
        });
    };

    let mut steps = Vec::new();
    let mut step = |ok: bool, description: String, details: String| {
        steps.push(ChainStep {
            description,
            status: if ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            details: (!ok).then_some(details),
        });
    };
    if let Some(host) = hostname {
        step(
            leaf.matches_hostname(host),
            format!("{host} is covered by the certificate"),
            format!("It covers {}", leaf.san.join(", ")),
        );
    }
    for info in &infos {
        let when = if info.is_expired() {
            format!("It expired on {}", info.not_after.format("%-d %B %Y"))
        } else {
            format!("It starts on {}", info.not_before.format("%-d %B %Y"))
        };
        step(
            info.is_time_valid(),
            format!("{} is in date", info.subject_cn()),
            when,
        );
    }
    for (i, pair) in parsed.windows(2).enumerate() {
        let (child, parent) = (infos[i].subject_cn(), infos[i + 1].subject_cn());
        let named = pair[0].issuer() == pair[1].subject();
        let signed = pair[0].verify_signature(Some(pair[1].public_key())).is_ok();
        step(
            named && signed,
            format!("{child} is signed by {parent}"),
            if named {
                "The names match but the signature is wrong".into()
            } else {
                format!(
                    "It was issued by {}. Check the order of the file",
                    infos[i].issuer_cn()
                )
            },
        );
    }
    let failed = steps
        .iter()
        .filter(|s| s.status == CheckStatus::Fail)
        .count();
    let trust = handshake::judge_trust(certs_der, None, roots);
    steps.push(ChainStep {
        description: "Leads to a root trusted by browsers".into(),
        status: match trust {
            TrustStatus::Trusted => CheckStatus::Pass,
            _ => CheckStatus::Warning,
        },
        details: (trust != TrustStatus::Trusted)
            .then(|| format!("{trust}. That is expected for a private CA")),
    });

    let count = |n: usize, what: &str| format!("{n} {what}{}", if n == 1 { "" } else { "s" });
    Ok(ChainValidationResult {
        is_valid: failed == 0,
        summary: if failed == 0 {
            format!("Chain is valid ({})", count(infos.len(), "certificate"))
        } else {
            format!("Chain is not valid: {} found", count(failed, "problem"))
        },
        steps,
    })
}
