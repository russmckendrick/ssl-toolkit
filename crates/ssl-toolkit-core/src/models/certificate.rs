//! Certificate information types

use chrono::{DateTime, Utc};
use serde::Serialize;
use std::fmt;
use std::net::IpAddr;

/// Certificate revocation status
#[derive(Debug, Clone, Serialize)]
pub enum RevocationStatus {
    /// Certificate is not revoked
    Good,
    /// Certificate has been revoked
    Revoked {
        /// When the certificate was revoked
        revocation_date: Option<String>,
        /// Reason for revocation
        reason: Option<String>,
    },
    /// Revocation status could not be determined
    Unknown {
        /// Why the status is unknown
        reason: String,
    },
}

impl fmt::Display for RevocationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RevocationStatus::Good => write!(f, "Not Revoked"),
            RevocationStatus::Revoked { reason, .. } => {
                if let Some(r) = reason {
                    write!(f, "Revoked ({})", r)
                } else {
                    write!(f, "Revoked")
                }
            }
            RevocationStatus::Unknown { reason } => write!(f, "Unknown ({})", reason),
        }
    }
}

/// How the revocation status was determined
#[derive(Debug, Clone, Serialize)]
pub enum RevocationCheckMethod {
    /// OCSP response was stapled to the TLS handshake
    OcspStapled,
    /// OCSP response was fetched directly from the responder
    OcspDirect,
    /// Checked via CRL download
    Crl,
    /// No revocation check was performed
    None,
}

impl fmt::Display for RevocationCheckMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RevocationCheckMethod::OcspStapled => write!(f, "stapled OCSP"),
            RevocationCheckMethod::OcspDirect => write!(f, "OCSP"),
            RevocationCheckMethod::Crl => write!(f, "a CRL"),
            RevocationCheckMethod::None => write!(f, "nothing"),
        }
    }
}

/// Revocation check result
#[derive(Debug, Clone, Serialize)]
pub struct RevocationInfo {
    /// The revocation status
    pub status: RevocationStatus,
    /// How the status was determined
    pub method: RevocationCheckMethod,
    /// OCSP responder URL or CRL URL that was checked
    pub source_url: Option<String>,
    /// Whether the response was stapled
    pub stapled: bool,
    /// Who issued the CRL or OCSP response
    pub response_issuer: Option<String>,
    /// When the CRL/OCSP response was produced
    pub this_update: Option<String>,
    /// When the next CRL/OCSP response is expected
    pub next_update: Option<String>,
    /// Total number of revoked certificates in the CRL (if CRL method)
    pub crl_entries: Option<usize>,
}

/// Detailed certificate information
#[derive(Debug, Clone, Serialize)]
pub struct CertificateInfo {
    /// Certificate subject (CN)
    pub subject: String,
    /// Certificate issuer
    pub issuer: String,
    /// Serial number (hex string)
    pub serial: String,
    /// SHA-256 thumbprint
    pub thumbprint: String,
    /// Not valid before
    pub not_before: DateTime<Utc>,
    /// Not valid after
    pub not_after: DateTime<Utc>,
    /// Subject Alternative Names
    pub san: Vec<String>,
    /// Public key algorithm
    pub public_key_algorithm: String,
    /// Public key size in bits
    pub public_key_size: u32,
    /// Signature algorithm
    pub signature_algorithm: String,
    /// Whether this is a self-signed certificate
    pub is_self_signed: bool,
    /// Whether this is a CA certificate
    pub is_ca: bool,
    /// Certificate version
    pub version: u32,
    /// Key usage extensions
    pub key_usage: Vec<String>,
    /// Extended key usage
    pub extended_key_usage: Vec<String>,
    /// Raw certificate in DER format. Exports carry PEM instead.
    #[serde(skip)]
    pub raw_der: Vec<u8>,
    /// OCSP responder URL from AIA extension
    pub ocsp_responder_url: Option<String>,
    /// Where the issuer's own certificate can be downloaded (AIA)
    pub issuer_url: Option<String>,
    /// CRL distribution points
    pub crl_distribution_points: Vec<String>,
    /// Revocation check result
    pub revocation: Option<RevocationInfo>,
}

impl CertificateInfo {
    /// Calculate days until expiry (negative if expired)
    pub fn days_until_expiry(&self) -> i64 {
        let now = Utc::now();
        let duration = self.not_after.signed_duration_since(now);
        duration.num_days()
    }

    /// Check if the certificate is expired
    pub fn is_expired(&self) -> bool {
        Utc::now() > self.not_after
    }

    /// Check if the certificate is not yet valid
    pub fn is_not_yet_valid(&self) -> bool {
        Utc::now() < self.not_before
    }

    /// Check if the certificate is currently valid (time-wise)
    pub fn is_time_valid(&self) -> bool {
        let now = Utc::now();
        now >= self.not_before && now <= self.not_after
    }

    /// How long the certificate is valid for in total, in days
    pub fn lifetime_days(&self) -> i64 {
        (self.not_after - self.not_before).num_days()
    }

    /// Days before expiry at which a renewal should already have happened.
    ///
    /// A third of the lifetime, which is when ACME clients renew, and never
    /// more than 30 days. Short-lived certificates get a shorter window.
    pub fn renewal_window_days(&self) -> i64 {
        (self.lifetime_days() / 3).clamp(1, 30)
    }

    /// Whether the certificate is still valid but should have been renewed
    pub fn renewal_due(&self) -> bool {
        !self.is_expired() && self.days_until_expiry() < self.renewal_window_days()
    }

    /// Check if the certificate covers a hostname or IP address.
    ///
    /// Follows RFC 9525 and browsers: only subject alternative names count,
    /// and a wildcard covers exactly one label on the left.
    pub fn matches_hostname(&self, hostname: &str) -> bool {
        let host = hostname.trim().trim_end_matches('.').to_lowercase();
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            return false;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return self
                .san
                .iter()
                .any(|san| san.parse::<IpAddr>().is_ok_and(|s| s == ip));
        }
        self.san.iter().any(|san| {
            let san = san.trim_end_matches('.').to_lowercase();
            match san.strip_prefix("*.") {
                Some(parent) => host
                    .split_once('.')
                    .is_some_and(|(label, rest)| !label.is_empty() && rest == parent),
                None => san == host,
            }
        })
    }

    /// The common name of the subject, or the whole subject if it has none
    pub fn subject_cn(&self) -> String {
        name_part(&self.subject, "CN")
            .or_else(|| self.san.first().cloned())
            .unwrap_or_else(|| self.subject.clone())
    }

    /// The common name of the issuer, or the whole issuer if it has none
    pub fn issuer_cn(&self) -> String {
        name_part(&self.issuer, "CN").unwrap_or_else(|| self.issuer.clone())
    }

    /// The organisation that issued the certificate, falling back to its name
    pub fn issuer_org(&self) -> String {
        name_part(&self.issuer, "O").unwrap_or_else(|| self.issuer_cn())
    }

    /// Key type and size, such as "RSA 2048" or "ECDSA P-256"
    pub fn key_label(&self) -> String {
        if self.public_key_algorithm == "RSA" {
            format!("RSA {}", self.public_key_size)
        } else {
            self.public_key_algorithm.clone()
        }
    }

    /// Get the PEM encoded certificate
    pub fn to_pem(&self) -> String {
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &self.raw_der);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem
    }
}

/// Read one attribute, such as CN or O, from a distinguished name.
///
/// Values can hold commas ("O=DigiCert, Inc."), so a comma only ends a value
/// when the next attribute follows it.
pub fn name_part(dn: &str, key: &str) -> Option<String> {
    let mut found: Option<String> = None;
    let mut current: Option<(String, String)> = None;
    for piece in dn.split(',') {
        let trimmed = piece.trim_start();
        let attribute = trimmed.split_once('=').filter(|(k, _)| {
            !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
        });
        match (attribute, &mut current) {
            (Some((k, v)), _) => {
                if let Some((k, v)) = current.take()
                    && k == key
                {
                    found = found.or(Some(v));
                }
                current = Some((k.to_string(), v.to_string()));
            }
            (None, Some((_, v))) => {
                v.push(',');
                v.push_str(piece);
            }
            (None, None) => {}
        }
    }
    if let Some((k, v)) = current
        && k == key
    {
        found = found.or(Some(v));
    }
    found
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Summary of a certificate for display
#[derive(Debug, Clone, Serialize)]
pub struct CertificateSummary {
    /// Certificate type (Leaf, Intermediate, Root)
    pub cert_type: CertificateType,
    /// Subject common name
    pub subject_cn: String,
    /// Issuer common name
    pub issuer_cn: String,
    /// Valid from date
    pub valid_from: String,
    /// Valid until date
    pub valid_until: String,
    /// Days until expiry
    pub days_until_expiry: i64,
    /// Whether the certificate is valid
    pub is_valid: bool,
}

/// Type of certificate in the chain
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CertificateType {
    Leaf,
    Intermediate,
    Root,
}

impl std::fmt::Display for CertificateType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CertificateType::Leaf => write!(f, "Server Certificate"),
            CertificateType::Intermediate => write!(f, "Intermediate CA"),
            CertificateType::Root => write!(f, "Root CA"),
        }
    }
}

impl CertificateType {
    pub fn label(self) -> &'static str {
        match self {
            CertificateType::Leaf => "Certificate",
            CertificateType::Intermediate => "Intermediate",
            CertificateType::Root => "Root",
        }
    }
}
