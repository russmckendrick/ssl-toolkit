//! Certificate comparison types
//!
//! Used to compare certificates returned from different IP addresses.

use super::CertificateInfo;
use serde::Serialize;
use std::net::IpAddr;

/// Certificate comparison result for a single IP
#[derive(Debug, Clone, Serialize)]
pub struct CertComparisonEntry {
    /// IP address that was checked
    pub ip: IpAddr,
    /// Certificate thumbprint (SHA-256)
    pub thumbprint: String,
    /// Certificate subject
    pub subject: String,
    /// Certificate issuer
    pub issuer: String,
    /// Days until expiry
    pub days_until_expiry: i64,
    /// Serial number
    pub serial: String,
    /// Whether this certificate is different from the reference
    pub is_different: bool,
    /// Specific differences from reference certificate
    pub differences: Vec<CertDifference>,
    /// Error if certificate couldn't be retrieved
    pub error: Option<String>,
}

/// Specific difference between certificates
#[derive(Debug, Clone, Serialize)]
pub enum CertDifference {
    /// Different thumbprint (fingerprint)
    Thumbprint { expected: String, actual: String },
    /// Different subject
    Subject { expected: String, actual: String },
    /// Different issuer
    Issuer { expected: String, actual: String },
    /// Different expiry
    Expiry { expected: i64, actual: i64 },
    /// Different serial number
    Serial { expected: String, actual: String },
}

impl CertDifference {
    /// Get a human-readable description of the difference
    pub fn description(&self) -> String {
        match self {
            CertDifference::Thumbprint { expected, actual } => {
                format!(
                    "Thumbprint differs: expected {}..., got {}...",
                    &expected[..16.min(expected.len())],
                    &actual[..16.min(actual.len())]
                )
            }
            CertDifference::Subject { expected, actual } => {
                format!("Subject differs: expected '{}', got '{}'", expected, actual)
            }
            CertDifference::Issuer { expected, actual } => {
                format!("Issuer differs: expected '{}', got '{}'", expected, actual)
            }
            CertDifference::Expiry { expected, actual } => {
                format!(
                    "Expiry differs: expected {} days, got {} days",
                    expected, actual
                )
            }
            CertDifference::Serial { expected, actual } => {
                format!("Serial differs: expected '{}', got '{}'", expected, actual)
            }
        }
    }

    /// Get short field name for the difference
    pub fn field_name(&self) -> &'static str {
        match self {
            CertDifference::Thumbprint { .. } => "Thumbprint",
            CertDifference::Subject { .. } => "Subject",
            CertDifference::Issuer { .. } => "Issuer",
            CertDifference::Expiry { .. } => "Expiry",
            CertDifference::Serial { .. } => "Serial",
        }
    }
}

/// Full comparison results across all IPs
#[derive(Debug, Clone, Default, Serialize)]
pub struct CertComparison {
    /// Reference IP (the one the user selected)
    pub reference_ip: Option<IpAddr>,
    /// All comparison entries
    pub entries: Vec<CertComparisonEntry>,
    /// Whether there are any differences
    pub has_differences: bool,
    /// Summary message
    pub summary: String,
}

impl CertComparison {
    /// Create a new empty comparison
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the address everything else is compared with
    pub fn set_reference(&mut self, ip: IpAddr, cert: &CertificateInfo) {
        self.reference_ip = Some(ip);
        self.entries.push(entry(ip, cert));
    }

    /// Add the certificate from another address
    pub fn compare(&mut self, ip: IpAddr, cert: &CertificateInfo) {
        let mut new = entry(ip, cert);
        if let Some(first) = self.entries.first() {
            let mut differ = |change: CertDifference, same: bool| {
                if !same {
                    new.differences.push(change);
                }
            };
            let pair = |a: &String, b: &String| (a.clone(), b.clone());
            let (expected, actual) = pair(&first.thumbprint, &cert.thumbprint);
            let same = expected == actual;
            differ(CertDifference::Thumbprint { expected, actual }, same);
            let (expected, actual) = pair(&first.subject, &cert.subject);
            let same = expected == actual;
            differ(CertDifference::Subject { expected, actual }, same);
            let (expected, actual) = pair(&first.issuer, &cert.issuer);
            let same = expected == actual;
            differ(CertDifference::Issuer { expected, actual }, same);
            let (expected, actual) = (first.days_until_expiry, cert.days_until_expiry());
            differ(
                CertDifference::Expiry { expected, actual },
                expected == actual,
            );
            let (expected, actual) = pair(&first.serial, &cert.serial);
            let same = expected == actual;
            differ(CertDifference::Serial { expected, actual }, same);
        }
        new.is_different = !new.differences.is_empty();
        self.has_differences |= new.is_different;
        self.entries.push(new);
    }

    /// Note an address whose certificate could not be read
    pub fn add_error(&mut self, ip: IpAddr, error: String) {
        self.has_differences = true;
        self.entries.push(CertComparisonEntry {
            ip,
            thumbprint: String::new(),
            subject: String::new(),
            issuer: String::new(),
            days_until_expiry: 0,
            serial: String::new(),
            is_different: true,
            differences: vec![],
            error: Some(error),
        });
    }

    /// Generate summary message
    pub fn generate_summary(&mut self) {
        let total = self.entries.len();
        let different = self.entries.iter().filter(|e| e.is_different).count();
        let errors = self.entries.iter().filter(|e| e.error.is_some()).count();

        if total <= 1 {
            self.summary = "Single IP - no comparison available".to_string();
        } else if different == 0 {
            self.summary = format!("All {} IPs return identical certificates", total);
        } else if errors > 0 && different == errors {
            self.summary = format!(
                "{} of {} IPs had errors, {} returned matching certificates",
                errors,
                total,
                total - errors
            );
        } else {
            self.summary = format!(
                "Certificate differences detected: {} of {} IPs differ",
                different, total
            );
        }
    }
}

fn entry(ip: IpAddr, cert: &CertificateInfo) -> CertComparisonEntry {
    CertComparisonEntry {
        ip,
        thumbprint: cert.thumbprint.clone(),
        subject: cert.subject.clone(),
        issuer: cert.issuer.clone(),
        days_until_expiry: cert.days_until_expiry(),
        serial: cert.serial.clone(),
        is_different: false,
        differences: vec![],
        error: None,
    }
}
