//! Read certificates and keys from PEM, DER and PKCS#12 files

use super::key_match;
use crate::utils::CertFileError;
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
use std::path::Path;
use x509_parser::prelude::*;

/// Detected certificate file format
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedFormat {
    Pem,
    Der,
    Pkcs12,
}

impl DetectedFormat {
    pub fn extension(self) -> &'static str {
        match self {
            DetectedFormat::Pem => "pem",
            DetectedFormat::Der => "der",
            DetectedFormat::Pkcs12 => "p12",
        }
    }
}

impl std::fmt::Display for DetectedFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            DetectedFormat::Pem => "PEM",
            DetectedFormat::Der => "DER",
            DetectedFormat::Pkcs12 => "PKCS#12",
        })
    }
}

/// Everything useful in a file
#[derive(Debug)]
pub struct Contents {
    pub format: DetectedFormat,
    /// DER, in file order
    pub certificates: Vec<Vec<u8>>,
    /// The first private key, as PKCS#8 DER
    pub key: Option<Vec<u8>>,
}

fn unreadable(path: &Path, message: impl Into<String>) -> CertFileError {
    CertFileError::FileReadError {
        path: path.display().to_string(),
        message: message.into(),
    }
}

fn load(path: &Path) -> Result<Vec<u8>, CertFileError> {
    std::fs::read(path).map_err(|e| unreadable(path, e.to_string()))
}

/// Detect format from raw bytes
pub fn detect_format_from_bytes(data: &[u8]) -> Result<DetectedFormat, CertFileError> {
    // PEM files may carry notes in any encoding around the blocks.
    if data.windows(11).any(|w| w == b"-----BEGIN ") {
        return Ok(DetectedFormat::Pem);
    }
    // PKCS#12 opens with the pkcs7-data identifier near the start.
    const PKCS7_DATA: &[u8] = &[
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
    ];
    let start = &data[..data.len().min(50)];
    if data.first() == Some(&0x30) && start.windows(PKCS7_DATA.len()).any(|w| w == PKCS7_DATA) {
        return Ok(DetectedFormat::Pkcs12);
    }
    if data.first() == Some(&0x30) {
        return Ok(DetectedFormat::Der);
    }
    Err(CertFileError::UnsupportedFormat {
        format: "unknown (could not detect PEM, DER, or PKCS#12)".to_string(),
    })
}

/// Read the certificates and private key in a file
pub fn read_file(path: &Path, password: Option<&str>) -> Result<Contents, CertFileError> {
    let data = load(path)?;
    let format = detect_format_from_bytes(&data).map_err(|e| unreadable(path, e.to_string()))?;
    let (certificates, key) = match format {
        DetectedFormat::Pem => {
            let blocks = ::pem::parse_many(&data)
                .map_err(|e| unreadable(path, format!("Failed to parse PEM: {e}")))?;
            let certs = blocks
                .iter()
                .filter(|p| p.tag() == "CERTIFICATE")
                .map(|p| p.contents().to_vec())
                .collect();
            // An unreadable key only matters to someone who needs the key.
            let key = blocks
                .iter()
                .find_map(|p| key_match::to_pkcs8(p.tag(), p.contents()).ok());
            (certs, key)
        }
        DetectedFormat::Der => {
            if X509Certificate::from_der(&data).is_ok() {
                (vec![data], None)
            } else {
                (Vec::new(), key_match::to_pkcs8("", &data).ok())
            }
        }
        DetectedFormat::Pkcs12 => read_pkcs12(&data, path, password.unwrap_or(""))?,
    };
    Ok(Contents {
        format,
        certificates,
        key,
    })
}

type CertsAndKey = (Vec<Vec<u8>>, Option<Vec<u8>>);

fn read_pkcs12(data: &[u8], path: &Path, password: &str) -> Result<CertsAndKey, CertFileError> {
    let store =
        KeyStore::from_pkcs12(data, password, Pkcs12ImportPolicy::Relaxed).map_err(|e| {
            CertFileError::Pkcs12Error {
                message: format!(
                    "could not open {}. Is the password right? ({e})",
                    path.display()
                ),
            }
        })?;
    let (mut certs, mut key) = (Vec::new(), None);
    for (_, entry) in store.entries() {
        match entry {
            KeyStoreEntry::PrivateKeyChain(chain) => {
                // The key's own certificates go first, whatever order the file has.
                let own = chain.certs().iter().map(|c| c.as_der().to_vec());
                certs.splice(0..0, own);
                key.get_or_insert(chain.key().as_der().to_vec());
            }
            KeyStoreEntry::Certificate(cert) => certs.push(cert.as_der().to_vec()),
            _ => {}
        }
    }
    Ok((certs, key))
}

/// Read certificates from a file, returning DER-encoded certificate bytes.
pub fn read_certificates(
    path: &Path,
    password: Option<&str>,
) -> Result<Vec<Vec<u8>>, CertFileError> {
    let contents = read_file(path, password)?;
    if contents.certificates.is_empty() {
        return Err(unreadable(path, "there is no certificate in this file"));
    }
    Ok(contents.certificates)
}
