//! Convert certificates and keys between PEM, DER and PKCS#12

use super::key_match;
use super::reader::{Contents, DetectedFormat, read_file};
use crate::utils::CertFileError;
use p12_keystore::{Certificate, KeyStore, KeyStoreEntry, PrivateKey, PrivateKeyChain};
use sha1::{Digest, Sha1};
use std::path::{Path, PathBuf};

/// A converted file, ready to save
#[derive(Debug)]
pub struct Converted {
    pub bytes: Vec<u8>,
    /// Whether it holds a private key, and so must be kept from other users
    pub private: bool,
    /// Something the reader should know about what was left out
    pub note: Option<String>,
}

fn failed(message: impl Into<String>) -> CertFileError {
    CertFileError::ConversionError {
        message: message.into(),
    }
}

/// Convert one file. `key` is a separate private key, for PKCS#12.
pub fn convert(
    input: &Path,
    key: Option<&Path>,
    to: DetectedFormat,
    password: Option<&str>,
) -> Result<Converted, CertFileError> {
    let mut contents = read_file(input, password)?;
    if let Some(path) = key {
        contents.key = Some(key_match::read_pkcs8(path)?);
    }
    if contents.certificates.is_empty() && (contents.key.is_none() || to != DetectedFormat::Pem) {
        return Err(failed(format!(
            "there is no certificate in {}",
            input.display()
        )));
    }
    match to {
        DetectedFormat::Pem => Ok(to_pem(&contents)),
        DetectedFormat::Der => {
            let left = contents.certificates.len() - 1;
            Ok(Converted {
                bytes: contents.certificates.swap_remove(0),
                private: false,
                note: (left > 0 || contents.key.is_some()).then(|| {
                    "DER holds one certificate, so only the first was converted".to_string()
                }),
            })
        }
        DetectedFormat::Pkcs12 => to_pkcs12(&contents, password.unwrap_or("")),
    }
}

fn to_pem(contents: &Contents) -> Converted {
    let mut out = String::new();
    if let Some(key) = &contents.key {
        out += &::pem::encode(&::pem::Pem::new("PRIVATE KEY", key.clone()));
    }
    for cert in &contents.certificates {
        out += &::pem::encode(&::pem::Pem::new("CERTIFICATE", cert.clone()));
    }
    Converted {
        bytes: out.into_bytes(),
        private: contents.key.is_some(),
        note: None,
    }
}

fn to_pkcs12(contents: &Contents, password: &str) -> Result<Converted, CertFileError> {
    let broken = |e: p12_keystore::error::Error| CertFileError::Pkcs12Error {
        message: e.to_string(),
    };
    let key = contents
        .key
        .as_ref()
        .ok_or_else(|| failed("PKCS#12 needs a private key as well. Add --key key.pem"))?;
    if !key_match::keys_match(&contents.certificates[0], &key_match::identify(key)?)? {
        return Err(CertFileError::KeyMismatch);
    }
    let certs = contents
        .certificates
        .iter()
        .map(|c| Certificate::from_der(c))
        .collect::<Result<Vec<_>, _>>()
        .map_err(broken)?;
    // Links the key to its certificate. By custom, the certificate's SHA-1.
    let id = Sha1::digest(&contents.certificates[0]).to_vec();
    let key = PrivateKey::from_der(key).map_err(broken)?;
    let mut store = KeyStore::new();
    store.add_entry(
        "cert",
        KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(id, key, certs)),
    );
    Ok(Converted {
        bytes: store.writer(password).write().map_err(broken)?,
        private: true,
        note: password
            .is_empty()
            .then(|| "The file has no password. Add one with --password".to_string()),
    })
}

/// Generate a default output path by changing the extension
pub fn default_output_path(input: &Path, to: DetectedFormat) -> PathBuf {
    input.with_extension(to.extension())
}
