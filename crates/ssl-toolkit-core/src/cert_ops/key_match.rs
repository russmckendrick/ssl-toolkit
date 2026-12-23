//! Private keys: which kind they are, and whether they belong to a certificate
//!
//! Supports RSA, EC P-256, EC P-384 and Ed25519 keys in PKCS#8, PKCS#1 and
//! SEC1 formats.

use crate::utils::CertFileError;
use pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::path::Path;
use x509_parser::prelude::*;

/// Information about a parsed private key
#[derive(Debug)]
pub struct PrivateKeyInfo {
    /// The SubjectPublicKeyInfo bytes derived from the private key
    pub public_key_spki: Vec<u8>,
    /// Key type description
    pub key_type: String,
}

fn bad(message: impl Into<String>) -> CertFileError {
    CertFileError::KeyParseError {
        message: message.into(),
    }
}

/// Read and parse a private key from a file (PEM or DER)
pub fn read_private_key(path: &Path) -> Result<PrivateKeyInfo, CertFileError> {
    identify(&read_pkcs8(path)?)
}

/// Read a private key from a file as PKCS#8 DER
pub fn read_pkcs8(path: &Path) -> Result<Vec<u8>, CertFileError> {
    let data = std::fs::read(path).map_err(|e| CertFileError::FileReadError {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    let Ok(blocks) = ::pem::parse_many(&data) else {
        return to_pkcs8("", &data);
    };
    if blocks.is_empty() {
        return to_pkcs8("", &data);
    }
    match blocks.iter().find(|p| p.tag().ends_with("PRIVATE KEY")) {
        Some(p) => to_pkcs8(p.tag(), p.contents()),
        None => Err(bad(format!(
            "there is no private key in {}",
            path.display()
        ))),
    }
}

/// Turn any supported key into PKCS#8. An empty tag means the format is unknown.
pub fn to_pkcs8(tag: &str, der: &[u8]) -> Result<Vec<u8>, CertFileError> {
    if tag == "ENCRYPTED PRIVATE KEY" {
        return Err(bad(
            "the key is protected by a passphrase. Remove it first with: openssl pkey -in key.pem -out plain.pem",
        ));
    }
    let wrapped = |k: pkcs8::Result<pkcs8::SecretDocument>| k.ok().map(|d| d.as_bytes().to_vec());
    let any = tag.is_empty();
    if (any || tag == "PRIVATE KEY") && identify(der).is_ok() {
        return Ok(der.to_vec());
    }
    if (any || tag == "RSA PRIVATE KEY")
        && let Ok(k) = rsa::RsaPrivateKey::from_pkcs1_der(der)
        && let Some(out) = wrapped(k.to_pkcs8_der())
    {
        return Ok(out);
    }
    if any || tag == "EC PRIVATE KEY" {
        if let Ok(k) = p256::SecretKey::from_sec1_der(der)
            && let Some(out) = wrapped(k.to_pkcs8_der())
        {
            return Ok(out);
        }
        if let Ok(k) = p384::SecretKey::from_sec1_der(der)
            && let Some(out) = wrapped(k.to_pkcs8_der())
        {
            return Ok(out);
        }
    }
    Err(bad(
        "this is not a key type that can be read (RSA, EC P-256, EC P-384 or Ed25519)",
    ))
}

/// Work out a PKCS#8 key's type and public half
pub fn identify(der: &[u8]) -> Result<PrivateKeyInfo, CertFileError> {
    use rsa::traits::PublicKeyParts;
    let info = |spki: pkcs8::spki::Result<pkcs8::Document>, key_type: String| {
        Ok(PrivateKeyInfo {
            public_key_spki: spki.map_err(|e| bad(e.to_string()))?.as_bytes().to_vec(),
            key_type,
        })
    };
    if let Ok(k) = rsa::RsaPrivateKey::from_pkcs8_der(der) {
        let bits = k.size() * 8;
        return info(k.to_public_key().to_public_key_der(), format!("RSA {bits}"));
    }
    if let Ok(k) = p256::SecretKey::from_pkcs8_der(der) {
        return info(k.public_key().to_public_key_der(), "EC P-256".into());
    }
    if let Ok(k) = p384::SecretKey::from_pkcs8_der(der) {
        return info(k.public_key().to_public_key_der(), "EC P-384".into());
    }
    if let Ok(k) = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(der),
        &rcgen::PKCS_ED25519,
    ) {
        return Ok(PrivateKeyInfo {
            public_key_spki: rcgen::PublicKeyData::subject_public_key_info(&k),
            key_type: "Ed25519".into(),
        });
    }
    Err(bad("this key type is not supported"))
}

/// Check if a private key matches a certificate by comparing SubjectPublicKeyInfo
pub fn keys_match(cert_der: &[u8], key_info: &PrivateKeyInfo) -> Result<bool, CertFileError> {
    let (_, cert) =
        X509Certificate::from_der(cert_der).map_err(|e| CertFileError::FileReadError {
            path: "<certificate>".to_string(),
            message: format!("Failed to parse certificate: {e}"),
        })?;
    Ok(cert.public_key().raw == key_info.public_key_spki.as_slice())
}
