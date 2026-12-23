//! Make private keys, certificate signing requests and self-signed certificates

use crate::utils::CertFileError;
use pkcs8::EncodePrivateKey;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "lowercase"))]
pub enum KeyType {
    /// Small, fast and supported everywhere
    #[default]
    P256,
    P384,
    /// Not accepted by public CAs yet
    Ed25519,
    /// For clients too old for elliptic curves
    Rsa2048,
    Rsa4096,
}

impl KeyType {
    pub const ALL: [KeyType; 5] = [
        KeyType::P256,
        KeyType::P384,
        KeyType::Ed25519,
        KeyType::Rsa2048,
        KeyType::Rsa4096,
    ];

    pub fn label(self) -> &'static str {
        match self {
            KeyType::P256 => "ECDSA P-256",
            KeyType::P384 => "ECDSA P-384",
            KeyType::Ed25519 => "Ed25519",
            KeyType::Rsa2048 => "RSA 2048",
            KeyType::Rsa4096 => "RSA 4096",
        }
    }

    fn generate(self) -> Result<KeyPair, CertFileError> {
        let bits = match self {
            KeyType::P256 => {
                return KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(failed);
            }
            KeyType::P384 => {
                return KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).map_err(failed);
            }
            KeyType::Ed25519 => return KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(failed),
            KeyType::Rsa2048 => 2048,
            KeyType::Rsa4096 => 4096,
        };
        let key = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, bits).map_err(failed)?;
        let der = key.to_pkcs8_der().map_err(failed)?;
        let der = PrivatePkcs8KeyDer::from(der.as_bytes());
        KeyPair::from_pkcs8_der_and_sign_algo(&der, &rcgen::PKCS_RSA_SHA256).map_err(failed)
    }
}

fn failed(e: impl std::fmt::Display) -> CertFileError {
    CertFileError::CreateError {
        message: e.to_string(),
    }
}

/// What to put in the certificate
#[derive(Debug, Clone, Default)]
pub struct Order {
    /// Host names and IP addresses. The first becomes the common name.
    pub names: Vec<String>,
    pub organisation: Option<String>,
    pub key_type: KeyType,
}

/// A new private key and what was made with it, both PEM
#[derive(Debug)]
pub struct Created {
    pub key: String,
    pub document: String,
}

fn params(order: &Order) -> Result<CertificateParams, CertFileError> {
    let names: Vec<String> = order
        .names
        .iter()
        .map(|n| n.trim().trim_end_matches('.').to_lowercase())
        .filter(|n| !n.is_empty())
        .collect();
    let Some(first) = names.first().cloned() else {
        return Err(failed("give at least one host name"));
    };
    if let Some(wrong) = names.iter().find(|n| !valid_name(n)) {
        return Err(failed(format!(
            "\"{wrong}\" is not a host name or IP address"
        )));
    }
    let mut p = CertificateParams::new(names).map_err(failed)?;
    p.distinguished_name = DistinguishedName::new();
    // Common names are limited to 64 characters. The full name is in the SANs.
    if first.len() <= 64 {
        p.distinguished_name.push(DnType::CommonName, first);
    }
    if let Some(org) = &order.organisation {
        p.distinguished_name
            .push(DnType::OrganizationName, org.trim());
    }
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    Ok(p)
}

fn valid_name(name: &str) -> bool {
    let host = name.strip_prefix("*.").unwrap_or(name);
    name.parse::<IpAddr>().is_ok()
        || (host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            }))
}

/// Make a key and a request to send to a CA
pub fn signing_request(order: &Order) -> Result<Created, CertFileError> {
    let params = params(order)?;
    let key = order.key_type.generate()?;
    let csr = params.serialize_request(&key).map_err(failed)?;
    Ok(Created {
        document: csr.pem().map_err(failed)?,
        key: key.serialize_pem(),
    })
}

/// Make a key and a certificate signed with it, for testing
pub fn self_signed(order: &Order, days: u32) -> Result<Created, CertFileError> {
    use chrono::Datelike;
    let mut params = params(order)?;
    let key = order.key_type.generate()?;
    let day = |d: chrono::DateTime<chrono::Utc>| {
        rcgen::date_time_ymd(d.year(), d.month() as u8, d.day() as u8)
    };
    let now = chrono::Utc::now();
    params.not_before = day(now);
    params.not_after = now
        .checked_add_days(chrono::Days::new(days.into()))
        .filter(|d| d.year() < 10_000)
        .map(day)
        .ok_or_else(|| failed("that is too many days"))?;
    Ok(Created {
        document: params.self_signed(&key).map_err(failed)?.pem(),
        key: key.serialize_pem(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert_ops::key_match;
    use crate::checks::CertificateChecker;
    use x509_parser::prelude::*;

    fn order(key_type: KeyType) -> Order {
        Order {
            names: vec![
                "Example.com".into(),
                "*.example.com".into(),
                "192.0.2.1".into(),
            ],
            organisation: Some("Example, Ltd".into()),
            key_type,
        }
    }

    #[test]
    fn self_signed_certificates_match_their_key_for_every_type() {
        for t in KeyType::ALL {
            let c = self_signed(&order(t), 90).unwrap();
            let cert = ::pem::parse(&c.document).unwrap();
            let info = CertificateChecker::new()
                .parse_certificate(cert.contents())
                .unwrap();
            assert_eq!(info.lifetime_days(), 90);
            assert!(info.matches_hostname("www.example.com") && info.matches_hostname("192.0.2.1"));
            assert_eq!(info.issuer_org(), "Example, Ltd");
            let key = key_match::to_pkcs8("PRIVATE KEY", ::pem::parse(&c.key).unwrap().contents())
                .unwrap();
            let key = key_match::identify(&key).unwrap();
            assert!(
                key_match::keys_match(cert.contents(), &key).unwrap(),
                "{t:?}"
            );
        }
    }

    #[test]
    fn requests_are_signed_and_name_the_host() {
        let c = signing_request(&order(KeyType::P256)).unwrap();
        let der = ::pem::parse(&c.document).unwrap();
        let (_, csr) = X509CertificationRequest::from_der(der.contents()).unwrap();
        csr.verify_signature().unwrap();
        assert!(
            csr.certification_request_info
                .subject
                .to_string()
                .contains("CN=example.com")
        );
    }

    #[test]
    fn refuses_names_that_make_no_sense() {
        for bad in ["", "https://example.com", "a..b", "-x.com", "exa mple.com"] {
            let o = Order {
                names: vec![bad.into()],
                ..Default::default()
            };
            assert!(signing_request(&o).is_err(), "{bad}");
        }
        assert!(self_signed(&order(KeyType::P256), u32::MAX).is_err());
    }
}
