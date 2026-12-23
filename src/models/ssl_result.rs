//! What the TLS handshake and the protocol scan found

use crate::tls::suites::{self, Strength};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;

/// TLS protocol versions, oldest first
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TlsProtocol {
    Ssl30,
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

impl fmt::Display for TlsProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TlsProtocol::Ssl30 => "SSLv3",
            TlsProtocol::Tls10 => "TLS 1.0",
            TlsProtocol::Tls11 => "TLS 1.1",
            TlsProtocol::Tls12 => "TLS 1.2",
            TlsProtocol::Tls13 => "TLS 1.3",
        })
    }
}

impl TlsProtocol {
    /// Newest first, the order everything is shown in
    pub const ALL: [TlsProtocol; 5] = [
        TlsProtocol::Tls13,
        TlsProtocol::Tls12,
        TlsProtocol::Tls11,
        TlsProtocol::Tls10,
        TlsProtocol::Ssl30,
    ];

    /// The version number sent on the wire
    pub fn wire(self) -> u16 {
        match self {
            TlsProtocol::Ssl30 => 0x0300,
            TlsProtocol::Tls10 => 0x0301,
            TlsProtocol::Tls11 => 0x0302,
            TlsProtocol::Tls12 => 0x0303,
            TlsProtocol::Tls13 => 0x0304,
        }
    }

    pub fn from_wire(v: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.wire() == v)
    }

    /// Check if this protocol is considered secure
    pub fn is_secure(&self) -> bool {
        *self >= TlsProtocol::Tls12
    }

    /// Check if this protocol is deprecated
    pub fn is_deprecated(&self) -> bool {
        !self.is_secure()
    }
}

/// Protocol support status
#[derive(Debug, Clone, Serialize)]
pub struct ProtocolSupport {
    pub protocol: TlsProtocol,
    pub supported: bool,
    pub preferred: bool,
}

/// One cipher suite the server accepted, and in which versions
#[derive(Debug, Clone, Serialize)]
pub struct CipherSuite {
    /// Number assigned by IANA
    pub id: u16,
    /// IANA name (e.g., TLS_AES_256_GCM_SHA384)
    pub name: String,
    /// Key exchange algorithm
    pub key_exchange: String,
    /// Authentication algorithm
    pub authentication: String,
    /// Encryption algorithm
    pub encryption: String,
    /// MAC algorithm
    pub mac: String,
    /// Key size in bits
    pub key_size: u32,
    /// Whether this cipher is considered secure
    pub is_secure: bool,
    /// Whether this cipher has known weaknesses
    pub has_weakness: bool,
    /// Overall rating
    pub strength: Strength,
    /// Versions the server accepted it in, newest first
    pub versions: Vec<TlsProtocol>,
}

impl CipherSuite {
    /// Describe a suite by its IANA number
    pub fn from_id(id: u16) -> Self {
        let s = suites::describe(id);
        Self {
            id,
            key_exchange: s.key_exchange.to_string(),
            authentication: s.authentication.to_string(),
            encryption: s.encryption.to_string(),
            mac: s.mac.to_string(),
            key_size: s.bits,
            is_secure: s.strength != Strength::Insecure,
            has_weakness: s.strength != Strength::Strong,
            strength: s.strength,
            versions: Vec::new(),
            name: s.name,
        }
    }

    /// The name without the parts every suite shares
    pub fn short_name(&self) -> String {
        suites::short_name(&self.name)
    }

    /// Whether past traffic stays safe if the server's key leaks later
    pub fn forward_secret(&self) -> bool {
        matches!(self.key_exchange.as_str(), "ECDHE" | "DHE" | "(EC)DHE")
    }
}

/// A Diffie-Hellman group the server accepts
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyGroup {
    pub id: u16,
    pub name: String,
    pub post_quantum: bool,
}

/// Why the certificate chain is or is not trusted
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum TrustStatus {
    /// Leads to a trusted root
    Trusted,
    /// Leads to a trusted root only after fetching a certificate the server left out
    Incomplete,
    /// The certificate signed itself
    SelfSigned,
    /// Signed by an authority that is not in the trust store
    UnknownIssuer,
    /// Rejected for another reason
    Invalid(String),
}

impl fmt::Display for TrustStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrustStatus::Trusted => f.write_str("Trusted"),
            TrustStatus::Incomplete => f.write_str("Intermediate certificate missing"),
            TrustStatus::SelfSigned => f.write_str("Self-signed"),
            TrustStatus::UnknownIssuer => f.write_str("Unknown issuer"),
            TrustStatus::Invalid(why) => write!(f, "Rejected: {why}"),
        }
    }
}

/// Complete SSL/TLS analysis results
#[derive(Debug, Clone, Serialize)]
pub struct SslInfo {
    /// Target IP address
    pub ip: IpAddr,
    /// Target port
    pub port: u16,
    /// Negotiated protocol
    pub protocol: TlsProtocol,
    /// Negotiated cipher suite
    pub cipher_suite: String,
    /// Key exchange group of the negotiated handshake
    pub negotiated_group: Option<String>,
    /// Application protocol the server picked, such as h2
    pub alpn: Option<String>,
    /// List of supported protocols
    pub supported_protocols: Vec<ProtocolSupport>,
    /// List of supported cipher suites
    pub cipher_suites: Vec<CipherSuite>,
    /// Key exchange groups the server accepts
    pub key_groups: Vec<KeyGroup>,
    /// Size of the server's finite field Diffie-Hellman prime, if it uses one
    pub dh_bits: Option<u32>,
    /// Whether the server picks the cipher suite rather than the client
    pub server_cipher_order: Option<bool>,
    /// Whether the full protocol and cipher scan finished
    pub scan_complete: bool,
    /// Certificate chain as the server sent it (DER). Exports carry PEM instead.
    #[serde(skip)]
    pub certificate_chain: Vec<Vec<u8>>,
    /// Whether renegotiation is protected (TLS 1.3 has none to protect).
    /// `None` when the server would not say.
    pub secure_renegotiation: Option<bool>,
    /// Whether TLS-level compression is on, which allows the CRIME attack
    pub compression: bool,
    /// Whether OCSP stapling is supported
    pub ocsp_stapling: bool,
    /// Raw OCSP response bytes (from stapling)
    #[serde(skip)]
    pub ocsp_response: Vec<u8>,
    /// Whether the certificate chain leads to a trusted root
    pub trust_verified: bool,
    /// Why the chain is or is not trusted
    pub trust: TrustStatus,
    /// Whether the server proved it holds the certificate's private key, or
    /// `None` if that could not be checked
    pub key_proven: Option<bool>,
    /// Time taken by the handshake, in milliseconds
    pub handshake_ms: f64,
}

impl SslInfo {
    pub fn supports(&self, p: TlsProtocol) -> bool {
        self.supported_protocols
            .iter()
            .any(|s| s.protocol == p && s.supported)
    }

    pub fn post_quantum(&self) -> bool {
        self.key_groups.iter().any(|g| g.post_quantum)
    }
}
