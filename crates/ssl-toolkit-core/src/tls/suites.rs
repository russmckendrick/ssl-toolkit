//! Cipher suites and key exchange groups, and how good each one is

use crate::models::TlsProtocol;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Strength {
    /// Authenticated encryption with forward secrecy
    Strong,
    /// No known practical break, but built on parts browsers are retiring
    Weak,
    /// Broken, or offers no real protection
    Insecure,
}

impl Strength {
    pub fn label(self) -> &'static str {
        match self {
            Strength::Strong => "Strong",
            Strength::Weak => "Weak",
            Strength::Insecure => "Insecure",
        }
    }
}

/// TLS 1.3 suites, in the order a modern client offers them
pub const TLS13: &[(u16, &str)] = &[
    (0x1301, "TLS_AES_128_GCM_SHA256"),
    (0x1302, "TLS_AES_256_GCM_SHA384"),
    (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
    (0x1304, "TLS_AES_128_CCM_SHA256"),
    (0x1305, "TLS_AES_128_CCM_8_SHA256"),
];

/// Every older suite worth asking about, strongest first
pub const OLDER: &[(u16, &str)] = &[
    (0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
    (0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xC0AC, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM"),
    (0xC0AD, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM"),
    (0xC0AE, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8"),
    (0xC0AF, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8"),
    (0xC09E, "TLS_DHE_RSA_WITH_AES_128_CCM"),
    (0xC09F, "TLS_DHE_RSA_WITH_AES_256_CCM"),
    (0xC05C, "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256"),
    (0xC05D, "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384"),
    (0xC060, "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256"),
    (0xC061, "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384"),
    (0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"),
    (0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
    (0xC072, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256"),
    (0xC073, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC076, "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256"),
    (0xC077, "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
    (0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"),
    (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x0045, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA"),
    (0x0088, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA"),
    (0x009A, "TLS_DHE_RSA_WITH_SEED_CBC_SHA"),
    (0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (0xC09C, "TLS_RSA_WITH_AES_128_CCM"),
    (0xC09D, "TLS_RSA_WITH_AES_256_CCM"),
    (0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
    (0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA"),
    (0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA"),
    (0x0096, "TLS_RSA_WITH_SEED_CBC_SHA"),
    (0x0007, "TLS_RSA_WITH_IDEA_CBC_SHA"),
    (0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"),
    (0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
    (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
    (0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
    (0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA"),
    (0x0009, "TLS_RSA_WITH_DES_CBC_SHA"),
    (0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"),
    (0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"),
    (0x00A6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256"),
    (0x00A7, "TLS_DH_anon_WITH_AES_256_GCM_SHA384"),
    (0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"),
    (0xC019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA"),
    (0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA"),
    (0x003A, "TLS_DH_anon_WITH_AES_256_CBC_SHA"),
    (0x0018, "TLS_DH_anon_WITH_RC4_128_MD5"),
    (0xC010, "TLS_ECDHE_RSA_WITH_NULL_SHA"),
    (0x003B, "TLS_RSA_WITH_NULL_SHA256"),
    (0x0002, "TLS_RSA_WITH_NULL_SHA"),
    (0x0001, "TLS_RSA_WITH_NULL_MD5"),
];

/// Suites worth offering in one protocol version
pub fn for_version(p: TlsProtocol) -> Vec<u16> {
    match p {
        TlsProtocol::Tls13 => TLS13.iter().map(|s| s.0).collect(),
        TlsProtocol::Tls12 => OLDER.iter().map(|s| s.0).collect(),
        // Authenticated encryption and SHA-2 MACs arrived with TLS 1.2.
        _ => OLDER
            .iter()
            .filter(|(id, name)| {
                (name.ends_with("_SHA") || name.ends_with("_MD5"))
                    // SSLv3 predates elliptic curves.
                    && (p != TlsProtocol::Ssl30 || *id < 0xC000)
            })
            .map(|s| s.0)
            .collect(),
    }
}

/// IANA name of a suite
pub fn name(id: u16) -> String {
    TLS13
        .iter()
        .chain(OLDER)
        .find(|s| s.0 == id)
        .map_or_else(|| format!("Unknown suite 0x{id:04X}"), |s| s.1.to_string())
}

/// What a suite is made of
pub struct Description {
    pub name: String,
    pub key_exchange: &'static str,
    pub authentication: &'static str,
    pub encryption: &'static str,
    pub mac: &'static str,
    pub bits: u32,
    pub strength: Strength,
}

pub fn describe(id: u16) -> Description {
    let name = name(id);
    let tls13 = id >> 8 == 0x13;
    let has = |s: &str| name.contains(s);
    let anon = has("_anon_");
    let export = has("EXPORT");

    let key_exchange = match () {
        _ if tls13 => "(EC)DHE",
        _ if has("TLS_ECDHE_") => "ECDHE",
        _ if has("TLS_DHE_") => "DHE",
        _ if has("ECDH_anon") => "ECDH",
        _ if has("DH_anon") => "DH",
        _ if has("TLS_RSA_") => "RSA",
        _ => "Unknown",
    };
    let authentication = match () {
        _ if tls13 => "Certificate",
        _ if anon => "None",
        _ if has("_ECDSA_") => "ECDSA",
        _ if has("_RSA_") => "RSA",
        _ => "Unknown",
    };
    let (encryption, bits) = match () {
        _ if has("CHACHA20") => ("ChaCha20-Poly1305", 256),
        _ if has("AES_128_GCM") => ("AES-128-GCM", 128),
        _ if has("AES_256_GCM") => ("AES-256-GCM", 256),
        _ if has("AES_128_CCM_8") => ("AES-128-CCM-8", 128),
        _ if has("AES_256_CCM_8") => ("AES-256-CCM-8", 256),
        _ if has("AES_128_CCM") => ("AES-128-CCM", 128),
        _ if has("AES_256_CCM") => ("AES-256-CCM", 256),
        _ if has("AES_128_CBC") => ("AES-128-CBC", 128),
        _ if has("AES_256_CBC") => ("AES-256-CBC", 256),
        _ if has("ARIA_128_GCM") => ("ARIA-128-GCM", 128),
        _ if has("ARIA_256_GCM") => ("ARIA-256-GCM", 256),
        _ if has("CAMELLIA_128") => ("Camellia-128-CBC", 128),
        _ if has("CAMELLIA_256") => ("Camellia-256-CBC", 256),
        _ if has("SEED") => ("SEED-CBC", 128),
        _ if has("IDEA") => ("IDEA-CBC", 128),
        _ if has("3DES") => ("3DES-CBC", 112),
        _ if has("DES40") => ("DES-40-CBC", 40),
        _ if has("RC2_CBC_40") => ("RC2-40-CBC", 40),
        _ if has("RC4_40") => ("RC4-40", 40),
        _ if has("RC4_128") => ("RC4-128", 128),
        _ if has("DES_CBC") => ("DES-CBC", 56),
        _ if has("NULL") => ("None", 0),
        _ => ("Unknown", 0),
    };
    let aead = has("GCM") || has("CCM") || has("CHACHA20");
    let mac = match () {
        _ if aead => "AEAD",
        _ if name.ends_with("_SHA384") => "SHA-384",
        _ if name.ends_with("_SHA256") => "SHA-256",
        _ if name.ends_with("_SHA") => "SHA-1",
        _ if name.ends_with("_MD5") => "MD5",
        _ => "Unknown",
    };
    let broken = ["NULL", "RC4", "DES", "RC2", "IDEA", "MD5"]
        .iter()
        .any(|b| has(b));
    let strength = if anon || export || broken || encryption == "Unknown" {
        Strength::Insecure
    } else if aead && key_exchange != "RSA" && !has("CCM_8") {
        Strength::Strong
    } else {
        Strength::Weak
    };
    Description {
        name,
        key_exchange,
        authentication,
        encryption,
        mac,
        bits,
        strength,
    }
}

/// The IANA name without the parts every suite shares
pub fn short_name(name: &str) -> String {
    name.trim_start_matches("TLS_").replace("_WITH_", "_")
}

/// The name OpenSSL, nginx, Apache and HAProxy use in their configuration
pub fn openssl_name(id: u16) -> Option<String> {
    let full = name(id);
    if id >> 8 == 0x13 {
        return Some(full);
    }
    let (left, right) = full.strip_prefix("TLS_")?.split_once("_WITH_")?;
    // OpenSSL leaves the hash off ChaCha20 suites, and "RSA" off RSA key exchange.
    let right = right
        .replace("CHACHA20_POLY1305_SHA256", "CHACHA20-POLY1305")
        .replace("3DES_EDE_CBC", "DES-CBC3")
        .replace("AES_128", "AES128")
        .replace("AES_256", "AES256")
        .replace("CAMELLIA_128", "CAMELLIA128")
        .replace("CAMELLIA_256", "CAMELLIA256")
        .replace("ARIA_128", "ARIA128")
        .replace("ARIA_256", "ARIA256")
        .replace("AES128_CBC", "AES128")
        .replace("AES256_CBC", "AES256")
        .replace("CAMELLIA128_CBC", "CAMELLIA128")
        .replace("CAMELLIA256_CBC", "CAMELLIA256")
        .replace("SEED_CBC", "SEED")
        .replace("RC4_128", "RC4")
        .replace("CCM_8", "CCM8")
        .replace('_', "-");
    Some(match left {
        "RSA" => right,
        "DH_anon" => format!("ADH-{right}"),
        "ECDH_anon" => format!("AECDH-{right}"),
        _ => format!("{}-{right}", left.replace('_', "-")),
    })
}

pub const X25519: u16 = 0x001D;
pub const P256: u16 = 0x0017;
/// Hybrid of ML-KEM-768 and X25519, the post-quantum group browsers use
pub const X25519MLKEM768: u16 = 0x11EC;

/// Key exchange groups, best first: number, name, post-quantum
pub const GROUPS: &[(u16, &str, bool)] = &[
    (X25519MLKEM768, "X25519MLKEM768", true),
    (0x11EB, "SecP256r1MLKEM768", true),
    (0x11ED, "SecP384r1MLKEM1024", true),
    (X25519, "X25519", false),
    (P256, "P-256", false),
    (0x0018, "P-384", false),
    (0x0019, "P-521", false),
    (0x001E, "X448", false),
    (0x0100, "ffdhe2048", false),
    (0x0101, "ffdhe3072", false),
];

pub fn group_name(id: u16) -> String {
    GROUPS
        .iter()
        .find(|g| g.0 == id)
        .map_or_else(|| format!("group 0x{id:04X}"), |g| g.1.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_and_names_are_unique() {
        let all: Vec<_> = TLS13.iter().chain(OLDER).collect();
        assert_eq!(
            all.iter().map(|s| s.0).collect::<HashSet<_>>().len(),
            all.len()
        );
        assert_eq!(
            all.iter().map(|s| s.1).collect::<HashSet<_>>().len(),
            all.len()
        );
    }

    #[test]
    fn every_suite_is_fully_described() {
        for (id, name) in TLS13.iter().chain(OLDER) {
            let d = describe(*id);
            for part in [d.key_exchange, d.authentication, d.encryption, d.mac] {
                assert_ne!(part, "Unknown", "{name}");
            }
        }
    }

    #[test]
    fn strength_follows_the_weakest_part() {
        assert_eq!(describe(0xC02F).strength, Strength::Strong); // ECDHE_RSA is fine
        assert_eq!(describe(0x1301).strength, Strength::Strong);
        assert_eq!(describe(0xC013).strength, Strength::Weak); // CBC
        assert_eq!(describe(0x009C).strength, Strength::Weak); // no forward secrecy
        assert_eq!(describe(0x000A).strength, Strength::Insecure); // 3DES
        assert_eq!(describe(0x00A6).strength, Strength::Insecure); // anonymous
        assert_eq!(describe(0x0001).strength, Strength::Insecure);
    }

    #[test]
    fn older_versions_only_offer_suites_they_can_use() {
        for p in [TlsProtocol::Tls10, TlsProtocol::Tls11, TlsProtocol::Ssl30] {
            for id in for_version(p) {
                assert!(!["AEAD", "SHA-256", "SHA-384"].contains(&describe(id).mac));
            }
        }
        assert!(
            for_version(TlsProtocol::Ssl30)
                .iter()
                .all(|id| *id < 0xC000)
        );
    }

    #[test]
    fn openssl_names() {
        for (id, want) in [
            (0xC02B, "ECDHE-ECDSA-AES128-GCM-SHA256"),
            (0xCCA8, "ECDHE-RSA-CHACHA20-POLY1305"),
            (0xC013, "ECDHE-RSA-AES128-SHA"),
            (0x009D, "AES256-GCM-SHA384"),
            (0x000A, "DES-CBC3-SHA"),
            (0xC028, "ECDHE-RSA-AES256-SHA384"),
            (0x0005, "RC4-SHA"),
        ] {
            assert_eq!(openssl_name(id).as_deref(), Some(want));
        }
    }
}
