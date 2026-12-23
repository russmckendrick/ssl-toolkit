//! Turn what was found into a grade, a list of problems, and fixes
//!
//! The grade is a pure function of [`Facts`]. That makes the what-if simulator
//! honest: ticking a fix changes the facts and runs the same function again.

pub mod clients;
pub mod fixes;

use crate::checks::http::{HttpInfo, PRELOAD_AGE};
use crate::dns::{DaneStatus, DnsSecurity, DnssecStatus};
use crate::models::{
    CertificateInfo, CheckStatus, Grade, RevocationStatus, SslInfo, TlsProtocol, TrustStatus,
};
use crate::tls::suites::{self, Strength};
use serde::{Deserialize, Serialize};

/// Shortest HSTS policy worth having: 180 days
const HSTS_MIN: u64 = 15_552_000;

/// The four arcs of the grade dial
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Category {
    Protocols,
    #[serde(rename = "Key exchange")]
    KeyExchange,
    Ciphers,
    Certificate,
}

impl Category {
    /// In dial order, clockwise from the top
    pub const ALL: [Category; 4] = [
        Category::Protocols,
        Category::KeyExchange,
        Category::Ciphers,
        Category::Certificate,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::Protocols => "Protocols",
            Category::KeyExchange => "Key exchange",
            Category::Ciphers => "Ciphers",
            Category::Certificate => "Certificate",
        }
    }

    /// Share of the score, out of 100
    pub fn weight(self) -> u32 {
        match self {
            Category::Protocols | Category::Certificate => 30,
            Category::Ciphers => 25,
            Category::KeyExchange => 15,
        }
    }
}

/// Everything a grade depends on
#[derive(Debug, Clone)]
pub struct Facts {
    pub host: String,
    pub issuer_org: String,
    /// Whether the certificate has an RSA key, as that decides which suites work
    pub rsa: bool,
    /// What the site says it runs on, when there are settings for it
    pub server: Option<fixes::Server>,
    pub versions: Vec<TlsProtocol>,
    /// Accepted suites and the versions they work in
    pub suites: Vec<(u16, Vec<TlsProtocol>)>,
    pub dh_bits: Option<u32>,
    pub post_quantum: bool,
    pub compression: bool,
    pub secure_renegotiation: bool,

    pub expired: bool,
    pub not_yet_valid: bool,
    pub host_matches: bool,
    pub trust: TrustStatus,
    pub revoked: bool,
    pub key_proven: bool,
    pub weak_key: bool,
    pub weak_signature: bool,
    pub renewal_due: bool,

    /// Whether this is a website, so HSTS and redirects apply
    pub web: bool,
    pub hsts_age: Option<u64>,
    pub redirects: Option<bool>,

    /// Whether DNS was looked at. If not, nothing is said about it.
    pub dns_checked: bool,
    pub has_caa: bool,
    pub caa_blocks: bool,
    pub dnssec_broken: bool,
    pub dane_mismatch: bool,
}

impl Facts {
    pub fn new(
        host: &str,
        ssl: &SslInfo,
        cert: &CertificateInfo,
        http: Option<&HttpInfo>,
        dns: Option<&DnsSecurity>,
    ) -> Self {
        let caa = dns.and_then(|d| d.caa.as_ref());
        Self {
            host: host.to_string(),
            issuer_org: cert.issuer_org(),
            rsa: cert.public_key_algorithm.starts_with("RSA"),
            server: http
                .and_then(|h| h.server.as_deref())
                .and_then(fixes::Server::detect),
            versions: ssl
                .supported_protocols
                .iter()
                .filter(|p| p.supported)
                .map(|p| p.protocol)
                .collect(),
            suites: ssl
                .cipher_suites
                .iter()
                .map(|s| (s.id, s.versions.clone()))
                .collect(),
            dh_bits: ssl.dh_bits,
            post_quantum: ssl.post_quantum() || !ssl.scan_complete,
            compression: ssl.compression,
            secure_renegotiation: ssl.secure_renegotiation != Some(false),
            expired: cert.is_expired(),
            not_yet_valid: cert.is_not_yet_valid(),
            host_matches: cert.matches_hostname(host),
            trust: ssl.trust.clone(),
            revoked: matches!(
                cert.revocation.as_ref().map(|r| &r.status),
                Some(RevocationStatus::Revoked { .. })
            ),
            key_proven: ssl.key_proven != Some(false),
            weak_key: match cert.public_key_algorithm.as_str() {
                "RSA" | "RSA-PSS" | "DSA" => cert.public_key_size < 2048,
                "ECDSA" => cert.public_key_size < 256,
                _ => false,
            },
            weak_signature: !cert.is_self_signed
                && ["SHA-1", "MD5", "MD2"]
                    .iter()
                    .any(|h| cert.signature_algorithm.starts_with(h)),
            renewal_due: cert.renewal_due(),
            web: http.is_some(),
            hsts_age: http.and_then(|h| h.hsts.as_ref()).map(|h| h.max_age),
            redirects: http
                .and_then(|h| h.redirect.as_ref())
                .map(|r| r.reaches_https),
            dns_checked: dns.is_some(),
            has_caa: caa.is_some(),
            caa_blocks: caa.is_some_and(|c| c.allows_current == Some(false)),
            dnssec_broken: dns.is_some_and(|d| {
                matches!(d.dnssec, DnssecStatus::Broken | DnssecStatus::NotLinked)
            }),
            dane_mismatch: dns.is_some_and(|d| d.dane == DaneStatus::Mismatch),
        }
    }

    fn has(&self, v: TlsProtocol) -> bool {
        self.versions.contains(&v)
    }

    /// Accepted suites, leaving out ones only usable in versions that are gone
    pub fn live_suites(&self) -> Vec<u16> {
        self.suites
            .iter()
            .filter(|(_, v)| v.iter().any(|v| self.has(*v)))
            .map(|s| s.0)
            .collect()
    }

    fn any_suite(&self, f: impl Fn(&suites::Description) -> bool) -> bool {
        self.live_suites()
            .iter()
            .any(|id| f(&suites::describe(*id)))
    }

    /// The facts with TLS 1.2 allowed again, if only TLS 1.3 is. This is not a
    /// fix: it lets older clients in, and may cost points.
    pub fn with_tls12(&self) -> Option<Facts> {
        if self.versions != [TlsProtocol::Tls13] {
            return None;
        }
        let mut f = self.clone();
        f.versions.push(TlsProtocol::Tls12);
        for id in fixes::tls12_suites(self) {
            f.suites.push((id, vec![TlsProtocol::Tls12]));
        }
        Some(f)
    }

    /// The facts as they would be with one problem fixed
    pub fn with_fix(&self, issue: Issue) -> Facts {
        let mut f = self.clone();
        let keep = |f: &mut Facts, ok: &dyn Fn(&suites::Description) -> bool| {
            f.suites.retain(|(id, _)| ok(&suites::describe(*id)));
            // Nobody turns TLS off entirely, so assume good suites take their place.
            if f.has(TlsProtocol::Tls12)
                && !f
                    .suites
                    .iter()
                    .any(|(_, v)| v.contains(&TlsProtocol::Tls12))
            {
                for id in fixes::RECOMMENDED {
                    f.suites.push((*id, vec![TlsProtocol::Tls12]));
                }
            }
            if f.dh_bits.is_some() && !f.any_suite(|s| s.key_exchange == "DHE") {
                f.dh_bits = None;
            }
        };
        match issue {
            Issue::Expired => f.expired = false,
            Issue::NotYetValid => f.not_yet_valid = false,
            Issue::WrongHost => f.host_matches = true,
            Issue::Untrusted | Issue::MissingIntermediate => f.trust = TrustStatus::Trusted,
            Issue::Revoked => f.revoked = false,
            Issue::KeyNotProven => f.key_proven = true,
            Issue::WeakKey => f.weak_key = false,
            Issue::WeakSignature => f.weak_signature = false,
            Issue::RenewalDue => f.renewal_due = false,
            Issue::OldVersions => {
                f.versions.retain(|v| v.is_secure());
                if f.versions.is_empty() {
                    f.versions = vec![TlsProtocol::Tls13, TlsProtocol::Tls12];
                    f.suites.clear();
                    keep(&mut f, &|_| true);
                }
            }
            Issue::NoTls13 => {
                f.versions.insert(0, TlsProtocol::Tls13);
                for (id, _) in &suites::TLS13[..3] {
                    f.suites.insert(0, (*id, vec![TlsProtocol::Tls13]));
                }
            }
            Issue::InsecureSuites => keep(&mut f, &|s| s.strength != Strength::Insecure),
            Issue::WeakSuites => keep(&mut f, &|s| !is_plain_weak(s)),
            Issue::NoForwardSecrecy => keep(&mut f, &|s| s.key_exchange != "RSA"),
            Issue::SmallDh => keep(&mut f, &|s| s.key_exchange != "DHE"),
            Issue::Compression => f.compression = false,
            Issue::UnsafeRenegotiation => f.secure_renegotiation = true,
            Issue::NoHsts | Issue::ShortHsts => f.hsts_age = Some(2 * PRELOAD_AGE),
            Issue::NoRedirect => f.redirects = Some(true),
            Issue::NoCaa => f.has_caa = true,
            Issue::CaaBlocks => f.caa_blocks = false,
            Issue::NotPostQuantum => f.post_quantum = true,
            Issue::DnssecBroken => f.dnssec_broken = false,
            Issue::DaneMismatch => f.dane_mismatch = false,
        }
        f
    }
}

/// Weak, but not already reported for lacking forward secrecy
fn is_plain_weak(s: &suites::Description) -> bool {
    s.strength == Strength::Weak && s.key_exchange != "RSA"
}

/// Everything that can be wrong
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Issue {
    Expired,
    NotYetValid,
    Revoked,
    WrongHost,
    Untrusted,
    KeyNotProven,
    WeakSignature,
    InsecureSuites,
    WeakKey,
    MissingIntermediate,
    SmallDh,
    Compression,
    OldVersions,
    UnsafeRenegotiation,
    RenewalDue,
    NoTls13,
    WeakSuites,
    NoForwardSecrecy,
    NoHsts,
    ShortHsts,
    NoRedirect,
    CaaBlocks,
    DaneMismatch,
    DnssecBroken,
    NoCaa,
    NotPostQuantum,
}

impl Issue {
    /// What changed when it was fixed, in a few words
    pub fn fixed(self) -> &'static str {
        match self {
            Issue::Expired | Issue::RenewalDue => "Certificate renewed",
            Issue::NotYetValid | Issue::Revoked => "Certificate replaced",
            Issue::WrongHost => "Certificate covers the name",
            Issue::Untrusted => "Certificate trusted",
            Issue::KeyNotProven => "Key matches",
            Issue::WeakSignature => "Stronger signature",
            Issue::InsecureSuites => "Broken ciphers off",
            Issue::WeakKey => "Stronger key",
            Issue::MissingIntermediate => "Full chain sent",
            Issue::SmallDh => "Stronger key exchange",
            Issue::Compression => "Compression off",
            Issue::OldVersions => "Old versions off",
            Issue::UnsafeRenegotiation => "Safe renegotiation",
            Issue::NoTls13 => "TLS 1.3 on",
            Issue::WeakSuites => "Weak ciphers off",
            Issue::NoForwardSecrecy => "Forward secrecy",
            Issue::NoHsts => "HSTS on",
            Issue::ShortHsts => "Longer HSTS",
            Issue::NoRedirect => "Redirects to HTTPS",
            Issue::CaaBlocks => "CAA corrected",
            Issue::DaneMismatch => "TLSA updated",
            Issue::DnssecBroken => "DNSSEC repaired",
            Issue::NoCaa => "CAA added",
            Issue::NotPostQuantum => "Post-quantum keys",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Problem {
    pub issue: Issue,
    pub status: CheckStatus,
    /// What to do, as an instruction
    pub title: String,
    /// Why it matters
    pub why: String,
    /// Points gained by fixing only this. Zero means it is advice, or that a
    /// worse problem is holding the grade down.
    pub gain: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct CategoryScore {
    pub category: Category,
    pub score: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Assessment {
    pub grade: Grade,
    pub score: u32,
    pub categories: Vec<CategoryScore>,
    /// Worst first
    pub problems: Vec<Problem>,
}

impl Assessment {
    pub fn category(&self, c: Category) -> u32 {
        self.categories
            .iter()
            .find(|s| s.category == c)
            .map_or(0, |s| s.score)
    }
}

/// Score the four categories, take off points for missing hardening, and apply caps
fn score(f: &Facts) -> ([u32; 4], u32) {
    use TlsProtocol::*;
    let mut cap = 100;
    let mut limit = |hit: bool, to: u32| {
        if hit {
            cap = cap.min(to);
        }
        hit
    };
    let off = |hit: bool, points: u32| if hit { points } else { 0 };

    let mut cert = 100;
    let fatal = f.expired
        || f.not_yet_valid
        || f.revoked
        || !f.host_matches
        || !f.key_proven
        || f.weak_signature
        || !matches!(f.trust, TrustStatus::Trusted | TrustStatus::Incomplete);
    if limit(fatal, 40) {
        cert = 0;
    }
    cert -= off(limit(f.trust == TrustStatus::Incomplete, 86), 40).min(cert);
    cert -= off(limit(f.weak_key, 76), 60).min(cert);
    cert -= off(f.renewal_due, 15).min(cert);

    let mut protocols: u32 = 100;
    protocols -= off(limit(f.has(Ssl30), 76), 40);
    protocols -= off(limit(f.has(Tls10), 86), 15);
    protocols -= off(limit(f.has(Tls11), 86), 15);
    protocols -= off(!f.has(Tls13), 15);
    if limit(!f.versions.iter().any(|v| v.is_secure()), 59) {
        protocols = protocols.min(20);
    }

    let mut ciphers: u32 = 100;
    let nothing = f.any_suite(|s| s.bits < 100 || s.authentication == "None");
    ciphers -= off(
        limit(f.any_suite(|s| s.strength == Strength::Insecure), 76),
        50,
    );
    limit(nothing, 40);
    ciphers -= off(f.any_suite(is_plain_weak), 15);
    ciphers -= off(limit(f.compression, 76), 30);

    let mut kx: u32 = 100;
    let secret = |s: &suites::Description| s.key_exchange.contains("DHE");
    kx -= off(f.any_suite(|s| s.key_exchange == "RSA"), 15);
    kx -= off(limit(!f.suites.is_empty() && !f.any_suite(secret), 86), 25);
    if let Some(bits) = f.dh_bits {
        kx -= off(limit(bits < 2048, 86), 30);
        limit(bits < 1024, 40);
    }
    kx -= off(!f.secure_renegotiation, 20);

    let hardening = if f.web {
        off(f.hsts_age.unwrap_or(0) == 0, 4)
            + off(f.hsts_age.is_some_and(|a| a > 0 && a < HSTS_MIN), 2)
            + off(f.redirects == Some(false), 1)
    } else {
        0
    };
    let parts = [protocols, kx, ciphers, cert];
    let sum: u32 = Category::ALL
        .iter()
        .zip(parts)
        .map(|(c, p)| c.weight() * p)
        .sum();
    // Round down, so that 100 means nothing at all was found.
    let total = (sum / 100).saturating_sub(hardening).min(cap);
    (parts, total)
}

pub fn assess(f: &Facts) -> Assessment {
    let (parts, total) = score(f);
    let mut problems = problems(f);
    for p in &mut problems {
        p.gain = score(&f.with_fix(p.issue)).1.saturating_sub(total);
    }
    problems.sort_by_key(|p| {
        let rank = match p.status {
            CheckStatus::Fail => 0,
            CheckStatus::Warning => 1,
            CheckStatus::Pass => 2,
        };
        (rank, std::cmp::Reverse(p.gain), p.issue)
    });
    Assessment {
        grade: Grade::from_score(total),
        score: total,
        categories: Category::ALL
            .into_iter()
            .zip(parts)
            .map(|(category, score)| CategoryScore { category, score })
            .collect(),
        problems,
    }
}

/// The assessment with some problems fixed
pub fn what_if(f: &Facts, fixed: &[Issue]) -> Assessment {
    assess(&fixed.iter().fold(f.clone(), |f, issue| f.with_fix(*issue)))
}

fn problems(f: &Facts) -> Vec<Problem> {
    use CheckStatus::*;
    let mut out = Vec::new();
    let mut add = |hit: bool, issue, status, title: String, why: &str| {
        if hit {
            out.push(Problem {
                issue,
                status,
                title,
                why: why.to_string(),
                gain: 0,
            });
        }
    };
    let s = |t: &str| t.to_string();

    add(
        f.expired,
        Issue::Expired,
        Fail,
        s("Renew the expired certificate"),
        "Browsers block the site until it is replaced.",
    );
    add(
        f.not_yet_valid,
        Issue::NotYetValid,
        Fail,
        s("Wait for, or replace, a certificate that is not valid yet"),
        "Browsers block the site until its start date. Check the clock on the machine that made it.",
    );
    add(
        f.revoked,
        Issue::Revoked,
        Fail,
        s("Replace the revoked certificate"),
        "Its CA has withdrawn it, often because the private key leaked.",
    );
    add(
        !f.host_matches,
        Issue::WrongHost,
        Fail,
        format!("Use a certificate that covers {}", f.host),
        "The certificate is for other names, so browsers warn that the site may be an impostor.",
    );
    let untrusted = !matches!(f.trust, TrustStatus::Trusted | TrustStatus::Incomplete);
    add(
        untrusted,
        Issue::Untrusted,
        Fail,
        s("Get a certificate from a trusted CA"),
        &match &f.trust {
            TrustStatus::SelfSigned => s("It signed itself, so nothing vouches for it."),
            TrustStatus::UnknownIssuer => s(
                "Its issuer is not in Mozilla's list of trusted CAs. For a private CA, use --ca-file.",
            ),
            TrustStatus::Invalid(why) => format!("The chain was rejected: {why}."),
            _ => String::new(),
        },
    );
    add(
        !f.key_proven,
        Issue::KeyNotProven,
        Fail,
        s("Install the private key that matches the certificate"),
        "The server could not prove it holds the certificate's key.",
    );
    add(
        f.weak_signature,
        Issue::WeakSignature,
        Fail,
        s("Reissue the certificate with SHA-256"),
        "SHA-1 and MD5 signatures can be forged, and browsers reject them.",
    );
    add(
        f.any_suite(|s| s.strength == Strength::Insecure),
        Issue::InsecureSuites,
        Fail,
        s("Turn off broken cipher suites"),
        "RC4, 3DES, export, anonymous and null suites can be read or altered in transit.",
    );
    add(
        f.weak_key,
        Issue::WeakKey,
        Fail,
        s("Use a larger key"),
        "Keys this small can be broken. Use ECDSA P-256 or RSA 2048.",
    );
    add(
        f.trust == TrustStatus::Incomplete,
        Issue::MissingIntermediate,
        Warning,
        s("Send the intermediate certificate"),
        "Browsers often fill the gap, but curl, Java and mobile apps fail to connect.",
    );
    add(
        f.dh_bits.is_some_and(|b| b < 2048),
        Issue::SmallDh,
        Warning,
        format!(
            "Stop using a {}-bit Diffie-Hellman group",
            f.dh_bits.unwrap_or(0)
        ),
        "Groups under 2048 bits are within reach of a well-funded attacker (Logjam).",
    );
    add(
        f.compression,
        Issue::Compression,
        Fail,
        s("Turn off TLS compression"),
        "It lets an attacker recover cookies by watching message sizes (CRIME).",
    );
    let old: Vec<String> = [TlsProtocol::Ssl30, TlsProtocol::Tls10, TlsProtocol::Tls11]
        .into_iter()
        .filter(|v| f.has(*v))
        .map(|v| v.to_string())
        .collect();
    add(
        !old.is_empty(),
        Issue::OldVersions,
        if f.has(TlsProtocol::Ssl30) {
            Fail
        } else {
            Warning
        },
        format!("Turn off {}", list(&old)),
        "Formally retired, and dropped by every current browser. PCI DSS forbids them.",
    );
    add(
        !f.secure_renegotiation,
        Issue::UnsafeRenegotiation,
        Warning,
        s("Update the TLS library for safe renegotiation"),
        "An attacker can insert data at the start of a session (CVE-2009-3555).",
    );
    add(
        f.renewal_due && !f.expired,
        Issue::RenewalDue,
        Warning,
        s("Check that automatic renewal is working"),
        "The certificate is inside its renewal window, when it should already have been replaced.",
    );
    add(
        !f.has(TlsProtocol::Tls13),
        Issue::NoTls13,
        Warning,
        s("Turn on TLS 1.3"),
        "It is faster to connect and leaves out every weak option of older versions.",
    );
    add(
        f.any_suite(is_plain_weak),
        Issue::WeakSuites,
        Warning,
        s("Drop CBC and other weak cipher suites"),
        "They depend on careful coding to avoid padding attacks such as Lucky 13.",
    );
    add(
        f.any_suite(|s| s.key_exchange == "RSA"),
        Issue::NoForwardSecrecy,
        Warning,
        s("Drop suites without forward secrecy"),
        "If the server's key leaks, recorded traffic that used them can be decrypted.",
    );
    let web = f.web;
    add(
        web && f.hsts_age.unwrap_or(0) == 0,
        Issue::NoHsts,
        Warning,
        s("Send an HSTS header"),
        "Without it, a visitor's first request can be intercepted over plain HTTP.",
    );
    add(
        web && f.hsts_age.is_some_and(|a| a > 0 && a < HSTS_MIN),
        Issue::ShortHsts,
        Warning,
        s("Make the HSTS policy last longer"),
        "It should cover at least six months, so occasional visitors stay protected.",
    );
    add(
        web && f.redirects == Some(false),
        Issue::NoRedirect,
        Warning,
        s("Redirect HTTP to HTTPS"),
        "Visitors who arrive over plain HTTP stay there.",
    );
    add(
        f.caa_blocks,
        Issue::CaaBlocks,
        Warning,
        s("Add your CA to the CAA record"),
        "The record does not list the CA that issued this certificate, so renewal will fail.",
    );
    add(
        f.dane_mismatch,
        Issue::DaneMismatch,
        Warning,
        s("Update the TLSA record"),
        "It pins a different certificate. Mail servers that check DANE will not deliver.",
    );
    add(
        f.dnssec_broken,
        Issue::DnssecBroken,
        Warning,
        s("Repair DNSSEC"),
        "The zone is signed, but the signatures cannot be followed from its parent.",
    );
    add(
        f.dns_checked && !f.has_caa,
        Issue::NoCaa,
        Pass,
        s("Add a CAA record"),
        "It stops other CAs from issuing certificates for this domain by mistake.",
    );
    add(
        !f.post_quantum,
        Issue::NotPostQuantum,
        Pass,
        s("Offer X25519MLKEM768"),
        "Traffic recorded today could be decrypted by a future quantum computer.",
    );
    out
}

/// "a", "a and b", "a, b and c"
pub fn list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [start @ .., last] => format!("{} and {last}", start.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::samples::{dated, perfect};
    use TlsProtocol::*;

    #[test]
    fn a_perfect_server_has_nothing_to_fix() {
        let a = assess(&perfect());
        assert_eq!((a.score, a.grade), (100, Grade::APlus));
        assert!(a.problems.is_empty());
    }

    #[test]
    fn certificate_problems_fail_the_grade() {
        type Break = fn(&mut Facts);
        let breaks: [Break; 6] = [
            |f| f.expired = true,
            |f| f.host_matches = false,
            |f| f.trust = TrustStatus::SelfSigned,
            |f| f.revoked = true,
            |f| f.key_proven = false,
            |f| f.weak_signature = true,
        ];
        for b in breaks {
            let mut f = perfect();
            b(&mut f);
            let a = assess(&f);
            assert_eq!(a.grade, Grade::F);
            assert_eq!(a.problems[0].status, CheckStatus::Fail);
        }
    }

    #[test]
    fn old_versions_cap_the_grade_at_b() {
        let mut f = perfect();
        f.versions.push(Tls10);
        let a = assess(&f);
        assert_eq!(a.grade, Grade::B);
        assert_eq!(a.problems[0].issue, Issue::OldVersions);
    }

    #[test]
    fn fixing_everything_reaches_a_plus() {
        let f = dated();
        let before = assess(&f);
        assert!(before.score < 80, "{}", before.score);
        let all: Vec<Issue> = before.problems.iter().map(|p| p.issue).collect();
        let after = what_if(&f, &all);
        assert_eq!(after.score, 100, "{:?}", after.problems);
        assert!(after.problems.is_empty());
    }

    #[test]
    fn fixes_never_lower_the_score_whatever_the_order() {
        let f = dated();
        let issues: Vec<Issue> = assess(&f).problems.iter().map(|p| p.issue).collect();
        for order in [issues.clone(), issues.into_iter().rev().collect()] {
            let mut last = assess(&f).score;
            for n in 1..=order.len() {
                let now = what_if(&f, &order[..n]).score;
                assert!(now >= last);
                last = now;
            }
            assert_eq!(last, 100);
        }
    }

    #[test]
    fn dropping_a_version_drops_suites_only_it_used() {
        let f = dated().with_fix(Issue::OldVersions);
        assert!(!f.live_suites().contains(&0x000A));
        assert!(f.live_suites().contains(&0xC013));
    }

    #[test]
    fn allowing_tls12_lets_clients_in_and_says_what_it_costs() {
        let mut f = perfect();
        assert!(f.with_tls12().is_none(), "it is on already");
        f.versions = vec![Tls13];
        f.suites = vec![(0x1301, vec![Tls13])];
        let able = |f: &Facts| {
            let all = clients::simulate(&f.suites);
            all.iter().filter(|c| c.agreed.is_some()).count()
        };
        assert_eq!((able(&f), assess(&f).score), (8, 100));

        // Someone who picks their own suites loses nothing.
        for rsa in [true, false] {
            f.rsa = rsa;
            let wide = f.with_tls12().unwrap();
            assert_eq!(assess(&wide).score, 100);
            assert!(able(&wide) >= 17, "{}", able(&wide));
        }
        // Cloudflare's come as a set, with weak ones among them.
        f.server = Some(fixes::Server::Cloudflare);
        let wide = f.with_tls12().unwrap();
        assert_eq!((able(&wide), assess(&wide).score), (20, 94));
    }

    #[test]
    fn mail_servers_are_not_asked_for_web_headers() {
        let f = Facts {
            web: false,
            hsts_age: None,
            redirects: None,
            ..perfect()
        };
        assert_eq!(assess(&f).score, 100);
    }
}
