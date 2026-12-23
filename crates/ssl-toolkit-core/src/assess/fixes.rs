//! What to change on the server for the fixes someone has picked

use super::{Facts, Issue};
use crate::models::TlsProtocol;
use crate::tls::suites;
use serde::Serialize;

/// Good TLS 1.2 suites, for servers that have none left after a clean-up
pub const RECOMMENDED: &[u16] = &[0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8];

/// What Cloudflare accepts in TLS 1.2 unless someone pays to choose, which it
/// calls Legacy. Seen on its servers, and in its docs, in December 2026.
const CLOUDFLARE_TLS12: &[u16] = &[
    0xC02B, 0xCCA9, 0xC009, 0xC02C, 0xC00A, 0xC023, 0xC024, 0xC02F, 0xCCA8, 0xC013, 0x009C, 0x002F,
    0xC030, 0xC014, 0x009D, 0x0035, 0xC027, 0x003C, 0xC028, 0x003D,
];

/// The suites a server would have if TLS 1.2 were turned on
pub(super) fn tls12_suites(f: &Facts) -> Vec<u16> {
    if f.server == Some(Server::Cloudflare) {
        return CLOUDFLARE_TLS12.to_vec();
    }
    // A suite only works with the kind of key it is for.
    let kind = if f.rsa { "RSA" } else { "ECDSA" };
    let fits = |id: &u16| suites::describe(*id).authentication == kind;
    RECOMMENDED.iter().copied().filter(fits).collect()
}

/// What to change to allow TLS 1.2 again, if only TLS 1.3 is on
pub fn allow_tls12(server: Server, before: &Facts) -> Vec<String> {
    if before.with_tls12().is_none() {
        return Vec::new();
    }
    if server == Server::Cloudflare {
        let zone = crate::dns::registered_domain(&before.host);
        return vec![
            format!("# {zone} > SSL/TLS > Edge Certificates"),
            format!("# These change every host on {zone}."),
            "Minimum TLS Version: TLS 1.2".into(),
            "# Its ciphers for TLS 1.2 include weak ones.".into(),
            "# Leaving those out needs Advanced Certificate Manager.".into(),
        ];
    }
    // Every other server lets you choose good suites.
    let own = Facts {
        server: None,
        ..before.clone()
    };
    let after = own.with_tls12().unwrap_or_else(|| own.clone());
    write(server, &own, &after, &[], true)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[cfg_attr(feature = "clap", value(rename_all = "lowercase"))]
pub enum Server {
    Nginx,
    Apache,
    Caddy,
    #[cfg_attr(feature = "clap", value(name = "haproxy"))]
    HaProxy,
    Cloudflare,
}

impl Server {
    pub const ALL: [Server; 5] = [
        Server::Nginx,
        Server::Apache,
        Server::Caddy,
        Server::HaProxy,
        Server::Cloudflare,
    ];

    /// What a site's `Server` header says it runs on. HAProxy does not send one.
    pub fn detect(header: &str) -> Option<Self> {
        let name = header.trim().to_lowercase();
        [
            ("cloudflare", Server::Cloudflare),
            ("nginx", Server::Nginx),
            ("openresty", Server::Nginx),
            ("apache", Server::Apache),
            ("caddy", Server::Caddy),
        ]
        .into_iter()
        // Not "Apache-Coyote", which is Tomcat and has its own settings.
        .find(|(start, _)| {
            name.strip_prefix(start)
                .is_some_and(|rest| !rest.starts_with(|c: char| c.is_alphanumeric() || c == '-'))
        })
        .map(|(_, server)| server)
    }

    /// Every server, with the one this site runs on first
    pub fn order(facts: &Facts) -> [Server; 5] {
        let mut all = Self::ALL;
        let first = facts.server.unwrap_or(Server::Nginx);
        all.sort_by_key(|s| *s != first);
        all
    }

    pub fn label(self) -> &'static str {
        match self {
            Server::Nginx => "nginx",
            Server::Apache => "Apache",
            Server::Caddy => "Caddy",
            Server::HaProxy => "HAProxy",
            Server::Cloudflare => "Cloudflare",
        }
    }
}

/// Two years. Subdomains are left out, as only one host has been checked and
/// browsers would refuse any that still use plain HTTP.
const HSTS: &str = "max-age=63072000";

/// A line's setting and its value, so they can be told apart
pub fn halves(line: &str) -> (&str, &str) {
    if let Some(i) = line.find(": ") {
        return line.split_at(i + 1);
    }
    let lead = line.len() - line.trim_start().len();
    let end = line[lead..].find(' ').map_or(line.len(), |i| lead + i);
    line.split_at(end)
}

/// Lines to add for a set of fixes. Lines starting with `#` are steps that no
/// server setting can do. Cloudflare has a dashboard, so its lines are what to
/// choose there.
pub fn config(server: Server, before: &Facts, fixed: &[Issue]) -> Vec<String> {
    let after = fixed.iter().fold(before.clone(), |f, i| f.with_fix(*i));
    if server == Server::Cloudflare {
        return cloudflare(before, &after, fixed);
    }
    write(server, before, &after, fixed, false)
}

/// The lines for one kind of server. `all` sets versions and ciphers whether
/// or not a fix asks for them.
fn write(server: Server, before: &Facts, after: &Facts, fixed: &[Issue], all: bool) -> Vec<String> {
    let picked = |any: &[Issue]| fixed.iter().any(|f| any.contains(f));
    let versions = all || picked(&[Issue::OldVersions, Issue::NoTls13]);
    let ciphers = all
        || picked(&[
            Issue::InsecureSuites,
            Issue::WeakSuites,
            Issue::NoForwardSecrecy,
            Issue::SmallDh,
        ]);
    let hsts = picked(&[Issue::NoHsts, Issue::ShortHsts]);
    let redirect = picked(&[Issue::NoRedirect]);
    let mut out = Vec::new();
    let mut add = |line: String| out.push(line);
    if hsts {
        add("# Browsers remember HSTS for two years. Try max-age=300 first.".into());
    }

    let keep: Vec<TlsProtocol> = TlsProtocol::ALL
        .into_iter()
        .rev()
        .filter(|v| after.versions.contains(v))
        .collect();
    let oldest = keep.first().copied().unwrap_or(TlsProtocol::Tls12);
    let newest = keep.last().copied().unwrap_or(TlsProtocol::Tls13);
    let suites: Vec<u16> = after
        .live_suites()
        .into_iter()
        .filter(|id| id >> 8 != 0x13)
        .collect();
    let names: Vec<String> = suites
        .iter()
        .filter_map(|id| suites::openssl_name(*id))
        .collect();
    let names = names.join(":");
    // OpenSSL's own spelling: TLS 1.0 is "TLSv1".
    let short = |v: TlsProtocol| match v {
        TlsProtocol::Ssl30 => "SSLv3",
        TlsProtocol::Tls10 => "TLSv1",
        TlsProtocol::Tls11 => "TLSv1.1",
        TlsProtocol::Tls12 => "TLSv1.2",
        TlsProtocol::Tls13 => "TLSv1.3",
    };
    let joined = keep.iter().map(|v| short(*v)).collect::<Vec<_>>().join(" ");

    match server {
        Server::Cloudflare => {}
        Server::Nginx => {
            if versions {
                add(format!("ssl_protocols {joined};"));
            }
            if ciphers && !names.is_empty() {
                add(format!("ssl_ciphers {names};"));
            }
            if hsts {
                add(format!(
                    "add_header Strict-Transport-Security \"{HSTS}\" always;"
                ));
            }
            if redirect {
                add("# Outside this server block:".into());
                add(
                    "server { listen 80; server_name _; return 301 https://$host$request_uri; }"
                        .into(),
                );
            }
        }
        Server::Apache => {
            if versions {
                let plus: Vec<String> = keep.iter().map(|v| format!("+{}", short(*v))).collect();
                add(format!("SSLProtocol -all {}", plus.join(" ")));
            }
            if ciphers && !names.is_empty() {
                add(format!("SSLCipherSuite {names}"));
            }
            if picked(&[Issue::Compression]) {
                add("SSLCompression off".into());
            }
            if hsts {
                add(format!(
                    "Header always set Strict-Transport-Security \"{HSTS}\""
                ));
            }
            if redirect {
                add("# In the port 80 virtual host only, or it will loop:".into());
                add(format!("Redirect permanent / https://{}/", before.host));
            }
        }
        Server::Caddy => {
            // Caddy only speaks TLS 1.2 and 1.3, and redirects to HTTPS by itself.
            if versions || ciphers {
                add("tls {".into());
            }
            if versions {
                add(format!("    protocols {} {}", caddy(oldest), caddy(newest)));
            }
            if ciphers {
                // Caddy refuses to start if it does not know a suite, and it
                // knows few beyond these.
                let known = |id: &&u16| RECOMMENDED.contains(id);
                let mut list: Vec<String> = suites
                    .iter()
                    .filter(known)
                    .map(|id| suites::name(*id))
                    .collect();
                if list.is_empty() {
                    list = RECOMMENDED.iter().map(|id| suites::name(*id)).collect();
                }
                add(format!("    ciphers {}", list.join(" ")));
            }
            if versions || ciphers {
                add("}".into());
            }
            if hsts {
                add(format!("header Strict-Transport-Security \"{HSTS}\""));
            }
        }
        Server::HaProxy => {
            if versions {
                add(format!(
                    "ssl-default-bind-options ssl-min-ver {}",
                    haproxy(oldest)
                ));
            }
            if ciphers && !names.is_empty() {
                add(format!("ssl-default-bind-ciphers {names}"));
            }
            if hsts {
                add(format!(
                    "http-response set-header Strict-Transport-Security \"{HSTS}\""
                ));
            }
            if redirect {
                add("http-request redirect scheme https code 301 unless { ssl_fc }".into());
            }
        }
    }

    for issue in fixed {
        if let Some(step) = step(server, *issue, before) {
            add(format!("# {step}"));
        }
    }
    out
}

fn caddy(v: TlsProtocol) -> &'static str {
    if v == TlsProtocol::Tls13 {
        "tls1.3"
    } else {
        "tls1.2"
    }
}

fn haproxy(v: TlsProtocol) -> &'static str {
    match v {
        TlsProtocol::Ssl30 => "SSLv3",
        TlsProtocol::Tls10 => "TLSv1.0",
        TlsProtocol::Tls11 => "TLSv1.1",
        TlsProtocol::Tls12 => "TLSv1.2",
        TlsProtocol::Tls13 => "TLSv1.3",
    }
}

fn ca(f: &Facts) -> &'static str {
    crate::dns::security::caa_name(&f.issuer_org).unwrap_or("your-ca.example")
}

/// What to choose in Cloudflare's dashboard. Checked against
/// developers.cloudflare.com/ssl in December 2026.
fn cloudflare(before: &Facts, after: &Facts, fixed: &[Issue]) -> Vec<String> {
    let picked = |i: Issue| fixed.contains(&i);
    let zone = crate::dns::registered_domain(&before.host);
    let mut edge: Vec<String> = Vec::new();

    // Suites that only work in old versions go when those do, which is free.
    // Choosing suites by hand is not.
    let gone: Vec<_> = before
        .suites
        .iter()
        .filter(|(id, _)| !after.suites.iter().any(|(kept, _)| kept == id))
        .collect();
    let choose = gone.iter().any(|(_, v)| v.iter().any(|v| v.is_secure()));
    let by_version = !gone.is_empty() && !choose;
    if picked(Issue::OldVersions) || by_version {
        let only_new = !after.versions.contains(&TlsProtocol::Tls12);
        let oldest = if only_new { "1.3" } else { "1.2" };
        edge.push(format!("Minimum TLS Version: TLS {oldest}"));
        if picked(Issue::InsecureSuites) && by_version {
            edge.push("# That turns off the broken suites too.".into());
        }
    }
    if picked(Issue::NoTls13) || picked(Issue::NotPostQuantum) {
        edge.push("TLS 1.3: On".into());
    }
    if picked(Issue::NoRedirect) {
        edge.push("Always Use HTTPS: On".into());
    }
    if picked(Issue::NoHsts) || picked(Issue::ShortHsts) {
        edge.push("HSTS: Enable, with Max Age Header at 12 months".into());
        edge.push("# Browsers remember it that long. Try 1 month first.".into());
    }
    if choose {
        let level = if picked(Issue::WeakSuites) {
            "Modern"
        } else {
            "Compatible"
        };
        edge.push(format!(
            "Cipher suites (paid): Configure > By security level > {level}"
        ));
        edge.push("# That needs Advanced Certificate Manager.".into());
        if after.versions.contains(&TlsProtocol::Tls13) {
            edge.push("# Free instead: Minimum TLS Version: TLS 1.3.".into());
            edge.push("# But clients without TLS 1.3 could not connect.".into());
        }
    }

    let mut out = Vec::new();
    if !edge.is_empty() {
        out.push(format!("# {zone} > SSL/TLS > Edge Certificates"));
        out.push(format!("# These change every host on {zone}."));
        out.append(&mut edge);
    }
    if picked(Issue::NoCaa) || picked(Issue::CaaBlocks) {
        out.push(format!("# {zone} > DNS > Records > Add record"));
        out.push(format!("CAA: {zone} 0 issue \"{}\"", ca(before)));
        out.push("# Cloudflare adds the others that Universal SSL needs.".into());
    }
    for issue in fixed {
        let text = match issue {
            Issue::Expired | Issue::RenewalDue => {
                "Cloudflare renews its own certificates. If you uploaded this one, upload a new one. If not, look for one that is stuck under SSL/TLS > Edge Certificates".into()
            }
            Issue::Revoked | Issue::WeakKey | Issue::WeakSignature | Issue::KeyNotProven => {
                "Upload a certificate with a new key, or delete yours and use Universal SSL".into()
            }
            Issue::WrongHost | Issue::Untrusted => {
                format!("Turn on Universal SSL. It covers {zone} and one level below it")
            }
            Issue::MissingIntermediate => {
                "Upload the certificate again, with Bundle Method set to Compatible".into()
            }
            Issue::Compression | Issue::UnsafeRenegotiation => format!(
                "Cloudflare does not do this. Check that {} is Proxied under DNS > Records",
                before.host
            ),
            other => match step(Server::Cloudflare, *other, before) {
                Some(step) if !matches!(other, Issue::NoCaa | Issue::CaaBlocks | Issue::NotPostQuantum) => step,
                _ => continue,
            },
        };
        let line = format!("# {text}");
        if !out.contains(&line) {
            out.push(line);
        }
    }
    out
}

fn step(server: Server, issue: Issue, f: &Facts) -> Option<String> {
    let host = &f.host;
    Some(match issue {
        Issue::Expired | Issue::RenewalDue => {
            format!(
                "Renew now, then find out why it did not happen by itself: certbot renew --cert-name {host}"
            )
        }
        Issue::Revoked | Issue::WeakKey | Issue::WeakSignature => {
            "Make a new private key and get a new certificate for it".into()
        }
        Issue::WrongHost | Issue::Untrusted => {
            format!("Get a trusted certificate: certbot certonly -d {host}")
        }
        Issue::NotYetValid => {
            "Correct the clock on the machine that issued it, then reissue".into()
        }
        Issue::MissingIntermediate => {
            "Point the server at the full chain (fullchain.pem), not just the certificate".into()
        }
        Issue::KeyNotProven => {
            "Find the matching key: ssl-toolkit-cli cert verify --cert cert.pem --key key.pem"
                .into()
        }
        Issue::UnsafeRenegotiation => {
            "Update OpenSSL, or whichever TLS library the server uses".into()
        }
        Issue::NoCaa | Issue::CaaBlocks => {
            let ca = ca(f);
            format!(
                "DNS: {}. CAA 0 issue \"{ca}\"",
                crate::dns::registered_domain(host)
            )
        }
        Issue::DaneMismatch => {
            "DNS: publish a TLSA record for the new certificate before switching to it".into()
        }
        Issue::DnssecBroken => "DNS: give your registrar the zone's current DS record".into(),
        Issue::NotPostQuantum if server == Server::Caddy => {
            "Update to Caddy 2.10 or newer, which offers X25519MLKEM768 by default".into()
        }
        Issue::NotPostQuantum => {
            "Update to OpenSSL 3.5 or newer, which offers X25519MLKEM768 by default".into()
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::samples::dated;

    #[test]
    fn nginx_lines_match_the_ticked_fixes() {
        let f = dated();
        assert!(config(Server::Nginx, &f, &[]).is_empty());
        let c = config(Server::Nginx, &f, &[Issue::OldVersions, Issue::NoTls13]);
        assert_eq!(c, ["ssl_protocols TLSv1.2 TLSv1.3;"]);
        let c = config(
            Server::Nginx,
            &f,
            &[
                Issue::InsecureSuites,
                Issue::WeakSuites,
                Issue::NoForwardSecrecy,
            ],
        );
        assert_eq!(c, ["ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;"]);
    }

    #[test]
    fn a_config_never_ends_up_with_no_ciphers() {
        let mut f = dated();
        f.suites = vec![(0x002F, vec![TlsProtocol::Tls12])];
        for s in Server::ALL {
            let c = config(s, &f, &[Issue::NoForwardSecrecy]).join("\n");
            assert!(c.contains("GCM") || c.contains("Compatible"), "{c}");
        }
    }

    #[test]
    fn caddy_only_gets_suites_it_knows() {
        let mut f = dated();
        // DHE-RSA-AES128-GCM is good, but Go does not have it.
        f.suites = vec![
            (0x009E, vec![TlsProtocol::Tls12]),
            (0xC02F, vec![TlsProtocol::Tls12]),
            (0x002F, vec![TlsProtocol::Tls12]),
        ];
        let c = config(Server::Caddy, &f, &[Issue::WeakSuites]).join("\n");
        assert!(c.contains("ECDHE_RSA_WITH_AES_128_GCM") && !c.contains("TLS_DHE"));
        f.suites.remove(1);
        let c = config(Server::Caddy, &f, &[Issue::NoForwardSecrecy]).join("\n");
        assert!(c.contains("ciphers TLS_ECDHE"), "{c}");
    }

    #[test]
    fn every_server_covers_versions_and_hsts() {
        for s in Server::ALL {
            let c = config(s, &dated(), &[Issue::OldVersions, Issue::NoHsts]);
            assert!(
                c.iter()
                    .any(|l| l.contains("1.2") || l.contains("+TLSv1.2")),
                "{c:?}"
            );
            let age = |l: &String| l.to_lowercase().replace(' ', "-").contains("max-age");
            assert!(c.iter().any(age), "{c:?}");
        }
    }

    #[test]
    fn every_server_can_allow_tls12_again() {
        let mut f = crate::samples::perfect();
        assert!(allow_tls12(Server::Nginx, &f).is_empty());
        f.versions = vec![TlsProtocol::Tls13];
        f.suites = vec![(0x1301, vec![TlsProtocol::Tls13])];
        for s in Server::ALL {
            let c = allow_tls12(s, &f).join("\n");
            assert!(c.contains("1.2"), "{c}");
            assert!(s == Server::Cloudflare || c.contains("GCM"), "{c}");
        }
        assert_eq!(
            allow_tls12(Server::Nginx, &f)[0],
            "ssl_protocols TLSv1.2 TLSv1.3;"
        );
    }

    #[test]
    fn a_free_cloudflare_setting_comes_before_a_paid_one() {
        let mut f = dated();
        // As Cloudflare has it: 3DES only in TLS 1.0
        f.suites = vec![
            (0xC02F, vec![TlsProtocol::Tls12]),
            (0xC013, vec![TlsProtocol::Tls12, TlsProtocol::Tls10]),
            (0x000A, vec![TlsProtocol::Tls10]),
        ];
        let text = |fixes: &[Issue]| config(Server::Cloudflare, &f, fixes).join("\n");
        for fixes in [
            vec![Issue::InsecureSuites],
            vec![Issue::OldVersions],
            vec![Issue::InsecureSuites, Issue::OldVersions],
        ] {
            let c = text(&fixes);
            assert_eq!(c.matches("Minimum TLS Version: TLS 1.2").count(), 1, "{c}");
            assert!(!c.contains("Advanced"), "{c}");
        }
        let c = text(&[Issue::WeakSuites]);
        assert!(c.contains("Modern") && c.contains("Advanced Certificate Manager"));
        assert!(text(&[]).is_empty());
    }

    #[test]
    fn cloudflare_has_something_to_say_about_every_problem() {
        use Issue::*;
        for i in [
            Expired,
            Revoked,
            WrongHost,
            Untrusted,
            KeyNotProven,
            WeakSignature,
            WeakKey,
            MissingIntermediate,
            Compression,
            UnsafeRenegotiation,
            RenewalDue,
            NoTls13,
            NoHsts,
            NoRedirect,
            CaaBlocks,
            DaneMismatch,
            DnssecBroken,
            NoCaa,
            NotPostQuantum,
        ] {
            let c = config(Server::Cloudflare, &dated(), &[i]).join("\n");
            assert!(
                !c.is_empty() && !c.contains("OpenSSL") && !c.contains("certbot"),
                "{i:?}: {c}"
            );
        }
    }

    #[test]
    fn the_server_a_site_runs_on_comes_first() {
        for (header, want) in [
            ("cloudflare", Some(Server::Cloudflare)),
            ("nginx/1.27.3", Some(Server::Nginx)),
            ("Apache/2.4.62 (Debian)", Some(Server::Apache)),
            ("Apache", Some(Server::Apache)),
            ("Caddy", Some(Server::Caddy)),
            ("Apache-Coyote/1.1", None),
            ("gws", None),
            ("", None),
        ] {
            assert_eq!(Server::detect(header), want, "{header}");
        }
        let mut f = dated();
        assert_eq!(Server::order(&f), Server::ALL);
        f.server = Some(Server::Caddy);
        let order = Server::order(&f);
        assert_eq!(order[..2], [Server::Caddy, Server::Nginx]);
        assert!(Server::ALL.iter().all(|s| order.contains(s)));
    }

    #[test]
    fn a_line_splits_into_its_setting_and_value() {
        assert_eq!(halves("TLS 1.3: On"), ("TLS 1.3:", " On"));
        assert_eq!(halves("    ciphers A B"), ("    ciphers", " A B"));
        assert_eq!(halves("}"), ("}", ""));
    }
}
