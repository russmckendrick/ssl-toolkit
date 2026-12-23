//! Server configuration for the fixes someone has picked

use super::{Facts, Issue};
use crate::models::TlsProtocol;
use crate::tls::suites;
use clap::ValueEnum;
use serde::Serialize;

/// Good TLS 1.2 suites, for servers that have none left after a clean-up
pub const RECOMMENDED: &[u16] = &[0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ValueEnum)]
#[value(rename_all = "lowercase")]
pub enum Server {
    Nginx,
    Apache,
    Caddy,
    #[value(name = "haproxy")]
    HaProxy,
}

impl Server {
    pub const ALL: [Server; 4] = [
        Server::Nginx,
        Server::Apache,
        Server::Caddy,
        Server::HaProxy,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Server::Nginx => "nginx",
            Server::Apache => "Apache",
            Server::Caddy => "Caddy",
            Server::HaProxy => "HAProxy",
        }
    }
}

/// Two years. Subdomains are left out, as only one host has been checked and
/// browsers would refuse any that still use plain HTTP.
const HSTS: &str = "max-age=63072000";

/// Lines to add for a set of fixes. Lines starting with `#` are steps that no
/// server setting can do.
pub fn config(server: Server, before: &Facts, fixed: &[Issue]) -> Vec<String> {
    let after = fixed.iter().fold(before.clone(), |f, i| f.with_fix(*i));
    let picked = |any: &[Issue]| fixed.iter().any(|f| any.contains(f));
    let versions = picked(&[Issue::OldVersions, Issue::NoTls13]);
    let ciphers = picked(&[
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
            "Find the matching key: ssl-toolkit cert verify --cert cert.pem --key key.pem".into()
        }
        Issue::UnsafeRenegotiation => {
            "Update OpenSSL, or whichever TLS library the server uses".into()
        }
        Issue::NoCaa | Issue::CaaBlocks => {
            let ca = if f.issuer_org.contains("Let's Encrypt") {
                "letsencrypt.org"
            } else {
                "your-ca.example"
            };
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
    use crate::assess::tests::dated;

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
            assert!(c.contains("GCM"), "{c}");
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
            assert!(c.iter().any(|l| l.contains("max-age")), "{c:?}");
        }
    }
}
