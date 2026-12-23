//! How a web server uses TLS: redirects, HSTS, security headers and versions

use crate::tls::handshake;
use reqwest::header::{HeaderMap, LOCATION};
use reqwest::{Client, ClientBuilder, redirect};
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Longest an HSTS policy must last for browsers to preload it: one year
pub const PRELOAD_AGE: u64 = 31_536_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hsts {
    pub max_age: u64,
    pub include_subdomains: bool,
    pub preload: bool,
}

impl Hsts {
    /// Whether the policy could join the list built into browsers
    pub fn preloadable(&self) -> bool {
        self.preload && self.include_subdomains && self.max_age >= PRELOAD_AGE
    }
}

/// What happens to a visitor who arrives over plain HTTP
#[derive(Debug, Clone, Serialize)]
pub struct Redirect {
    /// Every address visited, in order
    pub hops: Vec<String>,
    /// Whether they end up on HTTPS
    pub reaches_https: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityHeader {
    pub name: String,
    pub value: Option<String>,
    pub purpose: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HttpInfo {
    pub status: u16,
    pub server: Option<String>,
    pub hsts: Option<Hsts>,
    /// `None` when nothing answers on port 80, or it was not checked
    pub redirect: Option<Redirect>,
    pub http2: bool,
    /// Whether the server says it can be reached over HTTP/3
    pub http3: bool,
    pub headers: Vec<SecurityHeader>,
}

const HEADERS: &[(&str, &str)] = &[
    ("Content-Security-Policy", "limits what a page may load"),
    (
        "X-Content-Type-Options",
        "stops browsers guessing file types",
    ),
    ("X-Frame-Options", "stops other sites framing the page"),
    (
        "Referrer-Policy",
        "limits what other sites learn from links",
    ),
    (
        "Permissions-Policy",
        "limits camera, location and similar access",
    ),
];

fn base(timeout: Duration) -> ClientBuilder {
    Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .user_agent(concat!("ssl-toolkit/", env!("CARGO_PKG_VERSION")))
}

/// For fetching OCSP answers, CRLs and issuer certificates
pub fn plain_client(timeout: Duration) -> anyhow::Result<Client> {
    let provider = std::sync::Arc::new(handshake::provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(handshake::trust_store(None)?)
        .with_no_client_auth();
    Ok(base(timeout)
        .redirect(redirect::Policy::limited(3))
        .tls_backend_preconfigured(config)
        .build()?)
}

/// Read the site's home page from one server and see how it treats HTTPS
pub async fn check(
    host: &str,
    ip: IpAddr,
    port: u16,
    http2: bool,
    timeout: Duration,
) -> anyhow::Result<HttpInfo> {
    // The certificate was judged by the handshake check, so accept a bad one
    // here rather than fail again. Never through a proxy, which would hide
    // the server being tested.
    let client = |port| -> anyhow::Result<Client> {
        Ok(base(timeout)
            .no_proxy()
            .redirect(redirect::Policy::none())
            .resolve(host, SocketAddr::new(ip, port))
            .tls_backend_preconfigured(handshake::permissive_config()?)
            .build()?)
    };
    let bracketed = match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("[{host}]"),
        _ => host.to_string(),
    };
    let page = client(port)?
        .get(format!("https://{bracketed}:{port}/"))
        .send();
    let plain = client(80)?;
    let redirect = async {
        if port == 443 {
            follow(&plain, format!("http://{bracketed}/")).await
        } else {
            None
        }
    };
    let (page, redirect) = tokio::join!(page, redirect);
    let page = page?;
    let h = page.headers();
    Ok(HttpInfo {
        status: page.status().as_u16(),
        server: text(h, "server"),
        hsts: text(h, "strict-transport-security").and_then(|v| parse_hsts(&v)),
        redirect,
        http2,
        http3: text(h, "alt-svc").is_some_and(|v| v.contains("h3=") || v.contains("h3-")),
        headers: HEADERS
            .iter()
            .map(|(name, purpose)| SecurityHeader {
                name: name.to_string(),
                value: text(h, name),
                purpose: purpose.to_string(),
            })
            .collect(),
    })
}

fn text(h: &HeaderMap, name: &str) -> Option<String> {
    h.get(name)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).trim().to_string())
}

async fn follow(client: &Client, start: String) -> Option<Redirect> {
    let mut hops = vec![start.clone()];
    let mut url = reqwest::Url::parse(&start).ok()?;
    for _ in 0..5 {
        let response = match client.get(url.clone()).send().await {
            Ok(r) => r,
            Err(_) if hops.len() == 1 => return None,
            Err(_) => break,
        };
        let Some(next) = response
            .status()
            .is_redirection()
            .then(|| text(response.headers(), LOCATION.as_str()))
            .flatten()
            .and_then(|l| url.join(&l).ok())
        else {
            break;
        };
        hops.push(next.to_string());
        url = next;
        if url.scheme() == "https" {
            break;
        }
    }
    Some(Redirect {
        reaches_https: url.scheme() == "https",
        hops,
    })
}

/// Read an HSTS header. A policy without a readable max-age is no policy.
pub fn parse_hsts(value: &str) -> Option<Hsts> {
    let mut hsts = Hsts {
        max_age: 0,
        include_subdomains: false,
        preload: false,
    };
    let mut aged = false;
    for part in value.split(';') {
        let (key, val) = part.split_once('=').unwrap_or((part, ""));
        match key.trim().to_ascii_lowercase().as_str() {
            "max-age" => {
                hsts.max_age = val.trim().trim_matches('"').parse().ok()?;
                aged = true;
            }
            "includesubdomains" => hsts.include_subdomains = true,
            "preload" => hsts.preload = true,
            _ => {}
        }
    }
    aged.then_some(hsts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hsts() {
        let h = parse_hsts("max-age=63072000; IncludeSubDomains; preload").unwrap();
        assert!(h.preloadable());
        assert_eq!(parse_hsts("max-age=\"300\"").unwrap().max_age, 300);
        assert!(!parse_hsts("max-age=300; preload").unwrap().preloadable());
        assert_eq!(parse_hsts("includeSubDomains"), None);
        assert_eq!(parse_hsts("max-age=forever"), None);
    }
}
