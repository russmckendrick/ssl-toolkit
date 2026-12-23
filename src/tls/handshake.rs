//! One real connection, to read the certificate chain and decide whether to trust it

use super::starttls::StartTls;
use super::suites;
use super::wire::{self, Offer, Refusal};
use crate::models::{TlsProtocol, TrustStatus};
use crate::utils::SslError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Connections open to one server at a time. Enough to be quick, few enough
/// not to trip rate limits.
const PARALLEL: usize = 6;

/// Opens connections to one server, ready for a ClientHello
#[derive(Clone)]
pub struct Dialer {
    pub host: String,
    pub ip: IpAddr,
    pub port: u16,
    pub starttls: Option<StartTls>,
    pub timeout: Duration,
    /// When to give up on the whole scan. Some servers drop most connections
    /// once they see a few, which would otherwise take minutes.
    pub deadline: Option<Instant>,
    gate: Arc<Semaphore>,
}

/// An open connection. Its slot is freed when it is dropped.
pub struct Connection {
    pub stream: TcpStream,
    _slot: OwnedSemaphorePermit,
}

impl Dialer {
    pub fn new(
        host: impl Into<String>,
        ip: IpAddr,
        port: u16,
        starttls: Option<StartTls>,
        timeout: Duration,
    ) -> Self {
        Self {
            host: host.into(),
            ip,
            port,
            starttls,
            timeout,
            deadline: None,
            gate: Arc::new(Semaphore::new(PARALLEL)),
        }
    }

    /// Name for the SNI extension, which may not hold an IP address
    pub fn sni(&self) -> Option<&str> {
        self.host
            .parse::<IpAddr>()
            .is_err()
            .then_some(self.host.as_str())
    }

    /// Connect, and switch to TLS if the protocol starts in plain text
    pub async fn connect(&self) -> std::io::Result<Connection> {
        let slot = self
            .gate
            .clone()
            .acquire_owned()
            .await
            .expect("never closed");
        let timed_out = || std::io::Error::from(std::io::ErrorKind::TimedOut);
        let addr = SocketAddr::new(self.ip, self.port);
        let mut stream = tokio::time::timeout(self.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| timed_out())??;
        stream.set_nodelay(true).ok();
        if let Some(p) = self.starttls {
            tokio::time::timeout(self.timeout, p.upgrade(&mut stream))
                .await
                .map_err(|_| timed_out())?
                .map_err(|e| {
                    std::io::Error::other(format!("{} STARTTLS failed: {e}", p.label()))
                })?;
        }
        Ok(Connection {
            stream,
            _slot: slot,
        })
    }

    /// Send one hand-built ClientHello and read the ServerHello
    pub async fn ask(&self, offer: &Offer<'_>) -> Result<wire::ServerHello, Refusal> {
        self.persist(offer, false).await.map(|f| f.hello)
    }

    /// Send one hand-built ClientHello and read everything sent in the clear
    pub async fn ask_flight(&self, offer: &Offer<'_>) -> Result<wire::Flight, Refusal> {
        self.persist(offer, true).await
    }

    /// Try up to three times to get an answer, if the network is at fault
    async fn persist(&self, offer: &Offer<'_>, whole: bool) -> Result<wire::Flight, Refusal> {
        let mut result = Err(timed_out());
        for pause in [0, 200, 600] {
            tokio::time::sleep(Duration::from_millis(pause)).await;
            // Covers waiting for a slot and the connection as well as the reply.
            let mut limit = self.timeout * 2;
            if let Some(deadline) = self.deadline {
                limit = limit.min(deadline.saturating_duration_since(Instant::now()));
                if limit.is_zero() {
                    return Err(timed_out());
                }
            }
            result = tokio::time::timeout(limit, self.attempt(offer, whole))
                .await
                .unwrap_or_else(|_| Err(timed_out()));
            match &result {
                Err(Refusal::Network(e)) => tracing::debug!("{} failed: {e}", self.host),
                Err(Refusal::HungUp) if pause == 0 => {}
                _ => break,
            }
        }
        result
    }

    async fn attempt(&self, offer: &Offer<'_>, whole: bool) -> Result<wire::Flight, Refusal> {
        let mut c = self.send(offer).await?;
        if whole {
            wire::read_flight(&mut c.stream).await
        } else {
            wire::read_hello(&mut c.stream)
                .await
                .map(wire::Flight::from)
        }
    }

    async fn send(&self, offer: &Offer<'_>) -> Result<Connection, Refusal> {
        // A failure to connect says nothing about what the server accepts,
        // even when it looks like a hang-up.
        let mut c = self.connect().await.map_err(Refusal::Network)?;
        c.stream.write_all(&wire::client_hello(offer)).await?;
        Ok(c)
    }
}

fn timed_out() -> Refusal {
    Refusal::Network(std::io::ErrorKind::TimedOut.into())
}

/// What the handshake found
pub struct Handshake {
    pub protocol: TlsProtocol,
    pub cipher_suite: u16,
    pub group: Option<String>,
    pub alpn: Option<String>,
    pub chain: Vec<Vec<u8>>,
    pub ocsp_response: Vec<u8>,
    /// `None` when it could not be checked
    pub key_proven: Option<bool>,
    pub elapsed: Duration,
}

/// Accepts every certificate, but notes whether the server proved it holds the key.
/// Trust is judged separately in [`judge_trust`] so a bad certificate can still be read.
#[derive(Debug)]
struct Recorder {
    provider: Arc<CryptoProvider>,
    seen: Mutex<(Vec<u8>, Option<bool>)>,
}

impl Recorder {
    fn note(
        &self,
        r: Result<HandshakeSignatureValid, TlsError>,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        // Other errors, such as a key too small for ring, say nothing about
        // whether the server holds it.
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).1 = match r {
            Ok(_) => Some(true),
            Err(TlsError::InvalidCertificate(rustls::CertificateError::BadSignature)) => {
                Some(false)
            }
            Err(_) => None,
        };
        Ok(HandshakeSignatureValid::assertion())
    }
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        ocsp: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).0 = ocsp.to_vec();
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.note(rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.note(rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        ))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A rustls client configuration that accepts any certificate
fn client_config(recorder: Arc<Recorder>, alpn: bool) -> Result<ClientConfig, SslError> {
    let mut config = ClientConfig::builder_with_provider(recorder.provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| SslError::ConfigurationError {
            message: e.to_string(),
        })?
        .dangerous()
        .with_custom_certificate_verifier(recorder)
        .with_no_client_auth();
    if alpn {
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    Ok(config)
}

/// Configuration for reading pages from servers whose certificate may be bad
pub fn permissive_config() -> Result<ClientConfig, SslError> {
    client_config(recorder(), false)
}

/// ring, because it needs no CMake or system TLS library to build. It has no
/// post-quantum key exchange, so those groups are probed by hand in `scan`.
#[allow(deprecated)]
pub fn provider() -> CryptoProvider {
    ring::default_provider()
}

fn recorder() -> Arc<Recorder> {
    Arc::new(Recorder {
        provider: Arc::new(provider()),
        seen: Mutex::new((Vec::new(), None)),
    })
}

/// Complete a handshake, falling back to reading the plain text part of an
/// old one when no modern client could connect.
pub async fn handshake(dialer: &Dialer) -> Result<Handshake, SslError> {
    let recorder = recorder();
    let config = client_config(recorder.clone(), dialer.starttls.is_none())?;
    let name =
        ServerName::try_from(dialer.host.clone()).map_err(|_| SslError::ConfigurationError {
            message: format!("\"{}\" is not a valid host name", dialer.host),
        })?;
    let conn = dialer
        .connect()
        .await
        .map_err(|e| SslError::ConnectionError {
            message: plain_io_error(&e),
        })?;
    let started = Instant::now();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let attempt = tokio::time::timeout(dialer.timeout, connector.connect(name, conn.stream)).await;
    let error = match attempt {
        Ok(Ok(tls)) => {
            let elapsed = started.elapsed();
            let c = tls.get_ref().1;
            let (ocsp_response, key_proven) = recorder
                .seen
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            return Ok(Handshake {
                protocol: match c.protocol_version() {
                    Some(rustls::ProtocolVersion::TLSv1_3) => TlsProtocol::Tls13,
                    _ => TlsProtocol::Tls12,
                },
                cipher_suite: c
                    .negotiated_cipher_suite()
                    .map_or(0, |s| u16::from(s.suite())),
                group: c
                    .negotiated_key_exchange_group()
                    .map(|g| suites::group_name(u16::from(g.name()))),
                alpn: c
                    .alpn_protocol()
                    .map(|p| String::from_utf8_lossy(p).into_owned()),
                chain: c
                    .peer_certificates()
                    .map(|v| v.iter().map(|c| c.to_vec()).collect())
                    .unwrap_or_default(),
                ocsp_response,
                key_proven,
                elapsed,
            });
        }
        Ok(Err(e)) => plain_io_error(&e),
        Err(_) => "timed out".to_string(),
    };
    tracing::debug!("rustls handshake failed ({error}), trying older versions");
    old_handshake(dialer)
        .await
        .ok_or(SslError::HandshakeFailed { message: error })
}

/// Read the certificate from a server too old, or too strict, for rustls
async fn old_handshake(dialer: &Dialer) -> Option<Handshake> {
    let groups: Vec<u16> = suites::GROUPS
        .iter()
        .filter(|g| !g.2)
        .map(|g| g.0)
        .collect();
    for version in &TlsProtocol::ALL[1..] {
        let started = Instant::now();
        let flight = dialer
            .ask_flight(&Offer {
                version: *version,
                suites: &suites::for_version(*version),
                groups: &groups,
                sni: dialer.sni(),
                key_share: false,
            })
            .await;
        if let Ok(f) = flight
            && !f.certificates.is_empty()
        {
            return Some(Handshake {
                protocol: f.hello.version,
                cipher_suite: f.hello.suite,
                group: f.curve.map(suites::group_name),
                alpn: None,
                chain: f.certificates,
                ocsp_response: Vec::new(),
                // Not checked: the handshake stops before the server has to prove it.
                key_proven: None,
                elapsed: started.elapsed(),
            });
        }
    }
    None
}

/// Say what went wrong without the operating system's error numbers
pub fn plain_io_error(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        TimedOut => "timed out".into(),
        ConnectionRefused => "connection refused".into(),
        ConnectionReset | ConnectionAborted | BrokenPipe => {
            "the server closed the connection".into()
        }
        UnexpectedEof => "the server hung up".into(),
        HostUnreachable => "no route to host".into(),
        NetworkUnreachable => "network unreachable".into(),
        _ => {
            let text = e.to_string();
            match text.split_once(" (os error") {
                Some((text, _)) => text.to_string(),
                None => text,
            }
        }
    }
}

/// Mozilla's root certificates, plus any from a private CA file
pub fn trust_store(extra: Option<&Path>) -> anyhow::Result<Arc<RootCertStore>> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = extra {
        for der in crate::cert_ops::reader::read_certificates(path, None)? {
            roots.add(CertificateDer::from(der))?;
        }
    }
    Ok(Arc::new(roots))
}

/// Decide whether a chain leads to a trusted root.
///
/// The host name and expiry date are judged on their own, so a certificate that
/// has only expired is not also reported as untrusted. `fetched` holds
/// certificates the server did not send but a browser might find.
pub fn judge_trust(
    chain: &[Vec<u8>],
    fetched: Option<&[u8]>,
    roots: &RootCertStore,
) -> TrustStatus {
    use rustls::CertificateError as Bad;
    let Some(leaf) = chain.first() else {
        return TrustStatus::Invalid("no certificate was sent".into());
    };
    let Ok(info) = crate::checks::CertificateChecker::new().parse_certificate(leaf) else {
        return TrustStatus::Invalid("the certificate cannot be read".into());
    };
    let last = info.not_after - chrono::Duration::seconds(1);
    if last < info.not_before {
        return TrustStatus::Invalid("it ends before it starts".into());
    }
    let at = chrono::Utc::now().clamp(info.not_before, last);
    let at = UnixTime::since_unix_epoch(Duration::from_secs(at.timestamp().max(0) as u64));

    let der = CertificateDer::from(leaf.as_slice());
    let algs = provider().signature_verification_algorithms.all;
    let check = |intermediates: &[CertificateDer]| {
        let parsed = rustls::server::ParsedCertificate::try_from(&der)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &parsed,
            roots,
            intermediates,
            at,
            algs,
        )
    };
    let mut intermediates: Vec<CertificateDer> = chain[1..]
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    let error = match check(&intermediates) {
        Ok(()) => return TrustStatus::Trusted,
        Err(e) => e,
    };
    if info.is_self_signed {
        return TrustStatus::SelfSigned;
    }
    if let Some(extra) = fetched {
        intermediates.push(CertificateDer::from(extra));
        if check(&intermediates).is_ok() {
            return TrustStatus::Incomplete;
        }
    }
    match error {
        TlsError::InvalidCertificate(Bad::UnknownIssuer) => TrustStatus::UnknownIssuer,
        TlsError::InvalidCertificate(Bad::Expired | Bad::ExpiredContext { .. }) => {
            TrustStatus::Invalid("a certificate in the chain has expired".into())
        }
        TlsError::InvalidCertificate(Bad::InvalidPurpose | Bad::InvalidPurposeContext { .. }) => {
            TrustStatus::Invalid("not issued for use on a server".into())
        }
        TlsError::InvalidCertificate(Bad::BadSignature) => {
            TrustStatus::Invalid("a signature in the chain is wrong".into())
        }
        e => TrustStatus::Invalid(e.to_string()),
    }
}
