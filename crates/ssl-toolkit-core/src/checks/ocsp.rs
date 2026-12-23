//! Certificate revocation, through stapled OCSP, direct OCSP and CRLs
//!
//! Every answer is checked before it is believed: it must be signed by the
//! certificate's issuer (or a signer the issuer appointed), be about this
//! certificate, and still be current.

use crate::models::{RevocationCheckMethod, RevocationInfo, RevocationStatus};
use crate::utils::OcspError;
use chrono::{DateTime, NaiveDateTime, Utc};
use sha1::{Digest, Sha1};
use std::time::Duration;
use x509_parser::prelude::*;

/// Largest CRL worth downloading
const MAX_DOWNLOAD: usize = 32 * 1024 * 1024;

pub struct OcspChecker {
    timeout: Duration,
}

/// The one line in an OCSP response that is about our certificate
#[derive(Debug)]
struct Answer {
    status: RevocationStatus,
    this_update: DateTime<Utc>,
    next_update: Option<DateTime<Utc>>,
}

impl RevocationInfo {
    /// A result for when no answer could be had
    pub fn unknown(
        method: RevocationCheckMethod,
        url: Option<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            status: RevocationStatus::Unknown {
                reason: reason.into(),
            },
            method,
            source_url: url,
            stapled: false,
            response_issuer: None,
            this_update: None,
            next_update: None,
            crl_entries: None,
        }
    }
}

impl OcspChecker {
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }

    /// Check a response the server stapled to its handshake
    pub fn check_stapled(
        &self,
        response: &[u8],
        cert: &[u8],
        issuer: &[u8],
    ) -> Result<RevocationInfo, OcspError> {
        let answer = read_response(response, cert, issuer, Utc::now())?;
        Ok(ocsp_info(answer, RevocationCheckMethod::OcspStapled, None))
    }

    /// Ask the CA's OCSP responder
    pub async fn check_direct(
        &self,
        cert: &[u8],
        issuer: &[u8],
        url: &str,
    ) -> Result<RevocationInfo, OcspError> {
        let request = build_request(cert, issuer)?;
        let send = crate::checks::http::plain_client(self.timeout)
            .map_err(unreachable)?
            .post(url)
            .header("Content-Type", "application/ocsp-request")
            .body(request);
        let body = download(send).await?;
        let answer = read_response(&body, cert, issuer, Utc::now())?;
        Ok(ocsp_info(
            answer,
            RevocationCheckMethod::OcspDirect,
            Some(url.to_string()),
        ))
    }

    /// Download the CA's revocation list and look for the certificate in it
    pub async fn check_crl(
        &self,
        cert: &[u8],
        issuer: &[u8],
        url: &str,
    ) -> Result<RevocationInfo, OcspError> {
        let get = crate::checks::http::plain_client(self.timeout)
            .map_err(unreachable)?
            .get(url);
        let body = download(get).await?;
        read_crl(&body, cert, issuer, url, Utc::now())
    }

    /// Fetch the issuer's certificate, for servers that forget to send it
    pub async fn fetch_issuer(&self, url: &str) -> Result<Vec<u8>, OcspError> {
        let get = crate::checks::http::plain_client(self.timeout)
            .map_err(unreachable)?
            .get(url);
        let body = download(get).await?;
        let der = match ::pem::parse(&body) {
            Ok(p) => p.into_contents(),
            Err(_) => body,
        };
        match X509Certificate::from_der(&der) {
            Ok(_) => Ok(der),
            Err(_) => Err(bad("the issuer download is not a certificate")),
        }
    }
}

fn unreachable(e: impl std::fmt::Display) -> OcspError {
    OcspError::ResponderUnreachable {
        message: e.to_string(),
    }
}

fn bad(message: impl Into<String>) -> OcspError {
    OcspError::ResponseParseError {
        message: message.into(),
    }
}

async fn download(request: reqwest::RequestBuilder) -> Result<Vec<u8>, OcspError> {
    let failed = |e: reqwest::Error| {
        if e.is_timeout() {
            OcspError::Timeout
        } else {
            unreachable(e.without_url())
        }
    };
    let mut response = request.send().await.map_err(failed)?;
    if !response.status().is_success() {
        return Err(OcspError::ResponderError {
            message: format!("HTTP {}", response.status()),
        });
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(failed)? {
        if body.len() + chunk.len() > MAX_DOWNLOAD {
            return Err(bad("the download is too large"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn parse<'a>(der: &'a [u8], what: &str) -> Result<X509Certificate<'a>, OcspError> {
    X509Certificate::from_der(der)
        .map(|(_, c)| c)
        .map_err(|_| OcspError::RequestBuildError {
            message: format!("the {what} certificate cannot be read"),
        })
}

fn show(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

fn ocsp_info(a: Answer, method: RevocationCheckMethod, url: Option<String>) -> RevocationInfo {
    RevocationInfo {
        status: a.status,
        stapled: matches!(method, RevocationCheckMethod::OcspStapled),
        method,
        source_url: url,
        response_issuer: None,
        this_update: Some(show(a.this_update)),
        next_update: a.next_update.map(show),
        crl_entries: None,
    }
}

/// Whether `issuer` really signed `cert`. The name alone proves nothing, as a
/// server can send any certificate it likes.
pub fn signed_by(cert: &[u8], issuer: &[u8]) -> bool {
    let (Ok((_, cert)), Ok((_, issuer))) = (
        X509Certificate::from_der(cert),
        X509Certificate::from_der(issuer),
    ) else {
        return false;
    };
    cert.issuer() == issuer.subject() && cert.verify_signature(Some(issuer.public_key())).is_ok()
}

/// Read both certificates, and refuse an issuer that did not sign the other
fn pair<'a>(
    cert: &'a [u8],
    issuer: &'a [u8],
) -> Result<(X509Certificate<'a>, X509Certificate<'a>), OcspError> {
    let both = (parse(cert, "server")?, parse(issuer, "issuer")?);
    if !signed_by(cert, issuer) {
        return Err(bad("the issuer's certificate did not sign this one"));
    }
    Ok(both)
}

/// Hashes that identify an issuer in OCSP: its name, then its key
fn issuer_hashes(issuer: &X509Certificate) -> ([u8; 20], [u8; 20]) {
    (
        Sha1::digest(issuer.subject().as_raw()).into(),
        Sha1::digest(&*issuer.public_key().subject_public_key.data).into(),
    )
}

fn build_request(cert: &[u8], issuer: &[u8]) -> Result<Vec<u8>, OcspError> {
    let (cert, issuer) = (parse(cert, "server")?, parse(issuer, "issuer")?);
    let (name, key) = issuer_hashes(&issuer);
    let mut id = vec![0x30, 0x07, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A]; // SHA-1
    id.extend(tlv(0x04, &name));
    id.extend(tlv(0x04, &key));
    // The serial's own bytes, so its sign bit survives.
    id.extend(tlv(0x02, cert.raw_serial()));
    // CertID, Request, requestList, TBSRequest and OCSPRequest are nested sequences.
    Ok((0..5).fold(id, |inner, _| tlv(0x30, &inner)))
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match body.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(body);
    out
}

/// Minimal DER walker: each step gives a tag, its contents, and its raw bytes
struct Der<'a>(&'a [u8]);

impl<'a> Iterator for Der<'a> {
    type Item = (u8, &'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let tag = *self.0.first()?;
        let first = *self.0.get(1)? as usize;
        let (len, head) = if first < 0x80 {
            (first, 2)
        } else {
            let n = first & 0x7F;
            if n == 0 || n > 4 {
                return None;
            }
            let len = self
                .0
                .get(2..2 + n)?
                .iter()
                .fold(0usize, |l, b| l << 8 | *b as usize);
            (len, 2 + n)
        };
        let raw = self.0.get(..head.checked_add(len)?)?;
        self.0 = &self.0[raw.len()..];
        Some((tag, &raw[head..], raw))
    }
}

impl<'a> Der<'a> {
    /// Step into the next element, which must have this tag
    fn enter(&mut self, tag: u8, what: &str) -> Result<Der<'a>, OcspError> {
        match self.next() {
            Some((t, body, _)) if t == tag => Ok(Der(body)),
            _ => Err(bad(format!("missing {what} in the OCSP response"))),
        }
    }
    fn next_if(&mut self, tag: u8) -> Option<&'a [u8]> {
        (self.0.first() == Some(&tag))
            .then(|| self.next())
            .flatten()
            .map(|e| e.1)
    }
}

fn time(body: &[u8]) -> Option<DateTime<Utc>> {
    let text = std::str::from_utf8(body).ok()?.get(..14)?;
    Some(
        NaiveDateTime::parse_from_str(text, "%Y%m%d%H%M%S")
            .ok()?
            .and_utc(),
    )
}

/// Verify an OCSP response and find the answer for one certificate
fn read_response(
    response: &[u8],
    cert: &[u8],
    issuer: &[u8],
    now: DateTime<Utc>,
) -> Result<Answer, OcspError> {
    let (cert, issuer) = pair(cert, issuer)?;

    let mut outer = Der(response).enter(0x30, "OCSPResponse")?;
    let status = outer.enter(0x0A, "status")?.0;
    if status != [0] {
        let why = match status {
            [1] => "malformed request",
            [2] => "internal error",
            [3] => "try again later",
            [5] => "a signed request is required",
            [6] => "not authorised for this certificate",
            _ => "unknown error",
        };
        return Err(OcspError::ResponderError {
            message: why.into(),
        });
    }
    let mut wrapper = outer
        .enter(0xA0, "response")?
        .enter(0x30, "ResponseBytes")?;
    wrapper.enter(0x06, "type")?;
    let mut basic = wrapper
        .enter(0x04, "body")?
        .enter(0x30, "BasicOCSPResponse")?;

    let Some((0x30, data, signed)) = basic.next() else {
        return Err(bad("missing data in the OCSP response"));
    };
    let Some((0x30, _, algorithm)) = basic.next() else {
        return Err(bad("missing signature algorithm in the OCSP response"));
    };
    let Some((0x03, _, signature)) = basic.next() else {
        return Err(bad("missing signature in the OCSP response"));
    };
    let signer_certs = basic
        .next_if(0xA0)
        .and_then(|b| Der(b).next())
        .map_or(&[][..], |s| s.1);
    check_signature(signed, algorithm, signature, signer_certs, &issuer)?;

    let (name_hash, key_hash) = issuer_hashes(&issuer);
    let mut data = Der(data);
    data.next_if(0xA0); // version
    data.next(); // responder
    data.enter(0x18, "date")?;
    for (_, single, _) in data.enter(0x30, "answers")? {
        let mut single = Der(single);
        let mut id = single.enter(0x30, "certificate ID")?;
        let algorithm = id.enter(0x30, "hash")?.enter(0x06, "hash name")?.0;
        let (name, key, serial) = (
            id.enter(0x04, "issuer name")?.0,
            id.enter(0x04, "issuer key")?.0,
            id.enter(0x02, "serial number")?.0,
        );
        let sha1 = algorithm == [0x2B, 0x0E, 0x03, 0x02, 0x1A];
        if trim(serial) != trim(cert.raw_serial())
            || (sha1 && (name != name_hash || key != key_hash))
        {
            continue;
        }
        let Some((tag, status, _)) = single.next() else {
            break;
        };
        let status = match tag & 0x1F {
            0 => RevocationStatus::Good,
            1 => {
                let mut info = Der(status);
                RevocationStatus::Revoked {
                    revocation_date: info.next_if(0x18).and_then(time).map(show),
                    reason: info
                        .next_if(0xA0)
                        .and_then(|b| Der(b).next())
                        .and_then(|r| r.1.first().copied())
                        .map(|c| reason(c).to_string()),
                }
            }
            _ => RevocationStatus::Unknown {
                reason: "the responder does not know this certificate".into(),
            },
        };
        let this_update =
            time(single.enter(0x18, "date")?.0).ok_or_else(|| bad("unreadable date"))?;
        let next_update = single
            .next_if(0xA0)
            .and_then(|b| Der(b).next())
            .and_then(|t| time(t.1));
        check_current(this_update, next_update, now)?;
        return Ok(Answer {
            status,
            this_update,
            next_update,
        });
    }
    Err(bad("the OCSP response is about a different certificate"))
}

fn trim(serial: &[u8]) -> &[u8] {
    let zeros = serial.iter().take_while(|b| **b == 0).count();
    &serial[zeros..]
}

fn reason(code: u8) -> &'static str {
    match code {
        1 => "key compromise",
        2 => "CA compromise",
        3 => "affiliation changed",
        4 => "superseded",
        5 => "cessation of operation",
        6 => "on hold",
        9 => "privilege withdrawn",
        10 => "AA compromise",
        _ => "unspecified",
    }
}

/// Reject answers from the future, or that have run out. Clocks may be five minutes off.
fn check_current(
    from: DateTime<Utc>,
    until: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<(), OcspError> {
    let slack = chrono::Duration::minutes(5);
    if from > now + slack {
        return Err(bad("the answer is dated in the future"));
    }
    if until.is_some_and(|t| t + slack < now) {
        return Err(bad("the answer is out of date"));
    }
    Ok(())
}

/// An OCSP response is signed by the issuer, or by a certificate the issuer
/// signed specifically for the job.
fn check_signature(
    signed: &[u8],
    algorithm: &[u8],
    signature: &[u8],
    signer_certs: &[u8],
    issuer: &X509Certificate,
) -> Result<(), OcspError> {
    let (_, algorithm) = AlgorithmIdentifier::from_der(algorithm)
        .map_err(|_| bad("unreadable signature algorithm"))?;
    let (_, bits) = x509_parser::asn1_rs::BitString::from_der(signature)
        .map_err(|_| bad("unreadable signature"))?;
    let good = |key: &SubjectPublicKeyInfo| {
        x509_parser::verify::verify_signature(key, &algorithm, &bits, signed).is_ok()
    };
    if good(issuer.public_key()) {
        return Ok(());
    }
    for (_, _, raw) in Der(signer_certs) {
        let Ok((_, signer)) = X509Certificate::from_der(raw) else {
            continue;
        };
        let appointed = signer
            .extended_key_usage()
            .is_ok_and(|e| e.is_some_and(|e| e.value.ocsp_signing));
        if appointed
            && signer.validity().is_valid()
            && signer.issuer() == issuer.subject()
            && signer.verify_signature(Some(issuer.public_key())).is_ok()
            && good(signer.public_key())
        {
            return Ok(());
        }
    }
    Err(bad("the answer is not signed by the certificate's issuer"))
}

fn read_crl(
    body: &[u8],
    cert: &[u8],
    issuer: &[u8],
    url: &str,
    now: DateTime<Utc>,
) -> Result<RevocationInfo, OcspError> {
    let (cert, issuer) = pair(cert, issuer)?;
    let pem = ::pem::parse(body).map(|p| p.into_contents());
    let der = pem.as_deref().unwrap_or(body);
    let (_, crl) = CertificateRevocationList::from_der(der)
        .map_err(|_| bad("the download is not a revocation list"))?;
    if crl.issuer() != issuer.subject() || crl.verify_signature(issuer.public_key()).is_err() {
        return Err(bad(
            "the revocation list is not signed by the certificate's issuer",
        ));
    }
    let when = |t: ASN1Time| DateTime::from_timestamp(t.timestamp(), 0).unwrap_or_default();
    let (from, until) = (when(crl.last_update()), crl.next_update().map(when));
    check_current(from, until, now)?;

    let entry = crl
        .iter_revoked_certificates()
        .find(|r| trim(r.raw_serial()) == trim(cert.raw_serial()));
    Ok(RevocationInfo {
        status: match entry {
            None => RevocationStatus::Good,
            Some(r) => RevocationStatus::Revoked {
                revocation_date: Some(show(when(r.revocation_date))),
                reason: r.reason_code().map(|(_, c)| reason(c.0).to_string()),
            },
        },
        method: RevocationCheckMethod::Crl,
        source_url: Some(url.to_string()),
        stapled: false,
        response_issuer: Some(crl.issuer().to_string()),
        this_update: Some(show(from)),
        next_update: until.map(show),
        crl_entries: Some(crl.iter_revoked_certificates().count()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::*;
    use x509_parser::prelude::FromDer;

    struct Ca {
        params: CertificateParams,
        key: KeyPair,
        der: Vec<u8>,
    }

    fn ca(name: &str) -> Ca {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let der = params.self_signed(&key).unwrap().der().to_vec();
        Ca { params, key, der }
    }

    impl Ca {
        fn issue(&self, serial: u64, signer: bool) -> (Vec<u8>, KeyPair) {
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let mut p = CertificateParams::new(vec!["example.com".into()]).unwrap();
            p.serial_number = Some(serial.into());
            if signer {
                p.extended_key_usages = vec![ExtendedKeyUsagePurpose::OcspSigning];
            }
            let issuer = Issuer::from_params(&self.params, &self.key);
            (p.signed_by(&key, &issuer).unwrap().der().to_vec(), key)
        }
    }

    /// Build an OCSP response for `cert`, signed by `key`
    fn respond(
        cert: &[u8],
        issuer: &[u8],
        status: &[u8],
        next: &str,
        key: &KeyPair,
        with: Option<&[u8]>,
    ) -> Vec<u8> {
        let request = build_request(cert, issuer).unwrap();
        // The CertID is the innermost sequence of the request.
        let id = (0..4).fold(&request[..], |d, _| Der(d).next().unwrap().1);
        let mut single = id.to_vec();
        single.extend(status);
        single.extend(tlv(0x18, b"20250101000000Z"));
        single.extend(tlv(0xA0, &tlv(0x18, next.as_bytes())));
        let mut data = tlv(0xA2, &tlv(0x04, &[0; 20]));
        data.extend(tlv(0x18, b"20250101000000Z"));
        data.extend(tlv(0x30, &tlv(0x30, &single)));
        let data = tlv(0x30, &data);
        let mut bits = vec![0];
        bits.extend(key.sign(&data).unwrap());
        let mut basic = data;
        basic.extend(tlv(
            0x30,
            &tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 2]),
        ));
        basic.extend(tlv(0x03, &bits));
        if let Some(c) = with {
            basic.extend(tlv(0xA0, &tlv(0x30, c)));
        }
        let mut bytes = tlv(0x06, &[0x2B, 6, 1, 5, 5, 7, 48, 1, 1]);
        bytes.extend(tlv(0x04, &tlv(0x30, &basic)));
        let mut out = vec![0x0A, 1, 0];
        out.extend(tlv(0xA0, &tlv(0x30, &bytes)));
        tlv(0x30, &out)
    }

    fn at() -> DateTime<Utc> {
        "2025-01-02T00:00:00Z".parse().unwrap()
    }
    /// A server can send a certificate it made itself, with the real CA's name
    #[test]
    fn an_impostor_with_the_same_name_is_not_the_issuer() {
        let (real, fake) = (ca("CA"), ca("CA"));
        let (cert, _) = real.issue(7, false);
        assert!(signed_by(&cert, &real.der));
        assert!(!signed_by(&cert, &fake.der));
        let answer = respond(&cert, &fake.der, GOOD, LATER, &fake.key, None);
        assert!(read_response(&answer, &cert, &fake.der, at()).is_err());
    }

    const GOOD: &[u8] = &[0x80, 0];
    const LATER: &str = "20250108000000Z";

    #[test]
    fn accepts_an_answer_signed_by_the_issuer() {
        let ca = ca("CA");
        let (cert, _) = ca.issue(0x99, false);
        let r = respond(&cert, &ca.der, GOOD, LATER, &ca.key, None);
        let a = read_response(&r, &cert, &ca.der, at()).unwrap();
        assert!(matches!(a.status, RevocationStatus::Good));
    }

    #[test]
    fn accepts_an_appointed_signer_but_not_just_any_certificate() {
        let ca = ca("CA");
        let (cert, _) = ca.issue(1, false);
        for (appointed, ok) in [(true, true), (false, false)] {
            let (signer, key) = ca.issue(2, appointed);
            let r = respond(&cert, &ca.der, GOOD, LATER, &key, Some(&signer));
            assert_eq!(read_response(&r, &cert, &ca.der, at()).is_ok(), ok);
        }
    }

    #[test]
    fn rejects_forged_stale_and_misdirected_answers() {
        let (ca, other) = (ca("CA"), ca("CA"));
        let (cert, _) = ca.issue(1, false);
        let (second, _) = ca.issue(2, false);
        let forged = respond(&cert, &ca.der, GOOD, LATER, &other.key, None);
        let stale = respond(&cert, &ca.der, GOOD, "20250101120000Z", &ca.key, None);
        let wrong = respond(&second, &ca.der, GOOD, LATER, &ca.key, None);
        for (r, why) in [
            (forged, "not signed"),
            (stale, "out of date"),
            (wrong, "different"),
        ] {
            let e = read_response(&r, &cert, &ca.der, at())
                .unwrap_err()
                .to_string();
            assert!(e.contains(why), "{e}");
        }
    }

    #[test]
    fn reads_revocation_date_and_reason() {
        let ca = ca("CA");
        let (cert, _) = ca.issue(1, false);
        let mut info = tlv(0x18, b"20241225083000Z");
        info.extend(tlv(0xA0, &[0x0A, 1, 1]));
        let r = respond(&cert, &ca.der, &tlv(0xA1, &info), LATER, &ca.key, None);
        match read_response(&r, &cert, &ca.der, at()).unwrap().status {
            RevocationStatus::Revoked {
                revocation_date,
                reason,
            } => {
                assert_eq!(revocation_date.unwrap(), "2024-12-25 08:30:00 UTC");
                assert_eq!(reason.unwrap(), "key compromise");
            }
            s => panic!("{s}"),
        }
    }

    #[test]
    fn crl_must_be_signed_by_the_issuer() {
        let (real, fake) = (ca("CA"), ca("CA"));
        let (cert, _) = real.issue(7, false);
        let crl = |ca: &Ca| {
            let list = CertificateRevocationListParams {
                this_update: date_time_ymd(2025, 1, 1),
                next_update: date_time_ymd(2025, 1, 8),
                crl_number: 1.into(),
                issuing_distribution_point: None,
                revoked_certs: vec![RevokedCertParams {
                    serial_number: 7.into(),
                    revocation_time: date_time_ymd(2024, 12, 30),
                    reason_code: Some(RevocationReason::Superseded),
                    invalidity_date: None,
                }],
                key_identifier_method: KeyIdMethod::Sha256,
            };
            let issuer = Issuer::from_params(&ca.params, &ca.key);
            list.signed_by(&issuer).unwrap().der().to_vec()
        };
        let good = read_crl(&crl(&real), &cert, &real.der, "http://x", at()).unwrap();
        assert!(matches!(good.status, RevocationStatus::Revoked { .. }));
        let e = read_crl(&crl(&fake), &cert, &real.der, "http://x", at()).unwrap_err();
        assert!(e.to_string().contains("not signed"));
        assert!(X509Certificate::from_der(&cert).is_ok());
    }
}
