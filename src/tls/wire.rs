//! Hand-built ClientHello messages and just enough parsing to read the reply
//!
//! No keys are ever derived here. A server answers a ClientHello with the
//! version, suite and group it picked before any secret is needed, so asking
//! with different offers is enough to map out everything it accepts.

use super::suites;
use crate::models::TlsProtocol;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

/// The random value that marks a ServerHello as a HelloRetryRequest (RFC 8446, 4.1.3)
const RETRY_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

const SIGNATURES: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B, 0x0401,
    0x0501, 0x0601, 0x0904, 0x0905, 0x0906, 0x0203, 0x0201,
];

/// What to offer the server
pub struct Offer<'a> {
    pub version: TlsProtocol,
    pub suites: &'a [u16],
    pub groups: &'a [u16],
    /// Name for the SNI extension. Leave out for IP addresses.
    pub sni: Option<&'a str>,
    /// TLS 1.3 only: send an X25519 share, or none to make the server name the
    /// group it wants instead
    pub key_share: bool,
}

struct Buf(Vec<u8>);

impl Buf {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend(v.to_be_bytes());
    }
    /// Write a block with its length in front, in `width` bytes
    fn sized(&mut self, width: usize, f: impl FnOnce(&mut Buf)) {
        let mut inner = Buf(Vec::new());
        f(&mut inner);
        let len = (inner.0.len() as u32).to_be_bytes();
        self.0.extend(&len[4 - width..]);
        self.0.extend(inner.0);
    }
    fn extension(&mut self, kind: u16, f: impl FnOnce(&mut Buf)) {
        self.u16(kind);
        self.sized(2, f);
    }
}

/// Encode a ClientHello as a complete TLS record
pub fn client_hello(offer: &Offer) -> Vec<u8> {
    let tls13 = offer.version == TlsProtocol::Tls13;
    let hello_version = if tls13 { 0x0303 } else { offer.version.wire() };
    let mut hello = Buf(Vec::new());
    hello.u16(hello_version);
    hello.0.extend(rand::random::<[u8; 32]>());
    hello.sized(1, |b| {
        if tls13 {
            b.0.extend(rand::random::<[u8; 32]>());
        }
    });
    hello.sized(2, |b| {
        for s in offer.suites {
            b.u16(*s);
        }
        if !tls13 {
            b.u16(0x00FF); // "I support secure renegotiation"
        }
    });
    hello.sized(1, |b| {
        if !tls13 {
            b.u8(1); // DEFLATE, offered only to see whether the server accepts it
        }
        b.u8(0);
    });
    // SSLv3 servers can reject a hello that has extensions.
    if offer.version != TlsProtocol::Ssl30 {
        hello.sized(2, |b| extensions(b, offer, tls13));
    }

    let mut record = Buf(vec![22]);
    // The record version stays at 1.0 for newer versions, as real clients do.
    record.u16(offer.version.wire().min(0x0301));
    record.sized(2, |b| {
        b.u8(1);
        b.sized(3, |b| b.0.extend(&hello.0));
    });
    record.0
}

fn extensions(b: &mut Buf, offer: &Offer, tls13: bool) {
    if let Some(name) = offer.sni {
        b.extension(0, |b| {
            b.sized(2, |b| {
                b.u8(0);
                b.sized(2, |b| b.0.extend(name.as_bytes()));
            })
        });
    }
    if !offer.groups.is_empty() {
        b.extension(10, |b| {
            b.sized(2, |b| offer.groups.iter().for_each(|g| b.u16(*g)))
        });
    }
    b.extension(11, |b| b.sized(1, |b| b.u8(0)));
    if offer.version >= TlsProtocol::Tls12 {
        b.extension(13, |b| {
            b.sized(2, |b| SIGNATURES.iter().for_each(|s| b.u16(*s)))
        });
    }
    b.extension(23, |_| {}); // extended master secret
    if tls13 {
        b.extension(43, |b| b.sized(1, |b| b.u16(0x0304)));
        b.extension(45, |b| b.sized(1, |b| b.u8(1)));
        b.extension(51, |b| {
            b.sized(2, |b| {
                if offer.key_share {
                    b.u16(suites::X25519);
                    b.sized(2, |b| b.0.extend(rand::random::<[u8; 32]>()));
                }
            })
        });
    }
}

/// The parts of the server's first reply that matter
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub version: TlsProtocol,
    pub suite: u16,
    pub compression: bool,
    pub secure_renegotiation: bool,
    /// Group named in a TLS 1.3 key share or retry request
    pub group: Option<u16>,
}

/// Everything readable before encryption starts
#[derive(Debug, Clone)]
pub struct Flight {
    pub hello: ServerHello,
    /// DER certificates, leaf first (TLS 1.2 and older)
    pub certificates: Vec<Vec<u8>>,
    /// Curve from the ServerKeyExchange message
    pub curve: Option<u16>,
    /// Size of the finite field Diffie-Hellman prime
    pub dh_bits: Option<u32>,
}

impl From<ServerHello> for Flight {
    fn from(hello: ServerHello) -> Self {
        Flight {
            hello,
            certificates: Vec::new(),
            curve: None,
            dh_bits: None,
        }
    }
}

/// Why no ServerHello came back
#[derive(Debug)]
pub enum Refusal {
    /// The server turned the offer down with an alert
    Declined,
    /// The server closed the connection. Some refuse this way, but so do
    /// firewalls that have seen enough.
    HungUp,
    /// The reply was not TLS
    NotTls,
    /// The network got in the way, so this says nothing about the server
    Network(io::Error),
}

impl From<io::Error> for Refusal {
    fn from(e: io::Error) -> Self {
        use io::ErrorKind::*;
        match e.kind() {
            UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe => Refusal::HungUp,
            _ => Refusal::Network(e),
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }
    fn num(&mut self, width: usize) -> Option<usize> {
        Some(
            self.take(width)?
                .iter()
                .fold(0, |n, b| n << 8 | *b as usize),
        )
    }
    fn sized(&mut self, width: usize) -> Option<Reader<'a>> {
        let n = self.num(width)?;
        self.take(n).map(Reader)
    }
}

fn parse_server_hello(body: &[u8]) -> Option<ServerHello> {
    let mut r = Reader(body);
    let mut version = r.num(2)? as u16;
    let retry = r.take(32)? == RETRY_RANDOM;
    r.sized(1)?;
    let suite = r.num(2)? as u16;
    let compression = r.num(1)? != 0;
    let mut hello = ServerHello {
        version: TlsProtocol::from_wire(version)?,
        suite,
        compression,
        secure_renegotiation: false,
        group: None,
    };
    if let Some(mut list) = r.sized(2) {
        while !list.0.is_empty() {
            let kind = list.num(2)?;
            let mut data = list.sized(2)?;
            match kind {
                43 => version = data.num(2)? as u16,
                51 => {
                    hello.group = Some(data.num(2)? as u16);
                    debug_assert!(!retry || data.0.is_empty());
                }
                0xFF01 => hello.secure_renegotiation = true,
                _ => {}
            }
        }
    }
    hello.version = TlsProtocol::from_wire(version)?;
    Some(hello)
}

/// Read handshake messages until `done` says there is enough
async fn read_messages(
    stream: &mut (impl AsyncRead + Unpin),
    mut done: impl FnMut(u8, &[u8]) -> Option<bool>,
) -> Result<(), Refusal> {
    let mut pending: Vec<u8> = Vec::new();
    loop {
        let mut head = [0u8; 5];
        stream.read_exact(&mut head).await?;
        let len = u16::from_be_bytes([head[3], head[4]]) as usize;
        match head[0] {
            // The encrypted part of a TLS 1.3 reply
            23 => return Err(Refusal::Declined),
            20..=22 if head[1] == 3 && len <= 16640 => {}
            _ => return Err(Refusal::NotTls),
        }
        let mut body = vec![0; len];
        stream.read_exact(&mut body).await?;
        match (head[0], &body[..]) {
            // Warnings, such as "I do not know that name", come before the real
            // answer. Only "I am closing" (0) ends the conversation.
            (21, [1, what]) if *what != 0 => continue,
            (21, _) => return Err(Refusal::Declined),
            (20, _) => continue,
            _ => {}
        }
        pending.extend(body);
        while pending.len() >= 4 {
            let n = u32::from_be_bytes([0, pending[1], pending[2], pending[3]]) as usize;
            // Certificate chains are a few kilobytes. Refuse to buffer more than 256.
            if n > 262_144 {
                return Err(Refusal::NotTls);
            }
            if pending.len() < 4 + n {
                break;
            }
            let rest = pending.split_off(4 + n);
            let message = std::mem::replace(&mut pending, rest);
            match done(message[0], &message[4..]) {
                Some(true) => return Ok(()),
                Some(false) => {}
                None => return Err(Refusal::NotTls),
            }
        }
    }
}

/// Read just the ServerHello
pub async fn read_hello(stream: &mut (impl AsyncRead + Unpin)) -> Result<ServerHello, Refusal> {
    let mut hello = None;
    read_messages(stream, |kind, body| {
        if kind == 2 {
            hello = Some(parse_server_hello(body)?);
        }
        Some(kind == 2)
    })
    .await?;
    hello.ok_or(Refusal::NotTls)
}

/// Read everything the server sends in the clear (TLS 1.2 and older)
pub async fn read_flight(stream: &mut (impl AsyncRead + Unpin)) -> Result<Flight, Refusal> {
    let mut hello: Option<ServerHello> = None;
    let mut certificates = Vec::new();
    let (mut curve, mut dh_bits) = (None, None);
    read_messages(stream, |kind, body| {
        let mut r = Reader(body);
        match kind {
            2 => hello = Some(parse_server_hello(body)?),
            11 => {
                let mut list = r.sized(3)?;
                while !list.0.is_empty() {
                    certificates.push(list.sized(3)?.0.to_vec());
                }
            }
            12 => {
                let kx = suites::describe(hello.as_ref()?.suite).key_exchange;
                if kx.starts_with("ECDH") {
                    if r.num(1)? == 3 {
                        curve = Some(r.num(2)? as u16);
                    }
                } else if kx.starts_with("DH") {
                    let prime = r.sized(2)?.0;
                    let zeros = prime.iter().take_while(|b| **b == 0).count();
                    let top = prime.get(zeros).map_or(0, |b| b.leading_zeros());
                    dh_bits = Some((prime.len() - zeros) as u32 * 8 - top);
                }
            }
            _ => {}
        }
        Some(kind == 14)
    })
    .await?;
    Ok(Flight {
        hello: hello.ok_or(Refusal::NotTls)?,
        certificates,
        curve,
        dh_bits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut b = Buf(vec![kind, 3, 3]);
        b.sized(2, |b| b.0.extend(body));
        b.0
    }

    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut b = Buf(vec![kind]);
        b.sized(3, |b| b.0.extend(body));
        b.0
    }

    fn server_hello(suite: u16, retry: bool, ext: impl FnOnce(&mut Buf)) -> Vec<u8> {
        let mut b = Buf(Vec::new());
        b.u16(0x0303);
        b.0.extend(if retry { RETRY_RANDOM } else { [7; 32] });
        b.u8(0);
        b.u16(suite);
        b.u8(0);
        b.sized(2, ext);
        message(2, &b.0)
    }

    #[test]
    fn hello_lengths_add_up() {
        for version in TlsProtocol::ALL {
            let hello = client_hello(&Offer {
                version,
                suites: &suites::for_version(version),
                groups: &[suites::X25519, suites::P256],
                sni: Some("example.com"),
                key_share: true,
            });
            assert_eq!(
                hello.len(),
                5 + u16::from_be_bytes([hello[3], hello[4]]) as usize
            );
            assert_eq!(
                hello.len(),
                9 + u16::from_be_bytes([hello[7], hello[8]]) as usize
            );
            let has_name = hello.windows(11).any(|w| w == b"example.com");
            assert_eq!(has_name, version != TlsProtocol::Ssl30);
        }
    }

    #[tokio::test]
    async fn reads_tls13_retry_with_group() {
        let msg = server_hello(0x1301, true, |b| {
            b.extension(43, |b| b.u16(0x0304));
            b.extension(51, |b| b.u16(suites::X25519MLKEM768));
        });
        let hello = read_hello(&mut &record(22, &msg)[..]).await.unwrap();
        assert_eq!(hello.version, TlsProtocol::Tls13);
        assert_eq!(hello.group, Some(suites::X25519MLKEM768));
    }

    #[tokio::test]
    async fn joins_messages_split_across_records() {
        let mut flight = server_hello(0x009E, false, |b| b.extension(0xFF01, |b| b.u8(0)));
        let mut certs = Buf(Vec::new());
        certs.sized(3, |b| {
            b.sized(3, |b| b.0.extend([1, 2, 3]));
            b.sized(3, |b| b.0.extend([4, 5]));
        });
        flight.extend(message(11, &certs.0));
        let mut kx = Buf(Vec::new());
        let mut prime = vec![0u8; 129];
        prime[1] = 0xFF;
        kx.sized(2, |b| b.0.extend(&prime));
        flight.extend(message(12, &kx.0));
        flight.extend(message(14, &[]));
        let bytes: Vec<u8> = flight.chunks(33).flat_map(|c| record(22, c)).collect();
        let f = read_flight(&mut &bytes[..]).await.unwrap();
        assert_eq!(f.certificates, vec![vec![1, 2, 3], vec![4, 5]]);
        assert_eq!(f.dh_bits, Some(1024));
        assert!(f.hello.secure_renegotiation && !f.hello.compression);
    }

    #[tokio::test]
    async fn a_warning_is_not_a_refusal() {
        let mut bytes = vec![21, 3, 3, 0, 2, 1, 112]; // warning: unrecognized name
        bytes.extend([21, 3, 3, 0, 2, 2, 40]); // fatal: handshake failure
        assert!(matches!(
            read_hello(&mut &bytes[..]).await,
            Err(Refusal::Declined)
        ));
        // The warning alone leaves us waiting, and then the line goes dead.
        assert!(matches!(
            read_hello(&mut &bytes[..7]).await,
            Err(Refusal::HungUp)
        ));
    }

    #[tokio::test]
    async fn tells_refusal_from_garbage() {
        let alert = record(21, &[2, 40]);
        assert!(matches!(
            read_hello(&mut &alert[..]).await,
            Err(Refusal::Declined)
        ));
        assert!(matches!(
            read_hello(&mut &b""[..]).await,
            Err(Refusal::HungUp)
        ));
        let http = b"HTTP/1.1 400 Bad Request\r\n";
        assert!(matches!(
            read_hello(&mut &http[..]).await,
            Err(Refusal::NotTls)
        ));
        let cut = record(22, &message(2, &[3, 3, 0]));
        assert!(matches!(
            read_hello(&mut &cut[..]).await,
            Err(Refusal::NotTls)
        ));
    }
}
