//! Protocols that start in plain text and switch to TLS part way through

use serde::{Deserialize, Serialize};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "clap", value(rename_all = "lowercase"))]
pub enum StartTls {
    Smtp,
    Imap,
    Pop3,
    Ftp,
    Ldap,
    #[cfg_attr(feature = "clap", value(alias = "postgresql"))]
    Postgres,
}

impl StartTls {
    /// The protocol normally found on a port, if it is one that upgrades
    pub fn for_port(port: u16) -> Option<Self> {
        Some(match port {
            25 | 587 | 2525 => StartTls::Smtp,
            143 => StartTls::Imap,
            110 => StartTls::Pop3,
            21 => StartTls::Ftp,
            389 => StartTls::Ldap,
            5432 => StartTls::Postgres,
            _ => return None,
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            StartTls::Smtp => "SMTP",
            StartTls::Imap => "IMAP",
            StartTls::Pop3 => "POP3",
            StartTls::Ftp => "FTP",
            StartTls::Ldap => "LDAP",
            StartTls::Postgres => "PostgreSQL",
        }
    }

    /// Ask the server to switch to TLS. The next byte sent must be a ClientHello.
    pub async fn upgrade(self, s: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> io::Result<()> {
        match self {
            StartTls::Smtp => {
                reply(s, "220").await?;
                s.write_all(b"EHLO ssl-toolkit.invalid\r\n").await?;
                reply(s, "250").await?;
                s.write_all(b"STARTTLS\r\n").await?;
                reply(s, "220").await
            }
            StartTls::Ftp => {
                reply(s, "220").await?;
                s.write_all(b"AUTH TLS\r\n").await?;
                reply(s, "234").await
            }
            StartTls::Pop3 => {
                expect(&line(s).await?, "+OK")?;
                s.write_all(b"STLS\r\n").await?;
                expect(&line(s).await?, "+OK")
            }
            StartTls::Imap => {
                expect(&line(s).await?, "* ")?;
                s.write_all(b"a1 STARTTLS\r\n").await?;
                // The server may send untagged lines before the tagged answer.
                for _ in 0..20 {
                    let l = line(s).await?;
                    if l.starts_with("a1 ") {
                        return expect(&l.to_uppercase(), "A1 OK");
                    }
                }
                Err(refused("no answer to STARTTLS"))
            }
            StartTls::Postgres => {
                s.write_all(&[0, 0, 0, 8, 4, 210, 22, 47]).await?;
                match s.read_u8().await? {
                    b'S' => Ok(()),
                    _ => Err(refused("the server does not offer TLS")),
                }
            }
            StartTls::Ldap => {
                // ExtendedRequest for the StartTLS OID, 1.3.6.1.4.1.1466.20037
                let mut req = vec![0x30, 0x1D, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16];
                req.extend(b"1.3.6.1.4.1.1466.20037");
                s.write_all(&req).await?;
                let mut head = [0u8; 2];
                s.read_exact(&mut head).await?;
                let len = match head[1] {
                    n if n < 0x80 => n as usize,
                    0x81 => s.read_u8().await? as usize,
                    0x82 => s.read_u16().await? as usize,
                    // Active Directory always writes lengths in four bytes.
                    0x84 => s.read_u32().await? as usize,
                    _ => return Err(refused("unreadable LDAP reply")),
                };
                if head[0] != 0x30 || len > 65536 {
                    return Err(refused("unreadable LDAP reply"));
                }
                let mut body = vec![0; len];
                s.read_exact(&mut body).await?;
                // resultCode ENUMERATED, zero means success
                match body.windows(3).find(|w| w[0] == 0x0A && w[1] == 1) {
                    Some([_, _, 0]) => Ok(()),
                    _ => Err(refused("the server does not offer StartTLS")),
                }
            }
        }
    }
}

fn refused(why: &str) -> io::Error {
    io::Error::other(why.to_string())
}

fn expect(line: &str, start: &str) -> io::Result<()> {
    if line.starts_with(start) {
        Ok(())
    } else {
        Err(refused(&format!("server said \"{}\"", line.trim())))
    }
}

/// Read one line a byte at a time, so nothing after it is swallowed
async fn line(s: &mut (impl AsyncRead + Unpin)) -> io::Result<String> {
    let mut out = Vec::new();
    while out.len() < 4096 {
        match s.read_u8().await? {
            b'\n' => break,
            b'\r' => {}
            b => out.push(b),
        }
    }
    Ok(out
        .into_iter()
        .filter(|b| b.is_ascii_graphic() || *b == b' ')
        .map(char::from)
        .collect())
}

/// Read a possibly multi-line SMTP or FTP reply and check its code
async fn reply(s: &mut (impl AsyncRead + Unpin), code: &str) -> io::Result<()> {
    for _ in 0..100 {
        let l = line(s).await?;
        // "250-MORE" continues, "250 DONE" ends. FTP may also send bare lines.
        if l.len() >= 3
            && l.as_bytes()[..3].iter().all(u8::is_ascii_digit)
            && l.get(3..4) != Some("-")
        {
            return expect(&l, code);
        }
    }
    Err(refused("reply too long"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    /// Play a server: say the greeting, then answer each expected line in turn
    async fn talk(p: StartTls, greeting: &[u8], script: &[(&[u8], &[u8])]) -> io::Result<()> {
        let (mut client, mut server) = duplex(4096);
        let script: Vec<(Vec<u8>, Vec<u8>)> = script
            .iter()
            .map(|(a, b)| (a.to_vec(), b.to_vec()))
            .collect();
        let greeting = greeting.to_vec();
        let task = tokio::spawn(async move {
            server.write_all(&greeting).await.unwrap();
            for (want, say) in script {
                let mut got = vec![0; want.len()];
                server.read_exact(&mut got).await.unwrap();
                assert_eq!(got, want);
                server.write_all(&say).await.unwrap();
            }
            server
        });
        let result = p.upgrade(&mut client).await;
        if result.is_ok() {
            // Nothing may be left unread, or it would corrupt the TLS stream.
            let mut server = task.await.unwrap();
            server.write_all(b"T").await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'T');
        }
        result
    }

    #[tokio::test]
    async fn upgrades_every_protocol() {
        let ldap: Vec<u8> = [
            &[0x30, 0x1D, 2, 1, 1, 0x77, 0x18, 0x80, 0x16][..],
            b"1.3.6.1.4.1.1466.20037",
        ]
        .concat();
        let ad = [0x30, 0x84, 0, 0, 0, 10, 2, 1, 1, 0x78, 5, 0x0A, 1, 0, 4, 0];
        talk(
            StartTls::Smtp,
            b"220-hi\r\n220 mail\r\n",
            &[
                (
                    b"EHLO ssl-toolkit.invalid\r\n",
                    b"250-SIZE\r\n250 STARTTLS\r\n",
                ),
                (b"STARTTLS\r\n", b"220 go\r\n"),
            ],
        )
        .await
        .unwrap();
        talk(
            StartTls::Imap,
            b"* OK ready\r\n",
            &[(b"a1 STARTTLS\r\n", b"* note\r\na1 OK go\r\n")],
        )
        .await
        .unwrap();
        talk(StartTls::Pop3, b"+OK\r\n", &[(b"STLS\r\n", b"+OK\r\n")])
            .await
            .unwrap();
        talk(
            StartTls::Ftp,
            b"220 hi\r\n",
            &[(b"AUTH TLS\r\n", b"234 ok\r\n")],
        )
        .await
        .unwrap();
        talk(
            StartTls::Postgres,
            b"",
            &[(&[0, 0, 0, 8, 4, 210, 22, 47], b"S")],
        )
        .await
        .unwrap();
        talk(StartTls::Ldap, b"", &[(&ldap, &ad)]).await.unwrap();
    }

    #[tokio::test]
    async fn reports_a_refusal() {
        let e = talk(
            StartTls::Smtp,
            b"220 mail\r\n",
            &[
                (b"EHLO ssl-toolkit.invalid\r\n", b"250 ok\r\n"),
                (b"STARTTLS\r\n", b"502 no\r\n"),
            ],
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("502 no"));
        assert!(
            talk(
                StartTls::Postgres,
                b"",
                &[(&[0, 0, 0, 8, 4, 210, 22, 47], b"N")]
            )
            .await
            .is_err()
        );
    }
}
