//! Run the real program against TLS servers started here

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

type Ca = CertifiedIssuer<'static, KeyPair>;

fn authority() -> Ca {
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.distinguished_name.push(DnType::CommonName, "Test Root");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap()
}

/// Serve HTTP, or SMTP with STARTTLS, with a certificate for `name` that is valid for days `from` to `to`
fn serve(ca: &Ca, name: &str, from: i64, to: i64, smtp: bool) -> u16 {
    serve_only(ca, name, from, to, smtp, usize::MAX)
}

/// The same, but hanging up on everyone after `most` connections
#[allow(deprecated)] // Post-quantum key exchange does not matter here.
fn serve_only(ca: &Ca, name: &str, from: i64, to: i64, smtp: bool, most: usize) -> u16 {
    let now = time::OffsetDateTime::now_utc();
    let mut p = CertificateParams::new(vec![name.to_string()]).unwrap();
    p.distinguished_name.push(DnType::CommonName, name);
    p.not_before = now + time::Duration::days(from);
    p.not_after = now + time::Duration::days(to);
    let key = KeyPair::generate().unwrap();
    let cert = p.signed_by(&key, ca).unwrap();
    let ring = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(ring)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der().to_vec())],
            PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for socket in listener.incoming().flatten().take(most) {
            let config = config.clone();
            std::thread::spawn(move || answer(socket, config, smtp));
        }
        // Keep the port open, but talk to nobody.
        for socket in listener.incoming() {
            drop(socket);
        }
    });
    port
}

fn answer(mut socket: TcpStream, config: Arc<rustls::ServerConfig>, smtp: bool) -> Option<()> {
    if smtp {
        socket.write_all(b"220 mail.test ESMTP\r\n").ok()?;
        let mut lines = BufReader::new(socket.try_clone().ok()?);
        let mut line = String::new();
        // Some connections only look whether the port is open.
        if lines.read_line(&mut line).ok()? == 0 {
            return None;
        }
        socket
            .write_all(b"250-mail.test\r\n250 STARTTLS\r\n")
            .ok()?;
        line.clear();
        if lines.read_line(&mut line).ok()? == 0 {
            return None;
        }
        assert!(line.starts_with("STARTTLS"), "{line}");
        socket.write_all(b"220 go ahead\r\n").ok()?;
    }
    let mut tls = rustls::ServerConnection::new(config).ok()?;
    let mut stream = rustls::Stream::new(&mut tls, &mut socket);
    let mut request = [0; 2048];
    if stream.read(&mut request).ok()? > 0 && !smtp {
        let head = "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000\r\n";
        stream
            .write_all(format!("{head}Content-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())
            .ok()?;
    }
    tls.send_close_notify();
    tls.write_tls(&mut socket).ok()?;
    Some(())
}

fn run(home: &Path, args: &str) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ssl-toolkit-cli"));
    c.env("SSL_TOOLKIT_HOME", home)
        .args(args.split_whitespace());
    c.output().unwrap()
}

/// Check a local server, trusting the test CA
fn check(home: &Path, ca: &Ca, port: u16, extra: &str) -> (Value, Option<i32>) {
    let file = home.join("ca.pem");
    std::fs::write(&file, ca.pem()).unwrap();
    let out = run(
        home,
        &format!(
            "-d localhost -i 127.0.0.1 -p {port} --json --skip-whois --ca-file {} {extra}",
            file.display()
        ),
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let json = serde_json::from_str(&text);
    (
        json.unwrap_or_else(|e| panic!("{e}: {text}{}", String::from_utf8_lossy(&out.stderr))),
        out.status.code(),
    )
}

#[test]
fn a_good_server_gets_a_good_grade() {
    let (home, ca) = (tempfile::tempdir().unwrap(), authority());
    let port = serve(&ca, "localhost", -1, 60, false);
    let (r, code) = check(home.path(), &ca, port, "--fail-under A");
    let grade = r["grade"].as_str().unwrap();
    assert!(grade.starts_with('A'), "{r:#}");
    assert_eq!(code, Some(0));
    assert_eq!(r["details"]["tls"]["trust"], "Trusted", "{r:#}");
    assert_eq!(r["details"]["tls"]["scan_complete"], true);
    assert_eq!(r["details"]["tls"]["key_proven"], true);
    // The result is kept, and can be read back.
    let history = run(home.path(), "history --json");
    assert!(String::from_utf8_lossy(&history.stdout).contains("localhost"));
}

#[test]
fn broken_certificates_fail() {
    let (home, ca) = (tempfile::tempdir().unwrap(), authority());
    let expired = serve(&ca, "localhost", -90, -3, false);
    let other = serve(&ca, "other.example", -1, 60, false);
    for (port, issue) in [(expired, "expired"), (other, "wrong-host")] {
        let (r, code) = check(home.path(), &ca, port, "");
        assert_eq!(r["grade"], "F");
        assert!(
            r["details"]["assessment"]["problems"]
                .to_string()
                .contains(issue),
            "{r:#}"
        );
        assert_eq!(code, Some(2));
    }
    // The same good certificate is not trusted by someone without the CA.
    let port = serve(&ca, "localhost", -1, 60, false);
    let (r, code) = check(home.path(), &authority(), port, "");
    assert_eq!((r["grade"].as_str(), code), (Some("F"), Some(2)));
}

#[test]
fn a_firewall_that_hangs_up_does_not_look_like_a_refusal() {
    let (home, ca) = (tempfile::tempdir().unwrap(), authority());
    let port = serve_only(&ca, "localhost", -1, 60, false, 6);
    let (r, _) = check(home.path(), &ca, port, "");
    assert_eq!(r["details"]["tls"]["scan_complete"], false, "{r:#}");
}

#[test]
fn dates_the_wrong_way_round_are_reported_not_fatal() {
    let (home, ca) = (tempfile::tempdir().unwrap(), authority());
    let port = serve(&ca, "localhost", 20, 10, false);
    let (r, code) = check(home.path(), &ca, port, "");
    assert_eq!((r["grade"].as_str(), code), (Some("F"), Some(2)), "{r:#}");
    assert!(r["error"].is_null(), "{r:#}");
}

#[test]
fn certificates_about_to_expire_can_fail_a_build() {
    let (home, ca) = (tempfile::tempdir().unwrap(), authority());
    let port = serve(&ca, "localhost", -50, 10, false);
    assert_eq!(
        check(home.path(), &ca, port, "--expires-within 14d").1,
        Some(2)
    );
    assert_eq!(
        check(home.path(), &ca, port, "--expires-within 5d").1,
        Some(0)
    );
}

#[test]
fn mail_servers_are_reached_with_starttls() {
    let (home, ca) = (tempfile::tempdir().unwrap(), authority());
    let port = serve(&ca, "localhost", -1, 60, true);
    let (r, _) = check(home.path(), &ca, port, "--starttls smtp");
    assert_eq!(r["details"]["tls"]["trust"], "Trusted", "{r:#}");
}

#[test]
fn every_export_is_written_and_never_replaces_a_file_unasked() {
    let (home, ca) = (tempfile::tempdir().unwrap(), authority());
    let port = serve(&ca, "localhost", -1, 60, false);
    let base = format!("-d localhost -i 127.0.0.1 -p {port} --skip-whois --no-history -o");
    for (kind, start) in [
        ("html", "<!DOCTYPE html>"),
        ("md", "# localhost"),
        ("json", "{"),
        ("ics", "BEGIN:VCALENDAR"),
        ("pem", "-----BEGIN CERTIFICATE-----"),
    ] {
        let path = home.path().join(format!("out.{kind}"));
        run(home.path(), &format!("{base} {}", path.display()));
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{kind}: {e}"));
        // PEM files may open with comments.
        let ok = if kind == "pem" {
            text.contains(start)
        } else {
            text.starts_with(start)
        };
        assert!(ok, "{kind}: {text:.80}");
        std::fs::write(&path, "mine").unwrap();
        run(home.path(), &format!("{base} {}", path.display()));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "mine");
    }
}

#[test]
fn made_certificates_verify_and_convert() {
    let home = tempfile::tempdir().unwrap();
    let base = home.path().join("site");
    let b = base.display();
    let ok = |args: String| {
        let out = run(home.path(), &args);
        assert!(
            out.status.success(),
            "{args}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    ok(format!(
        "cert create site.example --self-signed --days 30 -o {b}"
    ));
    let made: Vec<String> = std::fs::read_dir(home.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    let cert = made
        .iter()
        .find(|n| n.ends_with(".pem") || n.ends_with(".crt"))
        .expect("a certificate");
    let cert = home.path().join(cert).display().to_string();
    ok(format!("cert verify --cert {cert} --key {b}.key"));
    ok(format!(
        "cert convert --to p12 --cert {cert} --key {b}.key --password pw -o {b}.p12"
    ));
    ok(format!("cert info {b}.p12 --password pw"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: String| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            (mode(format!("{b}.key")), mode(format!("{b}.p12"))),
            (0o600, 0o600)
        );
    }
}
