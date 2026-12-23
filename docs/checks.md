# Checks and grades

A check runs these steps, side by side where one does not need another. The code that runs them is in `crates/ssl-toolkit-core/src/runner.rs`.

| Step | Code | What it finds |
|------|------|---------------|
| Look up the name | `checks/dns.rs` | Addresses from every resolver in the settings |
| Connect | `checks/tcp.rs` | Whether the port is open, and how fast |
| Shake hands | `tls/handshake.rs` | What a modern client gets, the certificates, and whether the server holds the key |
| Try every version and cipher | `tls/scan.rs` | Everything the server accepts, its preference, groups, DH size, renegotiation and compression |
| Check for revocation | `checks/ocsp.rs` | Stapled OCSP first, then OCSP, then the CRL. Signatures and dates are checked |
| Read HTTP headers | `checks/http.rs` | HSTS, the redirect from port 80, security headers, HTTP/2 and HTTP/3 |
| Check CAA, DNSSEC and DANE | `dns/security.rs` | Whether DNS limits who can issue certificates, is signed, and matches the certificate |
| Look up the registration | `checks/whois.rs` | Registrar, dates, name servers and status |

A step that is only extra information, such as WHOIS, never stops the others.

## How versions and ciphers are found

Current TLS libraries refuse to speak old versions, so `tls/wire.rs` writes the first message of a handshake by hand. The scan offers every cipher for a version, notes the one the server picks, and offers the rest again until it refuses. A lost connection is tried again, and is not taken for a refusal. If the server stops answering for good, the result says that the list may be short.

STARTTLS ports are recognised by number: 25, 587 and 2525 (SMTP), 143 (IMAP), 110 (POP3), 21 (FTP), 389 (LDAP) and 5432 (PostgreSQL). `--starttls` covers the rest.

## Grades

Four categories score from 0 to 100, and are weighed:

| Category | Weight | Loses points for |
|----------|--------|------------------|
| Protocols | 30% | SSLv3 (40), TLS 1.0 (15), TLS 1.1 (15), no TLS 1.3 (15) |
| Certificate | 30% | A missing intermediate (40), a weak key (60), renewal being due (15). Anything that makes browsers refuse it scores 0 |
| Ciphers | 25% | Broken ciphers (50), weak ones (15), compression (30) |
| Key exchange | 15% | RSA key exchange (15), no forward secrecy at all (25), DH under 2048 bits (30), unsafe renegotiation (20) |

Web servers also lose up to 5 points for a missing or short HSTS policy and for not redirecting HTTP.

Some problems cap the total, however good the rest is:

| Problem | Highest score |
|---------|---------------|
| Expired, not yet valid, revoked, untrusted, for another host, signed with a broken hash, or key not proven | 40 |
| Ciphers without real encryption or identity, or DH under 1024 bits | 40 |
| No secure TLS version | 59 |
| SSLv3, a broken cipher, compression or a weak key | 76 |
| TLS 1.0 or 1.1, a missing intermediate, no forward secrecy at all, or DH under 2048 bits | 86 |

| Grade | From | Grade | From | Grade | From |
|-------|------|-------|------|-------|------|
| A+ | 98 | B+ | 87 | C+ | 77 |
| A | 93 | B | 83 | C | 73 |
| A- | 90 | B- | 80 | C- | 70 |
| D | 60 | F | 0 | | |

The grade is a pure function of what was found (`assess/mod.rs`). The fix simulator changes the findings and runs the same function, so what it promises is what the next check will say. `Facts::with_tls12` does the same in reverse: it lets older clients back in on a server with only TLS 1.3. For Cloudflare it adds the ciphers Cloudflare turns on, weak ones included, and for the rest only strong ones.

A CAA record and post-quantum key exchange are advice, and cost nothing.

## DNS troubleshooting

`ssl-toolkit-cli dns` and the DNS screen use `dns/report.rs`. It looks up the usual records, asks every resolver, finds the zone, and asks each of its name servers directly. It then reports what does not fit: names that do not exist, resolvers with other answers, name servers that fail or hold another version of the zone, a single name server, and a CNAME that hides the zone's other records.

One bad answer proves little, so timeouts and SERVFAIL are asked again before they count.
