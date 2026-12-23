//! Which browsers and libraries can still connect
//!
//! Each client is described by the versions and suites it offers by default.
//! That is enough to work out offline what it would negotiate, and who would
//! be cut off by turning something off.

use crate::models::TlsProtocol::{self, *};
use crate::tls::suites;
use serde::Serialize;

pub struct Client {
    pub name: &'static str,
    oldest: TlsProtocol,
    newest: TlsProtocol,
    suites: &'static [u16],
}

const CBC: &[u16] = &[0xC009, 0xC00A, 0xC013, 0xC014, 0x002F, 0x0035, 0x000A];
const CBC_OLD: &[u16] = &[
    0xC009, 0xC00A, 0xC013, 0xC014, 0x0033, 0x0039, 0x002F, 0x0035, 0x000A, 0x0005, 0x0004,
];
const CBC_SHA2: &[u16] = &[
    0xC023, 0xC024, 0xC027, 0xC028, 0xC009, 0xC00A, 0xC013, 0xC014, 0x003C, 0x003D, 0x002F, 0x0035,
    0x000A, 0x0005,
];
const GCM128: &[u16] = &[
    0xC02B, 0xC02F, 0x009E, 0x009C, 0xC009, 0xC00A, 0xC013, 0xC014, 0x0033, 0x0039, 0x002F, 0x0035,
    0x000A,
];
const GCM: &[u16] = &[
    0xC02B, 0xC02F, 0xC02C, 0xC030, 0x009E, 0x009F, 0x009C, 0x009D, 0xC023, 0xC024, 0xC027, 0xC028,
    0xC009, 0xC00A, 0xC013, 0xC014, 0x003C, 0x003D, 0x002F, 0x0035, 0x000A,
];
/// Internet Explorer 11 on Windows 7 has GCM for ECDSA and DHE, but not ECDHE with RSA
const SCHANNEL7: &[u16] = &[
    0xC02B, 0xC02C, 0xC023, 0xC024, 0xC027, 0xC028, 0xC009, 0xC00A, 0xC013, 0xC014, 0x009E, 0x009F,
    0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035, 0x000A,
];
const CHACHA: &[u16] = &[
    0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC00A, 0xC013, 0xC014, 0x009C, 0x009D,
    0x002F, 0x0035,
];
const MODERN: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C,
    0x009D, 0x002F, 0x0035,
];

const fn client(
    name: &'static str,
    oldest: TlsProtocol,
    newest: TlsProtocol,
    suites: &'static [u16],
) -> Client {
    Client {
        name,
        oldest,
        newest,
        suites,
    }
}

/// Newest of each family first
pub const CLIENTS: &[Client] = &[
    client("Chrome and Edge, current", Tls12, Tls13, MODERN),
    client("Chrome 70 to 83", Tls10, Tls13, MODERN),
    client("Chrome 49 on Windows XP", Tls10, Tls12, CHACHA),
    client("Firefox, current", Tls12, Tls13, MODERN),
    client("Firefox 31 to 52", Tls10, Tls12, GCM128),
    client("Safari 14 and newer", Tls12, Tls13, MODERN),
    client("Safari 9 to 12.0", Tls10, Tls12, GCM),
    client("iOS 12.2 and newer", Tls10, Tls13, MODERN),
    client("iOS 9 to 12.1", Tls10, Tls12, GCM),
    client("iOS 6 to 8", Tls10, Tls12, CBC_SHA2),
    client("Android 10 and newer", Tls10, Tls13, MODERN),
    client("Android 7 to 9", Tls10, Tls12, CHACHA),
    client("Android 5 and 6", Tls10, Tls12, GCM128),
    client("Android 4.4", Tls10, Tls12, GCM128),
    client("Android 4.3 and older", Ssl30, Tls10, CBC_OLD),
    client("Internet Explorer 11, Windows 10", Tls10, Tls12, GCM),
    client("Internet Explorer 11, Windows 7", Tls10, Tls12, SCHANNEL7),
    client("Internet Explorer 8 to 10", Ssl30, Tls10, CBC),
    client("Java 11 and newer", Tls12, Tls13, MODERN),
    client("Java 8", Tls10, Tls12, GCM),
    client("Java 7", Ssl30, Tls10, CBC_OLD),
    client("OpenSSL 1.1.1 and newer", Tls10, Tls13, MODERN),
    client("OpenSSL 1.0.1 and 1.0.2", Tls10, Tls12, GCM),
    client(
        "OpenSSL 0.9.8",
        Ssl30,
        Tls10,
        &[0x0033, 0x0039, 0x002F, 0x0035, 0x000A, 0x0005],
    ),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Outcome {
    pub client: String,
    /// Version and suite, or `None` if it cannot connect
    pub agreed: Option<(TlsProtocol, String)>,
    /// Why not
    pub reason: Option<String>,
}

/// What every client would negotiate with these suites, given in server order
pub fn simulate(offered: &[(u16, Vec<TlsProtocol>)]) -> Vec<Outcome> {
    CLIENTS.iter().map(|c| connect(c, offered)).collect()
}

fn connect(c: &Client, offered: &[(u16, Vec<TlsProtocol>)]) -> Outcome {
    let speaks = |v: &TlsProtocol| *v >= c.oldest && *v <= c.newest;
    let found = TlsProtocol::ALL.into_iter().filter(speaks).find_map(|v| {
        offered
            .iter()
            .find(|(id, versions)| versions.contains(&v) && c.suites.contains(id))
            .map(|(id, _)| (v, suites::short_name(&suites::name(*id))))
    });
    let shares_version = offered
        .iter()
        .any(|(_, versions)| versions.iter().any(speaks));
    let newest = offered.iter().flat_map(|(_, v)| v).max();
    Outcome {
        client: c.name.to_string(),
        reason: found.is_none().then(|| {
            if shares_version {
                "no cipher suite in common".to_string()
            } else if newest.is_some_and(|v| *v < c.oldest) {
                format!("needs {} or newer", c.oldest)
            } else {
                format!("speaks nothing newer than {}", c.newest)
            }
        }),
        agreed: found,
    }
}

/// Clients that connect now but would not after the change
pub fn cut_off(
    before: &[(u16, Vec<TlsProtocol>)],
    after: &[(u16, Vec<TlsProtocol>)],
) -> Vec<Outcome> {
    simulate(before)
        .into_iter()
        .zip(simulate(after))
        .filter(|(b, a)| b.agreed.is_some() && a.agreed.is_none())
        .map(|(_, a)| a)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(o: &[Outcome]) -> Vec<&str> {
        o.iter().map(|o| o.client.as_str()).collect()
    }

    #[test]
    fn a_modern_server_serves_modern_clients() {
        let offered = vec![(0x1301, vec![Tls13]), (0xC02F, vec![Tls12])];
        let r = simulate(&offered);
        assert_eq!(r[0].agreed.as_ref().unwrap().0, Tls13);
        let lost: Vec<&Outcome> = r.iter().filter(|o| o.agreed.is_none()).collect();
        assert!(lost.iter().any(|o| o.client.starts_with("iOS 6")));
        assert!(
            lost.iter()
                .any(|o| o.reason.as_deref() == Some("speaks nothing newer than TLS 1.0"))
        );
    }

    #[test]
    fn dropping_cbc_costs_only_clients_that_need_it() {
        let gcm = (0xC02F, vec![Tls12]);
        let cbc = (0xC013, vec![Tls12]);
        let lost = cut_off(&[gcm.clone(), cbc], &[gcm]);
        assert_eq!(
            names(&lost),
            ["iOS 6 to 8", "Internet Explorer 11, Windows 7"]
        );
    }

    #[test]
    fn suites_in_the_table_are_all_known() {
        for c in CLIENTS {
            assert!(
                c.suites
                    .iter()
                    .all(|id| !suites::name(*id).starts_with("Unknown"))
            );
        }
    }
}
