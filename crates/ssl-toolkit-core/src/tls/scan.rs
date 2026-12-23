//! Work out every version, suite and group a server accepts
//!
//! For each version, offer every suite at once and let the server pick. Take
//! its pick off the list and ask again until it refuses. That costs one
//! connection per accepted suite rather than one per possible suite, and
//! gives the suites in the server's own order.

use super::handshake::Dialer;
use super::suites::{self, GROUPS};
use super::wire::{Offer, Refusal};
use crate::models::{CipherSuite, KeyGroup, TlsProtocol};

/// Progress, sent as each answer arrives
#[derive(Debug, Clone)]
pub enum ScanEvent {
    Accepted { version: TlsProtocol, suite: u16 },
    VersionDone { version: TlsProtocol },
    Group(KeyGroup),
}

#[derive(Debug, Clone, Default)]
pub struct ScanOutcome {
    /// Versions with at least one accepted suite, newest first
    pub versions: Vec<TlsProtocol>,
    /// Accepted suites, newest version first, in the server's order
    pub suites: Vec<CipherSuite>,
    pub groups: Vec<KeyGroup>,
    pub dh_bits: Option<u32>,
    pub server_order: Option<bool>,
    pub secure_renegotiation: Option<bool>,
    pub compression: bool,
    /// False if the network failed part way, so the lists may be short
    pub complete: bool,
}

struct Version {
    version: TlsProtocol,
    accepted: Vec<u16>,
    renegotiation: Option<bool>,
    compression: bool,
    complete: bool,
}

impl Version {
    fn new(version: TlsProtocol) -> Self {
        Self {
            version,
            accepted: Vec::new(),
            renegotiation: None,
            compression: false,
            complete: true,
        }
    }
}

/// A version and suite the server is known to accept
pub type Known = (TlsProtocol, u16);

/// Whether a failed offer was really turned down. When the server just hung
/// up, that only counts if it still accepts something it accepted before.
async fn refused(dialer: &Dialer, known: Known, why: &Refusal) -> bool {
    match why {
        Refusal::Declined | Refusal::NotTls => true,
        Refusal::Network(_) => false,
        Refusal::HungUp => dialer
            .ask(&Offer {
                version: known.0,
                suites: &[known.1],
                groups: &usual_groups(),
                sni: dialer.sni(),
                key_share: true,
            })
            .await
            .is_ok(),
    }
}

type Notify<'a> = &'a (dyn Fn(ScanEvent) + Send + Sync);

/// Scan one server. `legacy` includes versions older than TLS 1.2.
/// `known` is what the first handshake agreed on.
pub async fn scan(dialer: &Dialer, known: Known, legacy: bool, notify: Notify<'_>) -> ScanOutcome {
    let ask = |p: TlsProtocol| async move {
        if legacy || p.is_secure() {
            probe_version(dialer, p, known, notify).await
        } else {
            Version::new(p)
        }
    };
    let (v13, v12, v11, v10, v3) = tokio::join!(
        ask(TlsProtocol::Tls13),
        ask(TlsProtocol::Tls12),
        ask(TlsProtocol::Tls11),
        ask(TlsProtocol::Tls10),
        ask(TlsProtocol::Ssl30),
    );
    let all = [v13, v12, v11, v10, v3];
    let mut out = ScanOutcome {
        complete: all.iter().all(|v| v.complete),
        // Only older versions have these two, so any one of them can answer.
        secure_renegotiation: all[1..].iter().find_map(|v| v.renegotiation),
        compression: all.iter().any(|v| v.compression),
        ..Default::default()
    };
    if out.secure_renegotiation.is_none() && !all[0].accepted.is_empty() {
        out.secure_renegotiation = Some(true); // TLS 1.3 removed renegotiation
    }
    for v in &all {
        if v.accepted.is_empty() {
            continue;
        }
        out.versions.push(v.version);
        for id in &v.accepted {
            match out.suites.iter_mut().find(|s| s.id == *id) {
                Some(s) => s.versions.push(v.version),
                None => {
                    let mut s = CipherSuite::from_id(*id);
                    s.versions.push(v.version);
                    out.suites.push(s);
                }
            }
        }
    }
    let (order, (groups, all_groups), dh) = tokio::join!(
        probe_order(dialer, &all),
        probe_groups(dialer, &all, known, notify),
        probe_dh(dialer, &all, known),
    );
    out.server_order = order;
    out.groups = groups;
    out.complete &= all_groups && dh.is_ok();
    out.dh_bits = dh.unwrap_or_default();
    out
}

/// Groups every client of that age would offer
fn usual_groups() -> Vec<u16> {
    GROUPS.iter().filter(|g| !g.2).map(|g| g.0).collect()
}

async fn probe_version(
    dialer: &Dialer,
    version: TlsProtocol,
    known: Known,
    notify: Notify<'_>,
) -> Version {
    let mut left = suites::for_version(version);
    let groups = usual_groups();
    let mut v = Version::new(version);
    while !left.is_empty() {
        let offer = Offer {
            version,
            suites: &left,
            groups: &groups,
            sni: dialer.sni(),
            key_share: true,
        };
        match dialer.ask(&offer).await {
            Ok(hello) => {
                // A server may answer with another version, or echo a suite that
                // was not offered. Neither counts as support.
                let Some(i) = left.iter().position(|s| *s == hello.suite) else {
                    break;
                };
                if hello.version != version {
                    break;
                }
                if version != TlsProtocol::Tls13 {
                    v.renegotiation = Some(hello.secure_renegotiation);
                    v.compression |= hello.compression;
                }
                v.accepted.push(left.remove(i));
                notify(ScanEvent::Accepted {
                    version,
                    suite: hello.suite,
                });
            }
            Err(why) => {
                v.complete = refused(dialer, known, &why).await;
                break;
            }
        }
    }
    notify(ScanEvent::VersionDone { version });
    v
}

/// Offer the same suites backwards and see whether the answer changes
async fn probe_order(dialer: &Dialer, all: &[Version]) -> Option<bool> {
    let v = all.iter().find(|v| v.accepted.len() > 1)?;
    let backwards: Vec<u16> = v.accepted.iter().rev().copied().collect();
    let hello = dialer
        .ask(&Offer {
            version: v.version,
            suites: &backwards,
            groups: &usual_groups(),
            sni: dialer.sni(),
            key_share: true,
        })
        .await
        .ok()?;
    Some(hello.suite == v.accepted[0])
}

/// Accepted groups, and whether every question was answered
async fn probe_groups(
    dialer: &Dialer,
    all: &[Version],
    known: Known,
    notify: Notify<'_>,
) -> (Vec<KeyGroup>, bool) {
    let mut complete = true;
    let found = |id: u16| {
        let group = KeyGroup {
            id,
            name: suites::group_name(id),
            post_quantum: GROUPS.iter().any(|g| g.0 == id && g.2),
        };
        notify(ScanEvent::Group(group.clone()));
        group
    };
    let mut groups = Vec::new();
    if !all[0].accepted.is_empty() {
        // With no key share, a TLS 1.3 server must reply naming the group it
        // wants, or refuse if it does not know the only one on offer.
        let mut tasks = tokio::task::JoinSet::new();
        for (id, _, _) in GROUPS {
            let (dialer, suites) = (dialer.clone(), all[0].accepted.clone());
            tasks.spawn(async move {
                let hello = dialer
                    .ask(&Offer {
                        version: TlsProtocol::Tls13,
                        suites: &suites,
                        groups: &[*id],
                        sni: dialer.sni(),
                        key_share: false,
                    })
                    .await;
                match hello {
                    Ok(h) => Ok((h.group == Some(*id)).then_some(*id)),
                    Err(why) if refused(&dialer, known, &why).await => Ok(None),
                    Err(_) => Err(()),
                }
            });
        }
        while let Some(r) = tasks.join_next().await {
            match r {
                Ok(Ok(Some(id))) => groups.push(found(id)),
                Ok(Ok(None)) => {}
                _ => complete = false,
            }
        }
    } else if let Some((version, ecdhe)) = suites_using(all, "ECDHE") {
        let mut left = usual_groups();
        while !left.is_empty() {
            let flight = dialer
                .ask_flight(&Offer {
                    version,
                    suites: &ecdhe,
                    groups: &left,
                    sni: dialer.sni(),
                    key_share: false,
                })
                .await;
            let curve = match flight {
                Ok(f) => f.curve,
                Err(why) => {
                    complete = refused(dialer, known, &why).await;
                    break;
                }
            };
            let Some(curve) = curve else { break };
            let Some(i) = left.iter().position(|g| *g == curve) else {
                break;
            };
            groups.push(found(left.remove(i)));
        }
    }
    groups.sort_by_key(|g| GROUPS.iter().position(|x| x.0 == g.id));
    (groups, complete)
}

/// Size of the server's own prime. An error means the question went unanswered.
async fn probe_dh(dialer: &Dialer, all: &[Version], known: Known) -> Result<Option<u32>, ()> {
    let Some((version, dhe)) = suites_using(all, "DHE") else {
        return Ok(None);
    };
    // No groups offered, so the server falls back to its own prime.
    let flight = dialer
        .ask_flight(&Offer {
            version,
            suites: &dhe,
            groups: &[],
            sni: dialer.sni(),
            key_share: false,
        })
        .await;
    match flight {
        Ok(f) => Ok(f.dh_bits),
        Err(why) if refused(dialer, known, &why).await => Ok(None),
        Err(_) => Err(()),
    }
}

/// The newest version before TLS 1.3 that accepts suites with one key exchange
fn suites_using(all: &[Version], key_exchange: &str) -> Option<(TlsProtocol, Vec<u16>)> {
    all[1..].iter().find_map(|v| {
        let ids: Vec<u16> = v
            .accepted
            .iter()
            .copied()
            .filter(|id| suites::describe(*id).key_exchange == key_exchange)
            .collect();
        (!ids.is_empty()).then_some((v.version, ids))
    })
}
