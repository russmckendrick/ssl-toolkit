//! Find out what is wrong with a name
//!
//! Looks up the usual records, asks several public resolvers the same
//! question, and then asks the domain's own name servers directly. Where the
//! three disagree is usually where the problem is.

use super::client::{Client, Failure};
use crate::checks::DnsChecker;
use crate::config::settings::DnsProvider;
use crate::models::{CheckStatus, DnsResult};
use hickory_resolver::proto::rr::{RData, RecordType};
use serde::Serialize;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;
use tokio::task::JoinSet;

/// Record types looked up when none are asked for
pub const USUAL: &[&str] = &[
    "A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "HTTPS",
];

#[derive(Debug, Clone, Serialize)]
pub struct Record {
    pub kind: String,
    pub ttl: u32,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Reverse {
    pub ip: IpAddr,
    pub names: Vec<String>,
    /// Whether one of those names leads back to the same address
    pub confirmed: bool,
}

/// What one of the domain's own name servers said
#[derive(Debug, Clone, Serialize)]
pub struct NameServer {
    pub name: String,
    pub ip: Option<IpAddr>,
    pub ms: Option<f64>,
    pub serial: Option<u32>,
    pub addresses: Vec<IpAddr>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub status: CheckStatus,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsReport {
    pub name: String,
    /// The zone that holds the name
    pub zone: Option<String>,
    pub records: Vec<Record>,
    pub resolvers: Vec<DnsResult>,
    pub name_servers: Vec<NameServer>,
    pub reverse: Vec<Reverse>,
    pub findings: Vec<Finding>,
}

impl DnsReport {
    pub fn status(&self) -> CheckStatus {
        let has = |s| self.findings.iter().any(|f| f.status == s);
        if has(CheckStatus::Fail) {
            CheckStatus::Fail
        } else if has(CheckStatus::Warning) {
            CheckStatus::Warning
        } else {
            CheckStatus::Pass
        }
    }
}

/// Look into one name or IP address
pub async fn troubleshoot(
    name: &str,
    kinds: &[RecordType],
    server: Option<IpAddr>,
    providers: &[DnsProvider],
    timeout: Duration,
) -> DnsReport {
    let client = match server {
        Some(ip) => Client::new(&[ip], timeout),
        None => Client::system(timeout),
    };
    let name = name.trim().trim_end_matches('.').to_lowercase();
    let mut report = DnsReport {
        name: name.clone(),
        zone: None,
        records: Vec::new(),
        resolvers: Vec::new(),
        name_servers: Vec::new(),
        reverse: Vec::new(),
        findings: Vec::new(),
    };
    if let Ok(ip) = name.parse::<IpAddr>() {
        report.reverse.push(reverse(&client, ip).await);
        report.findings = judge(&report, &[]);
        return report;
    }

    let checker = DnsChecker::new(providers.to_vec()).with_timeout(timeout);
    let ((records, failures), resolvers, (zone, name_servers)) = tokio::join!(
        records(&client, &name, kinds),
        checker.resolve_all(&name),
        name_servers(&client, &name),
    );
    report.records = records;
    report.resolvers = resolvers;
    report.zone = zone;
    report.name_servers = name_servers;

    let addresses: BTreeSet<IpAddr> = report
        .resolvers
        .iter()
        .flat_map(|r| r.addresses.iter().copied())
        .collect();
    let mut tasks = JoinSet::new();
    for ip in addresses.into_iter().take(8) {
        let client = client.clone();
        tasks.spawn(async move { reverse(&client, ip).await });
    }
    report.reverse = tasks.join_all().await;
    report.reverse.sort_by_key(|r| r.ip);
    report.findings = judge(&report, &failures);
    report
}

async fn records(client: &Client, name: &str, kinds: &[RecordType]) -> (Vec<Record>, Vec<Failure>) {
    let mut tasks = JoinSet::new();
    for (i, kind) in kinds.iter().copied().enumerate() {
        let (client, name) = (client.clone(), name.to_string());
        tasks.spawn(async move { (i, kind, client.ask(&name, kind).await) });
    }
    let mut replies = tasks.join_all().await;
    replies.sort_by_key(|r| r.0);
    let (mut found, mut failures) = (Vec::new(), Vec::new());
    for (_, kind, reply) in replies {
        match reply {
            Ok(r) => found.extend(r.records(kind).into_iter().map(|(ttl, data)| Record {
                kind: kind.to_string(),
                ttl,
                value: show(data),
            })),
            Err(e) => failures.push(e),
        }
    }
    (found, failures)
}

/// "3 of 4 name servers work"
pub fn name_server_note(r: &DnsReport) -> String {
    let good = r.name_servers.iter().filter(|n| n.error.is_none()).count();
    match r.name_servers.len() {
        0 => String::new(),
        n => format!("{good} of {n} name servers work"),
    }
}

/// A record's value as people write it, without the trailing dots
pub fn show(data: &RData) -> String {
    let plain = |n: &dyn std::fmt::Display| match n.to_string().trim_end_matches(['.', ',', ' ']) {
        // The root itself, as in the "no mail here" record "0 ."
        "" => ".".to_string(),
        name => name.to_string(),
    };
    match data {
        RData::MX(mx) => format!("{} {}", mx.preference, plain(&mx.exchange)),
        RData::TXT(txt) => txt
            .txt_data
            .iter()
            .map(|b| String::from_utf8_lossy(b))
            .collect::<String>(),
        RData::SOA(s) => format!(
            "{} {} serial {}",
            plain(&s.mname),
            plain(&s.rname),
            s.serial
        ),
        RData::CAA(c) => format!("{} \"{}\"", c.tag, String::from_utf8_lossy(&c.value)),
        other => plain(other),
    }
}

/// Find the zone a name lives in, then question each of its name servers
async fn name_servers(client: &Client, host: &str) -> (Option<String>, Vec<NameServer>) {
    let mut zone = host;
    let names = loop {
        if let Ok(reply) = client.ask(zone, RecordType::NS).await {
            let names: Vec<String> = reply
                .records(RecordType::NS)
                .iter()
                .map(|(_, d)| show(d))
                .collect();
            if !names.is_empty() {
                break names;
            }
        }
        match zone.split_once('.') {
            Some((_, parent)) if parent.contains('.') => zone = parent,
            _ => return (None, Vec::new()),
        }
    };
    let mut tasks = JoinSet::new();
    for name in names {
        let (client, zone, host) = (client.clone(), zone.to_string(), host.to_string());
        tasks.spawn(async move { question(&client, name, &zone, &host).await });
    }
    let mut servers = tasks.join_all().await;
    servers.sort_by(|a, b| a.name.cmp(&b.name));
    (Some(zone.to_string()), servers)
}

async fn question(client: &Client, name: String, zone: &str, host: &str) -> NameServer {
    let mut ns = NameServer {
        name,
        ip: None,
        ms: None,
        serial: None,
        addresses: Vec::new(),
        error: None,
    };
    ns.ip = match client.ask(&ns.name, RecordType::A).await {
        Ok(r) if !r.addresses().is_empty() => r.addresses().first().copied(),
        _ => client
            .ask(&ns.name, RecordType::AAAA)
            .await
            .ok()
            .and_then(|r| r.addresses().first().copied()),
    };
    let Some(ip) = ns.ip else {
        ns.error = Some("its own name does not resolve".into());
        return ns;
    };
    let direct = Client {
        recurse: false,
        ..Client::new(&[ip], client.timeout)
    };
    let (soa, a, aaaa) = tokio::join!(
        direct.ask(zone, RecordType::SOA),
        direct.ask(host, RecordType::A),
        direct.ask(host, RecordType::AAAA),
    );
    match soa {
        Ok(r) => {
            ns.ms = Some(r.elapsed.as_secs_f64() * 1000.0);
            ns.serial = r
                .records(RecordType::SOA)
                .iter()
                .find_map(|(_, d)| match d {
                    RData::SOA(s) => Some(s.serial),
                    _ => None,
                });
            if !r.authoritative() || ns.serial.is_none() {
                ns.error = Some(format!("does not hold the zone {zone}"));
            }
        }
        Err(e) => ns.error = Some(e.to_string()),
    }
    for reply in [a, aaaa].into_iter().flatten() {
        ns.addresses.extend(reply.addresses());
    }
    ns.addresses.sort();
    ns
}

/// The name that holds an address's reverse record
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            let mut out = String::new();
            for byte in v6.octets().iter().rev() {
                out.push_str(&format!("{:x}.{:x}.", byte & 0xF, byte >> 4));
            }
            out + "ip6.arpa"
        }
    }
}

async fn reverse(client: &Client, ip: IpAddr) -> Reverse {
    let names: Vec<String> = match client.ask(&reverse_name(ip), RecordType::PTR).await {
        Ok(r) => r
            .records(RecordType::PTR)
            .iter()
            .map(|(_, d)| show(d))
            .collect(),
        Err(_) => Vec::new(),
    };
    let kind = if ip.is_ipv4() {
        RecordType::A
    } else {
        RecordType::AAAA
    };
    let mut confirmed = false;
    for name in names.iter().take(3) {
        confirmed |= client
            .ask(name, kind)
            .await
            .is_ok_and(|r| r.addresses().contains(&ip));
    }
    Reverse {
        ip,
        names,
        confirmed,
    }
}

fn judge(r: &DnsReport, failures: &[Failure]) -> Vec<Finding> {
    use CheckStatus::*;
    let mut out = Vec::new();
    let mut add = |status, title: &str, detail: String| {
        out.push(Finding {
            status,
            title: title.into(),
            detail,
        })
    };
    if r.name.parse::<IpAddr>().is_ok() {
        match r.reverse.first() {
            Some(v) if v.names.is_empty() => add(
                Warning,
                "No reverse record",
                "Mail servers often reject mail from addresses without one.".into(),
            ),
            Some(v) if !v.confirmed => add(
                Warning,
                "The reverse name does not lead back",
                format!("{} resolves to a different address.", v.names[0]),
            ),
            _ => add(Pass, "Forward and reverse records agree", String::new()),
        }
        return out;
    }

    let of = |kind: &'static str| r.records.iter().filter(move |x| x.kind == kind);
    let resolved: Vec<&DnsResult> = r.resolvers.iter().filter(|x| x.is_success()).collect();
    let healthy: Vec<&NameServer> = r
        .name_servers
        .iter()
        .filter(|n| n.error.is_none())
        .collect();

    if failures.contains(&Failure::NoSuchName) {
        add(
            Fail,
            "The name does not exist",
            match &r.zone {
                Some(z) => format!(
                    "The zone {z} has no entry for it. Check the spelling, or add a record."
                ),
                None => {
                    "No name servers were found either, so the domain may not be registered.".into()
                }
            },
        );
        return out;
    }
    if failures
        .iter()
        .any(|f| matches!(f, Failure::Server(c) if c == "SERVFAIL"))
    {
        add(
            Fail,
            "Resolvers give up on this name",
            "SERVFAIL usually means broken DNSSEC signatures or name servers that do not answer."
                .into(),
        );
    }
    if resolved.is_empty() {
        add(
            if r.records.is_empty() { Fail } else { Warning },
            "No address",
            "The name exists but has no A or AAAA record, so nothing can connect to it.".into(),
        );
    }
    for ns in r.name_servers.iter().filter(|n| n.error.is_some()) {
        add(
            if healthy.is_empty() { Fail } else { Warning },
            &format!("{} is not working", ns.name),
            format!(
                "{}. Lookups that reach it are slow or fail.",
                capital(ns.error.as_deref().unwrap_or_default())
            ),
        );
    }
    let serials: BTreeSet<u32> = healthy.iter().filter_map(|n| n.serial).collect();
    if serials.len() > 1 {
        let list: Vec<String> = serials.iter().map(u32::to_string).collect();
        add(
            Warning,
            "Name servers hold different versions of the zone",
            format!(
                "Serials {}. A recent change may still be spreading, or a secondary has stopped updating.",
                list.join(", ")
            ),
        );
    }
    if r.name_servers.len() == 1 {
        add(
            Warning,
            "Only one name server",
            "If it goes down, so does every name in the zone.".into(),
        );
    }

    // Compare what resolvers remember with what the zone says now. A CNAME
    // leads into someone else's zone, so there is nothing to compare there.
    let truth: BTreeSet<IpAddr> = healthy
        .iter()
        .flat_map(|n| n.addresses.iter().copied())
        .collect();
    if of("CNAME").next().is_none() && !truth.is_empty() {
        let ttl = of("A").chain(of("AAAA")).map(|x| x.ttl).max().unwrap_or(0);
        for x in &resolved {
            if x.addresses.iter().all(|ip| !truth.contains(ip)) {
                add(
                    Warning,
                    &format!("{} has a different answer", x.provider),
                    format!(
                        "None of its addresses match the zone. It may be an old answer (they expire within {}), or the zone answers by location.",
                        span(ttl)
                    ),
                );
            }
        }
    }
    for x in r.resolvers.iter().filter(|x| !x.is_success()) {
        if !resolved.is_empty() {
            add(
                Warning,
                &format!("{} cannot resolve it", x.provider),
                capital(x.error.as_deref().unwrap_or("no answer")) + ".",
            );
        }
    }
    if r.zone.as_deref() == Some(&r.name) && of("CNAME").next().is_some() {
        add(
            Fail,
            "CNAME at the top of the zone",
            "It hides the zone's other records, including mail. Use A and AAAA records there."
                .into(),
        );
    }
    if out.is_empty() {
        out.push(Finding {
            status: Pass,
            title: "No problems found".into(),
            detail: "Resolvers and the domain's own name servers agree.".into(),
        });
    }
    out
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map_or(String::new(), |f| f.to_uppercase().chain(c).collect())
}

/// Seconds as people say them
pub fn span(secs: u32) -> String {
    let unit = |n: u32, name: &str| format!("{n} {name}{}", if n == 1 { "" } else { "s" });
    match secs {
        0..60 => unit(secs, "second"),
        60..7200 => unit(secs / 60, "minute"),
        7200..172_800 => unit(secs / 3600, "hour"),
        _ => unit(secs / 86400, "day"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy() -> DnsReport {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let ns = |name: &str| NameServer {
            name: name.into(),
            ip: Some(ip),
            ms: Some(5.0),
            serial: Some(7),
            addresses: vec![ip],
            error: None,
        };
        DnsReport {
            name: "www.example.com".into(),
            zone: Some("example.com".into()),
            records: vec![Record {
                kind: "A".into(),
                ttl: 300,
                value: ip.to_string(),
            }],
            resolvers: vec![DnsResult::success(
                "Google".into(),
                vec![ip],
                Duration::ZERO,
            )],
            name_servers: vec![ns("a.example"), ns("b.example")],
            reverse: vec![],
            findings: vec![],
        }
    }

    fn titles(r: &DnsReport, f: &[Failure]) -> Vec<String> {
        judge(r, f).into_iter().map(|f| f.title).collect()
    }

    #[test]
    fn healthy_name_has_no_problems() {
        assert_eq!(titles(&healthy(), &[]), ["No problems found"]);
    }

    #[test]
    fn spots_a_resolver_with_an_old_answer() {
        let mut r = healthy();
        r.resolvers[0].addresses = vec!["192.0.2.99".parse().unwrap()];
        assert_eq!(titles(&r, &[]), ["Google has a different answer"]);
        assert!(judge(&r, &[])[0].detail.contains("5 minutes"));
    }

    #[test]
    fn spots_broken_and_lagging_name_servers() {
        let mut r = healthy();
        r.name_servers[0].serial = Some(6);
        r.name_servers.push(NameServer {
            name: "c.example".into(),
            ip: None,
            ms: None,
            serial: None,
            addresses: vec![],
            error: Some("no answer in time".into()),
        });
        let t = titles(&r, &[]);
        assert!(t.contains(&"c.example is not working".to_string()));
        assert!(t.contains(&"Name servers hold different versions of the zone".to_string()));
    }

    #[test]
    fn missing_name_is_the_only_finding() {
        assert_eq!(
            titles(&healthy(), &[Failure::NoSuchName]),
            ["The name does not exist"]
        );
    }

    #[test]
    fn reverse_names() {
        assert_eq!(
            reverse_name("192.0.2.10".parse().unwrap()),
            "10.2.0.192.in-addr.arpa"
        );
        let v6 = reverse_name("2001:db8::1".parse().unwrap());
        assert!(v6.starts_with("1.0.0.0.") && v6.ends_with("8.b.d.0.1.0.0.2.ip6.arpa"));
    }
}
