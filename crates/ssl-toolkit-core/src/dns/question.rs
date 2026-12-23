//! Reads a DNS question as a person types it

use super::record_type;
use super::report::USUAL;
use crate::runner::Target;
use hickory_resolver::proto::rr::RecordType;
use std::net::IpAddr;

/// A question typed the way `dig` takes it, in any order
#[derive(Debug, PartialEq)]
pub struct Question {
    pub name: String,
    pub kinds: Vec<RecordType>,
    /// The DNS server to ask, instead of the computer's own
    pub server: Option<IpAddr>,
}

pub fn read(text: &str) -> Result<Question, String> {
    let (mut name, mut kinds, mut server) = (None, Vec::new(), None);
    for word in text.split([' ', ',']).filter(|w| !w.is_empty()) {
        if let Some(ip) = word.strip_prefix('@') {
            server = Some(
                ip.parse()
                    .map_err(|_| format!("\"{ip}\" is not the IP address of a DNS server"))?,
            );
        } else if let (false, Ok(kind)) = (word.contains('.'), record_type(word)) {
            kinds.push(kind);
        } else if name.is_none() {
            let url = word
                .contains("://")
                .then(|| Target::parse(word))
                .transpose()?;
            name = Some(url.map_or(word.to_string(), |t| t.host));
        } else {
            return Err(format!("\"{word}\" is not a record type"));
        }
    }
    let name = name.ok_or("Type a name or an IP address")?;
    if kinds.is_empty() {
        kinds = USUAL.iter().filter_map(|k| record_type(k).ok()).collect();
    }
    Ok(Question {
        name,
        kinds,
        server,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn questions_read_like_dig() {
        let q = read("mx example.com @9.9.9.9 txt").unwrap();
        assert_eq!(q.name, "example.com");
        assert_eq!(q.kinds, [RecordType::MX, RecordType::TXT]);
        assert_eq!(q.server, Some("9.9.9.9".parse().unwrap()));
        assert_eq!(read("https://example.com/a").unwrap().name, "example.com");
        assert_eq!(read("example.com").unwrap().kinds.len(), USUAL.len());
        assert!(read("example.com @dns.google").is_err());
        assert!(read("").is_err());
    }
}
