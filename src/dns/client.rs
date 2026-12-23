//! Send one DNS question to one server and read the whole answer

use hickory_resolver::proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The name does not exist
    NoSuchName,
    /// The server answered with an error
    Server(String),
    TimedOut,
    Network(String),
    BadName,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::NoSuchName => f.write_str("the name does not exist"),
            Failure::Server(code) => write!(f, "the server answered {code}"),
            Failure::TimedOut => f.write_str("no answer in time"),
            Failure::Network(e) => f.write_str(e),
            Failure::BadName => f.write_str("not a valid name"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Reply {
    pub message: Message,
    pub elapsed: Duration,
}

impl Reply {
    pub fn authoritative(&self) -> bool {
        self.message.metadata.authoritative
    }
    /// The resolver checked the DNSSEC signatures and they were good
    pub fn validated(&self) -> bool {
        self.message.metadata.authentic_data
    }
    /// Values of one type in the answer, with their time to live
    pub fn records(&self, kind: RecordType) -> Vec<(u32, &RData)> {
        self.message
            .answers
            .iter()
            .filter(|r| r.record_type() == kind)
            .map(|r| (r.ttl, &r.data))
            .collect()
    }
    pub fn addresses(&self) -> Vec<IpAddr> {
        self.message
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::A(a) => Some(IpAddr::V4(a.0)),
                RData::AAAA(a) => Some(IpAddr::V6(a.0)),
                _ => None,
            })
            .collect()
    }
}

/// Asks a list of servers in turn until one replies
#[derive(Debug, Clone)]
pub struct Client {
    pub servers: Vec<SocketAddr>,
    pub timeout: Duration,
    /// Ask the server to look elsewhere if it does not know
    pub recurse: bool,
    /// Ask for the answer even when DNSSEC checks fail
    pub ignore_dnssec: bool,
}

impl Client {
    pub fn new(servers: &[IpAddr], timeout: Duration) -> Self {
        Self {
            servers: servers.iter().map(|ip| SocketAddr::new(*ip, 53)).collect(),
            timeout,
            recurse: true,
            ignore_dnssec: false,
        }
    }

    /// Servers this computer is set up to use, then well-known public ones
    pub fn system(timeout: Duration) -> Self {
        let mut servers = system_servers();
        servers.extend([IpAddr::from([1, 1, 1, 1]), IpAddr::from([8, 8, 8, 8])]);
        Self::new(&servers, timeout)
    }

    pub async fn ask(&self, name: &str, kind: RecordType) -> Result<Reply, Failure> {
        let mut last = Failure::Network("no DNS server is configured".into());
        for server in &self.servers {
            match self.ask_one(*server, name, kind).await {
                // These answers are final. Anything else might be that server's fault.
                Err(e @ (Failure::NoSuchName | Failure::BadName)) => return Err(e),
                Err(e) => last = e,
                ok => return ok,
            }
        }
        Err(last)
    }

    async fn ask_one(
        &self,
        server: SocketAddr,
        name: &str,
        kind: RecordType,
    ) -> Result<Reply, Failure> {
        let mut fqdn = Name::from_utf8(name).map_err(|_| Failure::BadName)?;
        fqdn.set_fqdn(true);
        let mut m = Message::new(rand::random(), MessageType::Query, OpCode::Query);
        m.metadata.recursion_desired = self.recurse;
        m.metadata.authentic_data = true;
        m.metadata.checking_disabled = self.ignore_dnssec;
        m.add_query(Query::query(fqdn, kind));
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        m.edns = Some(edns);
        let bytes = m.to_vec().map_err(|_| Failure::BadName)?;

        let started = Instant::now();
        let mut result = Err(Failure::TimedOut);
        // UDP packets get lost and busy servers fail now and then, so ask twice
        // before believing either.
        for turn in 0..2 {
            if turn > 0 && result.is_ok() {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            let attempt = tokio::time::timeout(self.timeout, udp(server, &bytes, m.metadata.id));
            result = attempt.await.unwrap_or(Err(Failure::TimedOut));
            if result.as_ref().is_ok_and(|r| r.metadata.truncation) {
                let attempt = tokio::time::timeout(self.timeout, tcp(server, &bytes));
                result = attempt.await.unwrap_or(Err(Failure::TimedOut));
            }
            let again = match &result {
                Ok(m) => m.metadata.response_code == ResponseCode::ServFail,
                Err(e) => *e == Failure::TimedOut,
            };
            if !again {
                break;
            }
        }
        let message = result?;
        match message.metadata.response_code {
            ResponseCode::NoError => Ok(Reply {
                message,
                elapsed: started.elapsed(),
            }),
            ResponseCode::NXDomain => Err(Failure::NoSuchName),
            code => Err(Failure::Server(match code {
                ResponseCode::ServFail => "SERVFAIL".to_string(),
                ResponseCode::Refused => "REFUSED".to_string(),
                c => c.to_string(),
            })),
        }
    }
}

fn network(e: std::io::Error) -> Failure {
    Failure::Network(crate::tls::handshake::plain_io_error(&e))
}

async fn udp(server: SocketAddr, query: &[u8], id: u16) -> Result<Message, Failure> {
    let local: SocketAddr = if server.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let socket = UdpSocket::bind(local).await.map_err(network)?;
    // A connected socket only accepts packets from the server that was asked.
    socket.connect(server).await.map_err(network)?;
    socket.send(query).await.map_err(network)?;
    let mut buf = [0u8; 4096];
    loop {
        let n = socket.recv(&mut buf).await.map_err(network)?;
        if let Ok(m) = Message::from_vec(&buf[..n])
            && m.metadata.id == id
        {
            return Ok(m);
        }
    }
}

async fn tcp(server: SocketAddr, query: &[u8]) -> Result<Message, Failure> {
    let mut s = TcpStream::connect(server).await.map_err(network)?;
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend(query);
    s.write_all(&framed).await.map_err(network)?;
    let n = s.read_u16().await.map_err(network)?;
    let mut buf = vec![0; n as usize];
    s.read_exact(&mut buf).await.map_err(network)?;
    Message::from_vec(&buf).map_err(|_| Failure::Network("unreadable answer".into()))
}

/// The DNS servers this computer is configured to use
pub fn system_servers() -> Vec<IpAddr> {
    let mut found: Vec<IpAddr> = Vec::new();
    if let Ok((config, _)) = hickory_resolver::system_conf::read_system_conf() {
        for s in config.name_servers() {
            if !found.contains(&s.ip) {
                found.push(s.ip);
            }
        }
    }
    found
}
