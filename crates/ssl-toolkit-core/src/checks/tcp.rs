//! TCP connectivity checker

use crate::tls::handshake::plain_io_error;
use crate::utils::TcpError;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// TCP connectivity checker
pub struct TcpChecker {
    timeout: Duration,
}

impl TcpChecker {
    /// Create a new TCP checker with the given timeout
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }

    /// Check TCP connectivity to the given IP and port
    ///
    /// Returns the connection time on success, or an error on failure
    pub async fn check(&self, ip: IpAddr, port: u16) -> Result<Duration, TcpError> {
        let start = Instant::now();
        let attempt = TcpStream::connect(SocketAddr::new(ip, port));
        match tokio::time::timeout(self.timeout, attempt).await {
            Ok(Ok(_)) => Ok(start.elapsed()),
            Ok(Err(e)) => Err(match e.kind() {
                ErrorKind::ConnectionRefused => TcpError::ConnectionRefused { ip, port },
                ErrorKind::HostUnreachable => TcpError::HostUnreachable { ip },
                ErrorKind::NetworkUnreachable => TcpError::NetworkUnreachable,
                ErrorKind::TimedOut => TcpError::Timeout { ip, port },
                _ => TcpError::ConnectionFailed {
                    ip,
                    port,
                    message: plain_io_error(&e),
                },
            }),
            Err(_) => Err(TcpError::Timeout { ip, port }),
        }
    }
}
