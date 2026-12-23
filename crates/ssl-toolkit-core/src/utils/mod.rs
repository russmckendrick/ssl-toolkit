//! Utility modules for SSL-Toolkit
//!
//! This module contains error types, progress indicators, and other utilities.

pub mod error;
pub mod files;

pub use error::{
    CertFileError, CertificateError, ConfigError, DnsError, OcspError, ReportError, Result,
    SslError, TcpError, ToolkitError, WhoisError,
};

/// Take out control characters. Names and headers come from servers, and could
/// otherwise move the cursor or change the terminal's title.
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}
