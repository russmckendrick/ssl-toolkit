//! The TLS engine
//!
//! [`handshake`] makes one real connection with rustls to read the
//! certificate chain. [`scan`] then works out everything else the server
//! accepts by sending hand-built ClientHello messages from [`wire`], which
//! reaches versions and suites no maintained TLS library will still offer.

pub mod handshake;
pub mod scan;
pub mod starttls;
pub mod suites;
pub mod wire;

pub use scan::{ScanEvent, ScanOutcome};
pub use starttls::StartTls;
