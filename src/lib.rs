//! Check, watch and fix TLS from your terminal
//!
//! [`tls`] and [`dns`] talk to servers, [`checks`] and [`cert_ops`] interpret
//! what comes back, and [`assess`] turns it into a grade.

pub mod assess;
pub mod brand;
pub mod cert_ops;
pub mod checks;
pub mod cli;
pub mod config;
pub mod dns;
pub mod export;
pub mod models;
pub mod runner;
pub mod sections;
pub mod store;
pub mod tls;
pub mod tui;
pub mod utils;
