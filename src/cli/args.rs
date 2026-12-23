//! CLI argument definitions using Clap derive macros

use crate::assess::fixes::Server;
use crate::cert_ops::DetectedFormat;
use crate::cert_ops::create::KeyType;
use crate::models::Grade;
use crate::tls::StartTls;
use clap::{Args, Parser, Subcommand, ValueEnum};
use hickory_resolver::proto::rr::RecordType;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

/// Check, watch and fix TLS from your terminal
///
/// Run it with no arguments for the full-screen interface. Give it a host to
/// check one server, or use a command below.
#[derive(Parser, Debug)]
#[command(name = "ssl-toolkit", author = "Russ McKendrick", version)]
#[command(after_help = "Exit codes: 0 no problems, 1 warnings, 2 failures.")]
pub struct Cli {
    /// Domain name to check (e.g., example.com)
    ///
    /// Accepts a name, a name and port, or a whole URL.
    #[arg(short, long)]
    pub domain: Option<String>,

    /// Override IP address (bypass DNS resolution)
    ///
    /// Use this to test a specific server IP directly, useful for
    /// testing servers behind load balancers or CDNs.
    #[arg(short, long)]
    pub ip: Option<IpAddr>,

    /// Port to connect to [default: 443]
    #[arg(short, long)]
    pub port: Option<u16>,

    /// Minimal output - just the grade
    #[arg(short, long)]
    pub quiet: bool,

    #[command(flatten)]
    pub common: Common,

    #[command(subcommand)]
    pub command: Option<SubCommand>,
}

/// Options that work with every command
#[derive(Args, Debug, Clone, Default)]
pub struct Common {
    /// Output results as JSON (implies non-interactive)
    #[arg(long, global = true)]
    pub json: bool,

    /// Print results instead of opening the full-screen interface
    #[arg(long, global = true)]
    pub non_interactive: bool,

    /// Save the results. The extension picks the format: .html, .md, .json,
    /// .ics (renewal reminders) or .pem (certificate chain)
    #[arg(short, long, global = true, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Replace files that already exist
    #[arg(long, global = true)]
    pub force: bool,

    /// Verbose output (show detailed check information)
    #[arg(short, long, global = true)]
    pub verbose: bool,

    /// Skip WHOIS lookup
    #[arg(long, global = true)]
    pub skip_whois: bool,

    /// Connection timeout in seconds [default: 10]
    #[arg(long, global = true, value_parser = clap::value_parser!(u64).range(1..=300))]
    pub timeout: Option<u64>,

    /// Custom configuration file path
    #[arg(long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Also trust the CA certificates in this file
    #[arg(long, global = true, value_name = "FILE")]
    pub ca_file: Option<PathBuf>,

    /// Protocol to switch to TLS from. Worked out from the port if left out
    #[arg(long, global = true, value_name = "PROTOCOL")]
    pub starttls: Option<StartTls>,

    /// Do not add the result to the history
    #[arg(long, global = true)]
    pub no_history: bool,

    /// Exit with 2 if the grade is lower than this, and ignore warnings
    #[arg(long, global = true, value_name = "GRADE", value_parser = grade)]
    pub fail_under: Option<Grade>,

    /// Exit with 2 if a certificate expires within this time, such as 14d, and
    /// ignore warnings
    #[arg(long, global = true, value_name = "TIME", value_parser = days)]
    pub expires_within: Option<i64>,
}

fn grade(text: &str) -> Result<Grade, String> {
    Grade::parse(text).ok_or_else(|| "use a grade from A+ to F".into())
}

/// Days, from "14", "14d" or "2w"
fn days(text: &str) -> Result<i64, String> {
    let text = text.trim().to_lowercase();
    let (number, unit) = match text.strip_suffix('w') {
        Some(n) => (n, 7),
        None => (text.strip_suffix('d').unwrap_or(&text), 1),
    };
    match number.parse::<u32>() {
        Ok(n) if n <= 36_500 => Ok(i64::from(n) * unit),
        _ => Err("use a number of days or weeks, such as 14d or 2w".into()),
    }
}

/// Subcommands for ssl-toolkit
#[derive(Subcommand, Debug)]
pub enum SubCommand {
    /// Check several servers at once
    Scan(ScanArgs),
    /// Troubleshoot DNS: records, resolvers, name servers and reverse lookups
    Dns(DnsArgs),
    /// Compare two servers side by side
    Compare { left: String, right: String },
    /// Show server settings that fix what a check finds
    Fix {
        host: String,
        /// Server software to write settings for
        #[arg(long, default_value = "nginx")]
        server: Server,
    },
    /// Keep a list of servers and check them together
    Watch {
        #[command(subcommand)]
        action: WatchAction,
    },
    /// Show past results
    History {
        /// Only this server
        host: Option<String>,
        /// Delete the results instead of showing them
        #[arg(long)]
        clear: bool,
    },
    /// Certificate files: inspect, verify, convert and create
    Cert {
        #[command(subcommand)]
        action: CertAction,
    },
}

#[derive(Args, Debug)]
pub struct ScanArgs {
    /// Servers to check
    #[arg(required_unless_present = "file")]
    pub hosts: Vec<String>,
    /// Read more servers from a file, one on each line. Use - for standard input
    #[arg(short, long)]
    pub file: Option<PathBuf>,
    /// How many to check at the same time
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..=32))]
    pub parallel: u8,
}

#[derive(Args, Debug)]
pub struct DnsArgs {
    /// Name or IP address to look up
    pub name: String,
    /// Record types, such as A,MX,TXT
    #[arg(short = 't', long = "type", value_delimiter = ',', value_parser = record_type)]
    pub kinds: Vec<RecordType>,
    /// Ask this DNS server for the records
    #[arg(short, long)]
    pub server: Option<IpAddr>,
}

pub fn record_type(text: &str) -> Result<RecordType, String> {
    RecordType::from_str(&text.trim().to_uppercase())
        .map_err(|_| format!("\"{text}\" is not a DNS record type"))
}

#[derive(Subcommand, Debug)]
pub enum WatchAction {
    /// Add servers to the list
    Add {
        #[arg(required = true)]
        hosts: Vec<String>,
    },
    /// Take servers off the list
    Remove {
        #[arg(required = true)]
        hosts: Vec<String>,
    },
    /// Show the list with the last results
    List,
    /// Check every server on the list
    Check {
        /// How many to check at the same time
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..=32))]
        parallel: u8,
    },
}

/// Actions for the cert subcommand
#[derive(Subcommand, Debug)]
pub enum CertAction {
    /// Inspect certificate file(s) and display details
    Info(CertInfoArgs),

    /// Verify certificate/key pairs or certificate chains
    Verify(CertVerifyArgs),

    /// Convert certificates between PEM, DER, and PKCS#12 formats
    Convert(CertConvertArgs),

    /// Make a private key with a signing request or self-signed certificate
    Create(CertCreateArgs),
}

/// Arguments for `cert info`
#[derive(Args, Debug)]
pub struct CertInfoArgs {
    /// Certificate file(s) to inspect (PEM, DER, or PKCS#12)
    #[arg(required = true)]
    pub files: Vec<PathBuf>,

    /// PKCS#12 password (if inspecting a .p12/.pfx file)
    #[arg(long)]
    pub password: Option<String>,
}

/// Arguments for `cert verify`
#[derive(Args, Debug)]
pub struct CertVerifyArgs {
    /// Certificate file to verify
    #[arg(long, requires = "key")]
    pub cert: Option<PathBuf>,

    /// Private key file (for key-pair matching)
    #[arg(long, requires = "cert")]
    pub key: Option<PathBuf>,

    /// Certificate chain file (for chain validation)
    #[arg(long, required_unless_present = "cert")]
    pub chain: Option<PathBuf>,

    /// Expected hostname (for chain hostname validation)
    #[arg(long, requires = "chain")]
    pub hostname: Option<String>,
}

/// Arguments for `cert convert`
#[derive(Args, Debug)]
pub struct CertConvertArgs {
    /// Input file to convert
    #[arg(required_unless_present = "cert")]
    pub input: Option<PathBuf>,

    /// Target format
    #[arg(long, value_name = "FORMAT")]
    pub to: CertFormat,

    /// Certificate file (for PEM → PKCS#12 conversion)
    #[arg(long, conflicts_with = "input")]
    pub cert: Option<PathBuf>,

    /// Private key file (for PEM → PKCS#12 conversion)
    #[arg(long)]
    pub key: Option<PathBuf>,

    /// PKCS#12 password
    #[arg(long)]
    pub password: Option<String>,
}

/// Arguments for `cert create`
#[derive(Args, Debug)]
pub struct CertCreateArgs {
    /// Host names and IP addresses to cover
    #[arg(required = true)]
    pub names: Vec<String>,

    /// Make a certificate that signs itself, instead of a request for a CA
    #[arg(long)]
    pub self_signed: bool,

    #[arg(long, default_value = "p256")]
    pub key_type: KeyType,

    /// Days a self-signed certificate lasts
    #[arg(long, default_value_t = 90, value_parser = clap::value_parser!(u32).range(1..=36500))]
    pub days: u32,

    /// Organisation name to include
    #[arg(long)]
    pub org: Option<String>,
}

/// Supported certificate formats
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CertFormat {
    /// PEM format (Base64 encoded with headers)
    Pem,
    /// DER format (binary ASN.1)
    Der,
    /// PKCS#12 format (bundled cert + key)
    #[value(alias = "pfx")]
    P12,
}

impl From<CertFormat> for DetectedFormat {
    fn from(f: CertFormat) -> Self {
        match f {
            CertFormat::Pem => DetectedFormat::Pem,
            CertFormat::Der => DetectedFormat::Der,
            CertFormat::P12 => DetectedFormat::Pkcs12,
        }
    }
}

impl Cli {
    /// Whether to open the full-screen interface
    pub fn is_interactive(&self) -> bool {
        use std::io::IsTerminal;
        let c = &self.common;
        !(c.json
            || self.quiet
            || c.non_interactive
            || c.verbose
            || c.output.is_some()
            || c.fail_under.is_some()
            || c.expires_within.is_some())
            && std::io::stdout().is_terminal()
            && std::io::stdin().is_terminal()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn options_work_on_either_side_of_a_command() {
        for args in [
            ["ssl-toolkit", "--json", "cert", "info", "a.pem"],
            ["ssl-toolkit", "cert", "info", "a.pem", "--json"],
        ] {
            assert!(Cli::parse_from(args).common.json);
        }
    }

    #[test]
    fn times_and_grades() {
        assert_eq!(days("14d"), Ok(14));
        assert_eq!(days("2w"), Ok(14));
        assert!(days("soon").is_err());
        assert_eq!(grade("b+"), Ok(Grade::BPlus));
        assert!(grade("E").is_err());
    }

    #[test]
    fn machine_output_is_never_interactive() {
        for flag in ["--json", "--quiet", "--non-interactive", "--output=a.html"] {
            assert!(!Cli::parse_from(["ssl-toolkit", "-d", "a.example", flag]).is_interactive());
        }
    }
}
