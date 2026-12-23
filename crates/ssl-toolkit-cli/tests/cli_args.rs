use clap::Parser;
use ssl_toolkit_cli::cli::Cli;

fn parse(args: &str) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(args.split_whitespace())
}

#[test]
fn results_are_printed_when_asked_for() {
    for flag in ["--json", "--quiet", "--non-interactive", "-o report.html"] {
        let cli = parse(&format!("ssl-toolkit-cli -d example.com {flag}")).unwrap();
        assert!(!cli.is_interactive(), "{flag}");
    }
}

#[test]
fn flags_from_the_first_version_still_work() {
    let all = "ssl-toolkit-cli -d https://Example.COM/ -i 192.0.2.1 -p 8443 --json -q \
               --non-interactive -o r.html -v --skip-whois --timeout 5 --config c.toml";
    let cli = parse(all).unwrap();
    assert_eq!(cli.domain.as_deref(), Some("https://Example.COM/"));
    assert_eq!((cli.port, cli.common.timeout), (Some(8443), Some(5)));
    for command in [
        "cert info a.pem b.pem --json",
        "cert verify --cert c.pem --key k.pem",
        "cert verify --chain chain.pem --hostname example.com",
        "cert convert c.pem --to der -o c.der",
        "cert convert --to p12 --cert c.pem --key k.pem",
        "cert convert b.p12 --to pem --password pass",
    ] {
        assert!(
            parse(&format!("ssl-toolkit-cli {command}")).is_ok(),
            "{command}"
        );
    }
}

#[test]
fn mistakes_are_caught_before_anything_runs() {
    for bad in [
        "dns example.com -t NOPE",
        "scan a.example --fail-under Z",
        "cert convert x --to zip",
    ] {
        assert!(parse(&format!("ssl-toolkit-cli {bad}")).is_err(), "{bad}");
    }
}
