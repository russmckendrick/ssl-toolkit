use clap::Parser;
use console::style;
use ssl_toolkit_cli::cli::args::SubCommand;
use ssl_toolkit_cli::cli::{Cli, commands};
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    // https://no-color.org: any value but an empty one turns colour off.
    if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        console::set_colors_enabled(false);
        console::set_colors_enabled_stderr(false);
    }
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    match run(&cli).await {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("{} {e:#}", style("Error:").red().bold());
            ExitCode::from(commands::FAILED)
        }
    }
}

async fn run(cli: &Cli) -> anyhow::Result<u8> {
    let c = &cli.common;
    match &cli.command {
        Some(SubCommand::Scan(a)) => commands::scan(a, c).await,
        Some(SubCommand::Dns(a)) => commands::dns(a, c).await,
        Some(SubCommand::Compare { left, right }) => commands::compare(left, right, c).await,
        Some(SubCommand::Fix { host, server }) => commands::fix(host, *server, c).await,
        Some(SubCommand::Watch { action }) => commands::watch(action, c).await,
        Some(SubCommand::History { host, clear }) => commands::history(host.as_deref(), *clear, c),
        Some(SubCommand::Cert { action }) => commands::cert(action, c),
        None if cli.is_interactive() => {
            let code = ssl_toolkit_cli::tui::run(cli).await?;
            // Lookups that are still going must not hold up the exit.
            std::process::exit(code.into());
        }
        None => commands::check(cli).await,
    }
}
