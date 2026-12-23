//! ssl-toolkit as a desktop app

// No console window behind the app on Windows
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use ssl_toolkit_core::runner::Target;
use ssl_toolkit_desktop::desk::{self, Desk};
use ssl_toolkit_desktop::engine;

/// Up to 1.0.0 this name was the command's, so a script may still use it that
/// way. Saying so is better than opening a window.
fn meant_the_command(args: &[String]) -> bool {
    match args {
        [] => false,
        // Finder used to add this when it opened an app.
        [one] if one.starts_with("-psn_") => false,
        [one] => one.starts_with('-') || ["watch", "history", "help"].contains(&one.as_str()),
        _ => true,
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if meant_the_command(&args) {
        eprintln!(
            "ssl-toolkit is now the desktop app. The command is ssl-toolkit-cli, and takes the same options."
        );
        std::process::exit(2);
    }
    // A server to check at once, such as `ssl-toolkit example.com`
    let first = args.first().and_then(|text| Target::parse(text).ok());
    gpui_kit::application()
        .with_assets(ssl_toolkit_desktop::look::Pictures)
        .run(move |cx| {
            desk::init(cx);
            let engine = engine::Engine::new();
            desk::open(cx, move |window, cx| {
                let mut desk = Desk::new(engine, window, cx);
                if let Some(target) = first {
                    desk.check(target, window, cx);
                }
                desk
            });
            cx.activate(true);
        });
}

#[cfg(test)]
mod tests {
    use super::meant_the_command;

    #[test]
    fn old_uses_of_the_name_are_told_the_new_one() {
        let meant = |text: &str| {
            let args: Vec<String> = text.split_whitespace().map(Into::into).collect();
            meant_the_command(&args)
        };
        for old in [
            "-d example.com",
            "--json",
            "dns example.com",
            "history",
            "--version",
        ] {
            assert!(meant(old), "{old}");
        }
        for new in [
            "",
            "example.com",
            "https://example.com:8443/",
            "-psn_0_12345",
        ] {
            assert!(!meant(new), "{new}");
        }
    }
}
