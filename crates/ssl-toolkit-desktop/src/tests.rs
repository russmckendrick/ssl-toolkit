//! Presses what a person would press, in a window that is never shown, and
//! reads the result

use crate::desk::{self, Desk, SMALLEST, Screen};
use crate::engine::{self, Engine};
use crate::files::{Form, Slot};
use crate::report::Tab;
use crate::update::{Phase, Updates};
use gpui_kit::component::{Theme, ThemeMode};
use gpui_kit::prelude::*;
use gpui_kit::test::{TestAppContextExt, TestEventExt, TestQueryExt, TestWindowExt};
use gpui_kit::*;
use ssl_toolkit_core::assess::Issue;
use ssl_toolkit_core::config::Settings;
use ssl_toolkit_core::config::settings::Appearance;
use ssl_toolkit_core::models::{CheckStatus, Grade};
use ssl_toolkit_core::runner::{Scan, Target};
use ssl_toolkit_core::samples;
use ssl_toolkit_core::store::Store;
use ssl_toolkit_core::update::{Install, Release, UPGRADE};
use std::path::{Path, PathBuf};
// `gpui_kit::*` has a `test` of its own, which would call itself.
use std::prelude::v1::test;
use std::time::Duration;
use tempfile::TempDir;

struct Bench {
    window: AnyWindowHandle,
    desk: Entity<Desk>,
    home: TempDir,
}

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../ssl-toolkit-cli/tests/fixtures"
);

async fn bench(area: Size<Pixels>, cx: &mut TestAppContext) -> Bench {
    // The network work has threads of its own, which this has to wait for.
    cx.executor().allow_parking();
    let home = tempfile::tempdir().unwrap();
    let store = Store::at(home.path().to_path_buf());
    let task = cx.update(|cx| {
        desk::init(cx);
        cx.set_reduce_motion(true);
        let bounds = Bounds::new(point(px(0.), px(0.)), area);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            ..Default::default()
        };
        gpui_kit::open_window(options, cx, move |window, cx| {
            cx.new(|cx| {
                let (mut options, _) = engine::options();
                options.whois = false;
                options.timeout = Duration::from_secs(2);
                Desk::with(Engine::new(), options, store, window, cx)
            })
        })
    });
    let (window, desk) = task.await.unwrap();
    Bench { window, desk, home }
}

fn sample(host: &str) -> Scan {
    let mut scan = samples::sample();
    scan.target = Target::parse(host).unwrap();
    // The sample has nothing wrong with its settings.
    let facts = samples::dated();
    scan.assessment = Some(ssl_toolkit_core::assess::assess(&facts));
    scan.facts = Some(facts);
    scan
}

/// A server that only speaks TLS 1.3 and has nothing left to fix
fn settled(host: &str) -> Scan {
    let mut scan = sample(host);
    let mut facts = samples::perfect();
    facts.versions.truncate(1);
    facts.suites.truncate(1);
    scan.assessment = Some(ssl_toolkit_core::assess::assess(&facts));
    scan.facts = Some(facts);
    scan
}

impl Bench {
    fn act<R>(
        &self,
        cx: &mut TestAppContext,
        f: impl FnOnce(&mut Desk, &mut Window, &mut Context<Desk>) -> R,
    ) -> R {
        let desk = self.desk.clone();
        cx.update_window(self.window, |_, window, cx| {
            let out = desk.update(cx, |desk, cx| f(desk, window, cx));
            window.render_frame(cx);
            out
        })
        .unwrap()
    }

    fn read<R>(&self, cx: &mut TestAppContext, f: impl FnOnce(&Desk) -> R) -> R {
        self.act(cx, |desk, _, _| f(desk))
    }

    /// Press whatever has this name
    fn click(&self, cx: &mut TestAppContext, label: &str) {
        cx.update_window(self.window, |_, window, cx| {
            window.render_frame(cx);
            let at = window.find_by_label(label).bounds().center();
            window.pointer_down(at, MouseButton::Left, cx);
            window.pointer_up(at, MouseButton::Left, cx);
            window.render_frame(cx);
        })
        .unwrap();
    }

    fn input(&self, cx: &mut TestAppContext, text: &str) {
        cx.update_window(self.window, |_, window, cx| window.input(text, cx))
            .unwrap();
    }

    fn press(&self, cx: &mut TestAppContext, key: &str) {
        cx.update_window(self.window, |_, window, cx| window.press(key, cx))
            .unwrap();
    }

    fn labels(&self, cx: &mut TestAppContext) -> Vec<String> {
        cx.update_window(self.window, |_, window, cx| {
            window.render_frame(cx);
            let all = window.elements();
            all.iter()
                .filter_map(|e| e.label().map(String::from))
                .collect()
        })
        .unwrap()
    }

    /// Wait for the desk, giving threads outside the test's clock real time
    async fn until(&self, cx: &mut TestAppContext, ready: impl Fn(&Desk) -> bool) {
        for _ in 0..1500 {
            cx.run_until_parked();
            if self.read(cx, &ready) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
            cx.executor().advance_clock(Duration::from_millis(10));
        }
        panic!("nothing happened for 15 seconds");
    }

    fn show_sample(&self, cx: &mut TestAppContext, host: &str) {
        self.act(cx, |desk, window, cx| {
            desk.screen = Screen::Live;
            desk.finish(sample(host), window, cx);
        });
    }

    fn write(&self, cx: &mut TestAppContext, slot: Slot, text: &str) {
        let text = text.to_string();
        self.act(cx, |desk, window, cx| {
            let input = desk.files.input(slot).clone();
            input.update(cx, |i, cx| i.set_value(text, window, cx));
        });
    }
}

#[gpui_kit::test]
async fn every_screen_draws_at_every_size(cx: &mut TestAppContext) {
    let b = bench(SMALLEST, cx).await;
    for host in [
        "a.example",
        "a-very-long-name-indeed.with-parts.example.co.uk:8443",
    ] {
        b.show_sample(cx, host);
        let target = Target::parse(host).unwrap();
        b.act(cx, |desk, _, _| desk.store.watch(&target).unwrap());
    }
    b.act(cx, |desk, window, cx| {
        let chain = Path::new(FIXTURES).join("chain.pem");
        desk.inspect(&chain, window, cx);
    });
    b.until(cx, |d| d.files.result.is_some()).await;
    let sizes = [
        SMALLEST,
        size(px(1360.), px(860.)),
        size(px(2200.), px(1300.)),
    ];
    for area in sizes {
        cx.simulate_window_resize(b.window, area);
        for mode in [ThemeMode::Light, ThemeMode::Dark] {
            cx.update(|cx| Theme::change(mode, None, cx));
            let look = |cx: &mut TestAppContext, what: &str| {
                let outside = cx
                    .update_window(b.window, |_, window, cx| {
                        window.render_frame(cx);
                        let edge = window.viewport_size().width + px(1.);
                        let all = window.elements();
                        all.iter()
                            .filter(|e| e.bounds().right() > edge || e.bounds().left() < px(-1.))
                            .map(|e| format!("{:?}", e.label()))
                            .collect::<Vec<_>>()
                    })
                    .unwrap();
                assert!(outside.is_empty(), "{what} at {area:?}: {outside:?}");
            };
            for screen in [
                Screen::Watch,
                Screen::Dns,
                Screen::Files,
                Screen::History,
                Screen::Settings,
            ] {
                b.act(cx, |desk, _, cx| desk.show(screen, cx));
                look(cx, &format!("{screen:?}"));
            }
            for (install, phase) in [
                (Install::Homebrew, Phase::Available(Release::sample())),
                (Install::Installer, Phase::Available(Release::sample())),
                (
                    Install::Direct("a.app".into()),
                    Phase::Downloading(Release::sample(), 9),
                ),
                (
                    Install::Direct("a.app".into()),
                    Phase::Failed(Some(Release::sample()), "a rather long reason ".repeat(6)),
                ),
            ] {
                b.act(cx, |desk, _, cx| {
                    desk.updates = Updates { install, phase };
                    desk.show(Screen::Settings, cx);
                });
                look(cx, "an update");
            }
            for tab in Tab::ALL {
                b.act(cx, |desk, _, cx| {
                    desk.show(Screen::Start, cx);
                    desk.tab(tab, cx);
                });
                look(cx, tab.label());
            }
            // Nothing left to fix, with a past, then with TLS 1.2 tried
            let was = b.act(cx, |desk, window, cx| {
                let was = desk.report.take();
                for (score, problem) in [(68, Issue::OldVersions), (90, Issue::WeakSuites)] {
                    let mut s = samples::snapshot("a.example", score);
                    s.problems = vec![problem, Issue::NoForwardSecrecy];
                    desk.store.record(&s).unwrap();
                }
                desk.screen = Screen::Live;
                desk.finish(settled("a.example"), window, cx);
                was
            });
            look(cx, "settled");
            b.click(cx, "Allow TLS 1.2");
            look(cx, "settled, with TLS 1.2");
            b.act(cx, |desk, _, _| {
                desk.store.forget(Some("a.example")).unwrap();
                desk.report = was;
                desk.screen = Screen::Start;
            });
            look(cx, "start");
            b.act(cx, |desk, _, _| desk.by_ip = true);
            look(cx, "start, with an address");
            b.act(cx, |desk, _, _| desk.screen = Screen::Report);
            look(cx, "report, with an address");
            for form in Form::ALL {
                b.act(cx, |desk, _, cx| {
                    desk.files.form = form;
                    desk.show(Screen::Files, cx);
                });
                look(cx, form.label());
            }
        }
    }
}

#[gpui_kit::test]
async fn trying_fixes_changes_the_grade_and_the_settings(cx: &mut TestAppContext) {
    let b = bench(size(px(1360.), px(860.)), cx).await;
    b.show_sample(cx, "a.example");
    let before = b.read(cx, |d| d.report.as_ref().unwrap().after().unwrap().grade);
    assert_ne!(before, Grade::APlus);
    assert!(b.read(cx, |d| d.report.as_ref().unwrap().config().is_empty()));

    b.click(cx, "Turn off TLS 1.0 and TLS 1.1");
    let config = b.read(cx, |d| d.report.as_ref().unwrap().config().join("\n"));
    assert!(config.contains("ssl_protocols"), "{config}");

    b.click(cx, "Try them all");
    let after = b.read(cx, |d| d.report.as_ref().unwrap().after().unwrap().grade);
    assert_eq!(after, Grade::APlus);
    b.click(cx, "Caddy");
    b.click(cx, "Copy the settings");
    let copied = cx.read_from_clipboard().and_then(|c| c.text()).unwrap();
    assert!(copied.ends_with('\n') && !copied.contains("ssl_protocols"));

    b.click(cx, "Undo all");
    let last = b.read(cx, |d| d.report.as_ref().unwrap().after().unwrap().grade);
    assert_eq!(last, before);
}

#[gpui_kit::test]
async fn typing_checks_a_server_and_failure_says_why(cx: &mut TestAppContext) {
    let b = bench(size(px(1360.), px(860.)), cx).await;
    b.input(cx, "not a host!");
    b.press(cx, "enter");
    assert_eq!(b.read(cx, |d| d.screen), Screen::Start);
    b.press(
        cx,
        if cfg!(target_os = "macos") {
            "cmd-a"
        } else {
            "ctrl-a"
        },
    );
    // Nothing listens on this port.
    b.input(cx, "127.0.0.1:9");
    b.press(cx, "enter");
    assert_eq!(b.read(cx, |d| d.screen), Screen::Live);
    b.until(cx, |d| d.screen == Screen::Report).await;
    assert!(b.read(cx, |d| d.report.as_ref().unwrap().scan.stopped.is_some()));
    let labels = b.labels(cx);
    assert!(
        labels.iter().any(|l| l == "Look into its DNS"),
        "{labels:?}"
    );
    assert_eq!(b.read(cx, |d| d.store.history(None).len()), 1);
}

#[gpui_kit::test]
async fn one_address_can_be_checked_instead_of_asking_dns(cx: &mut TestAppContext) {
    let b = bench(size(px(1360.), px(860.)), cx).await;
    let target = |d: &Desk| d.live.as_ref().map(|l| l.target.clone());
    // A name that DNS does not have, so it only works by address
    b.input(cx, "origin.invalid:9");
    b.click(cx, "Check one IP address");
    b.input(cx, "127.0.0.300");
    b.press(cx, "enter");
    assert_eq!(b.read(cx, |d| d.screen), Screen::Start);
    b.press(cx, "backspace");
    b.press(cx, "backspace");
    b.press(cx, "enter");
    let t = b.read(cx, target).unwrap();
    assert_eq!(t.label(), "origin.invalid:9");
    assert_eq!(t.ip, Some("127.0.0.3".parse().unwrap()));
    b.until(cx, |d| d.screen == Screen::Report).await;
    assert!(b.read(cx, |d| d.store.history(None).is_empty()));

    // From a result, an address by itself is for the same host.
    b.click(cx, "Check one IP address");
    b.input(cx, "::1");
    b.press(cx, "enter");
    let t = b.read(cx, target).unwrap();
    assert_eq!(t.label(), "origin.invalid:9");
    assert_eq!(t.ip, Some("::1".parse().unwrap()));
    assert!(!b.read(cx, |d| d.by_ip));
    b.until(cx, |d| d.screen == Screen::Report).await;

    // It is not kept for the next one.
    b.press(
        cx,
        if cfg!(target_os = "macos") {
            "cmd-l"
        } else {
            "ctrl-l"
        },
    );
    b.input(cx, "127.0.0.1:9");
    b.press(cx, "enter");
    assert_eq!(b.read(cx, target).unwrap().ip, None);
}

#[gpui_kit::test]
async fn a_result_opens_on_the_server_it_runs_on(cx: &mut TestAppContext) {
    use ssl_toolkit_core::assess::fixes::Server;
    let b = bench(size(px(1360.), px(860.)), cx).await;
    b.show_sample(cx, "a.example");
    assert_eq!(
        b.read(cx, |d| d.report.as_ref().unwrap().server),
        Server::Nginx
    );
    let mut scan = sample("b.example");
    scan.facts.as_mut().unwrap().server = Some(Server::Cloudflare);
    b.act(cx, |desk, window, cx| {
        desk.screen = Screen::Live;
        desk.finish(scan, window, cx);
    });
    assert_eq!(
        b.read(cx, |d| d.report.as_ref().unwrap().server),
        Server::Cloudflare
    );
    b.click(cx, "Try them all");
    let c = b.read(cx, |d| d.report.as_ref().unwrap().config().join("\n"));
    assert!(c.contains("Minimum TLS Version: TLS 1.2"), "{c}");
}

#[gpui_kit::test]
async fn a_stopped_check_leaves_nothing_behind(cx: &mut TestAppContext) {
    let b = bench(size(px(1360.), px(860.)), cx).await;
    b.act(cx, |desk, window, cx| {
        // An address that never answers
        desk.check(Target::parse("192.0.2.1").unwrap(), window, cx);
    });
    b.click(cx, "Stop");
    assert_eq!(b.read(cx, |d| d.screen), Screen::Start);
    cx.executor().advance_clock(Duration::from_secs(3));
    cx.run_until_parked();
    assert!(b.read(cx, |d| d.report.is_none()
        && d.store.history(None).is_empty()));
}

#[gpui_kit::test]
async fn hosts_are_watched_and_let_go(cx: &mut TestAppContext) {
    let b = bench(SMALLEST, cx).await;
    b.click(cx, "Watchlist");
    b.click(cx, "Add a host");
    b.input(cx, "127.0.0.1:9");
    b.press(cx, "enter");
    assert_eq!(b.read(cx, |d| d.watch.rows.len()), 1);
    b.until(cx, |d| !d.watch.rows[0].busy).await;
    assert_eq!(
        b.read(cx, |d| d.watch.headline().0),
        "One server needs a look"
    );
    b.click(cx, "Stop watching 127.0.0.1:9");
    assert!(b.read(cx, |d| d.store.watchlist().is_empty()));
    // The history stays.
    assert_eq!(b.read(cx, |d| d.store.history(None).len()), 1);
}

#[gpui_kit::test]
async fn files_are_only_replaced_when_told_to(cx: &mut TestAppContext) {
    let b = bench(size(px(1360.), px(860.)), cx).await;
    let folder: PathBuf = b.home.path().join("made");
    std::fs::create_dir(&folder).unwrap();
    b.click(cx, "Files");
    b.click(cx, "Create");
    b.click(cx, "Choose a folder and create");
    assert!(!cx.did_prompt_for_paths(), "it needs a name first");
    b.write(cx, Slot::Names, "a.example");
    let make = |cx: &mut TestAppContext| {
        b.click(cx, "Choose a folder and create");
        let to = folder.clone();
        cx.simulate_path_prompt_response(|_| Some(vec![to]));
        cx.run_until_parked();
    };
    make(cx);
    b.until(cx, |d| d.files.result.is_some()).await;
    let key = folder.join("a.example.key");
    let first = std::fs::read(&key).unwrap();
    make(cx);
    b.until(cx, |d| matches!(d.files.result, Some(Err(_))))
        .await;
    assert_eq!(std::fs::read(&key).unwrap(), first);
    b.click(cx, "Replace it");
    b.until(cx, |d| matches!(d.files.result, Some(Ok(_)))).await;
    assert_ne!(std::fs::read(&key).unwrap(), first);
}

#[gpui_kit::test]
async fn converting_asks_where_to_save(cx: &mut TestAppContext) {
    let b = bench(size(px(1360.), px(860.)), cx).await;
    let out = b.home.path().join("leaf.der");
    b.click(cx, "Files");
    b.click(cx, "Convert");
    b.write(cx, Slot::File, &format!("{FIXTURES}/leaf-cert.pem"));
    b.click(cx, "Convert and save");
    let to = out.clone();
    cx.simulate_new_path_selection(|_| Some(to));
    b.until(cx, |d| matches!(d.files.result, Some(Ok(_)))).await;
    assert_eq!(std::fs::read(&out).unwrap()[0], 0x30);
}

#[gpui_kit::test]
async fn a_result_can_be_exported_in_every_format(cx: &mut TestAppContext) {
    let b = bench(size(px(1360.), px(860.)), cx).await;
    b.show_sample(cx, "a.example");
    for (name, file, start) in [
        ("HTML report", "a.html", "<!DOCTYPE html>"),
        ("Markdown", "a.md", "# a.example"),
        ("JSON", "a.json", "{"),
        ("Renewal reminders", "a.ics", "BEGIN:VCALENDAR"),
        ("Certificate chain", "a.pem", "# Certificate chain"),
    ] {
        b.click(cx, "Export");
        b.click(cx, name);
        assert!(!b.read(cx, |d| d.exporting));
        let out = b.home.path().join(file);
        let to = out.clone();
        cx.simulate_new_path_selection(|_| Some(to));
        cx.run_until_parked();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.starts_with(start), "{name}: {:.40}", text);
    }
}

#[gpui_kit::test]
async fn the_export_list_works_from_the_keyboard(cx: &mut TestAppContext) {
    let b = bench(size(px(1080.), px(720.)), cx).await;
    b.show_sample(cx, "a.example");
    // A real check does this when it starts.
    b.act(cx, |d, window, cx| d.focus_handle(cx).focus(window, cx));
    let key = if cfg!(target_os = "macos") {
        "cmd-s"
    } else {
        "ctrl-s"
    };
    b.press(cx, key);
    assert!(b.read(cx, |d| d.exporting));
    b.press(cx, "escape");
    assert!(!b.read(cx, |d| d.exporting));
    b.press(cx, key);
    b.press(cx, "down");
    b.press(cx, "enter");
    let out = b.home.path().join("a.md");
    let to = out.clone();
    cx.simulate_new_path_selection(|_| Some(to));
    cx.run_until_parked();
    assert!(
        std::fs::read_to_string(&out)
            .unwrap()
            .starts_with("# a.example")
    );
}

#[gpui_kit::test]
async fn history_compares_and_forgets(cx: &mut TestAppContext) {
    let b = bench(size(px(1360.), px(860.)), cx).await;
    for (host, score) in [("a.example", 70), ("b.example", 80), ("a.example", 95)] {
        let mut s = samples::snapshot(host, score);
        let n = b.read(cx, |d| d.store.history(None).len());
        s.at += chrono::Duration::seconds(n as i64);
        b.act(cx, |d, _, _| d.store.record(&s).unwrap());
    }
    b.click(cx, "History");
    let pair = |d: &Desk| {
        let (old, new) = d.history.pair()?;
        Some((old.target.clone(), old.score, new.target.clone(), new.score))
    };
    let a = "a.example".to_string();
    assert_eq!(b.read(cx, pair), Some((a.clone(), 70, a.clone(), 95)));
    b.click(cx, "Compare with another");
    b.press(cx, "down");
    assert_eq!(b.read(cx, pair), Some((a, 95, "b.example".into(), 80)));
    b.click(cx, "Stop comparing");
    b.click(cx, "Forget this server");
    assert_eq!(b.read(cx, |d| d.store.history(None).len()), 3);
    b.click(cx, "Forget 1 result? Press again");
    assert_eq!(b.read(cx, |d| d.store.history(None).len()), 2);
}

#[gpui_kit::test]
async fn everything_can_be_reached_with_the_keyboard(cx: &mut TestAppContext) {
    let b = bench(size(px(1360.), px(860.)), cx).await;
    // Tab goes round everything on the screen, and Enter presses it.
    let reached = (1..20).any(|steps| {
        b.show_sample(cx, "a.example");
        b.act(cx, |desk, window, cx| {
            desk.focus_handle(cx).focus(window, cx);
        });
        for _ in 0..steps {
            b.press(cx, "tab");
        }
        b.press(cx, "enter");
        let tab = |d: &Desk| d.report.as_ref().map(|r| r.tab);
        b.read(cx, tab) == Some(Tab::Certificate)
    });
    assert!(reached, "Tab never got to the certificate");
}

#[gpui_kit::test]
async fn messages_go_away(cx: &mut TestAppContext) {
    let b = bench(SMALLEST, cx).await;
    b.act(cx, |d, _, cx| d.say(CheckStatus::Pass, "Hello there", cx));
    let shown = |l: &Vec<String>| l.iter().any(|l| l == "Hello there");
    assert!(shown(&b.labels(cx)));
    cx.executor().advance_clock(Duration::from_secs(7));
    cx.run_until_parked();
    assert!(!shown(&b.labels(cx)));
}

/// The first thing anyone sees
#[gpui_kit::test]
async fn the_window_opens_on_the_start_screen(cx: &mut TestAppContext) {
    let b = bench(SMALLEST, cx).await;
    let window = b.window;
    cx.wait_for(window, Duration::from_secs(1), |window, _| {
        window.try_find_by_label("Watchlist").is_some()
    })
    .await;
    assert_eq!(b.read(cx, |d| d.screen), Screen::Start);
}

#[gpui_kit::test]
async fn settings_are_used_at_once_and_saved(cx: &mut TestAppContext) {
    let b = bench(SMALLEST, cx).await;
    let file = b.home.path().join("config.toml");
    std::fs::write(&file, "# Mine\n[ssl]\nscan_budget_secs = 90\n").unwrap();
    b.act(cx, |d, _, _| d.settings.file = Some(file.clone()));
    let read = || Settings::load(Some(&file)).unwrap();

    b.click(cx, "Settings");
    b.click(cx, "Wait 20 seconds");
    assert_eq!(b.read(cx, |d| d.options.timeout), Duration::from_secs(20));
    b.click(cx, "Look up the domain");
    b.click(cx, "Dark");
    let dark = |cx: &mut TestAppContext| cx.update(|cx| Theme::global(cx).mode.is_dark());
    assert!(dark(cx));
    b.click(cx, "Light");
    assert!(!dark(cx));
    let saved = read();
    assert_eq!(saved.ssl.connect_timeout_secs, 20);
    assert_eq!(saved.ssl.scan_budget_secs, 90);
    assert_eq!(saved.whois.enabled, b.read(cx, |d| d.options.whois));
    assert_eq!(saved.desktop.appearance, Appearance::Light);
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .starts_with("# Mine")
    );

    // Something else that changed in the file since is kept.
    let mut other = read();
    other.dns_providers.truncate(2);
    other.save(&file).unwrap();
    b.click(cx, "System");
    assert_eq!(read().dns_providers.len(), 2);

    b.click(cx, "Name and address of a DNS server");
    b.input(cx, "Office 10.0.0.53");
    b.press(cx, "enter");
    let last = read().dns_providers.pop().unwrap();
    assert_eq!((last.name.as_str(), last.servers.len()), ("Office", 1));
    b.click(cx, "Stop asking Office");
    b.click(cx, "Put the usual ones back");
    assert_eq!(read().dns_providers, Settings::default().dns_providers);

    // A file with a mistake is left alone, and the change still works.
    std::fs::write(&file, "[ssl").unwrap();
    b.click(cx, "Wait 5 seconds");
    assert_eq!(b.read(cx, |d| d.options.timeout), Duration::from_secs(5));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "[ssl");
    assert!(
        b.labels(cx)
            .iter()
            .any(|l| l.contains("could not be saved"))
    );
}

#[gpui_kit::test]
async fn updates_offer_what_fits_how_it_was_installed(cx: &mut TestAppContext) {
    let b = bench(SMALLEST, cx).await;
    let has = |cx: &mut TestAppContext, label: &str| b.labels(cx).iter().any(|l| l == label);
    // A copy run from a build folder does not look.
    b.act(cx, |d, _, cx| d.show(Screen::Settings, cx));
    assert!(!has(cx, "Check now"));

    let set = |cx: &mut TestAppContext, install: Install| {
        let phase = Phase::Available(Release::sample());
        b.act(cx, |d, _, _| d.updates = Updates { install, phase });
    };
    set(cx, Install::Installer);
    assert!(has(cx, "Download") && has(cx, "Settings, with an update waiting"));
    set(cx, Install::Homebrew);
    b.click(cx, "Copy the command");
    let copied = cx.read_from_clipboard().and_then(|c| c.text());
    assert_eq!(copied.as_deref(), Some(UPGRADE));

    // The sample has no disk image, so this fails, and says so.
    set(cx, Install::Direct("/nowhere/ssl-toolkit.app".into()));
    b.click(cx, "Install update");
    b.until(cx, |d| matches!(d.updates.phase, Phase::Failed(Some(_), _)))
        .await;
    assert!(has(cx, "Try again"));
}

#[gpui_kit::test]
async fn a_perfect_result_says_how_to_keep_it_and_who_it_leaves_out(cx: &mut TestAppContext) {
    let b = bench(size(px(1360.), px(860.)), cx).await;
    b.act(cx, |desk, window, cx| {
        desk.screen = Screen::Live;
        desk.finish(settled("a.example"), window, cx);
    });
    let has = |cx: &mut TestAppContext, label: &str| b.labels(cx).iter().any(|l| l == label);
    let score =
        |cx: &mut TestAppContext| b.read(cx, |d| d.report.as_ref().unwrap().after().unwrap().score);
    let able = |cx: &mut TestAppContext| {
        let ok = |d: &Desk| {
            let all = d.report.as_ref().unwrap().clients();
            all.iter().filter(|c| c.agreed.is_some()).count()
        };
        b.read(cx, ok)
    };
    assert_eq!((score(cx), able(cx)), (100, 8));
    assert!(has(cx, "Save a renewal reminder for your calendar"));

    b.click(cx, "Add to the watchlist");
    assert_eq!(b.read(cx, |d| d.watch.rows.len()), 1);
    assert!(!has(cx, "Add to the watchlist"));

    // Trying TLS 1.2 lets clients in, and swaps in the settings for it.
    b.click(cx, "Allow TLS 1.2");
    assert!(able(cx) >= 17);
    b.click(cx, "Copy the settings");
    let copied = cx.read_from_clipboard().and_then(|c| c.text()).unwrap();
    assert!(
        copied.starts_with("ssl_protocols TLSv1.2 TLSv1.3;"),
        "{copied}"
    );
    b.click(cx, "Allow TLS 1.2");
    assert_eq!(able(cx), 8);

    // A result with something wrong still leads with that.
    b.show_sample(cx, "a.example");
    assert!(has(cx, "Try them all") && !has(cx, "Allow TLS 1.2"));
}
