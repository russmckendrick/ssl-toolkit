//! Drive the whole interface with keys, drawing after each one

use super::*;
use crate::config::Settings;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ssl_toolkit_core::samples::{sample, snapshot};

struct Rig {
    app: App,
    terminal: Terminal<TestBackend>,
    dir: tempfile::TempDir,
}

impl Rig {
    fn new(w: u16, h: u16) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().to_path_buf());
        store.record(&snapshot("example.com", 95)).unwrap();
        store.watch(&Target::parse("example.com").unwrap()).unwrap();
        store
            .watch(&Target::parse("new.example:8443").unwrap())
            .unwrap();
        let options = Options {
            settings: Settings::default(),
            timeout: Duration::from_millis(50),
            whois: false,
            roots: Arc::new(rustls::RootCertStore::empty()),
            starttls: None,
        };
        let app = App::new(options, store, true, unbounded_channel().0);
        Self {
            app,
            terminal: Terminal::new(TestBackend::new(w, h)).unwrap(),
            dir,
        }
    }

    /// As if a check had just finished
    fn with_report(w: u16, h: u16) -> Self {
        let mut rig = Self::new(w, h);
        rig.app.report = Some(report::Report::new(sample(), None));
        rig.app.show(Screen::Report);
        rig
    }

    fn press(&mut self, code: KeyCode) -> String {
        self.app.key(KeyEvent::from(code));
        self.screen()
    }

    fn type_text(&mut self, text: &str) -> String {
        for c in text.chars() {
            self.app.key(KeyEvent::from(KeyCode::Char(c)));
        }
        self.screen()
    }

    fn screen(&mut self) -> String {
        self.terminal.draw(|f| self.app.draw(f)).unwrap();
        let buf = self.terminal.backend().buffer();
        let width = usize::from(buf.area.width);
        let rows = buf.content.chunks(width);
        rows.map(|r| r.iter().map(|c| c.symbol()).collect::<String>() + "\n")
            .collect()
    }
}

#[tokio::test]
async fn every_screen_draws_at_every_size() {
    for (w, h) in [(20, 5), (60, 18), (80, 24), (100, 25), (120, 32), (220, 70)] {
        let mut rig = Rig::with_report(w, h);
        for key in ['1', '2', '3', '4', '5', '6', '7', '8', '9'] {
            rig.press(KeyCode::Char(key));
            for code in [
                KeyCode::Down,
                KeyCode::PageDown,
                KeyCode::End,
                KeyCode::Char(' '),
            ] {
                rig.press(code);
            }
        }
        for _ in 0..6 {
            rig.press(KeyCode::Tab);
            rig.press(KeyCode::Down);
            rig.press(KeyCode::Up);
        }
        for screen in [
            Screen::Home,
            Screen::Watch,
            Screen::Dns,
            Screen::History,
            Screen::Files,
        ] {
            rig.app.show(screen);
            rig.screen();
            rig.app.overlay = Some(Overlay::Help);
            rig.screen();
            rig.app.overlay = Some(Overlay::palette());
            rig.screen();
            rig.press(KeyCode::Esc);
        }
        rig.app.live = Some(live::Live::new(Target::parse("example.com").unwrap()));
        rig.app.show(Screen::Live);
        rig.screen();
    }
}

#[tokio::test]
async fn trying_a_fix_builds_up_settings() {
    let mut rig = Rig::with_report(120, 32);
    let before = rig.screen();
    assert!(before.contains("Path to") && before.contains("Tick fixes"));
    let after = rig.press(KeyCode::Char('a'));
    assert!(
        after.contains("ssl_") && after.contains("with fixes"),
        "{after}"
    );
    let other = rig.press(KeyCode::Char('s'));
    assert!(
        other.contains("SSLProtocol") || other.contains("SSLCipherSuite"),
        "{other}"
    );
    rig.press(KeyCode::Char('a'));
    assert!(rig.screen().contains("Tick fixes"));
    // Enter goes to the tab with the cause.
    let first = rig.press(KeyCode::Enter);
    assert!(!first.contains("Path to"));
}

#[tokio::test]
async fn text_boxes_take_letters_that_are_shortcuts_elsewhere() {
    let mut rig = Rig::new(100, 30);
    let screen = rig.type_text("quora.com:8443");
    assert!(screen.contains("quora.com:8443"));
    assert!(rig.app.exit.is_none() && rig.app.overlay.is_none());
    rig.press(KeyCode::Esc);
    rig.type_text("exam");
    assert!(rig.press(KeyCode::Right).contains("example.com"));
}

#[tokio::test]
async fn commands_can_be_found_and_run() {
    let mut rig = Rig::with_report(100, 30);
    rig.press(KeyCode::Char(':'));
    assert!(rig.type_text("export").contains("Export this result"));
    assert!(rig.press(KeyCode::Enter).contains("Save as"));
    rig.press(KeyCode::Esc);
    rig.press(KeyCode::Char(':'));
    assert!(
        rig.type_text("other.example")
            .contains("Check other.example")
    );
}

#[tokio::test]
async fn exporting_asks_before_replacing_a_file() {
    let mut rig = Rig::with_report(100, 30);
    let path = rig.dir.path().join("out.md");
    std::fs::write(&path, "mine").unwrap();
    rig.press(KeyCode::Char('e'));
    let Some(Overlay::Save { input, .. }) = &mut rig.app.overlay else {
        panic!("no export box")
    };
    *input = input::Input::new(path.to_str().unwrap());
    assert!(rig.press(KeyCode::Enter).contains("That file exists"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "mine");
    // Agreeing to one name says nothing about another.
    let other = rig.dir.path().join("out.md2.md");
    std::fs::write(&other, "also mine").unwrap();
    rig.app.paste("2.md");
    assert!(rig.press(KeyCode::Enter).contains("That file exists"));
    assert_eq!(std::fs::read_to_string(&other).unwrap(), "also mine");
    rig.press(KeyCode::Enter);
    let saved = std::fs::read_to_string(&other).unwrap();
    assert!(saved.starts_with("# example.com"));
}

#[tokio::test]
async fn a_site_on_cloudflare_gets_its_settings_first() {
    for (w, h) in [(80, 24), (120, 32)] {
        let mut rig = Rig::with_report(w, h);
        let mut scan = sample();
        let mut facts = ssl_toolkit_core::samples::dated();
        facts.server = Some(crate::assess::fixes::Server::Cloudflare);
        scan.assessment = Some(crate::assess::assess(&facts));
        scan.facts = Some(facts);
        rig.app.report = Some(report::Report::new(scan, None));
        // The setting is not pushed out by the notes under it.
        let screen = rig.press(KeyCode::Char('a'));
        assert!(screen.contains("Cloudflare"), "{screen}");
        assert!(screen.contains("Minimum TLS Vers"), "{screen}");
        assert!(rig.press(KeyCode::Char('s')).contains("nginx"));
    }
}

#[tokio::test]
async fn a_failed_check_says_why() {
    let mut rig = Rig::with_report(80, 24);
    let mut scan = sample();
    scan.stopped = Some((runner::Stage::Connect, "connection refused".into()));
    (scan.tls, scan.assessment, scan.facts) = (None, None, None);
    scan.chain.clear();
    rig.app.report = Some(report::Report::new(scan, None));
    assert!(rig.screen().contains("connection refused"));
    // Tabs have nothing to show, so their keys do nothing.
    assert!(rig.press(KeyCode::Char('3')).contains("connection refused"));
}

#[tokio::test]
async fn late_answers_from_stopped_work_are_ignored() {
    let mut rig = Rig::new(100, 30);
    rig.app.check(Target::parse("a.example").unwrap());
    let old = rig.app.job;
    rig.press(KeyCode::Esc);
    rig.app.update(Msg::Scanned(old, Box::new(sample())));
    assert!(rig.app.live.is_none() && rig.app.report.is_none());
}

#[tokio::test]
async fn watchlist_removal_and_adding() {
    let mut rig = Rig::new(120, 32);
    rig.app.show(Screen::Watch);
    assert!(rig.screen().contains("not checked yet"));
    rig.press(KeyCode::Char('a'));
    rig.type_text("mail.example:993");
    assert!(rig.press(KeyCode::Enter).contains("mail.example:993"));
    assert_eq!(rig.app.store.watchlist().len(), 3);
    rig.press(KeyCode::Char('x'));
    assert_eq!(rig.app.store.watchlist().len(), 2);
}
