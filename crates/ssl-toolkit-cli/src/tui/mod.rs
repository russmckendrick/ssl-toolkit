//! The full-screen interface
//!
//! [`App`] holds everything. Keys and finished work arrive as a [`Msg`] on one
//! channel, change the state, and the screen is drawn again from it. Each
//! screen lives in its own file, with its keys and its drawing together.

mod dns;
mod doc;
mod draw;
mod files;
mod history;
mod home;
mod input;
mod live;
mod overlay;
mod report;
#[cfg(test)]
mod tests;
mod watch;

use crate::cli::Cli;
use crate::cli::commands;
use crate::dns::DnsReport;
use crate::models::{CertificateInfo, CheckStatus, Grade, TestResult};
use crate::runner::{self, Event, Options, Scan, Target};
use crate::store::{Snapshot, Store};
use crossterm::event::{self, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use draw::{DIM, Depth, INK, PAPER, b, fill, icon, iris_chip, put, right, s, tile};
use overlay::{Command, Overlay};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::Line;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::task::JoinHandle;

/// Time between frames while something moves
const FRAME: Duration = Duration::from_millis(33);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Home,
    Live,
    Report,
    Watch,
    Dns,
    Files,
    History,
    Compare,
}

/// The names along the top, and the screen each one opens
const SECTIONS: [(&str, Screen); 5] = [
    ("Scan", Screen::Home),
    ("Watchlist", Screen::Watch),
    ("DNS", Screen::Dns),
    ("Files", Screen::Files),
    ("History", Screen::History),
];

pub enum Msg {
    Input(event::Event),
    Progress(u64, Event),
    Scanned(u64, Box<Scan>),
    Watched(Box<Scan>),
    Compared(u64, Box<Scan>),
    Dns(u64, Box<DnsReport>),
    File(Result<files::Outcome, String>),
}

pub struct App {
    options: Arc<Options>,
    store: Store,
    remember: bool,
    tx: UnboundedSender<Msg>,
    depth: Depth,
    pub screen: Screen,
    /// When this screen opened, for its entrance
    since: Instant,
    overlay: Option<Overlay>,
    toast: Option<(CheckStatus, String, Instant)>,
    /// Goes up with every piece of work, so late answers can be ignored
    job: u64,
    work: Option<JoinHandle<()>>,
    home: home::Home,
    live: Option<live::Live>,
    report: Option<report::Report>,
    watch: watch::Watch,
    dns: dns::Dns,
    files: files::Files,
    history: history::History,
    compare: Option<history::Compare>,
    exit: Option<u8>,
}

/// Open the interface, and check `--domain` at once if it was given
pub async fn run(cli: &Cli) -> anyhow::Result<u8> {
    let options = commands::options(&cli.common)?;
    let first = cli.domain.as_deref().map(commands::target).transpose()?;
    let (tx, rx) = unbounded_channel();
    let mut app = App::new(options, Store::open(), !cli.common.no_history, tx.clone());
    if let Some(mut target) = first {
        target.port = cli.port.unwrap_or(target.port);
        target.ip = cli.ip;
        app.check(target);
    }

    let mut terminal = ratatui::try_init()?;
    // ratatui puts the terminal back on any panic. One in a background check
    // is reported as a failed check instead, and must not touch the screen.
    let restore = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if std::thread::current().name() == Some("main") {
            restore(info);
        }
    }));
    let _ = crossterm::execute!(std::io::stdout(), event::EnableBracketedPaste);
    // Reading keys blocks, so it gets a thread. It ends with the process.
    std::thread::spawn(move || {
        while let Ok(e) = event::read() {
            if tx.send(Msg::Input(e)).is_err() {
                break;
            }
        }
    });
    let result = app.main_loop(&mut terminal, rx).await;
    let _ = crossterm::execute!(std::io::stdout(), event::DisableBracketedPaste);
    ratatui::restore();
    result
}

impl App {
    pub fn new(options: Options, store: Store, remember: bool, tx: UnboundedSender<Msg>) -> Self {
        let mut app = Self {
            options: Arc::new(options),
            store,
            remember,
            tx,
            depth: Depth::detect(),
            screen: Screen::Home,
            since: Instant::now(),
            overlay: None,
            toast: None,
            job: 0,
            work: None,
            home: home::Home::default(),
            live: None,
            report: None,
            watch: watch::Watch::default(),
            dns: dns::Dns::default(),
            files: files::Files::default(),
            history: history::History::default(),
            compare: None,
            exit: None,
        };
        app.refresh();
        app
    }

    async fn main_loop(
        &mut self,
        terminal: &mut ratatui::DefaultTerminal,
        mut rx: UnboundedReceiver<Msg>,
    ) -> anyhow::Result<u8> {
        loop {
            terminal.draw(|f| self.draw(f))?;
            if let Some(code) = self.exit {
                return Ok(code);
            }
            let wait = if self.moving() {
                FRAME
            } else {
                Duration::from_secs(60)
            };
            tokio::select! {
                msg = rx.recv() => {
                    if let Some(msg) = msg {
                        self.update(msg);
                    }
                    // Take in everything waiting before drawing again.
                    while let Ok(msg) = rx.try_recv() {
                        self.update(msg);
                    }
                }
                () = tokio::time::sleep(wait) => self.tick(),
            }
        }
    }

    /// Whether anything on screen changes by itself
    fn moving(&self) -> bool {
        self.toast.is_some()
            || self.since.elapsed() < Duration::from_millis(1200)
            || match self.screen {
                Screen::Live => true,
                Screen::Report => self.report.as_ref().is_some_and(|r| !r.settled()),
                Screen::Watch => self.watch.busy(),
                Screen::Dns => self.dns.busy(),
                Screen::Files => self.files.busy(),
                Screen::Compare => self.compare.as_ref().is_some_and(|c| c.right.is_none()),
                _ => false,
            }
    }

    fn tick(&mut self) {
        if self
            .toast
            .as_ref()
            .is_some_and(|t| t.2.elapsed() > Duration::from_secs(5))
        {
            self.toast = None;
        }
        if self.screen == Screen::Live && self.live.as_ref().is_some_and(live::Live::over) {
            self.open_report();
        }
    }

    pub fn update(&mut self, msg: Msg) {
        match msg {
            Msg::Input(event::Event::Key(k)) if k.kind != KeyEventKind::Release => self.key(k),
            Msg::Input(event::Event::Paste(text)) => self.paste(&text),
            Msg::Input(_) => {}
            Msg::Progress(job, e) if job == self.job => {
                if let Some(live) = &mut self.live {
                    live.event(e);
                }
            }
            Msg::Scanned(job, scan) if job == self.job => {
                if let Some(live) = &mut self.live {
                    live.finish(*scan);
                }
            }
            Msg::Compared(job, scan) if job == self.job => {
                self.record(&scan);
                if let Some(c) = &mut self.compare {
                    c.right = Some(Snapshot::from(scan.as_ref()));
                }
            }
            Msg::Dns(job, report) if job == self.job => self.dns.finish(*report),
            Msg::Watched(scan) => {
                self.record(&scan);
                self.watch.finish(Snapshot::from(scan.as_ref()));
                self.home.recent(&self.store);
            }
            Msg::File(result) => self.files.finish(result),
            // Work that was stopped or replaced
            Msg::Progress(..) | Msg::Scanned(..) | Msg::Compared(..) | Msg::Dns(..) => {}
        }
    }

    fn paste(&mut self, text: &str) {
        let text = text.lines().next().unwrap_or("").trim();
        if let Some(input) = self.focused_input() {
            input.insert(text);
        }
    }

    /// The text box that typing goes to, if there is one
    fn focused_input(&mut self) -> Option<&mut input::Input> {
        if let Some(o) = &mut self.overlay {
            return o.input();
        }
        match self.screen {
            Screen::Home => Some(&mut self.home.input),
            Screen::Dns if self.dns.typing => Some(&mut self.dns.input),
            Screen::Files => self.files.input(),
            _ => None,
        }
    }

    pub fn key(&mut self, k: KeyEvent) {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && k.code == KeyCode::Char('c') {
            return self.quit();
        }
        if self.overlay.is_some() {
            return self.overlay_key(k);
        }
        if ctrl && matches!(k.code, KeyCode::Char('p' | 'k')) {
            self.overlay = Some(Overlay::palette());
            return;
        }
        // A box with text in it needs ":" and "?" for itself, as in "host:8443".
        let typing = self.focused_input().is_some_and(|i| !i.is_empty());
        match k.code {
            KeyCode::Char(':') if !typing => self.overlay = Some(Overlay::palette()),
            KeyCode::Char('?') if !typing => self.overlay = Some(Overlay::Help),
            KeyCode::Tab if !self.files.editing(self.screen) => self.section(1),
            KeyCode::BackTab if !self.files.editing(self.screen) => {
                self.section(SECTIONS.len() - 1)
            }
            KeyCode::Char('q') if self.focused_input().is_none() => self.quit(),
            KeyCode::Char('/') if self.focused_input().is_none() && self.screen != Screen::Dns => {
                self.show(Screen::Home);
            }
            _ => match self.screen {
                Screen::Home => self.home_key(k),
                Screen::Live => self.live_key(k),
                Screen::Report => self.report_key(k),
                Screen::Watch => self.watch_key(k),
                Screen::Dns => self.dns_key(k),
                Screen::Files => self.files_key(k),
                Screen::History => self.history_key(k),
                Screen::Compare => self.compare_key(k),
            },
        }
    }

    /// Which name along the top is lit
    fn section_index(&self) -> usize {
        match self.screen {
            Screen::Home | Screen::Live | Screen::Report | Screen::Compare => 0,
            Screen::Watch => 1,
            Screen::Dns => 2,
            Screen::Files => 3,
            Screen::History => 4,
        }
    }

    fn section(&mut self, step: usize) {
        let to = (self.section_index() + step) % SECTIONS.len();
        // Coming back to "Scan" returns to the scan in progress or the result.
        let screen = match SECTIONS[to].1 {
            Screen::Home if self.live.is_some() => Screen::Live,
            Screen::Home if self.report.is_some() => Screen::Report,
            s => s,
        };
        self.show(screen);
    }

    pub fn show(&mut self, screen: Screen) {
        self.screen = screen;
        self.since = Instant::now();
        if matches!(screen, Screen::Home | Screen::Watch | Screen::History) {
            self.refresh();
        }
    }

    fn quit(&mut self) {
        // Results have been seen, so only printed ones set the exit code.
        self.exit = Some(commands::OK);
    }

    fn say(&mut self, status: CheckStatus, text: impl Into<String>) {
        self.toast = Some((status, text.into(), Instant::now()));
    }

    /// Read the store again
    fn refresh(&mut self) {
        self.home.recent(&self.store);
        self.watch.load(&self.store);
        self.history.load(&self.store);
    }

    fn record(&mut self, scan: &Scan) {
        if self.remember
            && let Err(e) = self.store.record(&Snapshot::from(scan))
        {
            self.say(
                CheckStatus::Warning,
                format!("Not added to the history: {e}"),
            );
        }
    }

    /// Stop whatever is running and start something else in its place
    fn start(&mut self, work: impl Future<Output = Msg> + Send + 'static) {
        self.stop();
        let tx = self.tx.clone();
        self.work = Some(tokio::spawn(async move {
            let _ = tx.send(work.await);
        }));
    }

    fn stop(&mut self) {
        if let Some(work) = self.work.take() {
            work.abort();
        }
        if self.screen != Screen::Live {
            self.live = None;
        }
    }

    /// Check a server, and watch it happen
    pub fn check(&mut self, target: Target) {
        self.job += 1;
        let (job, tx, options) = (self.job, self.tx.clone(), self.options.clone());
        let to = target.clone();
        self.start(async move {
            let notify = Arc::new(move |e| {
                let _ = tx.send(Msg::Progress(job, e));
            });
            Msg::Scanned(job, Box::new(runner::run(to, options, notify).await))
        });
        self.live = Some(live::Live::new(target));
        self.show(Screen::Live);
    }

    fn open_report(&mut self) {
        let Some(scan) = self.live.take().and_then(|l| l.done) else {
            return;
        };
        let label = scan.target.label();
        let before = self.store.history(Some(&label)).into_iter().next();
        self.record(&scan);
        self.report = Some(report::Report::new(scan, before));
        self.show(Screen::Report);
    }

    pub fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        fill(f, area, INK);
        if area.width < 60 || area.height < 18 {
            put(f, 1, 0, b("This window is too small", PAPER));
            put(
                f,
                1,
                1,
                s("Make it at least 60 by 18, or press Ctrl+C to quit.", DIM),
            );
            draw::reduce(f.buffer_mut(), self.depth);
            return;
        }
        self.draw_top(f);
        let body = Rect::new(0, 2, area.width, area.height - 4);
        let t = self.since.elapsed().as_secs_f32();
        match self.screen {
            Screen::Home => self.draw_home(f, body, t),
            Screen::Live => self.draw_live(f, body),
            Screen::Report => self.draw_report(f, body),
            Screen::Watch => self.draw_watch(f, body, t),
            Screen::Dns => self.draw_dns(f, body),
            Screen::Files => self.draw_files(f, body),
            Screen::History => self.draw_history(f, body),
            Screen::Compare => self.draw_compare(f, body),
        }
        self.draw_bottom(f);
        if self.overlay.is_some() {
            self.draw_overlay(f);
        }
        draw::reduce(f.buffer_mut(), self.depth);
    }

    fn draw_top(&self, f: &mut Frame) {
        let mut spans = vec![s(" ", DIM)];
        spans.extend(tile());
        if f.area().width >= 90 {
            spans.push(b(" ssl-toolkit", PAPER));
        }
        spans.push(s("  ", DIM));
        for (i, (name, _)) in SECTIONS.iter().enumerate() {
            let lit = i == self.section_index();
            if lit {
                spans.extend(iris_chip(name));
            } else {
                spans.push(s(format!(" {name} "), DIM));
            }
        }
        put(f, 0, 0, Line::from(spans));
        let note = match self.screen {
            Screen::Home => Line::from(s(format!("v{} ", crate::brand::VERSION), DIM)),
            Screen::Live => self.live.as_ref().map(live::Live::note).unwrap_or_default(),
            Screen::Report => self
                .report
                .as_ref()
                .map(report::Report::note)
                .unwrap_or_default(),
            Screen::Watch => self.watch.note(),
            _ => Line::default(),
        };
        right(f, f.area().width, 0, note);
    }

    /// What the keys do here. Also the contents of the help screen.
    fn keys(&self) -> Vec<(&'static str, &'static str)> {
        let mut keys = match self.screen {
            Screen::Home => home::KEYS.to_vec(),
            Screen::Live => live::KEYS.to_vec(),
            Screen::Report => self.report.as_ref().map_or(vec![], report::Report::keys),
            Screen::Watch => watch::KEYS.to_vec(),
            Screen::Dns => self.dns.keys(),
            Screen::Files => self.files.keys(),
            Screen::History => history::KEYS.to_vec(),
            Screen::Compare => history::COMPARE_KEYS.to_vec(),
        };
        // In a form, Tab goes to the next box.
        if !self.files.editing(self.screen) {
            keys.push(("Tab", "next section"));
        }
        keys.extend([(":", "commands"), ("?", "help")]);
        keys
    }

    fn draw_bottom(&self, f: &mut Frame) {
        let (w, y) = (f.area().width, f.area().height - 1);
        if let Some((status, text, _)) = &self.toast {
            put(
                f,
                1,
                y,
                Line::from(vec![icon(*status), b(text.clone(), PAPER)]),
            );
            return;
        }
        // Commands and help always show, whatever has to make way for them.
        let keys = self.keys();
        let (own, always) = keys.split_at(keys.len() - 2);
        let cell = |(k, what): &(&str, &str)| {
            Line::from(vec![b(*k, PAPER), s(format!(" {what}   "), DIM)])
        };
        let tail: usize = always.iter().map(|k| cell(k).width()).sum();
        let mut x = 1;
        for k in own {
            let line = cell(k);
            if usize::from(x) + line.width() + tail > usize::from(w) {
                break;
            }
            let size = line.width() as u16;
            put(f, x, y, line);
            x += size;
        }
        for k in always {
            let line = cell(k);
            let size = line.width() as u16;
            put(f, x, y, line);
            x += size;
        }
    }

    /// Do something from the command list, or from a key that means the same
    fn command(&mut self, c: Command) {
        use CheckStatus::{Pass, Warning};
        let current = self.report.as_ref().map(|r| r.scan.target.clone());
        match c {
            Command::Check => self.show(Screen::Home),
            Command::CheckHost(target) => self.check(target),
            Command::Rescan => {
                if let Some(t) = current {
                    self.check(t);
                }
            }
            Command::Report => self.show(Screen::Report),
            Command::Watch => {
                let Some(t) = current else { return };
                let on = self
                    .store
                    .watchlist()
                    .iter()
                    .any(|w| w.label() == t.label());
                let done = if on {
                    self.store.unwatch(&t)
                } else {
                    self.store.watch(&t)
                };
                match done {
                    Ok(_) if on => self.say(Pass, format!("No longer watching {}", t.label())),
                    Ok(_) => self.say(Pass, format!("Watching {}", t.label())),
                    Err(e) => self.say(Warning, e.to_string()),
                }
            }
            Command::Compare => self.overlay = Some(Overlay::ask(overlay::Ask::Compare)),
            Command::Dns => {
                self.show(Screen::Dns);
                if let Some(t) = current {
                    self.look_up(&t.host);
                }
            }
            Command::Save => self.overlay = self.report.as_ref().map(|r| Overlay::save(&r.scan)),
            Command::CopyConfig => {
                let text = self
                    .report
                    .as_ref()
                    .map(|r| r.config().join("\n"))
                    .unwrap_or_default();
                match text.is_empty() {
                    true => self.say(Warning, "Tick a fix first, with Space"),
                    false => self.copy(&text, "Settings copied"),
                }
            }
            Command::CopyPem => {
                if let Some(r) = &self.report {
                    let text = crate::export::pem::chain(&r.scan.chain);
                    self.copy(&text, "Certificate chain copied");
                }
            }
            Command::CopyCi => {
                if let Some(t) = current {
                    let text = format!(
                        "ssl-toolkit-cli -d {} --non-interactive --fail-under A --expires-within 14d",
                        t.label()
                    );
                    self.copy(&text, "Command for your CI copied");
                }
            }
            Command::RescanAll => {
                self.show(Screen::Watch);
                self.rescan_all();
            }
            Command::Go(screen) => self.show(screen),
            Command::Form(form) => {
                self.files.open(form);
                self.show(Screen::Files);
            }
            Command::Help => self.overlay = Some(Overlay::Help),
            Command::Quit => self.quit(),
        }
    }

    fn copy(&mut self, text: &str, done: &str) {
        match copy(text) {
            Ok(()) => self.say(CheckStatus::Pass, done),
            Err(e) => self.say(CheckStatus::Warning, format!("Could not copy: {e}")),
        }
    }
}

/// Put text on the clipboard
fn copy(text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    // Tests must not touch the real clipboard.
    if cfg!(test) {
        return Ok(());
    }
    let tool = if cfg!(target_os = "macos") {
        Some("pbcopy")
    } else if cfg!(windows) {
        Some("clip")
    } else {
        None
    };
    // Over SSH, the clipboard to reach is the one at the other end.
    if let Some(tool) = tool.filter(|_| std::env::var_os("SSH_CONNECTION").is_none()) {
        let mut child = Command::new(tool).stdin(Stdio::piped()).spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(text.as_bytes())?;
        }
        child.wait()?;
        return Ok(());
    }
    // Ask the terminal to do it, with OSC 52.
    use base64::{Engine, engine::general_purpose::STANDARD};
    let mut out = std::io::stdout();
    write!(out, "\x1b]52;c;{}\x07", STANDARD.encode(text))?;
    out.flush()
}

/// The colour for a certificate with this many days left
fn life_colour(days: i64) -> ratatui::style::Color {
    match days {
        ..0 => draw::FAIL,
        0..14 => draw::WARN,
        _ => draw::PASS,
    }
}

/// A grade for a list, or dashes for a host that has not been checked
fn grade_or_dash(g: Option<Grade>) -> ratatui::text::Span<'static> {
    g.map_or_else(|| s(" -- ", DIM), draw::grade_chip)
}

type Read = (Vec<TestResult>, Vec<CertificateInfo>);
