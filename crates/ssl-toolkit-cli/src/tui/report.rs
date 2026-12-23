//! The result of a check, in tabs

use super::doc;
use super::draw::*;
use super::overlay::Command;
use super::{App, Screen};
use crate::assess::fixes::{self, Server};
use crate::assess::{Category, Issue, Problem, clients, what_if};
use crate::models::*;
use crate::runner::Scan;
use crate::sections;
use crate::store::Snapshot;
use crate::tls::suites::{self, Strength};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Color;
use ratatui::text::Line;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Protocols,
    Ciphers,
    Certificate,
    Chain,
    Revocation,
    Http,
    Dns,
    Domain,
}

impl Tab {
    pub const ALL: [Tab; 9] = [
        Tab::Overview,
        Tab::Protocols,
        Tab::Ciphers,
        Tab::Certificate,
        Tab::Chain,
        Tab::Revocation,
        Tab::Http,
        Tab::Dns,
        Tab::Domain,
    ];

    fn label(self) -> &'static str {
        match self {
            Tab::Overview => "Overview",
            Tab::Protocols => "Protocols",
            Tab::Ciphers => "Ciphers",
            Tab::Certificate => "Certificate",
            Tab::Chain => "Chain",
            Tab::Revocation => "Revocation",
            Tab::Http => "HTTP",
            Tab::Dns => "DNS",
            Tab::Domain => "Domain",
        }
    }

    /// The tab that shows what causes a problem
    fn of(issue: Issue) -> Self {
        use Issue::*;
        match issue {
            Expired | NotYetValid | WrongHost | RenewalDue | WeakKey | WeakSignature
            | KeyNotProven => Tab::Certificate,
            Revoked => Tab::Revocation,
            Untrusted | MissingIntermediate => Tab::Chain,
            InsecureSuites | WeakSuites | NoForwardSecrecy | SmallDh => Tab::Ciphers,
            OldVersions | NoTls13 | Compression | UnsafeRenegotiation | NotPostQuantum => {
                Tab::Protocols
            }
            NoHsts | ShortHsts | NoRedirect => Tab::Http,
            NoCaa | CaaBlocks | DnssecBroken | DaneMismatch => Tab::Dns,
        }
    }
}

pub struct Report {
    pub scan: Scan,
    /// The result before this one
    before: Option<Snapshot>,
    pub tab: Tab,
    /// Fixes being tried out
    pub picked: Vec<Issue>,
    row: usize,
    server: Server,
    /// Cipher tab: the selected suite, those tried without, and the filter
    suite: usize,
    dropped: Vec<u16>,
    only_problems: bool,
    /// Chain tab
    link: usize,
    scroll: usize,
    /// What the dial shows, which runs after what it should show
    arcs: [f32; 4],
    score: f32,
}

impl Report {
    pub fn new(scan: Scan, before: Option<Snapshot>) -> Self {
        let server = scan
            .facts
            .as_ref()
            .map_or(Server::Nginx, |f| Server::order(f)[0]);
        Self {
            scan,
            before,
            tab: Tab::Overview,
            picked: Vec::new(),
            row: 0,
            server,
            suite: 0,
            dropped: Vec::new(),
            only_problems: false,
            link: 0,
            scroll: 0,
            arcs: [0.0; 4],
            score: 0.0,
        }
    }

    /// The one this site runs on, then the rest
    fn servers(&self) -> [Server; 5] {
        let facts = self.scan.facts.as_ref();
        facts.map_or(Server::ALL, Server::order)
    }

    fn problems(&self) -> &[Problem] {
        self.scan.assessment.as_ref().map_or(&[], |a| &a.problems)
    }

    /// Scores with the ticked fixes made
    fn after(&self) -> ([f32; 4], f32) {
        match &self.scan.facts {
            Some(f) => {
                let a = what_if(f, &self.picked);
                (Category::ALL.map(|c| a.category(c) as f32), a.score as f32)
            }
            None => ([0.0; 4], 0.0),
        }
    }

    pub fn settled(&self) -> bool {
        let (arcs, score) = self.after();
        self.score == score && self.arcs == arcs
    }

    /// Move the dial a step towards where it should be
    fn step(&mut self) {
        let (arcs, score) = self.after();
        let near = |now: f32, to: f32| {
            if (to - now).abs() < 0.6 {
                to
            } else {
                now + (to - now) * 0.22
            }
        };
        self.score = near(self.score, score);
        for (now, to) in self.arcs.iter_mut().zip(arcs) {
            *now = near(*now, to);
        }
    }

    /// Settings for the ticked fixes
    pub fn config(&self) -> Vec<String> {
        let facts = self.scan.facts.as_ref();
        facts.map_or(vec![], |f| fixes::config(self.server, f, &self.picked))
    }

    pub fn note(&self) -> Line<'static> {
        let s1 = s(
            format!(
                "  {} ",
                self.scan
                    .started
                    .with_timezone(&chrono::Local)
                    .format("%H:%M")
            ),
            DIM,
        );
        Line::from(vec![b(self.scan.target.label(), PAPER), s1])
    }

    pub fn keys(&self) -> Vec<(&'static str, &'static str)> {
        let mut keys = match self.tab {
            _ if self.scan.assessment.is_none() => vec![("d", "look into its DNS")],
            Tab::Overview => vec![
                ("Space", "try a fix"),
                ("a", "all"),
                ("Enter", "see cause"),
                ("s", "server"),
                ("y", "copy settings"),
            ],
            Tab::Ciphers => vec![("Space", "try without it"), ("f", "problems only")],
            _ => vec![],
        };
        if self.scan.assessment.is_some() {
            keys.push(("←→", "tabs"));
        }
        keys.extend([
            ("e", "export"),
            ("r", "check again"),
            ("w", "watch"),
            ("=", "compare"),
            ("/", "new check"),
        ]);
        keys
    }

    /// The worst problem on a tab. `None` for tabs with nothing to judge.
    fn status(&self, tab: Tab) -> Option<CheckStatus> {
        let there = match tab {
            Tab::Overview => false,
            Tab::Revocation => self
                .scan
                .certificate()
                .is_some_and(|c| c.revocation.is_some()),
            Tab::Http => self.scan.http.is_some(),
            Tab::Domain => return sections::whois(&self.scan).map(|r| r.status),
            _ => true,
        };
        if !there {
            return None;
        }
        let on_tab = self
            .problems()
            .iter()
            .filter(|p| Tab::of(p.issue) == tab)
            .map(|p| p.status);
        Some(on_tab.max_by_key(|s| *s as u8).unwrap_or(CheckStatus::Pass))
    }

    /// Suites shown on the cipher tab
    fn suites(&self) -> Vec<&CipherSuite> {
        let all = self.scan.tls.iter().flat_map(|t| &t.cipher_suites);
        all.filter(|c| !self.only_problems || c.strength != Strength::Strong)
            .collect()
    }
}

impl App {
    pub(super) fn report_key(&mut self, k: KeyEvent) {
        let Some(r) = &mut self.report else {
            return self.show(Screen::Home);
        };
        let tabs = Tab::ALL.len();
        let at = Tab::ALL.iter().position(|t| *t == r.tab).unwrap_or(0);
        let step = |v: &mut usize, by: isize, rows: usize| {
            *v = v.saturating_add_signed(by).min(rows.saturating_sub(1));
        };
        let go = |r: &mut Report, tab: Tab| (r.tab, r.scroll) = (tab, 0);
        let by = match k.code {
            KeyCode::Down | KeyCode::Char('j') => 1,
            KeyCode::Up | KeyCode::Char('k') => -1,
            KeyCode::PageDown => 10,
            KeyCode::PageUp => -10,
            KeyCode::Home | KeyCode::Char('g') => -10_000,
            KeyCode::End | KeyCode::Char('G') => 10_000,
            _ => 0,
        };
        if by != 0 {
            let (problems, suites, links) =
                (r.problems().len(), r.suites().len(), r.scan.chain.len());
            match r.tab {
                Tab::Overview if r.scan.assessment.is_some() => step(&mut r.row, by, problems),
                Tab::Ciphers => step(&mut r.suite, by, suites),
                Tab::Chain => step(&mut r.link, by, links),
                // Held within the text when it is drawn.
                _ => step(&mut r.scroll, by, usize::MAX),
            }
            return;
        }
        let whole = r.scan.assessment.is_some();
        match k.code {
            KeyCode::Right | KeyCode::Char('l') if whole => go(r, Tab::ALL[(at + 1) % tabs]),
            KeyCode::Left | KeyCode::Char('h') if whole => go(r, Tab::ALL[(at + tabs - 1) % tabs]),
            KeyCode::Char(c @ '1'..='9') if whole => go(r, Tab::ALL[c as usize - '1' as usize]),
            KeyCode::Char(' ') if r.tab == Tab::Overview => {
                if let Some(issue) = r.problems().get(r.row).map(|p| p.issue) {
                    match r.picked.iter().position(|i| *i == issue) {
                        Some(i) => drop(r.picked.remove(i)),
                        None => r.picked.push(issue),
                    }
                }
            }
            KeyCode::Char('a') if r.tab == Tab::Overview => {
                let all: Vec<Issue> = r.problems().iter().map(|p| p.issue).collect();
                r.picked = if r.picked.len() == all.len() {
                    vec![]
                } else {
                    all
                };
            }
            KeyCode::Char('s') if r.tab == Tab::Overview => {
                let all = r.servers();
                let i = all.iter().position(|s| *s == r.server).unwrap_or(0);
                r.server = all[(i + 1) % all.len()];
            }
            KeyCode::Enter if r.tab == Tab::Overview => {
                if let Some(issue) = r.problems().get(r.row).map(|p| p.issue) {
                    go(r, Tab::of(issue));
                }
            }
            KeyCode::Char(' ') if r.tab == Tab::Ciphers => {
                if let Some(id) = r.suites().get(r.suite).map(|c| c.id) {
                    match r.dropped.iter().position(|i| *i == id) {
                        Some(i) => drop(r.dropped.remove(i)),
                        None => r.dropped.push(id),
                    }
                }
            }
            KeyCode::Char('f') if r.tab == Tab::Ciphers => {
                r.only_problems = !r.only_problems;
                r.suite = 0;
            }
            KeyCode::Esc if r.tab != Tab::Overview => go(r, Tab::Overview),
            KeyCode::Esc => self.show(Screen::Home),
            KeyCode::Char('y') => self.command(Command::CopyConfig),
            KeyCode::Char('e') => self.command(Command::Save),
            KeyCode::Char('r') => self.command(Command::Rescan),
            KeyCode::Char('w') => self.command(Command::Watch),
            KeyCode::Char('=') => self.command(Command::Compare),
            KeyCode::Char('d') => self.command(Command::Dns),
            _ => {}
        }
    }

    pub(super) fn draw_report(&mut self, f: &mut Frame, body: Rect) {
        let Some(r) = &mut self.report else { return };
        r.step();
        if r.scan.assessment.is_none() {
            return r.draw_failure(f, body);
        }
        r.draw_tabs(f, body.y);
        let body = Rect {
            y: body.y + 2,
            height: body.height - 2,
            ..body
        };
        match r.tab {
            Tab::Overview => r.draw_overview(f, body),
            Tab::Protocols => r.draw_protocols(f, body),
            Tab::Ciphers => r.draw_ciphers(f, body),
            Tab::Certificate => r.draw_certificate(f, body),
            Tab::Chain => r.draw_chain(f, body),
            Tab::Revocation => {
                let list = r
                    .scan
                    .certificate()
                    .and_then(|c| c.revocation.as_ref())
                    .map(|v| {
                        let status = r.status(Tab::Revocation).unwrap_or(CheckStatus::Pass);
                        let detail = DetailSection::key_value(None, sections::revocation(v));
                        vec![TestResult::new("Revocation", status, "").with_detail(detail)]
                    });
                r.draw_doc(
                    f,
                    body,
                    list.unwrap_or_default(),
                    "Revocation was not checked.",
                );
            }
            Tab::Http => {
                let list = sections::http(&r.scan).into_iter().collect();
                r.draw_doc(
                    f,
                    body,
                    list,
                    "This server does not speak HTTP, so there are no headers.",
                );
            }
            Tab::Dns => {
                let list = [sections::dns_security(&r.scan), sections::dns(&r.scan)];
                r.draw_doc(
                    f,
                    body,
                    list.into_iter().flatten().collect(),
                    "DNS was not used.",
                );
            }
            Tab::Domain => {
                let list = sections::whois(&r.scan).into_iter().collect();
                r.draw_doc(f, body, list, "The registration was not looked up.");
            }
        }
    }
}

impl Report {
    fn draw_tabs(&self, f: &mut Frame, y: u16) {
        // Drop the leading tabs if the lit one would be off the edge.
        let w = f.area().width;
        let cells: Vec<(Tab, Line)> = Tab::ALL
            .into_iter()
            .map(|t| {
                let mark = self.status(t).map_or(s("", DIM), icon);
                let name = if t == self.tab {
                    b(t.label(), PAPER)
                } else {
                    s(t.label(), DIM)
                };
                (t, Line::from(vec![s(" ", DIM), mark, name, s(" ", DIM)]))
            })
            .collect();
        let lit = cells.iter().position(|c| c.0 == self.tab).unwrap_or(0);
        let mut first = 0;
        while cells[first..=lit]
            .iter()
            .map(|c| c.1.width() + 1)
            .sum::<usize>()
            + 2
            > usize::from(w)
        {
            first += 1;
        }
        let mut x = 1;
        if first > 0 {
            put(f, 0, y, b("‹", BLUE));
        }
        for (t, line) in cells.into_iter().skip(first) {
            let size = line.width() as u16;
            if x + size >= w {
                put(f, w - 1, y, b("›", BLUE));
                break;
            }
            put(f, x, y, line);
            if t == self.tab {
                put(f, x, y + 1, underline(usize::from(size)));
            }
            x += size + 1;
        }
    }

    fn draw_failure(&mut self, f: &mut Frame, body: Rect) {
        let Some((stage, why)) = self.scan.stopped.clone() else {
            return;
        };
        let i = panel(
            f,
            Rect { height: 6, ..body },
            "Could not finish",
            s("", DIM),
        );
        put_in(
            f,
            Rect { y: i.y + 1, ..i },
            Line::from(vec![icon(CheckStatus::Fail), b(why, PAPER)]),
        );
        put_in(
            f,
            Rect { y: i.y + 2, ..i },
            s(format!("  Stopped at: {}", stage.label()), DIM),
        );
        put_in(
            f,
            Rect { y: i.y + 3, ..i },
            s("  Press r to try again, or d to look into its DNS.", DIM),
        );
        let rest = Rect {
            y: body.y + 7,
            height: body.height - 7,
            ..body
        };
        self.draw_doc(f, rest, sections::all(&self.scan), "");
    }

    fn draw_doc(&mut self, f: &mut Frame, body: Rect, list: Vec<TestResult>, empty: &str) {
        let title = match self.scan.assessment {
            Some(_) => self.tab.label(),
            None => "What was found",
        };
        let i = panel(f, body, title, s("", DIM));
        let area = Rect {
            y: i.y + 1,
            height: i.height.saturating_sub(1),
            ..i
        };
        let w = usize::from(area.width);
        let lines: Vec<Line> = match list.as_slice() {
            [] => vec![Line::from(s(empty.to_string(), DIM))],
            [one] => {
                let mut l = vec![];
                if !one.summary.is_empty() {
                    l.push(Line::from(vec![
                        icon(one.status),
                        b(one.summary.clone(), PAPER),
                    ]));
                    l.push(Line::default());
                }
                l.extend(doc::lines(
                    &TestResult {
                        summary: String::new(),
                        ..one.clone()
                    },
                    w,
                ));
                l
            }
            many => many.iter().flat_map(|r| doc::titled(r, w)).collect(),
        };
        self.scroll = scrolled(f, area, &lines, self.scroll);
    }

    fn draw_overview(&mut self, f: &mut Frame, body: Rect) {
        let wide = body.width >= 110 && body.height >= 24;
        let (dial_w, size) = if wide { (46, 26) } else { (31, 20) };
        let chain_h = if wide {
            9
        } else {
            (self.scan.chain.len() as u16 + 1).clamp(2, 4)
        };
        let gap = u16::from(body.height > 18);
        let height = body.height - chain_h - gap;
        self.draw_grade(
            f,
            Rect {
                width: dial_w,
                height,
                ..body
            },
            size,
        );
        self.draw_path(
            f,
            Rect {
                x: dial_w + 1,
                width: body.width - dial_w - 1,
                height,
                ..body
            },
        );
        let below = Rect {
            y: body.y + height + gap,
            height: chain_h,
            ..body
        };
        if wide {
            self.draw_chain_cards(f, below)
        } else {
            self.draw_chain_rows(f, below)
        }
    }

    fn draw_grade(&self, f: &mut Frame, area: Rect, size: usize) {
        let note = match (&self.before, self.picked.is_empty()) {
            (_, false) => b("with fixes", BLUE),
            (Some(p), _) => s(format!("was {}, {}", p.grade, p.at.format("%-d %b")), DIM),
            _ => s("", DIM),
        };
        let i = panel(f, area, "Grade", note);
        let now = match &self.scan.assessment {
            Some(a) => Category::ALL.map(|c| a.category(c) as f32),
            None => [0.0; 4],
        };
        // Arcs grow from nothing at first, then only blue moves.
        let base = std::array::from_fn(|k| now[k].min(self.arcs[k]));
        let tall = (size / 2) as u16;
        let x = area.x + (area.width - size as u16) / 2;
        let y = i.y + (i.height.saturating_sub(tall + 1)) / 2;
        dial(f, (x, y), size, base, self.arcs, self.score);
        if size < 26 {
            let text = Line::from(vec![
                b(format!("{:.0}", self.score), PAPER),
                s(" of 100", DIM),
            ]);
            put(f, i.x, i.bottom() - 1, text);
            return;
        }
        // Corners: protocols top right, then clockwise, as on the dial.
        for (k, c) in Category::ALL.into_iter().enumerate() {
            let name = if c == Category::KeyExchange {
                "Key exch."
            } else {
                c.label()
            };
            let raised = self.arcs[k] > now[k];
            let value = b(
                format!("{:.0}", self.arcs[k]),
                if raised { BLUE } else { score_tone(now[k]) },
            );
            let y = if k == 0 || k == 3 { y } else { y + tall - 2 };
            if k < 2 {
                right(f, i.right(), y, s(name, DIM));
                right(f, i.right(), y + 1, value);
            } else {
                put(f, i.x, y, s(name, DIM));
                put(f, i.x, y + 1, value);
            }
        }
    }

    fn draw_path(&self, f: &mut Frame, area: Rect) {
        let Some(a) = &self.scan.assessment else {
            return;
        };
        let best = match &self.scan.facts {
            Some(facts) => {
                what_if(
                    facts,
                    &a.problems.iter().map(|p| p.issue).collect::<Vec<_>>(),
                )
                .grade
            }
            None => a.grade,
        };
        let title = if best < a.grade {
            format!("Path to {best}")
        } else {
            "What to improve".into()
        };
        let i = panel(f, area, &title, s("Space tries a fix", DIM));
        if a.problems.is_empty() {
            put(
                f,
                i.x,
                i.y + 1,
                Line::from(vec![
                    icon(CheckStatus::Pass),
                    b("Nothing needs fixing.", PAPER),
                ]),
            );
            return;
        }
        let code_h = if i.height >= 14 { 6 } else { 3 };
        let pad = u16::from(i.height >= 13);
        let room = usize::from(i.height.saturating_sub(code_h + 4 + pad)).max(1);
        let first = window(self.row, a.problems.len(), room);
        let mut y = i.y + pad;
        for (k, p) in a.problems.iter().enumerate().skip(first).take(room) {
            let (on, tick) = (k == self.row, self.picked.contains(&p.issue));
            if on {
                highlight(f, i, y);
            }
            let mark = if p.status == CheckStatus::Pass {
                b("+ ", BLUE)
            } else {
                icon(p.status)
            };
            let title = if on {
                b(p.title.clone(), PAPER)
            } else {
                s(p.title.clone(), PAPER)
            };
            let tick = if tick {
                b("■ ", BLUE)
            } else {
                s("□ ", DIM)
            };
            put_in(
                f,
                Rect {
                    y,
                    width: i.width - 8,
                    ..i
                },
                Line::from(vec![tick, mark, title]),
            );
            let gain = if p.gain > 0 {
                format!("+{}", p.gain)
            } else {
                "advice".into()
            };
            let colour = if self.picked.contains(&p.issue) {
                BLUE
            } else {
                DIM
            };
            right(f, i.right(), y, s(gain, colour));
            y += 1;
        }
        if first + room < a.problems.len() {
            right(
                f,
                i.right(),
                y,
                s(format!("{} more ↓", a.problems.len() - first - room), BLUE),
            );
        }
        if let Some(p) = a.problems.get(self.row) {
            put_in(
                f,
                Rect {
                    y,
                    width: i.width - 9,
                    ..i
                },
                s(p.why.clone(), DIM),
            );
        }

        // From half marks up, where the difference is.
        let y = i.bottom() - code_h - 2;
        let cells = usize::from(i.width);
        let at = |v: f32| (cells as f32 * ((v - 40.0) / 60.0).clamp(0.02, 1.0)).round() as usize;
        let (now, then) = (a.score as f32, self.score.max(a.score as f32));
        let (n0, n1) = (at(now.min(self.score)), at(then).max(at(now)));
        let colour = tone(a.grade.status());
        put(
            f,
            i.x,
            y,
            Line::from(vec![
                s("━".repeat(n0), colour),
                s(
                    "━".repeat(n1.saturating_sub(n0)),
                    if self.picked.is_empty() { LINE } else { BLUE },
                ),
                s("─".repeat(cells.saturating_sub(n1)), LINE),
            ]),
        );
        let now = Line::from(vec![
            s("now ", DIM),
            b(format!("{} {}", a.grade, a.score), colour),
        ]);
        put(f, i.x, y + 1, now);
        if !self.picked.is_empty() {
            let n = self.picked.len();
            let grade = Grade::from_score(self.score.round() as u32);
            let text = format!("with {n} fix{} ", if n == 1 { "" } else { "es" });
            let then = b(format!("{grade} {:.0}", self.score), BLUE);
            right(f, i.right(), y + 1, Line::from(vec![s(text, DIM), then]));
        }

        let y = i.bottom() - code_h;
        fill(
            f,
            Rect {
                y,
                height: code_h,
                ..i
            },
            INK,
        );
        let mut names = Vec::new();
        let all = self.servers();
        // Without room for every name, start with the chosen one.
        let wide: usize = all.iter().map(|s| s.label().len() + 2).sum();
        let start = match wide > usize::from(i.width) {
            true => all.iter().position(|s| *s == self.server).unwrap_or(0),
            false => 0,
        };
        for &server in &all[start..] {
            let on = server == self.server;
            names.push(if on {
                chip(server.label(), BLUE)
            } else {
                s(format!(" {} ", server.label()), DIM)
            });
        }
        put_in(f, Rect { y, ..i }, Line::from(names));
        let mut lines = self.config();
        let room = usize::from(code_h - 1);
        // Without room for everything, the settings matter more than the notes.
        if lines.len() > room && lines.iter().any(|l| !l.starts_with('#')) {
            let all = lines.len();
            lines.retain(|l| !l.starts_with('#'));
            lines.truncate(room.saturating_sub(1));
            lines.push(format!("# y copies all {all} lines, with notes"));
        }
        if lines.is_empty() {
            let text = if self.picked.is_empty() {
                "Tick fixes and the settings for them build up here."
            } else {
                "No server setting can do this."
            };
            put_in(
                f,
                Rect {
                    x: i.x + 1,
                    y: y + 1,
                    width: i.width - 1,
                    height: 1,
                },
                s(text, DIM),
            );
        }
        for (k, line) in lines.into_iter().take(room).enumerate() {
            let at = Rect {
                x: i.x + 1,
                y: y + 1 + k as u16,
                width: i.width - 1,
                height: 1,
            };
            let code = match fixes::halves(&line) {
                _ if line.starts_with('#') => Line::from(s(line, DIM)),
                (_, "") => Line::from(s(line, PAPER)),
                (name, rest) => {
                    Line::from(vec![s(name.to_string(), BLUE), s(rest.to_string(), PAPER)])
                }
            };
            put_in(f, at, code);
        }
    }

    fn trust_note(&self) -> Line<'static> {
        let Some(t) = &self.scan.tls else {
            return Line::default();
        };
        match &t.trust {
            TrustStatus::Trusted => Line::from(vec![
                icon(CheckStatus::Pass),
                s("complete and trusted", DIM),
            ]),
            TrustStatus::Incomplete => Line::from(vec![
                icon(CheckStatus::Warning),
                s("a link is missing", PAPER),
            ]),
            other => Line::from(vec![icon(CheckStatus::Fail), s(other.to_string(), PAPER)]),
        }
    }

    /// Colour and share of life left
    fn life(c: &CertificateInfo) -> (f32, Color) {
        let left = c.days_until_expiry() as f32 / c.lifetime_days().max(1) as f32;
        let colour = if !c.is_time_valid() {
            FAIL
        } else if c.renewal_due() {
            WARN
        } else {
            PASS
        };
        (left, colour)
    }

    fn draw_chain_cards(&self, f: &mut Frame, area: Rect) {
        let i = panel(f, area, "Chain of trust", self.trust_note());
        let n = self.scan.chain.len().clamp(1, 3) as u16;
        let gap = 10;
        let w = (i.width - gap * (n - 1)) / n;
        for (k, c) in self.scan.chain.iter().take(3).enumerate() {
            let x = i.x + k as u16 * (w + gap);
            self.card(f, Rect::new(x, i.y + 1, w, 6), k, c, false);
            if k > 0 {
                mark(f, x - 9, i.y + 2);
            }
        }
    }

    fn card(&self, f: &mut Frame, area: Rect, k: usize, c: &CertificateInfo, lit: bool) {
        fill(f, area, RAISED);
        let (left, colour) = Self::life(c);
        for y in 0..area.height {
            put(
                f,
                area.x,
                area.y + y,
                b("▌", if lit { BLUE } else { colour }),
            );
        }
        let row = |y| Rect::new(area.x + 2, area.y + y, area.width - 3, 1);
        let kind = if k == 0 {
            "This server"
        } else {
            sections::chain_kind(k, c).label()
        };
        put_in(f, row(0), s(kind, DIM));
        put_in(f, row(1), b(c.subject_cn(), PAPER));
        put_in(
            f,
            row(2),
            s(format!("{}, {}", c.key_label(), c.signature_algorithm), DIM),
        );
        put_in(f, row(3), s(format!("Issued by {}", c.issuer_cn()), DIM));
        let cells = usize::from(area.width / 3);
        let mut line = bar(left, cells, colour);
        line.push(s(format!(" {}", lifetime(c)), PAPER));
        put_in(f, row(area.height - 1), Line::from(line));
    }

    fn draw_chain_rows(&self, f: &mut Frame, area: Rect) {
        let i = panel(f, area, "Chain of trust", self.trust_note());
        for (k, c) in self
            .scan
            .chain
            .iter()
            .take(usize::from(i.height))
            .enumerate()
        {
            let (left, colour) = Self::life(c);
            let lead = if k > 0 { "└─ " } else { "" };
            let name = format!("{lead}{}", c.subject_cn());
            let y = i.y + k as u16;
            let w = i.width / 2;
            put_in(f, Rect::new(i.x, y, w - 1, 1), s(name, PAPER));
            let mut line = bar(left, 14, colour);
            line.push(s(format!("  {}", lifetime(c)), DIM));
            put_in(f, Rect::new(i.x + w, y, i.width - w, 1), Line::from(line));
        }
    }

    fn draw_chain(&mut self, f: &mut Frame, body: Rect) {
        let half = if body.width >= 100 {
            body.width * 45 / 100
        } else {
            body.width / 2
        };
        let i = panel(
            f,
            Rect {
                width: half,
                ..body
            },
            "Chain of trust",
            self.trust_note(),
        );
        let (n, step) = (self.scan.chain.len(), 6);
        let first = window(
            self.link,
            n,
            usize::from(i.height.saturating_sub(1) / step).max(1),
        );
        let mut y = i.y + 1;
        for (k, c) in self.scan.chain.iter().enumerate().skip(first) {
            if y + 5 > i.bottom() {
                break;
            }
            self.card(f, Rect::new(i.x, y, i.width, 5), k, c, k == self.link);
            y += step;
        }
        // Servers leave the root out, because clients already have it.
        if let Some(last) = self.scan.chain.last().filter(|c| !c.is_self_signed)
            && self
                .scan
                .tls
                .as_ref()
                .is_some_and(|t| t.trust == TrustStatus::Trusted)
            && y < i.bottom()
        {
            let line = Line::from(vec![
                b("↳ ", BLUE),
                s(last.issuer_cn(), PAPER),
                s(", already on clients", DIM),
            ]);
            put_in(f, Rect { y, ..i }, line);
        }
        let area = Rect {
            x: half + 1,
            width: body.width - half - 1,
            ..body
        };
        let i = panel(f, area, "Details", s("↑↓ chooses", DIM));
        let Some(c) = self.scan.chain.get(self.link) else {
            return;
        };
        let detail = DetailSection::key_value(None, sections::certificate_details(c));
        let r = TestResult::new("", CheckStatus::Pass, "").with_detail(detail);
        let area = Rect {
            y: i.y + 1,
            height: i.height - 1,
            ..i
        };
        scrolled(f, area, &doc::lines(&r, usize::from(area.width)), 0);
    }

    fn draw_protocols(&mut self, f: &mut Frame, body: Rect) {
        let Some(t) = &self.scan.tls else { return };
        let half = body.width * 52 / 100;
        let i = panel(
            f,
            Rect {
                width: half,
                ..body
            },
            "Versions",
            s("newest first", DIM),
        );
        let step = if i.height >= 20 { 2 } else { 1 };
        let mut y = i.y + 1;
        for p in &t.supported_protocols {
            let (colour, note) = match (p.supported, p.protocol.is_secure()) {
                (true, true) => (Some(PASS), "On"),
                (true, false) => (Some(FAIL), "On, but should be off"),
                (false, true) if p.protocol == TlsProtocol::Tls13 => {
                    (Some(WARN), "Off, but should be on")
                }
                (false, true) => (None, "Off"),
                (false, false) => (None, "Off, as it should be"),
            };
            let name = format!("{:<8}", p.protocol.to_string());
            let tag = match colour {
                Some(c) => chip(name, c),
                None => s(format!(" {name} "), DIM),
            };
            let n = t
                .cipher_suites
                .iter()
                .filter(|c| c.versions.contains(&p.protocol))
                .count();
            put(
                f,
                i.x,
                y,
                Line::from(vec![
                    tag,
                    s(
                        format!("  {note}"),
                        if colour.is_some() { PAPER } else { DIM },
                    ),
                ]),
            );
            if n > 0 {
                right(
                    f,
                    i.right(),
                    y,
                    s(format!("{n} cipher{}", if n == 1 { "" } else { "s" }), DIM),
                );
            }
            y += step;
        }
        y += 1;
        put(f, i.x, y, b("Key exchange", BLUE));
        y += 1;
        for g in &t.key_groups {
            if y + 4 >= i.bottom() {
                break;
            }
            let used = t.negotiated_group.as_ref() == Some(&g.name);
            let mut l = vec![icon(CheckStatus::Pass), s(g.name.clone(), PAPER)];
            if g.post_quantum {
                l.push(s("  post-quantum", BLUE));
            }
            if used {
                l.push(s("  used", DIM));
            }
            put(f, i.x, y, Line::from(l));
            y += 1;
        }
        if let Some(bits) = t.dh_bits {
            put(
                f,
                i.x,
                y,
                Line::from(s(format!("  Diffie-Hellman prime of {bits} bits"), DIM)),
            );
            y += 1;
        }
        let renegotiation = match t.secure_renegotiation {
            Some(true) => (CheckStatus::Pass, "Renegotiation is safe"),
            Some(false) => (CheckStatus::Fail, "Renegotiation is unsafe"),
            None => (CheckStatus::Pass, "No renegotiation, as TLS 1.3 has none"),
        };
        let compression = match t.compression {
            false => (CheckStatus::Pass, "No compression"),
            true => (CheckStatus::Fail, "Compression is on, which leaks secrets"),
        };
        y = (y + 1).min(i.bottom().saturating_sub(2));
        for (status, text) in [renegotiation, compression] {
            put_in(
                f,
                Rect { y, ..i },
                Line::from(vec![icon(status), s(text, PAPER)]),
            );
            y += 1;
        }

        let area = Rect {
            x: half + 1,
            width: body.width - half - 1,
            ..body
        };
        let able = self
            .scan
            .clients
            .iter()
            .filter(|c| c.agreed.is_some())
            .count();
        let note = Line::from(vec![
            b(able.to_string(), PAPER),
            s(format!(" of {}", self.scan.clients.len()), DIM),
        ]);
        let i = panel(f, area, "Who can connect", note);
        let lines: Vec<Line> = self.scan.clients.iter().map(client_line).collect();
        let area = Rect {
            y: i.y + 1,
            height: i.height - 1,
            ..i
        };
        self.scroll = scrolled(f, area, &lines, self.scroll);
    }

    fn draw_ciphers(&mut self, f: &mut Frame, body: Rect) {
        let wide = body.width >= 110;
        let half = if wide {
            body.width * 60 / 100
        } else {
            body.width
        };
        let versions = [
            TlsProtocol::Tls13,
            TlsProtocol::Tls12,
            TlsProtocol::Tls11,
            TlsProtocol::Tls10,
        ];
        let order = match self.scan.tls.as_ref().and_then(|t| t.server_cipher_order) {
            Some(false) => "the client chooses",
            _ => "in the server's order",
        };
        let height = if wide {
            body.height
        } else {
            body.height * 60 / 100
        };
        let i = panel(
            f,
            Rect {
                width: half,
                height,
                ..body
            },
            "What the server accepts",
            s(order, DIM),
        );
        let col = 7;
        let x0 = i.right() - 4 * col;
        for (k, v) in versions.iter().enumerate() {
            put(
                f,
                x0 + k as u16 * col,
                i.y,
                s(format!("  {}", v.to_string().replace("TLS ", "")), DIM),
            );
        }
        let suites = self.suites();
        let room = usize::from(i.height.saturating_sub(2));
        let first = window(self.suite, suites.len(), room);
        for (n, c) in suites.iter().enumerate().skip(first).take(room) {
            let y = i.y + 1 + (n - first) as u16;
            let gone = self.dropped.contains(&c.id);
            if n == self.suite {
                highlight(f, i, y);
            }
            let name = c.short_name();
            let text = if gone {
                s(format!("□ {name}"), DIM)
            } else {
                s(format!("■ {name}"), PAPER)
            };
            put_in(f, Rect::new(i.x, y, x0 - i.x - 1, 1), text);
            for (k, v) in versions.iter().enumerate() {
                let x = x0 + k as u16 * col;
                let colour = match c.strength {
                    _ if !v.is_secure() => FAIL,
                    Strength::Strong => PASS,
                    Strength::Weak => WARN,
                    Strength::Insecure => FAIL,
                };
                if c.versions.contains(v) {
                    let word = if colour == PASS {
                        " ok "
                    } else if colour == WARN {
                        "weak"
                    } else {
                        "bad "
                    };
                    put(
                        f,
                        x,
                        y,
                        if gone {
                            s(format!(" {word}"), DIM)
                        } else {
                            chip(word, colour)
                        },
                    );
                } else {
                    put(f, x + 2, y, s("·", LINE));
                }
            }
        }
        if suites.is_empty() {
            put(f, i.x, i.y + 1, s("Every accepted cipher is strong.", DIM));
        }
        let picked = suites.get(self.suite).map(|c| c.id);
        let Some(id) = picked else { return };

        let (x, w, y) = if wide {
            (half + 1, body.width - half - 1, body.y)
        } else {
            (0, body.width, i.bottom() + 1)
        };
        let rest = body.bottom().saturating_sub(y);
        let parts_h = if wide { 8 } else { 0 };
        if wide {
            self.draw_anatomy(f, Rect::new(x, y, w, parts_h), id);
        }
        let at = if wide { y + parts_h + 1 } else { y };
        self.draw_loss(f, Rect::new(x, at, w, rest.saturating_sub(at - y)), id);
    }

    /// What a suite is made of, and how good each part is
    fn draw_anatomy(&self, f: &mut Frame, area: Rect, id: u16) {
        let d = suites::describe(id);
        let i = panel(f, area, "Anatomy", s(format!("0x{id:04X}"), DIM));
        let kex = match d.key_exchange {
            "RSA" => (WARN, "a leaked key opens old traffic"),
            "DH" | "ECDH" | "Unknown" => (FAIL, "nobody is proven"),
            _ => (PASS, "forward secret"),
        };
        let auth = if d.authentication == "None" {
            (FAIL, "anyone can answer")
        } else {
            (PASS, "proves who answers")
        };
        let cipher = match d.bits {
            _ if d.encryption.contains("CBC") && d.bits >= 128 => (WARN, "padding attacks"),
            128.. if !d.encryption.contains("RC4") => (PASS, "good"),
            0 => (FAIL, "not encrypted"),
            _ => (FAIL, "broken"),
        };
        let mac = match d.mac {
            "AEAD" => (PASS, "built into the cipher"),
            "SHA-1" => (WARN, "SHA-1, retired"),
            "MD5" | "Unknown" => (FAIL, "broken"),
            _ => (PASS, "good"),
        };
        let rows = [
            (d.key_exchange, "Key exchange", kex),
            (d.authentication, "Identity", auth),
            (d.encryption, "Encryption", cipher),
            (d.mac, "Integrity", mac),
        ];
        for (k, (part, what, (colour, note))) in rows.into_iter().enumerate() {
            let y = i.y + 1 + k as u16 + if k > 0 && i.height > 8 { k as u16 } else { 0 };
            put(f, i.x, y, s(format!("{what:<14}"), DIM));
            put(f, i.x + 14, y, chip(part, colour));
            let x = i.x + 14 + part.len() as u16 + 3;
            put_in(
                f,
                Rect::new(x, y, i.right().saturating_sub(x), 1),
                s(note, PAPER),
            );
        }
        let bits = Line::from(vec![
            s("Strength      ", DIM),
            s(format!("{} bits", d.bits), PAPER),
        ]);
        put(f, i.x, i.bottom() - 2, bits);
    }

    /// Who could not connect without some suites
    fn draw_loss(&self, f: &mut Frame, area: Rect, id: u16) {
        let Some(facts) = &self.scan.facts else {
            return;
        };
        let mut without = self.dropped.clone();
        if without.is_empty() {
            without.push(id);
        }
        let n = without.len();
        let title = match (self.dropped.is_empty(), n) {
            (true, _) => "If you drop it".to_string(),
            (_, 1) => "Without that one".to_string(),
            _ => format!("Without those {n}"),
        };
        let kept: Vec<_> = facts
            .suites
            .iter()
            .filter(|s| !without.contains(&s.0))
            .cloned()
            .collect();
        let lost = clients::cut_off(&facts.suites, &kept);
        let left = clients::simulate(&kept)
            .iter()
            .filter(|c| c.agreed.is_some())
            .count();
        let i = panel(
            f,
            area,
            &title,
            s(
                format!("{left} of {} connect", self.scan.clients.len()),
                DIM,
            ),
        );
        if i.height < 3 {
            return;
        }
        let mut line = bar(
            left as f32 / self.scan.clients.len().max(1) as f32,
            usize::from(i.width),
            PASS,
        );
        line[1] = s(line[1].content.to_string(), FAIL);
        put(f, i.x, i.y + 1, Line::from(line));
        if lost.is_empty() {
            let text = Line::from(vec![
                icon(CheckStatus::Pass),
                s("Nobody loses access.", PAPER),
            ]);
            put_in(f, Rect { y: i.y + 3, ..i }, text);
        }
        for (k, c) in lost.iter().take(usize::from(i.height - 3)).enumerate() {
            let text = Line::from(vec![icon(CheckStatus::Fail), s(c.client.clone(), PAPER)]);
            put_in(
                f,
                Rect {
                    y: i.y + 3 + k as u16,
                    ..i
                },
                text,
            );
        }
    }

    fn draw_certificate(&mut self, f: &mut Frame, body: Rect) {
        let Some(c) = self.scan.certificate().cloned() else {
            return;
        };
        let (left, colour) = Self::life(&c);
        let i = panel(
            f,
            Rect { height: 5, ..body },
            "Lifetime",
            b(sections::days_left(&c), colour),
        );
        let cells = usize::from(i.width);
        let gone = ((cells as f32 * (1.0 - left.clamp(0.0, 1.0))) as usize).min(cells);
        let window = c.renewal_window_days() as f32 / c.lifetime_days().max(1) as f32;
        let window = ((cells as f32 * window) as usize).min(cells - gone);
        let line = vec![
            s("━".repeat(gone), LINE),
            s("█".repeat(cells - gone - window), colour),
            s("▒".repeat(window), colour),
        ];
        put(f, i.x, i.y + 1, Line::from(line));
        put(f, i.x, i.y + 2, s(sections::date(c.not_before), DIM));
        right(
            f,
            i.right(),
            i.y + 2,
            s(
                format!("▒ renew here   {}", sections::date(c.not_after)),
                DIM,
            ),
        );

        let below = Rect {
            y: body.y + 6,
            height: body.height - 6,
            ..body
        };
        let w = below.width * 62 / 100;
        let i = panel(f, Rect { width: w, ..below }, "Details", s("", DIM));
        let area = Rect {
            y: i.y + 1,
            height: i.height - 1,
            ..i
        };
        if let Some(mut r) = sections::certificate(&self.scan) {
            r.summary.clear();
            // The names and the chain have their own places.
            let addresses = Some("Certificate on each address".to_string());
            r.details.retain(|d| match d {
                DetailSection::KeyValue { title, .. } => title.is_none(),
                DetailSection::Table { title, .. } => *title == addresses,
                _ => false,
            });
            self.scroll = scrolled(
                f,
                area,
                &doc::lines(&r, usize::from(area.width)),
                self.scroll,
            );
        }
        let area = Rect {
            x: w + 1,
            width: below.width - w - 1,
            ..below
        };
        let i = panel(f, area, "Names", s(c.san.len().to_string(), DIM));
        let room = usize::from(i.height.saturating_sub(1));
        let host = &self.scan.target.host;
        // The name that covers this host goes first.
        let covers = |n: &&String| {
            CertificateInfo {
                san: vec![(*n).clone()],
                ..c.clone()
            }
            .matches_hostname(host)
        };
        let (yes, no): (Vec<&String>, Vec<&String>) = c.san.iter().partition(covers);
        let total = c.san.len();
        for (k, name) in yes.iter().chain(&no).take(room).enumerate() {
            let y = i.y + 1 + k as u16;
            if k + 1 == room && total > room {
                put(f, i.x, y, s(format!("and {} more", total - k), DIM));
                break;
            }
            let lead = if k < yes.len() {
                icon(CheckStatus::Pass)
            } else {
                s("  ", DIM)
            };
            put_in(
                f,
                Rect { y, ..i },
                Line::from(vec![lead, s(name.to_string(), PAPER)]),
            );
        }
    }
}

fn client_line(c: &clients::Outcome) -> Line<'static> {
    let name = format!("{:<30}", c.client);
    match &c.agreed {
        Some((v, _)) => {
            let status = if v.is_secure() {
                CheckStatus::Pass
            } else {
                CheckStatus::Warning
            };
            Line::from(vec![icon(status), s(name, PAPER), s(v.to_string(), DIM)])
        }
        None => {
            let why = c.reason.clone().unwrap_or_default();
            Line::from(vec![icon(CheckStatus::Fail), s(name, DIM), s(why, DIM)])
        }
    }
}

/// "61 days left", or years when there are many
fn lifetime(c: &CertificateInfo) -> String {
    match c.days_until_expiry() {
        d @ 730.. => format!("{:.0} years left", d as f32 / 365.25),
        _ => sections::days_left(c),
    }
}
