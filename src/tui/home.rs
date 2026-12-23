//! The first screen: a box for a target, recent results, and where to start

use super::draw::*;
use super::files::Form;
use super::input::Input;
use super::overlay::Command;
use super::{App, Screen, grade_or_dash, life_colour};
use crate::brand;
use crate::models::CheckStatus;
use crate::runner::Target;
use crate::store::{Snapshot, Store};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::Line;
use std::path::Path;

pub const KEYS: &[(&str, &str)] = &[
    ("Enter", "check"),
    ("↑↓", "choose below"),
    ("→", "complete"),
    ("Ctrl+C", "quit"),
];

const RECENT: usize = 6;
const HINT: &str = "host name, URL, IP address or certificate file";

#[derive(Default)]
pub struct Home {
    pub input: Input,
    recent: Vec<Snapshot>,
    /// Column and row, when something under the box is selected
    pick: Option<(usize, usize)>,
}

const START: [(&str, Command); 6] = [
    ("Check the whole watchlist", Command::RescanAll),
    ("Troubleshoot DNS", Command::Go(Screen::Dns)),
    ("Inspect a certificate file", Command::Form(Form::Inspect)),
    ("Match a certificate and key", Command::Form(Form::Pair)),
    ("Convert PEM, DER or PKCS#12", Command::Form(Form::Convert)),
    (
        "Make a key, CSR or certificate",
        Command::Form(Form::Create),
    ),
];

impl Home {
    /// The latest result for each host, newest first
    pub fn recent(&mut self, store: &Store) {
        self.recent.clear();
        for snap in store.history(None) {
            if !self.recent.iter().any(|r| r.target == snap.target) {
                self.recent.push(snap);
            }
            if self.recent.len() == RECENT {
                break;
            }
        }
    }

    /// The rest of a host checked before that starts with what was typed
    fn ending(&self) -> String {
        let text = self.input.text();
        if text.is_empty() || !self.input.at_end() {
            return String::new();
        }
        let found = self
            .recent
            .iter()
            .find_map(|r| r.target.strip_prefix(&text));
        found.unwrap_or("").to_string()
    }

    fn rows(&self, column: usize) -> usize {
        if column == 0 {
            self.recent.len()
        } else {
            START.len()
        }
    }
}

impl App {
    pub(super) fn home_key(&mut self, k: KeyEvent) {
        let home = &mut self.home;
        match (k.code, home.pick) {
            (KeyCode::Enter, Some((0, row))) => {
                if let Ok(t) = Target::parse(&home.recent[row].target) {
                    self.check(t);
                }
            }
            (KeyCode::Enter, Some((_, row))) => self.command(START[row].1.clone()),
            (KeyCode::Enter, None) => self.submit(),
            (KeyCode::Down, None) => {
                home.pick = Some((usize::from(home.recent.is_empty()), 0));
            }
            (KeyCode::Down, Some((c, r))) => home.pick = Some((c, (r + 1).min(home.rows(c) - 1))),
            (KeyCode::Up, Some((_, 0))) | (KeyCode::Esc, Some(_)) => home.pick = None,
            (KeyCode::Up, Some((c, r))) => home.pick = Some((c, r - 1)),
            (KeyCode::Left | KeyCode::Right, Some((c, r))) => {
                let to = if k.code == KeyCode::Left { 0 } else { 1 };
                let rows = home.rows(to);
                home.pick = Some(if rows == 0 {
                    (c, r)
                } else {
                    (to, r.min(rows - 1))
                });
            }
            (KeyCode::Right, None) if !home.ending().is_empty() => {
                let end = home.ending();
                home.input.insert(&end);
            }
            (KeyCode::Esc, None) if !home.input.is_empty() => home.input.clear(),
            (KeyCode::Esc, None) if self.report.is_some() => self.show(Screen::Report),
            _ => {
                if home.input.key(k) {
                    home.pick = None;
                }
            }
        }
    }

    fn submit(&mut self) {
        let text = self.home.input.text();
        let text = text.trim();
        if text.is_empty() {
            return;
        }
        // Something typed that is a file here is meant as a file.
        if Path::new(text).is_file() {
            self.files.inspect(text);
            self.show(Screen::Files);
            self.run_form();
            self.home.input.clear();
            return;
        }
        match Target::parse(text) {
            Ok(t) => {
                self.home.input.clear();
                self.check(t);
            }
            Err(e) => self.say(CheckStatus::Fail, e),
        }
    }

    pub(super) fn draw_home(&mut self, f: &mut Frame, body: Rect, t: f32) {
        let w = body.width;
        // The two halves of the mark slide in and clasp, then the name appears.
        let rows: Vec<&str> = brand::LOCKUP.lines().collect();
        let size = rows[0].len();
        let left = (usize::from(w).saturating_sub(size) / 2) as i32;
        let roomy = body.height >= 26;
        let top = body.y + if roomy { 2 } else { 0 };
        let open = ((1.0 - ease(t / 0.45)) * 30.0).round() as i32;
        let mut p = Pixels::new(usize::from(w), 7);
        p.picture(&rows, (left - open, 0), 1, |c| (c == 'A').then_some(PAPER));
        p.picture(&rows, (left + open, 0), 1, |c| (c == 'B').then_some(BLUE));
        let shown = seg(t, 0.4, 0.8);
        if shown > 0.0 {
            p.picture(&rows, (left, 0), 1, |c| {
                (c == 'W').then_some(mix(INK, PAPER, shown))
            });
        }
        p.draw(f, 0, top);

        let y = top + if roomy { 7 } else { 5 };
        let size = 76.min(w - 4);
        let x = (w - size) / 2;
        let focused = self.home.pick.is_none();
        fill(f, Rect::new(x, y, size, 3), RAISED);
        for dy in 0..3 {
            put(f, x, y + dy, b("▌", if focused { BLUE } else { LINE }));
        }
        let ending = self.home.ending();
        let ghost = if self.home.input.is_empty() {
            HINT
        } else {
            &ending
        };
        let line = self.home.input.line(ghost, focused, usize::from(size - 6));
        put_in(f, Rect::new(x + 3, y + 1, size - 5, 1), line);

        let y = y + if roomy { 5 } else { 4 };
        let room = Rect::new(2, y, w - 4, body.bottom().saturating_sub(y));
        let split = room.width * 58 / 100;
        let wide = w >= 100;
        let left = Rect {
            width: if wide { split } else { room.width / 2 },
            ..room
        };
        let right_side = Rect::new(
            left.right() + 1,
            y,
            room.width - left.width - 1,
            room.height,
        );
        let gap = if room.height >= 13 { 2 } else { 1 };
        let tall = |n: usize| (n as u16 * gap + 1).max(4).min(room.height);

        let height = tall(RECENT.max(START.len()));
        let inside = panel(
            f,
            Rect { height, ..left },
            "Recent",
            s(if wide { "days left" } else { "" }, DIM),
        );
        if self.home.recent.is_empty() {
            put_in(
                f,
                Rect {
                    y: inside.y + 1,
                    ..inside
                },
                s("Hosts you check appear here.", DIM),
            );
        }
        for (i, r) in self.home.recent.iter().enumerate() {
            let y = inside.y + i as u16 * gap + (gap - 1);
            if y >= inside.bottom() {
                break;
            }
            if self.home.pick == Some((0, i)) {
                highlight(f, inside, y);
            }
            let days = r.days_left();
            let name = usize::from(inside.width).saturating_sub(if wide { 32 } else { 11 });
            put(f, inside.x, y, s(cut(&r.target, name), PAPER));
            let x = inside.x + name as u16 + 1;
            put(f, x, y, grade_or_dash(Some(r.grade)));
            if wide {
                let days = days.unwrap_or(0);
                let on = days as f32 / 90.0 * ease(seg(t, 0.3, 1.0));
                put(f, x + 6, y, Line::from(bar(on, 18, life_colour(days))));
            }
            let text = days.map_or("-".into(), |d| d.to_string());
            right(f, inside.right(), y, s(text, days.map_or(DIM, life_colour)));
        }

        let inside = panel(
            f,
            Rect {
                height,
                ..right_side
            },
            "Start with",
            s("", DIM),
        );
        for (i, (name, _)) in START.iter().enumerate() {
            let y = inside.y + i as u16 * gap + (gap - 1);
            if y >= inside.bottom() {
                break;
            }
            let on = self.home.pick == Some((1, i));
            if on {
                highlight(f, inside, y);
            }
            let text = if on { b(*name, PAPER) } else { s(*name, PAPER) };
            put_in(
                f,
                Rect {
                    y,
                    height: 1,
                    ..inside
                },
                Line::from(vec![s("→ ", BLUE), text]),
            );
        }
    }
}
