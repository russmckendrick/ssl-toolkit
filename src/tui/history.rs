//! Past results, and two results side by side

use super::draw::*;
use super::{App, Screen, grade_or_dash, life_colour};
use crate::models::CheckStatus;
use crate::runner::{self, Target};
use crate::store::{self, Row, Snapshot, Store};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::Line;
use std::sync::Arc;

pub const KEYS: &[(&str, &str)] = &[
    ("↑↓", "choose"),
    ("Enter", "check again"),
    ("f", "only this host"),
];
pub const COMPARE_KEYS: &[(&str, &str)] = &[("Esc", "back")];

#[derive(Default)]
pub struct History {
    all: Vec<Snapshot>,
    row: usize,
    only: Option<String>,
}

pub struct Compare {
    left: Snapshot,
    other: Target,
    pub right: Option<Snapshot>,
}

impl History {
    pub fn load(&mut self, store: &Store) {
        self.all = store.history(None);
        self.row = 0;
    }

    fn shown(&self) -> Vec<&Snapshot> {
        self.all
            .iter()
            .filter(|s| self.only.as_ref().is_none_or(|o| s.target == *o))
            .collect()
    }
}

impl App {
    pub(super) fn history_key(&mut self, k: KeyEvent) {
        let last = self.history.shown().len().saturating_sub(1);
        let picked = self
            .history
            .shown()
            .get(self.history.row)
            .map(|s| s.target.clone());
        let h = &mut self.history;
        match k.code {
            KeyCode::Down | KeyCode::Char('j') => h.row = (h.row + 1).min(last),
            KeyCode::Up | KeyCode::Char('k') => h.row = h.row.saturating_sub(1),
            KeyCode::PageDown => h.row = (h.row + 10).min(last),
            KeyCode::PageUp => h.row = h.row.saturating_sub(10),
            KeyCode::Home | KeyCode::Char('g') => h.row = 0,
            KeyCode::End | KeyCode::Char('G') => h.row = last,
            KeyCode::Char('f') => {
                h.only = if h.only.is_some() { None } else { picked };
                h.row = 0;
            }
            KeyCode::Esc if h.only.is_some() => h.only = None,
            KeyCode::Enter => {
                if let Some(Ok(t)) = picked.map(|p| Target::parse(&p)) {
                    self.check(t);
                }
            }
            _ => {}
        }
    }

    pub(super) fn draw_history(&mut self, f: &mut Frame, body: Rect) {
        let h = &self.history;
        let shown = h.shown();
        let wide = body.width >= 100;
        let w = if wide {
            body.width * 48 / 100
        } else {
            body.width
        };
        let title = h
            .only
            .as_ref()
            .map_or("Every check".into(), |o| format!("Only {o}"));
        let count = format!(
            "{} result{}",
            shown.len(),
            if shown.len() == 1 { "" } else { "s" }
        );
        let i = panel(f, Rect { width: w, ..body }, &title, s(count, DIM));
        if shown.is_empty() {
            put(
                f,
                i.x,
                i.y + 1,
                s("Checks you run are kept here, on this computer only.", DIM),
            );
            return;
        }
        let room = usize::from(i.height.saturating_sub(1));
        let first = window(h.row, shown.len(), room);
        for (n, snap) in shown.iter().enumerate().skip(first).take(room) {
            let y = i.y + 1 + (n - first) as u16;
            let on = n == h.row;
            if on {
                highlight(f, i, y);
            }
            let when = snap
                .at
                .with_timezone(&chrono::Local)
                .format("%-d %b %H:%M")
                .to_string();
            put(
                f,
                i.x,
                y,
                Line::from(vec![
                    s(format!("{when:<14}"), DIM),
                    grade_or_dash(Some(snap.grade)),
                ]),
            );
            let at = Rect::new(i.x + 20, y, i.width.saturating_sub(25), 1);
            put_in(
                f,
                at,
                if on {
                    b(snap.target.clone(), PAPER)
                } else {
                    s(snap.target.clone(), PAPER)
                },
            );
            if let Some(d) = snap.days_left() {
                right(f, i.right(), y, s(format!("{d}d"), life_colour(d)));
            }
        }
        if !wide {
            return;
        }
        let Some(new) = shown.get(h.row) else { return };
        let area = Rect {
            x: w + 1,
            width: body.width - w - 1,
            ..body
        };
        let earlier = h
            .all
            .iter()
            .filter(|s| s.target == new.target && s.at < new.at)
            .max_by_key(|s| s.at);
        match earlier {
            Some(old) => {
                let when = |s: &Snapshot| {
                    s.at.with_timezone(&chrono::Local)
                        .format("%-d %b %H:%M")
                        .to_string()
                };
                let rows = store::compare(old, new);
                draw_rows(f, area, "What changed", &when(old), &when(new), &rows);
            }
            None => {
                let i = panel(f, area, &new.target, s("first check", DIM));
                for (k, r) in store::compare(new, new).iter().enumerate() {
                    let line = Line::from(vec![
                        s(format!("{:<14}", r.label), DIM),
                        s(r.left.clone(), PAPER),
                    ]);
                    put_in(
                        f,
                        Rect {
                            y: i.y + 1 + k as u16,
                            ..i
                        },
                        line,
                    );
                }
            }
        }
    }

    /// Check another host to set beside the current result
    pub(super) fn compare_with(&mut self, other: Target) {
        let Some(r) = &self.report else { return };
        self.compare = Some(Compare {
            left: Snapshot::from(&r.scan),
            other: other.clone(),
            right: None,
        });
        self.job += 1;
        let (job, options) = (self.job, self.options.clone());
        self.show(Screen::Compare);
        self.start(async move {
            let scan = runner::run(other, options, Arc::new(|_| ())).await;
            super::Msg::Compared(job, Box::new(scan))
        });
    }

    pub(super) fn compare_key(&mut self, k: KeyEvent) {
        if k.code == KeyCode::Esc {
            self.job += 1;
            self.show(if self.report.is_some() {
                Screen::Report
            } else {
                Screen::History
            });
        }
    }

    pub(super) fn draw_compare(&mut self, f: &mut Frame, body: Rect) {
        let Some(c) = &self.compare else { return };
        let Some(right_side) = &c.right else {
            let i = panel(f, body, "Side by side", s("", DIM));
            let dots = ".".repeat((self.since.elapsed().as_millis() / 250 % 4) as usize);
            put(
                f,
                i.x,
                i.y + 1,
                b(format!("Checking {}{dots}", c.other.label()), BLUE),
            );
            return;
        };
        let rows = store::compare(&c.left, right_side);
        draw_rows(
            f,
            body,
            "Side by side",
            &c.left.target,
            &right_side.target,
            &rows,
        );
    }
}

fn draw_rows(f: &mut Frame, area: Rect, title: &str, left: &str, right_name: &str, rows: &[Row]) {
    let different = rows.iter().filter(|r| !r.same).count();
    let note = match different {
        0 => Line::from(vec![icon(CheckStatus::Pass), s("the same", DIM)]),
        n => Line::from(b(format!("{n} different"), WARN)),
    };
    let i = panel(f, area, title, note);
    let names = 16;
    let half = i.width.saturating_sub(names) / 2;
    let cells = |y: u16| {
        (
            Rect::new(i.x + names, y, half.saturating_sub(1), 1),
            Rect::new(i.x + names + half, y, half, 1),
        )
    };
    let (a, z) = cells(i.y + 1);
    put_in(f, a, b(left.to_string(), PAPER));
    put_in(f, z, b(right_name.to_string(), BLUE));
    let step = if usize::from(i.height) > rows.len() * 2 + 3 {
        2
    } else {
        1
    };
    for (k, r) in rows.iter().enumerate() {
        let y = i.y + 3 + k as u16 * step;
        if y >= i.bottom() {
            break;
        }
        let lead = if r.same {
            s("  ", DIM)
        } else {
            b("≠ ", WARN)
        };
        put(f, i.x, y, Line::from(vec![lead, s(r.label.clone(), DIM)]));
        let (a, z) = cells(y);
        put_in(f, a, s(r.left.clone(), if r.same { DIM } else { PAPER }));
        put_in(f, z, s(r.right.clone(), if r.same { DIM } else { PAPER }));
    }
}
