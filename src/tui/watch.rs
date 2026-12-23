//! The watchlist: when every certificate runs out, and what needs doing

use super::draw::*;
use super::overlay::{Ask, Overlay};
use super::{App, grade_or_dash, life_colour};
use crate::models::{CheckStatus, Grade};
use crate::runner::{self, Target};
use crate::store::{self, Snapshot, Store};
use chrono::Datelike;
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::Line;
use std::sync::Arc;
use tokio::sync::Semaphore;

pub const KEYS: &[(&str, &str)] = &[
    ("Enter", "check"),
    ("r", "check all"),
    ("a", "add"),
    ("x", "remove"),
    ("z", "zoom"),
    ("o", "order"),
];

/// How many hosts to check at once
const TOGETHER: usize = 4;

struct Row {
    target: Target,
    /// Newest first
    past: Vec<Snapshot>,
    busy: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Order {
    #[default]
    Expiry,
    Grade,
    Name,
}

pub struct Watch {
    rows: Vec<Row>,
    row: usize,
    days: i64,
    order: Order,
}

impl Default for Watch {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            row: 0,
            days: 90,
            order: Order::default(),
        }
    }
}

impl Watch {
    pub fn load(&mut self, store: &Store) {
        let busy: Vec<Target> = self
            .rows
            .iter()
            .filter(|r| r.busy)
            .map(|r| r.target.clone())
            .collect();
        let history = store.history(None);
        self.rows = store
            .watchlist()
            .into_iter()
            .map(|target| {
                let label = target.label();
                let past = history
                    .iter()
                    .filter(|s| s.target == label)
                    .take(8)
                    .cloned()
                    .collect();
                Row {
                    busy: busy.contains(&target),
                    target,
                    past,
                }
            })
            .collect();
        self.sort();
    }

    fn sort(&mut self) {
        match self.order {
            // Hosts with no certificate need attention as much as expired ones.
            Order::Expiry => self.rows.sort_by_key(|r| r.past.first().map(|s| s.expires)),
            Order::Grade => {
                self.rows
                    .sort_by_key(|r| std::cmp::Reverse(r.past.first().map(|s| s.grade)));
            }
            Order::Name => self.rows.sort_by_key(|r| r.target.label()),
        }
        self.row = self.row.min(self.rows.len().saturating_sub(1));
    }

    pub fn busy(&self) -> bool {
        self.rows.iter().any(|r| r.busy)
    }

    pub fn finish(&mut self, snap: Snapshot) {
        if let Some(r) = self
            .rows
            .iter_mut()
            .find(|r| r.target.label() == snap.target)
        {
            r.busy = false;
            r.past.insert(0, snap);
            r.past.truncate(8);
        }
        if !self.busy() {
            self.sort();
        }
    }

    pub fn note(&self) -> Line<'static> {
        let left = self.rows.iter().filter(|r| r.busy).count();
        let n = self.rows.len();
        Line::from(match left {
            0 => s(format!("{n} host{} ", if n == 1 { "" } else { "s" }), DIM),
            _ => b(format!("{} of {n} checked ", n - left), BLUE),
        })
    }

    /// Hosts with something to do, worst first
    fn needs(&self) -> Vec<(CheckStatus, String, String)> {
        let mut out = Vec::new();
        for r in &self.rows {
            let Some(s) = r.past.first() else { continue };
            let worse = r.past.get(1).is_some_and(|p| p.grade < s.grade);
            let (status, text) = match (&s.error, s.days_left()) {
                (Some(e), _) => (CheckStatus::Fail, e.clone()),
                (_, Some(..0)) => (CheckStatus::Fail, "expired, visitors are blocked".into()),
                (_, Some(d @ 0..14)) => (
                    CheckStatus::Warning,
                    format!("{d} days left, check renewal"),
                ),
                _ if s.grade == Grade::F => (CheckStatus::Fail, "graded F".into()),
                _ if worse => (
                    CheckStatus::Warning,
                    format!("fell from {} to {}", r.past[1].grade, s.grade),
                ),
                _ => continue,
            };
            out.push((status, r.target.label(), text));
        }
        out.sort_by_key(|n| n.0 != CheckStatus::Fail);
        out
    }
}

impl App {
    pub(super) fn watch_key(&mut self, k: KeyEvent) {
        let w = &mut self.watch;
        let last = w.rows.len().saturating_sub(1);
        match k.code {
            KeyCode::Down | KeyCode::Char('j') => w.row = (w.row + 1).min(last),
            KeyCode::Up | KeyCode::Char('k') => w.row = w.row.saturating_sub(1),
            KeyCode::Home | KeyCode::Char('g') => w.row = 0,
            KeyCode::End | KeyCode::Char('G') => w.row = last,
            KeyCode::Char('z') => {
                w.days = match w.days {
                    30 => 90,
                    90 => 365,
                    _ => 30,
                }
            }
            KeyCode::Char('o') => {
                w.order = match w.order {
                    Order::Expiry => Order::Grade,
                    Order::Grade => Order::Name,
                    Order::Name => Order::Expiry,
                };
                w.sort();
            }
            KeyCode::Enter => {
                if let Some(t) = w.rows.get(w.row).map(|r| r.target.clone()) {
                    self.check(t);
                }
            }
            KeyCode::Char('a') => self.overlay = Some(Overlay::ask(Ask::Watch)),
            KeyCode::Char('x') => {
                let Some(t) = w.rows.get(w.row).map(|r| r.target.clone()) else {
                    return;
                };
                match self.store.unwatch(&t) {
                    Ok(_) => self.say(
                        CheckStatus::Pass,
                        format!("No longer watching {}. Press a to add it back", t.label()),
                    ),
                    Err(e) => self.say(CheckStatus::Warning, e.to_string()),
                }
                self.watch.load(&self.store);
            }
            KeyCode::Char('r') => self.rescan_all(),
            _ => {}
        }
    }

    pub(super) fn rescan_all(&mut self) {
        if self.watch.rows.is_empty() {
            return self.say(
                CheckStatus::Warning,
                "The watchlist is empty. Press a to add a host",
            );
        }
        let gate = Arc::new(Semaphore::new(TOGETHER));
        for row in self.watch.rows.iter_mut().filter(|r| !r.busy) {
            row.busy = true;
            let (gate, options, tx) = (gate.clone(), self.options.clone(), self.tx.clone());
            let target = row.target.clone();
            // These go on in the background, whichever screen is open.
            tokio::spawn(async move {
                let _turn = gate.acquire_owned().await;
                let scan = runner::run(target, options, Arc::new(|_| ())).await;
                let _ = tx.send(super::Msg::Watched(Box::new(scan)));
            });
        }
    }

    pub(super) fn draw_watch(&mut self, f: &mut Frame, body: Rect, t: f32) {
        let w = &self.watch;
        let split = body.width >= 100 && body.height >= 22;
        let lower = if split { 8 } else { 0 };
        let area = Rect {
            height: body.height - lower - u16::from(split),
            ..body
        };
        let order = match w.order {
            Order::Expiry => "soonest first",
            Order::Grade => "worst grade first",
            Order::Name => "by name",
        };
        let i = panel(
            f,
            area,
            &format!("Next {} days", w.days),
            s(format!("{order}   ▒ renew here"), DIM),
        );
        if w.rows.is_empty() {
            put(f, i.x, i.y + 1, b("Nothing is being watched yet.", PAPER));
            put(
                f,
                i.x,
                i.y + 2,
                s("Press a to add a host, or w on any result.", DIM),
            );
            return;
        }
        let names = if body.width >= 100 { 26 } else { 22 };
        let trend = if body.width >= 100 { 10 } else { 0 };
        let x0 = i.x + names + 7 + trend;
        let span = i.right().saturating_sub(x0 + 1);
        let at = |d: f32| {
            x0 + (d.max(0.0) / w.days as f32 * f32::from(span))
                .round()
                .min(f32::from(span)) as u16
        };

        // Months along the top, with a line down from each.
        let today = chrono::Local::now().date_naive();
        put(f, x0, i.y, s("Today", DIM));
        let mut clear = x0 + 7;
        for ahead in 1..=w.days {
            let day = today + chrono::Duration::days(ahead);
            let x = at(ahead as f32);
            if day.day() == 1 {
                for y in i.y + 1..i.bottom() {
                    put(f, x, y, s("┊", LINE));
                }
                if x >= clear && x + 3 <= i.right() {
                    put(f, x, i.y, s(day.format("%b").to_string(), DIM));
                    clear = x + 5;
                }
            }
        }

        let step = if usize::from(i.height) > w.rows.len() * 2 {
            2
        } else {
            1
        };
        let room = usize::from((i.height - 1) / step);
        let first = window(w.row, w.rows.len(), room);
        let grow = ease(t / 0.7);
        for (n, r) in w.rows.iter().enumerate().skip(first).take(room) {
            let y = i.y + 1 + (n - first) as u16 * step;
            let on = n == w.row;
            if on {
                highlight(f, i, y);
            }
            let label = r.target.label();
            let last = r.past.first();
            let lead = match (r.busy, last) {
                (true, _) => {
                    let dots = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧"];
                    b(format!("{} ", dots[(t * 10.0) as usize % dots.len()]), BLUE)
                }
                (_, Some(s)) => icon(s.grade.status()),
                (_, None) => s("· ", DIM),
            };
            let name = if on { b(label, PAPER) } else { s(label, PAPER) };
            put_in(f, Rect::new(i.x, y, names, 1), Line::from(vec![lead, name]));
            put(f, i.x + names + 1, y, grade_or_dash(last.map(|s| s.grade)));
            if trend > 0 {
                let line: String = r.past.iter().rev().map(|s| spark(s.score)).collect();
                put(
                    f,
                    i.x + names + 7,
                    y,
                    s(line, last.map_or(DIM, |s| tone(s.grade.status()))),
                );
            }
            let Some(last) = last else {
                put(f, x0, y, s("not checked yet, press r", DIM));
                continue;
            };
            let Some(days) = last.days_left() else {
                let why = last.error.clone().unwrap_or_default();
                put_in(f, Rect::new(x0, y, span, 1), s(why, DIM));
                continue;
            };
            let colour = life_colour(days);
            if days < 0 {
                let text = format!("expired {} days ago", -days);
                put(
                    f,
                    x0,
                    y,
                    Line::from(vec![icon(CheckStatus::Fail), b(text, FAIL)]),
                );
                continue;
            }
            // Most certificates last 90 days or less now, and renew with a third left.
            let (end, renew) = (at(days as f32 * grow), at(days as f32 - 30.0));
            for x in x0..end {
                put(f, x, y, s(if x >= renew { "▒" } else { "━" }, colour));
            }
            let beyond = days > w.days;
            put(f, end, y, b(if beyond { "▶" } else { "█" }, colour));
            let text = format!("{days} days");
            let size = text.len() as u16;
            if end + 2 + size <= i.right() {
                put(f, end + 2, y, s(text, DIM));
            } else {
                put(
                    f,
                    end.saturating_sub(size + 3),
                    y,
                    s(format!(" {text} "), PAPER),
                );
            }
        }
        if !split {
            return;
        }

        let y = area.bottom() + 1;
        let half = body.width * 55 / 100;
        let Some(row) = w.rows.get(w.row) else { return };
        let (title, rows) = match row.past.as_slice() {
            [new, old, ..] => (
                format!(
                    "{} since {}",
                    new.target,
                    old.at.with_timezone(&chrono::Local).format("%-d %b %H:%M")
                ),
                store::compare(old, new)
                    .into_iter()
                    .filter(|r| !r.same)
                    .collect(),
            ),
            _ => (row.target.label(), vec![]),
        };
        let i = panel(
            f,
            Rect::new(0, y, half, lower),
            &cut(&title, usize::from(half) - 6),
            s("", DIM),
        );
        if rows.is_empty() {
            let text = if row.past.len() < 2 {
                "Check it twice to see what changes."
            } else {
                "Nothing changed."
            };
            put(f, i.x, i.y + 1, s(text, DIM));
        }
        for (k, r) in rows.iter().take(usize::from(i.height) - 1).enumerate() {
            let room = usize::from(i.width).saturating_sub(16) / 2;
            let left = format!("{:<14}{:<room$}", r.label, cut(&r.left, room - 1));
            let line = Line::from(vec![
                s(left, DIM),
                b("→ ", BLUE),
                b(cut(&r.right, room), PAPER),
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
        let needs = w.needs();
        let count = b(
            needs.len().to_string(),
            if needs.is_empty() { PASS } else { WARN },
        );
        let i = panel(
            f,
            Rect::new(half + 1, y, body.width - half - 1, lower),
            "Needs you",
            count,
        );
        if needs.is_empty() {
            put(
                f,
                i.x,
                i.y + 1,
                Line::from(vec![icon(CheckStatus::Pass), s("All is well.", PAPER)]),
            );
        }
        for (k, (status, host, what)) in needs
            .into_iter()
            .take(usize::from(i.height) - 1)
            .enumerate()
        {
            let line = Line::from(vec![
                icon(status),
                b(format!("{host}  "), PAPER),
                s(what, DIM),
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

/// A score as one bar of a tiny chart
fn spark(score: u32) -> char {
    ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'][(score as usize * 7 / 100).min(7)]
}
