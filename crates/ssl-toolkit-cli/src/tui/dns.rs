//! DNS troubleshooting

use super::App;
use super::doc;
use super::draw::*;
use super::input::Input;
use super::overlay::Command;
use crate::dns::report::name_server_note;
use crate::dns::{self, DnsReport, question};
use crate::models::{CheckStatus, DetailSection, TestResult};
use crate::runner::Target;
use crate::sections;
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::Line;
use std::time::{Duration, Instant};

const HINT: &str = "example.com   or   example.com MX TXT @9.9.9.9   or   an IP address";

pub struct Dns {
    pub input: Input,
    pub typing: bool,
    asked: Option<Instant>,
    report: Option<DnsReport>,
    scroll: usize,
}

impl Default for Dns {
    fn default() -> Self {
        Self {
            input: Input::default(),
            typing: true,
            asked: None,
            report: None,
            scroll: 0,
        }
    }
}

impl Dns {
    pub fn busy(&self) -> bool {
        self.asked.is_some()
    }

    pub fn finish(&mut self, report: DnsReport) {
        self.asked = None;
        self.scroll = 0;
        self.typing = false;
        self.report = Some(report);
    }

    pub fn keys(&self) -> Vec<(&'static str, &'static str)> {
        match self.typing {
            true => vec![("Enter", "look up"), ("Esc", "back to the answers")],
            false => vec![
                ("/", "new question"),
                ("↑↓", "scroll"),
                ("r", "ask again"),
                ("c", "check its TLS"),
            ],
        }
    }
}

impl App {
    pub(super) fn dns_key(&mut self, k: KeyEvent) {
        if self.dns.typing {
            match k.code {
                KeyCode::Enter => {
                    let text = self.dns.input.text();
                    self.look_up(&text);
                }
                KeyCode::Esc if self.dns.report.is_some() => self.dns.typing = false,
                KeyCode::Esc => self.dns.input.clear(),
                _ => {
                    self.dns.input.key(k);
                }
            }
            return;
        }
        let d = &mut self.dns;
        match k.code {
            KeyCode::Down | KeyCode::Char('j') => d.scroll += 1,
            KeyCode::Up | KeyCode::Char('k') => d.scroll = d.scroll.saturating_sub(1),
            KeyCode::PageDown => d.scroll += 10,
            KeyCode::PageUp => d.scroll = d.scroll.saturating_sub(10),
            KeyCode::Char('/') | KeyCode::Enter | KeyCode::Esc => d.typing = true,
            KeyCode::Char('r') => {
                let text = d.input.text();
                self.look_up(&text);
            }
            KeyCode::Char('c') => {
                if let Some(Ok(t)) = d.report.as_ref().map(|r| Target::parse(&r.name)) {
                    self.command(Command::CheckHost(t));
                }
            }
            _ => {}
        }
    }

    pub(super) fn look_up(&mut self, text: &str) {
        let q = match question::read(text) {
            Ok(q) => q,
            Err(e) => return self.say(CheckStatus::Fail, e),
        };
        self.dns.input = Input::new(text);
        self.dns.asked = Some(Instant::now());
        self.job += 1;
        let (job, options) = (self.job, self.options.clone());
        self.start(async move {
            let timeout = options.timeout.min(Duration::from_secs(5));
            let providers = &options.settings.dns_providers;
            let report = dns::troubleshoot(&q.name, &q.kinds, q.server, providers, timeout).await;
            super::Msg::Dns(job, Box::new(report))
        });
    }

    pub(super) fn draw_dns(&mut self, f: &mut Frame, body: Rect) {
        let d = &mut self.dns;
        fill(f, Rect { height: 3, ..body }, RAISED);
        for dy in 0..3 {
            put(
                f,
                0,
                body.y + dy,
                b("▌", if d.typing { BLUE } else { LINE }),
            );
        }
        let room = usize::from(body.width - 6);
        let ghost = if d.input.is_empty() { HINT } else { "" };
        let line = d.input.line(ghost, d.typing, room);
        put_in(f, Rect::new(3, body.y + 1, body.width - 4, 1), line);
        let area = Rect {
            y: body.y + 4,
            height: body.height - 4,
            ..body
        };
        if let Some(at) = d.asked {
            let dots = ".".repeat((at.elapsed().as_millis() / 250 % 4) as usize);
            panel(f, area, "Asking", s("", DIM));
            put(
                f,
                2,
                area.y + 2,
                b(format!("Asking every resolver and name server{dots}"), BLUE),
            );
            return;
        }
        let Some(r) = &d.report else {
            let i = panel(f, area, "What this finds", s("", DIM));
            let help = [
                (
                    "Records",
                    "every common type at once, with how long each is cached",
                ),
                (
                    "Resolvers",
                    "whether public resolvers and yours agree, to spot stale answers",
                ),
                (
                    "Name servers",
                    "whether each of the domain's own servers works and is up to date",
                ),
                ("Reverse", "whether addresses lead back to the name"),
            ];
            for (k, (what, why)) in help.into_iter().enumerate() {
                let y = i.y + 1 + 2 * k as u16;
                if y < i.bottom() {
                    put_in(
                        f,
                        Rect { y, ..i },
                        Line::from(vec![b(format!("{what:<14}"), BLUE), s(why, PAPER)]),
                    );
                }
            }
            return;
        };

        // Findings on top, then records beside who said what.
        let found = (r.findings.len() as u16 * 2 + 2)
            .min(area.height / 2)
            .max(4);
        let status = r.status();
        let note = match r
            .findings
            .iter()
            .filter(|x| x.status != CheckStatus::Pass)
            .count()
        {
            0 => s("nothing wrong", DIM),
            1 => b("1 problem", WARN),
            n => b(format!("{n} problems"), WARN),
        };
        let i = panel(
            f,
            Rect {
                height: found,
                ..area
            },
            &r.name,
            note,
        );
        let findings = TestResult {
            test_steps: sections::dns_report(r).test_steps,
            ..TestResult::new("", status, "")
        };
        let w = usize::from(i.width);
        scrolled(
            f,
            Rect {
                y: i.y + 1,
                height: i.height - 1,
                ..i
            },
            &doc::lines(&findings, w),
            0,
        );

        let mut left = sections::dns_report(r);
        left.test_steps.clear();
        let is_records = |d: &DetailSection| matches!(d, DetailSection::Table { title: Some(t), .. } if t == "Records");
        let below = Rect {
            y: area.y + found + 1,
            height: area.height - found - 1,
            ..area
        };
        let wide = below.width >= 110 && !r.records.is_empty();
        if wide {
            let mut side = left.clone();
            left.details.retain(is_records);
            side.details.retain(|d| !is_records(d));
            let half = below.width / 2;
            let i = panel(
                f,
                Rect {
                    width: half,
                    ..below
                },
                "Records",
                s("time left in caches", DIM),
            );
            for d in &mut left.details {
                if let DetailSection::Table { title, .. } = d {
                    *title = None;
                }
            }
            let one = scrolled(f, i, &doc::lines(&left, usize::from(i.width)), d.scroll);
            let area = Rect {
                x: half + 1,
                width: below.width - half - 1,
                ..below
            };
            let i = panel(f, area, "Who said what", s(name_server_note(r), DIM));
            let two = scrolled(f, i, &doc::lines(&side, usize::from(i.width)), d.scroll);
            d.scroll = one.max(two);
        } else {
            let i = panel(f, below, "Answers", s("", DIM));
            d.scroll = scrolled(f, i, &doc::lines(&left, usize::from(i.width)), d.scroll);
        }
    }
}
