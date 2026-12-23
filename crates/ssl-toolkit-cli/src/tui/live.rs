//! A check as it happens

use super::draw::*;
use super::{App, Screen};
use crate::models::CheckStatus;
use crate::models::TlsProtocol;
use crate::runner::{Event, Scan, Stage, Target};
use crate::tls::ScanEvent;
use crate::tls::suites::{self, Strength};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::Line;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub const KEYS: &[(&str, &str)] = &[("Esc", "stop"), ("Enter", "skip to the result")];

/// Quick checks stay up this long, so that they can be seen at all
const AT_LEAST: Duration = Duration::from_millis(1100);

struct Agreed {
    protocol: TlsProtocol,
    suite: u16,
    group: Option<String>,
    alpn: Option<String>,
    bytes: usize,
    at: Instant,
}

struct Step {
    started: Instant,
    ended: Option<(Instant, Option<CheckStatus>, String)>,
}

pub struct Live {
    pub target: Target,
    started: Instant,
    ip: Option<IpAddr>,
    agreed: Option<Agreed>,
    chain: Vec<String>,
    steps: Vec<(Stage, Step)>,
    /// When each suite was accepted
    accepted: HashMap<(TlsProtocol, u16), Instant>,
    versions_done: Vec<TlsProtocol>,
    groups: Vec<String>,
    pub done: Option<Scan>,
    finished: Option<Instant>,
}

impl Live {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            started: Instant::now(),
            ip: None,
            agreed: None,
            chain: Vec::new(),
            steps: Vec::new(),
            accepted: HashMap::new(),
            versions_done: Vec::new(),
            groups: Vec::new(),
            done: None,
            finished: None,
        }
    }

    pub fn event(&mut self, e: Event) {
        let now = Instant::now();
        match e {
            Event::Started(stage) => {
                self.steps.push((
                    stage,
                    Step {
                        started: now,
                        ended: None,
                    },
                ));
            }
            Event::Finished(stage, status, note) => {
                if !self.steps.iter().any(|s| s.0 == stage) {
                    self.steps.push((
                        stage,
                        Step {
                            started: now,
                            ended: None,
                        },
                    ));
                }
                if let Some((_, step)) = self.steps.iter_mut().find(|s| s.0 == stage) {
                    step.ended = Some((now, status, note));
                }
            }
            Event::Address(ip) => self.ip = Some(ip),
            Event::Agreed {
                protocol,
                suite,
                group,
                alpn,
                certificate_bytes,
            } => {
                self.agreed = Some(Agreed {
                    protocol,
                    suite,
                    group,
                    alpn,
                    bytes: certificate_bytes,
                    at: now,
                });
            }
            Event::Chain(names) => self.chain = names,
            Event::Tls(ScanEvent::Accepted { version, suite }) => {
                self.accepted.insert((version, suite), now);
            }
            Event::Tls(ScanEvent::VersionDone { version }) => self.versions_done.push(version),
            Event::Tls(ScanEvent::Group(g)) => self.groups.push(g.name),
        }
    }

    pub fn finish(&mut self, scan: Scan) {
        self.done = Some(scan);
        self.finished = Some(Instant::now());
    }

    /// Time to show the result
    pub fn over(&self) -> bool {
        self.done.is_some()
            && self.started.elapsed() >= AT_LEAST
            && self
                .finished
                .is_some_and(|t| t.elapsed() > Duration::from_millis(250))
    }

    pub fn note(&self) -> Line<'static> {
        let time = match (&self.done, self.finished) {
            (Some(scan), _) => s(format!("done in {:.1} s ", scan.took_ms / 1000.0), PASS),
            _ => b(
                format!("{:.1} s ", self.started.elapsed().as_secs_f32()),
                BLUE,
            ),
        };
        Line::from(vec![b(self.target.label(), PAPER), s("  ", DIM), time])
    }
}

impl App {
    pub(super) fn live_key(&mut self, k: KeyEvent) {
        match k.code {
            KeyCode::Esc => {
                self.job += 1;
                self.live = None;
                self.stop();
                self.show(Screen::Home);
            }
            KeyCode::Enter | KeyCode::Char(' ')
                if self.live.as_ref().is_some_and(|l| l.done.is_some()) =>
            {
                self.open_report();
            }
            _ => {}
        }
    }

    pub(super) fn draw_live(&mut self, f: &mut Frame, body: Rect) {
        let Some(live) = &self.live else { return };
        let steps = (Stage::ALL.len() as u16 + 2).min(body.height / 2);
        let top = Rect {
            height: body.height - steps - 1,
            ..body
        };
        let below = Rect::new(0, top.bottom() + 1, body.width, steps);
        if body.width >= 110 && top.height >= 14 {
            let half = body.width / 2 - 1;
            live.draw_handshake(f, Rect { width: half, ..top });
            live.draw_probes(
                f,
                Rect {
                    x: half + 1,
                    width: body.width - half - 1,
                    ..top
                },
            );
        } else {
            live.draw_probes(f, top);
        }
        live.draw_steps(f, below);
    }
}

/// One message of a handshake: its name, a detail, and whether the client sent it
type Message = (&'static str, String, bool);

impl Live {
    fn messages(&self, a: &Agreed) -> Vec<Message> {
        let certs = match self.chain.len() {
            1 => format!("1 certificate, {:.1} kB", a.bytes as f32 / 1000.0),
            n => format!("{n} certificates, {:.1} kB", a.bytes as f32 / 1000.0),
        };
        let suite = suites::short_name(&suites::name(a.suite));
        let group = a.group.clone().unwrap_or_default();
        let alpn = a
            .alpn
            .as_ref()
            .map(|p| format!("speaks {p}"))
            .unwrap_or_default();
        if a.protocol == TlsProtocol::Tls13 {
            vec![
                ("ClientHello", self.target.host.clone(), true),
                ("ServerHello", suite, false),
                ("EncryptedExtensions", alpn, false),
                ("Certificate", certs, false),
                ("CertificateVerify", "proves it holds the key".into(), false),
                ("Finished", format!("keys agreed with {group}"), false),
                ("Finished", "encrypted from here".into(), true),
            ]
        } else {
            vec![
                ("ClientHello", self.target.host.clone(), true),
                ("ServerHello", suite, false),
                ("Certificate", certs, false),
                ("ServerHelloDone", alpn, false),
                ("ClientKeyExchange", group, true),
                ("Finished", String::new(), true),
                ("Finished", "encrypted from here".into(), false),
            ]
        }
    }

    fn draw_handshake(&self, f: &mut Frame, area: Rect) {
        let note = self
            .agreed
            .as_ref()
            .map_or(String::new(), |a| a.protocol.to_string());
        let i = panel(f, area, "Handshake", b(note, BLUE));
        let (x0, x1) = (i.x, i.right() - 1);
        let ip = self.ip.map_or(String::new(), |ip| format!("Server {ip}"));
        put(f, x0, i.y + 1, b("Client", PAPER));
        right(f, i.right(), i.y + 1, b(ip, BLUE));
        for y in i.y + 2..i.bottom().saturating_sub(1) {
            put(f, x0, y, s("│", mix(SURFACE, PAPER, 0.6)));
            put(f, x1, y, s("│", mix(SURFACE, BLUE, 0.8)));
        }
        let Some(a) = &self.agreed else {
            // A dot runs back and forth while waiting for an answer.
            let t = self.started.elapsed().as_secs_f32();
            let along = 1.0 - ((t * 0.8) % 2.0 - 1.0).abs();
            let x = x0 + 1 + (f32::from(x1 - x0 - 2) * along) as u16;
            put(f, x, i.y + 3, b("●", mix(PAPER, BLUE, along)));
            return;
        };
        let t = a.at.elapsed().as_secs_f32();
        let gap = if i.height >= 17 { 2 } else { 1 };
        for (k, (name, detail, client)) in self.messages(a).into_iter().enumerate() {
            let p = ease(seg(t, k as f32 * 0.08, k as f32 * 0.08 + 0.2));
            let y = i.y + 2 + gap * k as u16;
            if p <= 0.0 || y + 1 >= i.bottom() {
                break;
            }
            let colour = if client { PAPER } else { BLUE };
            if gap == 1 {
                let arrow = if client { "──▶ " } else { "◀── " };
                put(
                    f,
                    x0 + 2,
                    y,
                    Line::from(vec![b(arrow, colour), b(name, PAPER)]),
                );
            } else {
                put(f, x0 + 2, y, b(name, PAPER));
                let run = (f32::from(x1 - x0 - 2) * p) as usize;
                let (tail, head) = (
                    s("─".repeat(run), mix(SURFACE, colour, 0.7)),
                    b(if client { "▶" } else { "◀" }, colour),
                );
                if client {
                    put(f, x0 + 1, y + 1, Line::from(vec![tail, head]));
                } else {
                    put(f, x1 - 1 - run as u16, y + 1, Line::from(vec![head, tail]));
                }
            }
            let room = usize::from(x1 - x0).saturating_sub(name.len() + 6);
            right(f, x1 - 1, y, s(cut(&detail, room), DIM));
        }
    }

    fn draw_probes(&self, f: &mut Frame, area: Rect) {
        let note = match self.accepted.len() {
            0 => String::new(),
            n => format!("{n} accepted"),
        };
        let i = panel(f, area, "Every version, every cipher", s(note, DIM));
        let per_row = usize::from(i.width.saturating_sub(9) / 2).max(1);
        let waiting = !self.steps.iter().any(|s| s.0 == Stage::Protocols);
        let pulse = (self.started.elapsed().as_secs_f32() * 4.0).sin() * 0.5 + 0.5;
        let mut y = i.y + 1;
        let mut first_open = !waiting;
        for v in TlsProtocol::ALL {
            let all = suites::for_version(v);
            let done = self.versions_done.contains(&v);
            let any = self.accepted.keys().any(|k| k.0 == v);
            let label = if any && !v.is_secure() {
                b(v.to_string(), FAIL)
            } else {
                s(v.to_string(), if any { PAPER } else { DIM })
            };
            put(f, i.x, y, label);
            for (k, id) in all.iter().enumerate() {
                let (x, y) = (i.x + 9 + 2 * (k % per_row) as u16, y + (k / per_row) as u16);
                if y + 1 >= i.bottom() {
                    break;
                }
                let (text, colour) = match self.accepted.get(&(v, *id)) {
                    Some(at) => {
                        let c = match suites::describe(*id).strength {
                            Strength::Strong => PASS,
                            Strength::Weak => WARN,
                            Strength::Insecure => FAIL,
                        };
                        ("■", mix(PAPER, c, at.elapsed().as_secs_f32() / 0.4))
                    }
                    None if done => ("▪", LINE),
                    None if first_open => ("▪", mix(LINE, BLUE, pulse)),
                    None => ("▪", RAISED),
                };
                put(f, x, y, s(text, colour));
            }
            first_open &= done;
            y += all.len().div_ceil(per_row) as u16 + u16::from(i.height >= 14);
        }
        if y + 1 < i.bottom() && !self.groups.is_empty() {
            let text = cut(&self.groups.join("  "), usize::from(i.width - 9));
            put(
                f,
                i.x,
                y,
                Line::from(vec![s("Groups   ", DIM), s(text, PAPER)]),
            );
        }
        let key = [
            ("■", PASS, "strong"),
            ("■", WARN, "weak"),
            ("■", FAIL, "insecure"),
            ("▪", LINE, "refused"),
        ];
        let line: Vec<_> = key
            .iter()
            .flat_map(|(m, c, t)| [s(format!("{m} "), *c), s(format!("{t}   "), DIM)])
            .collect();
        put_in(
            f,
            Rect {
                y: i.bottom() - 1,
                ..i
            },
            Line::from(line),
        );
    }

    fn draw_steps(&self, f: &mut Frame, area: Rect) {
        let i = panel(f, area, "Steps", s("side by side where they can be", DIM));
        let now = self.finished.unwrap_or_else(Instant::now);
        let total = (now - self.started).as_secs_f32().max(0.8);
        let names = 29;
        let bars = f32::from(i.width.saturating_sub(names) * 45 / 100);
        for (k, stage) in Stage::ALL.into_iter().enumerate() {
            let y = i.y + k as u16;
            if y >= i.bottom() {
                break;
            }
            let Some((_, step)) = self.steps.iter().find(|s| s.0 == stage) else {
                put(f, i.x, y, s(format!("· {}", stage.label()), DIM));
                continue;
            };
            let at = |t: Instant| (t - self.started).as_secs_f32() / total * bars;
            let from = at(step.started);
            let (to, colour) = match &step.ended {
                Some((t, status, _)) => (at(*t), status.map_or(LINE, tone)),
                None => (at(now), BLUE),
            };
            let mark = match &step.ended {
                Some((_, Some(status), _)) => icon(*status),
                Some(_) => s("· ", DIM),
                None => b("▸ ", BLUE),
            };
            put(f, i.x, y, Line::from(vec![mark, s(stage.label(), PAPER)]));
            let x = i.x + names + from as u16;
            let size = ((to - from).round() as usize).max(1);
            put(f, x, y, s("▬".repeat(size), colour));
            if let Some((_, _, note)) = &step.ended {
                let x = i.x + names + bars as u16 + 2;
                put_in(
                    f,
                    Rect::new(x, y, i.right().saturating_sub(x), 1),
                    s(note.clone(), DIM),
                );
            }
        }
    }
}
