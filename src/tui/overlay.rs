//! Things drawn over a screen: the command list, help, saving, and questions

use super::draw::*;
use super::files::Form;
use super::input::Input;
use super::{App, Screen};
use crate::export::{self, Format};
use crate::models::CheckStatus;
use crate::runner::{Scan, Target};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::Line;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    Check,
    CheckHost(Target),
    Report,
    Rescan,
    Watch,
    Compare,
    Dns,
    Save,
    CopyConfig,
    CopyPem,
    CopyCi,
    RescanAll,
    Go(Screen),
    Form(Form),
    Help,
    Quit,
}

/// Name, explanation, key, and whether it needs a result to work on
const COMMANDS: &[(Command, &str, &str, &str, bool)] = &[
    (
        Command::Save,
        "Export this result",
        "HTML, Markdown, JSON, calendar or PEM",
        "e",
        true,
    ),
    (
        Command::CopyConfig,
        "Copy the settings",
        "for the fixes you ticked",
        "y",
        true,
    ),
    (
        Command::CopyCi,
        "Copy a CI command",
        "fails below grade A or with 14 days left",
        "",
        true,
    ),
    (
        Command::CopyPem,
        "Copy the certificate chain",
        "as PEM",
        "",
        true,
    ),
    (Command::Rescan, "Check again", "the same host", "r", true),
    (
        Command::Watch,
        "Watch this host",
        "or stop watching it",
        "w",
        true,
    ),
    (
        Command::Compare,
        "Compare with another host",
        "side by side",
        "=",
        true,
    ),
    (
        Command::Dns,
        "Troubleshoot its DNS",
        "records, resolvers and name servers",
        "d",
        true,
    ),
    (Command::Report, "Go to the result", "", "", true),
    (Command::Check, "Check a host", "", "/", false),
    (
        Command::RescanAll,
        "Check the whole watchlist",
        "",
        "",
        false,
    ),
    (
        Command::Go(Screen::Watch),
        "Go to the watchlist",
        "",
        "",
        false,
    ),
    (Command::Go(Screen::Dns), "Go to DNS", "", "", false),
    (
        Command::Go(Screen::History),
        "Go to the history",
        "",
        "",
        false,
    ),
    (
        Command::Form(Form::Inspect),
        "Inspect a certificate file",
        "",
        "",
        false,
    ),
    (
        Command::Form(Form::Pair),
        "Match a certificate and key",
        "",
        "",
        false,
    ),
    (
        Command::Form(Form::Chain),
        "Verify a chain file",
        "",
        "",
        false,
    ),
    (
        Command::Form(Form::Convert),
        "Convert a certificate file",
        "PEM, DER or PKCS#12",
        "",
        false,
    ),
    (
        Command::Form(Form::Create),
        "Make a key and certificate",
        "or a signing request",
        "",
        false,
    ),
    (
        Command::Help,
        "Help",
        "every key on this screen",
        "?",
        false,
    ),
    (Command::Quit, "Quit", "", "q", false),
];

/// A question with a host as its answer
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask {
    Watch,
    Compare,
}

pub enum Overlay {
    Palette {
        input: Input,
        row: usize,
    },
    Help,
    Save {
        row: usize,
        target: String,
        input: Input,
        /// The name that may be replaced, once it has been asked about
        replace: Option<String>,
    },
    Ask {
        what: Ask,
        input: Input,
    },
}

impl Overlay {
    pub fn palette() -> Self {
        Self::Palette {
            input: Input::default(),
            row: 0,
        }
    }

    pub fn ask(what: Ask) -> Self {
        Self::Ask {
            what,
            input: Input::default(),
        }
    }

    pub fn save(scan: &Scan) -> Self {
        let target = scan.target.label();
        let input = Input::new(&export::file_name(&target, Format::Html));
        Self::Save {
            row: 0,
            target,
            input,
            replace: None,
        }
    }

    pub fn input(&mut self) -> Option<&mut Input> {
        match self {
            Self::Palette { input, .. } | Self::Save { input, .. } | Self::Ask { input, .. } => {
                Some(input)
            }
            Self::Help => None,
        }
    }
}

/// Where every letter of `find` is in `text`, in order. Lower scores are
/// better: matches at the start of words, close together.
fn fuzzy(find: &str, text: &str) -> Option<(usize, Vec<usize>)> {
    let text: Vec<char> = text.to_lowercase().chars().collect();
    let find = find.to_lowercase();
    let whole: String = text.iter().collect();
    // A plain match reads better than scattered letters.
    if let Some(at) = whole.find(&find).map(|b| whole[..b].chars().count()) {
        return Some((at, (at..at + find.chars().count()).collect()));
    }
    let (mut at, mut hits) = (0, Vec::new());
    for c in find.chars().filter(|c| !c.is_whitespace()) {
        let found = text[at..].iter().position(|t| *t == c)? + at;
        hits.push(found);
        at = found + 1;
    }
    Some((100 + hits.last()? - hits.first()?, hits))
}

impl App {
    /// Commands that match, best first, with the letters that matched
    fn matches(
        &self,
        find: &str,
    ) -> Vec<(Command, String, &'static str, &'static str, Vec<usize>)> {
        let mut out: Vec<_> = COMMANDS
            .iter()
            .filter(|c| !c.4 || self.report.is_some())
            .filter_map(|(c, name, note, key, _)| {
                let (score, hits) = fuzzy(find, name)?;
                Some((score, (c.clone(), name.to_string(), *note, *key, hits)))
            })
            .collect();
        if !find.is_empty() {
            out.sort_by_key(|m| m.0);
        }
        let mut out: Vec<_> = out.into_iter().map(|m| m.1).collect();
        // Something that looks like a host can be checked from here too.
        if let Ok(t) = Target::parse(find)
            && find.contains(['.', ':'])
        {
            out.insert(
                0,
                (
                    Command::CheckHost(t.clone()),
                    format!("Check {}", t.label()),
                    "",
                    "",
                    vec![],
                ),
            );
        }
        out
    }

    pub(super) fn overlay_key(&mut self, k: KeyEvent) {
        if k.code == KeyCode::Esc {
            self.overlay = None;
            return;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        match self.overlay.take() {
            Some(Overlay::Palette { mut input, mut row }) => {
                let found = self.matches(&input.text());
                match k.code {
                    KeyCode::Enter => {
                        if let Some(m) = found.get(row) {
                            return self.command(m.0.clone());
                        }
                    }
                    KeyCode::Down | KeyCode::Tab => {
                        row = (row + 1).min(found.len().saturating_sub(1))
                    }
                    KeyCode::Up | KeyCode::BackTab => row = row.saturating_sub(1),
                    KeyCode::Char('n') if ctrl => {
                        row = (row + 1).min(found.len().saturating_sub(1))
                    }
                    KeyCode::Char('p') if ctrl => row = row.saturating_sub(1),
                    _ => {
                        if input.key(k) {
                            row = 0;
                        }
                    }
                }
                self.overlay = Some(Overlay::Palette { input, row });
            }
            Some(Overlay::Save {
                mut row,
                target,
                mut input,
                mut replace,
            }) => {
                match k.code {
                    KeyCode::Enter => {
                        match self.save(&input.text(), replace.as_deref() == Some(&input.text())) {
                            Ok(path) => {
                                return self
                                    .say(CheckStatus::Pass, format!("Saved {}", path.display()));
                            }
                            Err(e) if e.contains("already exists") => replace = Some(input.text()),
                            Err(e) => self.say(CheckStatus::Fail, e),
                        }
                    }
                    KeyCode::Down | KeyCode::Tab | KeyCode::Up | KeyCode::BackTab => {
                        let n = Format::ALL.len();
                        let down = matches!(k.code, KeyCode::Down | KeyCode::Tab);
                        row = (row + if down { 1 } else { n - 1 }) % n;
                        input = Input::new(&export::file_name(&target, Format::ALL[row]));
                        replace = None;
                    }
                    _ => {
                        input.key(k);
                    }
                }
                self.overlay = Some(Overlay::Save {
                    row,
                    target,
                    input,
                    replace,
                });
            }
            Some(Overlay::Ask { what, mut input }) => {
                if k.code == KeyCode::Enter {
                    match Target::parse(&input.text()) {
                        Ok(t) => return self.answer(what, t),
                        Err(e) => self.say(CheckStatus::Fail, e),
                    }
                } else {
                    input.key(k);
                }
                self.overlay = Some(Overlay::Ask { what, input });
            }
            Some(Overlay::Help) | None => {}
        }
    }

    fn answer(&mut self, what: Ask, target: Target) {
        match what {
            Ask::Compare => self.compare_with(target),
            Ask::Watch => {
                match self.store.watch(&target) {
                    Ok(true) => self.say(
                        CheckStatus::Pass,
                        format!("Watching {}. Press r to check", target.label()),
                    ),
                    Ok(false) => self.say(
                        CheckStatus::Warning,
                        format!("Already watching {}", target.label()),
                    ),
                    Err(e) => self.say(CheckStatus::Fail, e.to_string()),
                }
                self.watch.load(&self.store);
            }
        }
    }

    fn save(&self, name: &str, replace: bool) -> Result<PathBuf, String> {
        let Some(r) = &self.report else {
            return Err("There is no result to save".into());
        };
        let path = PathBuf::from(name.trim());
        export::save(&r.scan, &path, replace).map_err(|e| format!("{e:#}"))?;
        Ok(std::path::absolute(&path).unwrap_or(path))
    }

    pub(super) fn draw_overlay(&mut self, f: &mut Frame) {
        dim(f);
        let area = f.area();
        let size = 70.min(area.width - 4);
        let x = (area.width - size) / 2;
        let y = area.height / 6;
        let most = area.height - y - 2;
        match &self.overlay {
            Some(Overlay::Palette { input, row }) => {
                let found = self.matches(&input.text());
                let room = usize::from(most - 4).min(12);
                let height = found.len().clamp(1, room) as u16 + 4;
                let i = window_at(f, Rect::new(x, y, size, height));
                let note = format!(
                    "{} match{}",
                    found.len(),
                    if found.len() == 1 { "" } else { "es" }
                );
                let mut line = vec![b("[", PAPER), b("] ", BLUE)];
                let hint = if input.is_empty() {
                    "type a command, or a host to check"
                } else {
                    ""
                };
                line.extend(input.line(hint, true, usize::from(size) - 24).spans);
                put_in(
                    f,
                    Rect {
                        y: y + 1,
                        width: i.width - 11,
                        ..i
                    },
                    Line::from(line),
                );
                right(f, i.right(), y + 1, s(note, DIM));
                let first = window(*row, found.len(), room);
                for (n, (_, name, note, key, hits)) in
                    found.iter().enumerate().skip(first).take(room)
                {
                    let y = y + 3 + (n - first) as u16;
                    if n == *row {
                        highlight(f, Rect { height: most, ..i }, y);
                    }
                    let mut spans: Vec<_> = name
                        .chars()
                        .enumerate()
                        .map(|(k, c)| {
                            if hits.contains(&k) {
                                b(c, BLUE)
                            } else {
                                s(c, PAPER)
                            }
                        })
                        .collect();
                    if !note.is_empty() {
                        spans.push(s(format!("  {note}"), DIM));
                    }
                    put_in(
                        f,
                        Rect {
                            y,
                            width: i.width - 3,
                            ..i
                        },
                        Line::from(spans),
                    );
                    right(f, i.right(), y, b(*key, PAPER));
                }
                if found.is_empty() {
                    put(f, i.x, y + 3, s("Nothing matches.", DIM));
                }
            }
            Some(Overlay::Help) => {
                let keys = self.keys();
                let general = [
                    ("Shift+Tab", "previous section"),
                    ("Ctrl+P", "commands, even while typing"),
                    ("q or Ctrl+C", "quit"),
                ];
                let rows: Vec<_> = keys.iter().chain(&general).collect();
                let height = (rows.len() as u16 + 4).min(most);
                let i = window_at(f, Rect::new(x, y, size, height));
                put(
                    f,
                    i.x,
                    y + 1,
                    Line::from(vec![b("[", PAPER), b("] ", BLUE), b("Keys here", PAPER)]),
                );
                right(f, i.right(), y + 1, s("any key closes this", DIM));
                for (k, (key, what)) in rows.iter().take(usize::from(height - 3)).enumerate() {
                    let line = Line::from(vec![b(format!("{key:<14}"), BLUE), s(*what, PAPER)]);
                    put_in(
                        f,
                        Rect {
                            y: y + 3 + k as u16,
                            ..i
                        },
                        line,
                    );
                }
            }
            Some(Overlay::Save {
                row,
                input,
                replace,
                ..
            }) => {
                let i = window_at(f, Rect::new(x, y, size, 12));
                put(
                    f,
                    i.x,
                    y + 1,
                    Line::from(vec![b("[", PAPER), b("] ", BLUE), b("Export", PAPER)]),
                );
                right(f, i.right(), y + 1, s("↑↓ chooses the kind", DIM));
                for (k, kind) in Format::ALL.into_iter().enumerate() {
                    let y = y + 3 + k as u16;
                    if k == *row {
                        highlight(f, Rect { height: most, ..i }, y);
                    }
                    put(
                        f,
                        i.x,
                        y,
                        if k == *row {
                            b(kind.label(), PAPER)
                        } else {
                            s(kind.label(), PAPER)
                        },
                    );
                    right(f, i.right(), y, s(format!(".{}", kind.extension()), DIM));
                }
                let mut line = vec![s("Save as  ", DIM)];
                line.extend(input.line("", true, usize::from(size) - 16).spans);
                put_in(f, Rect { y: y + 9, ..i }, Line::from(line));
                if replace.as_deref() == Some(&input.text()) {
                    put(
                        f,
                        i.x,
                        y + 10,
                        b("That file exists. Press Enter again to replace it.", WARN),
                    );
                }
            }
            Some(Overlay::Ask { what, input }) => {
                let title = match what {
                    Ask::Watch => "Watch a host",
                    Ask::Compare => "Compare with",
                };
                let i = window_at(f, Rect::new(x, y, size, 5));
                put(
                    f,
                    i.x,
                    y + 1,
                    Line::from(vec![b("[", PAPER), b("] ", BLUE), b(title, PAPER)]),
                );
                let hint = if input.is_empty() {
                    "example.com or mail.example.com:993"
                } else {
                    ""
                };
                let line = input.line(hint, true, usize::from(size) - 6);
                put_in(f, Rect { y: y + 3, ..i }, line);
            }
            None => {}
        }
    }
}

/// A box with a shadow. Returns the space inside.
fn window_at(f: &mut Frame, area: Rect) -> Rect {
    let shade = mix(INK, ratatui::style::Color::Rgb(0, 0, 0), 0.7);
    fill(
        f,
        Rect {
            x: area.x + 2,
            y: area.y + 1,
            ..area
        },
        shade,
    );
    fill(f, area, SURFACE);
    fill(
        f,
        Rect {
            height: 3.min(area.height),
            ..area
        },
        RAISED,
    );
    fill(
        f,
        Rect {
            y: area.y + 3,
            height: area.height.saturating_sub(3),
            ..area
        },
        SURFACE,
    );
    Rect {
        x: area.x + 2,
        width: area.width - 4,
        ..area
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_words_beat_scattered_letters() {
        let (whole, hits) = fuzzy("copy", "Copy the settings").unwrap();
        assert_eq!(hits, [0, 1, 2, 3]);
        assert!(whole < fuzzy("cts", "Copy the settings").unwrap().0);
        assert!(fuzzy("xyz", "Copy the settings").is_none());
        assert!(fuzzy("", "Anything").is_some());
    }
}
