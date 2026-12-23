//! Certificate files: inspect, verify, convert and create

use super::App;
use super::doc;
use super::draw::*;
use super::input::Input;
use super::{Read, Screen};
use crate::cert_ops::create::{KeyType, Order};
use crate::cert_ops::{DetectedFormat, convert};
use crate::cli::commands;
use crate::models::{CheckStatus, TestResult};
use crate::utils::files as disk;
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::Line;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Inspect,
    Pair,
    Chain,
    Convert,
    Create,
}

const FORMS: [(Form, &str); 5] = [
    (Form::Inspect, "Inspect a certificate"),
    (Form::Pair, "Match a certificate and key"),
    (Form::Chain, "Verify a chain"),
    (Form::Convert, "Convert a file"),
    (Form::Create, "Make a key and certificate"),
];

enum Kind {
    Text,
    Path,
    Secret,
    Choice(&'static [&'static str], usize),
}

struct Field {
    label: &'static str,
    hint: &'static str,
    kind: Kind,
    input: Input,
}

fn field(label: &'static str, hint: &'static str, kind: Kind) -> Field {
    Field {
        label,
        hint,
        kind,
        input: Input::default(),
    }
}

const FORMATS: &[&str] = &["PEM", "DER", "PKCS#12"];
const KEYS: &[&str] = &[
    "ECDSA P-256",
    "ECDSA P-384",
    "Ed25519",
    "RSA 2048",
    "RSA 4096",
];
const KEY_TYPES: [KeyType; 5] = [
    KeyType::P256,
    KeyType::P384,
    KeyType::Ed25519,
    KeyType::Rsa2048,
    KeyType::Rsa4096,
];
const DOCUMENTS: &[&str] = &["Request for a CA", "Self-signed certificate"];

fn fields(form: Form) -> Vec<Field> {
    use Kind::*;
    match form {
        Form::Inspect => vec![
            field("File", "PEM, DER or PKCS#12", Path),
            field("Password", "only for PKCS#12", Secret),
        ],
        Form::Pair => vec![
            field("Certificate", "cert.pem", Path),
            field("Private key", "key.pem", Path),
        ],
        Form::Chain => vec![
            field("Chain", "fullchain.pem", Path),
            field("Host name", "optional", Text),
        ],
        Form::Convert => vec![
            field("File", "what to convert", Path),
            field("To", "", Choice(FORMATS, 1)),
            field("Private key", "only when making PKCS#12", Path),
            field("Password", "only for PKCS#12", Secret),
            field("Save as", "worked out if left empty", Path),
        ],
        Form::Create => vec![
            field("Names", "example.com www.example.com", Text),
            field("Make", "", Choice(DOCUMENTS, 0)),
            field("Key", "", Choice(KEYS, 0)),
            field("Organisation", "optional", Text),
            field("Days", "90, for a self-signed certificate", Text),
            field("Save as", "worked out from the first name", Path),
        ],
    }
}

/// What a form produced
pub type Outcome = Vec<TestResult>;

pub struct Files {
    form: usize,
    fields: Vec<Field>,
    /// The field being filled in, or none while choosing a form
    at: Option<usize>,
    running: bool,
    result: Option<Result<Outcome, String>>,
    scroll: usize,
    /// The answers last run, and those whose file may be replaced now that
    /// it has been asked about
    asked: String,
    replace: Option<String>,
}

impl Default for Files {
    fn default() -> Self {
        Self {
            form: 0,
            fields: fields(Form::Inspect),
            at: None,
            running: false,
            result: None,
            scroll: 0,
            asked: String::new(),
            replace: None,
        }
    }
}

impl Files {
    pub fn open(&mut self, form: Form) {
        self.choose(FORMS.iter().position(|f| f.0 == form).unwrap_or(0));
        self.at = Some(0);
    }

    fn choose(&mut self, form: usize) {
        *self = Self {
            form,
            fields: fields(FORMS[form].0),
            ..Self::default()
        };
    }

    pub fn inspect(&mut self, path: &str) {
        self.open(Form::Inspect);
        self.fields[0].input = Input::new(path);
    }

    pub fn busy(&self) -> bool {
        self.running
    }

    pub fn editing(&self, screen: Screen) -> bool {
        screen == Screen::Files && self.at.is_some()
    }

    pub fn input(&mut self) -> Option<&mut Input> {
        let field = self.fields.get_mut(self.at?)?;
        match field.kind {
            Kind::Choice(..) => None,
            _ => Some(&mut field.input),
        }
    }

    pub fn finish(&mut self, result: Result<Outcome, String>) {
        self.running = false;
        self.scroll = 0;
        let taken = matches!(&result, Err(e) if e.contains("already exists"));
        self.replace = taken.then(|| self.asked.clone());
        self.result = Some(result);
    }

    pub fn keys(&self) -> Vec<(&'static str, &'static str)> {
        match self.at.map(|a| &self.fields[a].kind) {
            None => vec![
                ("↑↓", "choose"),
                ("Enter", "fill in"),
                ("PgUp PgDn", "scroll"),
            ],
            Some(Kind::Choice(..)) => vec![
                ("←→", "change"),
                ("↑↓", "field"),
                ("Enter", "go"),
                ("Esc", "back"),
            ],
            Some(Kind::Path) => vec![
                ("→", "complete"),
                ("↑↓", "field"),
                ("Enter", "go"),
                ("Esc", "back"),
            ],
            Some(_) => vec![("↑↓", "field"), ("Enter", "go"), ("Esc", "back")],
        }
    }

    /// Every answer in the form, to tell whether anything has changed
    fn answers(&self) -> String {
        let one = |f: &Field| match f.kind {
            Kind::Choice(_, i) => i.to_string(),
            _ => f.input.text(),
        };
        self.fields.iter().map(one).collect::<Vec<_>>().join("\n")
    }

    fn text(&self, label: &str) -> String {
        let f = self.fields.iter().find(|f| f.label == label);
        f.map(|f| f.input.text().trim().to_string())
            .unwrap_or_default()
    }

    fn path(&self, label: &str) -> PathBuf {
        expand(&self.text(label))
    }

    fn choice(&self, label: &str) -> usize {
        self.fields
            .iter()
            .find(|f| f.label == label)
            .map_or(0, |f| {
                if let Kind::Choice(_, i) = f.kind {
                    i
                } else {
                    0
                }
            })
    }
}

/// `~` as people type it
fn expand(text: &str) -> PathBuf {
    match (text.strip_prefix("~/"), dirs::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(text),
    }
}

/// The rest of the only path, or the part shared by every path, that starts
/// with what was typed
fn completion(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let path = expand(text);
    let (dir, start) = match text.ends_with('/') {
        true => (path, String::new()),
        false => {
            let dir = path.parent().unwrap_or(Path::new("")).to_path_buf();
            (
                dir,
                path.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
            )
        }
    };
    let dir = if dir.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        dir
    };
    let mut ends: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let hidden = name.starts_with('.') && !start.starts_with('.');
            let end = name.strip_prefix(&start).filter(|_| !hidden)?;
            Some(if e.path().is_dir() {
                format!("{end}/")
            } else {
                end.to_string()
            })
        })
        .collect();
    let Some(mut shared) = ends.pop() else {
        return String::new();
    };
    for e in &ends {
        while !e.starts_with(&shared) {
            shared.pop();
        }
    }
    shared
}

impl App {
    pub(super) fn files_key(&mut self, k: KeyEvent) {
        let w = &mut self.files;
        let last = w.fields.len() - 1;
        match k.code {
            KeyCode::PageDown => return w.scroll += 10,
            KeyCode::PageUp => return w.scroll = w.scroll.saturating_sub(10),
            _ => {}
        }
        let Some(at) = w.at else {
            match k.code {
                KeyCode::Down | KeyCode::Char('j') => w.choose((w.form + 1).min(FORMS.len() - 1)),
                KeyCode::Up | KeyCode::Char('k') => w.choose(w.form.saturating_sub(1)),
                KeyCode::Enter | KeyCode::Right => w.at = Some(0),
                _ => {}
            }
            return;
        };
        match k.code {
            KeyCode::Esc => w.at = None,
            KeyCode::Down | KeyCode::Tab => w.at = Some((at + 1).min(last)),
            KeyCode::Up | KeyCode::BackTab => w.at = Some(at.saturating_sub(1)),
            KeyCode::Enter => self.run_form(),
            _ => {
                let field = &mut w.fields[at];
                match &mut field.kind {
                    Kind::Choice(all, i) => match k.code {
                        KeyCode::Right | KeyCode::Char(' ') => *i = (*i + 1) % all.len(),
                        KeyCode::Left => *i = (*i + all.len() - 1) % all.len(),
                        _ => {}
                    },
                    Kind::Path if k.code == KeyCode::Right && field.input.at_end() => {
                        let end = completion(&field.input.text());
                        field.input.insert(&end);
                    }
                    _ => {
                        field.input.key(k);
                    }
                }
            }
        }
    }

    /// Run the open form away from the drawing, since RSA keys take a while
    pub(super) fn run_form(&mut self) {
        let w = &mut self.files;
        if w.running {
            return;
        }
        // Go to the first box that has to be filled in.
        let needed = |f: &Field| {
            matches!(f.label, "File" | "Certificate" | "Chain" | "Names")
                || (f.label == "Private key" && w.form == 1)
        };
        if let Some(empty) = w
            .fields
            .iter()
            .position(|f| needed(f) && f.input.is_empty())
        {
            w.at = Some(empty);
            let label = w.fields[empty].label;
            return self.say(CheckStatus::Warning, format!("Fill in \"{label}\" first"));
        }
        w.asked = w.answers();
        let force = w.replace.as_ref() == Some(&w.asked);
        let work: Box<dyn FnOnce() -> anyhow::Result<Outcome> + Send> = match FORMS[w.form].0 {
            Form::Inspect => {
                let (path, password) = (w.path("File"), secret(w.text("Password")));
                Box::new(move || {
                    let (results, _): Read = commands::inspect(&[path], password.as_deref())?;
                    Ok(results)
                })
            }
            Form::Pair => {
                let (cert, key) = (w.path("Certificate"), w.path("Private key"));
                Box::new(move || Ok(vec![commands::verify_pair(&cert, &key)?]))
            }
            Form::Chain => {
                let (path, host, roots) = (
                    w.path("Chain"),
                    secret(w.text("Host name")),
                    Arc::clone(&self.options.roots),
                );
                Box::new(move || {
                    Ok(vec![commands::verify_chain(
                        &path,
                        host.as_deref(),
                        &roots,
                    )?])
                })
            }
            Form::Convert => {
                let to = [
                    DetectedFormat::Pem,
                    DetectedFormat::Der,
                    DetectedFormat::Pkcs12,
                ][w.choice("To")];
                let (path, key) = (w.path("File"), w.path("Private key"));
                let (password, out) = (secret(w.text("Password")), w.path("Save as"));
                Box::new(move || {
                    let key = (!key.as_os_str().is_empty()).then_some(key);
                    let out = if out.as_os_str().is_empty() {
                        convert::default_output_path(&path, to)
                    } else {
                        out
                    };
                    let made = convert::convert(&path, key.as_deref(), to, password.as_deref())?;
                    disk::save(&out, &made.bytes, made.private, force)?;
                    let mut r = TestResult::new(
                        "Converted",
                        CheckStatus::Pass,
                        format!("Saved {}", out.display()),
                    );
                    r.recommendations.extend(made.note);
                    Ok(vec![r])
                })
            }
            Form::Create => {
                let names: Vec<String> = w
                    .text("Names")
                    .split([' ', ','])
                    .filter(|n| !n.is_empty())
                    .map(String::from)
                    .collect();
                let days = w.text("Days");
                let days = if days.is_empty() {
                    Ok(90)
                } else {
                    days.parse::<u32>()
                };
                let Ok(days @ 1..=36_500) = days else {
                    return self.say(
                        CheckStatus::Fail,
                        "\"Days\" must be a number from 1 to 36500",
                    );
                };
                let days = (w.choice("Make") == 1).then_some(days);
                let order = Order {
                    names,
                    organisation: secret(w.text("Organisation")),
                    key_type: KEY_TYPES[w.choice("Key")],
                };
                let base = w.path("Save as");
                Box::new(move || {
                    let base = if base.as_os_str().is_empty() {
                        commands::base_name(&order.names[0])
                    } else {
                        base
                    };
                    let (key, document) = commands::create_files(&order, days, &base, force)?;
                    let text = format!("Saved {} and {}", key.display(), document.display());
                    let mut r = TestResult::new("Created", CheckStatus::Pass, text);
                    r = r.with_step(crate::models::TestStep::warning(
                        "Keep the .key file secret",
                        "Anyone who has it can pretend to be your server",
                    ));
                    Ok(vec![r])
                })
            }
        };
        w.running = true;
        let tx = self.tx.clone();
        tokio::task::spawn_blocking(move || {
            let _ = tx.send(super::Msg::File(work().map_err(|e| format!("{e:#}"))));
        });
    }

    pub(super) fn draw_files(&mut self, f: &mut Frame, body: Rect) {
        let w = &mut self.files;
        let side = if body.width >= 90 { 32 } else { 0 };
        if side > 0 {
            let i = panel(
                f,
                Rect {
                    width: side,
                    ..body
                },
                "Certificate files",
                s("", DIM),
            );
            for (k, (_, name)) in FORMS.iter().enumerate() {
                let y = i.y + 1 + 2 * k as u16;
                let on = k == w.form;
                if on {
                    highlight(f, i, y);
                }
                put_in(
                    f,
                    Rect { y, ..i },
                    if on { b(*name, PAPER) } else { s(*name, DIM) },
                );
            }
        }
        let x = if side > 0 { side + 1 } else { 0 };
        let height = w.fields.len() as u16 + 3;
        let area = Rect {
            x,
            width: body.width - x,
            height,
            ..body
        };
        let i = panel(
            f,
            area,
            FORMS[w.form].1,
            s(
                if side == 0 && w.at.is_none() {
                    "↑↓ for others"
                } else {
                    ""
                },
                DIM,
            ),
        );
        for (k, field) in w.fields.iter().enumerate() {
            let y = i.y + 1 + k as u16;
            let on = w.at == Some(k);
            if on {
                highlight(f, i, y);
            }
            put(
                f,
                i.x,
                y,
                s(format!("{:<14}", field.label), if on { BLUE } else { DIM }),
            );
            let at = Rect::new(i.x + 14, y, i.width - 14, 1);
            let room = usize::from(at.width);
            let line = match &field.kind {
                Kind::Choice(all, i) => {
                    let arrows = |t: &'static str| s(t, if on { BLUE } else { LINE });
                    Line::from(vec![arrows("‹ "), b(all[*i], PAPER), arrows(" ›")])
                }
                Kind::Secret => {
                    let hidden = Input::new(&"•".repeat(field.input.text().chars().count()));
                    hidden.line(
                        if field.input.is_empty() {
                            field.hint
                        } else {
                            ""
                        },
                        on,
                        room,
                    )
                }
                kind => {
                    let text = field.input.text();
                    let end = match kind {
                        Kind::Path if on && !text.is_empty() => completion(&text),
                        _ => String::new(),
                    };
                    let ghost = if text.is_empty() { field.hint } else { &end };
                    field.input.line(ghost, on, room)
                }
            };
            put_in(f, at, line);
        }

        let area = Rect {
            y: body.y + height + 1,
            height: body.height - height - 1,
            ..area
        };
        let i = panel(f, area, "Result", s("", DIM));
        if i.height < 2 {
            return;
        }
        let area = Rect {
            y: i.y + 1,
            height: i.height - 1,
            ..i
        };
        let room = usize::from(area.width);
        let lines: Vec<Line> = match &w.result {
            _ if w.running => vec![Line::from(b("Working", BLUE))],
            None => vec![Line::from(s("Fill in the form, then press Enter.", DIM))],
            Some(Err(e)) => {
                let text = crate::cli::print::wrap(e, room - 2);
                let mut l: Vec<Line> = text
                    .into_iter()
                    .map(|t| Line::from(s(format!("  {t}"), PAPER)))
                    .collect();
                l[0].spans[0] = s(l[0].spans[0].content.trim_start().to_string(), PAPER);
                l[0].spans.insert(0, icon(CheckStatus::Fail));
                if w.replace.as_ref() == Some(&w.answers()) {
                    l[0] = Line::from(vec![
                        icon(CheckStatus::Warning),
                        s(e.replace(". Use --force to replace it", ""), PAPER),
                    ]);
                    l.truncate(1);
                    l.push(Line::from(b("  Press Enter again to replace it.", BLUE)));
                }
                l
            }
            Some(Ok(list)) => list.iter().flat_map(|r| doc::titled(r, room)).collect(),
        };
        w.scroll = scrolled(f, area, &lines, w.scroll);
    }
}

/// An empty box means not given
fn secret(text: String) -> Option<String> {
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_complete_as_far_as_they_agree() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["server.pem", "server.key", "other.pem", ".hidden"] {
            std::fs::write(dir.path().join(name), "").unwrap();
        }
        std::fs::create_dir(dir.path().join("certs")).unwrap();
        let at = |t: &str| completion(&format!("{}/{t}", dir.path().display()));
        assert_eq!(at("se"), "rver.");
        assert_eq!(at("server.k"), "ey");
        assert_eq!(at("ce"), "rts/");
        assert_eq!(at("zz"), "");
    }

    #[test]
    fn choices_and_key_types_line_up() {
        for (label, kind) in KEYS.iter().zip(KEY_TYPES) {
            assert_eq!(*label, kind.label());
        }
    }
}
