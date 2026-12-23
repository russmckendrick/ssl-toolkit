//! Results as text, for terminals and logs
//!
//! Everything is built as a string first, then written once by [`emit`].

use crate::assess::{Assessment, Category};
use crate::brand;
use crate::models::*;
use crate::runner::{Event, Notify, Scan, Stage};
use crate::sections;
use crate::store::{Row, Snapshot};
use console::{StyledObject, measure_text_width, style};
use indicatif::{ProgressBar, ProgressStyle};
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

/// Write to standard output. A closed pipe, as in `| head`, is not an error.
pub fn emit(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

/// Take out control characters. Names and headers come from servers, and could
/// otherwise move the cursor or change the terminal's title.
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn width() -> usize {
    match console::Term::stdout().size_checked() {
        Some((_, w)) => usize::from(w).clamp(40, 120),
        None => 100,
    }
}

fn paint<T: std::fmt::Display>(text: T, s: CheckStatus) -> StyledObject<T> {
    brand::paint(text, tone(s))
}

/// The brand colour for a status
pub fn tone(s: CheckStatus) -> brand::Rgb {
    match s {
        CheckStatus::Pass => brand::PASS,
        CheckStatus::Warning => brand::WARN,
        CheckStatus::Fail => brand::FAIL,
    }
}

fn heading(text: &str) -> StyledObject<String> {
    brand::paint(clean(text), brand::BLUE).bold()
}

pub fn icon(s: CheckStatus) -> String {
    let text = match s {
        CheckStatus::Pass => "✓",
        CheckStatus::Warning => "!",
        CheckStatus::Fail => "✗",
    };
    paint(text, s).bold().to_string()
}

fn pad(text: &str, to: usize) -> String {
    format!(
        "{text}{}",
        " ".repeat(to.saturating_sub(measure_text_width(text)))
    )
}

/// Break text into lines at spaces, and inside words only when it must
pub fn wrap(text: &str, to: usize) -> Vec<String> {
    let to = to.max(8);
    let mut lines = vec![String::new()];
    for word in clean(text).split(' ') {
        let mut word = word.to_string();
        let last = lines.last_mut().expect("never empty");
        let room = to.saturating_sub(measure_text_width(last) + usize::from(!last.is_empty()));
        if measure_text_width(&word) <= room {
            if !last.is_empty() {
                last.push(' ');
            }
            last.push_str(&word);
            continue;
        }
        if last.is_empty() {
            lines.pop();
        }
        while measure_text_width(&word) > to {
            let mut head = String::new();
            while let Some(c) = word.chars().next() {
                if measure_text_width(&head) + measure_text_width(&c.to_string()) > to {
                    // Prefer to break after punctuation, as in a fingerprint.
                    if let Some(at) = head.rfind([':', ',', '/']).filter(|at| at * 2 > to) {
                        word.insert_str(0, &head.split_off(at + 1));
                    }
                    break;
                }
                head.push(c);
                word.remove(0);
            }
            lines.push(head);
        }
        lines.push(word);
    }
    lines
}

/// Text that starts in a column, with later lines lined up under the first
fn hang(out: &mut String, lead: &str, text: &str, dim: bool) {
    let indent = measure_text_width(lead);
    for (i, line) in wrap(text, width() - indent).iter().enumerate() {
        let lead = if i == 0 {
            lead.to_string()
        } else {
            " ".repeat(indent)
        };
        let line = if dim {
            style(line).dim().to_string()
        } else {
            line.clone()
        };
        *out += &format!("{lead}{line}\n");
    }
}

/// The mark and a title, at the top of every report
pub fn header(title: &str) -> String {
    format!(
        "\n{}  {}\n",
        brand::inline_mark(),
        style(clean(title)).bold()
    )
}

pub fn lockup() -> String {
    let mut out = String::from("\n");
    for line in brand::lockup_lines() {
        out += &format!("  {line}\n");
    }
    out
}

pub fn grade(g: Grade) -> String {
    paint(g.as_str(), g.status()).bold().to_string()
}

fn meter(score: u32, cells: usize) -> String {
    let on = (score as usize * cells).div_ceil(100).min(cells);
    let status = Grade::from_score(score).status();
    format!(
        "{}{}",
        paint("█".repeat(on), status),
        style("░".repeat(cells - on)).dim()
    )
}

/// One scan. `verbose` shows every detail rather than a line for each check.
pub fn scan(s: &Scan, verbose: bool) -> String {
    let mut out = header(&s.target.label());
    let place =
        s.ip.map_or(String::new(), |ip| format!("{ip} port {}, ", s.target.port));
    out += &format!(
        "    {}\n\n",
        style(format!("{place}checked in {:.1} s", s.took_ms / 1000.0)).dim()
    );
    if let Some(a) = &s.assessment {
        out += &format!(
            "    {}  {}\n",
            brand::block(a.grade.as_str(), tone(a.grade.status())),
            style(format!("{} out of 100", a.score)).bold()
        );
        out += &format!("    {}\n\n", crate::export::html::verdict(s));
        for c in Category::ALL {
            let n = a.category(c);
            out += &format!("    {} {} {n}\n", pad(c.label(), 13), meter(n, 24));
        }
        out.push('\n');
        out += &problems(a);
    }
    for r in sections::all(s) {
        out += &if verbose { section(&r) } else { line(&r) };
    }
    out.push('\n');
    out
}

fn problems(a: &Assessment) -> String {
    if a.problems.is_empty() {
        return String::new();
    }
    let mut out = format!("{}\n", heading("What to fix"));
    for p in &a.problems {
        let gain = if p.gain > 0 {
            format!("  +{}", p.gain)
        } else {
            String::new()
        };
        let icon = match p.status {
            // Nothing is wrong, so this is only advice.
            CheckStatus::Pass => brand::paint("+", brand::BLUE).bold().to_string(),
            s => icon(s),
        };
        out += &format!(
            "  {icon} {}{}\n",
            clean(&p.title),
            brand::paint(gain, brand::PASS).bold()
        );
        hang(&mut out, "    ", &p.why, true);
    }
    out.push('\n');
    out
}

fn line(r: &TestResult) -> String {
    let mut out = String::new();
    let lead = format!("{} {} ", icon(r.status), pad(&clean(&r.title), 21));
    hang(&mut out, &lead, &r.summary, false);
    out
}

/// Every detail of one result
pub fn section(r: &TestResult) -> String {
    let mut out = format!("{} {}\n", icon(r.status), heading(&r.title));
    if !r.summary.is_empty() {
        hang(&mut out, "  ", &r.summary, false);
    }
    for s in &r.test_steps {
        out += &format!("  {} {}\n", icon(s.status), clean(&s.description));
        if let Some(d) = &s.details {
            hang(&mut out, "    ", d, true);
        }
    }
    for d in &r.details {
        detail(&mut out, d);
    }
    out.push('\n');
    out
}

fn detail(out: &mut String, d: &DetailSection) {
    let title = |out: &mut String, t: &Option<String>| {
        if let Some(t) = t {
            *out += &format!("\n  {}\n", style(clean(t)).bold());
        }
    };
    match d {
        DetailSection::KeyValue { title: t, pairs } => {
            title(out, t);
            let col = pairs
                .iter()
                .map(|p| measure_text_width(&p.0))
                .max()
                .unwrap_or(0);
            for (k, v) in pairs {
                hang(out, &format!("  {}  ", style(pad(k, col)).dim()), v, false);
            }
        }
        DetailSection::Table {
            title: t,
            headers,
            rows,
        } => {
            title(out, t);
            *out += &table(headers, rows);
        }
        DetailSection::List { title: t, items } => {
            title(out, t);
            hang(out, "  ", &items.join(", "), false);
        }
        DetailSection::Text { title: t, content } => {
            title(out, t);
            hang(out, "  ", content, false);
        }
        DetailSection::CertificateChain { certificates } => {
            title(out, &Some("Chain".into()));
            for (i, c) in certificates.iter().rev().enumerate() {
                let branch = if i == 0 {
                    String::new()
                } else {
                    format!("{}└ ", "  ".repeat(i - 1))
                };
                *out += &format!(
                    "  {}{} {}\n",
                    style(branch).dim(),
                    clean(&c.subject_cn),
                    style(format!("until {}", c.valid_until)).dim()
                );
            }
        }
    }
}

/// Columns as wide as their contents. The widest gives way if they do not fit.
pub fn table(headers: &[String], rows: &[Vec<String>]) -> String {
    painted_table(headers, &cleaned(rows))
}

/// A table whose cells may hold colours. Text from elsewhere must be cleaned
/// before it goes in.
fn painted_table(headers: &[String], rows: &[Vec<String>]) -> String {
    let (cols, rows) = layout(headers, rows, width().saturating_sub(2));
    let mut out = String::from("  ");
    for (h, w) in headers.iter().zip(&cols) {
        out += &format!("{}  ", style(pad(h, *w)).dim());
    }
    out = out.trim_end().to_string() + "\n";
    for cells in &rows {
        for i in 0..cells.iter().map(Vec::len).max().unwrap_or(0) {
            let line: String = cells
                .iter()
                .zip(&cols)
                .map(|(c, w)| pad(c.get(i).map_or("", |s| s), *w) + "  ")
                .collect();
            out += &format!("  {}\n", line.trim_end());
        }
    }
    out
}

fn cleaned(rows: &[Vec<String>]) -> Vec<Vec<String>> {
    let row = |r: &Vec<String>| r.iter().map(|c| clean(c)).collect();
    rows.iter().map(row).collect()
}

/// Work out column widths, and wrap each cell to its column
pub fn columns(
    headers: &[String],
    rows: &[Vec<String>],
    width: usize,
) -> (Vec<usize>, Vec<Vec<Vec<String>>>) {
    layout(headers, &cleaned(rows), width)
}

fn layout(
    headers: &[String],
    rows: &[Vec<String>],
    width: usize,
) -> (Vec<usize>, Vec<Vec<Vec<String>>>) {
    let mut cols: Vec<usize> = headers.iter().map(|h| measure_text_width(h)).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate().take(cols.len()) {
            cols[i] = cols[i].max(measure_text_width(c));
        }
    }
    let room = width.saturating_sub(2 * cols.len());
    while cols.iter().sum::<usize>() > room {
        let widest = (0..cols.len()).max_by_key(|i| cols[*i]).unwrap_or(0);
        if cols[widest] <= 8 {
            break;
        }
        cols[widest] -= 1;
    }
    let rows = rows
        .iter()
        .map(|r| {
            // Coloured cells are short, and must not be cut in two.
            let cell = |(c, w): (&String, &usize)| match measure_text_width(c) <= *w {
                true => vec![c.clone()],
                false => wrap(c, *w),
            };
            r.iter().zip(&cols).map(cell).collect()
        })
        .collect();
    (cols, rows)
}

/// Several results, one line each
pub fn snapshots(list: &[Snapshot], times: bool) -> String {
    let mut headers = vec!["", "Server", "Grade", "Score", "Certificate", "Notes"];
    if times {
        headers.insert(1, "Checked");
    }
    let headers: Vec<String> = headers.into_iter().map(String::from).collect();
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|s| {
            let days = s.days_left();
            let cert = match days {
                Some(d) if d < 0 => paint("expired".to_string(), CheckStatus::Fail).to_string(),
                Some(d) if d < 14 => paint(format!("{d} days"), CheckStatus::Warning).to_string(),
                Some(d) => format!("{d} days"),
                None => "-".into(),
            };
            let note = s
                .error
                .as_deref()
                .map_or_else(|| thing_count(s.problems.len()), clean);
            let mut row = vec![
                icon(s.grade.status()),
                clean(&s.target),
                grade(s.grade),
                s.score.to_string(),
                cert,
                note,
            ];
            if times {
                let local = s.at.with_timezone(&chrono::Local);
                row.insert(1, local.format("%Y-%m-%d %H:%M").to_string());
            }
            row
        })
        .collect();
    painted_table(&headers, &rows)
}

fn thing_count(n: usize) -> String {
    match n {
        0 => "Nothing to fix".into(),
        1 => "1 thing to look at".into(),
        n => format!("{n} things to look at"),
    }
}

/// Two results side by side, with a mark beside what differs
pub fn comparison(left: &str, right: &str, rows: &[Row]) -> String {
    let headers = ["", "", left, right].map(clean);
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            let mark = if r.same {
                " ".into()
            } else {
                brand::paint("≠", brand::WARN).to_string()
            };
            vec![mark, clean(&r.label), clean(&r.left), clean(&r.right)]
        })
        .collect();
    painted_table(&headers, &rows)
}

/// A spinner on standard error that follows a scan. Silent when not a terminal.
pub struct Progress(ProgressBar);

impl Progress {
    pub fn new(message: &str) -> Self {
        let bar = ProgressBar::new_spinner();
        bar.set_style(
            ProgressStyle::with_template("{spinner:.blue}  {msg}")
                .expect("valid template")
                // The mark, opening and closing.
                .tick_strings(&[
                    "[   ]", "[  ] ", "[ ]  ", "[]   ", "[ ]  ", "[  ] ", "[]   ",
                ]),
        );
        bar.set_message(clean(message));
        bar.enable_steady_tick(Duration::from_millis(110));
        Self(bar)
    }

    pub fn notify(&self) -> Notify {
        let bar = self.0.clone();
        Arc::new(move |e| {
            if let Event::Started(stage) = e {
                bar.set_message(match stage {
                    Stage::Protocols => "Trying every version and cipher".to_string(),
                    s => s.label().to_string(),
                });
            }
        })
    }

    pub fn say(&self, text: String) {
        self.0.set_message(clean(&text));
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.0.finish_and_clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapping_keeps_every_word_and_the_width() {
        let lines = wrap("one two three-is-much-too-long four", 10);
        assert!(
            lines.iter().all(|l| measure_text_width(l) <= 10),
            "{lines:?}"
        );
        assert_eq!(
            lines.concat().replace(' ', ""),
            "onetwothree-is-much-too-longfour"
        );
    }

    #[test]
    fn servers_cannot_send_terminal_codes() {
        assert_eq!(clean("a\x1b]0;x\x07b"), "a ]0;x b");
        let t = table(&["h".into()], &[vec!["a\x1b[2Jb\n".into()]]);
        assert!(!t.contains("\x1b[2J"));
        // Whole sequences and nothing else, which once slipped through.
        let t = table(&["h".into()], &[vec!["a\x1b[2J\x1b[Hb\x1b]0;x\x07".into()]]);
        assert!(!t.contains("\x1b[2J") && !t.contains("\x1b]0"));
    }

    #[test]
    fn a_scan_prints_with_and_without_details() {
        let s = crate::export::tests::sample();
        let (short, long) = (scan(&s, false), scan(&s, true));
        assert!(short.contains("What to fix") && short.contains("example.com"));
        assert!(long.len() > short.len() && long.contains("Subject Alternative Names"));
    }
}
