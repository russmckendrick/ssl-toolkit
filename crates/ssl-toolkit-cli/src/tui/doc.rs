//! Turn a result into coloured lines of a given width

use super::draw::{BLUE, DIM, PAPER, b, icon, s, width};
use crate::cli::print::{columns, wrap};
use crate::models::{DetailSection, TestResult};
use ratatui::text::Line;

fn pad(text: &str, to: usize) -> String {
    format!("{text}{}", " ".repeat(to.saturating_sub(width(text))))
}

/// A result with its title, as in a list of them
pub fn titled(r: &TestResult, w: usize) -> Vec<Line<'static>> {
    let mut out = vec![Line::from(vec![icon(r.status), b(r.title.clone(), PAPER)])];
    out.extend(lines(r, w));
    out.push(Line::default());
    out
}

pub fn lines(r: &TestResult, w: usize) -> Vec<Line<'static>> {
    let mut out: Vec<Line> = Vec::new();
    if !r.summary.is_empty() {
        out.extend(
            wrap(&r.summary, w)
                .into_iter()
                .map(|l| Line::from(s(l, PAPER))),
        );
        out.push(Line::default());
    }
    for step in &r.test_steps {
        for (i, l) in wrap(&step.description, w.saturating_sub(2))
            .into_iter()
            .enumerate()
        {
            let lead = if i == 0 {
                icon(step.status)
            } else {
                s("  ", DIM)
            };
            out.push(Line::from(vec![lead, s(l, PAPER)]));
        }
        if let Some(d) = &step.details {
            let text = wrap(d, w.saturating_sub(2));
            out.extend(
                text.into_iter()
                    .map(|l| Line::from(s(format!("  {l}"), DIM))),
            );
        }
    }
    if !r.test_steps.is_empty() {
        out.push(Line::default());
    }
    for d in &r.details {
        detail(&mut out, d, w);
        out.push(Line::default());
    }
    while out.last().is_some_and(|l| l.width() == 0) {
        out.pop();
    }
    out
}

fn detail(out: &mut Vec<Line<'static>>, d: &DetailSection, w: usize) {
    let heading = |out: &mut Vec<Line<'static>>, t: &Option<String>| {
        if let Some(t) = t {
            out.push(Line::from(b(t.clone(), BLUE)));
        }
    };
    match d {
        DetailSection::KeyValue { title, pairs } => {
            heading(out, title);
            let col = pairs.iter().map(|p| width(&p.0)).max().unwrap_or(0) + 2;
            for (k, v) in pairs {
                for (i, l) in wrap(v, w.saturating_sub(col)).into_iter().enumerate() {
                    let key = if i == 0 { pad(k, col) } else { " ".repeat(col) };
                    out.push(Line::from(vec![s(key, DIM), s(l, PAPER)]));
                }
            }
        }
        DetailSection::Table {
            title,
            headers,
            rows,
        } => {
            heading(out, title);
            let (cols, rows) = columns(headers, rows, w);
            let head: String = headers
                .iter()
                .zip(&cols)
                .map(|(h, w)| pad(h, *w) + "  ")
                .collect();
            out.push(Line::from(s(head, DIM)));
            for cells in rows {
                for i in 0..cells.iter().map(Vec::len).max().unwrap_or(0) {
                    let text =
                        |(c, w): (&Vec<String>, &usize)| pad(c.get(i).map_or("", |s| s), *w) + "  ";
                    let line: String = cells.iter().zip(&cols).map(text).collect();
                    out.push(Line::from(s(line, PAPER)));
                }
            }
        }
        DetailSection::List { title, items } => {
            heading(out, title);
            out.extend(items.iter().map(|i| Line::from(s(i.clone(), PAPER))));
        }
        DetailSection::Text { title, content } => {
            heading(out, title);
            out.extend(
                wrap(content, w)
                    .into_iter()
                    .map(|l| Line::from(s(l, PAPER))),
            );
        }
        DetailSection::CertificateChain { certificates } => {
            heading(out, &Some("Chain".into()));
            for c in certificates {
                out.push(Line::from(vec![
                    s(c.subject_cn.clone(), PAPER),
                    s(format!("  until {}", c.valid_until), DIM),
                ]));
            }
        }
    }
}
