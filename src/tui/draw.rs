//! Drawing: text at a position, panels, pixels, and fewer colours when needed

use crate::brand::{self, Rgb};
use crate::models::{CheckStatus, Grade};
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

const fn c(rgb: Rgb) -> Color {
    Color::Rgb(rgb.0, rgb.1, rgb.2)
}

pub const INK: Color = c(brand::INK);
pub const SURFACE: Color = c(brand::SURFACE);
pub const RAISED: Color = c(brand::RAISED);
pub const LINE: Color = c(brand::LINE);
pub const DIM: Color = c(brand::DIM);
pub const PAPER: Color = c(brand::PAPER);
pub const BLUE: Color = c(brand::BLUE);
pub const PASS: Color = c(brand::PASS);
pub const WARN: Color = c(brand::WARN);
pub const FAIL: Color = c(brand::FAIL);

/// Plain text in one colour
pub fn s(text: impl Into<String>, fg: Color) -> Span<'static> {
    Span::styled(text.into(), Style::new().fg(fg))
}

/// Bold text in one colour
pub fn b(text: impl Into<String>, fg: Color) -> Span<'static> {
    Span::styled(text.into(), Style::new().fg(fg).bold())
}

/// Dark text on a block of colour
pub fn chip(text: impl Into<String>, bg: Color) -> Span<'static> {
    Span::styled(
        format!(" {} ", text.into()),
        Style::new().fg(INK).bg(bg).bold(),
    )
}

fn rgb(c: Color) -> Rgb {
    if let Color::Rgb(r, g, b) = c {
        (r, g, b)
    } else {
        brand::PAPER
    }
}

pub fn mix(from: Color, to: Color, t: f32) -> Color {
    let (a, z, t) = (rgb(from), rgb(to), t.clamp(0.0, 1.0));
    let m = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color::Rgb(m(a.0, z.0), m(a.1, z.1), m(a.2, z.2))
}

pub fn ease(t: f32) -> f32 {
    1.0 - (1.0 - t.clamp(0.0, 1.0)).powi(3)
}

/// How far `t` is between two times
pub fn seg(t: f32, from: f32, to: f32) -> f32 {
    ((t - from) / (to - from)).clamp(0.0, 1.0)
}

pub fn tone(s: CheckStatus) -> Color {
    match s {
        CheckStatus::Pass => PASS,
        CheckStatus::Warning => WARN,
        CheckStatus::Fail => FAIL,
    }
}

pub fn score_tone(score: f32) -> Color {
    tone(Grade::from_score(score.round() as u32).status())
}

pub fn icon(s: CheckStatus) -> Span<'static> {
    let text = match s {
        CheckStatus::Pass => "✓ ",
        CheckStatus::Warning => "! ",
        CheckStatus::Fail => "✗ ",
    };
    b(text, tone(s))
}

pub fn grade_chip(g: Grade) -> Span<'static> {
    chip(format!("{:<2}", g.as_str()), tone(g.status()))
}

pub fn width(text: &str) -> usize {
    UnicodeWidthStr::width(text)
}

/// Shorten to a width, ending in "…" when something was cut
pub fn cut(text: &str, to: usize) -> String {
    if width(text) <= to {
        return text.to_string();
    }
    let mut out = String::new();
    for ch in text.chars() {
        if width(&out) + ch.width().unwrap_or(0) + 1 > to {
            break;
        }
        out.push(ch);
    }
    if to > 0 { out + "…" } else { out }
}

/// Shorten a line of spans, keeping their colours
pub fn fit(line: Line<'static>, to: usize) -> Line<'static> {
    if line.width() <= to {
        return line;
    }
    let (mut left, mut spans) = (to, Vec::new());
    for span in line.spans {
        let w = span.width();
        if w > left {
            spans.push(Span::styled(cut(&span.content, left), span.style));
            break;
        }
        left -= w;
        spans.push(span);
    }
    Line::from(spans)
}

/// Draw a line of text, cut at the edge of the screen
pub fn put(f: &mut Frame, x: u16, y: u16, line: impl Into<Line<'static>>) {
    let area = f.area();
    if x < area.width {
        put_in(f, Rect::new(x, y, area.width - x, 1), line);
    }
}

/// Draw a line of text on the first row of a space, cut to its width
pub fn put_in(f: &mut Frame, at: Rect, line: impl Into<Line<'static>>) {
    let at = at.intersection(f.area());
    if !at.is_empty() {
        f.render_widget(
            fit(line.into(), usize::from(at.width)),
            Rect { height: 1, ..at },
        );
    }
}

/// Draw text that ends just before a column
pub fn right(f: &mut Frame, x: u16, y: u16, line: impl Into<Line<'static>>) {
    let line = line.into();
    put(f, x.saturating_sub(line.width() as u16), y, line);
}

pub fn fill(f: &mut Frame, area: Rect, bg: Color) {
    let area = area.intersection(f.area());
    let buf = f.buffer_mut();
    for pos in area.positions() {
        buf[pos].reset();
        buf[pos].set_bg(bg).set_fg(PAPER);
    }
}

/// A panel with a title bar. Returns the space inside.
pub fn panel(f: &mut Frame, area: Rect, title: &str, note: impl Into<Line<'static>>) -> Rect {
    let area = area.intersection(f.area());
    if area.width < 6 || area.height < 2 {
        return Rect::default();
    }
    fill(f, area, SURFACE);
    fill(f, Rect { height: 1, ..area }, RAISED);
    let note = fit(
        note.into(),
        usize::from(area.width.saturating_sub(7 + width(title) as u16)),
    );
    put_in(f, inset(area), b(title, PAPER));
    right(f, area.right() - 2, area.y, note);
    Rect::new(area.x + 2, area.y + 1, area.width - 4, area.height - 1)
}

fn inset(a: Rect) -> Rect {
    Rect::new(a.x + 2, a.y, a.width.saturating_sub(4), a.height)
}

/// A highlighted row, wide enough to reach the edges of its panel
pub fn highlight(f: &mut Frame, inside: Rect, y: u16) {
    if y < inside.bottom() && inside.x >= 2 {
        fill(f, Rect::new(inside.x - 2, y, inside.width + 4, 1), RAISED);
        put(f, inside.x - 2, y, b("▌", BLUE));
    }
}

pub fn bar(filled: f32, cells: usize, on: Color) -> Vec<Span<'static>> {
    let n = ((cells as f32 * filled.clamp(0.0, 1.0)).round() as usize).min(cells);
    vec![s("━".repeat(n), on), s("─".repeat(cells - n), LINE)]
}

/// Scroll a list so that a row is in view. Returns the first row to show.
pub fn window(selected: usize, rows: usize, room: usize) -> usize {
    selected
        .saturating_sub(room.saturating_sub(1) / 2)
        .min(rows.saturating_sub(room))
}

/// Draw as many lines as fit, from `scroll` on. Returns `scroll` held within
/// the text, for the next key press.
pub fn scrolled(f: &mut Frame, area: Rect, lines: &[Line<'static>], scroll: usize) -> usize {
    let room = usize::from(area.height);
    let scroll = scroll.min(lines.len().saturating_sub(room));
    for (i, line) in lines.iter().skip(scroll).take(room).enumerate() {
        put_in(
            f,
            Rect::new(area.x, area.y + i as u16, area.width, 1),
            line.clone(),
        );
    }
    if lines.len() > room && area.width > 0 {
        let size = (room * room / lines.len()).max(1);
        let top = scroll * (room - size) / (lines.len() - room);
        for y in 0..room {
            let on = (top..top + size).contains(&y);
            put(
                f,
                area.right() + 1,
                area.y + y as u16,
                s(if on { "┃" } else { "│" }, if on { BLUE } else { LINE }),
            );
        }
    }
    scroll
}

/// Square pixels, two to a character, drawn with half blocks
pub struct Pixels {
    w: usize,
    h: usize,
    data: Vec<Option<Color>>,
}

impl Pixels {
    pub fn new(w: usize, h: usize) -> Self {
        Self {
            w,
            h,
            data: vec![None; w * h],
        }
    }

    pub fn set(&mut self, x: i32, y: i32, c: Color) {
        if let (Ok(x), Ok(y)) = (usize::try_from(x), usize::try_from(y))
            && x < self.w
            && y < self.h
        {
            self.data[y * self.w + x] = Some(c);
        }
    }

    /// Draw a picture made of letters, each pixel `size` across
    pub fn picture(
        &mut self,
        rows: &[&str],
        (ox, oy): (i32, i32),
        size: i32,
        pick: impl Fn(char) -> Option<Color>,
    ) {
        for (y, row) in rows.iter().enumerate() {
            for (x, ch) in row.chars().enumerate() {
                let Some(c) = pick(ch) else { continue };
                for i in 0..size * size {
                    self.set(
                        ox + x as i32 * size + i % size,
                        oy + y as i32 * size + i / size,
                        c,
                    );
                }
            }
        }
    }

    pub fn draw(&self, f: &mut Frame, x: u16, y: u16) {
        let area = f.area();
        let buf = f.buffer_mut();
        for (i, top) in self.data.iter().enumerate() {
            let (px, py) = (i % self.w, i / self.w);
            let (cx, cy) = (x + px as u16, y + (py / 2) as u16);
            if py % 2 == 1 || cx >= area.width || cy >= area.height {
                continue;
            }
            let bottom = self.data.get(i + self.w).copied().flatten();
            let cell = &mut buf[(cx, cy)];
            match (*top, bottom) {
                (None, None) => {}
                (Some(t), Some(d)) if t == d => {
                    cell.set_symbol("█").set_fg(t);
                }
                (Some(t), Some(d)) => {
                    cell.set_symbol("▀").set_fg(t).set_bg(d);
                }
                (Some(t), None) => {
                    cell.set_symbol("▀").set_fg(t);
                }
                (None, Some(d)) => {
                    cell.set_symbol("▄").set_fg(d);
                }
            }
        }
    }
}

/// The mark, with its two halves `open` pixels apart
pub fn mark(f: &mut Frame, x: u16, y: u16, open: i32, bg: Color, fade: f32) {
    let rows: Vec<&str> = brand::LOCKUP
        .lines()
        .map(|l| &l[..brand::MARK_WIDTH])
        .collect();
    let mut p = Pixels::new(brand::MARK_WIDTH + 2 * open.max(0) as usize, 7);
    p.picture(&rows, (0, 0), 1, |c| {
        (c == 'A').then_some(mix(bg, PAPER, fade))
    });
    p.picture(&rows, (2 * open, 0), 1, |c| {
        (c == 'B').then_some(mix(bg, BLUE, fade))
    });
    p.draw(f, x, y);
}

const LETTERS: [(char, [&str; 7]); 5] = [
    (
        'A',
        [
            ".###.", "#...#", "#...#", "#####", "#...#", "#...#", "#...#",
        ],
    ),
    (
        'B',
        [
            "####.", "#...#", "#...#", "####.", "#...#", "#...#", "####.",
        ],
    ),
    (
        'C',
        [
            ".####", "#....", "#....", "#....", "#....", "#....", ".####",
        ],
    ),
    (
        'D',
        [
            "####.", "#...#", "#...#", "#...#", "#...#", "#...#", "####.",
        ],
    ),
    (
        'F',
        [
            "#####", "#....", "#....", "####.", "#....", "#....", "#....",
        ],
    ),
];

/// The grade dial: an arc for each category, `size` pixels across. Blue shows
/// what the ticked fixes would add.
pub fn dial(
    f: &mut Frame,
    (x, y): (u16, u16),
    size: usize,
    now: [f32; 4],
    then: [f32; 4],
    score: f32,
) {
    let mut p = Pixels::new(size, size);
    let mid = size as f32 / 2.0;
    let (outer, inner) = (mid - 0.2, mid - 0.2 - size as f32 * 0.125);
    for i in 0..size * size {
        let (px, py) = ((i % size) as f32, (i / size) as f32);
        let (mut hits, mut sum) = (0.0f32, [0.0f32; 3]);
        // Sixteen samples in each pixel, so that the ring has smooth edges.
        for k in 0..16u8 {
            let dx = px + (f32::from(k % 4) + 0.5) / 4.0 - mid;
            let dy = py + (f32::from(k / 4) + 0.5) / 4.0 - mid;
            let d = dx.hypot(dy);
            if d > outer || d < inner {
                continue;
            }
            let turn = (dx.atan2(-dy) / std::f32::consts::TAU + 1.0) % 1.0 * 4.0;
            let (arc, along) = (turn as usize % 4, turn.fract());
            let gap = 0.6 / d / std::f32::consts::TAU * 4.0;
            if along < gap || along > 1.0 - gap {
                continue;
            }
            let at = (along - gap) / (1.0 - 2.0 * gap) * 100.0;
            let c = if at <= now[arc] {
                score_tone(now[arc])
            } else if at <= then[arc] {
                BLUE
            } else {
                LINE
            };
            let c = rgb(c);
            hits += 1.0;
            sum[0] += f32::from(c.0);
            sum[1] += f32::from(c.1);
            sum[2] += f32::from(c.2);
        }
        if hits > 0.0 {
            let [r, g, b] = sum.map(|v| (v / hits) as u8);
            p.set(
                px as i32,
                py as i32,
                mix(SURFACE, Color::Rgb(r, g, b), hits / 16.0),
            );
        }
    }
    let grade = Grade::from_score(score.round() as u32).as_str();
    let (letter, sign) = (grade.chars().next().unwrap_or('F'), grade.chars().nth(1));
    let k = if size >= 24 { 2 } else { 1 };
    let wide = 5 * k + if sign.is_some() { 4 } else { 0 };
    let (ox, oy) = ((size as i32 - wide) / 2, (size as i32 - 7 * k) / 2);
    let ink = |c: char| (c == '#').then_some(score_tone(score));
    if let Some((_, rows)) = LETTERS.iter().find(|l| l.0 == letter) {
        p.picture(rows, (ox, oy), k, ink);
    }
    let sign: &[&str] = match sign {
        Some('+') => &[".#.", "###", ".#."],
        Some(_) => &["...", "###", "..."],
        None => &[],
    };
    p.picture(sign, (ox + 5 * k + 1, oy + k * 3 - 1), 1, ink);
    p.draw(f, x, y);
}

/// Fade everything towards the background, behind an overlay
pub fn dim(f: &mut Frame) {
    for cell in &mut f.buffer_mut().content {
        (cell.fg, cell.bg) = (mix(cell.fg, INK, 0.68), mix(cell.bg, INK, 0.5));
        cell.modifier = Modifier::empty();
    }
}

/// How many colours the terminal can show
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    Full,
    Indexed,
    Basic,
    None,
}

impl Depth {
    pub fn detect() -> Self {
        let var = |k| std::env::var(k).unwrap_or_default();
        let term = var("TERM");
        if !var("NO_COLOR").is_empty() || term == "dumb" {
            Depth::None
        } else if matches!(var("COLORTERM").as_str(), "truecolor" | "24bit")
            || !var("WT_SESSION").is_empty()
            || (cfg!(windows) && term.is_empty())
        {
            Depth::Full
        } else if term.contains("256color") {
            Depth::Indexed
        } else {
            Depth::Basic
        }
    }
}

/// The 16-colour stand-ins for the brand colours
const BASIC: [(Color, Color); 10] = [
    (INK, Color::Black),
    (SURFACE, Color::Black),
    (RAISED, Color::Black),
    (LINE, Color::DarkGray),
    (DIM, Color::Gray),
    (PAPER, Color::White),
    (BLUE, Color::LightBlue),
    (PASS, Color::LightGreen),
    (WARN, Color::LightYellow),
    (FAIL, Color::LightRed),
];

/// Redo the colours of a finished screen for a terminal that has fewer
pub fn reduce(buf: &mut Buffer, depth: Depth) {
    if depth == Depth::Full {
        return;
    }
    let basic = |c: Color| {
        let (r, g, b) = rgb(c);
        let far = |x: Color| {
            let (x, y, z) = rgb(x);
            let d = |p: u8, q: u8| u32::from(p.abs_diff(q)).pow(2);
            d(x, r) + d(y, g) + d(z, b)
        };
        BASIC
            .into_iter()
            .min_by_key(|p| far(p.0))
            .map_or(Color::White, |p| p.1)
    };
    for cell in &mut buf.content {
        match depth {
            Depth::Full => {}
            Depth::Indexed => {
                cell.fg = Color::Indexed(brand::nearest_256(rgb(cell.fg)));
                cell.bg = Color::Indexed(brand::nearest_256(rgb(cell.bg)));
            }
            Depth::Basic => (cell.fg, cell.bg) = (basic(cell.fg), basic(cell.bg)),
            Depth::None => {
                // Blocks of colour carry meaning, so keep them as blocks.
                let block = !matches!(basic(cell.bg), Color::Black | Color::DarkGray);
                if block && !matches!(cell.symbol(), "▀" | "▄" | "█") {
                    cell.modifier.insert(Modifier::REVERSED);
                }
                (cell.fg, cell.bg) = (Color::Reset, Color::Reset);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cutting_respects_wide_characters() {
        assert_eq!(cut("abcdef", 4), "abc…");
        assert_eq!(cut("日本語", 4), "日…");
        assert_eq!(cut("abc", 3), "abc");
    }

    #[test]
    fn lists_keep_the_selected_row_in_view() {
        for selected in 0..50 {
            let first = window(selected, 50, 9);
            assert!((first..first + 9).contains(&selected));
        }
        assert_eq!(window(3, 5, 9), 0);
    }

    #[test]
    fn fewer_colours_still_tell_statuses_apart() {
        let mut buf = Buffer::empty(Rect::new(0, 0, 3, 1));
        for (i, c) in [PASS, WARN, FAIL].into_iter().enumerate() {
            buf[(i as u16, 0)].set_fg(INK).set_bg(c);
        }
        let mut few = buf.clone();
        reduce(&mut few, Depth::Basic);
        let got: Vec<Color> = few.content.iter().map(|c| c.bg).collect();
        assert_eq!(
            got,
            [Color::LightGreen, Color::LightYellow, Color::LightRed]
        );
        reduce(&mut buf, Depth::None);
        assert!(
            buf.content
                .iter()
                .all(|c| c.modifier.contains(Modifier::REVERSED))
        );
    }
}
