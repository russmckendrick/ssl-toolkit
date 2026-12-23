//! The ssl-toolkit brand: one pixel grid, one palette.
//!
//! The mark is two terminal brackets clasped together. `[` is the client and
//! `]` is the server. The same 8 by 7 grid is drawn with half blocks in the
//! terminal and as an SVG in reports, so it looks the same everywhere.

use console::{StyledObject, style};

/// The mark and the wordmark: `A` is the client, `B` the server, `W` the name.
pub const LOCKUP: &str = include_str!("../assets/brand/lockup.txt");
/// Columns of [`LOCKUP`] taken up by the mark itself.
pub const MARK_WIDTH: usize = 8;
/// The mark on a dark background, for inlining in HTML.
pub const MARK_DARK_SVG: &str = include_str!("../assets/brand/mark-dark.svg");
/// The app icon, used as the favicon of every HTML report.
pub const ICON_SVG: &str = include_str!("../assets/brand/icon.svg");

pub const NAME: &str = "ssl-toolkit";
pub const TAGLINE: &str = "Check, watch and fix TLS";
pub const URL: &str = "https://www.ssl-toolkit.dev/";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub type Rgb = (u8, u8, u8);

pub const INK: Rgb = (11, 14, 19);
pub const SURFACE: Rgb = (19, 23, 31);
pub const RAISED: Rgb = (29, 35, 46);
pub const LINE: Rgb = (52, 60, 76);
pub const DIM: Rgb = (143, 152, 168);
/// The client side of the mark, and body text.
pub const PAPER: Rgb = (237, 233, 221);
/// The server side of the mark, and anything interactive.
pub const BLUE: Rgb = (108, 140, 255);
pub const PASS: Rgb = (95, 207, 149);
pub const WARN: Rgb = (240, 182, 74);
pub const FAIL: Rgb = (255, 107, 94);

/// Text in a brand colour, or the nearest one the terminal has
pub fn paint<T>(text: T, c: Rgb) -> StyledObject<T> {
    match console::true_colors_enabled() {
        true => style(text).true_color(c.0, c.1, c.2),
        false => style(text).color256(nearest_256(c)),
    }
}

/// Dark text on a block of a brand colour
pub fn block(text: &str, c: Rgb) -> StyledObject<String> {
    let text = style(format!(" {text} ")).bold();
    match console::true_colors_enabled() {
        true => text
            .true_color(INK.0, INK.1, INK.2)
            .on_true_color(c.0, c.1, c.2),
        false => text.color256(nearest_256(INK)).on_color256(nearest_256(c)),
    }
}

/// The closest of the 6x6x6 colour cube and the 24 greys
pub fn nearest_256((r, g, b): Rgb) -> u8 {
    const STEPS: [u8; 6] = [0, 95, 135, 175, 215, 255];
    let step = |v: u8| (0..6).min_by_key(|i| STEPS[*i].abs_diff(v)).unwrap_or(0);
    let far = |a: Rgb| {
        let d = |x: u8, y: u8| u32::from(x.abs_diff(y)).pow(2);
        d(a.0, r) + d(a.1, g) + d(a.2, b)
    };
    let (x, y, z) = (step(r), step(g), step(b));
    let mean = (u16::from(r) + u16::from(g) + u16::from(b)) / 3;
    let grey = (mean.saturating_sub(3) / 10).min(23) as u8;
    let level = 8 + 10 * grey;
    if far((level, level, level)) < far((STEPS[x], STEPS[y], STEPS[z])) {
        232 + grey
    } else {
        (16 + 36 * x + 6 * y + z) as u8
    }
}

/// The one-line mark for terminal output, coloured when stdout allows it.
pub fn inline_mark() -> String {
    format!("{}{}", style("[").bold(), paint("]", BLUE).bold())
}

/// "Made with" line used at the foot of text exports.
pub fn byline() -> String {
    format!("{NAME} {VERSION}, {URL}")
}

/// Draw the lockup with half blocks, two pixels to a character.
pub fn lockup_lines() -> Vec<String> {
    let rows: Vec<Vec<char>> = LOCKUP.lines().map(|l| l.chars().collect()).collect();
    rows.chunks(2)
        .map(|pair| {
            (0..pair[0].len())
                .map(|x| {
                    let top = pair[0][x];
                    let bottom = pair.get(1).map_or('.', |r| r[x]);
                    let glyph = match (top != '.', bottom != '.') {
                        (true, true) => "█",
                        (true, false) => "▀",
                        (false, true) => "▄",
                        (false, false) => return " ".to_string(),
                    };
                    let kind = if top != '.' { top } else { bottom };
                    // Where the brackets cross, one cell can hold both colours.
                    if top != '.' && bottom != '.' && (top == 'B') != (bottom == 'B') {
                        let s = style("▀");
                        return if top == 'B' {
                            s.blue().on_white().to_string()
                        } else {
                            s.white().on_blue().to_string()
                        };
                    }
                    match kind {
                        'B' => paint(glyph, BLUE).to_string(),
                        _ => glyph.to_string(),
                    }
                })
                .collect()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_row_of_the_grid_is_the_same_width() {
        let widths: Vec<usize> = LOCKUP.lines().map(str::len).collect();
        assert_eq!(widths.len(), 7);
        assert!(widths.iter().all(|w| *w == widths[0]));
    }

    #[test]
    fn colours_have_close_stand_ins() {
        assert_eq!(nearest_256((255, 255, 255)), 231);
        assert_eq!(nearest_256((0, 0, 0)), 16);
        assert_eq!(nearest_256((128, 128, 128)), 244);
        assert_eq!(nearest_256(FAIL), 203);
    }

    #[test]
    fn svg_assets_match_the_terminal_palette() {
        let hex = |(r, g, b): Rgb| format!("#{r:02X}{g:02X}{b:02X}");
        assert!(MARK_DARK_SVG.contains(&hex(PAPER)) && MARK_DARK_SVG.contains(&hex(BLUE)));
        assert!(ICON_SVG.contains(&hex(INK)));
    }
}
