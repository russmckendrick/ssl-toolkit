//! The brand in a terminal: its colours, or the nearest there are, and the mark

use console::{StyledObject, style};
pub use ssl_toolkit_core::brand::*;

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

/// The mark for one line of output: a small tile, like the app's icon
pub fn inline_mark() -> String {
    if !console::colors_enabled() {
        return "[S]".into();
    }
    let cell = |(text, t): (&str, f32)| {
        let c = along(&IRIS, t);
        let text = style(text.to_string()).bold();
        match console::true_colors_enabled() {
            true => text.true_color(255, 255, 255).on_true_color(c.0, c.1, c.2),
            false => text.color256(231).on_color256(nearest_256(c)),
        }
        .to_string()
    };
    [(" ", 0.1), ("S", 0.35), (" ", 0.6)].map(cell).concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colours_have_close_stand_ins() {
        assert_eq!(nearest_256((255, 255, 255)), 231);
        assert_eq!(nearest_256((0, 0, 0)), 16);
        assert_eq!(nearest_256((128, 128, 128)), 244);
        assert_eq!(nearest_256(FAIL), 210);
    }
}
