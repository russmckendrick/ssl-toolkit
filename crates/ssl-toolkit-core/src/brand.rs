//! The ssl-toolkit brand.
//!
//! The mark is two hooks, a client's and a server's, that clasp into an S.
//! Windows, reports and icons show it from blue to pink, which is the app's
//! own colour. A terminal does too, with the palette below, which is the
//! desktop app's at night.

/// The mark and the wordmark for a terminal: `A` is the client, `B` the server, `W` the name.
pub const LOCKUP: &str = include_str!("../../../assets/brand/lockup.txt");
/// Columns of [`LOCKUP`] taken up by the mark itself.
pub const MARK_WIDTH: usize = 8;
/// The small app icon, which heads every HTML report and is its favicon.
pub const FAVICON_SVG: &str = include_str!("../../../assets/brand/favicon.svg");
/// The mark on its own, for light and dark backgrounds.
pub const MARK_LIGHT_SVG: &str = include_str!("../../../assets/brand/mark-light.svg");
pub const MARK_DARK_SVG: &str = include_str!("../../../assets/brand/mark-dark.svg");

pub const NAME: &str = "ssl-toolkit";
pub const TAGLINE: &str = "Check, watch and fix TLS";
pub const URL: &str = "https://www.ssl-toolkit.dev/";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub type Rgb = (u8, u8, u8);

pub const INK: Rgb = (14, 14, 40);
pub const SURFACE: Rgb = (29, 27, 60);
pub const RAISED: Rgb = (46, 43, 86);
pub const LINE: Rgb = (80, 75, 130);
pub const DIM: Rgb = (171, 169, 212);
/// Body text.
pub const PAPER: Rgb = (245, 244, 255);
/// The server, and anything selected or interactive.
pub const BLUE: Rgb = (133, 148, 255);
pub const PASS: Rgb = (91, 227, 160);
pub const WARN: Rgb = (255, 196, 92);
pub const FAIL: Rgb = (255, 128, 128);

/// The app's own colours, from blue to peach, with where each one sits
pub const IRIS: [(f32, u32); 4] = [
    (0., 0x1F7BFF),
    (0.38, 0x6A4DFF),
    (0.72, 0xE45CC8),
    (1., 0xFFB9A0),
];
/// The sky behind the desktop app at night
pub const NIGHT: [(f32, u32); 4] = [
    (0., 0x0B1A4F),
    (0.38, 0x1E1450),
    (0.72, 0x3E1550),
    (1., 0x4B2140),
];

/// The colour part of the way along a gradient
pub fn along(stops: &[(f32, u32); 4], t: f32) -> Rgb {
    let t = t.clamp(0., 1.);
    let next = stops.iter().position(|s| s.0 >= t).unwrap_or(3).max(1);
    let (a, b) = (stops[next - 1], stops[next]);
    let part = (t - a.0) / (b.0 - a.0);
    let channel = |shift: u32| {
        let v = |c: u32| ((c >> shift) & 0xFF) as f32;
        (v(a.1) + (v(b.1) - v(a.1)) * part).round() as u8
    };
    (channel(16), channel(8), channel(0))
}

/// "Made with" line used at the foot of text exports.
pub fn byline() -> String {
    format!("{NAME} {VERSION}, {URL}")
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
    fn a_gradient_passes_through_its_stops() {
        for (at, colour) in IRIS {
            let (r, g, b) = along(&IRIS, at);
            assert_eq!(u32::from_be_bytes([0, r, g, b]), colour);
        }
        assert_eq!(along(&IRIS, -1.), along(&IRIS, 0.));
        assert_eq!(along(&IRIS, 2.), along(&IRIS, 1.));
    }
}
