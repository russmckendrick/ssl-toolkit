//! The dial and the certificate's pattern, as SVG paths. Reports use both, and
//! the desktop app uses the pattern.

pub use crate::brand::IRIS;
use crate::models::Grade;
use minijinja::{Value, context};
use std::f32::consts::TAU;
use std::fmt::Write as _;

/// Four rings of crossing threads, as on a banknote. They are drawn around 0, 0
/// on a grid of 3000. Every byte that shapes them comes from the fingerprint, so
/// two certificates never look the same.
pub fn rosette(fingerprint: &str, steps: usize, threads: usize) -> String {
    let bytes: Vec<f32> = fingerprint
        .split(':')
        .filter_map(|h| u8::from_str_radix(h, 16).ok())
        .map(f32::from)
        .collect();
    let bytes = if bytes.is_empty() { vec![0.] } else { bytes };
    let mut d = String::new();
    for (k, radius) in [128., 172., 215., 257.].into_iter().enumerate() {
        let byte = |i: usize| bytes[(i + k * 5) % bytes.len()];
        let wide = 15. + byte(0) % 9.;
        let fine = 7. + byte(1) % 8.;
        let waves = 7. + byte(2) % 11.;
        let ripples = waves + 5. + byte(3) % 13.;
        let start = k as f32 * 1.7 + byte(4) / 60.;
        for i in 0..threads {
            let phase = i as f32 / threads as f32 * TAU;
            // Whole numbers and steps from the last point keep this short.
            let mut last = (0, 0);
            for j in 0..steps {
                let t = j as f32 / steps as f32 * TAU;
                let r = radius
                    + wide * (waves * t + phase).sin()
                    + fine * (ripples * t - 2. * phase).sin();
                // In fifths of a unit, which is finer than a screen can show
                let x = (r * 5. * (t + start).cos()).round() as i32;
                let y = (r * 5. * (t + start).sin()).round() as i32;
                let _ = match j {
                    0 => write!(d, "M{x} {y}l"),
                    _ => write!(d, "{} {} ", x - last.0, y - last.1),
                };
                last = (x, y);
            }
            d.push('z');
        }
    }
    d
}

/// A point on the dial, in degrees clockwise from the top
fn point(radius: f32, degrees: f32) -> (f32, f32) {
    let t = (degrees - 90.).to_radians();
    (300. + radius * t.cos(), 300. + radius * t.sin())
}

/// Where a score sits on a dial that is open at the bottom
fn turn(score: f32) -> f32 {
    -135. + score * 2.7
}

/// The large dial, on a grid of 600
pub(super) fn dial(score: u32, grade: Grade) -> Value {
    let at = score as f32;
    let (mut lit, mut unlit) = (String::new(), String::new());
    for i in 0..=50 {
        let n = i as f32 * 2.;
        let long = if i % 5 == 0 { 207. } else { 196. };
        let ((x, y), (tx, ty)) = (point(178., turn(n)), point(long, turn(n)));
        let ticks = if n <= at + 0.5 { &mut lit } else { &mut unlit };
        let _ = write!(ticks, "M{x:.1} {y:.1}L{tx:.1} {ty:.1}");
    }
    let zones = [(0., 69., "fail"), (71., 89., "warn"), (91., 100., "pass")].map(|(a, b, tone)| {
        let ((x, y), (tx, ty)) = (point(244., turn(a)), point(244., turn(b)));
        let far = i32::from((b - a) * 2.7 > 180.);
        context! {
            tone,
            on => at >= a - 1. && at <= b + 0.9,
            path => format!("M{x:.1} {y:.1}A244 244 0 {far} 1 {tx:.1} {ty:.1}"),
        }
    });
    let letters = [
        ("F", 30.),
        ("D", 64.5),
        ("C", 74.5),
        ("B", 84.5),
        ("A", 93.5),
        ("A+", 101.),
    ]
    .map(|(name, n)| {
        let (x, y) = point(273., turn(n));
        let now = grade.as_str();
        // A- and B+ light the letter they belong to.
        let on = now == name || (now != "A+" && now.starts_with(name));
        context! { name, on, x => format!("{x:.0}"), y => format!("{:.0}", y + 7.) }
    });
    context! { lit, unlit, zones, letters, angle => format!("{:.1}", turn(at)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_fingerprint_draws_its_own_pattern() {
        let (a, b) = (rosette("01:02:03", 40, 2), rosette("01:02:04", 40, 2));
        assert_ne!(a, b);
        assert_eq!(a.matches('M').count(), 8);
        // Something that is not a fingerprint still draws.
        assert!(rosette("", 40, 2).starts_with('M'));
    }
}
