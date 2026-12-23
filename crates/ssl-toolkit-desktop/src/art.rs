//! Things that are drawn rather than laid out: the backdrop, dials and rosettes

use crate::look::Look;
use gpui_kit::prelude::*;
use gpui_kit::*;
use image::{Frame, ImageBuffer};
use ssl_toolkit_core::brand;
use ssl_toolkit_core::export::art::{self, IRIS};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;

/// The window's colours, blue to peach, with where each one sits
const DAY: [(f32, u32); 4] = [
    (0., 0xB4D8FF),
    (0.36, 0xCFC8FF),
    (0.72, 0xFFCBE3),
    (1., 0xFFE3CF),
];
const NIGHT: [(f32, u32); 4] = [
    (0., 0x0B1A4F),
    (0.38, 0x1E1450),
    (0.72, 0x3E1550),
    (1., 0x4B2140),
];

/// Finished pictures, as making one takes longer than a frame
#[derive(Default)]
pub struct Art(HashMap<String, Arc<RenderImage>>);

impl Art {
    fn svg(
        &mut self,
        key: String,
        window: &Window,
        cx: &App,
        make: impl FnOnce() -> String,
    ) -> Img {
        let key = format!("{key}@{}", window.scale_factor());
        let picture = self.0.entry(key).or_insert_with(|| {
            // GPUI already doubles the size it is asked for.
            let scale = (window.scale_factor() / 2.).max(0.5);
            cx.svg_renderer()
                .render_single_frame(make().as_bytes(), scale)
                .unwrap_or_else(|_| blank())
        });
        img(ImageSource::Render(picture.clone()))
    }

    /// The window's background
    pub fn backdrop(&mut self, dark: bool) -> Img {
        let picture = self
            .0
            .entry(format!("backdrop {dark}"))
            .or_insert_with(|| backdrop(if dark { &NIGHT } else { &DAY }));
        img(ImageSource::Render(picture.clone())).object_fit(ObjectFit::Fill)
    }

    fn ring(&mut self, window: &Window, cx: &App) -> Img {
        self.svg("ring".into(), window, cx, ring)
    }

    /// The mark, from the same file as everywhere else
    pub fn mark(&mut self, size: f32, dark: bool, window: &Window, cx: &App) -> Img {
        let svg = if dark {
            brand::MARK_DARK_SVG
        } else {
            brand::MARK_LIGHT_SVG
        };
        self.svg(format!("mark {size} {dark}"), window, cx, || {
            // It has no size of its own, and would be drawn small and then blurred.
            svg.replacen(
                "<svg ",
                &format!(r#"<svg width="{size}" height="{size}" "#),
                1,
            )
        })
        .size(px(size))
    }

    /// A pattern drawn from a certificate's fingerprint
    pub fn rosette(&mut self, print: &str, size: f32, window: &Window, cx: &App) -> Img {
        self.svg(format!("rosette {size} {print}"), window, cx, || {
            rosette(print, size)
        })
        .size(px(size))
    }

    /// Let go of rosettes that are no longer shown
    pub fn tidy(&mut self, window: &mut Window) {
        if self.0.len() < 40 {
            return;
        }
        let gone: Vec<String> = self
            .0
            .keys()
            .filter(|k| k.starts_with("rosette") || k.starts_with("mark"))
            .cloned()
            .collect();
        for key in gone {
            if let Some(picture) = self.0.remove(&key) {
                let _ = window.drop_image(picture);
            }
        }
    }
}

fn blank() -> Arc<RenderImage> {
    let pixels = ImageBuffer::from_pixel(1, 1, image::Rgba([0, 0, 0, 0]));
    Arc::new(RenderImage::new(vec![Frame::new(pixels)]))
}

fn channels(c: u32) -> [f32; 3] {
    [16, 8, 0].map(|s| ((c >> s) & 0xFF) as f32)
}

/// The colour part of the way along a gradient
fn along(stops: &[(f32, u32); 4], t: f32) -> [f32; 3] {
    let next = stops.iter().position(|s| s.0 >= t).unwrap_or(3).max(1);
    let (a, b) = (stops[next - 1], stops[next]);
    let part = ((t - a.0) / (b.0 - a.0)).clamp(0., 1.);
    let (from, to) = (channels(a.1), channels(b.1));
    [0, 1, 2].map(|i| from[i] + (to[i] - from[i]) * part)
}

/// The app's own colours, from blue at 0 to peach at 1
pub fn iris_at(t: f32) -> Hsla {
    let [r, g, b] = along(&IRIS, t.clamp(0., 1.)).map(|v| v / 255.);
    Rgba { r, g, b, a: 1. }.into()
}

/// Drawn pixel by pixel with a little noise, or wide windows show stripes
fn backdrop(stops: &[(f32, u32); 4]) -> Arc<RenderImage> {
    const W: u32 = 1360;
    const H: u32 = 860;
    let mut seed = 0x9E37_79B9_u32;
    let pixels = ImageBuffer::from_fn(W, H, |x, y| {
        let t = (x as f32 / W as f32) * 0.76 + (y as f32 / H as f32) * 0.3 - 0.03;
        let c = along(stops, t.clamp(0., 1.));
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        let noise = (seed >> 24) as f32 / 255.;
        let [r, g, b] = c.map(|v| (v + noise).clamp(0., 255.) as u8);
        // GPUI wants blue first.
        image::Rgba([b, g, r, 255])
    });
    Arc::new(RenderImage::new(vec![Frame::new(pixels)]))
}

fn iris_def() -> String {
    let stops = IRIS.iter().fold(String::new(), |mut s, (at, c)| {
        let _ = write!(s, r##"<stop offset="{at}" stop-color="#{c:06X}"/>"##);
        s
    });
    format!(r#"<linearGradient id="iris" x1="0" y1="0" x2="1" y2="1">{stops}</linearGradient>"#)
}

fn ring() -> String {
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="460" height="460" viewBox="70 70 460 460"><defs>{}<linearGradient id="shine" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fff" stop-opacity=".55"/><stop offset=".5" stop-color="#fff" stop-opacity="0"/></linearGradient></defs><circle cx="300" cy="300" r="226" fill="url(#iris)"/><circle cx="300" cy="300" r="225" fill="url(#shine)"/><circle cx="300" cy="300" r="225" fill="none" stroke="#fff" stroke-opacity=".65" stroke-width="1.5"/></svg>"##,
        iris_def()
    )
}

fn rosette(print: &str, size: f32) -> String {
    let large = size > 200.;
    let (steps, threads) = if large { (620, 13) } else { (170, 5) };
    let line = if large { 6.25 } else { 20. };
    format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" viewBox="-1500 -1500 3000 3000"><defs>{}</defs><path d="{}" fill="none" stroke="url(#iris)" stroke-width="{line}" stroke-linejoin="round"/></svg>"#,
        iris_def(),
        art::rosette(print, steps, threads)
    )
}

/// A line with round ends
pub fn pen(width: f32) -> PathBuilder {
    let mut p = PathBuilder::stroke(px(width));
    if let PathStyle::Stroke(o) = &mut p.style {
        o.line_cap = LineCap::Round;
        o.line_join = LineJoin::Round;
    }
    p
}

pub fn ink(path: PathBuilder, colour: impl Into<Background>, window: &mut Window) {
    if let Ok(path) = path.build() {
        window.paint_path(path, colour);
    }
}

/// A point on a circle, in degrees clockwise from the top
pub fn on_circle(centre: Point<Pixels>, radius: f32, degrees: f32) -> Point<Pixels> {
    let t = (degrees - 90.).to_radians();
    centre + point(px(radius * t.cos()), px(radius * t.sin()))
}

pub fn arc(
    centre: Point<Pixels>,
    radius: f32,
    (from, to): (f32, f32),
    width: f32,
    colour: impl Into<Background>,
    window: &mut Window,
) {
    if to - from < 0.1 {
        return;
    }
    let mut p = pen(width);
    p.move_to(on_circle(centre, radius, from));
    let r = point(px(radius), px(radius));
    // An arc cannot end where it began, so whole circles take two.
    let middle = from + (to - from) / 2.;
    p.arc_to(r, px(0.), false, true, on_circle(centre, radius, middle));
    p.arc_to(r, px(0.), false, true, on_circle(centre, radius, to));
    ink(p, colour, window);
}

/// Where a score sits on a dial that is open at the bottom
pub fn turn(score: f32) -> f32 {
    -135. + score * 2.7
}

/// What a dial shows
pub enum Reading {
    /// A score, with a needle, a scale and letters. The grade lights its letter.
    Score { at: f32, grade: &'static str },
    /// How far along something is, from 0 to 1
    Progress(f32),
    /// Nothing yet
    Idle,
}

/// The large dial, with something in the middle
pub fn dial(
    size: f32,
    reading: Reading,
    look: &Look,
    art: &mut Art,
    window: &Window,
    cx: &App,
    middle: impl IntoElement,
) -> Div {
    // Everything was drawn on a grid of 600.
    let k = size / 600.;
    let place = |r: f32| px((300. - r) * k);
    let look = *look;
    let mut out = div()
        .relative()
        .size(px(size))
        .flex_shrink_0()
        .child(
            div()
                .absolute()
                .left(place(224.))
                .top(place(224.))
                .size(px(448. * k))
                .rounded_full()
                .shadow(vec![
                    BoxShadow::new(px(0.), px(34. * k), look.drop).blur_radius(px(38. * k)),
                ]),
        )
        .child(
            art.ring(window, cx)
                .absolute()
                .left(place(230.))
                .top(place(230.))
                .size(px(460. * k)),
        );
    let (at, needle, grade) = match reading {
        Reading::Score { at, grade } => (at, true, Some(grade)),
        Reading::Progress(p) => (p * 100., false, None),
        Reading::Idle => (-1., false, None),
    };
    out = out.child(
        canvas(
            |_, _, _| (),
            move |b, _, window, _| {
                let c = b.center();
                if needle {
                    // The scale: broken, weak, good
                    for (from, to, colour) in [
                        (0., 69., 0xF2475B),
                        (71., 89., 0xF5A524),
                        (91., 100., 0x17B26E),
                    ] {
                        let here = at.round() >= from - 1. && at.round() <= to + 0.9;
                        let colour = Hsla::from(rgb(colour)).opacity(if here { 1. } else { 0.38 });
                        arc(c, 244. * k, (turn(from), turn(to)), 7. * k, colour, window);
                    }
                }
                for i in 0..=50 {
                    let n = i as f32 * 2.;
                    let lit = n <= at + 0.5;
                    let mut p = pen(if lit { 4. * k } else { 2. * k });
                    p.move_to(on_circle(c, 178. * k, turn(n)));
                    let long = if i % 5 == 0 { 207. } else { 196. };
                    p.line_to(on_circle(c, long * k, turn(n)));
                    ink(p, white().opacity(if lit { 1. } else { 0.38 }), window);
                }
                if needle {
                    let d = turn(at.clamp(-1., 101.5));
                    let mut p = PathBuilder::fill();
                    p.add_polygon(
                        &[
                            on_circle(on_circle(c, 148. * k, d), 6. * k, d - 90.),
                            on_circle(on_circle(c, 252. * k, d), 2. * k, d - 90.),
                            on_circle(on_circle(c, 254. * k, d), 0.5 * k, d),
                            on_circle(on_circle(c, 252. * k, d), 2. * k, d + 90.),
                            on_circle(on_circle(c, 148. * k, d), 6. * k, d + 90.),
                        ],
                        true,
                    );
                    ink(p, look.needle, window);
                }
            },
        )
        .absolute()
        .inset_0()
        .size_full(),
    );
    if let Some(grade) = grade {
        for (name, at) in [
            ("F", 30.),
            ("D", 64.5),
            ("C", 74.5),
            ("B", 84.5),
            ("A", 93.5),
            ("A+", 101.),
        ] {
            // A- and B+ light the letter they belong to.
            let on = grade == name || (grade != "A+" && grade.starts_with(name));
            let t = (turn(at) - 90.).to_radians();
            let (x, y) = (273. * t.cos(), 273. * t.sin());
            out = out.child(
                div()
                    .absolute()
                    .left(px((300. + x) * k - 20.))
                    .top(px((300. + y) * k - 15.))
                    .w(px(40.))
                    .h(px(30.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .font_weight(if on {
                        FontWeight::BOLD
                    } else {
                        FontWeight::SEMIBOLD
                    })
                    .text_size(px(if on { 24. } else { 18. }))
                    .text_color(if on {
                        look.score(at.min(100.) as u32)
                    } else {
                        look.dim
                    })
                    .child(name),
            );
        }
    }
    out.child(
        div()
            .absolute()
            .left(place(154.))
            .top(place(154.))
            .size(px(308. * k))
            .rounded_full()
            .bg(hub(&look))
            .shadow(vec![
                BoxShadow::new(px(0.), px(16. * k), Hsla::from(rgb(0x1E0C64)).opacity(0.42))
                    .blur_radius(px(18. * k)),
            ])
            .when(look.dark, |s| s.border_1().border_color(look.edge))
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .child(middle),
    )
}

/// The fill for the middle of a dial
pub fn hub(look: &Look) -> Background {
    linear_gradient(
        180.,
        linear_color_stop(look.hub.0, 0.),
        linear_color_stop(look.hub.1, 1.),
    )
}

/// A small arc with a grade or number inside
pub fn gauge(size: f32, score: f32, colour: Hsla, look: &Look, middle: impl IntoElement) -> Div {
    let track = look.track;
    div()
        .relative()
        .size(px(size))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .child(
            canvas(
                |_, _, _| (),
                move |b, _, window, _| {
                    let (c, w) = (b.center(), size * 0.08);
                    let r = size / 2. - w;
                    arc(c, r, (-135., 135.), w, track, window);
                    arc(c, r, (-135., turn(score)), w, colour, window);
                },
            )
            .absolute()
            .inset_0()
            .size_full(),
        )
        .child(middle)
}

#[cfg(test)]
mod tests {
    use super::*;
    // GPUI has a `test` of its own.
    use std::prelude::v1::test;

    #[test]
    fn rosettes_differ_and_survive_odd_fingerprints() {
        let (a, b) = (rosette("AA:01:02", 100.), rosette("AB:01:02", 100.));
        assert_ne!(a, b);
        assert_eq!(a, rosette("AA:01:02", 100.));
        for odd in ["", "not hex", "00"] {
            assert!(!rosette(odd, 100.).contains("NaN"), "{odd}");
        }
    }

    #[test]
    fn gradients_hit_their_ends() {
        assert_eq!(along(&DAY, 0.), channels(DAY[0].1));
        assert_eq!(along(&DAY, 1.), channels(DAY[3].1));
    }

    #[test]
    fn a_score_of_fifty_points_straight_up() {
        assert_eq!(turn(50.), 0.);
    }
}
