//! How everything looks: colours, type, and the pieces every screen is made of
//!
//! Green, amber and red only ever mean good, weak and broken, and always come
//! with a mark or a word. Blue to pink is the app's own colour.

use gpui_kit::assets::IconName;
use gpui_kit::base::{ObservedElement, TestSupportExt as _};
use gpui_kit::component::ActiveTheme as _;
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::prelude::*;
use gpui_kit::*;
use ssl_toolkit_core::models::{CheckStatus, Grade};
use std::collections::HashMap;
use std::time::Instant;

pub const SANS: &str = "Archivo";
pub const DISPLAY: &str = "Toolkit Display";
pub const MONO: &str = "JetBrains Mono";

/// The fonts, cut from their variable versions to the widths and weights used
pub const FONTS: [&[u8]; 7] = [
    include_bytes!("../assets/fonts/Archivo-Medium.ttf"),
    include_bytes!("../assets/fonts/Archivo-SemiBold.ttf"),
    include_bytes!("../assets/fonts/Archivo-Bold.ttf"),
    include_bytes!("../assets/fonts/ToolkitDisplay-Bold.ttf"),
    include_bytes!("../assets/fonts/ToolkitDisplay-ExtraBold.ttf"),
    include_bytes!("../assets/fonts/JetBrainsMono-Medium.ttf"),
    include_bytes!("../assets/fonts/JetBrainsMono-Bold.ttf"),
];

/// A button, or anything else that can be pressed
pub type Pressable = ObservedElement<Stateful<Div>>;

#[derive(Clone, Copy)]
pub struct Look {
    pub dark: bool,
    pub text: Hsla,
    pub dim: Hsla,
    /// See-through panels, and the light along their edge
    pub card: Hsla,
    pub edge: Hsla,
    pub solid: Hsla,
    pub hair: Hsla,
    pub track: Hsla,
    pub soft: Hsla,
    pub link: Hsla,
    pub drop: Hsla,
    /// The middle of a dial, top and bottom
    pub hub: (Hsla, Hsla),
    pub needle: Hsla,
    pub pass: Hsla,
    pub warn: Hsla,
    pub fail: Hsla,
}

fn hex(c: u32) -> Hsla {
    rgb(c).into()
}

fn clear(c: u32, opacity: f32) -> Hsla {
    hex(c).opacity(opacity)
}

impl Look {
    pub fn of(cx: &App) -> Self {
        if cx.theme().mode.is_dark() {
            Self {
                dark: true,
                text: hex(0xF5F4FF),
                dim: hex(0xB9B8DC),
                card: clear(0xFFFFFF, 0.075),
                edge: clear(0xFFFFFF, 0.2),
                solid: hex(0x1B1B3F),
                hair: clear(0xFFFFFF, 0.11),
                track: clear(0xFFFFFF, 0.17),
                soft: clear(0x9696FF, 0.18),
                link: hex(0xC3C9FF),
                drop: clear(0x00000A, 0.62),
                hub: (hex(0x2C2B5E), hex(0x14143A)),
                needle: hex(0xFFFFFF),
                pass: hex(0x5BE3A0),
                warn: hex(0xFFC45C),
                fail: hex(0xFF8080),
            }
        } else {
            Self {
                dark: false,
                text: hex(0x161B45),
                dim: hex(0x474E7C),
                card: clear(0xFFFFFF, 0.62),
                edge: clear(0xFFFFFF, 0.95),
                solid: hex(0xFFFFFF),
                hair: clear(0x3C328C, 0.14),
                track: clear(0x3C328C, 0.17),
                soft: clear(0x3C46FF, 0.1),
                link: hex(0x2B3FE0),
                drop: clear(0x4628AA, 0.36),
                hub: (hex(0xFFFFFF), hex(0xE9E6FF)),
                needle: hex(0x161B45),
                pass: hex(0x08794A),
                warn: hex(0xA35700),
                fail: hex(0xC42436),
            }
        }
    }

    pub fn status(&self, s: CheckStatus) -> Hsla {
        match s {
            CheckStatus::Pass => self.pass,
            CheckStatus::Warning => self.warn,
            CheckStatus::Fail => self.fail,
        }
    }

    /// The colour for a score out of 100
    pub fn score(&self, score: u32) -> Hsla {
        self.status(Grade::from_score(score).status())
    }

    /// What marks the chosen one of several
    pub fn chosen(&self) -> Hsla {
        if self.dark {
            clear(0xFFFFFF, 0.2)
        } else {
            self.solid
        }
    }
}

/// Blue to violet, for the main button on a screen
pub fn accent() -> Background {
    linear_gradient(
        110.,
        linear_color_stop(rgb(0x1F6BFF), 0.),
        linear_color_stop(rgb(0x6A4DFF), 1.),
    )
}

/// Blue through violet to pink, for switches and bars
pub fn iris() -> Background {
    linear_gradient(
        95.,
        linear_color_stop(rgb(0x1F6BFF), 0.),
        linear_color_stop(rgb(0xB455E8), 1.),
    )
}

/// A heading
pub fn title(text: impl Into<SharedString>, size: f32) -> Div {
    div()
        .font_family(DISPLAY)
        .font_weight(if size > 24. {
            FontWeight::EXTRA_BOLD
        } else {
            FontWeight::BOLD
        })
        .text_size(px(size))
        .line_height(px((size * 1.14).round()))
        .child(text.into())
}

/// Quiet text
pub fn note(text: impl Into<SharedString>, look: &Look) -> Div {
    div().text_color(look.dim).child(text.into())
}

/// A see-through panel. GPUI paints shadows under the panel as well, where
/// they would show through, so this keeps only the part below its edge.
pub fn glass(look: &Look, radius: f32) -> Div {
    let drop = look.drop;
    div()
        .relative()
        .rounded(px(radius))
        .bg(look.card)
        .border_1()
        .border_color(look.edge)
        .child(
            canvas(
                |_, _, _| (),
                move |b, _, window, _| {
                    let below = Bounds::new(
                        point(b.left() - px(60.), b.bottom() + px(1.)),
                        size(b.size.width + px(120.), px(90.)),
                    );
                    window.with_content_mask(Some(ContentMask { bounds: below }), |window| {
                        window.paint_drop_shadows(
                            b,
                            Corners::all(px(radius)),
                            &[BoxShadow::new(px(0.), px(26.), drop)
                                .blur_radius(px(22.))
                                .spread_radius(px(-34.))],
                        );
                    });
                },
            )
            .absolute()
            .inset_0(),
        )
}

/// A column that scrolls. The page keys move whatever uses the desk's handles.
pub fn scroller(id: &'static str, handle: &ScrollHandle, child: impl IntoElement) -> Stateful<Div> {
    // The name also keeps the scrollbars of two columns apart.
    div()
        .id(id)
        .relative()
        .size_full()
        .child(
            div()
                .id("content")
                .size_full()
                .overflow_y_scroll()
                .track_scroll(handle)
                .child(child),
        )
        .vertical_scrollbar(handle)
}

/// Something that can be pressed with a mouse or a keyboard
pub fn press(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Pressable {
    div()
        .id(id)
        .test_support()
        .role(Role::Button)
        .aria_label(label)
        .focusable()
        .tab_index(0)
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_center()
        .flex_shrink_0()
        // Dark beside white shows up on every background. It sits inside, as a
        // shadow outside would also show through the middle.
        .focus_visible(|s| {
            let ring = |colour, wide| {
                BoxShadow::new(px(0.), px(0.), colour)
                    .spread_radius(px(wide))
                    .inset()
            };
            s.shadow(vec![ring(white(), 4.), ring(hex(0x161B45), 2.)])
        })
}

/// A rounded button with words on it
pub fn button(id: impl Into<ElementId>, label: &str, look: &Look) -> Pressable {
    press(id, label.to_string())
        .h(px(40.))
        .px(px(19.))
        .rounded_full()
        .bg(look.card)
        .border_1()
        .border_color(look.edge)
        .font_weight(FontWeight::SEMIBOLD)
        .hover(|s| s.opacity(0.8))
        .child(label.to_string())
}

/// The one button on a screen that matters most
pub fn main_button(id: impl Into<ElementId>, label: &str) -> Pressable {
    press(id, label.to_string())
        .h(px(40.))
        .px(px(22.))
        .rounded_full()
        .bg(accent())
        .text_color(white())
        .font_weight(FontWeight::BOLD)
        .shadow(vec![
            BoxShadow::new(px(0.), px(10.), clear(0x503CFF, 0.6))
                .blur_radius(px(11.))
                .spread_radius(px(-7.)),
        ])
        .hover(|s| s.opacity(0.88))
        .child(label.to_string())
}

/// A quiet button inside a panel
pub fn soft_button(id: impl Into<ElementId>, label: &str, look: &Look) -> Pressable {
    press(id, label.to_string())
        .h(px(32.))
        .px(px(15.))
        .rounded_full()
        .bg(look.soft)
        .text_color(look.link)
        .font_weight(FontWeight::SEMIBOLD)
        .hover(|s| s.opacity(0.8))
        .child(label.to_string())
}

/// A round button with a picture, named by its tooltip
pub fn icon_button(
    id: impl Into<ElementId>,
    name: IconName,
    label: &'static str,
    look: &Look,
) -> Pressable {
    press(id, label)
        .size(px(36.))
        .rounded_full()
        .bg(look.card)
        .border_1()
        .border_color(look.edge)
        .hover(|s| s.opacity(0.8))
        .tooltip(move |window, cx| Tooltip::new(label).build(window, cx))
        .child(icon(name, 17., look.text))
}

/// One of a row of choices
pub fn choice(id: impl Into<ElementId>, label: &str, on: bool, look: &Look) -> Pressable {
    press(id, label.to_string())
        .aria_selected(on)
        .h(px(30.))
        .px(px(13.))
        .rounded_full()
        .font_weight(FontWeight::SEMIBOLD)
        .when(on, |s| s.bg(look.chosen()))
        .when(!on, |s| s.hover(|s| s.bg(look.soft)))
        .child(label.to_string())
}

gpui_kit::assets::icon_assets!(
    Icons,
    [
        Apple,
        ArrowRightLeft,
        AppWindow,
        Bot,
        Braces,
        CalendarClock,
        Coffee,
        Compass,
        Copy,
        Download,
        Eye,
        EyeOff,
        FileKey,
        FilePlus,
        FileSearch,
        FileText,
        Flame,
        Globe,
        Hash,
        Link,
        List,
        RefreshCw,
        Search,
        Server,
        Settings,
        SquareTerminal,
        Undo2,
    ]
);

/// The icons used here, then the ones GPUI's own parts need
pub struct Pictures;

impl AssetSource for Pictures {
    fn load(&self, path: &str) -> Result<Option<std::borrow::Cow<'static, [u8]>>> {
        match Icons.load(path)? {
            Some(found) => Ok(Some(found)),
            None => gpui_kit::assets::Assets.load(path),
        }
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        gpui_kit::assets::Assets.list(path)
    }
}

/// A Lucide icon. Add new ones to `Icons` as well.
pub fn icon(name: IconName, size: f32, colour: Hsla) -> Svg {
    svg()
        .path(name.path())
        .size(px(size))
        .flex_shrink_0()
        .text_color(colour)
}

/// The colour behind a mark
pub fn tint(s: CheckStatus) -> Hsla {
    hex(match s {
        CheckStatus::Pass => 0x17B26E,
        CheckStatus::Warning => 0xF5A524,
        CheckStatus::Fail => 0xF2475B,
    })
    .opacity(0.22)
}

pub fn status_icon(s: CheckStatus) -> &'static str {
    match s {
        CheckStatus::Pass => "check",
        CheckStatus::Warning => "exclamation",
        CheckStatus::Fail => "x",
    }
}

pub fn status_word(s: CheckStatus) -> &'static str {
    match s {
        CheckStatus::Pass => "Good",
        CheckStatus::Warning => "Weak",
        CheckStatus::Fail => "Broken",
    }
}

/// A status as a mark in a tinted circle, so it never depends on colour
pub fn mark(s: CheckStatus, size: f32, look: &Look) -> Div {
    let colour = look.status(s);
    div()
        .size(px(size))
        .flex_shrink_0()
        .rounded_full()
        .flex()
        .items_center()
        .justify_center()
        .bg(tint(s))
        .child(sign(s, size * 0.5, colour))
}

/// The mark by itself: a tick, an exclamation mark or a cross
pub fn sign(s: CheckStatus, size: f32, colour: Hsla) -> Canvas<()> {
    stroke_mark(status_icon(s), size, colour)
}

/// Small marks are drawn here, as icons are too thin at this size
pub fn stroke_mark(name: &'static str, size: f32, colour: Hsla) -> Canvas<()> {
    canvas(
        |_, _, _| (),
        move |b, _, window, _| {
            let lines: &[&[(f32, f32)]] = match name {
                "check" => &[&[(0.1, 0.55), (0.38, 0.82), (0.9, 0.2)]],
                "x" => &[&[(0.18, 0.18), (0.82, 0.82)], &[(0.82, 0.18), (0.18, 0.82)]],
                "plus" => &[&[(0.5, 0.12), (0.5, 0.88)], &[(0.12, 0.5), (0.88, 0.5)]],
                _ => &[&[(0.5, 0.06), (0.5, 0.6)], &[(0.5, 0.91), (0.5, 0.92)]],
            };
            for line in lines {
                let at = |p: &(f32, f32)| b.origin + point(b.size.width * p.0, b.size.height * p.1);
                let mut path = crate::art::pen(size * 0.17);
                path.move_to(at(&line[0]));
                for p in &line[1..] {
                    path.line_to(at(p));
                }
                crate::art::ink(path, colour, window);
            }
        },
    )
    .size(px(size))
}

/// Values on their way to somewhere else, moved a little on every frame
#[derive(Default)]
pub struct Motion(HashMap<SharedString, (SpringState, Instant)>);

/// Quick, with a small overshoot, like a needle
const NEEDLE: SpringConfig = SpringConfig::new(90., 13., 1.);
const SLIDE: SpringConfig = SpringConfig::new(420., 38., 1.);

impl Motion {
    fn step(
        &mut self,
        key: SharedString,
        from: f32,
        to: f32,
        spring: SpringConfig,
        window: &Window,
        cx: &App,
    ) -> f32 {
        let now = Instant::now();
        let start = SpringState {
            position: from,
            velocity: 0.,
        };
        let (state, at) = self.0.entry(key).or_insert((start, now));
        let size = (to - from).abs().max(1.);
        let near = (state.position - to).abs() < size * 0.002 && state.velocity.abs() < size * 0.02;
        if cx.reduce_motion() || near {
            *state = SpringState {
                position: to,
                velocity: 0.,
            };
        } else {
            let passed = now.duration_since(*at).as_secs_f32().min(0.04);
            *state = spring.step(*state, to, passed);
            window.request_animation_frame();
        }
        *at = now;
        state.position
    }

    /// Swing like a needle. Starts from `from` the first time.
    pub fn swing(&mut self, key: &str, from: f32, to: f32, w: &Window, cx: &App) -> f32 {
        self.step(key.to_string().into(), from, to, NEEDLE, w, cx)
    }

    /// Slide without going too far. Starts where it should be.
    pub fn slide(&mut self, key: &str, to: f32, w: &Window, cx: &App) -> f32 {
        self.step(key.to_string().into(), to, to, SLIDE, w, cx)
    }

    /// Forget values, so that they start again
    pub fn reset(&mut self) {
        self.0.clear();
    }
}

/// A switch, `at` from 0 (off) to 1 (on)
pub fn switch(id: impl Into<ElementId>, label: &str, on: bool, at: f32, look: &Look) -> Pressable {
    div()
        .id(id)
        .test_support()
        .role(Role::Switch)
        .aria_label(label.to_string())
        .aria_toggled(if on { Toggled::True } else { Toggled::False })
        .focusable()
        .tab_index(0)
        .cursor_pointer()
        .relative()
        .flex_shrink_0()
        .w(px(56.))
        .h(px(32.))
        .rounded_full()
        .bg(look.track)
        // The border is always there, so that focus moves nothing.
        .border_2()
        .border_color(transparent_black())
        .focus_visible(|s| s.border_color(look.text))
        .child(
            div()
                .absolute()
                .inset(px(-2.))
                .rounded_full()
                .bg(iris())
                .opacity(at.clamp(0., 1.)),
        )
        .child(
            div()
                .absolute()
                .top(px(1.))
                .left(px(1. + 24. * at.clamp(-0.05, 1.05)))
                .size(px(26.))
                .rounded_full()
                .bg(white())
                .shadow(vec![
                    BoxShadow::new(px(0.), px(2.), clear(0x140A50, 0.35)).blur_radius(px(3.)),
                ]),
        )
}
