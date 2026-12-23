//! A check as it happens

use crate::art::{self, Reading};
use crate::desk::Desk;
use crate::look::*;
use gpui_kit::prelude::*;
use gpui_kit::*;
use ssl_toolkit_core::models::{CheckStatus, CipherSuite, TlsProtocol};
use ssl_toolkit_core::runner::{Event, Stage, Target};
use ssl_toolkit_core::tls::ScanEvent;
use ssl_toolkit_core::tls::suites::{self, Strength};
use ssl_toolkit_core::utils::clean;
use std::time::{Duration, Instant};

/// Quick checks stay up this long, so that they can be seen at all
pub const AT_LEAST: Duration = Duration::from_millis(1200);

enum Step {
    Waiting,
    Running,
    Done(Option<CheckStatus>, String),
}

pub struct Live {
    pub target: Target,
    started: Instant,
    steps: Vec<(Stage, Step)>,
    accepted: Vec<(TlsProtocol, u16)>,
    agreed: Option<String>,
}

impl Live {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            started: Instant::now(),
            steps: Stage::ALL.map(|s| (s, Step::Waiting)).into(),
            accepted: Vec::new(),
            agreed: None,
        }
    }

    fn set(&mut self, stage: Stage, to: Step) {
        if let Some(step) = self.steps.iter_mut().find(|s| s.0 == stage) {
            step.1 = to;
        }
    }

    pub fn event(&mut self, e: Event) {
        match e {
            Event::Started(stage) => self.set(stage, Step::Running),
            Event::Finished(stage, status, why) => {
                self.set(stage, Step::Done(status, clean(&why)));
            }
            Event::Agreed {
                protocol, suite, ..
            } => {
                let suite = CipherSuite::from_id(suite).short_name();
                self.agreed = Some(format!("{protocol} with {suite}"));
            }
            Event::Tls(ScanEvent::Accepted { version, suite }) => {
                self.accepted.push((version, suite));
            }
            Event::Tls(_) | Event::Address(_) | Event::Chain(_) => {}
        }
    }

    /// How far along, from 0 to 1
    fn progress(&self) -> f32 {
        let one = |s: &(Stage, Step)| match s.1 {
            Step::Done(..) => 1.,
            Step::Running => 0.35,
            Step::Waiting => 0.,
        };
        self.steps.iter().map(one).sum::<f32>() / self.steps.len() as f32
    }
}

impl Desk {
    pub(crate) fn draw_live(
        &mut self,
        look: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let Some(live) = &self.live else {
            return div();
        };
        // The clock ticks even when nothing arrives.
        window.request_animation_frame();
        let room = Self::room(window);
        let size = (f32::from(room.height) - 110.)
            .min(f32::from(room.width) * 0.42)
            .min(600.);
        let at = self.motion.slide("progress", live.progress(), window, cx);
        let clock = format!("{:.1}", live.started.elapsed().as_secs_f32());
        let middle = div()
            .flex()
            .flex_col()
            .items_center()
            .child(title(clock, size * 0.16))
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(17.))
                    .child("seconds"),
            );
        let dial = art::dial(
            size,
            Reading::Progress(at),
            look,
            &mut self.art,
            window,
            cx,
            middle,
        );
        let steps = live.steps.iter().map(|(stage, step)| {
            let (sign, text, dim) = match step {
                Step::Waiting => (empty_mark(look.track), String::new(), true),
                Step::Running => (empty_mark(look.link), "Working".into(), false),
                Step::Done(None, why) => (empty_mark(look.track), why.clone(), true),
                Step::Done(Some(s), why) => (mark(*s, 28., look), why.clone(), false),
            };
            div()
                .flex()
                .items_center()
                .gap(px(14.))
                .h(px(50.))
                .border_t_1()
                .border_color(look.hair)
                .child(sign)
                .child(
                    div()
                        .w(px(232.))
                        .flex_shrink_0()
                        .font_weight(FontWeight::SEMIBOLD)
                        .when(dim, |s| s.text_color(look.dim))
                        .child(stage.label()),
                )
                .child(note(text, look).flex_1().min_w_0().truncate())
        });
        div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .gap(px(44.))
            .px(px(34.))
            .pb(px(36.))
            .child(dial)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .w(px(640.))
                    .flex_shrink_1()
                    .min_w_0()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(20.))
                            .child(title(live.target.label(), 38.).min_w_0().truncate())
                            .child(
                                button("stop", "Stop", look)
                                    .on_click(cx.listener(|desk, _, _, cx| desk.stop(cx))),
                            ),
                    )
                    .child(
                        note(
                            live.agreed.clone().unwrap_or_else(|| "Saying hello".into()),
                            look,
                        )
                        .mb(px(16.)),
                    )
                    .child(glass(look, 28.).px(px(20.)).pb(px(6.)).children(steps))
                    .child(versions(live, look)),
            )
    }
}

fn empty_mark(colour: Hsla) -> Div {
    div()
        .size(px(28.))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .child(
            div()
                .size(px(12.))
                .rounded_full()
                .border_2()
                .border_color(colour),
        )
}

/// A dot for each cipher suite as the server takes it, one column a version
fn versions(live: &Live, look: &Look) -> impl IntoElement {
    div()
        .mt(px(22.))
        .flex()
        .gap(px(10.))
        .children(TlsProtocol::ALL.map(|v| {
            let found = live.accepted.iter().filter(|a| a.0 == v);
            div()
                .flex_1()
                .min_h(px(64.))
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(px(14.))
                        .child(v.to_string()),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(px(4.))
                        .mt(px(6.))
                        .children(found.map(|(_, id)| {
                            // Full, hollow and square, as well as a colour
                            let dot = div().size(px(9.)).rounded_full();
                            match suites::describe(*id).strength {
                                Strength::Strong => dot.bg(look.pass),
                                Strength::Weak => dot.border_2().border_color(look.warn),
                                Strength::Insecure => dot.rounded(px(1.)).bg(look.fail),
                            }
                        })),
                )
        }))
}
