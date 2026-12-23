//! What a result shows once nothing is wrong: how it got there, how to keep
//! it, and who it leaves out

use crate::certificate::life_bar;
use crate::desk::{Desk, count};
use crate::look::*;
use crate::report::{Report, verdict};
use gpui_kit::assets::IconName;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::prelude::*;
use gpui_kit::*;
use ssl_toolkit_core::assess::clients;
use ssl_toolkit_core::export::Format;
use ssl_toolkit_core::sections;
use ssl_toolkit_core::store::{Snapshot, Step, journey};
use ssl_toolkit_core::utils::clean;

/// Heights of the parts of the first panel
const HEADING: f32 = 58.;
const STEPS: f32 = 112.;
const TICK: f32 = 27.;
const TIP: f32 = 62.;

/// A picture for a kind of client. Lucide has no company logos, so these are
/// ones that call it to mind.
fn face(client: &str) -> IconName {
    let known = [
        ("Chrome", IconName::Globe),
        ("Firefox", IconName::Flame),
        ("Safari", IconName::Compass),
        ("iOS", IconName::Apple),
        ("Android", IconName::Bot),
        ("Internet Explorer", IconName::AppWindow),
        ("Java", IconName::Coffee),
        ("OpenSSL", IconName::SquareTerminal),
    ];
    known
        .into_iter()
        .find(|(name, _)| client.starts_with(name))
        .map_or(IconName::Globe, |(_, picture)| picture)
}

/// "at 13:02 today", or "on 3 March"
fn when(step: &Step) -> String {
    let at = step.at.with_timezone(&chrono::Local);
    if at.date_naive() == chrono::Local::now().date_naive() {
        at.format("at %H:%M today").to_string()
    } else {
        at.format("on %-d %B").to_string()
    }
}

/// One change of grade, and the line to the next
fn stop(step: &Step, last: bool, look: &Look) -> Div {
    let mut what: Vec<&str> = step.fixed.iter().map(|i| i.fixed()).collect();
    what.dedup();
    let what = match what.as_slice() {
        [] => String::new(),
        [one] => one.to_string(),
        [first, second] => format!("{first}, {}", lower(second)),
        [first, second, rest @ ..] => {
            format!("{first}, {} and {} more", lower(second), rest.len())
        }
    };
    div()
        .when(!last, |s| s.flex_1())
        .when(last, |s| s.w(px(128.)).flex_shrink_0())
        .min_w_0()
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(10.))
                .pr(px(10.))
                .child(
                    title(step.grade.as_str(), 34.)
                        .line_height(px(40.))
                        .text_color(look.status(step.grade.status())),
                )
                .when(!last, |s| {
                    s.child(div().flex_1().h(px(3.)).rounded_full().bg(if last {
                        iris()
                    } else {
                        accent()
                    }))
                }),
        )
        .child(
            div()
                .pr(px(12.))
                .text_size(px(13.5))
                .line_height(px(18.))
                .child(note(format!("{} {}", step.score, when(step)), look).truncate())
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .line_clamp(2)
                        .child(what),
                ),
        )
}

/// "Weak ciphers off" as it reads after a comma. "HSTS on" stays as it is.
fn lower(text: &str) -> String {
    let mut letters = text.chars();
    match (letters.next(), letters.next()) {
        (Some(a), Some(b)) if b.is_lowercase() => {
            format!("{}{}", a.to_lowercase(), &text[a.len_utf8()..])
        }
        _ => text.into(),
    }
}

impl Desk {
    /// How it got here, and what it does well
    pub(crate) fn draw_settled(
        &mut self,
        look: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let narrow = Self::narrow(window);
        let rows = self.fix_rows(TIP, look, window, cx);
        let report = self.report.as_ref();
        let steps = report.map_or(Vec::new(), |r| {
            journey(
                &r.past,
                &Snapshot::from(&r.scan),
                if narrow { 3 } else { 4 },
            )
        });
        let story = steps.len() > 1;
        let mut good = report.map_or(Vec::new(), |r| sections::strengths(&r.scan));
        // There is room for two columns of these.
        good.truncate(8);

        let most = f32::from(Self::room(window).height) - 44. - 290. - 16.;
        let mut tall = HEADING + rows.len() as f32 * TIP;
        if story {
            tall += STEPS;
        }
        let ticks = good.len().div_ceil(2) as f32 * TICK + 10.;
        // The first thing to go when there is little room
        if tall + ticks > most && story {
            good.clear();
        } else {
            tall += ticks;
        }
        // Trying something out does not change how the server is set up.
        let words = report.and_then(|r| r.scan.assessment.as_ref()).map(verdict);
        let end = steps.len().saturating_sub(1);
        glass(look, 28.)
            .h(px(tall.min(most)))
            .flex_shrink_0()
            .flex()
            .flex_col()
            .px(px(22.))
            .pt(px(13.))
            .pb(px(6.))
            .child(
                div()
                    .h(px(34.))
                    .mb(px(5.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .children(words.map(|w| title(w, 20.))),
            )
            .child(
                div().flex_1().min_h_0().child(scroller(
                    "settled",
                    &self.pages[0],
                    div()
                        .when(story, |s| {
                            s.child(
                                div().h(px(STEPS)).flex().children(
                                    steps
                                        .iter()
                                        .enumerate()
                                        .map(|(i, step)| stop(step, i == end, look)),
                                ),
                            )
                        })
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .children(good.into_iter().map(|text| {
                                    div()
                                        .w(relative(0.5))
                                        .h(px(TICK))
                                        .flex()
                                        .items_center()
                                        .gap(px(9.))
                                        .child(stroke_mark("check", 13., look.pass))
                                        .child(div().min_w_0().truncate().child(text))
                                })),
                        )
                        .children(rows),
                )),
            )
    }

    /// What has to happen for the grade to stay
    pub(crate) fn draw_keep(
        &self,
        narrow: bool,
        look: &Look,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let report = self.report.as_ref();
        let cert = report.and_then(|r| r.scan.certificate().cloned());
        let watched = report.is_some_and(|r| self.watch.has(&r.scan.target));
        let preload = report
            .and_then(|r| r.scan.http.as_ref())
            .and_then(|h| h.hsts.as_ref())
            .is_some_and(|h| !h.preloadable());
        let row = |picture: IconName, name: &'static str, why: &'static str| {
            div()
                .flex()
                .items_center()
                .gap(px(13.))
                .py(px(11.))
                .border_t_1()
                .border_color(look.hair)
                .child(icon(picture, 20., look.link))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .line_height(px(20.))
                                .child(name),
                        )
                        // Beside a button, there is not always room for this.
                        .when(!narrow, |s| {
                            s.child(note(why, look).text_size(px(13.)).line_height(px(17.)))
                        }),
                )
        };
        glass(look, 28.)
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .px(px(22.))
            .pt(px(18.))
            .pb(px(8.))
            .children(cert.map(|c| {
                let days = c.days_until_expiry().max(0);
                let renew = c.not_after - chrono::Duration::days(c.renewal_window_days());
                div()
                    .flex_shrink_0()
                    .child(title("Keep it this way", 20.))
                    .child(
                        div()
                            .mt(px(10.))
                            .mb(px(12.))
                            .flex()
                            .items_center()
                            .gap(px(12.))
                            .child(title(days.to_string(), 46.).line_height(px(46.)))
                            .child(
                                div()
                                    .line_height(px(19.))
                                    .child(
                                        div()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child(if days == 1 { "day left" } else { "days left" }),
                                    )
                                    .child(
                                        note(format!("Renew from {}", renew.format("%-d %B")), look)
                                            .text_size(px(14.)),
                                    ),
                            ),
                    )
                    .child(life_bar(&c, look))
            }))
            .child(
                div().mt(px(14.)).flex_1().min_h_0().child(scroller(
                    "keep",
                    &self.pages[1],
                    div()
                        .child(
                            row(
                                if watched { IconName::Eye } else { IconName::EyeOff },
                                if watched {
                                    "On your watchlist"
                                } else {
                                    "Not on your watchlist"
                                },
                                "The watchlist shows what runs out next.",
                            )
                            .when(!watched, |s| {
                                s.child(
                                    soft_button("keep-watch", "Watch", look)
                                        .aria_label("Add to the watchlist")
                                        .on_click(
                                            cx.listener(|desk, _, _, cx| desk.toggle_watch(cx)),
                                        ),
                                )
                            }),
                        )
                        .child(
                            row(
                                IconName::CalendarClock,
                                "Renewal reminder",
                                "In case automatic renewal stops working.",
                            )
                            .child(
                                soft_button("keep-remind", "Save", look)
                                    .aria_label("Save a renewal reminder for your calendar")
                                    .on_click(cx.listener(|desk, _, window, cx| {
                                        desk.export(Format::Calendar, window, cx);
                                    })),
                            ),
                        )
                        .when(preload, |s| {
                            s.child(
                                row(
                                    IconName::Globe,
                                    "HSTS preload",
                                    "Optional. Browsers would use HTTPS on the first visit too, for the whole domain. It is slow to undo.",
                                )
                                .child(
                                    soft_button("keep-preload", "Read", look)
                                        .aria_label("Read about HSTS preload")
                                        .role(Role::Link)
                                        .on_click(|_, _, cx| {
                                            cx.open_url("https://hstspreload.org/");
                                        }),
                                ),
                            )
                        }),
                )),
            )
    }

    /// Which browsers and libraries can connect, and which cannot
    pub(crate) fn draw_clients(
        &mut self,
        look: &Look,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let list = self
            .report
            .as_ref()
            .map(Report::clients)
            .unwrap_or_default();
        let open = self.report.as_ref().is_some_and(|r| r.open);
        let wider = self.report.as_ref().and_then(Report::wider);
        let at = self
            .motion
            .slide("tls 1.2", f32::from(u8::from(open)), window, cx);
        let lost: Vec<&clients::Outcome> = list.iter().filter(|c| c.agreed.is_none()).collect();
        let able = list.len() - lost.len();
        let faces = list.iter().enumerate().map(|(i, c)| {
            let ok = c.agreed.is_some();
            let tip = match (&c.agreed, &c.reason) {
                (Some((version, _)), _) => format!("{} connects with {version}", c.client),
                (None, Some(why)) => format!("{} cannot connect: {why}", c.client),
                (None, None) => c.client.clone(),
            };
            div()
                .id(("client", i))
                .size(px(21.))
                .rounded_full()
                .flex()
                .items_center()
                .justify_center()
                .when(ok, |s| s.bg(iris()))
                .when(!ok, |s| s.border_1().border_color(look.fail))
                .tooltip(move |window, cx| Tooltip::new(tip.clone()).build(window, cx))
                .child(icon(
                    face(&c.client),
                    12.,
                    if ok { white() } else { look.fail },
                ))
        });
        glass(look, 28.)
            .w(px(240.))
            .flex_shrink_0()
            .flex()
            .flex_col()
            .px(px(18.))
            .py(px(16.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(11.))
                    .child(title(able.to_string(), 46.))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_size(px(14.))
                            .line_height(px(17.))
                            .child(format!("of {}", count(list.len(), "client")))
                            .child(div().child("can connect")),
                    ),
            )
            .child(
                div()
                    .mt(px(10.))
                    .mb(px(9.))
                    .flex()
                    .flex_wrap()
                    .gap(px(4.))
                    .children(faces),
            )
            .children(wider.map(|(more, a)| {
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .py(px(9.))
                    .mb(px(7.))
                    .border_t_1()
                    .border_b_1()
                    .border_color(look.hair)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_size(px(14.))
                                    .line_height(px(18.))
                                    .child("What if you allowed TLS 1.2?"),
                            )
                            .child(
                                note(format!("{more} more, for {} ({})", a.grade, a.score), look)
                                    .text_size(px(13.))
                                    .line_height(px(17.)),
                            ),
                    )
                    .child(
                        switch("tls12", "Allow TLS 1.2", open, at, look).on_click(cx.listener(
                            |desk, _, _, cx| {
                                if let Some(r) = &mut desk.report {
                                    r.open = !r.open;
                                    cx.notify();
                                }
                            },
                        )),
                    )
            }))
            .child(
                div()
                    .id("lost")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .text_size(px(13.5))
                    .line_height(px(20.))
                    .when(lost.is_empty(), |s| {
                        s.child(note("Nobody loses access.", look).text_size(px(14.)))
                    })
                    .children(lost.iter().map(|c| {
                        div()
                            .h(px(23.))
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .child(icon(face(&c.client), 14., look.dim))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .child(clean(&c.client).replace("Internet Explorer", "IE")),
                            )
                            .child(stroke_mark("x", 9., look.fail))
                    })),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // GPUI has a `test` of its own.
    use std::prelude::v1::test;

    #[test]
    fn every_kind_of_client_has_a_picture_of_its_own() {
        let mut seen = std::collections::HashSet::new();
        for c in clients::CLIENTS {
            let kind = c.name.split(' ').next().unwrap();
            if face(c.name).path() == IconName::Globe.path() {
                assert_eq!(kind, "Chrome");
            }
            seen.insert(face(c.name).path().to_string());
        }
        assert_eq!(seen.len(), 8);
    }

    #[test]
    fn names_keep_their_capitals_in_a_list() {
        assert_eq!(lower("Weak ciphers off"), "weak ciphers off");
        assert_eq!(lower("HSTS on"), "HSTS on");
    }
}
