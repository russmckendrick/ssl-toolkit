//! Every check there has been, and what changed between two of them

use crate::art;
use crate::desk::{Desk, text_box};
use crate::look::*;
use crate::watch::letter;
use gpui_kit::assets::IconName;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::prelude::*;
use gpui_kit::*;
use ssl_toolkit_core::models::CheckStatus;
use ssl_toolkit_core::runner::Target;
use ssl_toolkit_core::store::{self, Snapshot};
use ssl_toolkit_core::utils::clean;

pub(crate) struct History {
    pub input: Entity<InputState>,
    /// Newest first
    all: Vec<Snapshot>,
    /// Places in `all` that match the filter
    shown: Vec<usize>,
    /// A place in `shown`
    pub row: usize,
    /// The result to compare others with
    pub pinned: Option<Snapshot>,
    scroll: UniformListScrollHandle,
    /// "Forget" has been pressed once
    sure: bool,
}

impl History {
    pub fn new(window: &mut Window, cx: &mut Context<Desk>) -> Self {
        Self {
            input: cx.new(|cx| InputState::new(window, cx).placeholder("Find a server")),
            all: Vec::new(),
            shown: Vec::new(),
            row: 0,
            pinned: None,
            scroll: UniformListScrollHandle::new(),
            sure: false,
        }
    }

    pub fn load(&mut self, all: Vec<Snapshot>) {
        self.all = all;
        self.filter("");
    }

    fn filter(&mut self, text: &str) {
        let text = text.trim().to_lowercase();
        self.shown = (0..self.all.len())
            .filter(|i| self.all[*i].target.contains(&text))
            .collect();
        self.row = self.row.min(self.shown.len().saturating_sub(1));
        self.sure = false;
    }

    /// Choose the row above or below
    pub fn step(&mut self, by: isize) {
        let last = self.shown.len().saturating_sub(1);
        self.row = self.row.saturating_add_signed(by).min(last);
        self.sure = false;
        self.scroll
            .scroll_to_item(self.row, ScrollStrategy::Nearest);
    }

    fn at(&self, row: usize) -> Option<&Snapshot> {
        self.all.get(*self.shown.get(row)?)
    }

    /// What the chosen result is compared with: the pinned one, or the last
    /// check of the same server before it
    pub fn pair(&self) -> Option<(&Snapshot, &Snapshot)> {
        let new = self.at(self.row)?;
        let old = match &self.pinned {
            Some(p) => p,
            None => self
                .all
                .iter()
                .filter(|s| s.target == new.target && s.at < new.at)
                .max_by_key(|s| s.at)?,
        };
        Some((old, new))
    }
}

fn when(s: &Snapshot) -> String {
    s.at.with_timezone(&chrono::Local)
        .format("%-d %b %Y, %H:%M")
        .to_string()
}

impl Desk {
    pub(crate) fn typed_filter(
        &mut self,
        input: &Entity<InputState>,
        event: &InputEvent,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if matches!(event, InputEvent::Change) {
            let text = input.read(cx).value().to_string();
            self.history.filter(&text);
            cx.notify();
        }
    }

    fn forget(&mut self, cx: &mut Context<Self>) {
        let Some(target) = self.history.at(self.history.row).map(|s| s.target.clone()) else {
            return;
        };
        if !self.history.sure {
            self.history.sure = true;
            return cx.notify();
        }
        match self.store.forget(Some(&target)) {
            Ok(n) => {
                self.reload();
                let text = format!("Forgot {} of {target}", count_results(n));
                self.say(CheckStatus::Pass, text, cx);
            }
            Err(e) => self.say(CheckStatus::Fail, format!("Not changed: {e}"), cx),
        }
    }

    pub(crate) fn draw_history(
        &mut self,
        look: &Look,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let text = self.history.input.read(cx).value().to_string();
        self.history.filter_if_new(&text);
        let h = &self.history;
        let (look, chosen, n) = (*look, h.row, h.shown.len());
        let under = match h.all.len() {
            0 => "Checks you run are kept here, on this computer only.".to_string(),
            n => format!("{}, kept on this computer only", count_results(n)),
        };
        let list = uniform_list(
            "results",
            n,
            cx.processor(move |desk, range: std::ops::Range<usize>, _, cx| {
                range
                    .filter_map(|i| {
                        let s = desk.history.at(i)?.clone();
                        Some(past_row(i, &s, i == chosen, &look, cx))
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .track_scroll(&h.scroll)
        .size_full();
        div()
            .size_full()
            .flex()
            .gap(px(26.))
            .px(px(28.))
            .pt(px(12.))
            .pb(px(28.))
            .child(
                div()
                    .w(px(430.))
                    .flex_shrink_0()
                    .h_full()
                    .flex()
                    .flex_col()
                    .child(title("History", 46.).pl(px(6.)))
                    .child(note(under, &look).pl(px(6.)).mb(px(18.)))
                    .when(!h.all.is_empty(), |s| {
                        s.child(
                            text_box(&look)
                                .flex_shrink_0()
                                .h(px(42.))
                                .mb(px(14.))
                                .child(icon(IconName::Search, 17., look.dim))
                                .child(
                                    Input::new(&h.input)
                                        .appearance(false)
                                        .aria_label("Find a server")
                                        .px(px(0.)),
                                ),
                        )
                        .child(
                            glass(&look, 28.)
                                .flex_1()
                                .min_h_0()
                                .p(px(8.))
                                .when(n == 0, |s| {
                                    s.child(note("No server has that name.", &look).p(px(14.)))
                                })
                                .child(list),
                        )
                    }),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .pt(px(4.))
                    .children(self.draw_chosen(&look, cx)),
            )
    }

    fn draw_chosen(&self, look: &Look, cx: &mut Context<Self>) -> Option<impl IntoElement + use<>> {
        let h = &self.history;
        let new = h.at(h.row)?;
        let target = Target::parse(&new.target).ok();
        let pinned = h.pinned.is_some();
        let same_server = h.all.iter().filter(|s| s.target == new.target).count();
        let sure = h.sure;
        let body = match h.pair() {
            Some((old, new)) => comparison(old, new, look).into_any_element(),
            None => {
                let rows = store::compare(new, new);
                div()
                    .child(
                        note("This is the only check of this server, so there is nothing to compare it with yet.", look)
                            .mb(px(10.)),
                    )
                    .children(
                        rows.iter()
                            .map(|r| crate::sections::fact(&r.label, &r.right, look)),
                    )
                    .into_any_element()
            }
        };
        let colour = look.status(new.grade.status());
        Some(
            glass(look, 30.)
                .size_full()
                .flex()
                .flex_col()
                .px(px(28.))
                .py(px(22.))
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(18.))
                        .child(art::gauge(84., new.score as f32, colour, look, {
                            title(letter(new), 28.).text_color(colour)
                        }))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(title(clean(&new.target), 26.).truncate())
                                .child(note(when(new), look)),
                        )
                        .children(target.map(|t| {
                            main_button("recheck", "Check again").on_click(cx.listener(
                                move |desk, _, window, cx| desk.check(t.clone(), window, cx),
                            ))
                        })),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .mt(px(16.))
                        .mb(px(14.))
                        .flex()
                        .gap(px(8.))
                        .child(
                            soft_button(
                                "pin",
                                if pinned {
                                    "Stop comparing"
                                } else {
                                    "Compare with another"
                                },
                                look,
                            )
                            .on_click(cx.listener(|desk, _, _, cx| {
                                let h = &mut desk.history;
                                h.pinned = match h.pinned.take() {
                                    Some(_) => None,
                                    None => h.at(h.row).cloned(),
                                };
                                let picking = h.pinned.is_some();
                                if picking {
                                    desk.say(
                                        CheckStatus::Pass,
                                        "Now choose the other one from the list",
                                        cx,
                                    );
                                }
                                cx.notify();
                            })),
                        )
                        .child(
                            soft_button(
                                "forget",
                                &if sure {
                                    format!("Forget {}? Press again", count_results(same_server))
                                } else {
                                    "Forget this server".into()
                                },
                                look,
                            )
                            .when(sure, |s| s.text_color(look.fail))
                            .on_click(cx.listener(|desk, _, _, cx| desk.forget(cx))),
                        ),
                )
                .child(div().flex_1().min_h_0().child(scroller(
                    "comparison",
                    &self.pages[0],
                    body,
                ))),
        )
    }
}

impl History {
    /// Loading shows everything, so apply what is typed again
    fn filter_if_new(&mut self, text: &str) {
        if !text.is_empty() && self.shown.len() == self.all.len() {
            self.filter(text);
        }
    }
}

fn count_results(n: usize) -> String {
    match n {
        1 => "1 result".into(),
        n => format!("{n} results"),
    }
}

fn past_row(
    i: usize,
    s: &Snapshot,
    on: bool,
    look: &Look,
    cx: &mut Context<Desk>,
) -> impl IntoElement + use<> {
    let colour = look.status(s.grade.status());
    div().h(px(64.)).py(px(2.)).child(
        press(
            ("past", i),
            format!("{}, {}, grade {}", s.target, when(s), s.grade),
        )
        .aria_selected(on)
        .justify_start()
        .gap(px(14.))
        .h(px(60.))
        .px(px(12.))
        .rounded(px(20.))
        .when(on, |x| x.bg(look.chosen()))
        .when(!on, |x| x.hover(|x| x.bg(look.soft)))
        .child(art::gauge(42., s.score as f32, colour, look, {
            title(letter(s), 14.).text_color(colour)
        }))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .child(
                    div()
                        .truncate()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(px(16.))
                        .child(clean(&s.target)),
                )
                .child(note(when(s), look).text_size(px(13.5)).line_height(px(17.))),
        )
        .on_click(cx.listener(move |desk, _, _, cx| {
            desk.history.row = i;
            desk.history.sure = false;
            cx.notify();
        })),
    )
}

/// Two results next to each other, with what differs marked
fn comparison(old: &Snapshot, new: &Snapshot, look: &Look) -> impl IntoElement {
    let rows = store::compare(old, new);
    let different = rows.iter().filter(|r| !r.same).count();
    let summary = match different {
        0 => "Nothing changed".to_string(),
        n => format!("{n} {}", if n == 1 { "difference" } else { "differences" }),
    };
    let other = old.target != new.target;
    let name = |s: &Snapshot| {
        if other { clean(&s.target) } else { when(s) }
    };
    let cell = |text: String| div().flex_1().min_w_0().pr(px(14.)).child(text);
    div()
        .child(
            div()
                .flex()
                .items_end()
                .pb(px(8.))
                .child(title(summary, 18.).w(px(200.)).flex_shrink_0())
                .child(cell(name(old)).text_color(look.dim))
                .child(cell(name(new)).font_weight(FontWeight::BOLD)),
        )
        .children(rows.iter().map(|r| {
            div()
                .flex()
                .items_center()
                .py(px(8.))
                .border_t_1()
                .border_color(look.hair)
                .child(
                    div()
                        .w(px(200.))
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(10.))
                        .child(
                            div()
                                .size(px(9.))
                                .rounded_full()
                                .when(!r.same, |s| s.bg(iris())),
                        )
                        .child(note(r.label.clone(), look)),
                )
                .child(cell(clean(&r.left)).when(r.same, |s| s.text_color(look.dim)))
                .child(
                    cell(clean(&r.right))
                        .when(r.same, |s| s.text_color(look.dim))
                        .when(!r.same, |s| s.font_weight(FontWeight::BOLD)),
                )
        }))
}

#[cfg(test)]
mod tests {
    use super::*;
    // GPUI has a `test` of its own.
    use std::prelude::v1::test;

    #[test]
    fn counts_read_well() {
        assert_eq!(count_results(1), "1 result");
        assert_eq!(count_results(2), "2 results");
    }
}
