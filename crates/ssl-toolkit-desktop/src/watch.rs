//! The watchlist: when every certificate runs out, and what needs doing

use crate::art;
use crate::desk::{Desk, count, text_box};
use crate::look::*;
use chrono::{DateTime, Datelike, Days, Local, Utc};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::prelude::*;
use gpui_kit::*;
use ssl_toolkit_core::models::{CheckStatus, Grade};
use ssl_toolkit_core::runner::{self, Scan, Target};
use ssl_toolkit_core::sections;
use ssl_toolkit_core::store::Snapshot;
use ssl_toolkit_core::utils::clean;
use std::sync::Arc;
use tokio::sync::Semaphore;

/// How many hosts to check at once
const TOGETHER: usize = 4;
/// How many days the timeline covers
const DAYS: i64 = 90;
/// Most certificates last 90 days or less now, and renew with a third left
const RENEW: i64 = 30;

pub(crate) struct Row {
    pub target: Target,
    /// The newest results, newest first
    pub past: Vec<Snapshot>,
    pub busy: bool,
}

pub(crate) struct Watch {
    pub rows: Vec<Row>,
    pub input: Entity<InputState>,
    adding: bool,
}

/// "5 minutes ago"
pub(crate) fn ago(at: DateTime<Utc>) -> String {
    let passed = Utc::now() - at;
    let say = |n: i64, unit: &str| format!("{n} {unit}{} ago", if n == 1 { "" } else { "s" });
    match passed.num_minutes() {
        ..1 => "Just now".into(),
        n @ 1..60 => say(n, "minute"),
        n @ 60..1440 => say(n / 60, "hour"),
        n @ 1440..43200 => say(n / 1440, "day"),
        _ => at.with_timezone(&Local).format("%-d %b %Y").to_string(),
    }
}

/// Its grade, or a dash when the check could not finish
pub(crate) fn letter(s: &Snapshot) -> &'static str {
    match s.error {
        Some(_) => "–",
        None => s.grade.as_str(),
    }
}

/// What is wrong with a host, if anything
fn trouble(r: &Row) -> Option<(CheckStatus, String)> {
    let s = r.past.first()?;
    match (&s.error, s.days_left()) {
        (Some(why), _) => Some((
            CheckStatus::Fail,
            format!("It could not be checked. {}", clean(why)),
        )),
        _ if s.expires.is_some_and(|e| e < Utc::now()) => {
            let day = s.expires.map(sections::date).unwrap_or_default();
            Some((
                CheckStatus::Fail,
                format!("Visitors are blocked. It ended on {day}."),
            ))
        }
        (_, Some(..14)) => Some((
            CheckStatus::Warning,
            "Check that it is being renewed".into(),
        )),
        _ if s.grade == Grade::F => Some((CheckStatus::Fail, "Graded F".into())),
        // Grades are ordered best first.
        _ if r.past.get(1).is_some_and(|p| p.grade < s.grade) => Some((
            CheckStatus::Warning,
            format!("Fell from {} to {}", r.past[1].grade, s.grade),
        )),
        _ => None,
    }
}

impl Watch {
    pub fn new(window: &mut Window, cx: &mut Context<Desk>) -> Self {
        Self {
            rows: Vec::new(),
            input: cx.new(|cx| InputState::new(window, cx).placeholder("Host to watch")),
            adding: false,
        }
    }

    pub fn has(&self, target: &Target) -> bool {
        let label = target.label();
        self.rows.iter().any(|r| r.target.label() == label)
    }

    pub fn load(&mut self, targets: Vec<Target>, history: &[Snapshot]) {
        let busy: Vec<Target> = self
            .rows
            .iter()
            .filter(|r| r.busy)
            .map(|r| r.target.clone())
            .collect();
        self.rows = targets
            .into_iter()
            .map(|target| {
                let label = target.label();
                let past = history.iter().filter(|s| s.target == label);
                Row {
                    past: past.take(2).cloned().collect(),
                    busy: busy.contains(&target),
                    target,
                }
            })
            .collect();
        // Hosts that could not be checked need attention as much as expired ones.
        self.rows
            .sort_by_key(|r| (r.past.is_empty(), r.past.first().map(|s| s.expires)));
    }

    /// The state of things in one line, and a second for the rest
    pub fn headline(&self) -> (String, String) {
        let n = self.rows.len();
        let left = self.rows.iter().filter(|r| r.busy).count();
        let ended = |r: &&Row| {
            let s = r.past.first();
            s.is_some_and(|s| s.expires.is_some_and(|e| e < Utc::now()))
        };
        let over = self.rows.iter().filter(ended).count();
        let bad = self.rows.iter().filter(|r| trouble(r).is_some()).count();
        let next = self
            .rows
            .iter()
            .filter_map(|r| r.past.first()?.days_left())
            .filter(|d| *d >= 0)
            .min();
        let first = match (n, over, bad) {
            (0, ..) => "Nothing to watch yet".to_string(),
            (_, 1, _) => "One certificate has run out".into(),
            (_, 2.., _) => format!("{over} certificates have run out"),
            (_, _, 1) => "One server needs a look".into(),
            (_, _, 2..) => format!("{bad} servers need a look"),
            _ if next.is_none() => "Not checked yet".into(),
            _ => "All is well".into(),
        };
        let second = match (left, next) {
            (1.., _) => format!("{} of {n} checked", n - left),
            _ if n == 0 => "Add your servers to see when their certificates run out.".into(),
            (_, Some(1)) => "The next certificate ends in 1 day.".into(),
            (_, Some(d)) => format!("The next certificate ends in {d} days."),
            _ => count(n, "server"),
        };
        (first, second)
    }
}

impl Desk {
    pub(crate) fn typed_watch(
        &mut self,
        _: &Entity<InputState>,
        event: &InputEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if matches!(event, InputEvent::PressEnter { .. }) {
            self.add_watch(window, cx);
        }
    }

    fn add_watch(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.watch.adding {
            self.watch.adding = true;
            self.watch.input.update(cx, |i, cx| i.focus(window, cx));
            return cx.notify();
        }
        let text = self.watch.input.read(cx).value().to_string();
        if text.trim().is_empty() {
            self.watch.adding = false;
            return cx.notify();
        }
        let target = match Target::parse(&text) {
            Ok(t) => t,
            Err(e) => return self.say(CheckStatus::Warning, e, cx),
        };
        match self.store.watch(&target) {
            Ok(true) => {}
            Ok(false) => {
                let why = format!("{} is already on the list", target.label());
                return self.say(CheckStatus::Warning, why, cx);
            }
            Err(e) => return self.say(CheckStatus::Fail, format!("Not saved: {e}"), cx),
        }
        self.watch.adding = false;
        self.watch
            .input
            .update(cx, |i, cx| i.set_value("", window, cx));
        self.reload();
        let label = target.label();
        self.check_watched(|r| r.target.label() == label, cx);
    }

    fn remove_watch(&mut self, target: &Target, cx: &mut Context<Self>) {
        match self.store.unwatch(target) {
            Ok(_) => {
                self.reload();
                let text = format!("No longer watching {}", target.label());
                self.say(CheckStatus::Pass, text, cx);
            }
            Err(e) => self.say(CheckStatus::Fail, format!("Not saved: {e}"), cx),
        }
    }

    /// Check hosts on the list, a few at once. These carry on whichever
    /// screen is open.
    fn check_watched(&mut self, which: impl Fn(&Row) -> bool, cx: &mut Context<Self>) {
        let gate = Arc::new(Semaphore::new(TOGETHER));
        let mut work = Vec::new();
        for row in self.watch.rows.iter_mut() {
            if row.busy || !which(row) {
                continue;
            }
            row.busy = true;
            let (gate, options) = (gate.clone(), self.options.clone());
            let target = row.target.clone();
            work.push(self.engine.start(async move {
                let _turn = gate.acquire_owned().await;
                runner::run(target, options, Arc::new(|_| ())).await
            }));
        }
        for one in work {
            cx.spawn(async move |this, cx| {
                let Ok(scan) = one.await else { return };
                this.update(cx, |desk, cx| desk.watched(&scan, cx)).ok();
            })
            .detach();
        }
        cx.notify();
    }

    fn watched(&mut self, scan: &Scan, cx: &mut Context<Self>) {
        self.record(scan, cx);
        let label = scan.target.label();
        for r in &mut self.watch.rows {
            if r.target.label() == label {
                r.busy = false;
            }
        }
        self.reload();
        cx.notify();
    }

    pub(crate) fn draw_watch(
        &mut self,
        look: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (first, second) = self.watch.headline();
        let adding = self.watch.adding;
        let empty = self.watch.rows.is_empty();
        let room = f32::from(Self::room(window).height) - 110. - 44. - 30.;
        let tall = (room / self.watch.rows.len().max(1) as f32).clamp(108., 132.);
        let rows: Vec<_> = (0..self.watch.rows.len())
            .map(|i| self.draw_watched(i, tall, look, cx).into_any_element())
            .collect();
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(22.))
            .pl(px(28.))
            .pr(px(28.))
            .pt(px(12.))
            .pb(px(28.))
            .child(
                div()
                    .flex_shrink_0()
                    .h(px(76.))
                    .flex()
                    .items_end()
                    .justify_between()
                    .gap(px(20.))
                    .pl(px(6.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(title(first, 46.).truncate())
                            .child(note(second, look)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_shrink_0()
                            .items_center()
                            .gap(px(8.))
                            .when(!empty && !adding, |s| {
                                s.child(button("all", "Check all", look).on_click(cx.listener(
                                    |desk, _, _, cx| {
                                        desk.check_watched(|_| true, cx);
                                    },
                                )))
                            })
                            .when(adding, |s| {
                                s.child(
                                    text_box(look).w(px(250.)).h(px(40.)).child(
                                        Input::new(&self.watch.input)
                                            .appearance(false)
                                            .aria_label("Host to watch")
                                            .px(px(0.)),
                                    ),
                                )
                            })
                            .child(
                                main_button("add", if adding { "Add" } else { "Add a host" })
                                    .on_click(cx.listener(|desk, _, window, cx| {
                                        desk.add_watch(window, cx);
                                    })),
                            ),
                    ),
            )
            .when(!empty, |s| {
                s.child(
                    glass(look, 30.)
                        .min_h_0()
                        .flex()
                        .flex_col()
                        .px(px(28.))
                        .pb(px(6.))
                        .child(months(f32::from(Self::room(window).width) - 680., look))
                        .child(
                            div()
                                .id("watched")
                                .min_h_0()
                                .overflow_y_scroll()
                                .children(rows),
                        ),
                )
            })
    }

    fn draw_watched(
        &self,
        i: usize,
        tall: f32,
        look: &Look,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let row = &self.watch.rows[i];
        let snap = row.past.first();
        let label = clean(&row.target.label());
        let (score, grade) = snap.map_or((0, "–"), |s| (s.score, letter(s)));
        let colour = match snap {
            Some(s) => look.status(s.grade.status()),
            None => look.dim,
        };
        let ended = snap.is_some_and(|s| s.expires.is_some_and(|e| e < Utc::now()));
        let days = snap.and_then(Snapshot::days_left).map(|d| d.max(0));
        let under = match (days, snap.and_then(|s| s.expires)) {
            (Some(_), _) if ended => "days left".to_string(),
            (Some(d), Some(end)) => {
                let day = end.with_timezone(&Local).format("%-d %b");
                format!("day{}, to {day}", if d == 1 { "" } else { "s" })
            }
            _ => String::new(),
        };
        let state = if row.busy {
            "Checking".to_string()
        } else {
            match snap {
                Some(s) => {
                    let issuer = s.issuer_org.as_ref().or(s.issuer.as_ref());
                    clean(issuer.map_or("No certificate seen", |i| i))
                }
                None => "Not checked yet".into(),
            }
        };
        let again = row.target.clone();
        let gone = row.target.clone();
        div()
            .flex()
            .items_center()
            .gap(px(20.))
            .h(px(tall))
            .border_t_1()
            .border_color(look.hair)
            .child(
                press(("open", i), format!("Check {label} now"))
                    .justify_start()
                    .gap(px(20.))
                    .w(px(352.))
                    .rounded(px(24.))
                    .hover(|s| s.opacity(0.8))
                    .child(art::gauge(88., score as f32, colour, look, {
                        title(grade, 30.).text_color(colour)
                    }))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(title(label, 20.).truncate())
                            .child(note(state, look).truncate())
                            .children(snap.map(|s| {
                                note(ago(s.at), look)
                                    .text_size(px(13.))
                                    .line_height(px(17.))
                            })),
                    )
                    .on_click(cx.listener(move |desk, _, window, cx| {
                        desk.check(again.clone(), window, cx);
                    })),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_w_0()
                    .h(px(100.))
                    .child(timeline(days.filter(|_| !ended), look))
                    .children(trouble(row).map(|(s, text)| warning(s, text, ended, days, look))),
            )
            .child(
                div()
                    .w(px(124.))
                    .flex_shrink_0()
                    .flex()
                    .flex_col()
                    .items_end()
                    .child(
                        title(days.map_or("–".into(), |d| d.to_string()), 46.)
                            .line_height(px(46.))
                            .when(ended, |s| s.text_color(look.fail)),
                    )
                    .child(note(under, look).text_size(px(14.))),
            )
            .child(
                press(("remove", i), format!("Stop watching {}", gone.label()))
                    .size(px(30.))
                    .rounded_full()
                    .hover(|s| s.bg(look.soft))
                    .child(stroke_mark("x", 11., look.dim))
                    .on_click(cx.listener(move |desk, _, _, cx| desk.remove_watch(&gone, cx))),
            )
    }
}

/// Where a day falls, from 0 (today) to 1 (the end of the timeline)
fn place(days: i64) -> f32 {
    (days as f32 / DAYS as f32).clamp(0., 1.)
}

/// The first of each month in view, as days from today
fn firsts() -> Vec<(i64, String)> {
    let today = Local::now().date_naive();
    (1..DAYS)
        .filter_map(|n| {
            let day = today.checked_add_days(Days::new(n as u64))?;
            (day.day() == 1).then(|| (n, day.format("%b").to_string()))
        })
        .collect()
}

fn months(wide: f32, look: &Look) -> Div {
    let mut names = vec![(0, "Today".to_string())];
    // A month that starts at once would sit on top of "Today".
    names.extend(firsts().into_iter().filter(|m| place(m.0) * wide > 52.));
    div()
        .flex_shrink_0()
        .h(px(44.))
        // The same columns as the rows below
        .ml(px(372.))
        .mr(px(194.))
        .relative()
        .children(names.into_iter().map(|(n, name)| {
            note(name, look)
                .absolute()
                .top(px(12.))
                .left(relative(place(n)))
                .font_weight(FontWeight::SEMIBOLD)
                .text_size(px(14.))
        }))
}

fn timeline(days: Option<i64>, look: &Look) -> Canvas<()> {
    let (track, end) = (look.track, look.needle);
    canvas(
        |_, _, _| (),
        move |b, _, window, _| {
            let wide = f32::from(b.size.width);
            let line = |x: f32, from: f32, to: f32, w: f32, colour: Hsla, window: &mut Window| {
                let mut p = art::pen(w);
                p.move_to(b.origin + point(px(x), px(from)));
                p.line_to(b.origin + point(px(x), px(to)));
                art::ink(p, colour, window);
            };
            for n in 0..=DAYS {
                line(place(n) * wide, 83., 90., 1.5, track, window);
            }
            for (n, _) in firsts() {
                line(place(n) * wide, 14., 90., 2., track, window);
            }
            let Some(days) = days else { return };
            // Solid while all is fine, then a stripe for each day to renew in
            let fine = (days - RENEW).clamp(0, DAYS);
            let solid = place(fine) * wide - 4.;
            if solid > 6. {
                // Two stops at a time, so the colours follow the whole width
                let cut = 0.38 * wide;
                let mut from = 0.;
                for to in [solid.min(cut), solid] {
                    if to - from < 1. {
                        continue;
                    }
                    let fill_with = linear_gradient(
                        90.,
                        linear_color_stop(art::iris_at(from / wide), 0.),
                        linear_color_stop(art::iris_at(to / wide), 1.),
                    );
                    let round = |on: bool| px(if on { 10. } else { 0. });
                    let (first, last) = (from == 0., to == solid);
                    let area = Bounds::new(
                        b.origin + point(px(from), px(32.)),
                        size(px(to - from + if last { 0. } else { 0.5 }), px(36.)),
                    );
                    window.paint_quad(fill(area, fill_with).corner_radii(Corners {
                        top_left: round(first),
                        bottom_left: round(first),
                        top_right: round(last),
                        bottom_right: round(last),
                    }));
                    from = to;
                }
            }
            for n in fine..days.min(DAYS) {
                let x = (n as f32 + 0.4) / DAYS as f32 * wide;
                line(x, 36., 64., 3.5, art::iris_at(x / wide), window);
            }
            if days < DAYS {
                line(place(days) * wide + 1., 20., 80., 4., end, window);
            }
        },
    )
    .absolute()
    .inset_0()
    .size_full()
}

/// What is wrong, across the timeline when it has run out, else after its end
fn warning(s: CheckStatus, text: String, ended: bool, days: Option<i64>, look: &Look) -> Div {
    let colour = look.status(s);
    let whole = ended || days.is_none();
    let box_ = div()
        .absolute()
        .top(px(32.))
        .h(px(36.))
        .right_0()
        .px(px(14.))
        .flex()
        .items_center()
        .gap(px(9.))
        .rounded(px(12.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_size(px(14.))
        .text_color(colour)
        .bg(colour.opacity(0.14))
        .child(sign(s, 12., colour))
        .child(div().flex_1().min_w_0().truncate().child(text));
    match days {
        _ if whole => box_.left_0().border_2().border_color(colour),
        // A certificate with a long life leaves no room, so sit on the right.
        Some(d) if d > 55 => box_.w(px(250.)),
        Some(d) => box_.left(relative(place(d) + 0.03)),
        None => box_,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // GPUI has a `test` of its own.
    use ssl_toolkit_core::samples::snapshot;
    use std::prelude::v1::test;

    fn row(days: Option<i64>, grades: &[u32]) -> Row {
        let past = grades.iter().map(|score| {
            let mut s = snapshot("a.example", *score);
            s.expires = days.map(|d| Utc::now() + chrono::Duration::days(d));
            s
        });
        Row {
            target: Target::parse("a.example").unwrap(),
            past: past.collect(),
            busy: false,
        }
    }

    #[test]
    fn trouble_is_what_someone_should_act_on() {
        assert!(trouble(&row(Some(60), &[95])).is_none());
        assert!(trouble(&row(None, &[])).is_none());
        let status = |r: Row| trouble(&r).map(|t| t.0);
        assert_eq!(status(row(Some(-3), &[95])), Some(CheckStatus::Fail));
        assert_eq!(status(row(Some(5), &[95])), Some(CheckStatus::Warning));
        assert_eq!(status(row(Some(60), &[72, 95])), Some(CheckStatus::Warning));
        assert_eq!(status(row(Some(60), &[95, 72])), None);
    }

    #[test]
    fn days_stay_on_the_timeline() {
        assert_eq!((place(-5), place(0), place(400)), (0., 0., 1.));
    }
}
