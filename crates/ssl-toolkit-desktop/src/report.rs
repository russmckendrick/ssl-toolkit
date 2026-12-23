//! The result of a check: its grade, and what would improve it

use crate::art::{self, Reading};
use crate::desk::{Desk, Screen};
use crate::look::*;
use gpui_kit::assets::IconName;
use gpui_kit::prelude::*;
use gpui_kit::*;
use ssl_toolkit_core::assess::fixes::{self, Server};
use ssl_toolkit_core::assess::{Assessment, Category, Facts, Issue, Problem, assess, clients};
use ssl_toolkit_core::export::{self, Format};
use ssl_toolkit_core::models::{CheckStatus, Grade};
use ssl_toolkit_core::runner::Scan;
use ssl_toolkit_core::store::Snapshot;
use ssl_toolkit_core::utils::clean;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Grade,
    Certificate,
    Connection,
    Web,
}

impl Tab {
    pub const ALL: [Tab; 4] = [Tab::Grade, Tab::Certificate, Tab::Connection, Tab::Web];

    pub fn label(self) -> &'static str {
        match self {
            Tab::Grade => "Grade",
            Tab::Certificate => "Certificate",
            Tab::Connection => "Connection",
            Tab::Web => "Web and DNS",
        }
    }
}

pub struct Report {
    pub scan: Scan,
    /// Results before this one, newest first
    pub past: Vec<Snapshot>,
    pub tab: Tab,
    /// Fixes being tried out
    pub picked: Vec<Issue>,
    /// Trying out TLS 1.2, when only TLS 1.3 is on
    pub open: bool,
    pub server: Server,
}

/// What is left to do, in a few words
pub(crate) fn verdict(a: &Assessment) -> String {
    let count = |s| a.problems.iter().filter(|p| p.status == s).count();
    match (count(CheckStatus::Fail), count(CheckStatus::Warning)) {
        (1, _) => "One thing needs fixing now".into(),
        (n @ 2.., _) => format!("{n} things need fixing now"),
        (0, 0) => "Set up well".into(),
        (0, _) if a.grade <= Grade::AMinus => "Safe, with more to improve".into(),
        (0, 1) => "Safe to use, but one thing is out of date".into(),
        (0, n) => format!("Safe to use, but {n} things are out of date"),
    }
}

impl Report {
    pub fn new(scan: Scan, past: Vec<Snapshot>) -> Self {
        let server = scan
            .facts
            .as_ref()
            .map_or(Server::Nginx, |f| Server::order(f)[0]);
        Self {
            scan,
            past,
            tab: Tab::Grade,
            picked: Vec::new(),
            open: false,
            server,
        }
    }

    pub fn problems(&self) -> &[Problem] {
        self.scan.assessment.as_ref().map_or(&[], |a| &a.problems)
    }

    /// The assessment with the chosen fixes made
    pub fn after(&self) -> Option<Assessment> {
        self.trial().map(|f| assess(&f))
    }

    /// What would be found with the chosen changes made
    fn trial(&self) -> Option<Facts> {
        let facts = self.scan.facts.as_ref()?;
        let fixed = self
            .picked
            .iter()
            .fold(facts.clone(), |f, issue| f.with_fix(*issue));
        Some(match self.open {
            true => fixed.with_tls12().unwrap_or(fixed),
            false => fixed,
        })
    }

    /// Whether nothing is wrong, so all there is to say is how to keep it so
    pub fn settled(&self) -> bool {
        let fine = |p: &Problem| p.status == CheckStatus::Pass;
        self.scan.assessment.is_some() && self.problems().iter().all(fine)
    }

    /// How many more clients TLS 1.2 would let in, and the grade it would give
    pub fn wider(&self) -> Option<(usize, Assessment)> {
        let wide = self.scan.facts.as_ref()?.with_tls12()?;
        let able = |f: &Facts| clients_of(f).iter().filter(|c| c.agreed.is_some()).count();
        let now = able(self.scan.facts.as_ref()?);
        Some((able(&wide) - now, assess(&wide)))
    }

    /// Settings for the chosen fixes
    pub fn config(&self) -> Vec<String> {
        let facts = self.scan.facts.as_ref();
        facts.map_or(vec![], |f| {
            let mut lines = Vec::new();
            if self.open {
                lines = fixes::allow_tls12(self.server, f);
            }
            for line in fixes::config(self.server, f, &self.picked) {
                if !lines.contains(&line) {
                    lines.push(line);
                }
            }
            lines
        })
    }

    /// Whether each client could connect with the chosen fixes made
    pub fn clients(&self) -> Vec<clients::Outcome> {
        self.trial().map(|f| clients_of(&f)).unwrap_or_default()
    }

    /// "Up from C since 3 March", when the grade has changed
    fn change(&self) -> Option<(CheckStatus, String)> {
        let old = self.past.first().filter(|b| b.error.is_none())?;
        let day = old.at.with_timezone(&chrono::Local).format("%-d %B");
        // Grades are ordered best first.
        match self.scan.grade().cmp(&old.grade) {
            std::cmp::Ordering::Less => {
                Some((CheckStatus::Pass, format!("Up from {} on {day}", old.grade)))
            }
            std::cmp::Ordering::Greater => Some((
                CheckStatus::Warning,
                format!("Down from {} on {day}", old.grade),
            )),
            std::cmp::Ordering::Equal => None,
        }
    }
}

/// Whether each client could connect to a server like this
fn clients_of(f: &Facts) -> Vec<clients::Outcome> {
    // A suite is only of use in a version that is on.
    let offered: Vec<_> = f
        .suites
        .iter()
        .map(|(id, versions)| {
            let mut on = versions.clone();
            on.retain(|v| f.versions.contains(v));
            (*id, on)
        })
        .collect();
    clients::simulate(&offered)
}

impl Desk {
    pub(crate) fn pick(&mut self, issue: Issue, cx: &mut Context<Self>) {
        if let Some(r) = &mut self.report {
            match r.picked.iter().position(|p| *p == issue) {
                Some(i) => drop(r.picked.remove(i)),
                None => r.picked.push(issue),
            }
            cx.notify();
        }
    }

    pub(crate) fn pick_all(&mut self, cx: &mut Context<Self>) {
        if let Some(r) = &mut self.report {
            let all: Vec<Issue> = r.problems().iter().map(|p| p.issue).collect();
            r.picked = if r.picked.len() == all.len() {
                Vec::new()
            } else {
                all
            };
            cx.notify();
        }
    }

    pub(crate) fn tab(&mut self, tab: Tab, cx: &mut Context<Self>) {
        if let Some(r) = &mut self.report {
            r.tab = tab;
            self.to_top();
            cx.notify();
        }
    }

    /// Ask where to save. The name's ending picks the kind of file.
    /// Show the list of formats
    pub(crate) fn open_exports(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.screen != Screen::Report || self.report.is_none() {
            return self.say(CheckStatus::Warning, "Check a server first", cx);
        }
        self.exporting = !self.exporting;
        if self.exporting {
            window.focus(&self.formats, cx);
        }
        cx.notify();
    }

    pub(crate) fn export(&mut self, format: Format, window: &mut Window, cx: &mut Context<Self>) {
        self.exporting = false;
        cx.notify();
        let Some(report) = &self.report else {
            return;
        };
        let scan = report.scan.clone();
        let folder = dirs::document_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_default();
        let name = export::file_name(&scan.target.label(), format);
        let asked = cx.prompt_for_new_path(&folder, Some(&name));
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(path))) = asked.await else {
                return;
            };
            // The system's own window has already asked about replacing a file.
            let result = export::save(&scan, &path, true);
            this.update(cx, |desk, cx| match result {
                Ok(()) => {
                    desk.say(CheckStatus::Pass, format!("Saved {}", path.display()), cx);
                }
                Err(e) => desk.say(CheckStatus::Fail, format!("Not saved: {e:#}"), cx),
            })
            .ok();
        })
        .detach();
    }

    /// The list of formats, under the button that opens it
    pub(crate) fn draw_exports(
        &self,
        look: &Look,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement> {
        let report = self.report.as_ref().filter(|_| self.exporting)?;
        let certificate = report.scan.certificate().is_some();
        let rows = Format::ALL
            .into_iter()
            .filter(|f| certificate || !matches!(f, Format::Calendar | Format::Pem))
            .enumerate()
            .map(|(i, format)| {
                let (picture, name, why) = match format {
                    Format::Html => (IconName::FileText, "HTML report", "To read, print or send"),
                    Format::Markdown => (IconName::Hash, "Markdown", "For an issue or a wiki"),
                    Format::Json => (IconName::Braces, "JSON", "For scripts"),
                    Format::Calendar => (
                        IconName::CalendarClock,
                        "Renewal reminders",
                        "For your calendar, as iCal",
                    ),
                    Format::Pem => (
                        IconName::Link,
                        "Certificate chain",
                        "Every certificate, as PEM",
                    ),
                };
                press(name, name)
                    .role(Role::MenuItem)
                    .when(i == 0, |s| s.track_focus(&self.formats))
                    .w_full()
                    .justify_start()
                    .gap(px(13.))
                    .px(px(12.))
                    .py(px(9.))
                    .rounded(px(16.))
                    .hover(|s| s.bg(look.soft))
                    .on_click(cx.listener(move |desk, _, window, cx| {
                        desk.export(format, window, cx);
                    }))
                    .child(icon(picture, 19., look.link))
                    .child(
                        div()
                            .flex_1()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .line_height(px(20.))
                                    .child(name),
                            )
                            .child(note(why, look).text_size(px(13.5)).line_height(px(18.))),
                    )
            });
        let left = Self::left(window);
        Some(
            div()
                .id("exports")
                .absolute()
                .inset_0()
                .occlude()
                .on_click(cx.listener(|desk, _, _, cx| {
                    desk.exporting = false;
                    cx.notify();
                }))
                .child(
                    div()
                        .id("formats")
                        .role(Role::Menu)
                        .aria_label("Export")
                        .absolute()
                        .top(px(132.))
                        .left(px(34. + left - 290.))
                        .w(px(290.))
                        .p(px(8.))
                        .rounded(px(24.))
                        .bg(look.solid)
                        .border_1()
                        .border_color(look.edge)
                        .shadow(vec![
                            BoxShadow::new(px(0.), px(18.), look.drop)
                                .blur_radius(px(40.))
                                .spread_radius(px(-8.)),
                        ])
                        .children(rows),
                ),
        )
    }

    /// How wide the first column of a result is
    fn left(window: &Window) -> f32 {
        (f32::from(Self::room(window).width) * 0.4353).clamp(470., 760.)
    }

    pub(crate) fn toggle_watch(&mut self, cx: &mut Context<Self>) {
        let Some(report) = &self.report else { return };
        let target = report.scan.target.clone();
        let watched = self.watch.has(&target);
        let (result, word) = if watched {
            (self.store.unwatch(&target), "No longer watching")
        } else {
            (self.store.watch(&target), "Now watching")
        };
        match result {
            Ok(_) => self.say(CheckStatus::Pass, format!("{word} {}", target.label()), cx),
            Err(e) => self.say(CheckStatus::Fail, format!("Not saved: {e}"), cx),
        }
        self.reload();
    }

    pub(crate) fn draw_report(
        &mut self,
        look: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let Some(report) = &self.report else {
            return div();
        };
        let tab = report.tab;
        let left = Self::left(window);
        let stopped = report.scan.assessment.is_none();
        let (first, second) = if stopped {
            self.draw_stopped(look, cx)
        } else {
            match tab {
                Tab::Grade => self.draw_grade(left, look, window, cx),
                Tab::Certificate => self.draw_certificate(left, look, window, cx),
                Tab::Connection => self.draw_connection(Self::narrow(window), look, cx),
                Tab::Web => self.draw_web(look, cx),
            }
        };
        div()
            .size_full()
            .flex()
            .gap(px(26.))
            .pl(px(34.))
            .pr(px(28.))
            .pt(px(12.))
            // These scroll to the edge of the window.
            .pb(px(if tab == Tab::Web || stopped { 0. } else { 28. }))
            .child(
                div()
                    .w(px(left))
                    .h_full()
                    .flex_shrink_0()
                    .flex()
                    .flex_col()
                    .child(self.draw_heading(left, look, cx))
                    .child(first),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .pt(px(4.))
                    .flex()
                    .flex_col()
                    .gap(px(16.))
                    .child(second),
            )
    }

    fn draw_heading(&self, left: f32, look: &Look, cx: &mut Context<Self>) -> impl IntoElement {
        let report = self.report.as_ref();
        let label = report
            .map(|r| clean(&r.scan.target.label()))
            .unwrap_or_default();
        let tab = report.map_or(Tab::Grade, |r| r.tab);
        let whole = report.is_some_and(|r| r.scan.assessment.is_some());
        let watched = report.is_some_and(|r| self.watch.has(&r.scan.target));
        // The time is the first thing to go when there is little room.
        let when = report.filter(|_| left > 570. || !whole).map(|r| {
            let at = r.scan.started.with_timezone(&chrono::Local).format("%H:%M");
            match r.scan.target.ip {
                Some(ip) => format!("{ip} at {at}"),
                None => format!("Checked at {at}"),
            }
        });
        // Long names get smaller before they get cut. A letter is about half as
        // wide as it is high.
        let room = left - 140.;
        let size = (room / label.chars().count().max(1) as f32 / 0.52).clamp(20., 46.);
        let (eye, what) = if watched {
            (IconName::EyeOff, "Stop watching")
        } else {
            (IconName::Eye, "Watch this server")
        };
        div()
            .flex_shrink_0()
            .child(
                div()
                    .h(px(52.))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(16.))
                    .child(title(label, size).flex_1().min_w_0().truncate())
                    .child(
                        div()
                            .flex()
                            .gap(px(8.))
                            .child(
                                icon_button("again", IconName::RefreshCw, "Check again", look)
                                    .on_click(cx.listener(|desk, _, window, cx| {
                                        desk.check_again(window, cx);
                                    })),
                            )
                            .child(
                                icon_button("watch", eye, what, look)
                                    .on_click(cx.listener(|desk, _, _, cx| desk.toggle_watch(cx))),
                            )
                            .child(
                                icon_button("export", IconName::Download, "Export", look).on_click(
                                    cx.listener(|desk, _, window, cx| {
                                        desk.open_exports(window, cx);
                                    }),
                                ),
                            ),
                    ),
            )
            .child(
                div()
                    .h(px(36.))
                    .flex()
                    .items_center()
                    .gap(px(4.))
                    .when(whole, |s| {
                        s.children(Tab::ALL.map(|t| {
                            choice(t.label(), t.label(), t == tab, look)
                                .role(Role::Tab)
                                .on_click(cx.listener(move |desk, _, _, cx| desk.tab(t, cx)))
                        }))
                    })
                    .children(when.map(|t| {
                        note(t, look)
                            .ml_auto()
                            .text_size(px(14.))
                            .whitespace_nowrap()
                    })),
            )
    }

    /// When there is no grade, because the check could not finish
    fn draw_stopped(&mut self, look: &Look, cx: &mut Context<Self>) -> (AnyElement, AnyElement) {
        let report = self.report.as_ref();
        let (stage, why) = report
            .and_then(|r| r.scan.stopped.clone())
            .map_or(("Check", "unknown".into()), |(s, w)| {
                (s.label(), sentence(&clean(&w)))
            });
        let host = report
            .map(|r| r.scan.target.host.clone())
            .unwrap_or_default();
        let card =
            glass(look, 28.)
                .mt(px(24.))
                .p(px(26.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(14.))
                        .child(mark(CheckStatus::Fail, 40., look))
                        .child(title("The check could not finish", 24.).flex_1()),
                )
                .child(
                    div()
                        .mt(px(16.))
                        .text_size(px(17.))
                        .line_height(px(25.))
                        .child(why),
                )
                .child(note(format!("It stopped at \"{stage}\"."), look).mt(px(6.)))
                .child(
                    div()
                        .mt(px(22.))
                        .flex()
                        .gap(px(10.))
                        .child(main_button("retry", "Check again").on_click(
                            cx.listener(|desk, _, window, cx| desk.check_again(window, cx)),
                        ))
                        .child(
                            button("dig", "Look into its DNS", look).on_click(cx.listener(
                                move |desk, _, window, cx| {
                                    desk.show(Screen::Dns, cx);
                                    desk.look_up(&host, window, cx);
                                },
                            )),
                        ),
                );
        let found = report
            .map(|r| ssl_toolkit_core::sections::all(&r.scan))
            .unwrap_or_default();
        let right =
            crate::sections::stack("found", &self.pages[0], &found, look).into_any_element();
        (card.into_any_element(), right)
    }

    fn draw_grade(
        &mut self,
        left: f32,
        look: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> (AnyElement, AnyElement) {
        let empty = || div().into_any_element();
        let Some(report) = &self.report else {
            return (empty(), empty());
        };
        let Some(now) = report.after() else {
            return (empty(), empty());
        };
        let settled = report.settled();
        let trying = report.open || !report.picked.is_empty();
        let tall = f32::from(Self::room(window).height) - 40. - 88. - 118.;
        let size = (tall + 16.).min(left - 30.).clamp(320., 680.);
        let score = now.score as f32;
        let at = self.motion.swing("needle", 0., score, window, cx);
        let k = size / 600.;
        let middle = div()
            .flex()
            .flex_col()
            .items_center()
            .role_status(&format!("Grade {}, {} out of 100", now.grade, now.score))
            .child(
                title(now.grade.as_str(), 141. * k)
                    .line_height(px(120. * k))
                    .text_color(look.status(now.grade.status())),
            )
            .child(
                div()
                    .mt(px(10. * k))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px((19. * k).max(14.)))
                    .child(format!("{} of 100", now.score)),
            );
        let reading = Reading::Score {
            at,
            grade: now.grade.as_str(),
        };
        let dial = art::dial(size, reading, look, &mut self.art, window, cx, middle);
        // A settled result shows the whole story, so this would say it twice.
        let change = self.report.as_ref().filter(|_| !settled);
        let change = change.and_then(Report::change);
        let parts = Category::ALL.map(|c| {
            let score = now.category(c);
            let at = self
                .motion
                .slide(c.label(), score as f32, window, cx)
                .clamp(0., 100.);
            part(c.label(), score, at, look)
        });
        let first = div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .items_center()
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(dial)
                    .children(change.map(|(s, text)| {
                        div()
                            .absolute()
                            .bottom(px(10.))
                            .left_0()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .text_size(px(14.))
                            .child(mark(s, 22., look))
                            .child(text)
                    })),
            )
            .child(
                glass(look, 24.)
                    .w_full()
                    .h(px(118.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_around()
                    .children(parts),
            );
        let second = div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(16.))
            .child(if settled {
                self.draw_settled(look, window, cx).into_any_element()
            } else {
                self.draw_fixes(&now, look, window, cx).into_any_element()
            })
            .child(
                div()
                    .flex()
                    .gap(px(16.))
                    .flex_1()
                    .min_h_0()
                    .child(if settled && !trying {
                        self.draw_keep(Self::narrow(window), look, cx)
                            .into_any_element()
                    } else {
                        self.draw_config(Self::narrow(window), look, cx)
                            .into_any_element()
                    })
                    .child(self.draw_clients(look, window, cx)),
            );
        (first.into_any_element(), second.into_any_element())
    }

    /// What could be changed, each with a switch to try it
    pub(crate) fn fix_rows(
        &mut self,
        tall: f32,
        look: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<Div> {
        let (problems, picked) = match &self.report {
            Some(r) => (r.problems().to_vec(), r.picked.clone()),
            None => Default::default(),
        };
        let mut rows = Vec::new();
        for (i, p) in problems.iter().enumerate() {
            let on = picked.contains(&p.issue);
            let at = if on { 1. } else { 0. };
            let at = self.motion.slide(&p.title, at, window, cx);
            let issue = p.issue;
            // Advice with nothing wrong gets a plus, as a tick would say "done".
            let sign = match (on, p.status) {
                (true, _) => div()
                    .size(px(30.))
                    .flex_shrink_0()
                    .rounded_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .bg(accent())
                    .child(stroke_mark("check", 14., white())),
                (false, CheckStatus::Pass) => div()
                    .size(px(30.))
                    .flex_shrink_0()
                    .rounded_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .bg(look.track)
                    .child(stroke_mark("plus", 14., look.dim)),
                (false, s) => mark(s, 30., look),
            };
            rows.push(
                div()
                    .flex()
                    .h(px(tall))
                    .items_center()
                    .gap(px(11.))
                    .border_t_1()
                    .border_color(look.hair)
                    .child(sign)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_size(px(15.5))
                                    .line_height(px(20.))
                                    .truncate()
                                    .child(clean(&p.title)),
                            )
                            .child(
                                note(clean(&p.why), look)
                                    .text_size(px(13.))
                                    .line_height(px(17.))
                                    .line_clamp(2),
                            ),
                    )
                    .child(title(
                        if p.gain > 0 {
                            format!("+{}", p.gain)
                        } else {
                            "tip".into()
                        },
                        17.,
                    ))
                    .child(
                        switch(("fix", i), &p.title, on, at, look)
                            .on_click(cx.listener(move |desk, _, _, cx| desk.pick(issue, cx))),
                    ),
            );
        }
        rows
    }

    fn draw_fixes(
        &mut self,
        now: &Assessment,
        look: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let report = self.report.as_ref();
        let n = report.map_or(0, |r| r.problems().len());
        let all = report.is_some_and(|r| r.picked.len() == n);
        // Rows share the space, and what they leave goes to the settings.
        let most = f32::from(Self::room(window).height) - 44. - 238. - 16.;
        let tall = ((most - HEADER) / n.max(1) as f32).clamp(58., 76.);
        let whole = (HEADER + tall * n as f32).min(most);
        let rows = self.fix_rows(tall, look, window, cx);
        glass(look, 28.)
            .h(px(whole))
            .flex_shrink_0()
            .flex()
            .flex_col()
            .px(px(22.))
            .pt(px(13.))
            .pb(px(6.))
            .child(
                div()
                    .h(px(34.))
                    .mb(px(11.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(title(verdict(now), 20.).flex_1().min_w_0().truncate())
                    .child(
                        soft_button("all", if all { "Undo all" } else { "Try them all" }, look)
                            .on_click(cx.listener(|desk, _, _, cx| desk.pick_all(cx))),
                    ),
            )
            .child(div().flex_1().min_h_0().child(scroller(
                "fixes",
                &self.pages[0],
                div().children(rows),
            )))
    }

    fn draw_config(
        &self,
        narrow: bool,
        look: &Look,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let report = self.report.as_ref();
        let server = report.map_or(Server::Nginx, |r| r.server);
        let facts = report.and_then(|r| r.scan.facts.as_ref());
        let servers = facts.map_or(Server::ALL, Server::order);
        let lines = report.map(Report::config).unwrap_or_default();
        let ready = !lines.is_empty();
        let picked = report.is_some_and(|r| !r.picked.is_empty());
        let quiet = Hsla::from(rgb(0xD5D3FF));
        let hint = if picked {
            format!("{} needs no settings for this.", server.label())
        } else {
            "Switch on a fix, and what to paste appears here.".into()
        };
        let copy = ready.then(|| {
            press("copy", "Copy the settings")
                .h(px(34.))
                .px(px(18.))
                .rounded_full()
                .bg(white())
                .text_color(rgb(0x1A2170))
                .font_weight(FontWeight::BOLD)
                .hover(|s| s.opacity(0.88))
                .child("Copy")
                .on_click(cx.listener(|desk, _, _, cx| {
                    let text = desk.report.as_ref().map(|r| r.config().join("\n"));
                    desk.copy(text.unwrap_or_default() + "\n", "the settings", cx);
                }))
        });
        div()
            .relative()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .p(px(10.))
            .rounded(px(28.))
            .bg(linear_gradient(
                120.,
                linear_color_stop(rgb(0x1A2170), 0.),
                linear_color_stop(rgb(0x4A1F7C), 1.),
            ))
            .shadow(vec![
                BoxShadow::new(px(0.), px(26.), look.drop)
                    .blur_radius(px(22.))
                    .spread_radius(px(-34.)),
            ])
            .text_color(white())
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(2.))
                    .children(servers.map(|s| {
                        let on = s == server;
                        press(s.label(), s.label())
                            .aria_selected(on)
                            .h(px(if narrow { 27. } else { 34. }))
                            .px(px(if narrow { 10. } else { 12. }))
                            .rounded_full()
                            .text_size(px(if narrow { 13. } else { 14. }))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(if on { white() } else { quiet })
                            .when(on, |x| x.bg(white().opacity(0.2)))
                            .child(s.label())
                            .on_click(cx.listener(move |desk, _, _, cx| {
                                if let Some(r) = &mut desk.report {
                                    r.server = s;
                                    cx.notify();
                                }
                            }))
                    })),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .mt(px(10.))
                    .ml(px(12.))
                    .mr(px(8.))
                    .mb(px(4.))
                    .font_family(MONO)
                    .text_size(px(12.))
                    .line_height(px(17.5))
                    .text_color(quiet)
                    .when(ready, |s| {
                        s.child(scroller(
                            "config",
                            &self.pages[1],
                            // The last lines can be scrolled clear of the button.
                            div()
                                .pb(px(36.))
                                .children(lines.iter().map(|l| config_line(l))),
                        ))
                    })
                    .when(!ready, |s| {
                        s.pb(px(26.))
                            .flex()
                            .flex_col()
                            .items_center()
                            .justify_center()
                            .gap(px(14.))
                            .font_family(SANS)
                            .text_size(px(15.))
                            .line_height(px(21.))
                            .text_center()
                            .child(icon(IconName::Copy, 28., quiet))
                            .child(div().max_w(px(250.)).child(hint))
                    }),
            )
            .children(copy.map(|c| c.absolute().bottom(px(10.)).right(px(10.))))
    }
}

/// With a capital at the start
fn sentence(text: &str) -> String {
    let mut letters = text.chars();
    match letters.next() {
        Some(first) => first.to_uppercase().chain(letters).collect(),
        None => String::new(),
    }
}

/// Everything in the panel of fixes but its rows
const HEADER: f32 = 66.;

/// One part of the grade, as a half circle that fills
fn part(name: &str, score: u32, at: f32, look: &Look) -> impl IntoElement {
    let (track, colour) = (look.track, look.score(score));
    div()
        .flex()
        .flex_col()
        .items_center()
        .child(
            div()
                .relative()
                .w(px(96.))
                .h(px(58.))
                .child(
                    canvas(
                        |_, _, _| (),
                        move |b, _, window, _| {
                            let c = b.origin + point(b.size.width / 2., b.size.height - px(4.));
                            art::arc(c, 40., (-90., 90.), 7., track, window);
                            art::arc(c, 40., (-90., -90. + at * 1.8), 7., colour, window);
                        },
                    )
                    .absolute()
                    .inset_0()
                    .size_full(),
                )
                .child(
                    div()
                        .absolute()
                        .left_0()
                        .right_0()
                        .bottom(px(-3.))
                        .flex()
                        .justify_center()
                        .child(title(score.to_string(), 24.)),
                ),
        )
        .child(
            div()
                .mt(px(7.))
                .text_size(px(14.))
                .line_height(px(17.))
                .child(format!(
                    "{name}: {}",
                    status_word(Grade::from_score(score).status()).to_lowercase()
                )),
        )
}

/// The first word of a setting is what it is, so it stands out
fn config_line(line: &str) -> Div {
    let row = div().mb(px(4.));
    let start = line.len() - line.trim_start().len();
    match fixes::halves(line) {
        (name, rest) if !rest.is_empty() && !line.starts_with('#') => {
            let end = name.len();
            let bold = HighlightStyle {
                color: Some(white()),
                font_weight: Some(FontWeight::BOLD),
                ..Default::default()
            };
            row.child(StyledText::new(line.to_string()).with_highlights([(start..end, bold)]))
        }
        _ => row.child(line.to_string()),
    }
}

/// Reads its label out when it changes
trait Announce: Sized {
    fn role_status(self, label: &str) -> Stateful<Div>;
}

impl Announce for Div {
    fn role_status(self, label: &str) -> Stateful<Div> {
        self.id("grade")
            .role(Role::Status)
            .aria_label(label.to_string())
    }
}
