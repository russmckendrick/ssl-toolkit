//! DNS: what a name points at, and who disagrees

use crate::desk::{Desk, Screen, text_box};
use crate::look::*;
use crate::sections::detail;
use gpui_kit::assets::IconName;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::prelude::*;
use gpui_kit::*;
use ssl_toolkit_core::dns::{self, DnsReport, question};
use ssl_toolkit_core::models::{CheckStatus, DetailSection};
use ssl_toolkit_core::runner::Target;
use ssl_toolkit_core::sections;
use ssl_toolkit_core::utils::clean;
use std::time::Duration;

pub(crate) struct Dns {
    pub input: Entity<InputState>,
    /// Goes up with every question, so late answers can be ignored
    asked: u64,
    pub busy: bool,
    pub report: Option<DnsReport>,
}

impl Dns {
    pub fn new(window: &mut Window, cx: &mut Context<Desk>) -> Self {
        Self {
            input: cx.new(|cx| {
                InputState::new(window, cx).placeholder("example.com, or example.com MX @9.9.9.9")
            }),
            asked: 0,
            busy: false,
            report: None,
        }
    }
}

impl Desk {
    pub(crate) fn typed_name(
        &mut self,
        input: &Entity<InputState>,
        event: &InputEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if matches!(event, InputEvent::PressEnter { .. }) {
            let text = input.read(cx).value().to_string();
            self.look_up(&text, window, cx);
        }
    }

    pub(crate) fn look_up(&mut self, text: &str, window: &mut Window, cx: &mut Context<Self>) {
        let q = match question::read(text) {
            Ok(q) => q,
            Err(e) => return self.say(CheckStatus::Warning, e, cx),
        };
        let text = text.to_string();
        self.dns
            .input
            .update(cx, |i, cx| i.set_value(text, window, cx));
        self.dns.asked += 1;
        self.dns.busy = true;
        self.to_top();
        let (asked, options) = (self.dns.asked, self.options.clone());
        let work = self.engine.start(async move {
            let timeout = options.timeout.min(Duration::from_secs(5));
            let providers = &options.settings.dns_providers;
            dns::troubleshoot(&q.name, &q.kinds, q.server, providers, timeout).await
        });
        cx.spawn(async move |this, cx| {
            let answer = work.await;
            this.update(cx, |desk, cx| {
                if desk.dns.asked == asked {
                    desk.dns.busy = false;
                    match answer {
                        Ok(report) => desk.dns.report = Some(report),
                        Err(_) => {
                            desk.say(CheckStatus::Fail, "The lookup stopped by mistake", cx);
                        }
                    }
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn draw_dns(
        &mut self,
        look: &Look,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let busy = self.dns.busy;
        let search = text_box(look)
            .h(px(56.))
            .pr(px(8.))
            .child(icon(IconName::Search, 19., look.dim))
            .child(
                Input::new(&self.dns.input)
                    .appearance(false)
                    .aria_label("Name to look up")
                    .px(px(2.))
                    .text_size(px(18.)),
            )
            .child(
                main_button("look", if busy { "Asking" } else { "Look up" }).on_click(cx.listener(
                    |desk, _, window, cx| {
                        let text = desk.dns.input.read(cx).value().to_string();
                        desk.look_up(&text, window, cx);
                    },
                )),
            );
        let heading = match &self.dns.report {
            Some(r) => clean(&r.name),
            None => "Look into a name".into(),
        };
        let problems = self.dns.report.as_ref().map(|r| {
            let bad = |f: &&dns::report::Finding| f.status != CheckStatus::Pass;
            r.findings.iter().filter(bad).count()
        });
        let under = match problems {
            _ if busy => "Asking every resolver and name server".to_string(),
            None => "See its records, and find out where the answers differ.".into(),
            Some(0) => "Nothing is wrong".into(),
            Some(1) => "There is one problem".into(),
            Some(n) => format!("There are {n} problems"),
        };
        let body = match &self.dns.report {
            None => help(look).into_any_element(),
            Some(r) => answers(r, &self.pages, look, cx).into_any_element(),
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(20.))
            .px(px(28.))
            .pt(px(12.))
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_end()
                    .gap(px(30.))
                    .pl(px(6.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(title(heading, 42.).truncate())
                            .child(note(under, look)),
                    )
                    .child(div().w(px(560.)).flex_shrink_0().child(search)),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .when(busy, |s| s.opacity(0.45))
                    .child(body),
            )
    }
}

fn help(look: &Look) -> impl IntoElement {
    let four = [
        (
            IconName::List,
            "Records",
            "Every common type at once, with how long each is kept in caches.",
        ),
        (
            IconName::Globe,
            "Resolvers",
            "Whether yours and the public ones agree, to spot old answers.",
        ),
        (
            IconName::Server,
            "Name servers",
            "Whether each of the domain's own servers works and is up to date.",
        ),
        (
            IconName::Undo2,
            "Reverse",
            "Whether the addresses lead back to the name.",
        ),
    ];
    div()
        .flex()
        .gap(px(16.))
        .children(four.map(|(name, what, why)| {
            glass(look, 28.)
                .flex_1()
                .min_w_0()
                .p(px(24.))
                .child(
                    div()
                        .size(px(48.))
                        .rounded_full()
                        .bg(accent())
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(name, 22., white())),
                )
                .child(title(what, 20.).mt(px(18.)))
                .child(note(why, look).mt(px(6.)))
        }))
}

fn answers(
    r: &DnsReport,
    pages: &[ScrollHandle; 2],
    look: &Look,
    cx: &mut Context<Desk>,
) -> impl IntoElement {
    let whole = sections::dns_report(r);
    let is_records = |d: &&DetailSection| matches!(d, DetailSection::Table { title: Some(t), .. } if t == "Records");
    let (records, others): (Vec<_>, Vec<_>) = whole.details.iter().partition(|d| is_records(d));
    let findings = r.findings.iter().map(|f| {
        div()
            .flex()
            .gap(px(13.))
            .py(px(9.))
            .border_t_1()
            .border_color(look.hair)
            .child(mark(f.status, 28., look))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(clean(&f.title)),
                    )
                    .child(note(clean(&f.detail), look).text_size(px(14.))),
            )
    });
    let target = Target::parse(&r.name).ok();
    let found = glass(look, 28.)
        .flex_shrink_0()
        .px(px(24.))
        .py(px(18.))
        .child(
            div()
                .mb(px(8.))
                .flex()
                .items_center()
                .justify_between()
                .child(title("What was found", 18.))
                .children(target.map(|t| {
                    soft_button("tls", "Check its TLS", look).on_click(cx.listener(
                        move |desk, _, window, cx| {
                            desk.screen = Screen::Start;
                            desk.check(t.clone(), window, cx);
                        },
                    ))
                })),
        )
        .children(findings);
    let column = |i: usize, first: Option<Div>, list: Vec<&DetailSection>| {
        div().flex_1().min_w_0().h_full().child(scroller(
            ["records", "who"][i],
            &pages[i],
            div()
                .flex()
                .flex_col()
                .gap(px(16.))
                .pb(px(28.))
                .children(first)
                .children(list.into_iter().map(|d| {
                    glass(look, 28.)
                        .flex_shrink_0()
                        .px(px(24.))
                        .pb(px(18.))
                        .child(detail(d, look))
                })),
        ))
    };
    div()
        .size_full()
        .flex()
        .gap(px(16.))
        .child(column(0, Some(found), records))
        .when(!others.is_empty(), |s| s.child(column(1, None, others)))
}
