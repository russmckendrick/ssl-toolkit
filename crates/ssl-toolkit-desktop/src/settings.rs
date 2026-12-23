//! Settings, updates and what this app is
//!
//! A change is used at once and saved in the file that the command line reads.

use crate::desk::{Chosen, Desk, follow_system, text_box};
use crate::engine;
use crate::look::*;
use crate::update::Phase;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::prelude::*;
use gpui_kit::*;
use ssl_toolkit_core::brand;
use ssl_toolkit_core::config::Settings;
use ssl_toolkit_core::config::settings::{Appearance, DnsProvider};
use ssl_toolkit_core::models::CheckStatus;
use ssl_toolkit_core::update::{Install, UPGRADE};
use std::path::PathBuf;
use std::sync::Arc;

const SOURCE: &str = "https://github.com/russmckendrick/ssl-toolkit";
/// The timeouts on offer, in seconds
const WAITS: [u64; 4] = [5, 10, 20, 30];

pub(crate) struct Page {
    /// Where changes are saved. Only the real app uses the person's own file.
    pub file: Option<PathBuf>,
    pub input: Entity<InputState>,
}

impl Page {
    pub fn new(window: &mut Window, cx: &mut Context<Desk>) -> Self {
        Self {
            file: None,
            input: cx.new(|cx| InputState::new(window, cx).placeholder("Office 10.0.0.53")),
        }
    }
}

/// A panel with a heading
fn panel(name: &'static str, look: &Look) -> Div {
    glass(look, 26.)
        .p(px(22.))
        .flex()
        .flex_col()
        .gap(px(16.))
        .child(title(name, 20.))
}

/// A setting's name and what it does, with its control on the right
fn row(name: &'static str, what: impl Into<SharedString>, look: &Look) -> Div {
    div().flex().items_center().gap(px(18.)).child(
        div()
            .flex_1()
            .min_w_0()
            .child(div().font_weight(FontWeight::BOLD).child(name))
            .child(small(what, look)),
    )
}

fn small(text: impl Into<SharedString>, look: &Look) -> Div {
    note(text, look).text_size(px(14.)).line_height(px(20.))
}

/// The frame around a few choices
fn choices(look: &Look) -> Div {
    div()
        .flex()
        .flex_shrink_0()
        .gap(px(2.))
        .p(px(3.))
        .rounded_full()
        .bg(look.soft)
}

impl Desk {
    /// Change the settings, use them, and save them. The file is read again
    /// first, so that anything else changed in it since is kept.
    pub(crate) fn set(
        &mut self,
        change: impl Fn(&mut Settings),
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut settings = self.options.settings.clone();
        let saved = match &self.settings.file {
            None => Err("There is no folder to keep them in".to_string()),
            Some(file) => {
                let read = if file.exists() {
                    Settings::load(Some(file)).map_err(|e| e.to_string())
                } else {
                    Ok(Settings::default())
                };
                read.and_then(|mut fresh| {
                    change(&mut fresh);
                    fresh.save(file).map(|()| fresh)
                })
            }
        };
        match saved {
            Ok(fresh) => settings = fresh,
            Err(why) => {
                change(&mut settings);
                self.say(
                    CheckStatus::Warning,
                    format!("This will last until you quit, as it could not be saved. {why}"),
                    cx,
                );
            }
        }
        cx.set_global(Chosen(settings.desktop.appearance));
        follow_system(window, cx);
        self.options = Arc::new(engine::with(settings));
        cx.notify();
    }

    pub(crate) fn typed_resolver(
        &mut self,
        _: &Entity<InputState>,
        event: &InputEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if matches!(event, InputEvent::PressEnter { .. }) {
            self.add_resolver(window, cx);
        }
    }

    fn add_resolver(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let input = self.settings.input.clone();
        let text = input.read(cx).value().to_string();
        if text.trim().is_empty() {
            return input.update(cx, |i, cx| i.focus(window, cx));
        }
        let new = match DnsProvider::parse(&text) {
            Ok(new) => new,
            Err(e) => return self.say(CheckStatus::Warning, e, cx),
        };
        let all = &self.options.settings.dns_providers;
        if let Some(p) = all.iter().find(|p| p.servers.contains(&new.servers[0])) {
            let text = format!("{} already asks that address", p.name);
            return self.say(CheckStatus::Warning, text, cx);
        }
        self.set(|s| s.dns_providers.push(new.clone()), window, cx);
        input.update(cx, |i, cx| i.set_value("", window, cx));
    }

    pub(crate) fn draw_settings(
        &mut self,
        look: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let column = || div().flex_1().min_w_0().flex().flex_col().gap(px(18.));
        let left = column()
            .child(self.draw_checking(look, window, cx))
            .child(self.draw_resolvers(look, cx));
        let right = column()
            .child(self.draw_appearance(look, cx))
            .child(self.draw_updates(look, window, cx))
            .child(self.draw_about(look, window, cx));
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(18.))
            .pt(px(12.))
            .child(
                div()
                    .flex_shrink_0()
                    .px(px(34.))
                    .child(title("Settings", 46.))
                    .child(note(
                        "Changes are saved as you make them. The command, ssl-toolkit-cli, uses the ones for checking too.",
                        look,
                    )),
            )
            .child(
                div().flex_1().min_h_0().child(scroller(
                    "settings",
                    &self.pages[0],
                    div()
                        .flex()
                        .items_start()
                        .gap(px(18.))
                        .px(px(28.))
                        .pb(px(28.))
                        .child(left)
                        .child(right),
                )),
            )
    }

    fn draw_checking(&mut self, look: &Look, window: &Window, cx: &mut Context<Self>) -> Div {
        let settings = &self.options.settings;
        let now = settings.ssl.connect_timeout_secs;
        let whois = settings.whois.enabled;
        let mut waits = WAITS.to_vec();
        // The file may have one that is not on offer.
        if !waits.contains(&now) {
            waits.push(now);
            waits.sort_unstable();
        }
        let at = self
            .motion
            .slide("whois", f32::from(u8::from(whois)), window, cx);
        panel("Checking", look)
            .child(
                row(
                    "Wait for a server",
                    "Then say that it did not answer.",
                    look,
                )
                .child(choices(look).children(waits.into_iter().map(|secs| {
                    choice(("wait", secs), &format!("{secs}s"), secs == now, look)
                        .aria_label(format!("Wait {secs} seconds"))
                        .on_click(cx.listener(move |d, _, w, cx| {
                            d.set(|s| s.ssl.connect_timeout_secs = secs, w, cx);
                        }))
                }))),
            )
            .child(
                row(
                    "Look up the domain",
                    "Asks WHOIS who registered it and when that ends.",
                    look,
                )
                .child(
                    switch("whois", "Look up the domain", whois, at, look).on_click(
                        cx.listener(move |d, _, w, cx| d.set(|s| s.whois.enabled = !whois, w, cx)),
                    ),
                ),
            )
    }

    fn draw_resolvers(&self, look: &Look, cx: &mut Context<Self>) -> Div {
        let all = &self.options.settings.dns_providers;
        let usual = *all == Settings::default().dns_providers;
        let only = all.len() == 1;
        panel("DNS servers", look)
            .child(small(
                "Each check asks all of these, and says if their answers differ.",
                look,
            ))
            .child(div().children(all.iter().enumerate().map(|(i, p)| {
                let list: Vec<String> = p.servers.iter().map(ToString::to_string).collect();
                let gone = p.clone();
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .h(px(42.))
                    .border_t_1()
                    .border_color(look.hair)
                    .child(
                        div()
                            .w(px(130.))
                            .flex_shrink_0()
                            .truncate()
                            .font_weight(FontWeight::BOLD)
                            .child(p.name.clone()),
                    )
                    .child(div().flex_1().min_w_0().truncate().map(|s| {
                        match list.is_empty() {
                            true => s.child(small("Whichever this computer uses", look)),
                            false => s
                                .font_family(MONO)
                                .text_size(px(13.))
                                .child(list.join(", ")),
                        }
                    }))
                    // One has to stay, or there is nothing to ask.
                    .when(!only, |s| {
                        s.child(
                            press(("resolver", i), format!("Stop asking {}", p.name))
                                .size(px(30.))
                                .rounded_full()
                                .hover(|s| s.bg(look.soft))
                                .child(stroke_mark("x", 11., look.dim))
                                .on_click(cx.listener(move |d, _, w, cx| {
                                    d.set(|s| s.dns_providers.retain(|p| *p != gone), w, cx);
                                })),
                        )
                    })
            })))
            .child(
                text_box(look)
                    .h(px(42.))
                    .pr(px(5.))
                    .child(
                        Input::new(&self.settings.input)
                            .appearance(false)
                            .aria_label("Name and address of a DNS server")
                            .px(px(0.)),
                    )
                    .child(
                        soft_button("add-resolver", "Add", look)
                            .aria_label("Add this DNS server")
                            .on_click(cx.listener(|d, _, w, cx| d.add_resolver(w, cx))),
                    ),
            )
            .when(!usual, |s| {
                s.child(div().flex().child(
                    soft_button("usual", "Put the usual ones back", look).on_click(cx.listener(
                        |d, _, w, cx| {
                            d.set(
                                |s| s.dns_providers = Settings::default().dns_providers,
                                w,
                                cx,
                            );
                        },
                    )),
                ))
            })
    }

    fn draw_appearance(&self, look: &Look, cx: &mut Context<Self>) -> Div {
        let now = self.options.settings.desktop.appearance;
        glass(look, 26.).p(px(22.)).child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(title("Appearance", 20.))
                .child(choices(look).children(Appearance::ALL.map(|a| {
                    choice(a.label(), a.label(), a == now, look).on_click(
                        cx.listener(move |d, _, w, cx| d.set(|s| s.desktop.appearance = a, w, cx)),
                    )
                }))),
        )
    }

    fn draw_updates(&mut self, look: &Look, window: &Window, cx: &mut Context<Self>) -> Div {
        let can = self.updates.install.can_check();
        let brew = self.updates.install == Install::Homebrew;
        let on = can && self.options.settings.desktop.check_for_updates;
        let at = self
            .motion
            .slide("updates", f32::from(u8::from(on)), window, cx);
        let what = match self.updates.install {
            Install::NotInstalled => "Only an installed copy looks for updates.",
            Install::Translocated => {
                "macOS is running this from a temporary place. Move it to Applications, and open it from there."
            }
            _ => "Asks GitHub when the app opens, and once a day.",
        };
        let phase = &self.updates.phase;
        let failed = matches!(phase, Phase::Failed(..));
        let mut status = phase.words();
        if brew && matches!(phase, Phase::Available(_)) {
            status = format!("{status} Homebrew installed this copy, so update it with: {UPGRADE}");
        }
        // One thing to do next, if there is one
        let next = match (phase, &self.updates.install) {
            (Phase::Available(_), Install::Homebrew) => Some("Copy the command"),
            (Phase::Available(_), Install::Direct(_)) => Some("Install update"),
            (Phase::Available(_), _) => Some("Download"),
            (Phase::Failed(Some(_), _), _) => Some("Try again"),
            (Phase::Ready(_), _) => Some("Restart"),
            _ => None,
        };
        let part = match phase {
            Phase::Downloading(r, got) if r.size > 0 => Some(*got as f32 / r.size as f32),
            _ => None,
        };
        let notes = matches!(phase, Phase::Available(_) | Phase::Failed(Some(_), _));
        panel("Updates", look)
            .child(row("Look for updates", what, look).when(can, |s| {
                s.child(
                    switch("updates", "Look for updates", on, at, look).on_click(cx.listener(
                        move |d, _, w, cx| {
                            d.set(|s| s.desktop.check_for_updates = !on, w, cx);
                        },
                    )),
                )
            }))
            .when(can, |s| {
                s.child(
                    div()
                        .id("update-status")
                        .role(Role::Status)
                        .aria_label(status.clone())
                        .flex()
                        .items_center()
                        .gap(px(10.))
                        .when(failed, |s| s.child(mark(CheckStatus::Warning, 24., look)))
                        .child(div().min_w_0().child(status)),
                )
                .when_some(part, |s, part| {
                    s.child(
                        div().h(px(8.)).rounded_full().bg(look.track).child(
                            div()
                                .h_full()
                                .rounded_full()
                                .bg(iris())
                                .w(relative(part.clamp(0.02, 1.))),
                        ),
                    )
                })
                .when(!phase.busy(), |s| {
                    s.child(
                        div()
                            .flex()
                            .gap(px(8.))
                            .when_some(next, |s, label| {
                                s.child(
                                    main_button("next", label).on_click(
                                        cx.listener(|d, _, _, cx| d.next_update_step(cx)),
                                    ),
                                )
                            })
                            .when(notes, |s| {
                                s.child(
                                    button("notes", "Release notes", look)
                                        .on_click(cx.listener(|d, _, _, cx| d.open_release(cx))),
                                )
                            })
                            .when(next.is_none(), |s| {
                                s.child(button("look", "Check now", look).on_click(
                                    cx.listener(|d, _, _, cx| d.look_for_update(true, cx)),
                                ))
                            }),
                    )
                })
            })
    }

    fn draw_about(&mut self, look: &Look, window: &Window, cx: &mut Context<Self>) -> Div {
        let picture = self.art.mark(58., look.dark, window, cx);
        let links = [
            ("Website", brand::URL.to_string()),
            ("Docs", format!("{}docs/", brand::URL)),
            ("Source code", SOURCE.to_string()),
            ("Report a problem", format!("{SOURCE}/issues")),
        ];
        panel("About", look)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(18.))
                    .child(picture)
                    .child(
                        div()
                            .min_w_0()
                            .child(title(format!("{} {}", brand::NAME, brand::VERSION), 22.))
                            .child(small(format!("{}.", brand::TAGLINE), look))
                            .child(small("© 2025–2026 Russ McKendrick. MIT licence.", look)),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(8.))
                    .children(links.map(|(label, url)| {
                        soft_button(label, label, look)
                            .role(Role::Link)
                            .on_click(move |_, _, cx| cx.open_url(&url))
                    })),
            )
    }
}
