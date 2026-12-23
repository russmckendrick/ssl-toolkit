//! Where the app opens: type a name, or pick up where you left off

use crate::art::{self, Reading};
use crate::desk::{Desk, Screen, text_box};
use crate::look::*;
use crate::watch::{ago, letter};
use gpui_kit::component::input::Input;
use gpui_kit::prelude::*;
use gpui_kit::*;
use ssl_toolkit_core::runner::Target;
use ssl_toolkit_core::store::Snapshot;

impl Desk {
    pub(crate) fn draw_start(
        &mut self,
        look: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let room = Self::room(window);
        let size = (f32::from(room.height) - 130.)
            .min(f32::from(room.width) * 0.42)
            .min(600.);
        let art = &mut self.art;
        let mark = art.mark(size * 0.23, look.dark, window, cx);
        let dial = art::dial(size, Reading::Idle, look, art, window, cx, mark);
        let recent = self.recent.clone();
        div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .gap(px(56.))
            .px(px(34.))
            .pb(px(40.))
            .child(dial)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .w(px(560.))
                    .flex_shrink_1()
                    .min_w_0()
                    .child(title("Check a server", 46.))
                    .child(
                        note("See its grade, what to fix, and who a fix would lock out.", look)
                            .mt(px(6.))
                            .text_size(px(17.)),
                    )
                    .child(
                        text_box(look)
                            .mt(px(24.))
                            .h(px(60.))
                            .pr(px(9.))
                            .child(
                                Input::new(&self.big)
                                    .appearance(false)
                                    .aria_label("Server to check")
                                    .px(px(4.))
                                    .text_size(px(20.)),
                            )
                            .child(main_button("check", "Check").on_click(cx.listener(
                                |desk, _, window, cx| {
                                    let input = desk.big.clone();
                                    desk.check_typed(&input, window, cx);
                                },
                            ))),
                    )
                    .child(
                        note(
                            "A name, a URL or an address. Add a port for anything else, as in mail.example.com:993. Drop a certificate here to look inside it.",
                            look,
                        )
                        .mt(px(12.))
                        .px(px(6.))
                        .text_size(px(14.)),
                    )
                    .child(
                        div()
                            .mt(px(12.))
                            .flex()
                            .items_center()
                            .gap(px(10.))
                            .child(
                                soft_button("by-ip", "Check one IP address", look)
                                    .aria_selected(self.by_ip)
                                    .on_click(cx.listener(|d, _, w, cx| d.toggle_ip(w, cx))),
                            )
                            .when(self.by_ip, |s| {
                                s.child(self.ip_box(look).flex_1().h(px(42.)))
                            }),
                    )
                    .when(self.by_ip, |s| {
                        s.child(
                            note(
                                "Goes straight to this address, not the ones DNS gives. Use it for one server behind a load balancer, or the server behind Cloudflare.",
                                look,
                            )
                            .mt(px(8.))
                            .px(px(6.))
                            .text_size(px(14.)),
                        )
                    })
                    .when(!recent.is_empty(), |s| {
                        s.child(title("Recent", 18.).mt(px(28.)).mb(px(10.)).px(px(6.))).child(
                            glass(look, 26.).py(px(6.)).children(
                                recent
                                    .iter()
                                    .take(((f32::from(room.height) - if self.by_ip { 520. } else { 464. }) / 60.) as usize)
                                    .enumerate()
                                    .map(|(i, s)| recent_row(i, s, look, cx)),
                            ),
                        )
                    }),
            )
    }
}

fn recent_row(i: usize, s: &Snapshot, look: &Look, cx: &mut Context<Desk>) -> Pressable {
    let target = Target::parse(&s.target).ok();
    let colour = look.status(s.grade.status());
    press(("recent", i), format!("Check {} again", s.target))
        .justify_start()
        .gap(px(14.))
        .h(px(58.))
        .mx(px(6.))
        .px(px(12.))
        .rounded(px(20.))
        .hover(|s| s.bg(look.soft))
        .child(art::gauge(40., s.score as f32, colour, look, {
            title(letter(s), 14.).text_color(colour)
        }))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .font_weight(FontWeight::SEMIBOLD)
                .text_size(px(16.))
                .child(s.target.clone()),
        )
        .child(note(ago(s.at), look).text_size(px(14.)))
        .on_click(cx.listener(move |desk, _, window, cx| {
            if let Some(target) = target.clone() {
                desk.screen = Screen::Start;
                desk.check(target, window, cx);
            }
        }))
}
