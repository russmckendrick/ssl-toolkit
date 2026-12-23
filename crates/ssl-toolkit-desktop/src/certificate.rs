//! The certificate: how long it lasts, who vouches for it, and its own pattern

use crate::art;
use crate::desk::Desk;
use crate::look::*;
use chrono::{Duration, Utc};
use gpui_kit::prelude::*;
use gpui_kit::*;
use ssl_toolkit_core::models::*;
use ssl_toolkit_core::sections;
use ssl_toolkit_core::utils::clean;

/// How far through its life a certificate is. Each is a share from 0 to 1.
struct Life {
    /// Used up
    gone: f32,
    /// When renewal should start
    renew: f32,
}

impl Life {
    fn of(c: &CertificateInfo) -> Self {
        let whole = (c.not_after - c.not_before).num_seconds().max(1) as f32;
        let gone = (Utc::now() - c.not_before).num_seconds() as f32 / whole;
        let window = Duration::days(c.renewal_window_days()).num_seconds() as f32 / whole;
        Self {
            gone: gone.clamp(0., 1.),
            renew: (1. - window).clamp(0., 1.),
        }
    }
}

/// How a certificate is doing, for its colour
fn health(c: &CertificateInfo) -> CheckStatus {
    if !c.is_time_valid() {
        CheckStatus::Fail
    } else if c.renewal_due() {
        CheckStatus::Warning
    } else {
        CheckStatus::Pass
    }
}

impl Desk {
    pub(crate) fn draw_certificate(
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
        let Some(cert) = report.scan.certificate().cloned() else {
            return (empty(), empty());
        };
        let chain = report.scan.chain.clone();
        let trust = report.scan.tls.as_ref().map(|t| t.trust.clone());
        let room = f32::from(Self::room(window).height) - 40. - 88. - 44.;
        let size = room.min(left - 20.).clamp(300., 700.);
        let first = div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .child(self.draw_seal(&cert, size, look, window, cx))
            .child(
                note(
                    "This pattern is drawn from the certificate's fingerprint. A new certificate gets a new one.",
                    look,
                )
                .mt(px(14.))
                .text_size(px(14.))
                .text_center(),
            );
        let links: Vec<Div> = chain
            .iter()
            .enumerate()
            .rev()
            .map(|(i, c)| self.draw_link(i, c, look, window, cx))
            .collect();
        let (status, words) = match &trust {
            Some(t @ TrustStatus::Trusted) => (CheckStatus::Pass, t.to_string()),
            Some(t @ TrustStatus::Incomplete) => (CheckStatus::Warning, t.to_string()),
            Some(t) => (CheckStatus::Fail, t.to_string()),
            None => (CheckStatus::Warning, "Not checked".into()),
        };
        let chain_panel = glass(look, 28.)
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .px(px(22.))
            .pt(px(20.))
            .pb(px(12.))
            .child(title("Chain of trust", 18.))
            .child(statement(status, &words, look).mt(px(8.)))
            .child(
                div().mt(px(8.)).flex_1().min_h_0().child(scroller(
                    "chain",
                    &self.pages[0],
                    div()
                        .min_h_full()
                        .flex()
                        .flex_col()
                        .justify_around()
                        .children(links),
                )),
            );
        // "WE1" means little without "Google Trust Services".
        let issuer = match (cert.issuer_org(), cert.issuer_cn()) {
            (org, name) if org == name => org,
            (org, name) => format!("{org}, {name}"),
        };
        let facts = [
            ("Issued by", issuer),
            ("Key", cert.key_label()),
            ("Signature", cert.signature_algorithm.clone()),
            ("Covers", cert.san.join(", ")),
            ("Serial", cert.serial.clone()),
            ("Fingerprint", cert.thumbprint.clone()),
        ];
        let pem = cert.to_pem();
        let details = glass(look, 28.)
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .px(px(22.))
            .py(px(18.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(title("Details", 18.))
                    .child(soft_button("pem", "Copy PEM", look).on_click(cx.listener(
                        move |desk, _, _, cx| {
                            desk.copy(pem.clone(), "the certificate", cx);
                        },
                    ))),
            )
            .child(div().mt(px(8.)).flex_1().min_h_0().child(scroller(
                "details",
                &self.pages[1],
                div().children(facts.map(|(k, v)| {
                    let coded = matches!(k, "Serial" | "Fingerprint");
                    div()
                        .mb(px(10.))
                        .child(note(k, look).text_size(px(13.5)).line_height(px(18.)))
                        .child(
                            div()
                                .when(coded, |s| {
                                    s.font_family(MONO).text_size(px(12.)).line_height(px(17.))
                                })
                                .when(!coded, |s| {
                                    s.font_weight(FontWeight::SEMIBOLD).line_height(px(20.))
                                })
                                .child(if coded { breakable(&v) } else { clean(&v) }),
                        )
                })),
            )));
        let second = div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(16.))
            .child(life_panel(&cert, look))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .gap(px(16.))
                    .child(chain_panel)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(16.))
                            .child(details)
                            .child(self.draw_addresses(look)),
                    ),
            );
        (first.into_any_element(), second.into_any_element())
    }

    /// The rosette, inside a ring that shows how much of its life is left
    fn draw_seal(
        &mut self,
        cert: &CertificateInfo,
        size: f32,
        look: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let k = size / 600.;
        let place = |r: f32| px((300. - r) * k);
        let life = Life::of(cert);
        let colour = look.status(health(cert));
        let track = look.track;
        let days = cert.days_until_expiry();
        let (big, small) = match days {
            _ if cert.is_not_yet_valid() => ("!".into(), "not valid yet".into()),
            _ if cert.is_expired() => ("0".to_string(), "expired".to_string()),
            1 => ("1".into(), "day left".into()),
            n => (n.to_string(), "days left".into()),
        };
        let dead = cert.is_expired();
        div()
            .relative()
            .size(px(size))
            .flex_shrink_0()
            .child(
                div()
                    .absolute()
                    .left(place(268.))
                    .top(place(268.))
                    .size(px(536. * k))
                    .rounded_full()
                    .bg(if look.dark {
                        Hsla::from(rgb(0x2A2456))
                    } else {
                        Hsla::from(rgb(0xF1ECFF))
                    })
                    .shadow(vec![
                        BoxShadow::new(px(0.), px(30. * k), look.drop).blur_radius(px(34. * k)),
                    ]),
            )
            .child(
                // The threads reach out to 275 on their own grid of 300.
                self.art
                    .rosette(&cert.thumbprint, (540. * k).round(), window, cx)
                    .absolute()
                    .left(place(270.))
                    .top(place(270.))
                    .when(dead, |s| s.opacity(0.35)),
            )
            .child(
                canvas(
                    |_, _, _| (),
                    move |b, _, window, _| {
                        let c = b.center();
                        // From the top round to the top again, with small gaps
                        let at = |share: f32| share * 360.;
                        let r = 286. * k;
                        art::arc(c, r, (2., at(life.gone) - 2.), 9. * k, track, window);
                        let from = life.gone.max(life.renew);
                        art::arc(
                            c,
                            r,
                            (at(life.gone) + 3., at(from) - 3.),
                            9. * k,
                            colour,
                            window,
                        );
                        let mut tick = at(from) + 2.;
                        while tick < 357. {
                            let mut p = art::pen(3. * k);
                            p.move_to(art::on_circle(c, 281. * k, tick));
                            p.line_to(art::on_circle(c, 291. * k, tick));
                            art::ink(p, colour, window);
                            tick += 3.8;
                        }
                    },
                )
                .absolute()
                .inset_0()
                .size_full(),
            )
            .child(
                div()
                    .absolute()
                    .left(place(94.))
                    .top(place(94.))
                    .size(px(188. * k))
                    .rounded_full()
                    .bg(art::hub(look))
                    .shadow(vec![
                        BoxShadow::new(px(0.), px(12. * k), Hsla::from(rgb(0x1E0C64)).opacity(0.4))
                            .blur_radius(px(16. * k)),
                    ])
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .child(
                        title(big.clone(), if big.len() > 2 { 64. } else { 82. } * k)
                            .when(dead, |s| s.text_color(look.fail)),
                    )
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_size(px((15. * k).max(12.)))
                            .child(small),
                    ),
            )
    }

    fn draw_link(
        &mut self,
        i: usize,
        c: &CertificateInfo,
        look: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let kind = match sections::chain_kind(i, c) {
            CertificateType::Leaf => "This server",
            CertificateType::Intermediate => "Intermediate",
            CertificateType::Root => "Root",
        };
        let status = health(c);
        let until = format!("until {}", sections::date(c.not_after));
        div()
            .flex()
            .items_center()
            .gap(px(14.))
            .py(px(5.))
            .child(
                div()
                    .size(px(104.))
                    .flex_shrink_0()
                    .rounded_full()
                    .bg(look.solid)
                    .shadow(vec![
                        BoxShadow::new(px(0.), px(10.), look.drop)
                            .blur_radius(px(9.))
                            .spread_radius(px(-6.)),
                    ])
                    .child(self.art.rosette(&c.thumbprint, 104., window, cx)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(note(kind, look).text_size(px(13.5)).line_height(px(18.)))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .line_height(px(19.))
                            .line_clamp(2)
                            .child(clean(&c.subject_cn())),
                    )
                    .child(match status {
                        CheckStatus::Pass => {
                            note(until, look).text_size(px(13.5)).line_height(px(18.))
                        }
                        _ => statement(status, &sections::days_left(c), look).text_size(px(13.5)),
                    }),
            )
    }

    /// Whether every address sends the same certificate
    fn draw_addresses(&self, look: &Look) -> Div {
        let Some(report) = &self.report else {
            return div();
        };
        let all = &report.scan.comparison;
        let heading = match (all.entries.len(), all.has_differences) {
            (0 | 1, _) => "One address",
            (_, false) => "Same everywhere",
            (_, true) => "Not the same everywhere",
        };
        glass(look, 28.)
            .flex_shrink_0()
            .max_h(px(230.))
            .flex()
            .flex_col()
            .px(px(22.))
            .py(px(18.))
            .child(title(heading, 18.))
            .child(
                div()
                    .id("addresses")
                    .mt(px(10.))
                    .flex()
                    .flex_col()
                    .gap(px(7.))
                    .min_h_0()
                    .overflow_y_scroll()
                    .children(all.entries.iter().map(|e| {
                        let (status, text) = match &e.error {
                            Some(why) => (CheckStatus::Warning, format!("{}: {why}", e.ip)),
                            None if e.is_different => (
                                CheckStatus::Warning,
                                format!("{} sends a different one", e.ip),
                            ),
                            None => (CheckStatus::Pass, e.ip.to_string()),
                        };
                        statement(status, &text, look)
                    }))
                    .when(all.entries.len() < 2, |s| {
                        s.child(
                            note("There was no other address to compare it with.", look)
                                .text_size(px(14.)),
                        )
                    }),
            )
    }
}

/// Long codes have no spaces, so give them places to wrap
fn breakable(text: &str) -> String {
    clean(text).replace(':', ":\u{200B}")
}

/// A mark and a few words
pub(crate) fn statement(status: CheckStatus, text: &str, look: &Look) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(9.))
        .font_weight(FontWeight::SEMIBOLD)
        .child(sign(status, 13., look.status(status)))
        .child(div().flex_1().min_w_0().child(clean(text)))
}

/// The certificate's life as a bar: used up, in use, and time to renew
fn life_panel(c: &CertificateInfo, look: &Look) -> impl IntoElement {
    let renew = c.not_after - Duration::days(c.renewal_window_days());
    let heading = if c.is_not_yet_valid() {
        format!("Not valid until {}", sections::date(c.not_before))
    } else if c.is_expired() {
        format!("Ran out on {}", sections::date(c.not_after))
    } else if c.renewal_due() {
        "It should have been renewed by now".into()
    } else {
        format!("Renew from {}", renew.format("%-d %B"))
    };
    let (status, words) = match c.revocation.as_ref().map(|r| &r.status) {
        Some(RevocationStatus::Good) => (CheckStatus::Pass, "Not revoked".to_string()),
        Some(RevocationStatus::Revoked { .. }) => (CheckStatus::Fail, "Revoked".into()),
        _ => (CheckStatus::Warning, "Revocation not known".into()),
    };
    glass(look, 28.)
        .flex_shrink_0()
        .px(px(24.))
        .py(px(18.))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(title(heading, 18.))
                .child(statement(status, &words, look).flex_shrink_0()),
        )
        .child(life_bar(c, look).mt(px(14.)))
}

/// Used up, in use, and time to renew, with the first and last days under it
pub(crate) fn life_bar(c: &CertificateInfo, look: &Look) -> Div {
    let life = Life::of(c);
    let safe = (life.renew - life.gone).max(0.);
    let late = 1. - life.gone.max(life.renew);
    let part = |share: f32, fill: Background| {
        div()
            .w(relative(share))
            .when(share > 0.004, |s| s.h_full().rounded_full().bg(fill))
    };
    let pink = linear_gradient(
        95.,
        linear_color_stop(rgb(0x6A4DFF), 0.),
        linear_color_stop(rgb(0xE45CC8), 1.),
    );
    div()
        .child(
            div()
                .flex()
                .gap(px(4.))
                .h(px(14.))
                .mb(px(8.))
                .child(part(life.gone, look.track.into()))
                .child(part(safe, accent()))
                .child(part(late, pink)),
        )
        .child(
            div()
                .flex()
                .justify_between()
                .text_size(px(13.5))
                .line_height(px(17.))
                .text_color(look.dim)
                .child(format!("Began {}", sections::date(c.not_before)))
                .child(format!("Ends {}", sections::date(c.not_after))),
        )
}
