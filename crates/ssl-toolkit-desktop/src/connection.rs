//! How the server speaks TLS: versions, cipher suites and key exchange

use crate::certificate::statement;
use crate::desk::Desk;
use crate::look::*;
use gpui_kit::prelude::*;
use gpui_kit::*;
use ssl_toolkit_core::models::*;
use ssl_toolkit_core::tls::suites::{self, Strength};

fn judge(s: Strength) -> CheckStatus {
    match s {
        Strength::Strong => CheckStatus::Pass,
        Strength::Weak => CheckStatus::Warning,
        Strength::Insecure => CheckStatus::Fail,
    }
}

impl Desk {
    pub(crate) fn draw_connection(
        &mut self,
        narrow: bool,
        look: &Look,
        _: &mut Context<Self>,
    ) -> (AnyElement, AnyElement) {
        let Some(tls) = self.report.as_ref().and_then(|r| r.scan.tls.as_ref()) else {
            return (div().into_any_element(), div().into_any_element());
        };
        let group = tls
            .negotiated_group
            .clone()
            .unwrap_or_else(|| "RSA or finite field".into());
        let agreed = glass(look, 28.)
            .flex_shrink_0()
            .px(px(26.))
            .py(px(20.))
            .child(note("A new visitor gets", look))
            .child(title(tls.protocol.to_string(), 54.))
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(17.))
                    .child(suites::short_name(&tls.cipher_suite)),
            )
            .child(note(format!("Keys agreed with {group}"), look));
        let versions = TlsProtocol::ALL.map(|v| {
            let on = tls.supports(v);
            let (status, words) = match (on, v.is_secure()) {
                (true, true) => (CheckStatus::Pass, "On"),
                (true, false) => (
                    if v == TlsProtocol::Ssl30 {
                        CheckStatus::Fail
                    } else {
                        CheckStatus::Warning
                    },
                    "On, but retired",
                ),
                (false, true) if v == TlsProtocol::Tls13 => (CheckStatus::Warning, "Off"),
                (false, true) => (CheckStatus::Pass, "Off"),
                (false, false) => (CheckStatus::Pass, "Off, as it should be"),
            };
            let suites = tls.cipher_suites.iter().filter(|s| s.versions.contains(&v));
            let suites = suites.count();
            div()
                .flex()
                .flex_1()
                .items_center()
                .gap(px(14.))
                .border_t_1()
                .border_color(look.hair)
                .child(mark(status, 28., look))
                .child(title(v.to_string(), 18.).w(px(96.)))
                .child(div().flex_1().child(words))
                .when(suites > 0, |s| {
                    s.child(note(crate::desk::count(suites, "cipher"), look))
                })
        });
        let known = |b: Option<bool>, yes: &str, no: &str| match b {
            Some(true) => yes.to_string(),
            Some(false) => no.to_string(),
            None => "Not known".into(),
        };
        let groups: Vec<String> = tls.key_groups.iter().map(|g| g.name.clone()).collect();
        let mut notes = vec![
            (
                if tls.post_quantum() || !tls.scan_complete {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Warning
                },
                if tls.post_quantum() {
                    "Safe from future quantum computers".to_string()
                } else if tls.scan_complete {
                    "No post-quantum key exchange".into()
                } else {
                    "Post-quantum key exchange not known".into()
                },
            ),
            (
                match tls.secure_renegotiation {
                    Some(false) => CheckStatus::Warning,
                    _ => CheckStatus::Pass,
                },
                format!(
                    "Safe renegotiation: {}",
                    known(tls.secure_renegotiation, "yes", "no").to_lowercase()
                ),
            ),
            (
                if tls.compression {
                    CheckStatus::Fail
                } else {
                    CheckStatus::Pass
                },
                if tls.compression {
                    "Compression is on, which leaks cookies".into()
                } else {
                    "Compression is off".into()
                },
            ),
        ];
        if let Some(bits) = tls.dh_bits {
            notes.push((
                if bits < 2048 {
                    CheckStatus::Warning
                } else {
                    CheckStatus::Pass
                },
                format!("Diffie-Hellman prime of {bits} bits"),
            ));
        }
        let left = div()
            .mt(px(20.))
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap(px(16.))
            .child(agreed)
            .child(
                glass(look, 28.)
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .px(px(24.))
                    .pt(px(18.))
                    .pb(px(8.))
                    .child(title("Versions", 18.).mb(px(10.)))
                    .children(versions),
            );
        let list = tls.cipher_suites.iter().map(|s| {
            let status = judge(s.strength);
            let used: Vec<String> = s
                .versions
                .iter()
                .map(|v| v.to_string().replace("TLS ", ""))
                .collect();
            div()
                .flex()
                .items_center()
                .gap(px(12.))
                .py(px(7.))
                .border_t_1()
                .border_color(look.hair)
                .child(mark(status, 24., look))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_family(MONO)
                        .text_size(px(13.))
                        .child(if narrow {
                            suites::short_name(&s.name)
                        } else {
                            s.name.clone()
                        }),
                )
                .child(
                    div()
                        .w(px(66.))
                        .text_size(px(14.))
                        .text_color(look.status(status))
                        .child(s.strength.label()),
                )
                .child(note(used.join(", "), look).w(px(92.)).text_size(px(14.)))
        });
        let order = known(
            tls.server_cipher_order,
            "The server picks",
            "The visitor picks",
        );
        let right = div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(16.))
            .child(
                glass(look, 28.)
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .px(px(24.))
                    .pt(px(18.))
                    .pb(px(10.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .mb(px(10.))
                            .child(title("Cipher suites", 18.))
                            .child(note(order, look)),
                    )
                    .when(!tls.scan_complete, |s| {
                        s.child(
                            statement(
                                CheckStatus::Warning,
                                "The server stopped answering, so there may be more than these.",
                                look,
                            )
                            .mb(px(8.)),
                        )
                    })
                    .child(div().flex_1().min_h_0().child(scroller(
                        "suites",
                        &self.pages[0],
                        div().children(list),
                    ))),
            )
            .child(
                glass(look, 28.)
                    .flex_shrink_0()
                    .px(px(24.))
                    .py(px(18.))
                    .child(title("Key exchange", 18.))
                    .child(div().mt(px(8.)).child(if groups.is_empty() {
                        "No groups found".to_string()
                    } else {
                        groups.join(", ")
                    }))
                    .child(
                        div()
                            .mt(px(12.))
                            .flex()
                            .flex_wrap()
                            .gap_x(px(26.))
                            .gap_y(px(8.))
                            .children(notes.iter().map(|(s, t)| {
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(9.))
                                    .child(sign(*s, 13., look.status(*s)))
                                    .child(t.clone())
                            })),
                    ),
            );
        (left.into_any_element(), right.into_any_element())
    }
}
