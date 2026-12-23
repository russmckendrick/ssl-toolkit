//! Any result as a panel: the same text that the command line prints

use crate::desk::Desk;
use crate::look::*;
use gpui_kit::prelude::*;
use gpui_kit::*;
use ssl_toolkit_core::models::{DetailSection, TestResult};
use ssl_toolkit_core::sections;
use ssl_toolkit_core::utils::clean;

/// Several results, one under the other, that scroll together
pub(crate) fn stack(
    id: &'static str,
    handle: &ScrollHandle,
    list: &[TestResult],
    look: &Look,
) -> Stateful<Div> {
    scroller(
        id,
        handle,
        div()
            .flex()
            .flex_col()
            .gap(px(14.))
            .pb(px(28.))
            .children(list.iter().map(|r| panel(r, look))),
    )
}

pub(crate) fn panel(r: &TestResult, look: &Look) -> Div {
    glass(look, 28.)
        .flex_shrink_0()
        .px(px(24.))
        .py(px(20.))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(12.))
                .child(mark(r.status, 30., look))
                .child(title(friendly(&r.title), 18.).flex_shrink_0())
                .child(
                    note(clean(&r.summary), look)
                        .flex_1()
                        .min_w_0()
                        .line_clamp(2),
                ),
        )
        .children(r.test_steps.iter().map(|s| {
            div()
                .mt(px(12.))
                .flex()
                .gap(px(12.))
                .child(mark(s.status, 22., look))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(clean(&s.description)),
                        )
                        .children(
                            s.details
                                .as_ref()
                                .map(|d| note(clean(d), look).text_size(px(14.))),
                        ),
                )
        }))
        .children(r.details.iter().map(|d| detail(d, look)))
        .children(
            r.recommendations
                .iter()
                .map(|t| note(clean(t), look).mt(px(10.))),
        )
}

/// Titles as they read on screen. The printed ones cannot change, as scripts
/// may look for them.
fn friendly(title: &str) -> String {
    match title {
        "DNS Resolution" => "Finding the address",
        "TCP Connectivity" => "Connecting",
        "SSL/TLS Protocol" => "TLS",
        "Certificate Validity" => "Certificate",
        "HTTP Security" => "Website",
        "DNS Security" => "DNS protection",
        "WHOIS Lookup" => "Domain registration",
        "Key Pair Verification" => "Certificate and key",
        "Chain Validation" => "Chain",
        other => other,
    }
    .into()
}

fn heading(text: &Option<String>) -> Option<Div> {
    text.as_ref().map(|t| {
        div()
            .mb(px(6.))
            .font_weight(FontWeight::BOLD)
            .child(clean(t))
    })
}

pub(crate) fn detail(d: &DetailSection, look: &Look) -> Div {
    let out = div().mt(px(16.));
    match d {
        DetailSection::KeyValue { title, pairs } => out
            .children(heading(title))
            .children(pairs.iter().map(|(k, v)| fact(k, v, look))),
        DetailSection::Table {
            title,
            headers,
            rows,
        } => out
            .children(heading(title))
            .child(table(headers, rows, look)),
        DetailSection::List { title, items } => out
            .children(heading(title))
            .child(div().child(clean(&items.join(", ")))),
        DetailSection::Text { title, content } => {
            out.children(heading(title)).child(clean(content))
        }
        DetailSection::CertificateChain { certificates } => {
            out.children(certificates.iter().map(|c| {
                fact(
                    &c.cert_type.to_string(),
                    &format!("{}, until {}", c.subject_cn, c.valid_until),
                    look,
                )
            }))
        }
    }
}

/// A name and what it is
pub(crate) fn fact(k: &str, v: &str, look: &Look) -> Div {
    // Fingerprints and serial numbers read better with even spacing.
    let coded = v.len() > 20 && v.contains(':') && !v.contains(' ');
    div()
        .flex()
        .gap(px(16.))
        .py(px(5.))
        .border_t_1()
        .border_color(look.hair)
        .child(note(clean(k), look).w(px(170.)).flex_shrink_0())
        .child(
            div()
                .flex_1()
                .min_w_0()
                .when(coded, |s| s.font_family(MONO).text_size(px(13.)))
                .child(clean(v)),
        )
}

/// Short columns get what they need, and long ones share the rest
fn table(headers: &[String], rows: &[Vec<String>], look: &Look) -> Div {
    let longest: Vec<usize> = (0..headers.len())
        .map(|i| {
            let cells = rows.iter().filter_map(|r| r.get(i));
            let most = cells.map(|c| c.chars().count()).max().unwrap_or(0);
            most.max(headers[i].chars().count())
        })
        .collect();
    let widest = longest.iter().copied().max().unwrap_or(0);
    let cell = |i: usize, text: &str| {
        let n = longest[i];
        let cell = div().pr(px(12.)).child(clean(text));
        if n < 18 && n < widest {
            cell.w(px(n as f32 * 7.6 + 26.)).flex_shrink_0()
        } else {
            let mut cell = cell.flex_shrink_1().min_w_0().flex_basis(px(0.));
            cell.style().flex_grow = Some(n.min(46) as f32);
            cell
        }
    };
    let line = |cells: Vec<Div>| {
        div()
            .flex()
            .py(px(6.))
            .border_t_1()
            .border_color(look.hair)
            .children(cells)
    };
    let top = headers
        .iter()
        .enumerate()
        .map(|(i, h)| cell(i, h).text_color(look.dim).text_size(px(14.)))
        .collect();
    div()
        .child(line(top).border_t_0())
        .children(rows.iter().map(|r| {
            let cells = r.iter().take(longest.len()).enumerate();
            line(cells.map(|(i, c)| cell(i, c)).collect())
        }))
}

impl Desk {
    /// Headers, redirects, DNS records and the domain's registration
    pub(crate) fn draw_web(
        &mut self,
        look: &Look,
        _: &mut Context<Self>,
    ) -> (AnyElement, AnyElement) {
        let Some(report) = &self.report else {
            return (div().into_any_element(), div().into_any_element());
        };
        let scan = &report.scan;
        let left: Vec<TestResult> = [sections::dns_security(scan), sections::whois(scan)]
            .into_iter()
            .flatten()
            .collect();
        let right: Vec<TestResult> = [sections::http(scan), sections::dns(scan)]
            .into_iter()
            .flatten()
            .collect();
        (
            div()
                .mt(px(20.))
                .flex_1()
                .min_h_0()
                .child(stack("domain", &self.pages[1], &left, look))
                .into_any_element(),
            stack("web", &self.pages[0], &right, look).into_any_element(),
        )
    }
}
