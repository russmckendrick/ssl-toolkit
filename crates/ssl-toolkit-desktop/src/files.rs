//! Jobs on certificate files: look inside, match, verify, convert and create

use crate::desk::{Desk, Screen, text_box};
use crate::look::*;
use crate::sections::panel;
use anyhow::Result;
use gpui_kit::assets::IconName;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::prelude::*;
use gpui_kit::*;
use ssl_toolkit_core::cert_ops::convert;
use ssl_toolkit_core::cert_ops::create::{KeyType, Order};
use ssl_toolkit_core::cert_ops::jobs;
use ssl_toolkit_core::cert_ops::reader::{self, DetectedFormat};
use ssl_toolkit_core::models::{CheckStatus, TestResult, TestStep};
use ssl_toolkit_core::utils::{clean, files};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Inspect,
    Pair,
    Chain,
    Convert,
    Create,
}

impl Form {
    pub const ALL: [Form; 5] = [
        Form::Inspect,
        Form::Pair,
        Form::Chain,
        Form::Convert,
        Form::Create,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Form::Inspect => "Look inside",
            Form::Pair => "Match a key",
            Form::Chain => "Verify a chain",
            Form::Convert => "Convert",
            Form::Create => "Create",
        }
    }

    fn icon(self) -> IconName {
        match self {
            Form::Inspect => IconName::FileSearch,
            Form::Pair => IconName::FileKey,
            Form::Chain => IconName::Link,
            Form::Convert => IconName::ArrowRightLeft,
            Form::Create => IconName::FilePlus,
        }
    }

    fn about(self) -> &'static str {
        match self {
            Form::Inspect => "Names, dates and keys in a certificate file",
            Form::Pair => "Whether a private key belongs to a certificate",
            Form::Chain => "Whether a file has every certificate a server should send",
            Form::Convert => "Between PEM, DER and PKCS#12",
            Form::Create => "A new key, with a request or a certificate of its own",
        }
    }

    fn verb(self) -> &'static str {
        match self {
            Form::Inspect => "Look inside",
            Form::Pair => "Match them",
            Form::Chain => "Verify",
            Form::Convert => "Convert and save",
            Form::Create => "Choose a folder and create",
        }
    }

    /// The boxes this form has, and which of them have to be filled in
    fn boxes(self) -> &'static [(Slot, bool)] {
        use Slot::*;
        match self {
            Form::Inspect => &[(File, true), (Password, false)],
            Form::Pair => &[(File, true), (Key, true)],
            Form::Chain => &[(File, true), (Host, false)],
            Form::Convert => &[(File, true), (Key, false), (Password, false)],
            Form::Create => &[(Names, true), (Organisation, false), (Days, false)],
        }
    }
}

/// A text box. Forms share them, so a file chosen in one is there in the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    File,
    Key,
    Password,
    Host,
    Names,
    Organisation,
    Days,
}

impl Slot {
    const ALL: [Slot; 7] = [
        Slot::File,
        Slot::Key,
        Slot::Password,
        Slot::Host,
        Slot::Names,
        Slot::Organisation,
        Slot::Days,
    ];

    fn hint(self) -> &'static str {
        match self {
            Slot::File => "PEM, DER or PKCS#12",
            Slot::Key => "key.pem",
            Slot::Password => "Only for PKCS#12",
            Slot::Host => "Leave empty to check any name",
            Slot::Names => "example.com www.example.com",
            Slot::Organisation => "Can be left empty",
            Slot::Days => "90",
        }
    }

    fn is_path(self) -> bool {
        matches!(self, Slot::File | Slot::Key)
    }
}

const FORMATS: [(&str, DetectedFormat); 3] = [
    ("PEM", DetectedFormat::Pem),
    ("DER", DetectedFormat::Der),
    ("PKCS#12", DetectedFormat::Pkcs12),
];

/// One result, with the certificate's fingerprint when there is one
type Found = (TestResult, Option<String>);

pub(crate) struct Files {
    pub form: Form,
    boxes: Vec<Entity<InputState>>,
    to: usize,
    signed: bool,
    key_type: KeyType,
    pub busy: bool,
    pub result: Option<Result<Vec<Found>, String>>,
    /// Where files would have gone, had some not been there already
    pub taken: Option<PathBuf>,
}

impl Files {
    pub fn new(window: &mut Window, cx: &mut Context<Desk>) -> Self {
        let boxes = Slot::ALL.map(|slot| {
            cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(slot.hint())
                    .masked(slot == Slot::Password)
            })
        });
        Self {
            form: Form::Inspect,
            boxes: boxes.into(),
            to: 1,
            signed: false,
            key_type: KeyType::default(),
            busy: false,
            result: None,
            taken: None,
        }
    }

    pub fn input(&self, slot: Slot) -> &Entity<InputState> {
        &self.boxes[slot as usize]
    }

    fn text(&self, slot: Slot, cx: &App) -> String {
        let text = self.input(slot).read(cx).value().to_string();
        // Spaces can be part of a password.
        if slot == Slot::Password {
            text
        } else {
            text.trim().to_string()
        }
    }

    fn some(&self, slot: Slot, cx: &App) -> Option<String> {
        Some(self.text(slot, cx)).filter(|t| !t.is_empty())
    }

    fn path(&self, slot: Slot, cx: &App) -> PathBuf {
        let text = self.text(slot, cx);
        match (text.strip_prefix("~/"), dirs::home_dir()) {
            (Some(rest), Some(home)) => home.join(rest),
            _ => PathBuf::from(text),
        }
    }
}

fn inspect(path: &Path, password: Option<&str>) -> Result<Vec<Found>> {
    let file = reader::read_file(path, password)?;
    let list = jobs::describe(path, &file)?;
    Ok(list
        .into_iter()
        .map(|(r, info)| (r, Some(info.thumbprint)))
        .collect())
}

impl Desk {
    /// Open a certificate that was dropped on the window
    pub(crate) fn inspect(&mut self, path: &Path, window: &mut Window, cx: &mut Context<Self>) {
        self.show(Screen::Files, cx);
        self.files.form = Form::Inspect;
        let text = path.display().to_string();
        self.files
            .input(Slot::File)
            .clone()
            .update(cx, |i, cx| i.set_value(text, window, cx));
        self.run_form(window, cx);
    }

    /// Run some work on files, and show what comes of it
    fn work(
        &mut self,
        work: impl FnOnce() -> Result<Vec<Found>> + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        self.files.busy = true;
        self.files.result = None;
        let work = self.engine.start_blocking(work);
        cx.spawn(async move |this, cx| {
            let result = match work.await {
                Ok(r) => r.map_err(|e| format!("{e:#}")),
                Err(_) => Err("This stopped by mistake".into()),
            };
            this.update(cx, |desk, cx| {
                let clash = matches!(&result, Err(e) if e.contains("already exists"));
                if !clash {
                    desk.files.taken = None;
                }
                desk.files.busy = false;
                desk.files.result = Some(result);
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn run_form(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let f = &self.files;
        if f.busy {
            return;
        }
        let form = f.form;
        let empty = form
            .boxes()
            .iter()
            .find(|(slot, needed)| *needed && f.text(*slot, cx).is_empty());
        if let Some((slot, _)) = empty {
            f.input(*slot)
                .clone()
                .update(cx, |i, cx| i.focus(window, cx));
            let name = slot_label(form, *slot);
            return self.say(
                CheckStatus::Warning,
                format!("Fill in \"{name}\" first"),
                cx,
            );
        }
        self.files.taken = None;
        let f = &self.files;
        let (path, key) = (f.path(Slot::File, cx), f.path(Slot::Key, cx));
        let password = f.some(Slot::Password, cx);
        match form {
            Form::Inspect => self.work(move || inspect(&path, password.as_deref()), cx),
            Form::Pair => self.work(
                move || Ok(vec![(jobs::verify_pair(&path, &key)?, None)]),
                cx,
            ),
            Form::Chain => {
                let (host, roots) = (f.some(Slot::Host, cx), Arc::clone(&self.options.roots));
                self.work(
                    move || {
                        let r = jobs::verify_chain(&path, host.as_deref(), &roots)?;
                        Ok(vec![(r, None)])
                    },
                    cx,
                );
            }
            Form::Convert => self.convert(path, key, password, window, cx),
            Form::Create => self.choose_folder(window, cx),
        }
    }

    fn convert(
        &mut self,
        path: PathBuf,
        key: PathBuf,
        password: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let to = FORMATS[self.files.to].1;
        let out = convert::default_output_path(&path, to);
        let folder = out.parent().map(Path::to_path_buf).unwrap_or_default();
        let name = out.file_name().map(|n| n.to_string_lossy().into_owned());
        let asked = cx.prompt_for_new_path(&folder, name.as_deref());
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(out))) = asked.await else {
                return;
            };
            let job = move || {
                let key = (!key.as_os_str().is_empty()).then_some(key);
                let made = convert::convert(&path, key.as_deref(), to, password.as_deref())?;
                // The system's own window has already asked about replacing a file.
                files::save(&out, &made.bytes, made.private, true)?;
                let text = format!("Saved {}", out.display());
                let mut r = TestResult::new("Converted", CheckStatus::Pass, text);
                r.recommendations.extend(made.note);
                Ok(vec![(r, None)])
            };
            this.update(cx, |desk, cx| desk.work(job, cx)).ok();
        })
        .detach();
    }

    /// Two files are made, so ask for a folder rather than a name
    fn choose_folder(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.files.signed
            && let Err(e) = self.days(cx)
        {
            return self.say(CheckStatus::Warning, e, cx);
        }
        let asked = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Save here".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = asked.await else {
                return;
            };
            let Some(folder) = paths.into_iter().next() else {
                return;
            };
            this.update(cx, |desk, cx| desk.create(folder, false, cx))
                .ok();
        })
        .detach();
    }

    fn days(&self, cx: &App) -> Result<u32, String> {
        let days = self.files.some(Slot::Days, cx);
        match days.map_or(Ok(90), |d| d.parse::<u32>()) {
            Ok(d @ 1..=36_500) => Ok(d),
            _ => Err("\"Days\" must be a number from 1 to 36500".into()),
        }
    }

    pub(crate) fn create(&mut self, folder: PathBuf, force: bool, cx: &mut Context<Self>) {
        let f = &self.files;
        let names: Vec<String> = f
            .text(Slot::Names, cx)
            .split([' ', ','])
            .filter(|n| !n.is_empty())
            .map(String::from)
            .collect();
        let Some(first) = names.first() else { return };
        let base = folder.join(jobs::base_name(first));
        let days = match self.days(cx) {
            Ok(d) => f.signed.then_some(d),
            Err(_) if !f.signed => None,
            Err(e) => return self.say(CheckStatus::Warning, e, cx),
        };
        let order = Order {
            names,
            organisation: f.some(Slot::Organisation, cx),
            key_type: f.key_type,
        };
        self.files.taken = Some(folder);
        self.work(
            move || {
                let (key, document) = jobs::create_files(&order, days, &base, force)?;
                let text = format!("Saved {} and {}", key.display(), document.display());
                let r = TestResult::new("Created", CheckStatus::Pass, text).with_step(
                    TestStep::warning(
                        "Keep the .key file secret",
                        "Anyone who has it can pretend to be your server",
                    ),
                );
                Ok(vec![(r, None)])
            },
            cx,
        );
    }

    fn browse(&mut self, slot: Slot, window: &mut Window, cx: &mut Context<Self>) {
        let asked = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: None,
        });
        let input = self.files.input(slot).clone();
        cx.spawn_in(window, async move |_, cx| {
            if let Ok(Ok(Some(paths))) = asked.await
                && let Some(path) = paths.first()
            {
                let text = path.display().to_string();
                input
                    .update_in(cx, |i, window, cx| i.set_value(text, window, cx))
                    .ok();
            }
        })
        .detach();
    }

    pub(crate) fn draw_files(
        &mut self,
        look: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let form = self.files.form;
        let menu = Form::ALL.map(|f| {
            let on = f == form;
            press(f.label(), f.label())
                .role(Role::Tab)
                .aria_selected(on)
                .justify_start()
                .gap(px(14.))
                .px(px(14.))
                .py(px(10.))
                .rounded(px(22.))
                .when(on, |s| s.bg(look.chosen()))
                .when(!on, |s| s.hover(|s| s.bg(look.soft)))
                .child(
                    div()
                        .size(px(40.))
                        .flex_shrink_0()
                        .rounded_full()
                        .flex()
                        .items_center()
                        .justify_center()
                        .when(on, |s| s.bg(accent()))
                        .when(!on, |s| s.bg(look.soft))
                        .child(icon(f.icon(), 19., if on { white() } else { look.link })),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(div().font_weight(FontWeight::BOLD).child(f.label()))
                        .child(
                            note(f.about(), look)
                                .text_size(px(13.5))
                                .line_height(px(17.)),
                        ),
                )
                .on_click(cx.listener(move |desk, _, _, cx| {
                    if desk.files.form != f {
                        desk.files.form = f;
                        desk.files.result = None;
                        desk.files.taken = None;
                        cx.notify();
                    }
                }))
        });
        let mut fields: Vec<AnyElement> = Vec::new();
        for (slot, _) in form.boxes() {
            // A request has no end date, as the CA decides that.
            if *slot == Slot::Days && !self.files.signed {
                continue;
            }
            fields.push(self.draw_box(form, *slot, look, cx).into_any_element());
        }
        match form {
            Form::Convert => {
                let to = self.files.to;
                let all = FORMATS.iter().enumerate().map(|(i, (name, _))| {
                    choice(*name, name, i == to, look).on_click(cx.listener(
                        move |desk, _, _, cx| {
                            desk.files.to = i;
                            cx.notify();
                        },
                    ))
                });
                fields.push(line("To", choices(look, all), look).into_any_element());
            }
            Form::Create => {
                let signed = self.files.signed;
                let two = [("Request for a CA", false), ("Self-signed", true)];
                let all = two.map(|(name, v)| {
                    choice(name, name, v == signed, look).on_click(cx.listener(
                        move |desk, _, _, cx| {
                            desk.files.signed = v;
                            cx.notify();
                        },
                    ))
                });
                fields.insert(0, line("Make", choices(look, all), look).into_any_element());
                let now = self.files.key_type;
                let all = KeyType::ALL.map(|k| {
                    choice(k.label(), k.label(), k == now, look)
                        .text_size(px(14.))
                        .px(px(11.))
                        .on_click(cx.listener(move |desk, _, _, cx| {
                            desk.files.key_type = k;
                            cx.notify();
                        }))
                });
                fields.push(line("Key", choices(look, all), look).into_any_element());
            }
            _ => {}
        }
        let busy = self.files.busy;
        let verb = if busy { "Working" } else { form.verb() };
        let results = self.draw_results(look, window, cx);
        div()
            .size_full()
            .flex()
            .gap(px(26.))
            .pl(px(28.))
            .pr(px(28.))
            .pt(px(12.))
            .child(
                div()
                    .w(px(360.))
                    .flex_shrink_0()
                    .flex()
                    .flex_col()
                    .child(title("Certificate files", 38.).pl(px(6.)))
                    .child(
                        note("Drop a file anywhere to look inside it.", look)
                            .pl(px(6.))
                            .mb(px(20.)),
                    )
                    .child(
                        glass(look, 30.)
                            .p(px(8.))
                            .flex()
                            .flex_col()
                            .gap(px(3.))
                            .children(menu),
                    ),
            )
            .child(
                div().flex_1().min_w_0().h_full().child(scroller(
                    "work",
                    &self.pages[0],
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(16.))
                        .pt(px(4.))
                        .pb(px(28.))
                        .child(
                            glass(look, 30.)
                                .flex_shrink_0()
                                .p(px(26.))
                                .flex()
                                .flex_col()
                                .gap(px(13.))
                                .children(fields)
                                .child(div().mt(px(6.)).flex().justify_end().child(
                                    main_button("run", verb).on_click(
                                        cx.listener(|desk, _, window, cx| {
                                            desk.run_form(window, cx)
                                        }),
                                    ),
                                )),
                        )
                        .children(results),
                )),
            )
    }

    fn draw_box(&self, form: Form, slot: Slot, look: &Look, cx: &mut Context<Self>) -> Div {
        let label = slot_label(form, slot);
        let input = Input::new(self.files.input(slot))
            .appearance(false)
            .aria_label(label)
            .px(px(0.));
        line(
            label,
            div()
                .flex()
                .gap(px(8.))
                .child(text_box(look).h(px(42.)).child(input))
                .when(slot.is_path(), |s| {
                    s.child(
                        soft_button(("browse", slot as usize), "Browse", look)
                            .h(px(42.))
                            .aria_label(format!("Browse for {}", label.to_lowercase()))
                            .on_click(cx.listener(move |desk, _, window, cx| {
                                desk.browse(slot, window, cx);
                            })),
                    )
                }),
            look,
        )
    }

    fn draw_results(
        &mut self,
        look: &Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        match &self.files.result {
            None => Vec::new(),
            Some(Err(why)) => {
                let folder = self.files.taken.clone();
                // This is a hint for the command line.
                let why = clean(&why.replace(". Use --force to replace it", ""));
                let heading = if folder.is_some() {
                    "There is a file there already"
                } else {
                    "That did not work"
                };
                let status = if folder.is_some() {
                    CheckStatus::Warning
                } else {
                    CheckStatus::Fail
                };
                vec![
                    glass(look, 28.)
                        .p(px(24.))
                        .flex()
                        .items_center()
                        .gap(px(14.))
                        .child(mark(status, 36., look))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(title(heading, 18.))
                                .child(note(why, look)),
                        )
                        .children(folder.map(|folder| {
                            button("replace", "Replace it", look).on_click(cx.listener(
                                move |desk, _, _, cx| desk.create(folder.clone(), true, cx),
                            ))
                        }))
                        .into_any_element(),
                ]
            }
            Some(Ok(list)) => {
                let art = &mut self.art;
                list.iter()
                    .map(|(r, print)| {
                        let print = print.as_ref();
                        div()
                            .relative()
                            .child(panel(r, look))
                            .children(print.map(|p| {
                                art.rosette(p, 72., window, cx)
                                    .absolute()
                                    .right(px(22.))
                                    .top(px(11.))
                            }))
                            .into_any_element()
                    })
                    .collect()
            }
        }
    }
}

fn slot_label(form: Form, slot: Slot) -> &'static str {
    match (slot, form) {
        (Slot::File, Form::Pair) => "Certificate",
        (Slot::File, Form::Chain) => "Chain",
        (Slot::File, _) => "File",
        (Slot::Key, _) => "Private key",
        (Slot::Password, _) => "Password",
        (Slot::Host, _) => "Host name",
        (Slot::Names, _) => "Names",
        (Slot::Organisation, _) => "Organisation",
        (Slot::Days, _) => "Days",
    }
}

/// A name, and the box or choices for it
fn line(label: &'static str, what: impl IntoElement, look: &Look) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(16.))
        .child(note(label, look).w(px(104.)).flex_shrink_0())
        .child(div().flex_1().min_w_0().child(what))
}

fn choices(look: &Look, all: impl IntoIterator<Item = Pressable>) -> Div {
    div().flex().child(
        div()
            .flex()
            .flex_wrap()
            .gap(px(2.))
            .p(px(4.))
            .rounded(px(21.))
            .bg(look.card)
            .border_1()
            .border_color(look.edge)
            .children(all),
    )
}
