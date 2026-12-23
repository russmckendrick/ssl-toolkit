//! The window: what it remembers, what it can do, and the parts every screen shares

use crate::art::Art;
use crate::engine::{self, Engine};
use crate::look::*;
use crate::update::Updates;
use crate::{dns, files, history, live, report, settings, watch};
use gpui_kit::assets::IconName;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::scroll::ScrollbarMode;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{Theme, ThemeMode, TitleBar};
use gpui_kit::prelude::*;
use gpui_kit::*;
use ssl_toolkit_core::config::settings::Appearance;
use ssl_toolkit_core::config::user_file;
use ssl_toolkit_core::models::CheckStatus;
use ssl_toolkit_core::runner::{self, Options, Scan, Target};
use ssl_toolkit_core::store::{Snapshot, Store};
use ssl_toolkit_core::utils::clean;
use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::AbortHandle;

gpui_kit::actions!(
    desk,
    [
        Quit,
        CheckServer,
        CheckAgain,
        Export,
        ShowCheck,
        ShowWatchlist,
        ShowDns,
        ShowFiles,
        ShowHistory,
        ShowSettings,
        LookForUpdate,
        Stop,
        PageUp,
        PageDown,
        RowUp,
        RowDown,
        FocusNext,
        FocusPrevious
    ]
);

/// The smallest window everything fits in
pub const SMALLEST: Size<Pixels> = size(px(1080.), px(720.));

/// How wide the row of sections is, to leave room for it
const NAV: f32 = 456.;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Start,
    Live,
    Report,
    Watch,
    Dns,
    Files,
    History,
    Settings,
}

const SECTIONS: [(&str, Screen); 5] = [
    ("Check", Screen::Start),
    ("Watchlist", Screen::Watch),
    ("DNS", Screen::Dns),
    ("Files", Screen::Files),
    ("History", Screen::History),
];

/// A message that goes away by itself
pub struct Toast {
    status: CheckStatus,
    text: SharedString,
    id: u64,
}

pub struct Desk {
    pub(crate) engine: Engine,
    pub(crate) options: Arc<Options>,
    pub(crate) store: Store,
    pub(crate) art: Art,
    pub(crate) motion: Motion,
    pub screen: Screen,
    /// The box in the title bar, and the large one on the start screen
    pub(crate) top: Entity<InputState>,
    pub(crate) big: Entity<InputState>,
    /// An address to check in place of the ones DNS gives, and whether its
    /// box is open
    pub(crate) ip: Entity<InputState>,
    pub(crate) by_ip: bool,
    /// Goes up with every check, so late answers can be ignored
    job: u64,
    work: Option<AbortHandle>,
    pub(crate) recent: Vec<Snapshot>,
    pub(crate) live: Option<live::Live>,
    pub(crate) report: Option<report::Report>,
    /// The list of formats is open. The first of them has the focus.
    pub(crate) exporting: bool,
    pub(crate) formats: FocusHandle,
    pub(crate) watch: watch::Watch,
    pub(crate) dns: dns::Dns,
    pub(crate) files: files::Files,
    pub(crate) history: history::History,
    pub(crate) settings: settings::Page,
    pub(crate) updates: Updates,
    /// The columns that the page keys move
    pub(crate) pages: [ScrollHandle; 2],
    toast: Option<Toast>,
    toasts: u64,
    focus: FocusHandle,
    _subscriptions: Vec<Subscription>,
}

/// Fonts, shortcuts and menus. Call once, before opening the window.
pub fn init(cx: &mut App) {
    gpui_kit::init(cx);
    let fonts = FONTS.map(Cow::Borrowed).to_vec();
    if let Err(e) = cx.text_system().add_fonts(fonts) {
        eprintln!("The fonts could not be loaded: {e}");
    }
    let theme = Theme::global_mut(cx);
    theme.font_family = SANS.into();
    theme.mono_font_family = MONO.into();
    theme.scrollbar_mode = ScrollbarMode::Scrolling;
    // Command on a Mac, Control everywhere else
    macro_rules! key {
        ($name:literal, $action:expr) => {
            if cfg!(target_os = "macos") {
                KeyBinding::new(concat!("cmd-", $name), $action, None)
            } else {
                KeyBinding::new(concat!("ctrl-", $name), $action, None)
            }
        };
    }
    cx.bind_keys([
        key!("q", Quit),
        key!("l", CheckServer),
        key!("n", CheckServer),
        key!("r", CheckAgain),
        key!("s", Export),
        key!("1", ShowCheck),
        key!("2", ShowWatchlist),
        key!("3", ShowDns),
        key!("4", ShowFiles),
        key!("5", ShowHistory),
        key!(",", ShowSettings),
        KeyBinding::new("escape", Stop, Some("Desk")),
        KeyBinding::new("pageup", PageUp, Some("Desk")),
        KeyBinding::new("pagedown", PageDown, Some("Desk")),
        KeyBinding::new("up", RowUp, Some("Desk")),
        KeyBinding::new("down", RowDown, Some("Desk")),
        KeyBinding::new("tab", FocusNext, Some("Desk")),
        KeyBinding::new("shift-tab", FocusPrevious, Some("Desk")),
    ]);
    cx.on_action(|_: &Quit, cx| cx.quit());
    cx.on_window_closed(|cx, _| {
        if cx.windows().is_empty() {
            cx.quit();
        }
    })
    .detach();
    cx.set_menus([
        Menu::new("ssl-toolkit").items([
            MenuItem::action("About ssl-toolkit", ShowSettings),
            MenuItem::action("Check for Updates…", LookForUpdate),
            MenuItem::separator(),
            MenuItem::action("Settings…", ShowSettings),
            MenuItem::separator(),
            MenuItem::action("Quit ssl-toolkit", Quit),
        ]),
        Menu::new("Check").items([
            MenuItem::action("Check a Server", CheckServer),
            MenuItem::action("Check Again", CheckAgain),
            MenuItem::separator(),
            MenuItem::action("Export…", Export),
        ]),
        Menu::new("View").items([
            MenuItem::action("Check", ShowCheck),
            MenuItem::action("Watchlist", ShowWatchlist),
            MenuItem::action("DNS", ShowDns),
            MenuItem::action("Files", ShowFiles),
            MenuItem::action("History", ShowHistory),
        ]),
    ]);
}

/// Open the window
pub fn open(cx: &mut App, make: impl FnOnce(&mut Window, &mut Context<Desk>) -> Desk + 'static) {
    let bounds = Bounds::centered(None, size(px(1360.), px(860.)), cx);
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        window_min_size: Some(SMALLEST),
        titlebar: Some(TitlebarOptions {
            title: Some("ssl-toolkit".into()),
            appears_transparent: true,
            traffic_light_position: Some(point(px(20.), px(28.))),
        }),
        app_id: Some("dev.ssl-toolkit.desktop".into()),
        ..TitleBar::window_options()
    };
    gpui_kit::open_window(options, cx, |window, cx| cx.new(|cx| make(window, cx)))
        .detach_and_log_err(cx);
}

/// Light, dark, or whatever the system is
pub(crate) struct Chosen(pub Appearance);

impl Global for Chosen {}

/// Follow the settings, or the system if they say so
pub(crate) fn follow_system(window: &mut Window, cx: &mut App) {
    match cx.try_global::<Chosen>().map(|c| c.0) {
        Some(Appearance::Light) => Theme::change(ThemeMode::Light, Some(window), cx),
        Some(Appearance::Dark) => Theme::change(ThemeMode::Dark, Some(window), cx),
        _ => Theme::sync_system_appearance(Some(window), cx),
    }
    let look = Look::of(cx);
    let theme = Theme::global_mut(cx);
    theme.font_family = SANS.into();
    theme.colors.foreground = look.text;
    theme.colors.muted_foreground = look.dim;
    theme.colors.caret = look.text;
    theme.colors.scrollbar_thumb = look.track;
    theme.colors.scrollbar_thumb_hover = look.dim;
    theme.colors.popover = look.solid;
    theme.colors.popover_foreground = look.text;
    window.refresh();
}

/// "1 server", "3 servers"
pub fn count(n: usize, thing: &str) -> String {
    format!("{n} {thing}{}", if n == 1 { "" } else { "s" })
}

impl Desk {
    pub fn new(engine: Engine, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let (options, problem) = engine::options();
        let mut desk = Self::with(engine, options, Store::open(), window, cx);
        if let Some(problem) = problem {
            desk.say(
                CheckStatus::Warning,
                format!("The settings file was not used. {problem}"),
                cx,
            );
        }
        desk.settings.file = user_file();
        desk.start_updates(cx);
        desk
    }

    /// With settings and a store of your own, which tests need
    pub fn with(
        engine: Engine,
        options: Options,
        store: Store,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        cx.set_global(Chosen(options.settings.desktop.appearance));
        follow_system(window, cx);
        let text_box = |hint: &'static str, window: &mut Window, cx: &mut Context<Self>| {
            cx.new(|cx| InputState::new(window, cx).placeholder(hint))
        };
        let top = text_box("Check a host or URL", window, cx);
        let big = text_box("example.com", window, cx);
        let ip = text_box("203.0.113.7", window, cx);
        let dns = dns::Dns::new(window, cx);
        let watch = watch::Watch::new(window, cx);
        let files = files::Files::new(window, cx);
        let history = history::History::new(window, cx);
        let settings = settings::Page::new(window, cx);
        let mut subscriptions = vec![window.observe_window_appearance(follow_system)];
        for input in [&top, &big] {
            subscriptions.push(cx.subscribe_in(input, window, Self::typed_target));
        }
        subscriptions.push(cx.subscribe_in(&ip, window, Self::typed_ip));
        subscriptions.push(cx.subscribe_in(&dns.input, window, Self::typed_name));
        subscriptions.push(cx.subscribe_in(&watch.input, window, Self::typed_watch));
        subscriptions.push(cx.subscribe_in(&history.input, window, Self::typed_filter));
        subscriptions.push(cx.subscribe_in(&settings.input, window, Self::typed_resolver));
        let focus = cx.focus_handle();
        let mut desk = Self {
            engine,
            options: Arc::new(options),
            store,
            art: Art::default(),
            motion: Motion::default(),
            screen: Screen::Start,
            top,
            big: big.clone(),
            ip,
            by_ip: false,
            job: 0,
            work: None,
            recent: Vec::new(),
            live: None,
            report: None,
            exporting: false,
            formats: cx.focus_handle(),
            watch,
            dns,
            files,
            history,
            settings,
            updates: Updates::default(),
            pages: Default::default(),
            toast: None,
            toasts: 0,
            focus,
            _subscriptions: subscriptions,
        };
        desk.reload();
        big.update(cx, |input, cx| input.focus(window, cx));
        desk
    }

    /// Read the history and the watchlist again
    pub(crate) fn reload(&mut self) {
        let all = self.store.history(None);
        self.recent = Vec::new();
        for s in &all {
            if self.recent.len() < 6 && !self.recent.iter().any(|r| r.target == s.target) {
                self.recent.push(s.clone());
            }
        }
        self.watch.load(self.store.watchlist(), &all);
        self.history.load(all);
    }

    pub fn show(&mut self, screen: Screen, cx: &mut Context<Self>) {
        // "Check" goes back to the check in progress, or the last result.
        self.screen = match screen {
            Screen::Start if self.live.is_some() => Screen::Live,
            Screen::Start if self.report.is_some() => Screen::Report,
            s => s,
        };
        self.exporting = false;
        self.by_ip = false;
        self.to_top();
        if matches!(self.screen, Screen::Watch | Screen::History) {
            self.reload();
        }
        cx.notify();
    }

    /// Start new content at its top
    pub(crate) fn to_top(&self) {
        for page in &self.pages {
            page.set_offset(point(px(0.), px(0.)));
        }
    }

    /// Scroll most of a page, down or up
    fn page(&mut self, way: f32, cx: &mut Context<Self>) {
        for page in &self.pages {
            let y = page.offset().y - page.bounds().size.height * 0.85 * way;
            let y = y.clamp(-page.max_offset().y, px(0.));
            page.set_offset(point(px(0.), y));
        }
        cx.notify();
    }

    /// Choose the next or last row, where there are rows
    fn row(&mut self, by: isize, window: &mut Window, cx: &mut Context<Self>) {
        match self.screen {
            _ if self.exporting && by > 0 => window.focus_next(cx),
            _ if self.exporting => window.focus_prev(cx),
            Screen::History => self.history.step(by),
            _ => {
                for page in &self.pages {
                    let y = page.offset().y - px(48.) * by as f32;
                    let y = y.clamp(-page.max_offset().y, px(0.));
                    page.set_offset(point(px(0.), y));
                }
            }
        }
        cx.notify();
    }

    /// Tell the person something, for a few seconds
    pub(crate) fn say(
        &mut self,
        status: CheckStatus,
        text: impl Into<SharedString>,
        cx: &mut Context<Self>,
    ) {
        self.toasts += 1;
        let id = self.toasts;
        self.toast = Some(Toast {
            status,
            text: text.into(),
            id,
        });
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(6)).await;
            this.update(cx, |desk, cx| {
                if desk.toast.as_ref().is_some_and(|t| t.id == id) {
                    desk.toast = None;
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn copy(&mut self, text: String, what: &str, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.say(CheckStatus::Pass, format!("Copied {what}"), cx);
    }

    pub(crate) fn record(&mut self, scan: &Scan, cx: &mut Context<Self>) {
        if let Err(e) = self.store.record(&Snapshot::from(scan)) {
            let why = format!("This result was not added to the history: {e}");
            self.say(CheckStatus::Warning, why, cx);
        }
    }

    fn typed_target(
        &mut self,
        input: &Entity<InputState>,
        event: &InputEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if matches!(event, InputEvent::PressEnter { .. }) {
            let input = input.clone();
            self.check_typed(&input, window, cx);
        }
    }

    fn typed_ip(
        &mut self,
        _: &Entity<InputState>,
        event: &InputEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if matches!(event, InputEvent::PressEnter { .. }) {
            let input = self.host_box().clone();
            self.check_typed(&input, window, cx);
        }
    }

    /// The box for a host that is on this screen
    fn host_box(&self) -> &Entity<InputState> {
        match self.screen {
            Screen::Start => &self.big,
            _ => &self.top,
        }
    }

    /// Open or close the box for an address
    pub(crate) fn toggle_ip(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.by_ip = !self.by_ip;
        let next = if self.by_ip {
            self.ip.clone()
        } else {
            self.host_box().clone()
        };
        next.update(cx, |i, cx| i.focus(window, cx));
        cx.notify();
    }

    /// The address typed in place of DNS, if there is one
    fn typed_address(&self, cx: &App) -> Result<Option<IpAddr>, String> {
        let text = self.ip.read(cx).value().to_string();
        let text = text.trim().trim_start_matches('[').trim_end_matches(']');
        if !self.by_ip || text.is_empty() {
            return Ok(None);
        }
        text.parse()
            .map(Some)
            .map_err(|_| format!("\"{text}\" is not an IP address"))
    }

    /// Check whatever is in a text box, then empty it
    pub(crate) fn check_typed(
        &mut self,
        input: &Entity<InputState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ip = match self.typed_address(cx) {
            Ok(ip) => ip,
            Err(e) => return self.say(CheckStatus::Warning, e, cx),
        };
        let text = input.read(cx).value().to_string();
        let target = if text.trim().is_empty() {
            // An address by itself is for the server on the screen.
            let shown = self.report.as_ref().map(|r| r.scan.target.clone());
            match shown.filter(|_| ip.is_some() && self.screen == Screen::Report) {
                Some(target) => Ok(target),
                None => return input.update(cx, |i, cx| i.focus(window, cx)),
            }
        } else {
            Target::parse(&text)
        };
        match target.map(|t| Target { ip, ..t }) {
            Ok(target) => {
                for input in [input, &self.ip] {
                    input.update(cx, |i, cx| i.set_value("", window, cx));
                }
                self.by_ip = false;
                self.focus.focus(window, cx);
                self.check(target, window, cx);
            }
            Err(e) => self.say(CheckStatus::Warning, e, cx),
        }
    }

    /// Check a server, and show it happening
    pub fn check(&mut self, target: Target, window: &mut Window, cx: &mut Context<Self>) {
        self.stop_work();
        self.job += 1;
        let job = self.job;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let notify = Arc::new(move |e| {
            let _ = tx.send(e);
        });
        let work = self
            .engine
            .start(runner::run(target.clone(), self.options.clone(), notify));
        self.work = Some(work.abort_handle());
        self.live = Some(live::Live::new(target));
        self.motion.reset();
        self.screen = Screen::Live;
        let started = Instant::now();
        cx.spawn_in(window, async move |this, cx| {
            while let Some(event) = rx.recv().await {
                this.update(cx, |desk, cx| {
                    if let Some(live) = desk.live.as_mut().filter(|_| desk.job == job) {
                        live.event(event);
                        cx.notify();
                    }
                })?;
            }
            let Ok(scan) = work.await else {
                return anyhow::Ok(());
            };
            // Quick checks stay up long enough to be seen.
            let rest = live::AT_LEAST.saturating_sub(started.elapsed());
            cx.background_executor().timer(rest).await;
            this.update_in(cx, |desk, window, cx| {
                if desk.job == job {
                    desk.finish(scan, window, cx);
                }
            })
        })
        .detach();
        cx.notify();
    }

    /// Show a finished check
    pub fn finish(&mut self, scan: Scan, window: &mut Window, cx: &mut Context<Self>) {
        let watching = self.screen == Screen::Live;
        let label = scan.target.label();
        // One address may not be what visitors get, so it stays out of the
        // history of the host.
        let mut past = Vec::new();
        if scan.target.ip.is_none() {
            past = self.store.history(Some(&label));
            self.record(&scan, cx);
        }
        self.live = None;
        self.work = None;
        self.motion.reset();
        self.art.tidy(window);
        self.report = Some(report::Report::new(scan, past));
        self.to_top();
        self.reload();
        if watching {
            self.screen = Screen::Report;
        } else {
            self.say(CheckStatus::Pass, format!("{label} has been checked"), cx);
        }
        cx.notify();
    }

    fn stop_work(&mut self) {
        if let Some(work) = self.work.take() {
            work.abort();
        }
        self.live = None;
    }

    pub(crate) fn stop(&mut self, cx: &mut Context<Self>) {
        if std::mem::take(&mut self.exporting) {
            return cx.notify();
        }
        if std::mem::take(&mut self.by_ip) {
            return cx.notify();
        }
        if self.live.is_some() {
            self.job += 1;
            self.stop_work();
            if self.screen == Screen::Live {
                self.show(Screen::Start, cx);
            }
        }
        self.toast = None;
        cx.notify();
    }

    pub(crate) fn check_again(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(report) = &self.report {
            let target = report.scan.target.clone();
            self.check(target, window, cx);
        }
    }

    fn new_check(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.host_box().update(cx, |i, cx| i.focus(window, cx));
        cx.notify();
    }

    /// Whether the window is too narrow for everything that is nice to have
    pub(crate) fn narrow(window: &Window) -> bool {
        window.viewport_size().width < px(1240.)
    }

    /// The part of the window below the title bar
    pub(crate) fn room(window: &Window) -> Size<Pixels> {
        let all = window.viewport_size();
        size(all.width, all.height - px(68.))
    }

    fn draw_top(
        &mut self,
        look: &Look,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let lit = match self.screen {
            Screen::Live | Screen::Report => Screen::Start,
            s => s,
        };
        let nav = div()
            .id("sections")
            .role(Role::TabList)
            .flex()
            .gap(px(2.))
            .p(px(4.))
            .rounded_full()
            .bg(look.card)
            .border_1()
            .border_color(look.edge)
            .children(SECTIONS.map(|(name, screen)| {
                let on = screen == lit;
                press(name, name)
                    .role(Role::Tab)
                    .aria_selected(on)
                    .h(px(34.))
                    .px(px(17.))
                    .rounded_full()
                    .font_weight(if on {
                        FontWeight::BOLD
                    } else {
                        FontWeight::MEDIUM
                    })
                    .when(on, |s| {
                        s.bg(look.chosen()).shadow(vec![
                            BoxShadow::new(px(0.), px(4.), look.drop.opacity(0.6))
                                .blur_radius(px(5.))
                                .spread_radius(px(-3.)),
                        ])
                    })
                    .when(!on, |s| s.hover(|s| s.bg(look.soft)))
                    .child(name)
                    .on_click(cx.listener(move |desk, _, _, cx| desk.show(screen, cx)))
            }))
            .child(self.draw_gear(lit == Screen::Settings, look, cx));
        // Start and DNS have a large box of their own.
        let search = !matches!(self.screen, Screen::Start | Screen::Dns);
        // Windows and Linux have the window's buttons on the right.
        let edge = if cfg!(target_os = "macos") { 28. } else { 128. };
        let wide = f32::from(window.viewport_size().width) / 2. - NAV / 2. - edge - 16.;
        // These sit on top of the title bar, so that the sections are in the
        // middle of the window whatever is at its sides.
        div()
            .relative()
            .flex_shrink_0()
            .h(px(68.))
            .child(
                TitleBar::new()
                    .h(px(68.))
                    .bg(transparent_black())
                    .border_0(),
            )
            .child(
                div()
                    .absolute()
                    .inset_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(nav.occlude()),
            )
            .when(search, |s| {
                s.child(
                    text_box(look)
                        .occlude()
                        .absolute()
                        .top(px(13.))
                        .right(px(edge))
                        .w(px(wide.min(330.)))
                        .h(px(42.))
                        .child(icon(IconName::Search, 17., look.dim))
                        .child(
                            Input::new(&self.top)
                                .appearance(false)
                                .aria_label("Check a server")
                                .px(px(0.)),
                        )
                        .pr(px(6.))
                        .child(
                            soft_button("by-ip", "IP", look)
                                .aria_label("Check one IP address")
                                .aria_selected(self.by_ip)
                                .h(px(28.))
                                .px(px(11.))
                                .on_click(cx.listener(|d, _, w, cx| d.toggle_ip(w, cx))),
                        ),
                )
            })
    }

    /// The last of the sections is a picture. A dot on it is an update.
    fn draw_gear(&self, on: bool, look: &Look, cx: &mut Context<Self>) -> impl IntoElement {
        let waiting = self.updates.phase.waiting();
        let name = if waiting {
            "Settings, with an update waiting"
        } else {
            "Settings"
        };
        press("settings", name)
            .role(Role::Tab)
            .aria_selected(on)
            .relative()
            .size(px(34.))
            .rounded_full()
            .when(on, |s| {
                s.bg(look.chosen()).shadow(vec![
                    BoxShadow::new(px(0.), px(4.), look.drop.opacity(0.6))
                        .blur_radius(px(5.))
                        .spread_radius(px(-3.)),
                ])
            })
            .when(!on, |s| s.hover(|s| s.bg(look.soft)))
            .tooltip(move |window, cx| Tooltip::new(name).build(window, cx))
            .child(icon(IconName::Settings, 17., look.text))
            .when(waiting, |s| {
                s.child(
                    div()
                        .absolute()
                        .top(px(4.))
                        .right(px(4.))
                        .size(px(9.))
                        .rounded_full()
                        .bg(accent()),
                )
            })
            .on_click(cx.listener(|desk, _, _, cx| desk.show(Screen::Settings, cx)))
    }

    /// The box for an address, under the one in the title bar
    fn draw_by_ip(&self, look: &Look) -> Option<impl IntoElement> {
        if !self.by_ip || matches!(self.screen, Screen::Start | Screen::Dns) {
            return None;
        }
        let edge = if cfg!(target_os = "macos") { 28. } else { 128. };
        let what = match &self.report {
            Some(r) if self.screen == Screen::Report => format!(
                "Goes straight to this address, not the ones DNS gives. Leave the box above empty to check {}.",
                clean(&r.scan.target.host)
            ),
            _ => "Goes straight to this address, not the ones DNS gives.".into(),
        };
        Some(
            div()
                .occlude()
                .absolute()
                .top(px(62.))
                .right(px(edge))
                .w(px(330.))
                .p(px(12.))
                .rounded(px(24.))
                .bg(look.solid)
                .border_1()
                .border_color(look.edge)
                .shadow(vec![
                    BoxShadow::new(px(0.), px(14.), look.drop).blur_radius(px(18.)),
                ])
                .child(self.ip_box(look).h(px(42.)))
                .child(
                    note(what, look)
                        .mt(px(9.))
                        .px(px(6.))
                        .text_size(px(13.5))
                        .line_height(px(19.)),
                ),
        )
    }

    pub(crate) fn ip_box(&self, look: &Look) -> Div {
        text_box(look)
            .bg(look.soft)
            .child(note("IP", look).font_weight(FontWeight::BOLD))
            .child(
                Input::new(&self.ip)
                    .appearance(false)
                    .aria_label("IP address to check")
                    .px(px(0.)),
            )
    }

    fn draw_toast(&self, look: &Look, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let toast = self.toast.as_ref()?;
        Some(
            div()
                .absolute()
                .bottom(px(22.))
                .left_0()
                .right_0()
                .flex()
                .justify_center()
                .child(
                    div()
                        .id("toast")
                        .test_support()
                        .role(Role::Status)
                        .aria_label(toast.text.clone())
                        .occlude()
                        .max_w(px(760.))
                        .flex()
                        .items_center()
                        .gap(px(12.))
                        .py(px(10.))
                        .pl(px(12.))
                        .pr(px(20.))
                        .rounded(px(26.))
                        .bg(look.solid)
                        .border_1()
                        .border_color(look.edge)
                        .shadow(vec![
                            BoxShadow::new(px(0.), px(14.), look.drop).blur_radius(px(18.)),
                        ])
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(mark(toast.status, 28., look))
                        .child(div().min_w_0().child(toast.text.clone()))
                        .on_click(cx.listener(|desk, _, _, cx| {
                            desk.toast = None;
                            cx.notify();
                        })),
                ),
        )
    }
}

/// The frame around a text box
pub(crate) fn text_box(look: &Look) -> Div {
    div()
        .w_full()
        .flex()
        .items_center()
        .gap(px(9.))
        .px(px(16.))
        .rounded_full()
        .bg(look.card)
        .border_1()
        .border_color(look.edge)
}

impl Focusable for Desk {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for Desk {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Shortcuts need something on the screen to have the focus, so take it
        // back from the list of formats once that has gone.
        if !self.exporting && self.formats.contains_focused(window, cx) {
            window.focus(&self.focus, cx);
        }
        let look = Look::of(cx);
        let backdrop = self.art.backdrop(look.dark);
        let body = match self.screen {
            Screen::Start => self.draw_start(&look, window, cx).into_any_element(),
            Screen::Live => self.draw_live(&look, window, cx).into_any_element(),
            Screen::Report => self.draw_report(&look, window, cx).into_any_element(),
            Screen::Watch => self.draw_watch(&look, window, cx).into_any_element(),
            Screen::Dns => self.draw_dns(&look, window, cx).into_any_element(),
            Screen::Files => self.draw_files(&look, window, cx).into_any_element(),
            Screen::History => self.draw_history(&look, window, cx).into_any_element(),
            Screen::Settings => self.draw_settings(&look, window, cx).into_any_element(),
        };
        div()
            .id("desk")
            .key_context("Desk")
            .track_focus(&self.focus)
            .on_action(cx.listener(|d, _: &CheckServer, w, cx| d.new_check(w, cx)))
            .on_action(cx.listener(|d, _: &CheckAgain, w, cx| d.check_again(w, cx)))
            .on_action(cx.listener(|d, _: &Export, w, cx| d.open_exports(w, cx)))
            .on_action(cx.listener(|d, _: &ShowCheck, _, cx| d.show(Screen::Start, cx)))
            .on_action(cx.listener(|d, _: &ShowWatchlist, _, cx| d.show(Screen::Watch, cx)))
            .on_action(cx.listener(|d, _: &ShowDns, _, cx| d.show(Screen::Dns, cx)))
            .on_action(cx.listener(|d, _: &ShowFiles, _, cx| d.show(Screen::Files, cx)))
            .on_action(cx.listener(|d, _: &ShowHistory, _, cx| d.show(Screen::History, cx)))
            .on_action(cx.listener(|d, _: &ShowSettings, _, cx| d.show(Screen::Settings, cx)))
            .on_action(cx.listener(|d, _: &LookForUpdate, _, cx| {
                d.show(Screen::Settings, cx);
                d.look_for_update(true, cx);
            }))
            .on_action(cx.listener(|d, _: &Stop, _, cx| d.stop(cx)))
            .on_action(cx.listener(|d, _: &PageUp, _, cx| d.page(-1., cx)))
            .on_action(cx.listener(|d, _: &PageDown, _, cx| d.page(1., cx)))
            .on_action(cx.listener(|d, _: &RowUp, w, cx| d.row(-1, w, cx)))
            .on_action(cx.listener(|d, _: &RowDown, w, cx| d.row(1, w, cx)))
            .on_action(cx.listener(|_, _: &FocusNext, w, cx| w.focus_next(cx)))
            .on_action(cx.listener(|_, _: &FocusPrevious, w, cx| w.focus_prev(cx)))
            // A certificate dropped anywhere is opened.
            .on_drop(cx.listener(|desk, paths: &ExternalPaths, window, cx| {
                if let Some(path) = paths.paths().first().cloned() {
                    desk.inspect(&path, window, cx);
                }
            }))
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .font_family(SANS)
            .font_weight(FontWeight::MEDIUM)
            .text_size(px(15.))
            .line_height(px(21.))
            .text_color(look.text)
            .child(backdrop.absolute().inset_0().size_full())
            .child(self.draw_top(&look, window, cx))
            .child(div().relative().flex_1().min_h_0().child(body))
            .children(self.draw_by_ip(&look))
            .children(self.draw_exports(&look, window, cx))
            .children(self.draw_toast(&look, cx))
    }
}
