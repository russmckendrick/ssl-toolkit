//! Looking for a newer release, and putting it in place
//!
//! The core does the work. The app looks a few seconds after it opens and once
//! a day after that, unless that is turned off, and says so once if there is
//! one. Nothing is downloaded until someone asks for it.

use crate::desk::Desk;
use gpui_kit::*;
use ssl_toolkit_core::models::CheckStatus;
use ssl_toolkit_core::update::{self, Install, RELEASES, Release, UPGRADE};
use std::time::Duration;

/// Not at once, so that it does not slow down opening
const FIRST: Duration = Duration::from_secs(8);
const DAILY: Duration = Duration::from_secs(24 * 60 * 60);

/// Where an update has got to
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Phase {
    Idle,
    Checking,
    Latest,
    Available(Release),
    /// With the bytes that have come so far
    Downloading(Release, u64),
    Installing(Release),
    /// In place. A restart opens it.
    Ready(Release),
    /// The release that could not be installed, or none when looking failed
    Failed(Option<Release>, String),
}

impl Phase {
    pub fn busy(&self) -> bool {
        matches!(
            self,
            Self::Checking | Self::Downloading(..) | Self::Installing(_)
        )
    }

    /// Whether there is something for the person to do
    pub fn waiting(&self) -> bool {
        matches!(
            self,
            Self::Available(_) | Self::Ready(_) | Self::Failed(Some(_), _)
        )
    }

    pub fn words(&self) -> String {
        match self {
            Self::Idle => "Not looked for since the app opened.".into(),
            Self::Checking => "Looking for a new version…".into(),
            Self::Latest => "This is the latest version.".into(),
            Self::Available(r) => format!("Version {} is out.", r.version),
            Self::Downloading(r, got) => match got.saturating_mul(100).checked_div(r.size) {
                Some(part) => format!("Downloading {}, {}%", r.version, part.min(100)),
                None => format!("Downloading {}, {} MB", r.version, got / 1_000_000),
            },
            Self::Installing(r) => format!("Checking {} and putting it in place…", r.version),
            Self::Ready(r) => format!("Version {} is in place. Restart to use it.", r.version),
            Self::Failed(None, why) => format!("Could not look for updates: {why}."),
            Self::Failed(Some(r), why) => format!("{} was not installed: {why}.", r.version),
        }
    }
}

pub(crate) struct Updates {
    pub install: Install,
    pub phase: Phase,
}

impl Default for Updates {
    fn default() -> Self {
        Self {
            install: Install::find(),
            phase: Phase::Idle,
        }
    }
}

impl Desk {
    /// Look now and then, for as long as the app is open
    pub(crate) fn start_updates(&mut self, cx: &mut Context<Self>) {
        #[cfg(feature = "driver")]
        self.pretend();
        if !self.updates.install.can_check() {
            return;
        }
        cx.spawn(async move |this, cx| {
            let mut wait = FIRST;
            loop {
                cx.background_executor().timer(wait).await;
                wait = DAILY;
                let looked = this.update(cx, |desk, cx| {
                    let idle = matches!(
                        desk.updates.phase,
                        Phase::Idle | Phase::Latest | Phase::Failed(None, _)
                    );
                    if idle && desk.options.settings.desktop.check_for_updates {
                        desk.look_for_update(false, cx);
                    }
                });
                if looked.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    /// Ask GitHub. Only an answer that someone `asked` for is worth saying if
    /// there is nothing new.
    pub(crate) fn look_for_update(&mut self, asked: bool, cx: &mut Context<Self>) {
        if self.updates.phase.busy() || !self.updates.install.can_check() {
            return;
        }
        self.updates.phase = Phase::Checking;
        let work = self.engine.start(update::check());
        cx.spawn(async move |this, cx| {
            let answer = work.await;
            this.update(cx, |desk, cx| {
                desk.updates.phase = match answer {
                    Ok(Ok(Some(release))) => {
                        let text =
                            format!("ssl-toolkit {} is out. It is in Settings.", release.version);
                        if !asked {
                            desk.say(CheckStatus::Pass, text, cx);
                        }
                        Phase::Available(release)
                    }
                    Ok(Ok(None)) => Phase::Latest,
                    // It looks again tomorrow, so this is not worth a message.
                    Ok(Err(e)) => Phase::Failed(None, e.to_string()),
                    Err(_) => Phase::Failed(None, "this stopped by mistake".into()),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    /// Do whatever comes next: install it, fetch it, copy a command or restart
    pub(crate) fn next_update_step(&mut self, cx: &mut Context<Self>) {
        match (&self.updates.phase, &self.updates.install) {
            (Phase::Ready(_), Install::Direct(bundle)) => {
                cx.set_restart_path(bundle.clone());
                cx.restart();
            }
            (Phase::Available(r) | Phase::Failed(Some(r), _), Install::Direct(_)) => {
                let release = r.clone();
                self.install_update(release, cx);
            }
            (Phase::Available(_), Install::Homebrew) => {
                self.copy(UPGRADE.into(), "the command", cx);
            }
            _ => self.open_release(cx),
        }
    }

    pub(crate) fn open_release(&self, cx: &mut Context<Self>) {
        match &self.updates.phase {
            Phase::Available(r) | Phase::Failed(Some(r), _) => cx.open_url(&r.page),
            _ => cx.open_url(RELEASES),
        }
    }

    fn install_update(&mut self, release: Release, cx: &mut Context<Self>) {
        let Install::Direct(bundle) = self.updates.install.clone() else {
            return;
        };
        let Some(folder) = self.store.folder().map(|f| f.join("updates")) else {
            return;
        };
        self.updates.phase = Phase::Downloading(release.clone(), 0);
        let (send, mut heard) = tokio::sync::watch::channel(0);
        let wanted = release.clone();
        let fetch = self.engine.start(async move {
            update::download(&wanted, &folder, move |got| {
                send.send_replace(got);
            })
            .await
        });
        let engine = self.engine.clone();
        cx.spawn(async move |this, cx| {
            // The channel closes when the download ends, well or badly.
            while heard.changed().await.is_ok() {
                let got = *heard.borrow_and_update();
                let phase = Phase::Downloading(release.clone(), got);
                this.update(cx, |desk, cx| {
                    if desk.updates.phase.words() != phase.words() {
                        cx.notify();
                    }
                    desk.updates.phase = phase;
                })
                .ok();
            }
            let result = match fetch.await {
                Ok(Ok(image)) => {
                    this.update(cx, |desk, cx| {
                        desk.updates.phase = Phase::Installing(release.clone());
                        cx.notify();
                    })
                    .ok();
                    let version = release.version;
                    let work = engine.start_blocking(move || {
                        let done = update::install(&image, &bundle, version);
                        let _ = std::fs::remove_file(&image);
                        done
                    });
                    work.await.unwrap_or_else(|e| Err(e.into()))
                }
                Ok(Err(e)) => Err(e),
                Err(e) => Err(e.into()),
            };
            this.update(cx, |desk, cx| {
                desk.updates.phase = match result {
                    Ok(()) => Phase::Ready(release),
                    Err(e) => Phase::Failed(Some(release), e.to_string()),
                };
                let (status, text) = match &desk.updates.phase {
                    Phase::Ready(_) => (CheckStatus::Pass, desk.updates.phase.words()),
                    phase => (CheckStatus::Warning, phase.words()),
                };
                desk.say(status, text, cx);
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    /// Show a step without a release or a network, to take a picture of it
    #[cfg(feature = "driver")]
    fn pretend(&mut self) {
        let Ok(step) = std::env::var("SSL_TOOLKIT_DRIVER_UPDATE") else {
            return;
        };
        let release = Release::sample();
        self.updates.install = match step.as_str() {
            "homebrew" => Install::Homebrew,
            "installer" => Install::Installer,
            _ => Install::Direct("/Applications/ssl-toolkit.app".into()),
        };
        self.updates.phase = match step.as_str() {
            "latest" => Phase::Latest,
            "downloading" => Phase::Downloading(release, 21_000_000),
            "ready" => Phase::Ready(release),
            "failed" => Phase::Failed(
                Some(release),
                "the new app is signed by someone else".into(),
            ),
            "offline" => Phase::Failed(None, "GitHub could not be reached".into()),
            _ => Phase::Available(release),
        };
    }
}
