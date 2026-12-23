//! Runs network work away from the window
//!
//! The checks need tokio, and GPUI has an executor of its own. Waiting for
//! tokio's handles and channels works from either, so work is started here
//! and its answers are awaited by the window.

use ssl_toolkit_core::config::Settings;
use ssl_toolkit_core::runner::Options;
use ssl_toolkit_core::tls::handshake;
use std::sync::Arc;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

#[derive(Clone)]
pub struct Engine {
    runtime: Arc<Runtime>,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    pub fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("ssl-toolkit")
            .build()
            .expect("the system refused to start a thread");
        Self {
            runtime: Arc::new(runtime),
        }
    }

    pub fn start<T: Send + 'static>(
        &self,
        work: impl Future<Output = T> + Send + 'static,
    ) -> JoinHandle<T> {
        self.runtime.spawn(work)
    }

    /// For work that blocks, such as making RSA keys
    pub fn start_blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> JoinHandle<T> {
        self.runtime.spawn_blocking(work)
    }
}

/// How to check, from the same settings file as the command line. If that
/// file has a mistake in it, this uses the usual settings and says so.
pub fn options() -> (Options, Option<String>) {
    let (settings, problem) = match Settings::load(None) {
        Ok(s) => (s, None),
        Err(e) => (Settings::default(), Some(e.to_string())),
    };
    (with(settings), problem)
}

pub fn with(settings: Settings) -> Options {
    let roots = handshake::trust_store(None).expect("the built-in roots are always readable");
    Options {
        timeout: settings.connect_timeout(),
        whois: settings.whois.enabled,
        roots,
        starttls: None,
        settings,
    }
}
