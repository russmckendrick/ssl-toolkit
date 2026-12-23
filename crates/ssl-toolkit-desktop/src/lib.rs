//! ssl-toolkit as a desktop app, drawn with GPUI
//!
//! [`desk::Desk`] holds all the state and is the only view. Each screen has a
//! file, which adds its drawing and its actions to `Desk`. Network work runs
//! on [`engine::Engine`] and reports back to the window's own thread.

pub mod art;
mod certificate;
mod connection;
pub mod desk;
mod dns;
pub mod engine;
mod files;
mod history;
mod live;
pub mod look;
mod report;
mod sections;
mod settings;
mod settled;
mod start;
#[cfg(test)]
mod tests;
mod update;
mod watch;
