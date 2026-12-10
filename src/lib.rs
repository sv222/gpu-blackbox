pub mod actors;
pub mod bundle;
pub mod classify;
pub mod clock;
pub mod config;
pub mod core;
pub mod daemon;
pub mod doctor;
pub mod event;
pub mod export;
pub mod fs;
pub mod guard;
pub mod history;
pub mod kmsg;
pub mod nvml;
pub mod quarantine;
pub mod replay;
pub mod report;
pub mod safe_read;
pub mod scan;
pub mod schema;
#[cfg(test)]
mod testlog;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
