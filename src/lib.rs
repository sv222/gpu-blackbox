pub mod classify;
pub mod clock;
pub mod fs;
pub mod kmsg;
pub mod quarantine;
pub mod scan;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
