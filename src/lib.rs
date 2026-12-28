#![doc = include_str!("../README.md")]

#[cfg(not(all(windows, target_pointer_width = "64")))]
compile_error!("etw-typed: 64-bit Windows only");

mod error;
mod event;
pub mod parse;
#[cfg(windows)]
mod session;
mod stats;

pub use error::Error;
pub use event::{
    CommandLine, DnsAnswers, DnsEvent, DnsKind, DnsRecord, Event, ImageEvent, IoCounts, NetEvent, NetFailure,
    NetFlow, NetKind, ProcessEvent, ProcessLine, ProcessStart, ProcessStop, Protocol,
};
#[cfg(windows)]
pub use session::{Session, SessionConfig};
pub use stats::{SessionCounters, Stats};
