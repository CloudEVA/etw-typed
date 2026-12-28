use std::{fmt, io};

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Windows denied a session call. [Limits](crate#limits) lists who can control a session.
    AccessDenied,
    /// A running session already uses this name.
    NameTaken,
    /// Invalid configuration, rejected before any call to Windows.
    Config(&'static str),
    /// `code` is the Win32 error code.
    #[non_exhaustive]
    Os { call: &'static str, code: u32 },
    /// The reader thread did not start, or exited before the trace was open.
    Thread(String),
    /// The payload is shorter than its layout.
    #[non_exhaustive]
    Truncated { event_id: u16, version: u8, offset: usize, len: usize },
    /// An event version with no known layout, such as one from a newer Windows.
    #[non_exhaustive]
    UnknownVersion { event_id: u16, version: u8 },
    /// A field holds a value its layout does not allow.
    #[non_exhaustive]
    Malformed { event_id: u16, version: u8, what: &'static str },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessDenied => {
                f.write_str("ETW session: access denied, the process has no right to control it")
            }
            Self::NameTaken => f.write_str("session name: taken by a running session"),
            Self::Config(why) => write!(f, "session configuration: {why}"),
            Self::Os { call, code } => write!(f, "{call}: {}", io::Error::from_raw_os_error(*code as i32)),
            Self::Thread(why) => write!(f, "reading thread: {why}"),
            Self::Truncated { event_id, version, offset, len } => {
                write!(f, "event {event_id} v{version}: {len} bytes end before the field at offset {offset}")
            }
            Self::UnknownVersion { event_id, version } => {
                write!(f, "event {event_id} v{version}: no layout for this version")
            }
            Self::Malformed { event_id, version, what } => write!(f, "event {event_id} v{version}: {what}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    // every kind of error says what failed and why
    #[test]
    fn error_messages_give_cause() {
        let os = Error::Os { call: "StartTraceW", code: 1450 }.to_string();
        // the rest is localized by Windows
        assert!(os.starts_with("StartTraceW: ") && os.ends_with("(os error 1450)"), "{os}");
        for (error, text) in [
            (Error::AccessDenied, "ETW session: access denied, the process has no right to control it"),
            (Error::NameTaken, "session name: taken by a running session"),
            (Error::Config("no provider is on"), "session configuration: no provider is on"),
            (Error::Thread("out of memory".to_owned()), "reading thread: out of memory"),
            (
                Error::Truncated { event_id: 10, version: 0, offset: 24, len: 25 },
                "event 10 v0: 25 bytes end before the field at offset 24",
            ),
            (Error::UnknownVersion { event_id: 1, version: 9 }, "event 1 v9: no layout for this version"),
            (Error::Malformed { event_id: 1, version: 3, what: "no SID" }, "event 1 v3: no SID"),
        ] {
            assert_eq!(error.to_string(), text);
        }
    }
}
