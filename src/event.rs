use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::SystemTime;

use zeroize::Zeroizing;

/// `time` is when ETW recorded the event. Process and DNS events are rare, so they are boxed to keep a
/// channel slot the size of a network event.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    #[non_exhaustive]
    Net { time: SystemTime, event: NetEvent },
    #[non_exhaustive]
    Process { time: SystemTime, event: Box<ProcessEvent> },
    #[non_exhaustive]
    Dns { time: SystemTime, event: Box<DnsEvent> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetEvent {
    Flow(NetFlow),
    /// Has no pid or address, because the provider does not log them.
    Failure(NetFailure),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NetKind {
    Send,
    Receive,
    /// Windows logs this as an attempt and does not document whether the remote end has answered.
    Connect,
    Accept,
    Disconnect,
    Retransmit,
    /// A retried connection attempt.
    Reconnect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetFlow {
    pub kind: NetKind,
    pub protocol: Protocol,
    pub pid: u32,
    /// Payload size, without headers. Usually 0 for a connect or accept.
    pub bytes: u32,
    /// The endpoint on this PC. A mapped address (`::ffff:a.b.c.d`) is converted to IPv4.
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub seq: u32,
    pub conn_id: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetFailure {
    pub protocol: Protocol,
    /// As logged. Windows does not document the values.
    pub proto: u16,
    pub code: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessEvent {
    Start(ProcessStart),
    Stop(ProcessStop),
    /// Arrives before or after each `Start`, and once for each process that was running before the session.
    CommandLine(ProcessLine),
    ImageLoad(ImageEvent),
    ImageUnload(ImageEvent),
}

/// Fields that the event's version does not have are `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProcessStart {
    pub pid: u32,
    /// Unique until the next reboot, unlike a pid.
    pub sequence: Option<u64>,
    pub parent_pid: u32,
    pub parent_sequence: Option<u64>,
    pub create_time: SystemTime,
    pub session_id: u32,
    pub flags: Option<u32>,
    /// `TOKEN_ELEVATION_TYPE`: 1 default, 2 full, 3 limited.
    pub token_elevation_type: Option<u32>,
    pub elevated: Option<bool>,
    /// 0x2000 medium, 0x3000 high, 0x4000 system.
    pub integrity_level: Option<u32>,
    /// A DOS path if the event comes from a session and the volume has a drive letter, otherwise the NT path.
    pub image: String,
    /// Also `None` if Windows logged an empty string.
    pub package_full_name: Option<String>,
    /// Also `None` if Windows logged an empty string.
    pub package_app_id: Option<String>,
}

/// Fields that the event's version does not have are `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProcessStop {
    pub pid: u32,
    /// Same value as [`ProcessStart::sequence`].
    pub sequence: Option<u64>,
    pub create_time: SystemTime,
    pub exit_time: SystemTime,
    pub exit_code: u32,
    pub handle_count: u32,
    /// In bytes.
    pub commit_peak: u64,
    pub cpu_cycles: Option<u64>,
    pub io: Option<IoCounts>,
    pub hard_faults: Option<u32>,
    /// File name only, truncated to 14 characters.
    pub image_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct IoCounts {
    pub read_ops: u32,
    pub write_ops: u32,
    pub read_kb: u32,
    pub write_kb: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProcessLine {
    pub pid: u32,
    pub parent_pid: u32,
    /// The process was running before the session started, so the event's time is not its start time.
    pub ran_before: bool,
    /// File name only.
    pub image_name: String,
    pub command_line: CommandLine,
}

/// Can contain passwords: every copy the library makes is zeroed on drop, and `Debug` prints only the length.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandLine(Zeroizing<String>);

impl CommandLine {
    pub(crate) fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for CommandLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CommandLine({} bytes)", self.0.len())
    }
}

/// An executable or DLL image mapped into a process.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImageEvent {
    pub pid: u32,
    pub base: u64,
    pub size: u64,
    pub checksum: u32,
    /// From the PE header.
    pub time_date_stamp: u32,
    /// Same format as [`ProcessStart::image`].
    pub image: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnsEvent {
    pub kind: DnsKind,
    /// The process that made the query. `None` for a version 0 response, which does not record it.
    pub pid: Option<u32>,
    pub name: String,
    pub query_type: u32,
    /// 0, or an error code such as 9003 (name does not exist). `None` for a started query.
    pub status: Option<u32>,
    /// `None` for a completed query.
    pub interface_index: Option<u32>,
    /// Whether a started query goes to the network instead of the cache. `None` for the other kinds.
    pub network_query: Option<bool>,
    pub answers: DnsAnswers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DnsKind {
    /// Event 3006.
    QueryStarted,
    /// Event 3008. Answers can come from the cache.
    QueryCompleted,
    /// Event 3020. Answers come from the network.
    Response,
}

/// Windows ends each entry with `;`, so a record that contains one, such as a TXT record, is split there.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct DnsAnswers {
    /// Can include addresses of other names, such as name servers, because Windows does not always mark them.
    /// Mapped addresses are converted as in [`NetFlow::local`].
    pub addresses: Vec<IpAddr>,
    /// The CNAME chain.
    pub aliases: Vec<String>,
    pub records: Vec<DnsRecord>,
    /// Addresses and records from the first NS or SOA record on, except records of the queried type.
    pub ignored: u16,
    /// Entries that are neither an address nor a record.
    pub unparsed: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub record_type: u16,
    pub data: String,
}

#[cfg(test)]
mod tests {
    use zeroize::ZeroizeOnDrop;

    use super::*;

    // a command line and its clone hold separate strings, each zeroed on drop
    #[test]
    fn command_line_zeroed_on_drop() {
        fn zeroed_on_drop(_: &impl ZeroizeOnDrop) {}
        let line = CommandLine::new("sampler.exe --token not-a-secret".to_owned());
        let clone = line.clone();
        zeroed_on_drop(&line.0);
        zeroed_on_drop(&clone.0);
        assert_eq!(line, clone);
        assert_ne!(line.as_str().as_ptr(), clone.as_str().as_ptr());
    }
}
