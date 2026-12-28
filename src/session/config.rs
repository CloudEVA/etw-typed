use crate::error::Error;

// includes the NUL
pub(super) const NAME_UNITS: usize = 1024;

#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// At most 1023 UTF-16 units.
    pub name: String,
    /// Stops a running session with this name first, whichever program started it. Needed when a crash left a
    /// session behind.
    pub replace_existing: bool,
    /// In events. When the channel is full, new events are dropped and counted.
    pub channel_capacity: usize,
    pub buffer_kb: u32,
    pub min_buffers: u32,
    pub max_buffers: u32,
    pub network: bool,
    pub process: bool,
    pub dns: bool,
    /// Requires `process`. Adds an event for every executable or DLL image a process loads or unloads.
    pub image_loads: bool,
    /// Requires `process` and the rights for a system logger session. Windows allows at most eight of those.
    pub command_lines: bool,
}

impl SessionConfig {
    /// Enables all three providers, without image loads or command lines. The channel holds 32768 events, and
    /// ETW gets 64 to 128 buffers of 64 KB.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            replace_existing: false,
            channel_capacity: 32 * 1024,
            buffer_kb: 64,
            min_buffers: 64,
            max_buffers: 128,
            network: true,
            process: true,
            dns: true,
            image_loads: false,
            command_lines: false,
        }
    }

    pub(super) fn validate(&self) -> Result<(), Error> {
        let name_units = self.name.encode_utf16().count();
        let refused = if !(1..NAME_UNITS).contains(&name_units) || self.name.contains('\0') {
            "name is not 1 to 1023 UTF-16 units without a NUL"
        } else if !(1..=1024).contains(&self.buffer_kb) {
            "buffer_kb is not 1 to 1024"
        } else if self.min_buffers == 0 || self.min_buffers > self.max_buffers {
            "min_buffers is not 1 to max_buffers"
        } else if self.channel_capacity == 0 {
            "channel_capacity is 0"
        } else if !(self.network || self.process || self.dns) {
            "no provider is on"
        } else if !self.process && (self.image_loads || self.command_lines) {
            "image_loads or command_lines is on without process"
        } else {
            return Ok(());
        };
        Err(Error::Config(refused))
    }
}
