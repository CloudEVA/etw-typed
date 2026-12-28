use crate::error::Error;

/// Counters since the session started.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// Events dropped because the channel was full.
    pub dropped_full: u64,
    /// Events that could not be parsed.
    pub parse_errors: u64,
    /// Events rejected with [`Error::UnknownVersion`].
    pub unknown_version: u64,
    /// The Win32 status of `ProcessTrace`, once it has returned. No new events arrive after that.
    pub ended: Option<u32>,
    /// An error if the session could not be queried, for example because another program stopped it.
    pub session: Result<SessionCounters, Error>,
}

/// Losses inside ETW, some counted in events and some in buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionCounters {
    /// Events that ETW did not record.
    pub events_lost: u32,
    /// Buffers that ETW did not deliver. Each can hold many events.
    pub real_time_buffers_lost: u32,
}

impl Stats {
    /// Whether new events can still arrive.
    pub fn alive(&self) -> bool {
        self.ended.is_none() && self.session.is_ok()
    }

    /// The sum of all losses. Each lost buffer counts as one event, so the real number can be higher.
    /// `None` if `session` is an error.
    pub fn lost_estimate(&self) -> Option<u64> {
        let session = self.session.as_ref().ok()?;
        let by_etw = u64::from(session.events_lost) + u64::from(session.real_time_buffers_lost);
        Some(by_etw + self.dropped_full + self.parse_errors + self.unknown_version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // every kind of loss is counted, and a session that cannot be queried gives no estimate, not zero
    #[test]
    fn lost_estimate_sums_counters() {
        let counters = SessionCounters { events_lost: 4, real_time_buffers_lost: 1 };
        let running = Stats {
            dropped_full: 20,
            parse_errors: 300,
            unknown_version: 4000,
            ended: None,
            session: Ok(counters),
        };
        assert_eq!((running.alive(), running.lost_estimate()), (true, Some(4325)));

        let stopped = Stats { ended: Some(0), ..running.clone() };
        assert_eq!((stopped.alive(), stopped.lost_estimate()), (false, Some(4325)));

        let gone = Stats { session: Err(Error::Os { call: "ControlTraceW (query)", code: 4201 }), ..running };
        assert_eq!((gone.alive(), gone.lost_estimate()), (false, None));
    }
}
