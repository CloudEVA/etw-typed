mod config;
mod consumer;
mod control;
mod drives;

pub use config::SessionConfig;

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::error::Error;
use crate::event::Event;
use crate::stats::Stats;
use consumer::Shared;
use control::Control;

const DRAIN_LIMIT: Duration = Duration::from_secs(5);

/// A running ETW session. Dropping it stops the session, as [`Session::stop`] does.
pub struct Session {
    control: Control,
    shared: Arc<Shared>,
    consumer: Option<JoinHandle<()>>,
    replaced: bool,
    stopped: bool,
}

impl Session {
    /// Fails with [`Error::NameTaken`] if the name is in use and [`SessionConfig::replace_existing`] is off.
    /// Returns before Windows has enabled the providers, so short-lived activity right after it can be
    /// missed. The receiver disconnects when the session ends.
    pub fn start(config: SessionConfig) -> Result<(Self, Receiver<Event>), Error> {
        config.validate()?;
        let name = wide(&config.name);
        let replaced = config.replace_existing && control::stop_named(&name)?;
        let control = Control::start(&name, &config)?;
        // from here on, an early return drops the session, which stops what was started
        let mut session = Self { control, shared: Arc::default(), consumer: None, replaced, stopped: false };
        session.control.enable_providers(&config)?;

        let (events, receiver) = mpsc::sync_channel(config.channel_capacity);
        let (opened, is_open) = mpsc::sync_channel(1);
        let shared = Arc::clone(&session.shared);
        let consumer = thread::Builder::new()
            .name("etw-typed".to_owned())
            .spawn(move || consumer::run(name, events, shared, opened))
            .map_err(|e| Error::Thread(e.to_string()))?;
        session.consumer = Some(consumer);
        is_open.recv().map_err(|_| Error::Thread("ended before the trace was open".to_owned()))??;
        Ok((session, receiver))
    }

    /// Whether [`Session::start`] stopped an existing session with the same name.
    pub fn replaced(&self) -> bool {
        self.replaced
    }

    pub fn stats(&self) -> Stats {
        self.shared.stats(self.control.query())
    }

    /// Waits up to five seconds for the events Windows still holds, then closes the trace. Closing can take
    /// longer while Windows drains the trace. The events can still be read from the receiver.
    pub fn stop(mut self) -> Stats {
        let stats = self.shut_down();
        self.stopped = stats.session.is_ok();
        stats
    }

    fn shut_down(&mut self) -> Stats {
        let counters = self.control.stop();
        if let Some(consumer) = self.consumer.take() {
            let deadline = Instant::now() + DRAIN_LIMIT;
            while !consumer.is_finished() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            self.shared.close_trace();
            // a panic in the callback is caught and counted there
            let _ = consumer.join();
        }
        self.shared.stats(counters)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if !self.stopped {
            self.shut_down();
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}
