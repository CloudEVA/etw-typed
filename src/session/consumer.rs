use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::SystemTime;
use std::{ptr, slice};

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_RECORD, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0,
    EVENT_TRACE_LOGFILEW_1, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    PROCESSTRACE_HANDLE, ProcessTrace,
};

use super::control::{self, DNS_CLIENT, KERNEL_LOGGER_PROCESS, KERNEL_NETWORK, KERNEL_PROCESS};
use super::drives::Drives;
use crate::error::Error;
use crate::event::{Event, ImageEvent, ProcessEvent, ProcessStart};
use crate::parse;
use crate::stats::{SessionCounters, Stats};

// INVALID_PROCESSTRACE_HANDLE, which windows-sys does not define
const NOT_OPENED: u64 = u64::MAX;

#[derive(Default)]
pub(super) struct Shared {
    dropped_full: AtomicU64,
    parse_errors: AtomicU64,
    unknown_version: AtomicU64,
    ended: OnceLock<u32>,
    trace: Mutex<Option<PROCESSTRACE_HANDLE>>,
}

impl Shared {
    pub fn stats(&self, session: Result<SessionCounters, Error>) -> Stats {
        Stats {
            dropped_full: self.dropped_full.load(Relaxed),
            parse_errors: self.parse_errors.load(Relaxed),
            unknown_version: self.unknown_version.load(Relaxed),
            ended: self.ended.get().copied(),
            session,
        }
    }

    // makes `ProcessTrace` return if it is still running
    pub fn close_trace(&self) {
        let trace = self.trace.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(trace) = trace {
            // SAFETY: the handle comes from OpenTraceW, and taking it out ensures it is closed only once.
            unsafe { CloseTrace(trace) };
        }
    }
}

pub(super) fn run(
    mut session_name: Vec<u16>,
    events: SyncSender<Event>,
    shared: Arc<Shared>,
    opened: SyncSender<Result<(), Error>>,
) {
    let mut context = Context { events, shared: Arc::clone(&shared), drives: Drives::load() };
    let mut log_file = EVENT_TRACE_LOGFILEW {
        LoggerName: session_name.as_mut_ptr(),
        Anonymous1: EVENT_TRACE_LOGFILEW_0 {
            ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
        },
        Anonymous2: EVENT_TRACE_LOGFILEW_1 { EventRecordCallback: Some(on_event) },
        Context: (&raw mut context).cast(),
        ..Default::default()
    };
    // SAFETY: the name and the context live until this function returns, which is after ProcessTrace.
    let trace = unsafe { OpenTraceW(&mut log_file) };
    if trace.Value == NOT_OPENED {
        // SAFETY: takes no arguments and reads this thread's own value.
        let code = unsafe { GetLastError() };
        let _ = opened.send(Err(control::failed("OpenTraceW", code)));
        return;
    }
    *shared.trace.lock().unwrap_or_else(PoisonError::into_inner) = Some(trace);
    let _ = opened.send(Ok(()));

    // SAFETY: the trace is open, and null times mean from now until the session ends.
    let status = unsafe { ProcessTrace(&trace, 1, ptr::null(), ptr::null()) };
    // set before the context is dropped, so the status is there when the receiver disconnects
    let _ = shared.ended.set(status);
    shared.close_trace();
}

struct Context {
    events: SyncSender<Event>,
    shared: Arc<Shared>,
    drives: Drives,
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // SAFETY: ETW passes a record that is valid during the call.
    let record = unsafe { &*record };
    // SAFETY: the context outlives ProcessTrace, which runs one callback at a time, on its own thread.
    let context = unsafe { &mut *record.UserContext.cast::<Context>() };
    // a panic that escaped a Windows callback would abort the process
    if catch_unwind(AssertUnwindSafe(|| context.take(record))).is_err() {
        context.shared.parse_errors.fetch_add(1, Relaxed);
    }
}

impl Context {
    fn take(&mut self, record: &EVENT_RECORD) {
        match self.read(record) {
            Ok(Some(event)) => {
                // blocking here would hang a `stop` called from the receiving thread
                if let Err(TrySendError::Full(_)) = self.events.try_send(event) {
                    self.shared.dropped_full.fetch_add(1, Relaxed);
                }
            }
            Ok(None) => {}
            Err(Error::UnknownVersion { .. }) => {
                self.shared.unknown_version.fetch_add(1, Relaxed);
            }
            Err(_) => {
                self.shared.parse_errors.fetch_add(1, Relaxed);
            }
        }
    }

    fn read(&mut self, record: &EVENT_RECORD) -> Result<Option<Event>, Error> {
        let header = &record.EventHeader;
        let (id, version) = (header.EventDescriptor.Id, header.EventDescriptor.Version);
        let header_32_bit = u32::from(header.Flags) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0;
        let data: &[u8] = if record.UserData.is_null() {
            &[]
        } else {
            // SAFETY: ETW keeps that many bytes readable there during the callback.
            unsafe { slice::from_raw_parts(record.UserData.cast(), record.UserDataLength.into()) }
        };
        let time = parse::system_time(header.TimeStamp as u64).map_err(|what| Error::Malformed {
            event_id: id,
            version,
            what,
        })?;

        Ok(match control::guid_number(&header.ProviderId) {
            KERNEL_NETWORK => parse::network(id, version, data)?.map(|event| Event::Net { time, event }),
            KERNEL_PROCESS => {
                parse::process(id, version, header_32_bit, data)?.map(|event| self.process(time, event))
            }
            KERNEL_LOGGER_PROCESS => {
                let opcode = header.EventDescriptor.Opcode;
                parse::command_line(opcode, version, header_32_bit, data)?
                    .map(|event| self.process(time, event))
            }
            DNS_CLIENT => parse::dns(id, version, header.ProcessId, data)?
                .map(|event| Event::Dns { time, event: Box::new(event) }),
            _ => None,
        })
    }

    fn process(&mut self, time: SystemTime, mut event: ProcessEvent) -> Event {
        if let ProcessEvent::Start(ProcessStart { image, .. })
        | ProcessEvent::ImageLoad(ImageEvent { image, .. })
        | ProcessEvent::ImageUnload(ImageEvent { image, .. }) = &mut event
        {
            self.drives.map(image);
        }
        Event::Process { time, event: Box::new(event) }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{self, Receiver};
    use std::time::{Duration, UNIX_EPOCH};

    use windows_sys::Win32::System::Diagnostics::Etw::{EVENT_DESCRIPTOR, EVENT_HEADER};
    use windows_sys::core::GUID;

    use super::*;
    use crate::event::NetEvent;

    // one second past the Unix epoch
    const RECORDED: i64 = 116_444_736_010_000_000;

    fn channel(capacity: usize) -> (Context, Receiver<Event>) {
        let (events, receiver) = mpsc::sync_channel(capacity);
        (Context { events, shared: Arc::default(), drives: Drives::load() }, receiver)
    }

    // through the callback, as ETW calls it
    fn deliver(context: &mut Context, provider: u128, (id, version): (u16, u8), time: i64, data: &[u8]) {
        let event = EVENT_DESCRIPTOR { Id: id, Opcode: 3, Version: version, ..Default::default() };
        let header = EVENT_HEADER {
            TimeStamp: time,
            ProviderId: GUID::from_u128(provider),
            EventDescriptor: event,
            ..Default::default()
        };
        let mut record = EVENT_RECORD {
            EventHeader: header,
            UserDataLength: data.len() as u16,
            UserData: data.as_ptr().cast_mut().cast(),
            UserContext: (&raw mut *context).cast(),
            ..Default::default()
        };
        // SAFETY: the record, its payload and the context live across the call.
        unsafe { on_event(&mut record) };
    }

    // dropped, not parsed, unknown version
    fn counted(context: &Context) -> [u64; 3] {
        let shared = &context.shared;
        [&shared.dropped_full, &shared.parse_errors, &shared.unknown_version].map(|n| n.load(Relaxed))
    }

    // event 42: pid, size, daddr, saddr, dport, sport, seqnum, connid
    fn udp_send(size: u32) -> Vec<u8> {
        let mut data = [4310, size].map(u32::to_le_bytes).concat();
        data.extend([192, 0, 2, 7, 198, 51, 100, 4]);
        data.extend([5353, 49800].map(u16::to_be_bytes).concat());
        data.extend([0; 8]);
        data
    }

    // a full channel keeps what it has and counts what it drops
    #[test]
    fn full_channel_counts_drops() {
        let (mut context, receiver) = channel(1);
        for size in [100, 200, 300] {
            deliver(&mut context, KERNEL_NETWORK, (42, 0), RECORDED, &udp_send(size));
        }
        assert_eq!(counted(&context), [2, 0, 0]);
        let received: Vec<Event> = receiver.try_iter().collect();
        let [Event::Net { time, event: NetEvent::Flow(flow) }] = &received[..] else {
            panic!("{received:?}");
        };
        assert_eq!((*time, flow.pid, flow.bytes), (UNIX_EPOCH + Duration::from_secs(1), 4310, 100));

        drop(receiver);
        deliver(&mut context, KERNEL_NETWORK, (42, 0), RECORDED, &udp_send(400));
        assert_eq!(counted(&context), [2, 0, 0], "nobody is left to miss it");
    }

    // an event that cannot be parsed is counted, for every provider
    #[test]
    fn unreadable_events_counted() {
        let (mut context, receiver) = channel(8);
        for (provider, event) in [
            (KERNEL_NETWORK, (42, 0)),
            (KERNEL_PROCESS, (1, 4)),
            (KERNEL_LOGGER_PROCESS, (0, 4)),
            (DNS_CLIENT, (3008, 0)),
        ] {
            deliver(&mut context, provider, event, RECORDED, &[]);
        }
        assert_eq!(counted(&context), [0, 4, 0]);
        deliver(&mut context, KERNEL_NETWORK, (42, 0), -1, &udp_send(100));
        assert_eq!(counted(&context), [0, 5, 0], "a time out of range");

        // the trace header event, and an event id the library does not cover
        deliver(&mut context, 0x68fdd900_4a3e_11d1_84f4_0000f80464e3, (0, 2), RECORDED, &[]);
        deliver(&mut context, KERNEL_NETWORK, (18, 0), RECORDED, &udp_send(100));
        assert_eq!(counted(&context), [0, 5, 0]);
        assert_eq!(receiver.try_iter().count(), 0);
    }

    // an event with an unknown version has a separate counter and is not delivered
    #[test]
    fn newer_versions_counted_apart() {
        let (mut context, receiver) = channel(8);
        for (provider, event) in [
            (KERNEL_NETWORK, (42, 1)),
            (KERNEL_PROCESS, (1, 5)),
            (KERNEL_LOGGER_PROCESS, (0, 5)),
            (DNS_CLIENT, (3008, 1)),
        ] {
            deliver(&mut context, provider, event, RECORDED, &udp_send(100));
        }
        assert_eq!(counted(&context), [0, 0, 4]);
        assert_eq!(receiver.try_iter().count(), 0);
    }

    // an image event arrives with a DOS path
    #[test]
    fn image_event_has_dos_path() {
        let (mut context, receiver) = channel(1);
        // event 5: ImageBase, ImageSize, ProcessID, ImageCheckSum, TimeDateStamp, DefaultBase, ImageName
        let mut data = vec![0; 36];
        data.extend(r"\??\E:\Tools\sampler.dll".encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        deliver(&mut context, KERNEL_PROCESS, (5, 0), RECORDED, &data);
        let received = receiver.try_recv();
        let Ok(Event::Process { event, .. }) = &received else { panic!("{received:?}") };
        let ProcessEvent::ImageLoad(image) = &**event else { panic!("{event:?}") };
        assert_eq!(image.image, r"E:\Tools\sampler.dll");
    }
}
