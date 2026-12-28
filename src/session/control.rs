use std::hash::{BuildHasher, RandomState};
use std::mem::offset_of;
use std::ptr;
use std::time::Instant;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_WMI_INSTANCE_NOT_FOUND, WIN32_ERROR,
};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, ControlTraceW, ENABLE_TRACE_PARAMETERS, ENABLE_TRACE_PARAMETERS_VERSION_2,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_FILTER_DESCRIPTOR, EVENT_FILTER_TYPE_EVENT_ID,
    EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_FLAG_PROCESS, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, EVENT_TRACE_SYSTEM_LOGGER_MODE, EnableTraceEx2, StartTraceW,
    TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::core::GUID;

use super::config::{NAME_UNITS, SessionConfig};
use crate::error::Error;
use crate::stats::SessionCounters;

pub(super) const KERNEL_NETWORK: u128 = 0x7dd42a49_5329_4832_8dfd_43d979153a88;
pub(super) const KERNEL_PROCESS: u128 = 0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716;
pub(super) const DNS_CLIENT: u128 = 0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d;
// the kernel's process events, which only a system logger session receives
pub(super) const KERNEL_LOGGER_PROCESS: u128 = 0x3d6fa8d0_fe05_11d0_9dda_00c04fd7ba7c;

const IPV4_AND_IPV6: u64 = 0x10 | 0x20;
const PROCESSES: u64 = 0x10;
const IMAGES: u64 = 0x40;
// they outnumber all other events, and the parser drops them anyway
const TCP_COPY: [u16; 2] = [18, 34];

pub(super) struct Control {
    handle: CONTROLTRACE_HANDLE,
    guid: u128,
}

impl Control {
    pub fn start(name: &[u16], config: &SessionConfig) -> Result<Self, Error> {
        let guid = random_guid();
        let mut properties = Properties::for_start(config, guid);
        let mut handle = CONTROLTRACE_HANDLE::default();
        // SAFETY: `name` is NUL-terminated, and `properties` has space for it after the struct.
        let status = unsafe { StartTraceW(&mut handle, name.as_ptr(), properties.as_mut_ptr()) };
        check("StartTraceW", status)?;
        Ok(Self { handle, guid })
    }

    pub fn enable_providers(&self, config: &SessionConfig) -> Result<(), Error> {
        if config.network && self.enable(KERNEL_NETWORK, IPV4_AND_IPV6, &TCP_COPY) != 0 {
            check("EnableTraceEx2 (Kernel-Network)", self.enable(KERNEL_NETWORK, IPV4_AND_IPV6, &[]))?;
        }
        if config.process {
            let keywords = PROCESSES | if config.image_loads { IMAGES } else { 0 };
            check("EnableTraceEx2 (Kernel-Process)", self.enable(KERNEL_PROCESS, keywords, &[]))?;
        }
        if config.dns {
            check("EnableTraceEx2 (DNS-Client)", self.enable(DNS_CLIENT, u64::MAX, &[]))?;
        }
        Ok(())
    }

    fn enable(&self, provider: u128, keywords: u64, left_out: &[u16]) -> WIN32_ERROR {
        // EVENT_FILTER_EVENT_ID: FilterIn and Reserved as one unit, both 0, then Count and the ids
        let ids = [&[0, left_out.len() as u16][..], left_out].concat();
        let mut filter = EVENT_FILTER_DESCRIPTOR {
            Ptr: ids.as_ptr() as u64,
            Size: size_of_val(&ids[..]) as u32,
            Type: EVENT_FILTER_TYPE_EVENT_ID,
        };
        let parameters = ENABLE_TRACE_PARAMETERS {
            Version: ENABLE_TRACE_PARAMETERS_VERSION_2,
            EnableFilterDesc: &mut filter,
            FilterDescCount: 1,
            ..Default::default()
        };
        let parameters = if left_out.is_empty() { ptr::null() } else { &raw const parameters };
        // SAFETY: everything pointed to outlives the call, and null parameters mean no filter.
        unsafe {
            EnableTraceEx2(
                self.handle,
                &GUID::from_u128(provider),
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                keywords,
                0,
                0,
                parameters,
            )
        }
    }

    pub fn query(&self) -> Result<SessionCounters, Error> {
        let mut properties = Properties::new();
        // SAFETY: a null name selects the session by its handle, and `properties` has space for both names.
        let status = unsafe {
            ControlTraceW(self.handle, ptr::null(), properties.as_mut_ptr(), EVENT_TRACE_CONTROL_QUERY)
        };
        check("ControlTraceW (query)", status)?;
        // once this session is gone, ETW reuses its handle number for the next one
        if guid_number(&properties.head.Wnode.Guid) != self.guid {
            return Err(Error::Os { call: "ControlTraceW (query)", code: ERROR_WMI_INSTANCE_NOT_FOUND });
        }
        Ok(properties.counters())
    }

    pub fn stop(&self) -> Result<SessionCounters, Error> {
        self.query()?;
        let mut properties = Properties::new();
        // SAFETY: as in `query`.
        let status = unsafe {
            ControlTraceW(self.handle, ptr::null(), properties.as_mut_ptr(), EVENT_TRACE_CONTROL_STOP)
        };
        check("ControlTraceW (stop)", status)?;
        Ok(properties.counters())
    }
}

// returns whether there was one
pub(super) fn stop_named(name: &[u16]) -> Result<bool, Error> {
    let mut properties = Properties::new();
    // SAFETY: `name` is NUL-terminated, a zero handle selects by name, and `properties` has space for both.
    let status = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            name.as_ptr(),
            properties.as_mut_ptr(),
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    if status == ERROR_WMI_INSTANCE_NOT_FOUND {
        return Ok(false);
    }
    check("ControlTraceW (stop)", status)?;
    Ok(true)
}

fn check(call: &'static str, status: WIN32_ERROR) -> Result<(), Error> {
    if status == 0 { Ok(()) } else { Err(failed(call, status)) }
}

pub(super) fn failed(call: &'static str, code: WIN32_ERROR) -> Error {
    match code {
        ERROR_ACCESS_DENIED => Error::AccessDenied,
        ERROR_ALREADY_EXISTS => Error::NameTaken,
        _ => Error::Os { call, code },
    }
}

pub(super) fn guid_number(guid: &GUID) -> u128 {
    (u128::from(guid.data1) << 96)
        | (u128::from(guid.data2) << 80)
        | (u128::from(guid.data3) << 64)
        | u128::from(u64::from_be_bytes(guid.data4))
}

// std has no other source of random numbers, and each `RandomState` has different keys
fn random_guid() -> u128 {
    let half = || u128::from(RandomState::new().hash_one(Instant::now()));
    (half() << 64) | half()
}

// ETW writes the names after the struct
#[repr(C)]
struct Properties {
    head: EVENT_TRACE_PROPERTIES,
    session_name: [u16; NAME_UNITS],
    log_file_name: [u16; NAME_UNITS],
}

impl Properties {
    fn new() -> Self {
        let mut head = EVENT_TRACE_PROPERTIES::default();
        head.Wnode.BufferSize = size_of::<Self>() as u32;
        head.LoggerNameOffset = offset_of!(Self, session_name) as u32;
        head.LogFileNameOffset = offset_of!(Self, log_file_name) as u32;
        Self { head, session_name: [0; NAME_UNITS], log_file_name: [0; NAME_UNITS] }
    }

    fn for_start(config: &SessionConfig, guid: u128) -> Self {
        const PERFORMANCE_COUNTER: u32 = 1;
        let mut properties = Self::new();
        let head = &mut properties.head;
        head.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        head.Wnode.ClientContext = PERFORMANCE_COUNTER;
        head.Wnode.Guid = GUID::from_u128(guid);
        head.BufferSize = config.buffer_kb;
        head.MinimumBuffers = config.min_buffers;
        head.MaximumBuffers = config.max_buffers;
        head.FlushTimer = 1;
        head.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        // Windows rejects a real-time session with a log file offset
        head.LogFileNameOffset = 0;
        if config.command_lines {
            head.LogFileMode |= EVENT_TRACE_SYSTEM_LOGGER_MODE;
            head.EnableFlags = EVENT_TRACE_FLAG_PROCESS;
        }
        properties
    }

    fn as_mut_ptr(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        (&raw mut *self).cast()
    }

    fn counters(&self) -> SessionCounters {
        SessionCounters {
            events_lost: self.head.EventsLost,
            real_time_buffers_lost: self.head.RealTimeBuffersLost,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::wide;

    // a GUID converts back to the number it was made from, and two random GUIDs differ
    #[test]
    fn guid_round_trips() {
        for number in [KERNEL_NETWORK, KERNEL_PROCESS, DNS_CLIENT, KERNEL_LOGGER_PROCESS, random_guid()] {
            assert_eq!(guid_number(&GUID::from_u128(number)), number);
        }
        assert_ne!(random_guid(), random_guid());
    }

    // access denied and a taken name have dedicated errors, any other code is passed through
    #[test]
    fn status_codes_map_to_errors() {
        assert_eq!(check("StartTraceW", 0), Ok(()));
        assert_eq!(check("StartTraceW", ERROR_ACCESS_DENIED), Err(Error::AccessDenied));
        assert_eq!(check("StartTraceW", ERROR_ALREADY_EXISTS), Err(Error::NameTaken));
        assert_eq!(check("StartTraceW", 1450), Err(Error::Os { call: "StartTraceW", code: 1450 }));
    }

    // stopping a session that does not exist is not an error, unless access is denied
    #[test]
    fn stop_tolerates_absent_session() {
        let name = format!("etw-typed-test-absent-{}", std::process::id());
        let answer = stop_named(&wide(&name));
        assert!(matches!(answer, Ok(false) | Err(Error::AccessDenied)), "{answer:?}");
    }

    // only a session with command lines uses system logger mode
    #[test]
    fn command_lines_need_system_logger() {
        let plain = SessionConfig::new("etw-typed-test-properties");
        let logger = SessionConfig { command_lines: true, ..plain.clone() };
        let mode = |config| Properties::for_start(config, 7).head.LogFileMode;
        assert_eq!(mode(&plain), EVENT_TRACE_REAL_TIME_MODE);
        assert_eq!(mode(&logger), EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE);
        assert_eq!(Properties::for_start(&plain, 7).head.LogFileNameOffset, 0);
    }
}
