use super::Reader;
use crate::error::Error;
use crate::event::{ImageEvent, IoCounts, ProcessEvent, ProcessStart, ProcessStop};

/// Parses `Microsoft-Windows-Kernel-Process` events. `header_32_bit` is `EVENT_HEADER_FLAG_32_BIT_HEADER`,
/// which sets the pointer size in image events.
pub fn parse(id: u16, version: u8, header_32_bit: bool, data: &[u8]) -> Result<Option<ProcessEvent>, Error> {
    let reader = |newest| Reader::new(id, version, 0..=newest, data);
    Ok(Some(match id {
        1 => ProcessEvent::Start(start(reader(4)?)?),
        2 => ProcessEvent::Stop(stop(reader(2)?)?),
        5 => ProcessEvent::ImageLoad(image(reader(0)?, header_32_bit)?),
        6 => ProcessEvent::ImageUnload(image(reader(0)?, header_32_bit)?),
        _ => return Ok(None),
    }))
}

fn start(mut r: Reader<'_>) -> Result<ProcessStart, Error> {
    let v = r.version;
    let pid = r.u32()?;
    let sequence = if v >= 3 { Some(r.u64()?) } else { None };
    let create_time = r.time()?;
    let parent_pid = r.u32()?;
    let parent_sequence = if v >= 3 { Some(r.u64()?) } else { None };
    let session_id = r.u32()?;
    let flags = if v >= 1 { Some(r.u32()?) } else { None };
    let (token_elevation_type, elevated, integrity_level) =
        if v >= 3 { (Some(r.u32()?), Some(r.u32()? != 0), r.sid()?) } else { (None, None, None) };
    let image = r.wide_text()?;
    let (package_full_name, package_app_id) = if v >= 2 {
        r.skip(8)?; // ImageChecksum, TimeDateStamp
        (non_empty(r.wide_text()?), non_empty(r.wide_text()?))
    } else {
        (None, None)
    };
    Ok(ProcessStart {
        pid,
        sequence,
        parent_pid,
        parent_sequence,
        create_time,
        session_id,
        flags,
        token_elevation_type,
        elevated,
        integrity_level,
        image,
        package_full_name,
        package_app_id,
    })
}

fn stop(mut r: Reader<'_>) -> Result<ProcessStop, Error> {
    let v = r.version;
    let pid = r.u32()?;
    let sequence = if v >= 2 { Some(r.u64()?) } else { None };
    let create_time = r.time()?;
    let exit_time = r.time()?;
    let exit_code = r.u32()?;
    r.skip(4)?; // TokenElevationType
    let handle_count = r.u32()?;
    r.skip(8)?; // CommitCharge
    let commit_peak = r.u64()?;
    let (cpu_cycles, io, hard_faults) = if v >= 1 {
        let cycles = r.u64()?;
        let io = IoCounts { read_ops: r.u32()?, write_ops: r.u32()?, read_kb: r.u32()?, write_kb: r.u32()? };
        (Some(cycles), Some(io), Some(r.u32()?))
    } else {
        (None, None, None)
    };
    let image_name = r.narrow_text()?;
    Ok(ProcessStop {
        pid,
        sequence,
        create_time,
        exit_time,
        exit_code,
        handle_count,
        commit_peak,
        cpu_cycles,
        io,
        hard_faults,
        image_name,
    })
}

fn image(mut r: Reader<'_>, header_32_bit: bool) -> Result<ImageEvent, Error> {
    let base = r.pointer(header_32_bit)?;
    let size = r.pointer(header_32_bit)?;
    let pid = r.u32()?;
    let checksum = r.u32()?;
    let time_date_stamp = r.u32()?;
    r.pointer(header_32_bit)?; // DefaultBase
    let image = r.wide_text()?;
    Ok(ImageEvent { pid, base, size, checksum, time_date_stamp, image })
}

fn non_empty(text: String) -> Option<String> {
    (!text.is_empty()).then_some(text)
}
