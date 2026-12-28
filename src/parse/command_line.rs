use super::Reader;
use crate::error::Error;
use crate::event::{CommandLine, ProcessEvent, ProcessLine};

const START: u8 = 1;
const RAN_BEFORE: u8 = 3;

/// Parses the kernel's `Process_TypeGroup1` events, which come from a system logger session. The header's
/// opcode identifies the event, and errors report it as the event id.
pub fn parse(
    opcode: u8,
    version: u8,
    header_32_bit: bool,
    data: &[u8],
) -> Result<Option<ProcessEvent>, Error> {
    if !matches!(opcode, START | RAN_BEFORE) {
        return Ok(None);
    }
    // older versions predate Windows 8
    let mut r = Reader::new(opcode.into(), version, 3..=4, data)?;
    r.pointer(header_32_bit)?; // UniqueProcessKey
    let pid = r.u32()?;
    let parent_pid = r.u32()?;
    r.skip(8)?; // SessionId, ExitStatus
    r.pointer(header_32_bit)?; // DirectoryTableBase
    if version >= 4 {
        r.skip(4)?; // Flags
    }
    // the account is a TOKEN_USER and its SID, or four zero bytes
    if r.rest().starts_with(&[0; 4]) {
        r.skip(4)?;
    } else {
        r.pointer(header_32_bit)?;
        r.pointer(header_32_bit)?;
        r.sid()?;
    }
    let image_name = r.narrow_text()?;
    let command_line = CommandLine::new(r.wide_text()?);
    Ok(Some(ProcessEvent::CommandLine(ProcessLine {
        pid,
        parent_pid,
        ran_before: opcode == RAN_BEFORE,
        image_name,
        command_line,
    })))
}
