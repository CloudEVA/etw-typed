use super::payload::Payload;
use crate::{Error, ProcessEvent, ProcessLine, parse};

const START: u8 = 1;
const RAN_BEFORE: u8 = 3;
const LINE: &str = "\"D:\\Tools\\sampler.exe\" --token not-a-secret --name \u{e9}\u{20ac}";

fn pointer(payload: Payload, header_32_bit: bool, value: u32) -> Payload {
    if header_32_bit { payload.u32(value) } else { payload.u64(value.into()) }
}

// UniqueProcessKey, ProcessId, ParentId, SessionId, ExitStatus, DirectoryTableBase, Flags from v4, UserSID,
// ImageFileName, CommandLine
fn payload(version: u8, header_32_bit: bool, account: bool) -> Payload {
    let p = pointer(Payload::default(), header_32_bit, 0x7001).u32(4310).u32(4300).u32(2).u32(0);
    let p = pointer(p, header_32_bit, 0x7002);
    let p = if version >= 4 { p.u32(0) } else { p };
    let p = if account {
        let user = pointer(pointer(p, header_32_bit, 0x7003), header_32_bit, 0);
        user.sid(5, &[21, 101, 102, 103, 1001])
    } else {
        p.u32(0)
    };
    p.narrow_text("sampler.exe").wide_text(LINE)
}

fn line(opcode: u8, version: u8, header_32_bit: bool, data: &[u8]) -> ProcessLine {
    match parse::command_line(opcode, version, header_32_bit, data) {
        Ok(Some(ProcessEvent::CommandLine(line))) => line,
        other => panic!("opcode {opcode} v{version}: {other:?}"),
    }
}

// a command line is parsed from every layout: both versions, 32-bit and 64-bit, with and without an account
#[test]
fn every_layout_parsed() {
    for version in [3, 4] {
        for header_32_bit in [false, true] {
            for account in [false, true] {
                let data = payload(version, header_32_bit, account);
                let started = line(START, version, header_32_bit, data.bytes());
                assert_eq!((started.pid, started.parent_pid, started.ran_before), (4310, 4300, false));
                assert_eq!(started.image_name, "sampler.exe");
                assert_eq!(started.command_line.as_str(), LINE);

                let running = line(RAN_BEFORE, version, header_32_bit, data.bytes());
                assert_eq!(running, ProcessLine { ran_before: true, ..started });
            }
        }
    }
}

// debug output shows the length of a command line, not its text
#[test]
fn debug_hides_command_line() {
    let line = line(START, 4, false, payload(4, false, true).bytes());
    let shown = format!("{line:?} {:?}", ProcessEvent::CommandLine(line.clone()));
    assert!(!shown.contains("not-a-secret") && !shown.contains("Tools"), "{shown}");
    assert!(shown.contains(&format!("CommandLine({} bytes)", LINE.len())), "{shown}");
}

// a command line event truncated at any point is an error
#[test]
fn truncated_payload_refused() {
    for version in [3, 4] {
        for account in [false, true] {
            let whole = payload(version, false, account);
            for n in 1..=whole.bytes().len() {
                let answer = parse::command_line(START, version, false, whole.without_last(n));
                assert!(
                    matches!(answer, Err(Error::Truncated { event_id: 1, .. })),
                    "v{version} without its last {n}: {answer:?}"
                );
            }
        }
    }
}

// a command line event with an unknown version is rejected
#[test]
fn unknown_version_refused() {
    for version in [0, 2, 5, u8::MAX] {
        let answer = parse::command_line(START, version, false, payload(version, false, true).bytes());
        assert_eq!(answer, Err(Error::UnknownVersion { event_id: 1, version }));
    }
}

// opcodes other than a start or an already running process are ignored without an error
#[test]
fn other_opcodes_ignored() {
    for opcode in [0, 2, 4, 39] {
        assert_eq!(parse::command_line(opcode, 4, false, &[]), Ok(None), "opcode {opcode}");
    }
}
