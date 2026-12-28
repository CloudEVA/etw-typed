//! No payload may make a parser panic: `cargo +nightly fuzz run parse`. On Windows the address sanitizer's
//! DLL from the MSVC tools has to be on the path.

#![no_main]

use etw_typed::parse;
use libfuzzer_sys::fuzz_target;

// the first four bytes choose the parser, the version, the pointer width and the event id
fuzz_target!(|input: &[u8]| {
    let Some((head, data)) = input.split_first_chunk::<4>() else { return };
    let [which, flags, id_low, id_high] = *head;
    let id = u16::from_le_bytes([id_low, id_high]);
    let version = flags & 0x07;
    let header_32_bit = flags & 0x08 != 0;
    match which % 4 {
        0 => drop(parse::network(id, version, data)),
        1 => drop(parse::process(id, version, header_32_bit, data)),
        2 => drop(parse::dns(id, version, u32::from(flags), data)),
        _ => drop(parse::command_line(id_low, version, header_32_bit, data)),
    }
});
