mod command_line;
mod dns;
mod network;
mod payload;
mod process;

use super::decode;
use crate::parse;

// no parser panics on random bytes, for known and unknown events and versions
#[test]
fn random_bytes_never_panic() {
    let mut state = 1_u32;
    let mut noise = || {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (state >> 16) as u8
    };
    for len in 0..160 {
        let data: Vec<u8> = (0..len).map(|_| noise()).collect();
        for version in 0..6 {
            for id in 0..64 {
                let _ = parse::network(id, version, &data);
            }
            for id in [3006, 3008, 3020] {
                let _ = parse::dns(id, version, 1, &data);
            }
            for header_32_bit in [false, true] {
                for id in [1, 2, 5, 6] {
                    let _ = parse::process(id, version, header_32_bit, &data);
                }
                for opcode in [1, 3] {
                    let _ = parse::command_line(opcode, version, header_32_bit, &data);
                }
            }
        }
    }
}

// decoded text fits its first buffer exactly and is never reallocated
#[test]
fn decoded_text_never_reallocates() {
    let samples: [&[u16]; 8] = [
        &[],
        &[0x61; 1],
        &[0x61; 301],
        &[0xE9; 301],
        &[0x20AC; 301],
        &[0xD83D, 0xDE00, 0xD83D, 0xDE00, 0xD83D, 0xDE00],
        // unpaired surrogates
        &[0xD800; 301],
        &[0xDC00, 0xD800, 0x61, 0xD800, 0xD83D, 0xDE00, 0xDC00],
    ];
    for units in samples {
        let bytes: Vec<[u8; 2]> = units.iter().map(|unit| unit.to_le_bytes()).collect();
        let text = decode(&bytes);
        assert_eq!(text, String::from_utf16_lossy(units));
        // growing doubles the capacity, and doubling never gives one of these lengths
        assert_eq!(text.capacity(), text.len(), "{units:x?}");
    }
}
