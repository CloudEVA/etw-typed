//! Payload parsers, for events that do not come from a [`Session`](crate::Session). They return `None` for
//! events the library does not cover, and [`Error::UnknownVersion`] for a version with no known layout.
//! Versions insert fields in the middle and can change types, so an older layout would give wrong values.

mod command_line;
mod dns;
mod network;
mod process;
#[cfg(test)]
mod tests;

pub use command_line::parse as command_line;
pub use dns::parse as dns;
pub use network::parse as network;
pub use process::parse as process;

use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::Error;

// the error is the `what` of an `Error::Malformed`
pub(crate) fn system_time(filetime: u64) -> Result<SystemTime, &'static str> {
    const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
    let ticks = filetime.abs_diff(UNIX_EPOCH_TICKS);
    let distance = Duration::new(ticks / 10_000_000, (ticks % 10_000_000) as u32 * 100);
    let time = if filetime < UNIX_EPOCH_TICKS {
        UNIX_EPOCH.checked_sub(distance)
    } else {
        UNIX_EPOCH.checked_add(distance)
    };
    time.ok_or("time out of range")
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    id: u16,
    version: u8,
}

impl<'a> Reader<'a> {
    fn new(id: u16, version: u8, known: RangeInclusive<u8>, data: &'a [u8]) -> Result<Self, Error> {
        if !known.contains(&version) {
            return Err(Error::UnknownVersion { event_id: id, version });
        }
        Ok(Self { data, pos: 0, id, version })
    }

    fn truncated(&self) -> Error {
        Error::Truncated { event_id: self.id, version: self.version, offset: self.pos, len: self.data.len() }
    }

    fn malformed(&self, what: &'static str) -> Error {
        Error::Malformed { event_id: self.id, version: self.version, what }
    }

    fn rest(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let taken = self.rest().get(..n).ok_or_else(|| self.truncated())?;
        self.pos += n;
        Ok(taken)
    }

    fn skip(&mut self, n: usize) -> Result<(), Error> {
        self.take(n).map(drop)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let bytes = *self.rest().first_chunk().ok_or_else(|| self.truncated())?;
        self.pos += N;
        Ok(bytes)
    }

    fn u16(&mut self) -> Result<u16, Error> {
        self.array().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Result<u32, Error> {
        self.array().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Result<u64, Error> {
        self.array().map(u64::from_le_bytes)
    }

    // only Kernel-Network uses network byte order
    fn port(&mut self) -> Result<u16, Error> {
        self.array().map(u16::from_be_bytes)
    }

    fn ipv4(&mut self) -> Result<Ipv4Addr, Error> {
        self.array::<4>().map(Ipv4Addr::from)
    }

    fn ipv6(&mut self) -> Result<Ipv6Addr, Error> {
        self.array::<16>().map(Ipv6Addr::from)
    }

    fn time(&mut self) -> Result<SystemTime, Error> {
        let filetime = self.u64()?;
        system_time(filetime).map_err(|what| self.malformed(what))
    }

    fn pointer(&mut self, header_32_bit: bool) -> Result<u64, Error> {
        if header_32_bit { self.u32().map(u64::from) } else { self.u64() }
    }

    // without its NUL
    fn utf16(&mut self) -> Result<&'a [[u8; 2]], Error> {
        let (units, _) = self.rest().as_chunks::<2>();
        let len = units.iter().position(|unit| *unit == [0, 0]).ok_or_else(|| self.truncated())?;
        self.pos += (len + 1) * 2;
        Ok(&units[..len])
    }

    fn wide_text(&mut self) -> Result<String, Error> {
        self.utf16().map(decode)
    }

    fn narrow_text(&mut self) -> Result<String, Error> {
        let rest = self.rest();
        let len = rest.iter().position(|&byte| byte == 0).ok_or_else(|| self.truncated())?;
        self.pos += len + 1;
        Ok(String::from_utf8_lossy(&rest[..len]).into_owned())
    }

    // returns the last sub-authority, which is the integrity level in a mandatory label
    fn sid(&mut self) -> Result<Option<u32>, Error> {
        let [revision, count] = self.array()?;
        if revision != 1 || count > 15 {
            return Err(self.malformed("account or integrity label is not a SID"));
        }
        self.skip(6)?;
        let mut last = None;
        for _ in 0..count {
            last = Some(self.u32()?);
        }
        Ok(last)
    }
}

// sized up front: a growing string leaves its old buffer behind, and this can be a command line
fn decode(units: &[[u8; 2]]) -> String {
    let chars = || {
        char::decode_utf16(units.iter().map(|unit| u16::from_le_bytes(*unit)))
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
    };
    let mut text = String::with_capacity(chars().map(char::len_utf8).sum());
    text.extend(chars());
    text
}
