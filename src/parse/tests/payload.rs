use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Default)]
pub struct Payload(Vec<u8>);

impl Payload {
    pub fn u16(self, value: u16) -> Self {
        self.with(&value.to_le_bytes())
    }

    pub fn u32(self, value: u32) -> Self {
        self.with(&value.to_le_bytes())
    }

    pub fn u64(self, value: u64) -> Self {
        self.with(&value.to_le_bytes())
    }

    pub fn port(self, port: u16) -> Self {
        self.with(&port.to_be_bytes())
    }

    pub fn ipv4(self, address: Ipv4Addr) -> Self {
        self.with(&address.octets())
    }

    pub fn ipv6(self, address: Ipv6Addr) -> Self {
        self.with(&address.octets())
    }

    pub fn wide_text(self, text: &str) -> Self {
        let units: Vec<u8> = text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        self.with(&units)
    }

    pub fn narrow_text(self, text: &str) -> Self {
        self.with(text.as_bytes()).with(&[0])
    }

    // `S-1-<authority>-<subs>`
    pub fn sid(self, authority: u8, subs: &[u32]) -> Self {
        let sid = self.with(&[1, subs.len() as u8, 0, 0, 0, 0, 0, authority]);
        subs.iter().fold(sid, |sid, sub| sid.u32(*sub))
    }

    pub fn with(mut self, bytes: &[u8]) -> Self {
        self.0.extend(bytes);
        self
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn without_last(&self, n: usize) -> &[u8] {
        &self.0[..self.0.len() - n]
    }
}
