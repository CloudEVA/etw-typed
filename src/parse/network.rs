use std::net::{IpAddr, SocketAddr};

use super::Reader;
use crate::error::Error;
use crate::event::{NetEvent, NetFailure, NetFlow, NetKind, Protocol};

/// Parses `Microsoft-Windows-Kernel-Network` events.
pub fn parse(id: u16, version: u8, data: &[u8]) -> Result<Option<NetEvent>, Error> {
    use NetKind::{Accept, Connect, Disconnect, Receive, Reconnect, Retransmit, Send};
    use Protocol::{Tcp, Udp};

    let reader = || Reader::new(id, version, 0..=0, data);
    let ipv6 = matches!(id, 26..=32 | 58 | 59);
    let ipv4_id = if ipv6 { id - 16 } else { id };
    let (protocol, kind, skipped) = match ipv4_id {
        10 => (Tcp, Send, 8), // startime, endtime
        11 => (Tcp, Receive, 0),
        12 => (Tcp, Connect, 16), // mss, sackopt, tsopt, wsopt, rcvwin, rcvwinscale, sndwinscale
        13 => (Tcp, Disconnect, 0),
        14 => (Tcp, Retransmit, 0),
        15 => (Tcp, Accept, 16), // as for a connect
        16 => (Tcp, Reconnect, 0),
        42 => (Udp, Send, 0),
        43 => (Udp, Receive, 0),
        17 => return failure(Tcp, reader()?).map(Some),
        49 => return failure(Udp, reader()?).map(Some),
        // includes 18 and 34, TCP copy: they repeat the receive events and would double the byte count
        _ => return Ok(None),
    };

    let mut r = reader()?;
    let pid = r.u32()?;
    let bytes = r.u32()?;
    let (daddr, saddr) = if ipv6 {
        // dual-stack sockets log an IPv4 peer as a mapped address
        (r.ipv6()?.to_canonical(), r.ipv6()?.to_canonical())
    } else {
        (IpAddr::V4(r.ipv4()?), IpAddr::V4(r.ipv4()?))
    };
    let destination = SocketAddr::new(daddr, r.port()?);
    let source = SocketAddr::new(saddr, r.port()?);
    r.skip(skipped)?;
    let seq = r.u32()?;
    let conn_id = r.u32()?;

    // the source is the local end, except in a UDP receive, where it is the sender of the datagram
    let (local, remote) =
        if (protocol, kind) == (Udp, Receive) { (destination, source) } else { (source, destination) };
    Ok(Some(NetEvent::Flow(NetFlow { kind, protocol, pid, bytes, local, remote, seq, conn_id })))
}

fn failure(protocol: Protocol, mut r: Reader<'_>) -> Result<NetEvent, Error> {
    Ok(NetEvent::Failure(NetFailure { protocol, proto: r.u16()?, code: r.u16()? }))
}
