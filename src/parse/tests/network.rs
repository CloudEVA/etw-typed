use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use super::payload::Payload;
use crate::NetKind::{Accept, Connect, Disconnect, Receive, Reconnect, Retransmit, Send};
use crate::Protocol::{Tcp, Udp};
use crate::{Error, NetEvent, NetFailure, NetFlow, NetKind, Protocol, parse};

const HERE: (Ipv4Addr, Ipv6Addr) =
    (Ipv4Addr::new(198, 51, 100, 4), Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 4));
const THERE: (Ipv4Addr, Ipv6Addr) =
    (Ipv4Addr::new(203, 0, 113, 9), Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 9));
const HERE_PORT: u16 = 49_801;
const THERE_PORT: u16 = 8_443;

const EVENTS: [(u16, Protocol, NetKind); 18] = [
    (10, Tcp, Send),
    (11, Tcp, Receive),
    (12, Tcp, Connect),
    (13, Tcp, Disconnect),
    (14, Tcp, Retransmit),
    (15, Tcp, Accept),
    (16, Tcp, Reconnect),
    (26, Tcp, Send),
    (27, Tcp, Receive),
    (28, Tcp, Connect),
    (29, Tcp, Disconnect),
    (30, Tcp, Retransmit),
    (31, Tcp, Accept),
    (32, Tcp, Reconnect),
    (42, Udp, Send),
    (43, Udp, Receive),
    (58, Udp, Send),
    (59, Udp, Receive),
];

fn is_ipv6(id: u16) -> bool {
    matches!(id, 26..=32 | 58 | 59)
}

// PID, size, daddr, saddr, dport, sport, event-specific fields, seqnum, connid
fn payload(id: u16) -> Payload {
    let start = Payload::default().u32(4310).u32(1200);
    // only a UDP receive has the remote end as its source
    let far_source = matches!(id, 43 | 59);
    let (daddr, saddr) = if far_source { (HERE, THERE) } else { (THERE, HERE) };
    let (dport, sport) = if far_source { (HERE_PORT, THERE_PORT) } else { (THERE_PORT, HERE_PORT) };
    let addresses =
        if is_ipv6(id) { start.ipv6(daddr.1).ipv6(saddr.1) } else { start.ipv4(daddr.0).ipv4(saddr.0) };
    let ports = addresses.port(dport).port(sport);
    let particular = match id {
        10 | 26 => ports.u32(501).u32(502),
        12 | 15 | 28 | 31 => ports.u16(1440).u16(1).u16(0).u16(1).u32(64_000).u16(7).u16(7),
        _ => ports,
    };
    particular.u32(31).u32(77)
}

fn flow(id: u16, data: &[u8]) -> NetFlow {
    match parse::network(id, 0, data) {
        Ok(Some(NetEvent::Flow(flow))) => flow,
        other => panic!("event {id}: {other:?}"),
    }
}

// every flow has this PC as its local end, including a UDP receive
#[test]
fn local_address_is_this_pc() {
    for (id, protocol, kind) in EVENTS {
        let (local, remote) = if is_ipv6(id) {
            (SocketAddr::from((HERE.1, HERE_PORT)), SocketAddr::from((THERE.1, THERE_PORT)))
        } else {
            (SocketAddr::from((HERE.0, HERE_PORT)), SocketAddr::from((THERE.0, THERE_PORT)))
        };
        let expected =
            NetFlow { kind, protocol, pid: 4310, bytes: 1200, local, remote, seq: 31, conn_id: 77 };
        assert_eq!(flow(id, payload(id).bytes()), expected, "event {id}");
    }
}

// addresses and ports are read in network byte order
#[test]
fn network_byte_order_used() {
    let data = Payload::default()
        .u32(4310)
        .u32(64)
        .with(&[203, 0, 113, 9])
        .with(&[198, 51, 100, 4])
        .with(&[0x20, 0xFB])
        .with(&[0xC2, 0x89])
        .u32(0)
        .u32(0);
    let flow = flow(42, data.bytes());
    assert_eq!(flow.remote.to_string(), "203.0.113.9:8443");
    assert_eq!(flow.local.to_string(), "198.51.100.4:49801");
}

// an IPv4-mapped IPv6 address is converted to IPv4
#[test]
fn mapped_address_becomes_ipv4() {
    let data = Payload::default()
        .u32(4310)
        .u32(64)
        .ipv6(THERE.0.to_ipv6_mapped())
        .ipv6(Ipv6Addr::LOCALHOST)
        .port(THERE_PORT)
        .port(HERE_PORT)
        .u32(0)
        .u32(0);
    let flow = flow(27, data.bytes());
    assert_eq!(flow.remote.to_string(), "203.0.113.9:8443");
    assert_eq!(flow.local.to_string(), "[::1]:49801");
}

// a failure has its protocol and code
#[test]
fn failure_has_protocol_and_code() {
    let data = Payload::default().u16(2).u16(10_054);
    for (id, protocol) in [(17, Tcp), (49, Udp)] {
        let failure = NetEvent::Failure(NetFailure { protocol, proto: 2, code: 10_054 });
        assert_eq!(parse::network(id, 0, data.bytes()), Ok(Some(failure)));
        let cut = Error::Truncated { event_id: id, version: 0, offset: 2, len: 3 };
        assert_eq!(parse::network(id, 0, data.without_last(1)), Err(cut));
    }
}

// TCP copy events and unknown events are ignored without an error
#[test]
fn copies_and_unknowns_ignored() {
    for id in [18, 34, 0, 1, 19, 33, 44, 60, 1000] {
        assert_eq!(parse::network(id, 0, payload(11).bytes()), Ok(None), "event {id}");
    }
}

// a network event truncated at any point is an error
#[test]
fn truncated_payload_refused() {
    for (id, ..) in EVENTS {
        let whole = payload(id);
        for n in 1..=whole.bytes().len() {
            let answer = parse::network(id, 0, whole.without_last(n));
            assert!(
                matches!(answer, Err(Error::Truncated { event_id, .. }) if event_id == id),
                "event {id} without its last {n}: {answer:?}"
            );
        }
    }
}

// a network event with an unknown version is rejected
#[test]
fn unknown_version_refused() {
    for id in EVENTS.map(|(id, ..)| id).into_iter().chain([17, 49]) {
        let refused = Error::UnknownVersion { event_id: id, version: 1 };
        assert_eq!(parse::network(id, 1, payload(id).bytes()), Err(refused));
    }
}
