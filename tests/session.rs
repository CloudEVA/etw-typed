//! Three tests need an elevated terminal: `cargo test --test session -- --ignored --test-threads=1`.
//! They start and stop sessions named `etw-typed-test-<tag>-<pid>`, which see events from the whole PC.
//! After a killed run, `logman stop <name> -ets` removes a leftover session. They also run `cmd.exe` twice,
//! connect over loopback, and look up `example.com` and a name under it. No other test starts a session.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::Command;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use etw_typed::NetKind::{Accept, Connect, Disconnect, Receive, Send};
use etw_typed::Protocol::{Tcp, Udp};
use etw_typed::{
    DnsEvent, DnsKind, Error, Event, NetEvent, NetFlow, NetKind, ProcessEvent, ProcessLine, ProcessStart,
    ProcessStop, Protocol, Session, SessionConfig, Stats,
};

// Windows enables the providers after `start` returns
const PROVIDERS_ON: Duration = Duration::from_millis(1500);
// longer than the one-second flush
const FLUSHED: Duration = Duration::from_secs(3);

fn session_name(tag: &str) -> String {
    format!("etw-typed-test-{tag}-{}", std::process::id())
}

// what a session delivers while `work` runs
fn record(config: SessionConfig, work: impl FnOnce()) -> (Vec<Event>, Stats) {
    let (session, events) = Session::start(config).unwrap();
    let reader = thread::spawn(move || events.iter().collect());
    thread::sleep(PROVIDERS_ON);
    work();
    thread::sleep(FLUSHED);
    assert!(session.stats().alive(), "{:?}", session.stats());
    let stats = session.stop();
    assert!(stats.ended.is_some() && !stats.alive(), "{stats:?}");
    assert_eq!(stats.lost_estimate(), Some(0), "{stats:?}");
    (reader.join().unwrap(), stats)
}

fn process_events(events: &[Event]) -> impl Iterator<Item = &ProcessEvent> {
    events.iter().filter_map(|event| match event {
        Event::Process { event, .. } => Some(&**event),
        _ => None,
    })
}

fn lookups<'a>(events: &'a [Event], name: &str) -> Vec<&'a DnsEvent> {
    let of_name = |event: &'a Event| match event {
        Event::Dns { event, .. } if event.name.eq_ignore_ascii_case(name) => Some(&**event),
        _ => None,
    };
    events.iter().filter_map(of_name).collect()
}

// elevated, a Windows service, or in Performance Log Users
fn may_control_sessions() -> bool {
    let whoami = Command::new("whoami.exe").args(["/groups", "/fo", "csv"]).output().unwrap();
    let groups = String::from_utf8_lossy(&whoami.stdout);
    assert!(groups.contains("S-1-16-"), "no integrity level in {groups}");
    ["S-1-16-12288", "S-1-16-16384", "S-1-5-32-559"].iter().any(|sid| groups.contains(sid))
}

// starting a session without administrator rights is denied, even when it would replace another
#[test]
fn start_without_rights_refused() {
    if may_control_sessions() {
        eprintln!("did not apply: this run may control sessions");
        return;
    }
    for replace_existing in [false, true] {
        let config = SessionConfig { replace_existing, ..SessionConfig::new(session_name("refused")) };
        assert_eq!(Session::start(config).err(), Some(Error::AccessDenied));
    }
}

// a new configuration does not replace an existing session with the same name
#[test]
fn replacing_off_by_default() {
    assert!(!SessionConfig::new(session_name("kept")).replace_existing);
}

// an invalid configuration is rejected before any call to Windows
#[test]
fn invalid_configuration_refused() {
    let right = SessionConfig::new(session_name("configuration"));
    let none = SessionConfig { network: false, process: false, dns: false, ..right.clone() };
    for wrong in [
        SessionConfig { name: String::new(), ..right.clone() },
        SessionConfig { name: "nul\0inside".to_owned(), ..right.clone() },
        SessionConfig { name: "n".repeat(1024), ..right.clone() },
        SessionConfig { channel_capacity: 0, ..right.clone() },
        SessionConfig { buffer_kb: 0, ..right.clone() },
        SessionConfig { buffer_kb: 1025, ..right.clone() },
        SessionConfig { min_buffers: 0, ..right.clone() },
        SessionConfig { min_buffers: 2, max_buffers: 1, ..right.clone() },
        SessionConfig { image_loads: true, process: false, ..right.clone() },
        SessionConfig { command_lines: true, process: false, ..right.clone() },
        none,
    ] {
        let shown = format!("{wrong:?}");
        assert!(matches!(Session::start(wrong), Err(Error::Config(_))), "{shown}");
    }
}

struct Connection {
    client: SocketAddr,
    server: SocketAddr,
    sender: SocketAddr,
    receiver: SocketAddr,
}

const TO_SERVER: usize = 90_000;
const TO_CLIENT: usize = 5_000;
const DATAGRAM: usize = 300;

// one TCP connection and one UDP datagram over loopback
fn connection(host: &str) -> Connection {
    let listener = TcpListener::bind((host, 0)).unwrap();
    let server = listener.local_addr().unwrap();
    let serving = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.read_exact(&mut vec![0; TO_SERVER]).unwrap();
        stream.write_all(&[0; TO_CLIENT]).unwrap();
        // until the client closes
        stream.read_to_end(&mut Vec::new()).unwrap();
    });
    let mut stream = TcpStream::connect(server).unwrap();
    let client = stream.local_addr().unwrap();
    stream.write_all(&vec![0; TO_SERVER]).unwrap();
    stream.read_exact(&mut [0; TO_CLIENT]).unwrap();
    drop(stream);
    serving.join().unwrap();

    let (from, to) = (UdpSocket::bind((host, 0)).unwrap(), UdpSocket::bind((host, 0)).unwrap());
    let (sender, receiver) = (from.local_addr().unwrap(), to.local_addr().unwrap());
    from.send_to(&[0; DATAGRAM], receiver).unwrap();
    to.recv_from(&mut [0; 1024]).unwrap();
    Connection { client, server, sender, receiver }
}

// events arrive for this process's traffic, a child's start and stop, and a DNS lookup
#[test]
#[ignore = "needs administrator rights"]
fn network_process_dns_events_arrive() {
    let me = std::process::id();
    let begun = SystemTime::now();
    // never queried before, so not in any cache
    let host = format!(
        "{}-{}.example.com",
        session_name("lookup"),
        begun.duration_since(UNIX_EPOCH).unwrap().as_nanos()
    );
    let mut connections = Vec::new();
    let mut child_pid = 0;
    let mut answered = Vec::new();
    let (events, _) = record(SessionConfig::new(session_name("events")), || {
        connections = ["127.0.0.1", "::1"].map(connection).into();
        let mut child = Command::new("cmd.exe").args(["/d", "/c", "exit 7"]).spawn().unwrap();
        child_pid = child.id();
        assert_eq!(child.wait().unwrap().code(), Some(7));
        let _ = (host.as_str(), 80).to_socket_addrs();
        answered.extend(("example.com", 80).to_socket_addrs().expect("example.com has an address"));
    });

    let flows: Vec<&NetFlow> = events
        .iter()
        .filter_map(|event| match event {
            Event::Net { time, event: NetEvent::Flow(flow), .. } if flow.pid == me => {
                assert!((begun..SystemTime::now()).contains(time), "{event:?}");
                Some(flow)
            }
            _ => None,
        })
        .collect();
    let of = |protocol: Protocol, kind: NetKind, local: SocketAddr, remote: SocketAddr| {
        let ends = (protocol, kind, local, remote);
        flows
            .iter()
            .filter(move |flow| (flow.protocol, flow.kind, flow.local, flow.remote) == ends)
            .map(|flow| flow.bytes as usize)
            .collect::<Vec<_>>()
    };
    for Connection { client, server, sender, receiver } in connections {
        assert_eq!(of(Tcp, Connect, client, server).len(), 1);
        assert_eq!(of(Tcp, Accept, server, client).len(), 1);
        assert_eq!(of(Tcp, Send, client, server).iter().sum::<usize>(), TO_SERVER);
        assert_eq!(of(Tcp, Receive, server, client).iter().sum::<usize>(), TO_SERVER);
        assert_eq!(of(Tcp, Send, server, client).iter().sum::<usize>(), TO_CLIENT);
        assert_eq!(of(Tcp, Receive, client, server).iter().sum::<usize>(), TO_CLIENT);
        let ends = of(Tcp, Disconnect, client, server).len() + of(Tcp, Disconnect, server, client).len();
        assert!(ends > 0, "the connection to {server} has no end");
        assert_eq!(of(Udp, Send, sender, receiver), [DATAGRAM]);
        assert_eq!(of(Udp, Receive, receiver, sender), [DATAGRAM]);
    }

    let starts: Vec<&ProcessStart> = process_events(&events)
        .filter_map(|event| match event {
            ProcessEvent::Start(start) if start.pid == child_pid => Some(start),
            _ => None,
        })
        .collect();
    let stops: Vec<&ProcessStop> = process_events(&events)
        .filter_map(|event| match event {
            ProcessEvent::Stop(stop) if stop.pid == child_pid => Some(stop),
            _ => None,
        })
        .collect();
    let ([start], [stop]) = (&starts[..], &stops[..]) else { panic!("{starts:?} {stops:?}") };
    let cmd = format!(r"{}\System32\cmd.exe", std::env::var("SystemRoot").unwrap());
    assert!(start.image.eq_ignore_ascii_case(&cmd), "{}", start.image);
    assert_eq!((start.parent_pid, start.elevated), (me, Some(true)));
    assert!(start.integrity_level >= Some(0x3000), "{start:?}");
    assert_eq!((&start.package_full_name, &start.package_app_id), (&None, &None));
    assert_eq!(start.sequence, stop.sequence);
    assert!(start.sequence.is_some() && stop.exit_time > start.create_time);
    assert_eq!(stop.exit_code, 7);
    assert!(stop.image_name.eq_ignore_ascii_case("cmd.exe"), "{stop:?}");
    assert!(stop.commit_peak > 0 && stop.cpu_cycles > Some(0), "{stop:?}");
    assert!(stop.io.is_some() && stop.hard_faults.is_some(), "{stop:?}");

    let of_host = lookups(&events, &host);
    for kind in [DnsKind::QueryStarted, DnsKind::QueryCompleted, DnsKind::Response] {
        assert!(of_host.iter().any(|lookup| lookup.kind == kind), "no {kind:?} for {host}");
    }
    for lookup in of_host {
        assert_eq!(lookup.pid, Some(me), "{lookup:?}");
    }
    let resolved: Vec<IpAddr> = lookups(&events, "example.com")
        .into_iter()
        .filter(|lookup| (lookup.kind, lookup.pid) == (DnsKind::QueryCompleted, Some(me)))
        .flat_map(|lookup| lookup.answers.addresses.iter().copied())
        .collect();
    for address in answered {
        assert!(resolved.contains(&address.ip()), "{address} is not in {resolved:?}");
    }
}

// a taken session name is refused or replaced, and no session is left behind
#[test]
#[ignore = "needs administrator rights"]
fn taken_name_refused_or_replaced() {
    let keeping = SessionConfig::new(session_name("replaced"));
    let replacing = SessionConfig { replace_existing: true, ..keeping.clone() };

    let (first, first_events) = Session::start(keeping.clone()).unwrap();
    assert!(!first.replaced());
    assert_eq!(Session::start(keeping.clone()).err(), Some(Error::NameTaken));
    assert!(first.stats().alive(), "a refused start ended the first session");

    let (second, _second_events) = Session::start(replacing.clone()).unwrap();
    assert!(second.replaced());
    assert!(disconnects(&first_events), "the first session's receiver is still connected");
    let stats = first.stats();
    assert!(stats.session.is_err() && stats.ended.is_some(), "{stats:?}");
    assert_eq!((stats.alive(), stats.lost_estimate()), (false, None));
    drop(first);
    assert!(second.stats().alive(), "the first session's drop ended the second");
    assert!(second.stop().session.is_ok());

    let (third, _third_events) =
        Session::start(keeping.clone()).expect("the second session is gone after its stop");
    // leaves the session running, as a crash would
    std::mem::forget(third);
    assert_eq!(Session::start(keeping).err(), Some(Error::NameTaken));

    let (fourth, _fourth_events) = Session::start(replacing.clone()).unwrap();
    assert!(fourth.replaced());
    drop(fourth);
    let (fifth, _fifth_events) = Session::start(replacing).unwrap();
    assert!(!fifth.replaced(), "the fourth session outlived its drop");
    assert!(fifth.stop().session.is_ok());
}

fn disconnects(events: &Receiver<Event>) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if events.recv_timeout(Duration::from_millis(100)) == Err(RecvTimeoutError::Disconnected) {
            return true;
        }
    }
    false
}

// events arrive for a child's command line and the images it loads
#[test]
#[ignore = "needs administrator rights"]
fn command_line_and_images_arrive() {
    let word = session_name("word");
    let mut child_pid = 0;
    let config = SessionConfig {
        network: false,
        dns: false,
        image_loads: true,
        command_lines: true,
        ..SessionConfig::new(session_name("command-line"))
    };
    let (events, _) = record(config, || {
        let mut child = Command::new("cmd.exe").args(["/d", "/c", "rem", &word]).spawn().unwrap();
        child_pid = child.id();
        child.wait().unwrap();
    });

    let lines: Vec<&ProcessLine> = process_events(&events)
        .filter_map(|event| match event {
            ProcessEvent::CommandLine(line) => Some(line),
            _ => None,
        })
        .collect();
    let of_child: Vec<_> = lines.iter().filter(|line| line.command_line.as_str().contains(&word)).collect();
    let [line] = of_child[..] else { panic!("{of_child:?}") };
    assert_eq!((line.pid, line.parent_pid), (child_pid, std::process::id()));
    assert!(!line.ran_before && line.image_name.eq_ignore_ascii_case("cmd.exe"), "{line:?}");
    assert!(lines.iter().any(|line| line.ran_before && line.pid == std::process::id()));

    let windows = std::env::var("SystemRoot").unwrap().to_ascii_lowercase();
    let loaded_from_windows = |event: &ProcessEvent| {
        matches!(event, ProcessEvent::ImageLoad(image)
            if image.pid == child_pid && image.image.to_ascii_lowercase().starts_with(&windows))
    };
    assert!(process_events(&events).any(loaded_from_windows));
}
