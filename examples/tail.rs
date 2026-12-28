//! Prints ten seconds of events, one per line, including the image paths, DNS names and endpoints of every
//! process on the PC. Requires the right to control ETW sessions, which an elevated terminal has. `--replace`
//! first stops a session left behind by a killed run.

use std::env;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use etw_typed::{Error, Event, NetEvent, ProcessEvent, Session, SessionConfig, Stats};

const NAME: &str = "etw-typed-tail";

fn main() -> ExitCode {
    let replace_existing = match env::args().nth(1).as_deref() {
        None => false,
        Some("--replace") => true,
        Some(other) => {
            eprintln!("{other:?}: unknown argument, the only one is --replace");
            return ExitCode::FAILURE;
        }
    };
    match tail(replace_existing) {
        Ok(()) => return ExitCode::SUCCESS,
        Err(Error::NameTaken) => {
            eprintln!(
                "{NAME}: a session has the name, of a copy that still runs or left behind by a killed one"
            );
            eprintln!("--replace stops it, and with it a copy that still runs");
        }
        Err(error) => eprintln!("{error}"),
    }
    ExitCode::FAILURE
}

fn tail(replace_existing: bool) -> Result<(), Error> {
    let config = SessionConfig { replace_existing, ..SessionConfig::new(NAME) };
    let (session, events) = Session::start(config)?;
    let end = Instant::now() + Duration::from_secs(10);
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        let Ok(event) = events.recv_timeout(left) else { break };
        print(&event);
    }
    let stats = session.stop();
    // events Windows still held when the session stopped
    events.iter().for_each(|event| print(&event));
    print_losses(&stats);
    Ok(())
}

fn print(event: &Event) {
    match event {
        Event::Net { event: NetEvent::Flow(flow), .. } => println!(
            "{:?} {:?}, pid {}, {} bytes, local {}, remote {}",
            flow.protocol, flow.kind, flow.pid, flow.bytes, flow.local, flow.remote
        ),
        Event::Net { event: NetEvent::Failure(failure), .. } => {
            println!("{:?} failure, code {}", failure.protocol, failure.code);
        }
        // `{:?}` escapes terminal control characters
        Event::Process { event, .. } => match &**event {
            ProcessEvent::Start(start) => println!("start, pid {}, {:?}", start.pid, start.image),
            ProcessEvent::Stop(stop) => println!("stop, pid {}, exit code {}", stop.pid, stop.exit_code),
            _ => {}
        },
        Event::Dns { event, .. } => println!(
            "DNS {:?}, pid {:?}, {:?}, {:?}",
            event.kind, event.pid, event.name, event.answers.addresses
        ),
        _ => {}
    }
}

fn print_losses(stats: &Stats) {
    match &stats.session {
        Ok(etw) => {
            println!("events not recorded by Windows: {}", etw.events_lost);
            println!("buffers not delivered by Windows: {}", etw.real_time_buffers_lost);
        }
        Err(error) => println!("losses of Windows: unknown, {error}"),
    }
    println!("events dropped on a full channel: {}", stats.dropped_full);
    println!("events not read: {}, of an unknown version: {}", stats.parse_errors, stats.unknown_version);
}
