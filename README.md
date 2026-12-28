# etw-typed

Typed Kernel-Network, Kernel-Process and DNS-Client events from a single real-time ETW session, delivered over a bounded channel.

64-bit Windows only.

```sh
cargo add etw-typed
```

Starting a session requires the right to control ETW sessions, which an elevated terminal has. A live session sees the image paths, DNS names and endpoints of every process on the PC. This example only counts events and prints none of that. `examples/tail.rs` prints every event.

```rust,no_run
use std::time::{Duration, Instant};

use etw_typed::{Event, Session, SessionConfig};

fn main() -> Result<(), etw_typed::Error> {
    let (session, events) = Session::start(SessionConfig::new("example-session"))?;
    let (mut network, mut process, mut dns) = (0, 0, 0);
    let end = Instant::now() + Duration::from_secs(5);
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        let Ok(event) = events.recv_timeout(left) else { break };
        match event {
            Event::Net { .. } => network += 1,
            Event::Process { .. } => process += 1,
            Event::Dns { .. } => dns += 1,
            _ => {}
        }
    }
    println!("events: {network} network, {process} process, {dns} DNS");
    println!("{:?}", session.stop());
    Ok(())
}
```

## Limits

### Rights and sessions

- **Rights**: according to Microsoft's documentation, administrators, members of Performance Log Users, and services running as LocalSystem, LocalService or NetworkService can control an ETW session. For anyone else, `start` fails with `Error::AccessDenied`. `command_lines` requires more, see below. Only an elevated administrator account has been tested.
- **Sessions per provider**: Windows allows at most eight, and security products use the same three providers. If all eight are taken, `start` fails with `Error::Os` and code 1450.
- **Session names**: ETW session names are unique on the PC. If the name is taken, `start` fails with `Error::NameTaken`, because the session may belong to another program.
- **Leftover sessions**: a session outlives a crash of the program that started it. If no other program uses the name, set `SessionConfig::replace_existing`, and `start` stops the old session first.

### Loss and timing

- **Startup**: `start` returns before Windows has enabled the providers. Short-lived activity right after it can be missed, and no counter shows it.
- **Full channel**: new events are dropped, because the reader thread does not wait for the receiver. `Stats::dropped_full` counts them.
- **Full ETW buffers**: ETW drops events when its buffers are full and does not say which. `Stats::session` holds the number of events not recorded and buffers not delivered, or an error if the session could not be queried.
- **Total loss**: there is no exact number, because a lost buffer can hold many events. `Stats::lost_estimate` adds up all counters and counts each lost buffer as one event, so the real number can be higher.
- **Newer event versions**: a new version can insert fields anywhere and change their types. An event whose version has no known layout is rejected, not parsed with an older layout. `Stats::unknown_version` counts these. `Stats::parse_errors` counts events that do not match the layout of their own version.
- **Delay**: events arrive a second or two late, because Windows delivers partly filled buffers once a second.
- **Stopping**: `stop` waits up to five seconds for the events Windows still holds. Closing the trace after that can take longer.

### Command lines

- **System logger session**: `command_lines` needs one. Only administrators, LocalSystem and accounts that were granted the right can start it, and for anyone else `start` fails with `Error::AccessDenied`. Windows allows at most eight, and `start` fails if all are taken.
- **Privacy**: the command line in an event and every clone of it are zeroed on drop, including when a full channel drops the event. ETW's own buffers, a payload passed to `parse::command_line`, and anything copied out of `CommandLine::as_str` are not zeroed.

### DNS

- **Coverage**: only queries made through the Windows DNS client. A program with its own resolver, such as a browser using DNS over HTTPS, bypasses it.
- **Addresses of other names**: answers can include the addresses of name servers or of the hosts in MX and SRV records. Windows lists the authority and additional records after the answers and does not always mark where they start. From the first NS or SOA record on, addresses and records are dropped and counted in `DnsAnswers::ignored`, except records of the queried type. Without an NS or SOA record, the extra addresses end up in `DnsAnswers::addresses`.
- **Semicolons**: Windows ends each entry with `;`, so a `;` inside a record, such as a TXT record, ends the entry early. The rest is parsed as separate entries, which lets the owner of the domain inject an address.

### Other

- **Virtual machines**: their traffic goes through a virtual switch, not through a socket on the host, so it produces no events.
- **Image paths**: a path on a volume without a drive letter stays an NT path. Drive letters are cached for five seconds, so a path can show an old letter for that long after a change.

## License

Licensed under either of MIT or Apache-2.0.
