use super::payload::Payload;
use crate::{DnsAnswers, DnsEvent, DnsKind, DnsRecord, Error, parse};

const ASKER: u32 = 4310;
const SERVICE: u32 = 1220;
const NAME: &str = "files.example.com";

fn completed(query_type: u32, results: &str) -> Payload {
    // QueryName, QueryType, QueryOptions, QueryStatus, QueryResults
    Payload::default().wide_text(NAME).u32(query_type).u64(0).u32(0).wide_text(results)
}

fn response(version: u8) -> Payload {
    // QueryName, QueryType, NetworkIndex, InterfaceIndex, Status, QueryResults, ClientPID from v1
    let v0 = Payload::default().wide_text(NAME).u32(28).u32(0).u32(6).u32(9003).wide_text("");
    if version >= 1 { v0.u32(ASKER) } else { v0 }
}

fn event(id: u16, version: u8, header_pid: u32, data: &[u8]) -> DnsEvent {
    match parse::dns(id, version, header_pid, data) {
        Ok(Some(event)) => event,
        other => panic!("event {id} v{version}: {other:?}"),
    }
}

fn answers_to(query_type: u32, results: &str) -> DnsAnswers {
    event(3008, 0, ASKER, completed(query_type, results).bytes()).answers
}

fn answers(results: &str) -> DnsAnswers {
    answers_to(1, results)
}

fn record(record_type: u16, data: &str) -> DnsRecord {
    DnsRecord { record_type, data: data.to_owned() }
}

// a query start shows whether the query goes to the network
#[test]
fn query_start_shows_network_use() {
    // QueryName, QueryType, QueryOptions, ServerList, IsNetworkQuery, NetworkQueryIndex, InterfaceIndex
    let data = Payload::default().wide_text(NAME).u32(1).u64(0).wide_text("192.0.2.53;").u32(1).u32(0).u32(6);
    let expected = DnsEvent {
        kind: DnsKind::QueryStarted,
        pid: Some(ASKER),
        name: NAME.to_owned(),
        query_type: 1,
        status: None,
        interface_index: Some(6),
        network_query: Some(true),
        answers: DnsAnswers::default(),
    };
    // IsAsyncQuery follows and is not read
    assert_eq!(event(3006, 0, ASKER, data.clone().u32(0).bytes()), expected);
    assert!(matches!(parse::dns(3006, 0, ASKER, data.without_last(1)), Err(Error::Truncated { .. })));
}

// a completed query has its status, addresses and aliases
#[test]
fn completed_query_has_answers() {
    let data = completed(1, "type: 5 edge.example.com;::ffff:192.0.2.80;2001:db8::80;");
    let expected = DnsEvent {
        kind: DnsKind::QueryCompleted,
        pid: Some(ASKER),
        name: NAME.to_owned(),
        query_type: 1,
        status: Some(0),
        interface_index: None,
        network_query: None,
        answers: DnsAnswers {
            addresses: vec!["192.0.2.80".parse().unwrap(), "2001:db8::80".parse().unwrap()],
            aliases: vec!["edge.example.com".to_owned()],
            ..Default::default()
        },
    };
    assert_eq!(event(3008, 0, ASKER, data.bytes()), expected);
    assert!(matches!(parse::dns(3008, 0, ASKER, data.without_last(1)), Err(Error::Truncated { .. })));
}

// a response has the pid of the querying process if its version records it, never that of the DNS service
#[test]
fn response_names_asker() {
    let v0 = event(3020, 0, SERVICE, response(0).bytes());
    assert_eq!((v0.kind, v0.pid, v0.query_type), (DnsKind::Response, None, 28));
    assert_eq!((v0.status, v0.interface_index, v0.network_query), (Some(9003), Some(6), None));

    let v1 = event(3020, 1, SERVICE, response(1).bytes());
    assert_eq!(v1, DnsEvent { pid: Some(ASKER), ..v0 });
    // QueryBlob follows and is not read
    assert_eq!(event(3020, 2, SERVICE, response(2).u64(9).bytes()), v1);
    assert!(matches!(parse::dns(3020, 1, SERVICE, response(0).bytes()), Err(Error::Truncated { .. })));
}

// addresses and records after a name server record are not answers
#[test]
fn authority_section_ignored() {
    for authority in ["type: 2 ns.example.com", "type: 6 ns.example.com"] {
        let results =
            format!("198.51.100.7;{authority};type: 5 late.example.com;type: 16 text;::ffff:192.0.2.53;");
        let answers = answers(&results);
        assert_eq!(answers.addresses.len(), 1, "{results}");
        assert!(answers.aliases.is_empty() && answers.records.is_empty(), "{results}");
        assert_eq!((answers.ignored, answers.unparsed), (4, 0), "{results}");
    }
}

// a name server record is an answer if its type was queried
#[test]
fn requested_name_server_kept() {
    let (ns, soa) = (record(2, "ns1.example.com"), record(6, "ns1.example.com"));
    let results = "type: 6 ns1.example.com;type: 2 ns1.example.com;192.0.2.53;";
    for (query_type, records) in [(2, vec![ns]), (6, vec![soa]), (1, vec![])] {
        let ignored = 3 - records.len() as u16;
        let expected = DnsAnswers { records, ignored, ..Default::default() };
        assert_eq!(answers_to(query_type, results), expected, "type {query_type}");
    }
}

// a semicolon inside a record ends its entry
#[test]
fn semicolon_ends_entry() {
    let answers = answers("type: 16 v=example1; k=v; 203.0.113.9;");
    assert_eq!(answers.records, [record(16, "v=example1")]);
    assert_eq!(answers.addresses, ["203.0.113.9".parse::<std::net::IpAddr>().unwrap()]);
    assert_eq!(answers.unparsed, 1);
}

// a record of any other type is kept with its type and text
#[test]
fn other_records_kept() {
    let answers = answers("type:  12 printer.example.com;type: 16 a text; type: 65 ;");
    assert_eq!(answers.records, [record(12, "printer.example.com"), record(16, "a text"), record(65, "")]);
}

// an entry that is neither an address nor a record is counted, and the others are still parsed
#[test]
fn invalid_entries_counted() {
    let answers = answers("no address;type: x;type:;192.0.2.300;type: 70000 y;192.0.2.8");
    assert_eq!(answers.addresses, ["192.0.2.8".parse::<std::net::IpAddr>().unwrap()]);
    assert_eq!(answers.unparsed, 5);
}

// results without entries give no answers and count nothing
#[test]
fn empty_results_give_no_answers() {
    for results in ["", " ; ;"] {
        assert_eq!(answers(results), DnsAnswers::default());
    }
}

// a DNS event with an unknown version is rejected
#[test]
fn unknown_version_refused() {
    for (id, version) in [(3006, 1), (3008, 1), (3020, 3), (3020, u8::MAX)] {
        let answer = parse::dns(id, version, ASKER, response(1).bytes());
        assert_eq!(answer, Err(Error::UnknownVersion { event_id: id, version }));
    }
}

// an unknown DNS event is ignored without an error
#[test]
fn unknown_events_ignored() {
    for id in [0, 3007, 3009, 3019, 3021] {
        assert_eq!(parse::dns(id, 0, ASKER, &[]), Ok(None), "event {id}");
    }
}
