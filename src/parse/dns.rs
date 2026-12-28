use std::net::IpAddr;

use super::Reader;
use crate::error::Error;
use crate::event::{DnsAnswers, DnsEvent, DnsKind, DnsRecord};

/// Parses `Microsoft-Windows-DNS-Client` events. `header_pid` is the pid in the event header: the process
/// that made the query, except in a response, which the DNS service logs.
pub fn parse(id: u16, version: u8, header_pid: u32, data: &[u8]) -> Result<Option<DnsEvent>, Error> {
    let (kind, newest) = match id {
        3006 => (DnsKind::QueryStarted, 0),
        3008 => (DnsKind::QueryCompleted, 0),
        3020 => (DnsKind::Response, 2),
        _ => return Ok(None),
    };
    let mut r = Reader::new(id, version, 0..=newest, data)?;
    let mut event = DnsEvent {
        kind,
        pid: Some(header_pid),
        name: r.wide_text()?,
        query_type: r.u32()?,
        status: None,
        interface_index: None,
        network_query: None,
        answers: DnsAnswers::default(),
    };
    match kind {
        DnsKind::QueryStarted => {
            r.skip(8)?; // QueryOptions
            r.utf16()?; // ServerList
            event.network_query = Some(r.u32()? != 0);
            r.skip(4)?; // NetworkQueryIndex
            event.interface_index = Some(r.u32()?);
        }
        DnsKind::QueryCompleted => {
            r.skip(8)?; // QueryOptions
            event.status = Some(r.u32()?);
            event.answers = answers(event.query_type, &r.wide_text()?);
        }
        DnsKind::Response => {
            r.skip(4)?; // NetworkIndex
            event.interface_index = Some(r.u32()?);
            event.status = Some(r.u32()?);
            event.answers = answers(event.query_type, &r.wide_text()?);
            event.pid = if version >= 1 { Some(r.u32()?) } else { None };
            // QueryBlob, added in version 2, is not read
        }
    }
    Ok(Some(event))
}

// `QueryResults`: entries terminated by `;`, each an address or `type: <number> <data>`
fn answers(query_type: u32, results: &str) -> DnsAnswers {
    const NS: u16 = 2;
    const CNAME: u16 = 5;
    const SOA: u16 = 6;

    let mut answers = DnsAnswers::default();
    let mut of_name_servers = false;
    for entry in results.split(';').map(str::trim).filter(|entry| !entry.is_empty()) {
        if let Some((record_type, data)) = record(entry) {
            of_name_servers |= matches!(record_type, NS | SOA);
            if of_name_servers && u32::from(record_type) != query_type {
                answers.ignored = answers.ignored.saturating_add(1);
            } else if record_type == CNAME {
                answers.aliases.push(data.to_owned());
            } else {
                answers.records.push(DnsRecord { record_type, data: data.to_owned() });
            }
        } else if let Ok(address) = entry.parse::<IpAddr>() {
            if of_name_servers {
                answers.ignored = answers.ignored.saturating_add(1);
            } else {
                answers.addresses.push(address.to_canonical());
            }
        } else {
            answers.unparsed = answers.unparsed.saturating_add(1);
        }
    }
    answers
}

fn record(entry: &str) -> Option<(u16, &str)> {
    let record = entry.strip_prefix("type:")?.trim_start();
    let (number, data) = record.split_once(char::is_whitespace).unwrap_or((record, ""));
    Some((number.parse().ok()?, data.trim()))
}
