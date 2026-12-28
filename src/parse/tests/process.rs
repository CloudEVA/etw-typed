use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::payload::Payload;
use crate::{Error, ImageEvent, IoCounts, ProcessEvent, ProcessStart, ProcessStop, parse};

// one and two billion seconds after the Unix epoch, the second plus 100 ns
const CREATED: u64 = 126_444_736_000_000_000;
const EXITED: u64 = 136_444_736_000_000_001;
const IMAGE: &str = r"\Device\HarddiskVolume9\Tools\sampler.exe";
const PACKAGE: &str = "Example.Sampler_1.2.3_x64__example";

fn created() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_000_000_000)
}

fn exited() -> SystemTime {
    UNIX_EPOCH + Duration::new(2_000_000_000, 100)
}

fn if_from(version: u8, first: u8, payload: Payload, add: impl Fn(Payload) -> Payload) -> Payload {
    if version >= first { add(payload) } else { payload }
}

fn start_payload(v: u8) -> Payload {
    let p = Payload::default().u32(4310);
    let p = if_from(v, 3, p, |p| p.u64(9001)).u64(CREATED).u32(4300);
    let p = if_from(v, 3, p, |p| p.u64(9000)).u32(2);
    let p = if_from(v, 1, p, |p| p.u32(0x20));
    let p = if_from(v, 3, p, |p| p.u32(3).u32(1).sid(16, &[0x3000])).wide_text(IMAGE);
    let p = if_from(v, 2, p, |p| p.u32(11).u32(12).wide_text(PACKAGE).wide_text("Sampler"));
    if_from(v, 4, p, |p| p.u32(13))
}

fn stop_payload(v: u8) -> Payload {
    let p = Payload::default().u32(4310);
    let p = if_from(v, 2, p, |p| p.u64(9001)).u64(CREATED).u64(EXITED);
    let p = p.u32(7).u32(3).u32(58).u64(4096).u64(8192);
    if_from(v, 1, p, |p| p.u64(600_000).u32(1).u32(2).u32(3).u32(4).u32(5)).narrow_text("sampler.exe")
}

fn start(version: u8, data: &[u8]) -> ProcessStart {
    match parse::process(1, version, false, data) {
        Ok(Some(ProcessEvent::Start(start))) => start,
        other => panic!("v{version}: {other:?}"),
    }
}

fn stop(version: u8, data: &[u8]) -> ProcessStop {
    match parse::process(2, version, false, data) {
        Ok(Some(ProcessEvent::Stop(stop))) => stop,
        other => panic!("v{version}: {other:?}"),
    }
}

// a process start has the fields of its version, and None for the others
#[test]
fn start_fields_match_version() {
    let v3 = ProcessStart {
        pid: 4310,
        sequence: Some(9001),
        parent_pid: 4300,
        parent_sequence: Some(9000),
        create_time: created(),
        session_id: 2,
        flags: Some(0x20),
        token_elevation_type: Some(3),
        elevated: Some(true),
        integrity_level: Some(0x3000),
        image: IMAGE.to_owned(),
        package_full_name: Some(PACKAGE.to_owned()),
        package_app_id: Some("Sampler".to_owned()),
    };
    let v2 = ProcessStart {
        sequence: None,
        parent_sequence: None,
        token_elevation_type: None,
        elevated: None,
        integrity_level: None,
        ..v3.clone()
    };
    let v1 = ProcessStart { package_full_name: None, package_app_id: None, ..v2.clone() };
    let v0 = ProcessStart { flags: None, ..v1.clone() };
    for (version, expected) in [(0, v0), (1, v1), (2, v2), (3, v3.clone()), (4, v3)] {
        assert_eq!(start(version, start_payload(version).bytes()), expected, "v{version}");
    }
}

// a process stop has the fields of its version, and None for the others
#[test]
fn exit_details_match_version() {
    let v2 = ProcessStop {
        pid: 4310,
        sequence: Some(9001),
        create_time: created(),
        exit_time: exited(),
        exit_code: 7,
        handle_count: 58,
        commit_peak: 8192,
        cpu_cycles: Some(600_000),
        io: Some(IoCounts { read_ops: 1, write_ops: 2, read_kb: 3, write_kb: 4 }),
        hard_faults: Some(5),
        image_name: "sampler.exe".to_owned(),
    };
    let v1 = ProcessStop { sequence: None, ..v2.clone() };
    let v0 = ProcessStop { cpu_cycles: None, io: None, hard_faults: None, ..v1.clone() };
    for (version, expected) in [(0, v0), (1, v1), (2, v2)] {
        assert_eq!(stop(version, stop_payload(version).bytes()), expected, "v{version}");
    }
}

// an empty package name or app id is None
#[test]
fn empty_package_name_is_none() {
    let data = Payload::default()
        .u32(4310)
        .u64(CREATED)
        .u32(4300)
        .u32(2)
        .u32(0)
        .wide_text(IMAGE)
        .u64(0)
        .wide_text("")
        .wide_text("");
    let start = start(2, data.bytes());
    assert_eq!((start.package_full_name, start.package_app_id), (None, None));
}

// an image load or unload is parsed with the pointer size from its header
#[test]
fn image_event_follows_pointer_size() {
    let image = ImageEvent {
        pid: 4310,
        base: 0x5000_0000,
        size: 0x6000,
        checksum: 21,
        time_date_stamp: 22,
        image: IMAGE.to_owned(),
    };
    let wide = Payload::default().u64(0x5000_0000).u64(0x6000).u32(4310).u32(21).u32(22).u64(0);
    let narrow = Payload::default().u32(0x5000_0000).u32(0x6000).u32(4310).u32(21).u32(22).u32(0);
    for (header_32_bit, payload) in [(false, wide), (true, narrow)] {
        let data = payload.wide_text(IMAGE);
        let parsed = |id| parse::process(id, 0, header_32_bit, data.bytes());
        assert_eq!(parsed(5), Ok(Some(ProcessEvent::ImageLoad(image.clone()))));
        assert_eq!(parsed(6), Ok(Some(ProcessEvent::ImageUnload(image.clone()))));
        let cut = parse::process(5, 0, header_32_bit, data.without_last(1));
        assert!(matches!(cut, Err(Error::Truncated { event_id: 5, .. })), "{cut:?}");
    }
}

// a time before 1970 is kept, and one out of range is malformed
#[test]
fn time_range_checked() {
    let with_time = |time| Payload::default().u32(4310).u64(time).u32(4300).u32(2).wide_text(IMAGE);
    let first = start(0, with_time(0).bytes()).create_time;
    assert_eq!(UNIX_EPOCH.duration_since(first).unwrap(), Duration::from_secs(11_644_473_600));

    let out_of_range = Error::Malformed { event_id: 1, version: 0, what: "time out of range" };
    assert_eq!(parse::process(1, 0, false, with_time(u64::MAX).bytes()), Err(out_of_range));
}

// an integrity label that is not a SID is malformed
#[test]
fn invalid_integrity_label_refused() {
    let until_label =
        Payload::default().u32(4310).u64(9001).u64(CREATED).u32(4300).u64(9000).u32(2).u32(0).u32(3).u32(1);
    for label in [[7, 1], [1, 16]] {
        let answer = parse::process(1, 3, false, until_label.clone().with(&label).bytes());
        assert!(matches!(answer, Err(Error::Malformed { event_id: 1, version: 3, .. })), "{answer:?}");
    }
}

// a process start or stop truncated at any point is an error
#[test]
fn truncated_payload_refused() {
    let starts = (0..=4).map(|v| (1, v, start_payload(v)));
    let stops = (0..=2).map(|v| (2, v, stop_payload(v)));
    for (id, version, whole) in starts.chain(stops) {
        // SecurityMitigations, the last field of a start v4, is not read
        let unread = if (id, version) == (1, 4) { 4 } else { 0 };
        for n in unread + 1..=whole.bytes().len() {
            let answer = parse::process(id, version, false, whole.without_last(n));
            assert!(
                matches!(answer, Err(Error::Truncated { event_id, .. }) if event_id == id),
                "event {id} v{version} without its last {n}: {answer:?}"
            );
        }
    }
}

// a process event with an unknown version is rejected
#[test]
fn unknown_version_refused() {
    let data = start_payload(4);
    for (id, version) in [(1, 5), (1, u8::MAX), (2, 3), (5, 1), (6, 1)] {
        let answer = parse::process(id, version, false, data.bytes());
        assert_eq!(answer, Err(Error::UnknownVersion { event_id: id, version }));
    }
}

// an unknown process event is ignored without an error
#[test]
fn unknown_events_ignored() {
    for id in [0, 3, 4, 7, 15] {
        assert_eq!(parse::process(id, 0, false, &[]), Ok(None), "event {id}");
    }
}
