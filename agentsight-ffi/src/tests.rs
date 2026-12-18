use super::*;
use std::ffi::CStr;

static NEXT_TEST_DIR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct TestDir(std::path::PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let sequence = NEXT_TEST_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "agentsight-ffi-{label}-{}-{sequence}",
            std::process::id()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn config(&self, name: &str, contents: impl AsRef<[u8]>) -> CString {
        let path = self.0.join(name);
        std::fs::write(&path, contents).unwrap();
        CString::new(path.to_str().unwrap()).unwrap()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

const EVENT_NAMES: [&str; 9] = [
    "AGENTSIGHT_SELECT_FILE_OPEN",
    "AGENTSIGHT_SELECT_FILE_WRITE",
    "AGENTSIGHT_SELECT_FILE_RENAME",
    "AGENTSIGHT_SELECT_PROCESS_EXEC",
    "AGENTSIGHT_SELECT_FILE_DELETE",
    "AGENTSIGHT_SELECT_DIR_CREATE",
    "AGENTSIGHT_SELECT_DIR_DELETE",
    "AGENTSIGHT_SELECT_FILE_TRUNCATE",
    "AGENTSIGHT_SELECT_FILE_READ",
];

fn selection_json(mask: u64) -> String {
    assert_ne!(mask, 0);
    let events = EVENT_NAMES
        .iter()
        .enumerate()
        .filter(|(index, _)| mask & (1 << index) != 0)
        .map(|(_, name)| format!("\"{name}\":[]"))
        .collect::<Vec<_>>()
        .join(",");
    format!("{{\"events\":{{{events}}}}}")
}

fn set_json(h: *mut AgentsightHandle, json: &str) -> i32 {
    let dir = TestDir::new("config");
    let path = dir.config("config.json", json);
    unsafe { agentsight_set_config(h, path.as_ptr()) }
}

fn configure(h: *mut AgentsightHandle, json: &str) {
    assert_eq!(set_json(h, json), 0);
}

fn selected_config(h: *mut AgentsightHandle, mask: u64) {
    configure(h, &selection_json(mask));
}

fn config_snapshot(h: *mut AgentsightHandle) -> (usize, usize, u32, u64, CString) {
    unsafe {
        let life = lock(&(*h).lifecycle);
        let config = life.config.as_ref().unwrap();
        (
            config.capacity,
            config.bytes,
            config.interval_ms,
            config.event_mask,
            config.procfs_root.clone(),
        )
    }
}

fn handle() -> *mut AgentsightHandle {
    let mut h = ptr::null_mut();
    assert_eq!(unsafe { agentsight_init(&mut h) }, 0);
    h
}

fn evidence() -> Vec<u8> {
    br#"{"event":"FILE_WRITE","timestamp":110,"pid":12,"tid":13,"agentsight_trace_flags":1,"agentsight_trace_id":"12345678901234567890123456789012","agentsight_parent_span_id":"abcdef1234567890","agentsight_correlation_source":"task","filepath":"/test","count":2,"total_bytes":99}"#.to_vec()
}

fn anchor(s: &Shared) {
    receive(
        s,
        0,
        br#"{"event":"CLOCK_SYNC","mono_ns":100,"wall_time_ns":1000}"#,
    );
}

#[test]
fn aggregate_timing_schema_preserves_two_durations() {
    unsafe {
        let h = handle();
        anchor(&(*h).shared);
        let mut value: serde_json::Value = serde_json::from_slice(&evidence()).unwrap();
        value["timestamp"] = 110.into();
        value["aggregated"] = true.into();
        value["first_timestamp_ns"] = 110.into();
        value["last_timestamp_ns"] = 240.into();
        value["duration_ns"] = 130.into();
        value["elapsed_time_with_gaps_ns"] = 130.into();
        value["syscall_time_sum_ns"] = 30.into();
        value["max_syscall_duration_ns"] = 20.into();
        value["timing_complete"] = true.into();
        value["timed_count"] = 2.into();
        receive(&(*h).shared, 0, &serde_json::to_vec(&value).unwrap());
        let mut event = ptr::null_mut();
        assert_eq!(agentsight_poll_events(h, &mut event, 1), 1);
        assert_eq!((*event).schema_version, 3);
        assert_eq!((*event).timestamp_ns, 110);
        assert_eq!((*event).wall_time_ns, 1010);
        assert_eq!((*event).duration_ns, 130);
        let payload: serde_json::Value =
            serde_json::from_slice(CStr::from_ptr((*event).payload_json).to_bytes()).unwrap();
        assert_eq!(payload["elapsed_time_with_gaps_ns"], 130);
        assert_eq!(payload["syscall_time_sum_ns"], 30);
        assert_eq!(payload["max_syscall_duration_ns"], 20);
        agentsight_free_event(event);
        assert_eq!(agentsight_free(h), 0);
    }
}

#[test]
fn lifecycle_validation() {
    unsafe {
        assert_eq!(agentsight_init(ptr::null_mut()), -libc::EINVAL);
        assert_eq!(agentsight_start(ptr::null_mut()), -libc::EINVAL);
        let h = handle();
        assert_eq!(agentsight_start(h), -libc::EINVAL);
        let mut message = [0 as c_char; 256];
        assert_eq!(
            agentsight_get_last_error(h, message.as_mut_ptr(), message.len()),
            0
        );
        assert!(
            CStr::from_ptr(message.as_ptr())
                .to_str()
                .unwrap()
                .contains("set_config")
        );
        assert_eq!(agentsight_set_config(h, ptr::null()), -libc::EINVAL);
        assert_eq!(agentsight_stop(h), 0);
        assert_eq!(agentsight_stop(h), 0);
        assert_eq!(agentsight_free(h), 0);
        assert_eq!(agentsight_free(ptr::null_mut()), 0);
        agentsight_free_event(ptr::null_mut());
    }
}

#[test]
fn event_ownership_and_snapshot() {
    unsafe {
        let h = handle();
        anchor(&(*h).shared);
        receive(&(*h).shared, 0, &evidence());
        let mut event = ptr::null_mut();
        assert_eq!(agentsight_poll_events(h, &mut event, 1), 1);
        assert_eq!((*event).wall_time_ns, 1010);
        assert!((*event).resource_id.is_null());
        assert!((*event).resource_type.is_null());
        assert_eq!(
            (*event).trace_id,
            hex_id::<16>(Some("12345678901234567890123456789012")).unwrap()
        );
        assert_eq!(
            (*event).parent_span_id,
            hex_id::<8>(Some("abcdef1234567890")).unwrap()
        );
        assert_eq!(agentsight_free(h), 0);
        // Returned events own their bytes independently from the instance.
        assert!(
            CStr::from_ptr((*event).payload_json)
                .to_str()
                .unwrap()
                .contains("/test")
        );
        agentsight_free_event(event);
    }
}

#[test]
fn resource_snapshot_survives_worker_replacement_and_handle_free() {
    unsafe {
        let h = handle();
        let s = &(*h).shared;
        anchor(s);
        for id in [b"old", b"new"] {
            let mut raw = WorkerResource {
                id: [0; 257],
                kind: [0; 65],
            };
            raw.id[..3].copy_from_slice(id);
            raw.kind[..5].copy_from_slice(b"agent");
            lock(&s.data).resource = Some(Arc::new(raw));
            receive(s, 0, &evidence());
        }
        lock(&s.data).resource = None;
        receive(s, 0, &evidence());
        let mut events = [ptr::null_mut(); 3];
        assert_eq!(agentsight_poll_events(h, events.as_mut_ptr(), 3), 3);
        assert_eq!(agentsight_free(h), 0);
        for (event, id) in events.into_iter().zip(["old", "new", ""]) {
            assert_eq!((*event).struct_size as usize, size_of::<AgentsightEvent>());
            assert_eq!(CStr::from_ptr((*event).payload_json).to_bytes(), evidence());
            if id.is_empty() {
                assert!((*event).resource_id.is_null());
                assert!((*event).resource_type.is_null());
            } else {
                assert_eq!(CStr::from_ptr((*event).resource_id).to_bytes(), id.as_bytes());
                assert_eq!(CStr::from_ptr((*event).resource_type).to_bytes(), b"agent");
            }
            agentsight_free_event(event);
        }
    }
    assert!(resource_ptr(b"\xff\0").is_null());
    assert!(resource_ptr(b"missing terminator").is_null());
    assert!(resource_ptr(b"\0").is_null());
}

#[test]
fn bounded_queue_and_partial_read_rearms_eventfd() {
    unsafe {
        let h = handle();
        let s = &(*h).shared;
        lock(&s.data).capacity = 2;
        anchor(s);
        for _ in 0..3 {
            receive(s, 0, &evidence());
        }
        let mut stats = AgentsightStats::default();
        assert_eq!(
            agentsight_get_stats(h, &mut stats, size_of::<AgentsightStats>()),
            0
        );
        assert_eq!(stats.enqueued_events, 2);
        assert_eq!(stats.queue_dropped_events, 1);
        let mut pollfd = libc::pollfd {
            fd: agentsight_get_eventfd(h),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(libc::poll(&mut pollfd, 1, 0), 1);
        let mut event = ptr::null_mut();
        assert_eq!(agentsight_poll_events(h, &mut event, 1), 1);
        agentsight_free_event(event);
        assert_eq!(libc::poll(&mut pollfd, 1, 0), 1);
        assert_eq!(agentsight_poll_events(h, &mut event, 1), 1);
        agentsight_free_event(event);
        assert_eq!(libc::poll(&mut pollfd, 1, 0), 0);
        assert_eq!(agentsight_poll_events(h, &mut event, 1), 0);
        assert_eq!(agentsight_free(h), 0);
    }
}

#[test]
fn rejects_missing_invalid_unsampled_context_and_bad_json() {
    unsafe {
        let h = handle();
        let s = &(*h).shared;
        anchor(s);
        receive(s, 0, b"not JSON");
        receive(s, 0, br#"{"event":"EXEC","pid":1,"timestamp":110}"#);
        let unsampled = String::from_utf8(evidence()).unwrap().replace(
            "\"agentsight_trace_flags\":1",
            "\"agentsight_trace_flags\":0",
        );
        receive(s, 0, unsampled.as_bytes());
        assert_eq!(lock(&s.data).queue.len(), 0);
        assert_eq!(lock(&s.data).stats.invalid_records, 1);
        assert_eq!(lock(&s.data).stats.filtered_records, 2);
        assert!(hex_id::<8>(Some("0000000000000000")).is_none());
        assert!(hex_id::<8>(Some("abcdefghijklmnop")).is_none());
        agentsight_free(h);
    }
}

#[test]
fn byte_limit_and_truncated_serialization_are_counted() {
    unsafe {
        let h = handle();
        let s = &(*h).shared;
        anchor(s);
        lock(&s.data).byte_limit = 1;
        receive(s, 0, &evidence());
        receive(s, 2, b"truncated");
        receive(
            s,
            0,
            br#"{"event":"WARNING","type":"AGG_MAP_OVERFLOW","overflow_count":4}"#,
        );
        let d = lock(&s.data);
        assert_eq!(d.stats.queue_dropped_events, 1);
        assert_eq!(d.stats.output_dropped_records, 1);
        assert_eq!(d.stats.aggregate_overflow, 4);
        drop(d);
        receive(s, 0, br#"{"event":"ENHANCEMENT_RING_LOST","count":7}"#);
        assert_eq!(lock(&s.data).stats.kernel_ring_dropped, 7);
        receive(s, 0, br#"{"event":"ENHANCEMENT_DROPPED","count":3}"#);
        assert_eq!(lock(&s.data).stats.output_dropped_records, 4);
        agentsight_free(h);
    }
}

#[test]
fn config_defaults_boundaries_and_owned_file_contents() {
    unsafe {
        let h = handle();
        selected_config(
            h,
            AGENTSIGHT_SELECT_FILE_OPEN | AGENTSIGHT_SELECT_FILE_WRITE,
        );
        assert_eq!(
            config_snapshot(h),
            (
                1024,
                16 * 1024 * 1024,
                1000,
                3,
                CString::new("/proc").unwrap()
            )
        );

        let dir = TestDir::new("owned-config");
        let path = dir.config(
            "config.json",
            r#"{
                "events":{"AGENTSIGHT_SELECT_FILE_OPEN":[],"AGENTSIGHT_SELECT_FILE_READ":[]},
                "queue_capacity":65536,
                "max_queue_bytes":1073741824,
                "discovery_interval_ms":60000,
                "procfs_root":"/not/real.so"
            }"#,
        );
        assert_eq!(agentsight_set_config(h, path.as_ptr()), 0);
        assert_eq!(
            config_snapshot(h),
            (
                65536,
                1024 * 1024 * 1024,
                60000,
                257,
                CString::new("/not/real.so").unwrap()
            )
        );
        std::fs::write(dir.0.join("config.json"), "not JSON").unwrap();
        assert_eq!(config_snapshot(h).4.to_str().unwrap(), "/not/real.so");
        std::fs::remove_file(dir.0.join("config.json")).unwrap();
        assert_eq!(config_snapshot(h).1, 1024 * 1024 * 1024);

        for (field, value) in [
            ("queue_capacity", "0"),
            ("max_queue_bytes", "0"),
            ("discovery_interval_ms", "0"),
        ] {
            configure(
                h,
                &format!("{{\"events\":{{\"AGENTSIGHT_SELECT_FILE_OPEN\":[]}},\"{field}\":{value}}}"),
            );
            let snapshot = config_snapshot(h);
            assert_eq!((snapshot.0, snapshot.1, snapshot.2), (1024, 16777216, 1000));
        }
        configure(
            h,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"procfs_root":""}"#,
        );
        assert_eq!(config_snapshot(h).4.to_str().unwrap(), "/proc");
        for json in [
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"queue_capacity":1,"max_queue_bytes":1024,"discovery_interval_ms":100}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"queue_capacity":65536,"max_queue_bytes":1073741824,"discovery_interval_ms":60000}"#,
        ] {
            configure(h, json);
        }
        assert_eq!(agentsight_free(h), 0);
    }
}

#[test]
fn invalid_json_and_paths_preserve_the_complete_old_configuration() {
    unsafe {
        let h = handle();
        assert_eq!(agentsight_set_config(h, ptr::null()), -libc::EINVAL);
        for path in ["", "relative.json", "/"] {
            let path = CString::new(path).unwrap();
            assert_eq!(agentsight_set_config(h, path.as_ptr()), -libc::EINVAL);
        }
        let long_path = CString::new(format!("/{}", "x".repeat(4096))).unwrap();
        assert_eq!(agentsight_set_config(h, long_path.as_ptr()), -libc::EINVAL);
        configure(
            h,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[],"AGENTSIGHT_SELECT_FILE_WRITE":[]},"queue_capacity":22,"max_queue_bytes":4096,"discovery_interval_ms":250,"procfs_root":"/old-proc"}"#,
        );
        let before = config_snapshot(h);
        let invalid = [
            "",
            "not JSON",
            "[]",
            "null",
            "{}",
            r#"{"events":[]}"#,
            r#"{"events":["AGENTSIGHT_SELECT_FILE_OPEN"]}"#,
            r#"{"events":{}}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[],"AGENTSIGHT_SELECT_FILE_OPEN":[]}}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":null}}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":"/usr/"}}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[1]}}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[""]}}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":["a\u0000b"]}}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":["a**b"]}}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":["/log/***/"]}}"#,
            r#"{"events":null}"#,
            r#"{"events":"AGENTSIGHT_SELECT_FILE_OPEN"}"#,
            r#"{"events":[null]}"#,
            r#"{"events":[1]}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_DEFAULT":[]}}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_ALL":[]}}"#,
            r#"{"events":{"agentsight_select_file_open":[]}}"#,
            r#"{"events":{"FILE_OPEN":[]}}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"unknown":1}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"events":{"AGENTSIGHT_SELECT_FILE_WRITE":[]}}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"queue_capacity":1,"queue_capacity":2}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"max_queue_bytes":1024,"max_queue_bytes":2048}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"discovery_interval_ms":100,"discovery_interval_ms":200}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"procfs_root":"/proc","procfs_root":"/proc"}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"queue_capacity":null}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"queue_capacity":true}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"queue_capacity":"1"}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"queue_capacity":-1}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"queue_capacity":1.5}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"queue_capacity":18446744073709551616}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"queue_capacity":65537}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"max_queue_bytes":1023}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"max_queue_bytes":1073741825}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"max_queue_bytes":null}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"max_queue_bytes":false}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"max_queue_bytes":"1024"}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"max_queue_bytes":-1}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"max_queue_bytes":1.5}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"discovery_interval_ms":99}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"discovery_interval_ms":60001}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"discovery_interval_ms":null}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"discovery_interval_ms":false}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"discovery_interval_ms":"1000"}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"discovery_interval_ms":-1}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"discovery_interval_ms":1.5}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"procfs_root":null}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"procfs_root":1}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"procfs_root":false}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"procfs_root":[]}"#,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"procfs_root":"relative"}"#,
            "{\"events\":{\"AGENTSIGHT_SELECT_FILE_OPEN\":[]},\"procfs_root\":\"/bad\\u0000path\"}",
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]}} trailing"#,
        ];
        for json in invalid {
            assert_eq!(
                set_json(h, json),
                -libc::EINVAL,
                "accepted invalid JSON: {json}"
            );
            assert_eq!(
                config_snapshot(h),
                before,
                "configuration changed for: {json}"
            );
            assert_eq!(lock(&(&(*h).shared).data).capacity, 22);
            assert_eq!(lock(&(&(*h).shared).data).byte_limit, 4096);
            assert_eq!(lock(&(&(*h).shared).data).event_mask, 3);
            assert_eq!(
                (&(*h).shared).state.load(Ordering::Acquire),
                AGENTSIGHT_STATE_CONFIGURED
            );
        }
        assert_eq!(agentsight_free(h), 0);
    }
}

#[test]
fn config_file_read_errors_size_limit_and_special_files() {
    unsafe {
        let h = handle();
        selected_config(h, 3);
        let before = config_snapshot(h);
        let dir = TestDir::new("config-files");
        let missing = CString::new(dir.0.join("missing.json").to_str().unwrap()).unwrap();
        assert_eq!(agentsight_set_config(h, missing.as_ptr()), -libc::ENOENT);
        assert_eq!(config_snapshot(h), before);
        let directory = CString::new(dir.0.to_str().unwrap()).unwrap();
        assert_eq!(agentsight_set_config(h, directory.as_ptr()), -libc::EINVAL);

        let fifo_path = dir.0.join("config.fifo");
        let fifo = CString::new(fifo_path.to_str().unwrap()).unwrap();
        assert_eq!(libc::mkfifo(fifo.as_ptr(), 0o600), 0);
        let started = std::time::Instant::now();
        assert_eq!(agentsight_set_config(h, fifo.as_ptr()), -libc::EINVAL);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert_eq!(config_snapshot(h), before);

        let invalid_utf8 = dir.config("invalid-utf8.json", [0xff, b'{', b'}']);
        assert_eq!(
            agentsight_set_config(h, invalid_utf8.as_ptr()),
            -libc::EINVAL
        );
        assert_eq!(config_snapshot(h), before);
        let oversized = dir.config("oversized.json", vec![b' '; config::CONFIG_FILE_LIMIT + 1]);
        assert_eq!(agentsight_set_config(h, oversized.as_ptr()), -libc::EFBIG);
        assert_eq!(config_snapshot(h), before);
        let mut exact = selection_json(3).into_bytes();
        exact.resize(config::CONFIG_FILE_LIMIT, b' ');
        let exact = dir.config("exact-limit.json", exact);
        assert_eq!(agentsight_set_config(h, exact.as_ptr()), 0);
        assert_eq!(agentsight_free(h), 0);
    }
}

#[test]
fn nonempty_queue_rejects_different_config_without_changing_lifecycle_or_data() {
    unsafe {
        let h = handle();
        configure(
            h,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[],"AGENTSIGHT_SELECT_FILE_WRITE":[]},"queue_capacity":22,"max_queue_bytes":4096,"discovery_interval_ms":250,"procfs_root":"/old-proc"}"#,
        );
        anchor(&(*h).shared);
        receive(&(*h).shared, 0, &evidence());
        let life_before = config_snapshot(h);
        let data_before = {
            let data = lock(&(&(*h).shared).data);
            (
                data.capacity,
                data.byte_limit,
                data.event_mask,
                data.queue.len(),
                data.bytes,
            )
        };
        let state_before = (&(*h).shared).state.load(Ordering::Acquire);
        let rc = set_json(
            h,
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_READ":[]},"queue_capacity":33,"max_queue_bytes":8192,"discovery_interval_ms":500,"procfs_root":"/new-proc"}"#,
        );
        assert_eq!(rc, -libc::EBUSY);
        assert_eq!(config_snapshot(h), life_before);
        let data_after = {
            let data = lock(&(&(*h).shared).data);
            (
                data.capacity,
                data.byte_limit,
                data.event_mask,
                data.queue.len(),
                data.bytes,
            )
        };
        assert_eq!(data_after, data_before);
        assert_eq!((&(*h).shared).state.load(Ordering::Acquire), state_before);
        let mut event = ptr::null_mut();
        assert_eq!(agentsight_poll_events(h, &mut event, 1), 1);
        assert_eq!((*event).event_type, AGENTSIGHT_EVENT_FILE_WRITE);
        agentsight_free_event(event);
        assert_eq!(agentsight_free(h), 0);
    }
}

#[test]
fn all_selection_combinations_and_queue_barrier() {
    let names = [
        "FILE_OPEN",
        "FILE_WRITE",
        "FILE_RENAME",
        "EXEC",
        "FILE_DELETE",
        "DIR_CREATE",
        "DIR_DELETE",
        "FILE_TRUNCATE",
        "FILE_READ",
    ];
    unsafe {
        let h = handle();
        anchor(&(*h).shared);
        for mask in 1..=AGENTSIGHT_SELECT_ALL {
            selected_config(h, mask);
            assert_eq!(config_snapshot(h).3, mask);
            for (i, name) in names.iter().enumerate() {
                let value = String::from_utf8(evidence())
                    .unwrap()
                    .replace("FILE_WRITE", name);
                receive(&(*h).shared, 0, value.as_bytes());
                let mut event = ptr::null_mut();
                if mask & (1 << i) != 0 {
                    assert_eq!(set_json(h, &selection_json(mask)), -libc::EBUSY);
                    assert_eq!(agentsight_poll_events(h, &mut event, 1), 1);
                    assert_eq!((*event).event_type, i as u32 + 1);
                    assert_eq!((*event).schema_version, 3);
                    agentsight_free_event(event);
                } else {
                    assert_eq!(agentsight_poll_events(h, &mut event, 1), 0);
                }
            }
        }
        assert_eq!(agentsight_free(h), 0);
    }
}

#[test]
fn discovery_start_is_nonblocking_and_stop_interrupts_wait() {
    unsafe {
        let h = handle();
        let dir = TestDir::new("running-config");
        let path = dir.config(
            "config.json",
            r#"{"events":{"AGENTSIGHT_SELECT_FILE_OPEN":[]},"procfs_root":"/nonexistent-agentsight-unit-proc","discovery_interval_ms":60000}"#,
        );
        assert_eq!(agentsight_set_config(h, path.as_ptr()), 0);
        let before = config_snapshot(h);
        std::fs::remove_file(dir.0.join("config.json")).unwrap();
        let start = std::time::Instant::now();
        assert_eq!(agentsight_start(h), 0);
        assert_eq!(agentsight_set_config(h, path.as_ptr()), -libc::EBUSY);
        assert_eq!(config_snapshot(h), before);
        assert!(start.elapsed().as_secs() < 2);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let mut stats = AgentsightStats::default();
            agentsight_get_stats(h, &mut stats, size_of::<AgentsightStats>());
            assert_eq!(stats.state, AGENTSIGHT_STATE_RUNNING);
            if stats.target_state == AGENTSIGHT_TARGET_DEGRADED {
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let stop = std::time::Instant::now();
        assert_eq!(agentsight_stop(h), 0);
        assert!(stop.elapsed().as_secs() < 2);
        assert_eq!(agentsight_start(h), 0);
        assert_eq!(agentsight_stop(h), 0);
        assert_eq!(config_snapshot(h), before);
        assert_eq!(agentsight_free(h), 0);
    }
}

#[test]
fn blacklist_filters_all_nine_event_types_independently() {
    unsafe {
        let h = handle();
        let s = &(*h).shared;
        anchor(s);
        let names = [
            "FILE_OPEN", "FILE_WRITE", "FILE_RENAME", "EXEC", "FILE_DELETE",
            "DIR_CREATE", "DIR_DELETE", "FILE_TRUNCATE", "FILE_READ",
        ];
        for (index, name) in names.iter().enumerate() {
            let mut cfg: serde_json::Value =
                serde_json::from_str(&selection_json(AGENTSIGHT_SELECT_ALL)).unwrap();
            cfg["events"][EVENT_NAMES[index]] = serde_json::json!(["/ignore/", "**/other"]);
            configure(h, &cfg.to_string());
            for (i, event) in names.iter().enumerate() {
                let mut v: serde_json::Value = serde_json::from_slice(&evidence()).unwrap();
                v["event"] = (*event).into();
                v["filepath"] = "/ignore/item".into();
                v["source_path"] = "/ignore/old".into();
                v["destination_path"] = "/dir/other".into();
                v["filename"] = "/ignore/bin".into();
                for errno in [0, 2, 13] {
                    v["syscall_errno"] = errno.into();
                    v["flags"] = (libc::O_CREAT | libc::O_RDWR | libc::O_TRUNC).into();
                    receive(s, 0, v.to_string().as_bytes());
                    let mut out = ptr::null_mut();
                    let n = agentsight_poll_events(h, &mut out, 1);
                    assert_eq!(n, i32::from(index != i), "rule {name} on {event}");
                    agentsight_free_event(out);
                }
            }
        }
        let stats = lock(&s.data).stats;
        assert_eq!(stats.filtered_records, 27);
        assert_eq!(stats.enqueued_events, 216);
        assert_eq!(stats.delivered_events, 216);
        assert_eq!(stats.invalid_records + stats.queue_dropped_events + stats.output_dropped_records, 0);
        assert_eq!(agentsight_free(h), 0);
    }
}

#[test]
fn blacklist_requires_reliable_paths_and_ignores_command_arguments() {
    unsafe {
        let h = handle();
        let s = &(*h).shared;
        anchor(s);
        configure(h, r#"{"events":{
            "AGENTSIGHT_SELECT_FILE_RENAME":["/cache/","/tmp/"],
            "AGENTSIGHT_SELECT_PROCESS_EXEC":["/cache/","**/*.sh"],
            "AGENTSIGHT_SELECT_FILE_OPEN":["**"]
        }}"#);
        for (case, filtered) in [
            (r#"{"event":"FILE_RENAME","source_path":"/cache/a","destination_path":"/tmp/b"}"#, true),
            (r#"{"event":"FILE_RENAME","source_path":"/cache/a","destination_path":"/data/b"}"#, false),
            (r#"{"event":"FILE_RENAME","source_path":"/data/a","destination_path":"/tmp/b"}"#, false),
            (r#"{"event":"FILE_RENAME","source_path":"","destination_path":"/tmp/b"}"#, false),
            (r#"{"event":"FILE_RENAME","source_path":"/cache/a","destination_path":"/tmp/b","source_path_truncated":true}"#, false),
            (r#"{"event":"EXEC","filename":"/bin/bash","full_command":"bash /tmp/file.sh"}"#, false),
            (r#"{"event":"EXEC","filename":"/cache/a","filename_truncated":true}"#, false),
            (r#"{"event":"EXEC","filename":"/cache/a","command_truncated":true}"#, true),
            (r#"{"event":"EXEC","filename":"/a/tool.sh","filename_truncated":false}"#, true),
            (r#"{"event":"EXEC","filename":"","syscall_name":"execveat"}"#, false),
            (r#"{"event":"FILE_OPEN","filepath_truncated":true,"filepath":"/a"}"#, false),
            (r#"{"event":"FILE_OPEN","filepath":""}"#, false),
            (r#"{"event":"FILE_OPEN"}"#, false),
        ] {
            let mut v: serde_json::Value = serde_json::from_str(case).unwrap();
            let template: serde_json::Value = serde_json::from_slice(&evidence()).unwrap();
            for key in ["agentsight_trace_id", "agentsight_parent_span_id", "agentsight_trace_flags", "timestamp"] {
                v[key] = template[key].clone();
            }
            receive(s, 0, v.to_string().as_bytes());
            let mut out = ptr::null_mut();
            assert_eq!(agentsight_poll_events(h, &mut out, 1), i32::from(!filtered), "{case}");
            agentsight_free_event(out);
        }
        assert_eq!(agentsight_free(h), 0);
    }
}

#[test]
fn blacklist_is_atomic_and_does_not_consume_queue_capacity_or_notify() {
    unsafe {
        let h = handle();
        let s = &(*h).shared;
        anchor(s);
        let cfg = r#"{"events":{"AGENTSIGHT_SELECT_FILE_WRITE":["/test","/test","/**"]},"queue_capacity":1}"#;
        configure(h, cfg);
        let bad = r#"{"events":{"AGENTSIGHT_SELECT_FILE_WRITE":["/other","a**b"]}}"#;
        assert_eq!(set_json(h, bad), -libc::EINVAL);
        let mut msg = [0; 512];
        assert_eq!(agentsight_get_last_error(h, msg.as_mut_ptr(), msg.len()), 0);
        assert!(CStr::from_ptr(msg.as_ptr()).to_str().unwrap().contains("AGENTSIGHT_SELECT_FILE_WRITE[1]"));
        receive(s, 0, &evidence());
        let mut fd = libc::pollfd { fd: agentsight_get_eventfd(h), events: libc::POLLIN, revents: 0 };
        assert_eq!(libc::poll(&mut fd, 1, 0), 0);
        assert_eq!(lock(&s.data).bytes, 0);
        let allowed = String::from_utf8(evidence()).unwrap().replace("/test", "test");
        receive(s, 0, allowed.as_bytes());
        assert_eq!(set_json(h, &selection_json(AGENTSIGHT_SELECT_FILE_WRITE)), -libc::EBUSY);
        receive(s, 0, &evidence());
        let stats = lock(&s.data).stats;
        assert_eq!(stats.filtered_records, 2);
        assert_eq!(stats.queue_dropped_events, 0);
        assert_eq!(stats.enqueued_events, 1);
        let mut event = ptr::null_mut();
        assert_eq!(agentsight_poll_events(h, &mut event, 1), 1);
        agentsight_free_event(event);
        selected_config(h, AGENTSIGHT_SELECT_FILE_WRITE);
        receive(s, 0, &evidence());
        assert_eq!(agentsight_poll_events(h, &mut event, 1), 1);
        agentsight_free_event(event);
        assert_eq!(agentsight_free(h), 0);
    }
}
