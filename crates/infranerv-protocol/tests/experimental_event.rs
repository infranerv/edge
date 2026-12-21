use infranerv_protocol::EventEnvelope;
use infranerv_protocol::canonical::{
    ExperimentalAdmissionError, admit_experimental_canonical_raw, canonicalize_value,
};
use infranerv_protocol::experimental::{
    ClockState, DecodeError as Error, Event, I64Decimal, Sequence, U63, UuidV4, decode_event,
};
use serde_json::{Value, json};

const FIXTURE: &[u8] = include_bytes!("fixtures/v06_01.json");
const OBJECTS: [&str; 7] = [
    "",
    "/stream",
    "/source",
    "/time",
    "/attribution",
    "/privacy",
    "/payload",
];

fn fixture() -> Value {
    serde_json::from_slice(FIXTURE).unwrap()
}

// A semantic rejection must pass the independent syntax gate first.
fn canonical(value: &Value) -> Vec<u8> {
    let raw = canonicalize_value(value).unwrap();
    admit_experimental_canonical_raw(&raw).unwrap();
    raw
}

fn changed(path: &str, value: Value) -> Vec<u8> {
    let mut event = fixture();
    let (parent, field) = path.rsplit_once('/').unwrap();
    event.pointer_mut(parent).unwrap()[field] = value;
    canonical(&event)
}

fn rejects(path: &str, value: Value, expected: Error) {
    assert_eq!(
        decode_event(&changed(path, value)).unwrap_err(),
        expected,
        "{path}"
    );
}

#[test]
fn authoritative_entry_decodes_with_typed_identities() {
    let event = decode_event(FIXTURE).unwrap();
    assert_eq!(Event::SCHEMA, "infranerv.event/0");
    assert_eq!(Event::SCHEMA_REV, 1);
    assert_eq!(event.seq().get(), 1);
    let stream = event.stream();
    for (id, expected) in [
        (event.event_id(), "11111111-1111-4111-8111-111111111111"),
        (
            stream.installation_id,
            "22222222-2222-4222-8222-222222222222",
        ),
        (stream.producer_id, "33333333-3333-4333-8333-333333333333"),
        (stream.generation_id, "44444444-4444-4444-8444-444444444444"),
        (stream.session_id, "55555555-5555-4555-8555-555555555555"),
        (
            event.source().source_ref,
            "66666666-6666-4666-8666-666666666666",
        ),
        (
            event.time().clock_ref,
            "77777777-7777-4777-8777-777777777777",
        ),
        (
            event.attribution().refs[0],
            "88888888-8888-4888-8888-888888888888",
        ),
        (event.coverage_ref(), "99999999-9999-4999-8999-999999999999"),
        (
            event.payload().operation_ref,
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        ),
    ] {
        assert_eq!(id.as_str(), expected);
    }
}

#[test]
fn supported_observation_is_an_attempt() {
    let event = decode_event(FIXTURE).unwrap();
    assert_eq!(Event::KIND, "file.open");
    assert_eq!(Event::OUTCOME, "attempted");
    assert_eq!(Event::PROVENANCE, "kernel_observed");
    assert_eq!(event.source().kind, "linux_kernel");
    assert_eq!(event.source().adapter, "linux.trace");
    assert_eq!(event.source().adapter_rev, "0.1.0");
    assert_eq!(event.attribution().scope, "thread");
    assert_eq!(event.privacy().class, "D2");
    assert_eq!(event.privacy().profile_rev, "local-min/1");
    assert_eq!(event.privacy().transforms, ["category_only"]);
    assert_eq!(event.payload().phase, "entry");
    assert_eq!(event.payload().path_class, "credential_like");
    assert_eq!(event.payload().path_resolution, "unresolved");
    assert_eq!(event.time().mono_ns.get(), 1_000_000);
}

#[test]
fn empty_object_is_only_valid_syntax() {
    assert_eq!(
        decode_event(&canonical(&json!({}))).unwrap_err(),
        Error::Structure
    );
}

#[test]
fn every_fixture_field_is_required_and_non_null() {
    for parent in OBJECTS {
        let original = fixture();
        for key in original
            .pointer(parent)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
        {
            let mut event = original.clone();
            event
                .pointer_mut(parent)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(key)
                .unwrap();
            assert_eq!(
                decode_event(&canonical(&event)).unwrap_err(),
                Error::Structure,
                "{parent}/{key}"
            );
            rejects(&format!("{parent}/{key}"), Value::Null, Error::Structure);
        }
    }
}

#[test]
fn unknown_fields_rejected_at_every_level() {
    for parent in OBJECTS {
        rejects(&format!("{parent}/extra"), json!(false), Error::Structure);
    }
}

#[test]
fn nested_records_cannot_be_positional_arrays() {
    let event = fixture();
    for (field, keys) in [
        (
            "stream",
            &[
                "installation_id",
                "producer_id",
                "generation_id",
                "session_id",
            ][..],
        ),
        ("source", &["kind", "adapter", "adapter_rev", "source_ref"]),
        ("time", &["clock_ref", "clock_state", "mono_ns"]),
        ("attribution", &["scope", "refs"]),
        ("privacy", &["class", "profile_rev", "transforms"]),
        (
            "payload",
            &["operation_ref", "phase", "path_class", "path_resolution"],
        ),
    ] {
        let array = keys.iter().map(|key| event[field][*key].clone()).collect();
        rejects(&format!("/{field}"), Value::Array(array), Error::Structure);
    }
}

#[test]
fn schema_and_revision_are_exact() {
    for name in ["infranerv.event/1", "infranerv.event/2", "other"] {
        rejects("/schema", json!(name), Error::Schema);
    }
    for rev in [0, 2, 2147483647] {
        rejects("/schema_rev", json!(rev), Error::Schema);
    }
    rejects("/schema_rev", json!("1"), Error::Structure);
    rejects("/schema", json!(0), Error::Structure);
}

#[test]
fn legacy_envelope_stays_on_legacy_path() {
    let raw = canonical(&json!({
        "schema":"infranerv.event/1", "event_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "session_id":"01ARZ3NDEKTSV4RRFFQ69G5FAW", "host_id":"test", "seq":1,
        "t_mono_ns":"1", "t_wall":"2026-01-01T00:00:00Z", "source":"ebpf",
        "grade":"kernel-verified", "actor":{"kind":"test","id":"test"},
        "kind":"file.open", "payload":{}
    }));
    serde_json::from_slice::<EventEnvelope>(&raw)
        .unwrap()
        .validate()
        .unwrap();
    assert_eq!(decode_event(&raw).unwrap_err(), Error::Structure);
}

#[test]
fn uuid_syntax_and_variant_bits() {
    for variant in ['8', '9', 'a', 'b'] {
        let id = format!("abcdef01-1234-4567-{variant}abc-0123456789ab");
        let raw = changed("/event_id", json!(id));
        assert_eq!(
            decode_event(&raw).unwrap().event_id(),
            UuidV4::parse(&id).unwrap()
        );
    }
    for id in [
        "abcdef01-1234-7567-8abc-0123456789ab",
        "abcdef01-1234-4567-7abc-0123456789ab",
        "abcdef01-1234-4567-cabc-0123456789ab",
        "Abcdef01-1234-4567-8abc-0123456789ab",
        "abcdef01-1234-4567-8abc-0123456789a",
        "abcdef01-1234-4567-8abc-0123456789abc",
        "abcdef01_1234-4567-8abc-0123456789ab",
        "abcdef01-1234-4567-8abc-0123456789ag",
    ] {
        rejects("/event_id", json!(id), Error::Identity);
    }
}

#[test]
fn every_identity_is_checked() {
    for path in [
        "/event_id",
        "/stream/installation_id",
        "/stream/producer_id",
        "/stream/generation_id",
        "/stream/session_id",
        "/source/source_ref",
        "/time/clock_ref",
        "/coverage_ref",
        "/payload/operation_ref",
    ] {
        rejects(path, json!("invalid"), Error::Identity);
    }
    rejects("/attribution/refs", json!(["invalid"]), Error::Identity);
}

#[test]
fn u63_boundaries_and_maximum_sequence() {
    assert_eq!(U63::parse("0").unwrap().get(), 0);
    let mut event = fixture();
    event["seq"] = json!("9223372036854775807");
    event["time"]["mono_ns"] = json!("0");
    event["time"]["uncertainty_ns"] = json!("9223372036854775807");
    let raw = canonical(&event);
    let decoded = decode_event(&raw).unwrap();
    assert_eq!(decoded.seq().get(), i64::MAX as u64);
    assert_eq!(decoded.time().mono_ns.get(), 0);
    assert_eq!(
        decoded.time().uncertainty_ns.unwrap().get(),
        i64::MAX as u64
    );
    assert!(decode_event(&changed("/time/mono_ns", json!("9223372036854775807"))).is_ok());
}

#[test]
fn unsigned_decimal_syntax_and_overflow() {
    for path in ["/seq", "/time/mono_ns", "/time/uncertainty_ns"] {
        for n in [
            "",
            "00",
            "01",
            "-0",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1.0",
            "1e2",
            "１",
            "9223372036854775808",
            "18446744073709551616",
        ] {
            rejects(path, json!(n), Error::U63);
        }
    }
}

#[test]
fn signed_time_uses_full_i64_range() {
    for n in [i64::MIN, -1, 0, i64::MAX] {
        let text = n.to_string();
        let raw = changed("/time/wall_ns", json!(text));
        let wall = decode_event(&raw).unwrap().time().wall_ns.unwrap();
        assert_eq!(wall, I64Decimal::parse(&text).unwrap());
        assert_eq!(wall.get(), n);
    }
}

#[test]
fn signed_decimal_syntax_and_overflow() {
    for n in [
        "",
        "00",
        "01",
        "-01",
        "-0",
        "+1",
        "--1",
        " 1",
        "1 ",
        "1.0",
        "1e2",
        "-9223372036854775809",
        "9223372036854775808",
    ] {
        rejects("/time/wall_ns", json!(n), Error::I64);
    }
}

#[test]
fn sequence_starts_at_one() {
    assert_eq!(Sequence::parse("0"), Err(Error::ZeroSequence));
    rejects("/seq", json!("0"), Error::ZeroSequence);
}

#[test]
fn counters_and_times_must_be_strings() {
    for path in [
        "/seq",
        "/time/mono_ns",
        "/time/wall_ns",
        "/time/uncertainty_ns",
    ] {
        rejects(path, json!(1), Error::Structure);
    }
}

#[test]
fn clock_states_do_not_imply_timestamps() {
    for (state, expected) in [
        ("calibrated", ClockState::Calibrated),
        ("estimated", ClockState::Estimated),
        ("unsynchronized", ClockState::Unsynchronized),
        ("unknown", ClockState::Unknown),
    ] {
        let raw = changed("/time/clock_state", json!(state));
        let event = decode_event(&raw).unwrap();
        assert_eq!(event.time().clock_state, expected);
        assert_eq!(event.time().wall_ns, None);
        assert_eq!(event.time().uncertainty_ns, None);
    }
    rejects(
        "/time/clock_state",
        json!("synchronized"),
        Error::ClockState,
    );
}

#[test]
fn optional_timestamps_allow_omission_but_reject_null() {
    for path in ["/time/wall_ns", "/time/uncertainty_ns"] {
        rejects(path, Value::Null, Error::Structure);
    }
    let mut event = fixture();
    event["time"]["uncertainty_ns"] = json!("0");
    event["time"]["wall_ns"] = json!("-1");
    let raw = canonical(&event);
    let event = decode_event(&raw).unwrap();
    assert_eq!(event.time().wall_ns.unwrap().get(), -1);
    assert_eq!(event.time().uncertainty_ns.unwrap().get(), 0);
}

#[test]
fn source_adapter_and_provenance_must_match() {
    for (path, value) in [
        ("/source/kind", "agent_hook"),
        ("/source/adapter", "other"),
        ("/source/adapter_rev", "0.1.1"),
        ("/provenance", "protocol_observed"),
        ("/provenance", "hook_claimed"),
    ] {
        rejects(path, json!(value), Error::Source);
    }
}

#[test]
fn entry_cannot_report_a_result() {
    for outcome in [
        "succeeded",
        "failed",
        "partial",
        "unknown",
        "not_applicable",
    ] {
        rejects("/outcome", json!(outcome), Error::Observation);
    }
    for field in ["result", "return", "ret", "errno", "status"] {
        rejects(&format!("/payload/{field}"), json!("0"), Error::Structure);
    }
}

#[test]
fn only_supported_file_open_payload_is_accepted() {
    for (path, value) in [
        ("/kind", "file.read"),
        ("/payload/phase", "exit"),
        ("/payload/path_class", "other"),
        ("/payload/path_resolution", "resolved"),
    ] {
        rejects(path, json!(value), Error::Observation);
    }
    rejects("/payload", json!({"arbitrary":true}), Error::Structure);
    rejects("/payload", json!("entry"), Error::Structure);
}

#[test]
fn attribution_requires_exactly_one_thread() {
    let id = "88888888-8888-4888-8888-888888888888";
    rejects("/attribution/scope", json!("process"), Error::Attribution);
    for refs in [json!([]), json!([id, id]), json!(id), json!([1])] {
        rejects("/attribution/refs", refs, Error::Structure);
    }
}

#[test]
fn privacy_profile_and_transform_are_exact() {
    rejects("/privacy/class", json!("D3"), Error::Privacy);
    rejects("/privacy/profile_rev", json!("local-min/2"), Error::Privacy);
    rejects("/privacy/transforms", json!(["hash"]), Error::Privacy);
    for transforms in [
        json!([]),
        json!(["category_only", "hash"]),
        json!("category_only"),
    ] {
        rejects("/privacy/transforms", transforms, Error::Structure);
    }
}

#[test]
fn raw_sensitive_fields_are_refused() {
    for field in [
        "path",
        "raw_path",
        "args",
        "argv",
        "credentials",
        "env",
        "metadata",
    ] {
        rejects(
            &format!("/payload/{field}"),
            json!("SYNTHETIC_PRIVATE_VALUE"),
            Error::Structure,
        );
    }
    rejects(
        "/payload/path_class",
        json!("/synthetic/path"),
        Error::Observation,
    );
}

#[test]
fn extensions_hosted_identity_and_integrity_fields_are_refused() {
    for field in [
        "ext",
        "extensions",
        "tenant_id",
        "workspace_id",
        "device_id",
        "enrollment_generation",
        "integrity",
        "signature",
        "prev_chain",
        "chain",
        "mac",
        "stream/tenant_id",
        "time/received_at",
        "time/recorded_at",
    ] {
        rejects(&format!("/{field}"), json!({}), Error::Structure);
    }
}

#[test]
fn canonical_admission_precedes_typed_decoding() {
    let mut padded = FIXTURE.to_vec();
    padded.push(b'\n');
    assert_eq!(
        decode_event(&padded).unwrap_err(),
        Error::Admission(ExperimentalAdmissionError::NonCanonical)
    );
    assert_eq!(
        decode_event(br#"{"seq":"1","seq":"2"}"#).unwrap_err(),
        Error::Admission(ExperimentalAdmissionError::DuplicateName)
    );
    assert_eq!(
        decode_event(b"{ }").unwrap_err(),
        Error::Admission(ExperimentalAdmissionError::NonCanonical)
    );
}

#[test]
fn sensitive_markers_do_not_survive_in_errors() {
    for raw in [
        changed("/PRIVATE_KEY", json!("PRIVATE_VALUE")),
        changed("/payload/operation_ref", json!("PRIVATE_ID")),
        changed("/provenance", json!("PRIVATE_PROVENANCE")),
        changed("/seq", json!("PRIVATE_SEQUENCE")),
        changed("/source/adapter", json!({"PRIVATE_FIELD":"PRIVATE_TEXT"})),
        br#"{"PRIVATE_NAME":0,"PRIVATE_NAME":1}"#.to_vec(),
    ] {
        let error = decode_event(&raw).unwrap_err();
        let mut cause: Option<&dyn std::error::Error> = Some(&error);
        while let Some(err) = cause {
            assert!(!format!("{err} {err:?}").contains("PRIVATE_"));
            cause = err.source();
        }
    }
}
