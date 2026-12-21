use infranerv_protocol::canonical::ExperimentalAdmissionError as Admission;
use infranerv_protocol::experimental::DecodeError;
use infranerv_protocol::experimental::integrity::{DigestBytes, IntegrityError};
use infranerv_protocol::experimental::segment::{
    Issue, Problem, SegmentReport, SegmentStatus as Status, verify_segment,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const FILE: &[u8] = include_bytes!("fixtures/v06_02.bin");
const EVENT: &[u8] = include_bytes!("fixtures/v06_01.json");
const FRAME: usize = 599;
const PREV: usize = 1608;
const CHAIN: usize = 1640;
const FOOTER: usize = 1672;
const SEGMENT_DIGEST: &str = "57961201c5c10936b67b8590f94302a1a5de7f7ac621943a23ea5ad097b1a05d";
const RAW_HASH: &str = "bd0e6850b9cf1f504dec93f39d39549f040fb606bbed996f39324109d61e2855";

// Independent Python hashlib/struct answers for the second ASCII event.
const TWO: &str = "49afb36278a0fa52dafb250fc1587566bfac2eef55791dd25f9785922512e625";
const MULTI_DIGEST: &str = "673bcbbc1179750538d3647f0ec4215f5fde66b9792a85558293344cdb837662";
const MULTI_RAW: &str = "c9cc1ab913f006a29a39b1f8732c3db7e9eee56590aba79967a0a929b9cacc34";

fn digest(text: &str) -> DigestBytes {
    hex::decode(text).unwrap().try_into().unwrap()
}

fn canon(value: &Value) -> Vec<u8> {
    serde_json_canonicalizer::to_vec(value).unwrap()
}

fn header() -> Value {
    serde_json::from_slice(&FILE[12..FRAME]).unwrap()
}

fn footer() -> Value {
    serde_json::from_slice(&FILE[FOOTER + 5..]).unwrap()
}

fn second() -> Value {
    let mut value: Value = serde_json::from_slice(EVENT).unwrap();
    value["seq"] = json!("2");
    value["event_id"] = json!("00000002-1111-4111-8111-111111111111");
    value["payload"]["operation_ref"] = json!("00000002-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
    value["time"]["mono_ns"] = json!("1000001");
    value
}

fn append_body(out: &mut Vec<u8>, body: &[u8]) {
    out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(body);
}

fn with_header(bytes: &[u8]) -> Vec<u8> {
    let mut out = FILE[..8].to_vec();
    append_body(&mut out, bytes);
    out.extend_from_slice(&FILE[FRAME..]);
    out
}

fn with_footer(bytes: &[u8]) -> Vec<u8> {
    let mut out = FILE[..FOOTER + 1].to_vec();
    append_body(&mut out, bytes);
    out
}

fn two_frames(bytes: &[u8]) -> Vec<u8> {
    let mut out = FILE[..FOOTER].to_vec();
    out.push(1);
    append_body(&mut out, bytes);
    out.extend_from_slice(&FILE[CHAIN..FOOTER]);
    out.extend_from_slice(&digest(TWO));
    out
}

fn one_accepted(report: &SegmentReport) {
    assert_eq!(report.accepted_records, 1);
    assert_eq!(report.accepted_event_bytes, 1004);
    assert_eq!(report.verified_through.unwrap().get(), 1);
    assert_eq!(
        report.current_chain.unwrap().as_slice(),
        &FILE[CHAIN..FOOTER]
    );
}

fn invalid(bytes: &[u8], problem: Problem) -> SegmentReport {
    let report = verify_segment(bytes);
    let Status::Invalid(issue) = report.status else {
        panic!("unexpected status {:?}", report.status)
    };
    assert_eq!(issue.problem, problem);
    assert!(issue.offset <= bytes.len() as u64);
    assert!(report.segment_digest.is_none());
    report
}

#[test]
fn authoritative_file_bytes_and_lengths() {
    assert_eq!(FILE.len(), 1892);
    assert_eq!(&FILE[..8], b"INSEG001");
    assert_eq!(&FILE[8..12], &587u32.to_be_bytes());
    assert_eq!(FILE[FRAME], 1);
    assert_eq!(&FILE[FRAME + 1..FRAME + 5], &1004u32.to_be_bytes());
    assert_eq!(&FILE[FRAME + 5..PREV], EVENT);
    assert_eq!(FILE[FOOTER], 0xff);
    assert_eq!(&FILE[FOOTER + 1..FOOTER + 5], &215u32.to_be_bytes());
    assert_eq!(hex::encode(Sha256::digest(FILE)), RAW_HASH);
}

#[test]
fn finalized_segment_is_unanchored_with_synthetic_privacy_digest() {
    assert_eq!(header()["privacy_profile_digest"], "0".repeat(64));
    let report = verify_segment(FILE);
    assert_eq!(report.status, Status::FinalizedUnanchoredUnauthenticated);
    one_accepted(&report);
    assert_eq!(report.segment_digest, Some(digest(SEGMENT_DIGEST)));
    assert_eq!(report.raw_file_sha256, Some(digest(RAW_HASH)));
}

#[test]
fn independently_calculated_two_event_segment() {
    let mut out = two_frames(&canon(&second()));
    let end = json!({"first_seq":"1","last_seq":"2","last_chain":TWO,
        "record_count":"2","segment_digest":MULTI_DIGEST});
    out.push(0xff);
    append_body(&mut out, &canon(&end));
    assert_eq!(out.len(), 2965);
    assert_eq!(hex::encode(Sha256::digest(&out)), MULTI_RAW);
    let report = verify_segment(&out);
    assert_eq!(report.status, Status::FinalizedUnanchoredUnauthenticated);
    assert_eq!(report.raw_file_sha256, Some(digest(MULTI_RAW)));
    assert_eq!(report.segment_digest, Some(digest(MULTI_DIGEST)));
    assert_eq!(report.current_chain, Some(digest(TWO)));
    assert_eq!(report.accepted_records, 2);
    assert_eq!(report.accepted_event_bytes, 2008);
    assert_eq!(report.verified_through.unwrap().get(), 2);
}

#[test]
fn all_truncations_retain_only_complete_verified_frames() {
    for end in 0..FILE.len() {
        let report = verify_segment(&FILE[..end]);
        let problem = if end == FRAME || end == FOOTER {
            Problem::MissingFooter
        } else {
            Problem::Truncated
        };
        assert_eq!(
            report.status,
            Status::Incomplete(Issue {
                offset: end as u64,
                problem
            }),
            "cut {end}"
        );
        assert!(report.segment_digest.is_none());
        if end >= FOOTER {
            one_accepted(&report);
        } else {
            assert_eq!(report.accepted_records, 0);
            assert_eq!(report.accepted_event_bytes, 0);
            assert!(report.verified_through.is_none());
            if end < FRAME {
                assert!(report.current_chain.is_none());
            } else {
                assert_eq!(report.current_chain.unwrap().as_slice(), &FILE[PREV..CHAIN]);
            }
        }
    }
}

#[test]
fn torn_next_frame_does_not_advance_prefix() {
    let full = two_frames(&canon(&second()));
    for end in [
        FOOTER + 1,
        FOOTER + 3,
        FOOTER + 42,
        full.len() - 63,
        full.len() - 1,
    ] {
        let report = verify_segment(&full[..end]);
        assert!(matches!(report.status, Status::Incomplete(_)));
        one_accepted(&report);
    }
}

#[test]
fn magic_errors_and_unknown_types_do_not_resynchronize() {
    invalid(b"IX", Problem::Magic);
    invalid(&[b"INSEG002".as_slice(), FILE].concat(), Problem::Magic);
    for tag in [0, 2, 0xfe] {
        let mut bytes = FILE[..FOOTER].to_vec();
        bytes.push(tag);
        bytes.extend_from_slice(FILE);
        let r = invalid(&bytes, Problem::FrameType);
        one_accepted(&r);
        assert_eq!(
            r.status,
            Status::Invalid(Issue {
                offset: FOOTER as u64,
                problem: Problem::FrameType
            })
        );
    }
}

#[test]
fn zero_oversize_and_impossible_partial_lengths_are_invalid() {
    for (offset, limit) in [(8, 16_384u32), (FRAME + 1, 65_536), (FOOTER + 1, 4096)] {
        let mut bytes = FILE[..offset].to_vec();
        bytes.push(0xff);
        invalid(&bytes, Problem::Length);
        for n in [0, limit + 1, u32::MAX] {
            let mut bytes = FILE[..offset].to_vec();
            bytes.extend_from_slice(&n.to_be_bytes());
            let report = invalid(&bytes, Problem::Length);
            assert_eq!(
                report.status,
                Status::Invalid(Issue {
                    offset: offset as u64,
                    problem: Problem::Length
                })
            );
            if offset > FOOTER {
                one_accepted(&report);
            }
        }
    }
}

#[test]
fn exact_length_limits_reach_admission_instead_of_failing_framing() {
    // Canonical objects of the exact maximum sizes with intentionally wrong schemas.
    let body = |limit: usize| canon(&json!({"s":"x".repeat(limit - 8)}));
    let h = body(16_384);
    let e = body(65_536);
    let f = body(4096);
    assert_eq!((h.len(), e.len(), f.len()), (16_384, 65_536, 4096));
    invalid(&with_header(&h), Problem::Header);
    one_accepted(&invalid(
        &two_frames(&e),
        Problem::Event(IntegrityError::Decode(DecodeError::Structure)),
    ));
    one_accepted(&invalid(&with_footer(&f), Problem::Footer));
}

#[test]
fn total_size_checked_before_even_the_raw_hash() {
    let limit = 67_108_864;
    let bytes = vec![0u8; limit + 1];
    let exact = invalid(&bytes[..limit], Problem::Magic);
    assert!(exact.raw_file_sha256.is_some());
    let large = verify_segment(&bytes);
    assert_eq!(
        large.status,
        Status::ResourceLimited(Issue {
            offset: 0,
            problem: Problem::SegmentTooLarge
        })
    );
    assert!(large.raw_file_sha256.is_none());
    assert!(large.current_chain.is_none());
}

#[test]
fn no_empty_finalization() {
    let bytes = [&FILE[..FRAME], &FILE[FOOTER..]].concat();
    let r = invalid(&bytes, Problem::EmptySegment);
    assert_eq!(r.accepted_records, 0);
    assert!(r.verified_through.is_none());
}

#[test]
fn duplicate_footer_and_all_trailing_bytes_rejected() {
    for tail in [&FILE[FOOTER..], b"\0", b"\n", FILE] {
        let raw = [FILE, tail].concat();
        let report = invalid(&raw, Problem::TrailingBytes);
        one_accepted(&report);
        assert_eq!(report.raw_file_sha256, Some(Sha256::digest(&raw).into()));
    }
}

#[test]
fn unsupported_header_profiles_and_later_segments() {
    for (key, value) in [
        ("format", json!("INSEG002")),
        ("schema", json!("infranerv.event/1")),
        ("schema_rev", json!(2)),
        ("encoding", json!("other")),
    ] {
        let mut h = header();
        h[key] = value;
        let report = verify_segment(&with_header(&canon(&h)));
        assert_eq!(
            report.status,
            Status::Unsupported(Issue {
                offset: 12,
                problem: Problem::Format
            })
        );
        assert!(report.current_chain.is_none());
    }
    let mut h = header();
    h["segment_number"] = json!("2");
    h["first_seq"] = json!("2");
    h["previous_chain"] = footer()["last_chain"].clone();
    let r = verify_segment(&with_header(&canon(&h)));
    assert_eq!(
        r.status,
        Status::Unsupported(Issue {
            offset: 12,
            problem: Problem::SubsequentSegment
        })
    );
    assert!(r.current_chain.is_none());
}

#[test]
fn first_segment_binds_first_sequence_and_genesis() {
    let mut h = header();
    h["first_seq"] = json!("2");
    invalid(&with_header(&canon(&h)), Problem::FirstSequence);
    let mut h = header();
    h["previous_chain"] = json!("0".repeat(64));
    invalid(&with_header(&canon(&h)), Problem::Predecessor);
    let mut h = header();
    h["stream"]["producer_id"] = h["segment_id"].clone();
    invalid(&with_header(&canon(&h)), Problem::Predecessor);
}

#[test]
fn header_and_footer_require_canonical_unique_objects() {
    for (raw, err) in [
        (br#"{ }"#.as_slice(), Admission::NonCanonical),
        (br#"{"a":0,"a":1}"#, Admission::DuplicateName),
        (br#"[]"#, Admission::ExpectedObject),
    ] {
        invalid(&with_header(raw), Problem::Admission(err));
        one_accepted(&invalid(&with_footer(raw), Problem::Admission(err)));
    }
}

#[test]
fn required_fields_are_closed_and_typed() {
    for (base, replace, reason) in [
        (
            header(),
            with_header as fn(&[u8]) -> Vec<u8>,
            Problem::Header,
        ),
        (footer(), with_footer, Problem::Footer),
    ] {
        for key in base.as_object().unwrap().keys() {
            let mut missing = base.clone();
            missing.as_object_mut().unwrap().remove(key);
            invalid(&replace(&canon(&missing)), reason);
            let mut wrong = base.clone();
            wrong[key] = Value::Null;
            invalid(&replace(&canon(&wrong)), reason);
        }
        let mut unknown = base;
        unknown["extra"] = json!("unexpected");
        invalid(&replace(&canon(&unknown)), reason);
    }
    let mut h = header();
    let ids = &h["stream"];
    let positional = json!([
        ids["installation_id"],
        ids["producer_id"],
        ids["generation_id"],
        ids["session_id"]
    ]);
    h["stream"] = positional;
    invalid(&with_header(&canon(&h)), Problem::Header);
    let mut h = header();
    h["stream"]["extra"] = json!("unexpected");
    invalid(&with_header(&canon(&h)), Problem::Header);
}

#[test]
fn every_header_uuid_is_validated() {
    for path in [
        "/segment_id",
        "/stream/installation_id",
        "/stream/producer_id",
        "/stream/generation_id",
        "/stream/session_id",
    ] {
        let mut h = header();
        *h.pointer_mut(path).unwrap() = json!("bbbbbbbb-bbbb-7bbb-8bbb-bbbbbbbbbbbb");
        invalid(&with_header(&canon(&h)), Problem::Header);
    }
}

#[test]
fn counters_require_canonical_in_range_strings() {
    for wrong in [
        json!(1),
        json!("01"),
        json!("+1"),
        json!(" 1"),
        json!("-1"),
        json!("9223372036854775808"),
    ] {
        for field in ["segment_number", "first_seq"] {
            let mut h = header();
            h[field] = wrong.clone();
            invalid(&with_header(&canon(&h)), Problem::Header);
        }
        for field in ["record_count", "first_seq", "last_seq"] {
            let mut f = footer();
            f[field] = wrong.clone();
            one_accepted(&invalid(&with_footer(&canon(&f)), Problem::Footer));
        }
    }
    for field in ["segment_number", "first_seq"] {
        let mut h = header();
        h[field] = json!("0");
        invalid(&with_header(&canon(&h)), Problem::Header);
    }
}

#[test]
fn only_lowercase_exact_hex_digests() {
    for wrong in [
        "A".repeat(64),
        "z".repeat(64),
        "0".repeat(63),
        "1".repeat(65),
    ] {
        for field in ["previous_chain", "privacy_profile_digest"] {
            let mut h = header();
            h[field] = json!(wrong);
            invalid(&with_header(&canon(&h)), Problem::Header);
        }
        for field in ["last_chain", "segment_digest"] {
            let mut f = footer();
            f[field] = json!(wrong);
            one_accepted(&invalid(&with_footer(&canon(&f)), Problem::Footer));
        }
    }
}

#[test]
fn changing_only_the_header_also_changes_the_segment_digest() {
    let mut h = header();
    h["privacy_profile_digest"] = json!("1".repeat(64));
    one_accepted(&invalid(&with_header(&canon(&h)), Problem::SegmentDigest));
}

#[test]
fn event_stream_mismatch_preserves_prefix() {
    let mut event = second();
    event["stream"]["session_id"] = header()["segment_id"].clone();
    one_accepted(&invalid(
        &two_frames(&canon(&event)),
        Problem::Event(IntegrityError::StreamMismatch),
    ));
}

#[test]
fn gap_replay_and_duplicate_id_preserve_prefix() {
    let mut gap = second();
    gap["seq"] = json!("3");
    let mut repeated = second();
    repeated["event_id"] = json!("11111111-1111-4111-8111-111111111111");
    let replay = [&FILE[..FOOTER], &FILE[FRAME..FOOTER]].concat();
    for (raw, err) in [
        (two_frames(&canon(&gap)), IntegrityError::SequenceMismatch),
        (replay, IntegrityError::SequenceMismatch),
        (
            two_frames(&canon(&repeated)),
            IntegrityError::DuplicateEvent,
        ),
    ] {
        one_accepted(&invalid(&raw, Problem::Event(err)));
    }
}

#[test]
fn mutated_payload_and_each_binary_chain_are_checked() {
    let mut changed = second();
    changed["payload"]["operation_ref"] = header()["segment_id"].clone();
    one_accepted(&invalid(
        &two_frames(&canon(&changed)),
        Problem::Event(IntegrityError::ChainMismatch),
    ));
    for (offset, err) in [
        (PREV, IntegrityError::PreviousMismatch),
        (CHAIN, IntegrityError::ChainMismatch),
    ] {
        let mut bytes = FILE.to_vec();
        bytes[offset] ^= 1;
        let report = invalid(&bytes, Problem::Event(err));
        assert_eq!(report.accepted_records, 0);
        assert_eq!(report.verified_through, None);
        assert_eq!(report.current_chain.unwrap().as_slice(), &FILE[PREV..CHAIN]);
    }
}

#[test]
fn noncanonical_event_is_invalid_and_unsupported_kind_is_distinct() {
    let mut padded = canon(&second());
    padded.push(b' ');
    one_accepted(&invalid(
        &two_frames(&padded),
        Problem::Event(IntegrityError::Decode(DecodeError::Admission(
            Admission::NonCanonical,
        ))),
    ));
    let mut unsupported = second();
    unsupported["kind"] = json!("file.read");
    let report = verify_segment(&two_frames(&canon(&unsupported)));
    assert!(matches!(report.status, Status::Unsupported(_)));
    one_accepted(&report);
}

#[test]
fn parser_resource_failure_is_distinct_from_corruption() {
    let too_many = canon(&json!({"items":vec![0;257]}));
    let report = verify_segment(&two_frames(&too_many));
    assert_eq!(
        report.status,
        Status::ResourceLimited(Issue {
            offset: FOOTER as u64,
            problem: Problem::Event(IntegrityError::Decode(DecodeError::Admission(
                Admission::TooManyElements
            )))
        })
    );
    one_accepted(&report);
    for raw in [with_header(&too_many), with_footer(&too_many)] {
        assert!(matches!(
            verify_segment(&raw).status,
            Status::ResourceLimited(_)
        ));
    }
}

#[test]
fn every_footer_claim_is_checked_independently() {
    for (field, wrong, reason) in [
        ("record_count", json!("2"), Problem::RecordCount),
        ("first_seq", json!("2"), Problem::FirstSequence),
        ("last_seq", json!("2"), Problem::LastSequence),
        ("last_chain", json!(TWO), Problem::LastChain),
        ("segment_digest", json!(RAW_HASH), Problem::SegmentDigest),
    ] {
        let mut f = footer();
        f[field] = wrong;
        one_accepted(&invalid(&with_footer(&canon(&f)), reason));
    }
}

#[test]
fn hostile_names_and_values_never_reach_diagnostics() {
    let mut h = header();
    h["PRIVATE_KEY"] = json!("PRIVATE_VALUE");
    let mut f = footer();
    f["last_chain"] = json!("PRIVATE_CHAIN");
    for bytes in [
        with_header(&canon(&h)),
        with_footer(&canon(&f)),
        with_header(br#"{"PRIVATE_KEY":1,"PRIVATE_KEY":2}"#),
        two_frames(br#"{"PRIVATE_FIELD":"PRIVATE_VALUE"}"#),
        with_footer(b"{\"x\":\"\xff\"}"),
    ] {
        let r = verify_segment(&bytes);
        assert!(matches!(r.status, Status::Invalid(_)));
        assert!(!format!("{r:?}").contains("PRIVATE_"));
    }
}
