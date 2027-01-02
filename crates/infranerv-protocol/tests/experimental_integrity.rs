use infranerv_protocol::canonical::ExperimentalAdmissionError;
use infranerv_protocol::experimental::integrity::{
    DigestBytes, IntegrityError as Error, PrefixVerifier, VerificationStatus as Status, chain,
    event_digest, genesis,
};
use infranerv_protocol::experimental::{DecodeError, Sequence, decode_event};
use serde_json::{Value, json};

const FIRST: &[u8] = include_bytes!("fixtures/v06_01.json");
const GENESIS: &str = "d9e685cb357d93d0be4d71531be17eaad00366b85950af8023f8052a57ee878e";
const DIGEST: &str = "8dc0d52721c15245d5053973965225109219ee4e15dad9d8b26b8acbf6a6fe02";
const ONE: &str = "5e802187e6c282748ead927ca3873a8d19f55e462f5f24046ba6464d0f7f937a";

// Additional fixed answers use Python hashlib.sha256, struct.pack(">I" / ">Q")
// and json.dumps(sort_keys=True, separators=(",", ":")) for these ASCII fixtures.
const TWO: &str = "49afb36278a0fa52dafb250fc1587566bfac2eef55791dd25f9785922512e625";
const THREE: &str = "9bf090ef37caf27b002a3dd8cdd0bfb6cbc2afb1b936fa0e6b3d67cab4c35c1a";
const OTHER_ID: &str = "abcdef01-1234-4567-8abc-0123456789ab";

fn digest(hex: &str) -> DigestBytes {
    hex::decode(hex).unwrap().try_into().unwrap()
}

fn fixture() -> Value {
    serde_json::from_slice(FIRST).unwrap()
}

fn canonical(value: &Value) -> Vec<u8> {
    serde_json_canonicalizer::to_vec(value).unwrap()
}

fn subsequent(n: u32) -> Value {
    let mut event = fixture();
    event["seq"] = json!(n.to_string());
    event["event_id"] = json!(format!("{n:08x}-1111-4111-8111-111111111111"));
    event["payload"]["operation_ref"] = json!(format!("{n:08x}-aaaa-4aaa-8aaa-aaaaaaaaaaaa"));
    event["time"]["mono_ns"] = json!((999_999 + n).to_string());
    event
}

fn verifier() -> PrefixVerifier {
    // The verifier must outlive both this temporary buffer and its decoded view.
    let selected = FIRST.to_vec();
    PrefixVerifier::new(decode_event(&selected).unwrap().stream()).unwrap()
}

fn after_first() -> PrefixVerifier {
    let mut v = verifier();
    v.verify_frame(FIRST, digest(GENESIS), digest(ONE)).unwrap();
    v
}

fn reject(
    v: &mut PrefixVerifier,
    raw: &[u8],
    prev: DigestBytes,
    current: DigestBytes,
    expected: Error,
    status: Status,
) {
    let before = v.summary();
    let (records, bytes, seq, head) = (
        before.accepted_records,
        before.accepted_bytes,
        before.verified_through,
        before.current_chain,
    );
    assert_eq!(v.verify_frame(raw, prev, current), Err(expected));
    let after = v.summary();
    assert_eq!(after.status(), status);
    assert_eq!(after.failure, Some(expected));
    assert_eq!(after.accepted_records, records);
    assert_eq!(after.accepted_bytes, bytes);
    assert_eq!(after.verified_through, seq);
    assert_eq!(after.current_chain, head);
}

#[test]
fn exact_genesis() {
    let event = decode_event(FIRST).unwrap();
    assert_eq!(genesis(event.stream()).unwrap(), digest(GENESIS));
}

#[test]
fn exact_event_digest() {
    assert_eq!(event_digest(FIRST).unwrap(), digest(DIGEST));
}

#[test]
fn exact_first_link() {
    assert_eq!(
        chain(
            digest(GENESIS),
            Sequence::parse("1").unwrap(),
            digest(DIGEST)
        ),
        digest(ONE)
    );
}

#[test]
fn no_evidence_until_first_frame() {
    let v = verifier();
    let s = v.summary();
    assert_eq!(s.status(), Status::NoEvidence);
    assert_eq!(s.accepted_records, 0);
    assert_eq!(s.accepted_bytes, 0);
    assert_eq!(s.verified_through, None);
    assert_eq!(s.current_chain, digest(GENESIS));
    assert_eq!(s.failure, None);
}

#[test]
fn first_frame_establishes_only_unanchored_consistency() {
    let v = after_first();
    let s = v.summary();
    assert_eq!(s.status(), Status::ConsistentUnanchoredUnauthenticated);
    assert_eq!(s.accepted_records, 1);
    assert_eq!(s.accepted_bytes, 1004);
    assert_eq!(s.verified_through.unwrap().get(), 1);
    assert_eq!(s.current_chain, digest(ONE));
    assert_eq!(s.failure, None);
}

#[test]
fn three_contiguous_frames_match_independent_answers() {
    let mut v = after_first();
    for (n, prev, current, expected) in [
        (
            2,
            ONE,
            TWO,
            "98b1a76f911203248fb395320d02c8557a6f4dce0ef23264488054509e5c50c4",
        ),
        (
            3,
            TWO,
            THREE,
            "7d3f9fcfd30a6d7d900e7dd83c2ed83f47fbf4f4fe3e43c5edb62f06c5e0ef23",
        ),
    ] {
        let raw = canonical(&subsequent(n));
        assert_eq!(event_digest(&raw).unwrap(), digest(expected));
        v.verify_frame(&raw, digest(prev), digest(current)).unwrap();
        let s = v.summary();
        assert_eq!(s.accepted_records, n as usize);
        assert_eq!(s.accepted_bytes, n as usize * 1004);
        assert_eq!(s.verified_through.unwrap().get(), u64::from(n));
        assert_eq!(s.current_chain, digest(current));
        assert_eq!(s.status(), Status::ConsistentUnanchoredUnauthenticated);
    }
}

#[test]
fn another_explicitly_selected_stream_has_its_own_genesis() {
    let mut other = fixture();
    other["stream"]["producer_id"] = json!(OTHER_ID);
    let raw = canonical(&other);
    let mut v = PrefixVerifier::new(decode_event(&raw).unwrap().stream()).unwrap();
    let prev = digest("3c60f0109d2f83a8c6d4abc68bc37cd82999be70a246d849ec1e705d86613717");
    let current = digest("4ed2222ac8c39b2ccee641b164ecbb85716496f3f9eb8b8314b976f2b4c46b02");
    assert_eq!(v.summary().current_chain, prev);
    v.verify_frame(&raw, prev, current).unwrap();
    assert_eq!(v.summary().current_chain, current);
}

#[test]
fn first_sequence_must_be_one_even_with_consistent_hashes() {
    let link = digest("6ef7b8a88b966152f840fd56d1a201c0f6252f4ef71247140673a4e389bc81b7");
    reject(
        &mut verifier(),
        &canonical(&subsequent(2)),
        digest(GENESIS),
        link,
        Error::SequenceMismatch,
        Status::Invalid,
    );
}

#[test]
fn gap_with_recomputed_link_fails() {
    let link = digest("ab9a447935867f8b270b5703aace855ca662b2d5a4081bd2da2e43387a3c5608");
    reject(
        &mut after_first(),
        &canonical(&subsequent(3)),
        digest(ONE),
        link,
        Error::SequenceMismatch,
        Status::Invalid,
    );
}

#[test]
fn reordered_records_cannot_be_repaired_by_late_arrival() {
    let mut v = after_first();
    reject(
        &mut v,
        &canonical(&subsequent(3)),
        digest(TWO),
        digest(THREE),
        Error::SequenceMismatch,
        Status::Invalid,
    );
    reject(
        &mut v,
        &canonical(&subsequent(2)),
        digest(ONE),
        digest(TWO),
        Error::SequenceMismatch,
        Status::Invalid,
    );
}

#[test]
fn replay_is_a_failure() {
    reject(
        &mut after_first(),
        FIRST,
        digest(GENESIS),
        digest(ONE),
        Error::SequenceMismatch,
        Status::Invalid,
    );
}

#[test]
fn duplicate_id_after_an_intervening_record_fails_even_with_valid_link() {
    let mut v = after_first();
    v.verify_frame(&canonical(&subsequent(2)), digest(ONE), digest(TWO))
        .unwrap();
    let mut duplicate = subsequent(3);
    duplicate["event_id"] = fixture()["event_id"].clone();
    let link = digest("a70528b56529a351a2567f9be810c3d334606ada38ec08e0fe654fc03c04c43b");
    reject(
        &mut v,
        &canonical(&duplicate),
        digest(TWO),
        link,
        Error::DuplicateEvent,
        Status::Invalid,
    );
}

#[test]
fn each_component_of_the_expected_stream_is_required() {
    for field in [
        "installation_id",
        "producer_id",
        "generation_id",
        "session_id",
    ] {
        let mut other = subsequent(2);
        other["stream"][field] = json!(OTHER_ID);
        reject(
            &mut after_first(),
            &canonical(&other),
            digest(ONE),
            digest(TWO),
            Error::StreamMismatch,
            Status::Invalid,
        );
    }
}

#[test]
fn wrong_predecessor_with_recomputed_link_fails() {
    let link = digest("f684464f293853ffa75b56d8b7c9307237e90ec06fd349121a84734e82aa02ac");
    reject(
        &mut verifier(),
        FIRST,
        [0; 32],
        link,
        Error::PreviousMismatch,
        Status::Invalid,
    );
}

#[test]
fn bad_current_link_latches_without_advancing() {
    let mut v = after_first();
    let second = canonical(&subsequent(2));
    let mut wrong = digest(TWO);
    wrong[31] ^= 1;
    reject(
        &mut v,
        &second,
        digest(ONE),
        wrong,
        Error::ChainMismatch,
        Status::Invalid,
    );
    reject(
        &mut v,
        &second,
        digest(ONE),
        digest(TWO),
        Error::ChainMismatch,
        Status::Invalid,
    );
}

#[test]
fn changed_payload_fails_against_original_link() {
    let mut changed = fixture();
    changed["payload"]["operation_ref"] = json!("baaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
    let raw = canonical(&changed);
    assert_ne!(event_digest(&raw).unwrap(), digest(DIGEST));
    reject(
        &mut verifier(),
        &raw,
        digest(GENESIS),
        digest(ONE),
        Error::ChainMismatch,
        Status::Invalid,
    );
}

#[test]
fn maximum_sequence_is_hashed_as_u64_and_cannot_restart() {
    let mut event = fixture();
    event["seq"] = json!("9223372036854775807");
    let raw = canonical(&event);
    let seq = decode_event(&raw).unwrap().seq();
    let expected = digest("f4b5eaedab711b7be4b8a0173a61b406d6036e1dd2372a10835e28da74ca6ed8");
    assert_eq!(
        chain(digest(GENESIS), seq, event_digest(&raw).unwrap()),
        expected
    );
    reject(
        &mut verifier(),
        &raw,
        digest(GENESIS),
        expected,
        Error::SequenceMismatch,
        Status::Invalid,
    );
}

fn rejected_before_hashing(raw: &[u8], reason: DecodeError, status: Status) {
    let expected = Error::Decode(reason);
    assert_eq!(event_digest(raw), Err(expected));
    let mut v = verifier();
    reject(&mut v, raw, digest(GENESIS), digest(ONE), expected, status);
    reject(
        &mut v,
        FIRST,
        digest(GENESIS),
        digest(ONE),
        expected,
        status,
    );
}

#[test]
fn noncanonical_bytes_are_never_normalized_for_hashing() {
    let mut padded = FIRST.to_vec();
    padded.push(b'\n');
    rejected_before_hashing(
        &padded,
        DecodeError::Admission(ExperimentalAdmissionError::NonCanonical),
        Status::Invalid,
    );
}

#[test]
fn unsupported_semantics_are_distinct_from_inconsistent_links() {
    let mut unsupported = fixture();
    unsupported["kind"] = json!("file.read");
    rejected_before_hashing(
        &canonical(&unsupported),
        DecodeError::Observation,
        Status::Unsupported,
    );
}

#[test]
fn legacy_schema_has_no_fallback() {
    let mut legacy = fixture();
    legacy["schema"] = json!("infranerv.event/1");
    rejected_before_hashing(
        &canonical(&legacy),
        DecodeError::Schema,
        Status::Unsupported,
    );
}

#[test]
fn a_valid_legacy_envelope_is_rejected_by_the_integrity_path() {
    let raw = canonical(&json!({
        "schema": "infranerv.event/1", "event_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "session_id": "01ARZ3NDEKTSV4RRFFQ69G5FAW", "host_id": "test", "seq": 1,
        "t_mono_ns": "1", "t_wall": "2026-01-01T00:00:00Z", "source": "ebpf",
        "grade": "kernel-verified", "actor": {"kind": "test", "id": "test"},
        "kind": "file.open", "payload": {}
    }));
    serde_json::from_slice::<infranerv_protocol::EventEnvelope>(&raw)
        .unwrap()
        .validate()
        .unwrap();
    rejected_before_hashing(&raw, DecodeError::Structure, Status::Invalid);
}

#[test]
fn per_event_resource_failure_is_terminal() {
    let oversized = vec![b' '; 65_537];
    rejected_before_hashing(
        &oversized,
        DecodeError::Admission(ExperimentalAdmissionError::TooLarge),
        Status::ResourceLimited,
    );
}

#[test]
fn errors_and_sources_omit_sensitive_markers() {
    let mut unknown = fixture();
    unknown["PRIVATE_NAME"] = json!("PRIVATE_VALUE");
    let mut invalid = fixture();
    invalid["seq"] = json!("PRIVATE_SEQUENCE");
    for raw in [
        canonical(&unknown),
        canonical(&invalid),
        br#"{"PRIVATE_NAME":1,"PRIVATE_NAME":2}"#.to_vec(),
    ] {
        let mut v = verifier();
        let error = v
            .verify_frame(&raw, digest(GENESIS), digest(ONE))
            .unwrap_err();
        assert_eq!(v.summary().failure, Some(error));
        let mut cause: Option<&dyn std::error::Error> = Some(&error);
        while let Some(err) = cause {
            assert!(!format!("{err} {err:?}").contains("PRIVATE_"));
            cause = err.source();
        }
    }
}
