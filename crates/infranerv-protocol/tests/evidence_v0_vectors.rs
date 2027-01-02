//! Synthetic known answers for infranerv.event/0 revision 1.
//! Framing and rejection checks are local to these tests. JSON admission alone
//! does not validate the experimental event profile.

use infranerv_protocol::canonical::admit_and_canonicalize_raw;
use serde_json::Value;
use sha2::{Digest, Sha256};

const EVENT: &[u8] = include_bytes!("fixtures/v06_01.json");
const STREAM: &[u8] = br#"{"generation_id":"44444444-4444-4444-8444-444444444444","installation_id":"22222222-2222-4222-8222-222222222222","producer_id":"33333333-3333-4333-8333-333333333333","session_id":"55555555-5555-4555-8555-555555555555"}"#;

const RAW_SHA256: &str = "9bff8893799be78acaa158cd24ec8b07f98ec17d0c9cf732d9e1b1f42f18a6c3";
const GENESIS: &str = "d9e685cb357d93d0be4d71531be17eaad00366b85950af8023f8052a57ee878e";
const EVENT_DIGEST: &str = "8dc0d52721c15245d5053973965225109219ee4e15dad9d8b26b8acbf6a6fe02";
const CHAIN_ONE: &str = "5e802187e6c282748ead927ca3873a8d19f55e462f5f24046ba6464d0f7f937a";

const GENESIS_DOMAIN: &[u8] = b"infranerv.event.genesis/1\0";
const EVENT_DOMAIN: &[u8] = b"infranerv.event.bytes/1\0";
const CHAIN_DOMAIN: &[u8] = b"infranerv.event.chain/1\0";

fn length_prefixed_digest(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let len = u32::try_from(bytes.len()).expect("vector length must fit in u32");
    Sha256::new()
        .chain_update(domain)
        .chain_update(len.to_be_bytes())
        .chain_update(bytes)
        .finalize()
        .into()
}

fn genesis() -> [u8; 32] {
    length_prefixed_digest(GENESIS_DOMAIN, STREAM)
}

fn chain(previous: [u8; 32], seq: u64, digest: [u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(CHAIN_DOMAIN)
        .chain_update(previous)
        .chain_update(seq.to_be_bytes())
        .chain_update(digest)
        .finalize()
        .into()
}

#[test]
fn canonical_event_exact_bytes() {
    assert_eq!(EVENT.len(), 1004);
    assert_eq!(hex::encode(Sha256::digest(EVENT)), RAW_SHA256);
    assert_eq!(admit_and_canonicalize_raw(EVENT).unwrap(), EVENT);

    let event: Value = serde_json::from_slice(EVENT).unwrap();
    assert_eq!(event["schema"], "infranerv.event/0");
    assert_eq!(event["schema_rev"], 1);
    assert_eq!(event["seq"], "1");
}

#[test]
fn stream_genesis_known_answer() {
    let event: Value = serde_json::from_slice(EVENT).unwrap();
    let stream = serde_json::to_vec(&event["stream"]).unwrap();
    assert_eq!(admit_and_canonicalize_raw(&stream).unwrap(), STREAM);
    assert_eq!(hex::encode(genesis()), GENESIS);
}

#[test]
fn event_digest_known_answer() {
    let digest = length_prefixed_digest(EVENT_DOMAIN, EVENT);
    assert_eq!(hex::encode(digest), EVENT_DIGEST);
}

#[test]
fn chain_one_known_answer() {
    let digest = length_prefixed_digest(EVENT_DOMAIN, EVENT);
    assert_eq!(hex::encode(chain(genesis(), 1, digest)), CHAIN_ONE);
}

#[test]
fn payload_mutation_breaks_digest() {
    let mut event: Value = serde_json::from_slice(EVENT).unwrap();
    event["payload"]["operation_ref"] = "baaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into();
    let mutated = admit_and_canonicalize_raw(&serde_json::to_vec(&event).unwrap()).unwrap();
    assert_eq!(mutated.len(), EVENT.len());
    let digest = length_prefixed_digest(EVENT_DOMAIN, &mutated);
    assert_ne!(hex::encode(digest), EVENT_DIGEST);
}

#[test]
fn wrong_previous_breaks_chain() {
    let mut previous = genesis();
    previous[0] ^= 1;
    let digest = length_prefixed_digest(EVENT_DOMAIN, EVENT);
    assert_ne!(hex::encode(chain(previous, 1, digest)), CHAIN_ONE);
}

#[test]
fn wrong_sequence_breaks_chain() {
    let digest = length_prefixed_digest(EVENT_DOMAIN, EVENT);
    assert_ne!(hex::encode(chain(genesis(), 2, digest)), CHAIN_ONE);
}

#[test]
fn noncanonical_whitespace_rejected() {
    let mut padded = EVENT.to_vec();
    padded.push(b'\n');
    // Admission normalizes whitespace. The vector requires byte-for-byte equality.
    let canonical = admit_and_canonicalize_raw(&padded).unwrap();
    assert_eq!(canonical, EVENT);
    assert_ne!(padded, canonical);
    let digest = length_prefixed_digest(EVENT_DOMAIN, &padded);
    assert_ne!(hex::encode(digest), EVENT_DIGEST);
}

#[test]
fn domain_substitution_rejected() {
    let digest = length_prefixed_digest(GENESIS_DOMAIN, EVENT);
    assert_ne!(hex::encode(digest), EVENT_DIGEST);
}
