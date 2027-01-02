//! Sequential consistency checks for one experimental stream, starting at genesis.
//!
//! An attacker can rewrite events and recompute an unanchored chain. A consistent
//! prefix cannot establish authenticity, completeness, provenance, coverage,
//! delivery, or operation success. In particular, a missing tail is undetectable.

use std::collections::HashSet;

use sha2::{Digest, Sha256};

use super::{DecodeError, Event, Sequence, Stream, UuidV4, decode_event};
use crate::canonical::ExperimentalAdmissionError;

pub type DigestBytes = [u8; 32];

/// Provisional per-verifier budgets, independent of the storage format.
pub const MAX_RECORDS: usize = 65_536;
pub const MAX_EVENT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IntegrityError {
    #[error("event rejected: {0}")]
    Decode(#[from] DecodeError),
    #[error("stream encoding failed")]
    StreamEncoding,
    #[error("input exceeds framing length")]
    LengthOverflow,
    #[error("different stream")]
    StreamMismatch,
    #[error("noncontiguous sequence")]
    SequenceMismatch,
    #[error("sequence exhausted")]
    SequenceExhausted,
    #[error("repeated event identifier")]
    DuplicateEvent,
    #[error("predecessor mismatch")]
    PreviousMismatch,
    #[error("chain mismatch")]
    ChainMismatch,
    #[error("record budget exhausted")]
    RecordLimit,
    #[error("aggregate event byte budget exhausted")]
    ByteLimit,
    #[error("event identifier registry reservation failed")]
    Allocation,
}

fn framed_hash(domain: &[u8], bytes: &[u8]) -> Result<DigestBytes, IntegrityError> {
    let length = u32::try_from(bytes.len()).map_err(|_| IntegrityError::LengthOverflow)?;
    Ok(Sha256::new()
        .chain_update(domain)
        .chain_update(length.to_be_bytes())
        .chain_update(bytes)
        .finalize()
        .into())
}

/// Hash just the four validated identifiers using canonical JSON key ordering.
pub fn genesis(stream: &Stream<'_>) -> Result<DigestBytes, IntegrityError> {
    #[derive(serde::Serialize)]
    struct Fields<'a> {
        installation_id: &'a str,
        producer_id: &'a str,
        generation_id: &'a str,
        session_id: &'a str,
    }

    let bytes = serde_json_canonicalizer::to_vec(&Fields {
        installation_id: stream.installation_id.as_str(),
        producer_id: stream.producer_id.as_str(),
        generation_id: stream.generation_id.as_str(),
        session_id: stream.session_id.as_str(),
    })
    .map_err(|_| IntegrityError::StreamEncoding)?;
    framed_hash(b"infranerv.event.genesis/1\0", &bytes)
}

fn decode_and_digest(raw: &[u8]) -> Result<(Event<'_>, DigestBytes), IntegrityError> {
    let event = decode_event(raw)?;
    let digest = framed_hash(b"infranerv.event.bytes/1\0", raw)?;
    Ok((event, digest))
}

/// Hash the exact bytes accepted by the typed experimental decoder.
pub fn event_digest(raw: &[u8]) -> Result<DigestBytes, IntegrityError> {
    decode_and_digest(raw).map(|(_, digest)| digest)
}

/// Compute one link from binary digests. Use PrefixVerifier to check a frame.
pub fn chain(previous: DigestBytes, seq: Sequence, digest: DigestBytes) -> DigestBytes {
    Sha256::new()
        .chain_update(b"infranerv.event.chain/1\0")
        .chain_update(previous)
        .chain_update(seq.get().to_be_bytes())
        .chain_update(digest)
        .finalize()
        .into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationStatus {
    NoEvidence,
    ConsistentUnanchoredUnauthenticated,
    Invalid,
    Unsupported,
    ResourceLimited,
}

/// The counters and digest always describe the last accepted prefix, even after failure.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Summary {
    pub accepted_records: usize,
    pub accepted_bytes: usize,
    pub verified_through: Option<Sequence>,
    /// Genesis until the first frame is accepted.
    pub current_chain: DigestBytes,
    /// The first failure is terminal for this instance.
    pub failure: Option<IntegrityError>,
}

impl Summary {
    pub fn status(&self) -> VerificationStatus {
        use ExperimentalAdmissionError as Admission;
        use IntegrityError as Error;
        use VerificationStatus as Status;
        match self.failure {
            None if self.verified_through.is_none() => Status::NoEvidence,
            None => Status::ConsistentUnanchoredUnauthenticated,
            Some(
                Error::RecordLimit
                | Error::ByteLimit
                | Error::Allocation
                | Error::LengthOverflow
                | Error::Decode(DecodeError::Admission(
                    Admission::TooLarge
                    | Admission::TooDeep
                    | Admission::TooManyMembers
                    | Admission::TooManyElements
                    | Admission::TooManyTokens,
                )),
            ) => Status::ResourceLimited,
            Some(
                Error::StreamEncoding
                | Error::Decode(
                    DecodeError::Schema
                    | DecodeError::ClockState
                    | DecodeError::Source
                    | DecodeError::Attribution
                    | DecodeError::Privacy
                    | DecodeError::Observation,
                ),
            ) => Status::Unsupported,
            Some(_) => Status::Invalid,
        }
    }
}

type Id = [u8; 36];

fn owned_id(id: UuidV4<'_>) -> Result<Id, IntegrityError> {
    id.as_str()
        .as_bytes()
        .try_into()
        .map_err(|_| DecodeError::Identity.into())
}

fn stream_key(stream: &Stream<'_>) -> Result<[Id; 4], IntegrityError> {
    Ok([
        owned_id(stream.installation_id)?,
        owned_id(stream.producer_id)?,
        owned_id(stream.generation_id)?,
        owned_id(stream.session_id)?,
    ])
}

fn next_sequence(through: Option<Sequence>) -> Result<u64, IntegrityError> {
    through
        .map_or(0, Sequence::get)
        .checked_add(1)
        .filter(|&n| n <= i64::MAX as u64)
        .ok_or(IntegrityError::SequenceExhausted)
}

/// Owns four stream identifiers and an exact set of all accepted event IDs.
/// The set grows fallibly by one 36-byte key per record plus hash table overhead.
/// No event bytes or temporary decoding allocations are retained between calls.
/// There is no eviction or resume. Start a fresh instance and replay from genesis.
pub struct PrefixVerifier {
    stream: [Id; 4],
    seen: HashSet<Id>,
    summary: Summary,
    max_records: usize,
    max_bytes: usize,
}

impl PrefixVerifier {
    /// Select the expected stream independently of submitted frames.
    pub fn new(stream: &Stream<'_>) -> Result<Self, IntegrityError> {
        Ok(Self {
            stream: stream_key(stream)?,
            seen: HashSet::new(),
            summary: Summary {
                accepted_records: 0,
                accepted_bytes: 0,
                verified_through: None,
                current_chain: genesis(stream)?,
                failure: None,
            },
            max_records: MAX_RECORDS,
            max_bytes: MAX_EVENT_BYTES,
        })
    }

    pub fn summary(&self) -> &Summary {
        &self.summary
    }

    /// Submit one frame in order. Every subsequent call returns the first failure.
    pub fn verify_frame(
        &mut self,
        raw: &[u8],
        previous: DigestBytes,
        current: DigestBytes,
    ) -> Result<(), IntegrityError> {
        if let Some(error) = self.summary.failure {
            return Err(error);
        }
        let result = self.check_and_append(raw, previous, current);
        if let Err(error) = result {
            self.summary.failure = Some(error);
        }
        result
    }

    fn check_and_append(
        &mut self,
        raw: &[u8],
        previous: DigestBytes,
        current: DigestBytes,
    ) -> Result<(), IntegrityError> {
        let records = self
            .summary
            .accepted_records
            .checked_add(1)
            .filter(|&n| n <= self.max_records)
            .ok_or(IntegrityError::RecordLimit)?;
        let bytes = self
            .summary
            .accepted_bytes
            .checked_add(raw.len())
            .filter(|&n| n <= self.max_bytes)
            .ok_or(IntegrityError::ByteLimit)?;

        let (event, digest) = decode_and_digest(raw)?;
        if stream_key(event.stream())? != self.stream {
            return Err(IntegrityError::StreamMismatch);
        }
        if event.seq().get() != next_sequence(self.summary.verified_through)? {
            return Err(IntegrityError::SequenceMismatch);
        }
        let id = owned_id(event.event_id())?;
        if self.seen.contains(&id) {
            return Err(IntegrityError::DuplicateEvent);
        }
        if previous != self.summary.current_chain {
            return Err(IntegrityError::PreviousMismatch);
        }
        let computed = chain(self.summary.current_chain, event.seq(), digest);
        if current != computed {
            return Err(IntegrityError::ChainMismatch);
        }

        // Finish every fallible check before committing the ID and prefix together.
        self.seen
            .try_reserve(1)
            .map_err(|_| IntegrityError::Allocation)?;
        self.seen.insert(id);
        self.summary = Summary {
            accepted_records: records,
            accepted_bytes: bytes,
            verified_through: Some(event.seq()),
            current_chain: computed,
            failure: None,
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &[u8] = include_bytes!("../../tests/fixtures/v06_01.json");
    const GENESIS: &str = "d9e685cb357d93d0be4d71531be17eaad00366b85950af8023f8052a57ee878e";
    const ONE: &str = "5e802187e6c282748ead927ca3873a8d19f55e462f5f24046ba6464d0f7f937a";
    // Independently calculated with Python hashlib and big-endian struct.pack.
    const TWO: &str = "49afb36278a0fa52dafb250fc1587566bfac2eef55791dd25f9785922512e625";

    fn digest(hex: &str) -> DigestBytes {
        hex::decode(hex).unwrap().try_into().unwrap()
    }

    fn second() -> Vec<u8> {
        let mut value: serde_json::Value = serde_json::from_slice(FIRST).unwrap();
        value["seq"] = "2".into();
        value["event_id"] = "00000002-1111-4111-8111-111111111111".into();
        value["payload"]["operation_ref"] = "00000002-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into();
        value["time"]["mono_ns"] = "1000001".into();
        serde_json_canonicalizer::to_vec(&value).unwrap()
    }

    fn verifier() -> PrefixVerifier {
        PrefixVerifier::new(decode_event(FIRST).unwrap().stream()).unwrap()
    }

    #[test]
    fn production_budgets() {
        let verifier = verifier();
        assert_eq!(verifier.max_records, 65_536);
        assert_eq!(verifier.max_bytes, 67_108_864);
    }

    fn check_limit(mut verifier: PrefixVerifier, expected: IntegrityError) {
        verifier
            .verify_frame(FIRST, digest(GENESIS), digest(ONE))
            .unwrap();
        assert_eq!(
            verifier.verify_frame(&second(), digest(ONE), digest(TWO)),
            Err(expected)
        );
        assert_eq!(
            verifier.summary.status(),
            VerificationStatus::ResourceLimited
        );
        assert_eq!(verifier.summary.failure, Some(expected));
        assert_eq!(verifier.summary.accepted_records, 1);
        assert_eq!(verifier.summary.accepted_bytes, FIRST.len());
        assert_eq!(verifier.summary.verified_through.unwrap().get(), 1);
        assert_eq!(verifier.summary.current_chain, digest(ONE));
        assert_eq!(verifier.seen.len(), 1);
        assert_eq!(
            verifier.verify_frame(b"{}", [0; 32], [0; 32]),
            Err(expected)
        );
    }

    #[test]
    fn record_limit_is_inclusive_and_terminal() {
        let mut verifier = verifier();
        verifier.max_records = 1;
        check_limit(verifier, IntegrityError::RecordLimit);
    }

    #[test]
    fn aggregate_limit_accepts_exact_fit_and_rejects_one_byte_over() {
        let total = FIRST.len() + second().len();
        let mut exact = verifier();
        exact.max_bytes = total;
        exact
            .verify_frame(FIRST, digest(GENESIS), digest(ONE))
            .unwrap();
        exact
            .verify_frame(&second(), digest(ONE), digest(TWO))
            .unwrap();
        assert_eq!(exact.summary.accepted_bytes, total);

        let mut short = verifier();
        short.max_bytes = total - 1;
        check_limit(short, IntegrityError::ByteLimit);
    }

    #[test]
    fn failed_link_does_not_register_an_id() {
        let mut verifier = verifier();
        verifier
            .verify_frame(FIRST, digest(GENESIS), digest(ONE))
            .unwrap();
        assert_eq!(
            verifier.verify_frame(&second(), digest(ONE), [0; 32]),
            Err(IntegrityError::ChainMismatch)
        );
        assert_eq!(verifier.seen.len(), 1);
        assert!(
            verifier
                .seen
                .contains(&owned_id(decode_event(FIRST).unwrap().event_id()).unwrap())
        );
    }

    #[test]
    fn sequence_cannot_pass_u63_maximum() {
        let last = Sequence::parse("9223372036854775807").unwrap();
        assert_eq!(
            next_sequence(Some(last)),
            Err(IntegrityError::SequenceExhausted)
        );
    }
}
