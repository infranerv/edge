//! Read-only verification of the first INSEG001 segment of a self-declared stream.
//! An attacker can recompute an unanchored chain and footer. Finalization cannot
//! authenticate the producer, approve a privacy profile, or prove coverage or
//! session completeness.

use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};

use super::integrity::{DigestBytes, IntegrityError, PrefixVerifier, Summary, VerificationStatus};
use super::{Event, Sequence, Stream, U63, UuidV4, wire};
use crate::canonical::{ExperimentalAdmissionError, admit_experimental_canonical_raw};

const MAGIC: &[u8; 8] = b"INSEG001";
const MAX_SEGMENT: usize = 67_108_864;
const MAX_HEADER: usize = 16_384;
const MAX_EVENT: usize = 65_536;
const MAX_FOOTER: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    SegmentTooLarge,
    Magic,
    Length,
    Truncated,
    MissingFooter,
    FrameType,
    Admission(ExperimentalAdmissionError),
    Header,
    Format,
    SubsequentSegment,
    FirstSequence,
    Predecessor,
    Event(IntegrityError),
    EmptySegment,
    Footer,
    RecordCount,
    LastSequence,
    LastChain,
    SegmentDigest,
    TrailingBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Issue {
    /// Zero-based start of the offending field, object or frame, or EOF on truncation.
    pub offset: u64,
    pub problem: Problem,
}

fn at(offset: usize, problem: Problem) -> Issue {
    // Every offset is bounded by MAX_SEGMENT.
    Issue {
        offset: offset as u64,
        problem,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentStatus {
    FinalizedUnanchoredUnauthenticated,
    Incomplete(Issue),
    Invalid(Issue),
    Unsupported(Issue),
    ResourceLimited(Issue),
}

use SegmentStatus::{Incomplete, Invalid, ResourceLimited, Unsupported};

#[derive(Debug, PartialEq, Eq)]
pub struct SegmentReport {
    pub status: SegmentStatus,
    pub accepted_records: usize,
    pub accepted_event_bytes: usize,
    pub verified_through: Option<Sequence>,
    /// Absent before header validation, genesis before the first accepted frame.
    pub current_chain: Option<DigestBytes>,
    /// Present only after a matching footer and strict EOF.
    pub segment_digest: Option<DigestBytes>,
    /// Covers the entire supplied slice, including any rejected tail. Absent above the size cap.
    pub raw_file_sha256: Option<DigestBytes>,
}

/// Caller-owned input is outside the verifier's retained-state budget. Parsing
/// borrows bounded slices and retains only the prefix verifier and hash state
/// between frames. No data is read beyond the first error to recover framing.
#[must_use]
pub fn verify_segment(raw: &[u8]) -> SegmentReport {
    let mut report = SegmentReport {
        status: ResourceLimited(at(0, Problem::SegmentTooLarge)),
        accepted_records: 0,
        accepted_event_bytes: 0,
        verified_through: None,
        current_chain: None,
        segment_digest: None,
        raw_file_sha256: None,
    };
    if raw.len() > MAX_SEGMENT {
        return report;
    }

    report.raw_file_sha256 = Some(Sha256::digest(raw).into());
    let mut reader = Reader { raw, pos: 0 };
    let mut verifier = match reader.header() {
        Ok(verifier) => verifier,
        Err(status) => {
            report.status = status;
            return report;
        }
    };
    report.status = match reader.frames(&mut verifier) {
        Ok(digest) => {
            report.segment_digest = Some(digest);
            SegmentStatus::FinalizedUnanchoredUnauthenticated
        }
        Err(status) => status,
    };
    let prefix = verifier.summary();
    report.accepted_records = prefix.accepted_records;
    report.accepted_event_bytes = prefix.accepted_bytes;
    report.verified_through = prefix.verified_through;
    report.current_chain = Some(prefix.current_chain);
    report
}

struct Reader<'a> {
    raw: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], SegmentStatus> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&n| n <= MAX_SEGMENT)
            .ok_or_else(|| Invalid(at(self.pos, Problem::Length)))?;
        let slice = self
            .raw
            .get(self.pos..end)
            .ok_or_else(|| Incomplete(at(self.raw.len(), Problem::Truncated)))?;
        self.pos = end;
        Ok(slice)
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], SegmentStatus> {
        self.take(N)?
            .try_into()
            .map_err(|_| Invalid(at(self.pos, Problem::Length)))
    }

    fn body(&mut self, limit: usize, suffix: usize) -> Result<&'a [u8], SegmentStatus> {
        let start = self.pos;
        let bad_length = Invalid(at(start, Problem::Length));
        let remaining = self.raw.get(start..).ok_or(bad_length)?;
        if remaining.len() < 4 {
            // Even a partial big-endian length can already exceed the limit.
            let mut minimum = [0; 4];
            minimum[..remaining.len()].copy_from_slice(remaining);
            if u32::from_be_bytes(minimum) as usize > limit {
                return Err(bad_length);
            }
        }
        let len = usize::try_from(u32::from_be_bytes(self.fixed()?)).map_err(|_| bad_length)?;
        if len == 0
            || len > limit
            || self
                .pos
                .checked_add(len)
                .and_then(|end| end.checked_add(suffix))
                .is_none_or(|end| end > MAX_SEGMENT)
        {
            return Err(bad_length);
        }
        self.take(len)
    }

    fn header(&mut self) -> Result<PrefixVerifier, SegmentStatus> {
        if !self.raw.starts_with(MAGIC) && !MAGIC.starts_with(self.raw) {
            return Err(Invalid(at(0, Problem::Magic)));
        }
        self.take(MAGIC.len())?;
        let bytes = self.body(MAX_HEADER, 0)?;
        let start = self.pos - bytes.len();
        admit(bytes, start)?;
        let malformed = Invalid(at(start, Problem::Header));
        let header: Header<'_> = serde_json::from_slice(bytes).map_err(|_| malformed)?;
        let ids = header.stream;
        let stream = Stream {
            installation_id: UuidV4::parse(ids.installation_id).map_err(|_| malformed)?,
            producer_id: UuidV4::parse(ids.producer_id).map_err(|_| malformed)?,
            generation_id: UuidV4::parse(ids.generation_id).map_err(|_| malformed)?,
            session_id: UuidV4::parse(ids.session_id).map_err(|_| malformed)?,
        };
        UuidV4::parse(header.segment_id).map_err(|_| malformed)?;
        let number = Sequence::parse(header.segment_number).map_err(|_| malformed)?;
        let first = Sequence::parse(header.first_seq).map_err(|_| malformed)?;
        let previous = digest(header.previous_chain).ok_or(malformed)?;
        // Syntax only. This verifier has no approved-profile registry.
        digest(header.privacy_profile_digest).ok_or(malformed)?;
        if header.format != "INSEG001"
            || header.schema != Event::SCHEMA
            || header.schema_rev != Event::SCHEMA_REV
            || header.encoding != "infranerv.jcs/1"
        {
            return Err(Unsupported(at(start, Problem::Format)));
        }
        if number.get() != 1 {
            return Err(Unsupported(at(start, Problem::SubsequentSegment)));
        }
        if first.get() != 1 {
            return Err(Invalid(at(start, Problem::FirstSequence)));
        }
        let verifier = PrefixVerifier::new(&stream)
            .map_err(|err| Unsupported(at(start, Problem::Event(err))))?;
        if previous != verifier.summary().current_chain {
            return Err(Invalid(at(start, Problem::Predecessor)));
        }
        Ok(verifier)
    }

    fn frames(&mut self, verifier: &mut PrefixVerifier) -> Result<DigestBytes, SegmentStatus> {
        let mut hash = Sha256::new();
        hash.update(b"infranerv.segment.bytes/1\0");
        hash.update(&self.raw[..self.pos]);
        while self.pos < self.raw.len() {
            let start = self.pos;
            match self.fixed::<1>()?[0] {
                0x01 => {
                    let event = self.body(MAX_EVENT, 64)?;
                    let previous = self.fixed()?;
                    let current = self.fixed()?;
                    if let Err(err) = verifier.verify_frame(event, previous, current) {
                        let issue = at(start, Problem::Event(err));
                        return Err(match verifier.summary().status() {
                            VerificationStatus::ResourceLimited => ResourceLimited(issue),
                            VerificationStatus::Unsupported => Unsupported(issue),
                            _ => Invalid(issue),
                        });
                    }
                    hash.update(&self.raw[start..self.pos]);
                }
                0xff => {
                    let footer = self.body(MAX_FOOTER, 0)?;
                    if self.pos != self.raw.len() {
                        return Err(Invalid(at(self.pos, Problem::TrailingBytes)));
                    }
                    let computed = hash.finalize().into();
                    check_footer(
                        footer,
                        self.pos - footer.len(),
                        verifier.summary(),
                        computed,
                    )?;
                    return Ok(computed);
                }
                _ => return Err(Invalid(at(start, Problem::FrameType))),
            }
        }
        Err(Incomplete(at(self.pos, Problem::MissingFooter)))
    }
}

fn admit(bytes: &[u8], start: usize) -> Result<(), SegmentStatus> {
    use ExperimentalAdmissionError as Error;
    admit_experimental_canonical_raw(bytes).map_err(|err| {
        let issue = at(start, Problem::Admission(err));
        match err {
            Error::TooLarge
            | Error::TooDeep
            | Error::TooManyMembers
            | Error::TooManyElements
            | Error::TooManyTokens => ResourceLimited(issue),
            _ => Invalid(issue),
        }
    })
}

fn digest(text: &str) -> Option<DigestBytes> {
    if text.len() != 64 || text.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let mut out = [0; 32];
    hex::decode_to_slice(text, &mut out).ok()?;
    Some(out)
}

fn check_footer(
    bytes: &[u8],
    start: usize,
    prefix: &Summary,
    computed: DigestBytes,
) -> Result<(), SegmentStatus> {
    admit(bytes, start)?;
    let malformed = Invalid(at(start, Problem::Footer));
    let footer: Footer<'_> = serde_json::from_slice(bytes).map_err(|_| malformed)?;
    let count = U63::parse(footer.record_count).map_err(|_| malformed)?;
    let first = Sequence::parse(footer.first_seq).map_err(|_| malformed)?;
    let last = Sequence::parse(footer.last_seq).map_err(|_| malformed)?;
    let chain = digest(footer.last_chain).ok_or(malformed)?;
    let claimed = digest(footer.segment_digest).ok_or(malformed)?;
    let through = prefix
        .verified_through
        .ok_or_else(|| Invalid(at(start, Problem::EmptySegment)))?;
    if count.get() != prefix.accepted_records as u64 {
        return Err(Invalid(at(start, Problem::RecordCount)));
    }
    if first.get() != 1 {
        return Err(Invalid(at(start, Problem::FirstSequence)));
    }
    if last != through {
        return Err(Invalid(at(start, Problem::LastSequence)));
    }
    if chain != prefix.current_chain {
        return Err(Invalid(at(start, Problem::LastChain)));
    }
    if claimed != computed {
        return Err(Invalid(at(start, Problem::SegmentDigest)));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header<'a> {
    format: &'a str,
    segment_id: &'a str,
    #[serde(borrow, deserialize_with = "stream_object")]
    stream: wire::Stream<'a>,
    segment_number: &'a str,
    first_seq: &'a str,
    previous_chain: &'a str,
    schema: &'a str,
    schema_rev: u32,
    encoding: &'a str,
    privacy_profile_digest: &'a str,
}

// Serde's derived struct visitor also accepts positional arrays. Require a map.
fn stream_object<'de, D: Deserializer<'de>>(d: D) -> Result<wire::Stream<'de>, D::Error> {
    struct Object;
    impl<'de> Visitor<'de> for Object {
        type Value = wire::Stream<'de>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a stream object")
        }
        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
            wire::Stream::deserialize(MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(Object)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Footer<'a> {
    record_count: &'a str,
    first_seq: &'a str,
    last_seq: &'a str,
    last_chain: &'a str,
    segment_digest: &'a str,
}
