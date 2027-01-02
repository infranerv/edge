//! Structural decoding for the experimental file.open entry subset only.
//! An attempted open establishes neither access nor the authenticity of any claim.

pub mod integrity;
pub mod segment;

use crate::canonical::{ExperimentalAdmissionError, admit_experimental_canonical_raw};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    #[error("canonical admission failed: {0}")]
    Admission(#[from] ExperimentalAdmissionError),
    #[error("invalid event structure")]
    Structure,
    #[error("unsupported schema or revision")]
    Schema,
    #[error("invalid UUIDv4")]
    Identity,
    #[error("invalid unsigned 63-bit decimal")]
    U63,
    #[error("invalid signed 64-bit decimal")]
    I64,
    #[error("sequence must be positive")]
    ZeroSequence,
    #[error("unsupported clock state")]
    ClockState,
    #[error("unsupported source or provenance")]
    Source,
    #[error("unsupported attribution")]
    Attribution,
    #[error("unsupported privacy settings")]
    Privacy,
    #[error("unsupported observation")]
    Observation,
}

/// A syntactically valid identifier. Uniqueness is a separate stream-level check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UuidV4<'a>(&'a str);

impl<'a> UuidV4<'a> {
    pub fn parse(text: &'a str) -> Result<Self, DecodeError> {
        if text.len() != 36
            || !text.bytes().enumerate().all(|(index, byte)| match index {
                8 | 13 | 18 | 23 => byte == b'-',
                14 => byte == b'4',
                19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
                _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
            })
        {
            return Err(DecodeError::Identity);
        }
        Ok(Self(text))
    }

    pub fn as_str(self) -> &'a str {
        self.0
    }
}

fn unsigned_decimal(text: &str) -> bool {
    text == "0"
        || (matches!(text.as_bytes().first(), Some(b'1'..=b'9'))
            && text.bytes().all(|b| b.is_ascii_digit()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct U63(u64);

impl U63 {
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        if text.len() > 19 || !unsigned_decimal(text) {
            return Err(DecodeError::U63);
        }
        text.parse::<u64>()
            .ok()
            .filter(|&n| n <= i64::MAX as u64)
            .map(Self)
            .ok_or(DecodeError::U63)
    }

    pub fn get(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct I64Decimal(i64);

impl I64Decimal {
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        let digits = text.strip_prefix('-').unwrap_or(text);
        if digits.len() > 19 || !unsigned_decimal(digits) || text == "-0" {
            return Err(DecodeError::I64);
        }
        text.parse::<i64>().map(Self).map_err(|_| DecodeError::I64)
    }

    pub fn get(self) -> i64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sequence(U63);

impl Sequence {
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        let value = U63::parse(text)?;
        if value.get() == 0 {
            return Err(DecodeError::ZeroSequence);
        }
        Ok(Self(value))
    }

    pub fn get(self) -> u64 {
        self.0.get()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockState {
    Calibrated,
    Estimated,
    Unsynchronized,
    Unknown,
}

// Only shared references to these closed records leave the validated event.
#[derive(Debug)]
#[non_exhaustive]
pub struct Stream<'a> {
    pub installation_id: UuidV4<'a>,
    pub producer_id: UuidV4<'a>,
    pub generation_id: UuidV4<'a>,
    pub session_id: UuidV4<'a>,
}

#[derive(Debug)]
#[non_exhaustive]
pub struct Source<'a> {
    pub kind: &'a str,
    pub adapter: &'a str,
    pub adapter_rev: &'a str,
    pub source_ref: UuidV4<'a>,
}

#[derive(Debug)]
#[non_exhaustive]
pub struct Time<'a> {
    pub clock_ref: UuidV4<'a>,
    pub clock_state: ClockState,
    pub mono_ns: U63,
    pub wall_ns: Option<I64Decimal>,
    pub uncertainty_ns: Option<U63>,
}

#[derive(Debug)]
#[non_exhaustive]
pub struct Attribution<'a> {
    pub scope: &'a str,
    pub refs: [UuidV4<'a>; 1],
}

#[derive(Debug)]
#[non_exhaustive]
pub struct Privacy<'a> {
    pub class: &'a str,
    pub profile_rev: &'a str,
    pub transforms: [&'a str; 1],
}

#[derive(Debug)]
#[non_exhaustive]
pub struct FileOpenEntry<'a> {
    pub operation_ref: UuidV4<'a>,
    pub phase: &'a str,
    pub path_class: &'a str,
    pub path_resolution: &'a str,
}

/// A structurally validated observation borrowing its text from the input.
#[derive(Debug)]
pub struct Event<'a> {
    event_id: UuidV4<'a>,
    stream: Stream<'a>,
    seq: Sequence,
    source: Source<'a>,
    time: Time<'a>,
    attribution: Attribution<'a>,
    coverage_ref: UuidV4<'a>,
    privacy: Privacy<'a>,
    payload: FileOpenEntry<'a>,
}

impl<'a> Event<'a> {
    pub const SCHEMA: &'static str = "infranerv.event/0";
    pub const SCHEMA_REV: u32 = 1;
    pub const KIND: &'static str = "file.open";
    pub const OUTCOME: &'static str = "attempted";
    pub const PROVENANCE: &'static str = "kernel_observed";

    pub fn event_id(&self) -> UuidV4<'a> {
        self.event_id
    }
    pub fn stream(&self) -> &Stream<'a> {
        &self.stream
    }
    pub fn seq(&self) -> Sequence {
        self.seq
    }
    pub fn source(&self) -> &Source<'a> {
        &self.source
    }
    pub fn time(&self) -> &Time<'a> {
        &self.time
    }
    pub fn attribution(&self) -> &Attribution<'a> {
        &self.attribution
    }
    pub fn coverage_ref(&self) -> UuidV4<'a> {
        self.coverage_ref
    }
    pub fn privacy(&self) -> &Privacy<'a> {
        &self.privacy
    }
    pub fn payload(&self) -> &FileOpenEntry<'a> {
        &self.payload
    }
}

/// Accepts only canonical JSON for the supported entry observation.
/// This checks a single record without authenticating the source or resolving references.
pub fn decode_event(raw: &[u8]) -> Result<Event<'_>, DecodeError> {
    admit_experimental_canonical_raw(raw)?;
    let event: wire::Event<'_> = serde_json::from_slice(raw).map_err(|_| DecodeError::Structure)?;
    if event.schema != Event::SCHEMA || event.schema_rev != Event::SCHEMA_REV {
        return Err(DecodeError::Schema);
    }
    let source = event.source;
    if source.kind != "linux_kernel"
        || source.adapter != "linux.trace"
        || source.adapter_rev != "0.1.0"
        || event.provenance != Event::PROVENANCE
    {
        return Err(DecodeError::Source);
    }
    let payload = event.payload;
    if event.kind != Event::KIND
        || event.outcome != Event::OUTCOME
        || payload.phase != "entry"
        || payload.path_class != "credential_like"
        || payload.path_resolution != "unresolved"
    {
        return Err(DecodeError::Observation);
    }
    let privacy = event.privacy;
    if privacy.class != "D2"
        || privacy.profile_rev != "local-min/1"
        || privacy.transforms != ["category_only"]
    {
        return Err(DecodeError::Privacy);
    }
    if event.attribution.scope != "thread" {
        return Err(DecodeError::Attribution);
    }
    let time = event.time;
    let clock_state = match time.clock_state {
        "calibrated" => ClockState::Calibrated,
        "estimated" => ClockState::Estimated,
        "unsynchronized" => ClockState::Unsynchronized,
        "unknown" => ClockState::Unknown,
        _ => return Err(DecodeError::ClockState),
    };

    Ok(Event {
        event_id: UuidV4::parse(event.event_id)?,
        stream: Stream {
            installation_id: UuidV4::parse(event.stream.installation_id)?,
            producer_id: UuidV4::parse(event.stream.producer_id)?,
            generation_id: UuidV4::parse(event.stream.generation_id)?,
            session_id: UuidV4::parse(event.stream.session_id)?,
        },
        seq: Sequence::parse(event.seq)?,
        source: Source {
            kind: source.kind,
            adapter: source.adapter,
            adapter_rev: source.adapter_rev,
            source_ref: UuidV4::parse(source.source_ref)?,
        },
        time: Time {
            clock_ref: UuidV4::parse(time.clock_ref)?,
            clock_state,
            mono_ns: U63::parse(time.mono_ns)?,
            wall_ns: time.wall_ns.map(I64Decimal::parse).transpose()?,
            uncertainty_ns: time.uncertainty_ns.map(U63::parse).transpose()?,
        },
        attribution: Attribution {
            scope: event.attribution.scope,
            refs: [UuidV4::parse(event.attribution.refs[0])?],
        },
        coverage_ref: UuidV4::parse(event.coverage_ref)?,
        privacy: Privacy {
            class: privacy.class,
            profile_rev: privacy.profile_rev,
            transforms: privacy.transforms,
        },
        payload: FileOpenEntry {
            operation_ref: UuidV4::parse(payload.operation_ref)?,
            phase: payload.phase,
            path_class: payload.path_class,
            path_resolution: payload.path_resolution,
        },
    })
}

// Only these private, unvalidated records implement Deserialize.
mod wire {
    use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
    use serde::{Deserialize, Deserializer};
    use std::{fmt, marker::PhantomData};

    // Derived Serde structs can also accept positional arrays. Require maps here.
    fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
        struct Object<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
            type Value = T;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map))
            }
        }
        d.deserialize_map(Object(PhantomData))
    }

    // Default applies only on omission. A present field must be a string.
    fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<&'de str>, D::Error> {
        <&str>::deserialize(d).map(Some)
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Event<'a> {
        pub schema: &'a str,
        pub schema_rev: u32,
        pub event_id: &'a str,
        pub seq: &'a str,
        pub kind: &'a str,
        pub provenance: &'a str,
        pub outcome: &'a str,
        pub coverage_ref: &'a str,
        #[serde(borrow, deserialize_with = "object")]
        pub stream: Stream<'a>,
        #[serde(borrow, deserialize_with = "object")]
        pub source: Source<'a>,
        #[serde(borrow, deserialize_with = "object")]
        pub time: Time<'a>,
        #[serde(borrow, deserialize_with = "object")]
        pub attribution: Attribution<'a>,
        #[serde(borrow, deserialize_with = "object")]
        pub privacy: Privacy<'a>,
        #[serde(borrow, deserialize_with = "object")]
        pub payload: Payload<'a>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Stream<'a> {
        pub installation_id: &'a str,
        pub producer_id: &'a str,
        pub generation_id: &'a str,
        pub session_id: &'a str,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Source<'a> {
        pub kind: &'a str,
        pub adapter: &'a str,
        pub adapter_rev: &'a str,
        pub source_ref: &'a str,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Time<'a> {
        pub clock_ref: &'a str,
        pub clock_state: &'a str,
        pub mono_ns: &'a str,
        #[serde(default, borrow, deserialize_with = "present")]
        pub wall_ns: Option<&'a str>,
        #[serde(default, borrow, deserialize_with = "present")]
        pub uncertainty_ns: Option<&'a str>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Attribution<'a> {
        pub scope: &'a str,
        pub refs: [&'a str; 1],
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Privacy<'a> {
        pub class: &'a str,
        pub profile_rev: &'a str,
        pub transforms: [&'a str; 1],
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Payload<'a> {
        pub operation_ref: &'a str,
        pub phase: &'a str,
        pub path_class: &'a str,
        pub path_resolution: &'a str,
    }
}
