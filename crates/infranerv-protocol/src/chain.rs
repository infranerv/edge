use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use ulid::Ulid;

use crate::canonical::{admit_and_canonicalize_raw, canonicalize_value, hash_chain_next};
use crate::{EventEnvelope, ProtocolError};

pub const GENESIS_HASH: [u8; 32] = [0u8; 32];
pub const SCHEMA_SESSION_MANIFEST_V1: &str = "infranerv.session-manifest/1";
pub const EXT_CHAIN_PREV: &str = "chain_prev";
pub const EXT_CHAIN_HASH: &str = "chain_hash";
pub const EXT_CHAIN_KEY_ID: &str = "chain_key_id";
pub const EXT_CHAIN_MAC: &str = "chain_mac";

const MIN_SIGNING_KEY_BYTES: usize = 32;
const SHA256_BLOCK_BYTES: usize = 64;
const KEY_ID_DOMAIN: &[u8] = b"infranerv-hmac-key-id-v1:";
const EVENT_MAC_DOMAIN: &[u8] = b"infranerv-event-mac-v1\0";
const MANIFEST_MAC_DOMAIN: &[u8] = b"infranerv-manifest-mac-v1\0";

/// RFC 2104 HMAC-SHA256 implemented directly over `sha2::Sha256` with zero extra dependencies.
#[must_use]
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; SHA256_BLOCK_BYTES];
    if key.len() > SHA256_BLOCK_BYTES {
        let mut h = Sha256::new();
        h.update(key);
        let hashed = h.finalize();
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; SHA256_BLOCK_BYTES];
    let mut opad = [0x5cu8; SHA256_BLOCK_BYTES];
    for i in 0..SHA256_BLOCK_BYTES {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    k_block.fill(0);
    ipad.fill(0);
    opad.fill(0);
    std::hint::black_box(&k_block);
    out
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn derive_key_id(key: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(KEY_ID_DOMAIN);
    h.update(key);
    let digest = h.finalize();
    hex::encode(&digest[..8])
}

/// Symmetric signing key (minimum 32 bytes) used for keyed HMAC-SHA256 session authentication.
#[derive(Clone)]
pub struct ChainSigningKey {
    bytes: Vec<u8>,
    key_id: String,
}

impl std::fmt::Debug for ChainSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainSigningKey")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl Drop for ChainSigningKey {
    fn drop(&mut self) {
        self.bytes.fill(0);
        std::hint::black_box(&self.bytes);
    }
}

impl ChainSigningKey {
    /// Wraps raw key bytes (requires at least 32 bytes / 256 bits).
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ProtocolError> {
        if bytes.len() < MIN_SIGNING_KEY_BYTES {
            return Err(ProtocolError::Canonicalization(format!(
                "signing key must be at least {MIN_SIGNING_KEY_BYTES} bytes, got {}",
                bytes.len()
            )));
        }
        let key_id = derive_key_id(&bytes);
        Ok(Self { bytes, key_id })
    }

    /// Parses a whitespace-trimmed hex-encoded signing key (requires at least 64 hex chars).
    pub fn from_hex_trimmed(raw: &str) -> Result<Self, ProtocolError> {
        let trimmed = raw.trim();
        let bytes = hex::decode(trimmed).map_err(|e| {
            ProtocolError::Canonicalization(format!("invalid hex signing key: {e}"))
        })?;
        Self::from_bytes(bytes)
    }

    /// Short non-secret identifier (`16` lowercase hex chars) derived from SHA-256 of the key.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    #[must_use]
    pub fn mac(&self, msg: &[u8]) -> [u8; 32] {
        hmac_sha256(&self.bytes, msg)
    }
}

fn compute_event_mac(
    key: &ChainSigningKey,
    session_id: &Ulid,
    seq: u64,
    chain_hash: &[u8; 32],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(EVENT_MAC_DOMAIN.len() + 64);
    msg.extend_from_slice(EVENT_MAC_DOMAIN);
    msg.extend_from_slice(key.key_id().as_bytes());
    msg.push(b':');
    msg.extend_from_slice(session_id.to_string().as_bytes());
    msg.push(b':');
    msg.extend_from_slice(seq.to_string().as_bytes());
    msg.push(b':');
    msg.extend_from_slice(chain_hash);
    key.mac(&msg)
}

/// Signed (or unsigned) end-of-stream summary detecting tail truncation and drop-count edits.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionManifest {
    pub schema: String,
    pub session_id: Ulid,
    pub events_count: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub dropped_total: u64,
    pub head_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_mac: Option<String>,
}

impl SessionManifest {
    fn canonical_without_mac(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut val = serde_json::to_value(self)
            .map_err(|e| ProtocolError::Canonicalization(e.to_string()))?;
        if let Some(obj) = val.as_object_mut() {
            obj.remove("manifest_mac");
        }
        canonicalize_value(&val)
    }

    fn compute_mac(&self, key: &ChainSigningKey) -> Result<[u8; 32], ProtocolError> {
        let canonical = self.canonical_without_mac()?;
        let mut msg = Vec::with_capacity(MANIFEST_MAC_DOMAIN.len() + canonical.len());
        msg.extend_from_slice(MANIFEST_MAC_DOMAIN);
        msg.extend_from_slice(&canonical);
        Ok(key.mac(&msg))
    }
}

/// Maintains a rolling SHA-256 hash chain (with optional HMAC-SHA256 signing) over
/// canonicalized `infranerv.event/1` envelopes.
pub struct SessionChainer {
    prev_hash: [u8; 32],
    count: usize,
    first_seq: Option<u64>,
    last_seq: Option<u64>,
    signing_key: Option<ChainSigningKey>,
}

impl Default for SessionChainer {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionChainer {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            prev_hash: GENESIS_HASH,
            count: 0,
            first_seq: None,
            last_seq: None,
            signing_key: None,
        }
    }

    #[must_use]
    pub const fn new_signed(key: ChainSigningKey) -> Self {
        Self {
            prev_hash: GENESIS_HASH,
            count: 0,
            first_seq: None,
            last_seq: None,
            signing_key: Some(key),
        }
    }

    #[must_use]
    pub fn signing_key_id(&self) -> Option<&str> {
        self.signing_key.as_ref().map(ChainSigningKey::key_id)
    }

    /// Clones `env` and stamps additive `chain_prev`, `chain_hash`, and (when keyed)
    /// `chain_key_id` + `chain_mac` fields into `ext`.
    /// `chain_hash = SHA256(prev_hash || RFC8785(event_without_chain_hash_and_mac))`.
    pub fn stamp_envelope(&mut self, env: &EventEnvelope) -> Result<EventEnvelope, ProtocolError> {
        let mut stamped = env.clone();
        stamped.ext.remove(EXT_CHAIN_HASH);
        stamped.ext.remove(EXT_CHAIN_KEY_ID);
        stamped.ext.remove(EXT_CHAIN_MAC);
        stamped.ext.insert(
            EXT_CHAIN_PREV.to_string(),
            Value::String(hex::encode(self.prev_hash)),
        );

        let value = serde_json::to_value(&stamped)
            .map_err(|e| ProtocolError::Canonicalization(e.to_string()))?;
        let canonical = canonicalize_value(&value)?;
        let next_hash = hash_chain_next(&self.prev_hash, &canonical);

        stamped.ext.insert(
            EXT_CHAIN_HASH.to_string(),
            Value::String(hex::encode(next_hash)),
        );
        if let Some(key) = self.signing_key.as_ref() {
            let mac = compute_event_mac(key, &stamped.session_id, stamped.seq, &next_hash);
            stamped.ext.insert(
                EXT_CHAIN_KEY_ID.to_string(),
                Value::String(key.key_id().to_string()),
            );
            stamped
                .ext
                .insert(EXT_CHAIN_MAC.to_string(), Value::String(hex::encode(mac)));
        }

        self.prev_hash = next_hash;
        self.count = self.count.saturating_add(1);
        if self.first_seq.is_none() {
            self.first_seq = Some(stamped.seq);
        }
        self.last_seq = Some(stamped.seq);
        Ok(stamped)
    }

    /// Builds an end-of-stream `infranerv.session-manifest/1` covering count, seq bounds,
    /// dropped event count, and rolling head digest (HMAC-authenticated when signed).
    pub fn build_manifest(
        &self,
        session_id: Ulid,
        dropped_total: u64,
    ) -> Result<SessionManifest, ProtocolError> {
        if self.count == 0 {
            return Err(ProtocolError::Canonicalization(
                "cannot build session manifest with zero events".to_string(),
            ));
        }
        let mut manifest = SessionManifest {
            schema: SCHEMA_SESSION_MANIFEST_V1.to_string(),
            session_id,
            events_count: u64::try_from(self.count).unwrap_or(u64::MAX),
            first_seq: self.first_seq.unwrap_or(0),
            last_seq: self.last_seq.unwrap_or(0),
            dropped_total,
            head_sha256: hex::encode(self.prev_hash),
            key_id: self.signing_key.as_ref().map(|k| k.key_id().to_string()),
            manifest_mac: None,
        };
        if let Some(key) = self.signing_key.as_ref() {
            let mac = manifest.compute_mac(key)?;
            manifest.manifest_mac = Some(hex::encode(mac));
        }
        Ok(manifest)
    }

    #[must_use]
    pub const fn head_hash(&self) -> [u8; 32] {
        self.prev_hash
    }

    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SessionVerifySummary {
    pub events_verified: usize,
    pub session_id: String,
    pub head_sha256: String,
    pub has_mac_fields: bool,
    pub mac_verified: bool,
    pub manifest_verified: bool,
    pub dropped_total: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SessionVerifyError {
    pub line: usize,
    pub reason: String,
}

impl std::fmt::Display for SessionVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = String::new();
        let _ = write!(s, "line {}: {}", self.line, self.reason);
        f.write_str(&s)
    }
}

fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_lower_hex_sha256(s: &str) -> bool {
    is_lower_hex_len(s, 64)
}

/// Verifies an NDJSON session log fail-closed without keyed MAC or manifest checks.
pub fn verify_session_ndjson(raw: &str) -> Result<SessionVerifySummary, SessionVerifyError> {
    verify_session_ndjson_with_options(raw, None, None)
}

/// Verifies an NDJSON session log fail-closed: non-empty, RFC 8785 compliant, single `session_id`,
/// strictly increasing `seq`, unbroken SHA-256 chain, plus optional HMAC-SHA256 key authentication
/// and end-of-stream `SessionManifest` validation (catching tail truncation and drop-count edits).
pub fn verify_session_ndjson_with_options(
    raw: &str,
    signing_key: Option<&ChainSigningKey>,
    manifest: Option<&SessionManifest>,
) -> Result<SessionVerifySummary, SessionVerifyError> {
    let mut prev_hash = GENESIS_HASH;
    let mut expected_session: Option<Ulid> = None;
    let mut first_seq: Option<u64> = None;
    let mut prev_seq: Option<u64> = None;
    let mut count = 0usize;
    let mut dropped_total = 0u64;
    let mut seen_mac_state: Option<bool> = None;

    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        admit_and_canonicalize_raw(trimmed.as_bytes()).map_err(|e| SessionVerifyError {
            line: line_no,
            reason: format!("RFC 8785 admission failed: {e}"),
        })?;

        let mut value: Value = serde_json::from_str(trimmed).map_err(|e| SessionVerifyError {
            line: line_no,
            reason: format!("invalid JSON: {e}"),
        })?;
        let env: EventEnvelope =
            serde_json::from_value(value.clone()).map_err(|e| SessionVerifyError {
                line: line_no,
                reason: format!("invalid infranerv.event/1 envelope: {e}"),
            })?;
        env.validate().map_err(|e| SessionVerifyError {
            line: line_no,
            reason: format!("schema validation failed: {e}"),
        })?;

        match expected_session {
            None => expected_session = Some(env.session_id),
            Some(sid) if sid != env.session_id => {
                return Err(SessionVerifyError {
                    line: line_no,
                    reason: format!(
                        "session_id mismatch: got {}, expected {sid}",
                        env.session_id
                    ),
                });
            }
            Some(_) => {}
        }

        if let Some(pseq) = prev_seq
            && env.seq <= pseq
        {
            return Err(SessionVerifyError {
                line: line_no,
                reason: format!("non-monotonic seq: got {} after {pseq}", env.seq),
            });
        }
        if first_seq.is_none() {
            first_seq = Some(env.seq);
        }
        prev_seq = Some(env.seq);

        if env.kind == "telemetry.events_dropped" {
            dropped_total = dropped_total.saturating_add(
                env.payload
                    .get("dropped_delta")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            );
        }

        let obj = value.as_object_mut().ok_or_else(|| SessionVerifyError {
            line: line_no,
            reason: "event must be a JSON object".to_string(),
        })?;

        let chain_prev = obj
            .get(EXT_CHAIN_PREV)
            .and_then(Value::as_str)
            .ok_or_else(|| SessionVerifyError {
                line: line_no,
                reason: format!("missing '{EXT_CHAIN_PREV}' field"),
            })?
            .to_string();
        if !is_lower_hex_sha256(&chain_prev) {
            return Err(SessionVerifyError {
                line: line_no,
                reason: format!("malformed '{EXT_CHAIN_PREV}' digest"),
            });
        }
        let expected_prev_hex = hex::encode(prev_hash);
        if chain_prev != expected_prev_hex {
            return Err(SessionVerifyError {
                line: line_no,
                reason: format!(
                    "chain broken at '{EXT_CHAIN_PREV}': got {chain_prev}, expected {expected_prev_hex}"
                ),
            });
        }

        let chain_hash = obj
            .remove(EXT_CHAIN_HASH)
            .and_then(|v| v.as_str().map(str::to_string))
            .ok_or_else(|| SessionVerifyError {
                line: line_no,
                reason: format!("missing '{EXT_CHAIN_HASH}' field"),
            })?;
        if !is_lower_hex_sha256(&chain_hash) {
            return Err(SessionVerifyError {
                line: line_no,
                reason: format!("malformed '{EXT_CHAIN_HASH}' digest"),
            });
        }

        let chain_key_id = obj.remove(EXT_CHAIN_KEY_ID);
        let chain_mac = obj.remove(EXT_CHAIN_MAC);
        let line_has_mac = match (&chain_key_id, &chain_mac) {
            (Some(_), Some(_)) => true,
            (None, None) => false,
            _ => {
                return Err(SessionVerifyError {
                    line: line_no,
                    reason: format!(
                        "incomplete signature fields: '{EXT_CHAIN_KEY_ID}' and '{EXT_CHAIN_MAC}' must appear together"
                    ),
                });
            }
        };
        match seen_mac_state {
            None => seen_mac_state = Some(line_has_mac),
            Some(prev) if prev != line_has_mac => {
                return Err(SessionVerifyError {
                    line: line_no,
                    reason: "inconsistent signature coverage across session log".to_string(),
                });
            }
            Some(_) => {}
        }

        let canonical = canonicalize_value(&value).map_err(|e| SessionVerifyError {
            line: line_no,
            reason: format!("canonicalization failed: {e}"),
        })?;
        let computed = hash_chain_next(&prev_hash, &canonical);
        let computed_hex = hex::encode(computed);
        if chain_hash != computed_hex {
            return Err(SessionVerifyError {
                line: line_no,
                reason: format!(
                    "hash mismatch at '{EXT_CHAIN_HASH}': got {chain_hash}, computed {computed_hex}"
                ),
            });
        }

        if line_has_mac {
            let key_id_str = chain_key_id
                .as_ref()
                .and_then(Value::as_str)
                .ok_or_else(|| SessionVerifyError {
                    line: line_no,
                    reason: format!("malformed '{EXT_CHAIN_KEY_ID}' field"),
                })?;
            let mac_str =
                chain_mac
                    .as_ref()
                    .and_then(Value::as_str)
                    .ok_or_else(|| SessionVerifyError {
                        line: line_no,
                        reason: format!("malformed '{EXT_CHAIN_MAC}' field"),
                    })?;
            if !is_lower_hex_len(key_id_str, 16) {
                return Err(SessionVerifyError {
                    line: line_no,
                    reason: format!("malformed '{EXT_CHAIN_KEY_ID}' value"),
                });
            }
            if !is_lower_hex_sha256(mac_str) {
                return Err(SessionVerifyError {
                    line: line_no,
                    reason: format!("malformed '{EXT_CHAIN_MAC}' digest"),
                });
            }
            if let Some(key) = signing_key {
                if key_id_str != key.key_id() {
                    return Err(SessionVerifyError {
                        line: line_no,
                        reason: format!(
                            "signing key mismatch: got {key_id_str}, expected {}",
                            key.key_id()
                        ),
                    });
                }
                let got_mac = hex::decode(mac_str).map_err(|_| SessionVerifyError {
                    line: line_no,
                    reason: format!("malformed '{EXT_CHAIN_MAC}' hex"),
                })?;
                let expected_mac = compute_event_mac(key, &env.session_id, env.seq, &computed);
                if !ct_eq_bytes(&got_mac, &expected_mac) {
                    return Err(SessionVerifyError {
                        line: line_no,
                        reason: format!("HMAC mismatch at '{EXT_CHAIN_MAC}'"),
                    });
                }
            }
        } else if signing_key.is_some() {
            return Err(SessionVerifyError {
                line: line_no,
                reason: "missing signature fields (unsigned event rejected under --key-file)"
                    .to_string(),
            });
        }

        prev_hash = computed;
        count = count.saturating_add(1);
    }

    if count == 0 {
        return Err(SessionVerifyError {
            line: 0,
            reason: "empty session log (fail-closed)".to_string(),
        });
    }

    let head_hex = hex::encode(prev_hash);
    let session_id = expected_session.unwrap_or_else(Ulid::nil);
    let mut manifest_verified = false;
    if let Some(m) = manifest {
        if m.schema != SCHEMA_SESSION_MANIFEST_V1 {
            return Err(SessionVerifyError {
                line: 0,
                reason: format!(
                    "manifest schema mismatch: got '{}', expected '{SCHEMA_SESSION_MANIFEST_V1}'",
                    m.schema
                ),
            });
        }
        if let Some(key) = signing_key {
            if m.key_id.as_deref() != Some(key.key_id()) {
                return Err(SessionVerifyError {
                    line: 0,
                    reason: format!(
                        "manifest signing key mismatch: got {:?}, expected {}",
                        m.key_id,
                        key.key_id()
                    ),
                });
            }
            let mac_str = m
                .manifest_mac
                .as_deref()
                .ok_or_else(|| SessionVerifyError {
                    line: 0,
                    reason: "manifest missing 'manifest_mac' (rejected under --key-file)"
                        .to_string(),
                })?;
            if !is_lower_hex_sha256(mac_str) {
                return Err(SessionVerifyError {
                    line: 0,
                    reason: "malformed manifest 'manifest_mac' digest".to_string(),
                });
            }
            let got_mac = hex::decode(mac_str).map_err(|_| SessionVerifyError {
                line: 0,
                reason: "malformed manifest 'manifest_mac' hex".to_string(),
            })?;
            let expected_mac = m.compute_mac(key).map_err(|e| SessionVerifyError {
                line: 0,
                reason: format!("manifest canonicalization failed: {e}"),
            })?;
            if !ct_eq_bytes(&got_mac, &expected_mac) {
                return Err(SessionVerifyError {
                    line: 0,
                    reason: "manifest HMAC mismatch".to_string(),
                });
            }
        }
        if m.session_id != session_id {
            return Err(SessionVerifyError {
                line: 0,
                reason: format!(
                    "manifest session_id mismatch: got {}, expected {session_id}",
                    m.session_id
                ),
            });
        }
        let count_u64 = u64::try_from(count).unwrap_or(u64::MAX);
        if m.events_count != count_u64 {
            return Err(SessionVerifyError {
                line: 0,
                reason: format!(
                    "manifest events_count mismatch (possible truncation): got {count_u64}, expected {}",
                    m.events_count
                ),
            });
        }
        if m.first_seq != first_seq.unwrap_or(0) || m.last_seq != prev_seq.unwrap_or(0) {
            return Err(SessionVerifyError {
                line: 0,
                reason: format!(
                    "manifest seq range mismatch: got {}..={}, expected {}..={}",
                    first_seq.unwrap_or(0),
                    prev_seq.unwrap_or(0),
                    m.first_seq,
                    m.last_seq
                ),
            });
        }
        if m.dropped_total != dropped_total {
            return Err(SessionVerifyError {
                line: 0,
                reason: format!(
                    "manifest dropped_total mismatch: log has {dropped_total}, manifest has {}",
                    m.dropped_total
                ),
            });
        }
        if m.head_sha256 != head_hex {
            return Err(SessionVerifyError {
                line: 0,
                reason: format!(
                    "manifest head_sha256 mismatch: got {head_hex}, expected {}",
                    m.head_sha256
                ),
            });
        }
        manifest_verified = true;
    }

    let has_mac_fields = seen_mac_state.unwrap_or(false);
    Ok(SessionVerifySummary {
        events_verified: count,
        session_id: session_id.to_string(),
        head_sha256: head_hex,
        has_mac_fields,
        mac_verified: signing_key.is_some() && has_mac_fields,
        manifest_verified,
        dropped_total,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::*;
    use crate::{ActorRef, EventSource, EvidenceGrade, SCHEMA_EVENT_V1};

    fn base(sid: Ulid, seq: u64, kind: &str, payload: Value) -> EventEnvelope {
        EventEnvelope {
            schema: SCHEMA_EVENT_V1.to_string(),
            event_id: Ulid::generate(),
            session_id: sid,
            host_id: "test-host".to_string(),
            seq,
            t_mono_ns: (seq * 1000).to_string(),
            t_wall: "2026-12-17T01:00:00Z".to_string(),
            source: EventSource::Ebpf,
            grade: EvidenceGrade::KernelVerified,
            actor: ActorRef {
                kind: "process".to_string(),
                id: "pid:42".to_string(),
            },
            proc: None,
            kind: kind.to_string(),
            payload,
            redactions: Vec::new(),
            ext: BTreeMap::new(),
        }
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_vectors() {
        let tc2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(tc2),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        let long_key = vec![0xaau8; 131];
        let tc6 = hmac_sha256(
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            hex::encode(tc6),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn stamps_and_verifies_chain_and_rejects_tampering() {
        let sid = Ulid::generate();
        let mut chainer = SessionChainer::new();
        let e1 = chainer
            .stamp_envelope(&base(sid, 1, "proc.exec", json!({"filename": "/bin/sh"})))
            .unwrap();
        let e2 = chainer
            .stamp_envelope(&base(sid, 2, "file.open", json!({"path": "/etc/hosts"})))
            .unwrap();
        let e3 = chainer
            .stamp_envelope(&base(
                sid,
                3,
                "net.connect",
                json!({"dst_addr": "127.0.0.1"}),
            ))
            .unwrap();

        let l1 = serde_json::to_string(&e1).unwrap();
        let l2 = serde_json::to_string(&e2).unwrap();
        let l3 = serde_json::to_string(&e3).unwrap();
        let ok_log = format!("{l1}\n{l2}\n{l3}\n");

        let summary = verify_session_ndjson(&ok_log).unwrap();
        assert_eq!(summary.events_verified, 3);
        assert_eq!(summary.head_sha256, hex::encode(chainer.head_hash()));
        assert!(!summary.has_mac_fields);
        assert!(!summary.mac_verified);
        assert!(!summary.manifest_verified);

        let tampered = ok_log.replace("/etc/hosts", "/etc/passw");
        assert_eq!(verify_session_ndjson(&tampered).unwrap_err().line, 2);

        let deleted = format!("{l1}\n{l3}\n");
        assert_eq!(verify_session_ndjson(&deleted).unwrap_err().line, 2);

        let reordered = format!("{l2}\n{l1}\n{l3}\n");
        assert_eq!(verify_session_ndjson(&reordered).unwrap_err().line, 1);

        let upgraded = ok_log.replace("\"kernel-verified\"", "\"declared\"");
        assert!(verify_session_ndjson(&upgraded).is_err());

        assert!(verify_session_ndjson("   \n\n").is_err());
    }

    #[test]
    fn signed_chain_and_manifest_block_forgery_truncation_and_downgrade() {
        let sid = Ulid::generate();
        let key = ChainSigningKey::from_bytes(vec![0x42u8; 32]).unwrap();
        let wrong_key = ChainSigningKey::from_bytes(vec![0x99u8; 32]).unwrap();

        assert!(!format!("{key:?}").contains("42"));
        assert!(ChainSigningKey::from_bytes(vec![1u8; 16]).is_err());

        let mut chainer = SessionChainer::new_signed(key.clone());
        let raw_events = [
            base(sid, 1, "proc.exec", json!({"filename": "/bin/sh"})),
            base(
                sid,
                2,
                "telemetry.events_dropped",
                json!({"dropped_delta": 3}),
            ),
            base(sid, 3, "file.open", json!({"path": "/etc/hosts"})),
        ];
        let mut lines = Vec::new();
        for ev in &raw_events {
            let stamped = chainer.stamp_envelope(ev).unwrap();
            lines.push(serde_json::to_string(&stamped).unwrap());
        }
        let log = format!("{}\n", lines.join("\n"));
        let manifest = chainer.build_manifest(sid, 3).unwrap();

        let ok = verify_session_ndjson_with_options(&log, Some(&key), Some(&manifest)).unwrap();
        assert!(ok.mac_verified);
        assert!(ok.manifest_verified);
        assert_eq!(ok.dropped_total, 3);

        // Wrong key rejected
        assert!(
            verify_session_ndjson_with_options(&log, Some(&wrong_key), Some(&manifest)).is_err()
        );

        // Tail truncation rejected even though prefix MACs are valid
        let truncated = format!("{}\n{}\n", lines[0], lines[1]);
        assert!(
            verify_session_ndjson_with_options(&truncated, Some(&key), Some(&manifest)).is_err()
        );

        // Re-computed unkeyed chain forgery (stripped MACs) rejected under --key-file
        let mut forged = SessionChainer::new();
        let mut forged_lines = Vec::new();
        for ev in &raw_events {
            forged_lines.push(serde_json::to_string(&forged.stamp_envelope(ev).unwrap()).unwrap());
        }
        let forged_log = format!("{}\n", forged_lines.join("\n"));
        assert!(verify_session_ndjson(&forged_log).is_ok());
        assert!(verify_session_ndjson_with_options(&forged_log, Some(&key), None).is_err());

        // Manifest dropped_total edit rejected
        let mut bad_manifest = manifest.clone();
        bad_manifest.dropped_total = 0;
        assert!(verify_session_ndjson_with_options(&log, Some(&key), Some(&bad_manifest)).is_err());
    }
}
