use serde_json::Value;

use crate::policy::percent_decode_bounded;
use crate::{EventEnvelope, ProtocolError, RedactionMode, RedactionRecord};

/// Trait implemented by edge redaction pipelines before any event hits disk or network.
pub trait Redactor {
    fn redact(&self, env: &mut EventEnvelope) -> Result<(), ProtocolError>;
}

/// Wrapper proving an `EventEnvelope` has passed through a `Redactor` gate.
#[derive(Debug, Clone)]
pub struct RedactedEvent(EventEnvelope);

impl RedactedEvent {
    pub(crate) const fn new_unchecked(env: EventEnvelope) -> Self {
        Self(env)
    }

    #[must_use]
    pub const fn as_event(&self) -> &EventEnvelope {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> EventEnvelope {
        self.0
    }
}

/// Baseline secret redactor masking common credential patterns in string leaves
/// with linear-time scanning and boundary checks to avoid benign path false positives.
#[derive(Debug, Default, Clone, Copy)]
pub struct BaselineRedactor;

impl BaselineRedactor {
    fn is_ident_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    fn is_token_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
    }

    fn is_b64url_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
    }

    fn is_bearer_token_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
    }

    fn is_secret_key_name(lower_ident: &str) -> bool {
        const KEYS: &[&str] = &[
            "aws_secret_access_key",
            "api_key",
            "apikey",
            "secret_key",
            "client_secret",
            "private_key",
            "access_token",
            "refresh_token",
            "auth_token",
            "id_token",
            "password",
            "passwd",
            "pwd",
            "secret",
            "token",
        ];
        KEYS.iter().any(|key| {
            lower_ident == *key
                || (lower_ident.len() > key.len()
                    && lower_ident.ends_with(key)
                    && lower_ident.as_bytes()[lower_ident.len() - key.len() - 1] == b'_')
        })
    }

    fn is_placeholder_value(val: &str) -> bool {
        if val.starts_with('<') || val.starts_with('$') || val.starts_with('[') {
            return true;
        }
        matches!(
            val.to_ascii_lowercase().as_str(),
            "true" | "false" | "null" | "none" | "nil" | "undefined" | "empty" | "redacted"
        )
    }

    fn contains_sk_token(bytes: &[u8]) -> bool {
        let mut i = 0;
        while i + 7 <= bytes.len() {
            if bytes[i..i + 3] == *b"sk-" {
                let prev_ok =
                    i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'-');
                let mut j = i + 3;
                while j < bytes.len() && Self::is_token_byte(bytes[j]) {
                    j += 1;
                }
                if prev_ok && j - (i + 3) >= 4 {
                    return true;
                }
                i = j;
            } else {
                i += 1;
            }
        }
        false
    }

    fn contains_bearer_token(bytes: &[u8]) -> bool {
        let mut i = 0;
        while i + 7 <= bytes.len() {
            if bytes[i..i + 6].eq_ignore_ascii_case(b"bearer") {
                let prev_ok = i == 0 || !Self::is_ident_byte(bytes[i - 1]);
                let mut j = i + 6;
                let ws_start = j;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                let tok_start = j;
                while j < bytes.len() && Self::is_bearer_token_byte(bytes[j]) {
                    j += 1;
                }
                if prev_ok && tok_start > ws_start && j - tok_start >= 16 {
                    return true;
                }
                i = j.max(i + 6);
            } else {
                i += 1;
            }
        }
        false
    }

    fn contains_jwt(bytes: &[u8]) -> bool {
        let mut i = 0;
        while i + 12 <= bytes.len() {
            if bytes[i..i + 3] == *b"eyJ" {
                let prev_ok = i == 0
                    || (!bytes[i - 1].is_ascii_alphanumeric()
                        && bytes[i - 1] != b'_'
                        && bytes[i - 1] != b'-');
                let mut j = i + 3;
                while j < bytes.len() && Self::is_b64url_byte(bytes[j]) {
                    j += 1;
                }
                let seg1_len = j - i;
                if prev_ok && seg1_len >= 8 && j + 1 < bytes.len() && bytes[j] == b'.' {
                    let s2_start = j + 1;
                    let mut k = s2_start;
                    while k < bytes.len() && Self::is_b64url_byte(bytes[k]) {
                        k += 1;
                    }
                    let seg2_starts_ey =
                        k - s2_start >= 8 && bytes[s2_start..s2_start + 2] == *b"ey";
                    if seg2_starts_ey && k + 1 < bytes.len() && bytes[k] == b'.' {
                        let s3_start = k + 1;
                        let mut m = s3_start;
                        while m < bytes.len() && Self::is_b64url_byte(bytes[m]) {
                            m += 1;
                        }
                        if m > s3_start {
                            return true;
                        }
                        i = m;
                        continue;
                    }
                    i = k;
                    continue;
                }
                i = j;
            } else {
                i += 1;
            }
        }
        false
    }

    fn contains_uri_credentials(s: &str) -> bool {
        let mut rest = s;
        while let Some(idx) = rest.find("://") {
            let prefix = &rest.as_bytes()[..idx];
            let mut s_start = prefix.len();
            let limit = prefix.len().saturating_sub(32);
            while s_start > limit
                && (prefix[s_start - 1].is_ascii_alphanumeric()
                    || matches!(prefix[s_start - 1], b'+' | b'-' | b'.'))
            {
                s_start -= 1;
            }
            let scheme = &prefix[s_start..];
            let scheme_ok = !scheme.is_empty() && scheme[0].is_ascii_alphabetic();

            let after = &rest[idx + 3..];
            let auth_end = after
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(
                            c,
                            '/' | '?' | '#' | '"' | '\'' | ')' | ']' | '>' | ',' | ';'
                        )
                })
                .unwrap_or(after.len());
            if scheme_ok {
                let auth = &after[..auth_end];
                if let Some((userinfo, host)) = auth.rsplit_once('@')
                    && !host.is_empty()
                    && let Some((user, pass)) = userinfo.split_once(':')
                    && !user.is_empty()
                    && !pass.is_empty()
                {
                    return true;
                }
            }
            rest = &after[auth_end..];
        }
        false
    }

    fn contains_secret_assignment(s: &str) -> bool {
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if !Self::is_ident_byte(bytes[i]) {
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && Self::is_ident_byte(bytes[i]) {
                i += 1;
            }
            let ident_end = i;
            let lower = s[start..ident_end].to_ascii_lowercase();
            if !Self::is_secret_key_name(&lower) {
                continue;
            }

            let mut j = ident_end;
            if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                j += 1;
            }
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if j >= bytes.len() || !matches!(bytes[j], b'=' | b':') {
                i = j;
                continue;
            }
            let delim = bytes[j];
            j += 1;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                j += 1;
            }
            let val_start = j;
            while j < bytes.len()
                && !bytes[j].is_ascii_whitespace()
                && !matches!(
                    bytes[j],
                    b'"' | b'\'' | b',' | b';' | b'&' | b'}' | b']' | b')'
                )
            {
                j += 1;
            }
            let val = &s[val_start..j];
            let min_len =
                if delim == b':' && matches!(lower.as_str(), "token" | "secret" | "password") {
                    8
                } else {
                    6
                };
            if val.len() >= min_len && !Self::is_placeholder_value(val) {
                return true;
            }
            i = j.max(ident_end);
        }
        false
    }

    fn contains_secret_pattern_plain(s: &str) -> bool {
        const PREFIXES: &[&str] = &[
            "AKIA",
            "ASIA",
            "ghp_",
            "gho_",
            "github_pat_",
            "xoxb-",
            "xoxp-",
            "-----BEGIN ",
            "AWS_SECRET_ACCESS_KEY=",
        ];
        if PREFIXES.iter().any(|pat| s.contains(pat)) {
            return true;
        }
        let bytes = s.as_bytes();
        Self::contains_sk_token(bytes)
            || Self::contains_bearer_token(bytes)
            || Self::contains_jwt(bytes)
            || Self::contains_uri_credentials(s)
            || Self::contains_secret_assignment(s)
    }

    fn contains_secret_pattern(s: &str) -> bool {
        if s == "[REDACTED:secret]" {
            return false;
        }
        if Self::contains_secret_pattern_plain(s) {
            return true;
        }
        if s.contains('%') {
            let decoded = percent_decode_bounded(s, 3);
            if decoded != s && Self::contains_secret_pattern_plain(&decoded) {
                return true;
            }
        }
        false
    }

    fn redact_value(val: &mut Value, path: &str, records: &mut Vec<RedactionRecord>) {
        match val {
            Value::String(s) => {
                if Self::contains_secret_pattern(s) {
                    *s = "[REDACTED:secret]".to_string();
                    records.push(RedactionRecord {
                        field: path.to_string(),
                        rule_id: "baseline.secret.v1".to_string(),
                        mode: RedactionMode::Mask,
                    });
                }
            }
            Value::Array(items) => {
                for (idx, item) in items.iter_mut().enumerate() {
                    let child_path = format!("{path}[{idx}]");
                    Self::redact_value(item, &child_path, records);
                }
            }
            Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    let child_path = format!("{path}.{k}");
                    Self::redact_value(v, &child_path, records);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

impl Redactor for BaselineRedactor {
    fn redact(&self, env: &mut EventEnvelope) -> Result<(), ProtocolError> {
        Self::redact_value(&mut env.payload, "payload", &mut env.redactions);
        for (k, v) in env.ext.iter_mut() {
            let path = format!("ext.{k}");
            Self::redact_value(v, &path, &mut env.redactions);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::BaselineRedactor;

    #[test]
    fn redactor_avoids_sk_substring_false_positives_and_catches_bypasses() {
        for safe in [
            "read /tmp/task-123/disk-0/risk-free.txt",
            "flask-app/kiosk-1/ask-me",
            "max_tokens=100",
            "file:///tmp/infranerv-canary.token",
            "https://example.com/tmp/infranerv-canary.token",
            "password=none",
            "API_KEY=$MY_ENV_VAR",
            "[REDACTED:secret]",
        ] {
            assert!(
                !BaselineRedactor::contains_secret_pattern(safe),
                "unexpected false positive for: {safe}"
            );
        }

        for secret in [
            "key=AKIAIOSFODNN7EXAMPLE",
            "sk-proj-abcdef1234567890",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig",
            "postgres://admin:SuperSecretPass1@db.internal:5432/prod",
            "API_KEY=9f8e7d6c5b4a32109f8e7d6c5b4a3210",
            "token=sk%2Dproj%2Dabcdef1234567890",
            "postgres%3A%2F%2Fadmin%3ASuperSecretPass1%40db.internal%3A5432%2Fprod",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "github_pat_11ABCDEFG_0123456789abcdef",
        ] {
            assert!(
                BaselineRedactor::contains_secret_pattern(secret),
                "expected redaction for: {secret}"
            );
        }
    }
}
