use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ulid::Ulid;

use crate::policy::{CompiledPolicy, PolicySpec};
use crate::redact::{BaselineRedactor, RedactedEvent};
use crate::{
    ActorRef, EventEnvelope, EventSource, EvidenceGrade, ProcContext, ProtocolError, RedactionMode,
    RedactionRecord, SCHEMA_EVENT_V1,
};

pub const MAX_INLINE_FIELD_BYTES: usize = 64 * 1024;
pub const MAX_INLINE_PAYLOAD_BYTES: usize = 128 * 1024;
pub const MAX_ENVELOPE_NESTING_DEPTH: usize = 48;
pub const MAX_BATCH_EVENTS: usize = 64;
pub const MAX_FINDINGS_IN_PAYLOAD: usize = 64;
const MAX_META_STR_CHARS: usize = 256;
const SAFE_INT_MIN: i64 = -9_007_199_254_740_991;
const SAFE_INT_MAX: i64 = 9_007_199_254_740_991;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcMessage {
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: Option<String>,
    pub params: Option<Value>,
    pub result: Option<Value>,
    pub error: Option<Value>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PolicyFinding {
    pub rule: String,
    pub target: String,
    pub action: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpProtocolError {
    pub code: i64,
    pub message: &'static str,
}

#[derive(Debug)]
pub struct McpFrameOutcome {
    pub events: Vec<RedactedEvent>,
    pub findings: Vec<PolicyFinding>,
    pub blocked: bool,
    pub protocol_error: Option<McpProtocolError>,
}

struct Sha256Writer {
    hasher: Sha256,
    bytes: usize,
}

impl Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.hasher.update(buf);
        self.bytes = self.bytes.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct LimitWriter {
    bytes: usize,
    limit: usize,
}

impl Write for LimitWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes = self.bytes.saturating_add(buf.len());
        if self.bytes > self.limit {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "limit exceeded"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ClassifiedItem {
    kind: &'static str,
    payload: Value,
    redactions: Vec<RedactionRecord>,
    findings: Vec<PolicyFinding>,
    invalid_nested_batch: bool,
}

pub struct SessionEmitter {
    pub session_id: Ulid,
    pub host_id: String,
    pub seq: u64,
    pub policy: CompiledPolicy,
}

impl SessionEmitter {
    #[must_use]
    pub fn new(session_id: Ulid, policy: CompiledPolicy) -> Self {
        let host_id = fs::read_to_string("/etc/hostname")
            .map(|s| s.trim().to_string())
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string());
        Self {
            session_id,
            host_id,
            seq: 0,
            policy,
        }
    }

    pub fn from_spec(session_id: Ulid, spec: &PolicySpec) -> Result<Self, ProtocolError> {
        Ok(Self::new(session_id, spec.compile()?))
    }

    pub fn record_server_start_at(
        &mut self,
        pid: u32,
        cmd: &[String],
        mono_ns: u64,
    ) -> Result<RedactedEvent, ProtocolError> {
        let payload = json!({
            "pid": pid,
            "executable": cmd.first().map(String::as_str).unwrap_or(""),
        });
        self.emit_bounded(
            EventSource::McpWrap,
            EvidenceGrade::GatewayObserved,
            "mcp.server_start",
            payload,
            Vec::new(),
            mono_ns,
        )
    }

    pub fn record_mcp_frame(
        &mut self,
        direction: &str,
        raw_line: &str,
    ) -> Result<(Option<RedactedEvent>, Vec<PolicyFinding>), ProtocolError> {
        self.record_mcp_frame_at(direction, raw_line, wall_time_ns(), false)
    }

    pub fn record_mcp_frame_at(
        &mut self,
        direction: &str,
        raw_line: &str,
        mono_ns: u64,
        block_on_violation: bool,
    ) -> Result<(Option<RedactedEvent>, Vec<PolicyFinding>), ProtocolError> {
        let mut outcome =
            self.record_mcp_frame_events_at(direction, raw_line, mono_ns, block_on_violation)?;
        let ev = if let Some(idx) = outcome
            .events
            .iter()
            .position(|e| e.as_event().kind == "mcp.policy_violation")
        {
            Some(outcome.events.swap_remove(idx))
        } else {
            outcome.events.into_iter().next()
        };
        Ok((ev, outcome.findings))
    }

    pub fn record_mcp_frame_events_at(
        &mut self,
        direction: &str,
        raw_line: &str,
        mono_ns: u64,
        block_on_violation: bool,
    ) -> Result<McpFrameOutcome, ProtocolError> {
        let parsed: Value = match serde_json::from_str(raw_line) {
            Ok(v) => v,
            Err(_) => {
                let digest = bytes_digest_hex(raw_line.as_bytes());
                let payload = json!({
                    "direction": direction,
                    "blob": format!("sha256:{digest}"),
                    "size": raw_line.len(),
                    "truncated": true,
                    "reason": "invalid_json",
                    "blocked": block_on_violation
                });
                let ev = self.emit_bounded(
                    EventSource::McpWrap,
                    EvidenceGrade::GatewayObserved,
                    "mcp.malformed_frame",
                    payload,
                    vec![RedactionRecord {
                        field: "payload".to_string(),
                        rule_id: "tier2.invalid_json.v1".to_string(),
                        mode: RedactionMode::Truncate,
                    }],
                    mono_ns,
                )?;
                return Ok(McpFrameOutcome {
                    events: vec![ev],
                    findings: Vec::new(),
                    blocked: block_on_violation,
                    protocol_error: block_on_violation.then_some(McpProtocolError {
                        code: -32700,
                        message: "blocked by infranerv: malformed JSON-RPC frame",
                    }),
                });
            }
        };

        if has_duplicate_json_key(raw_line) {
            let digest = bytes_digest_hex(raw_line.as_bytes());
            let payload = json!({
                "direction": direction,
                "blob": format!("sha256:{digest}"),
                "size": raw_line.len(),
                "truncated": true,
                "reason": "duplicate_json_key",
                "blocked": block_on_violation
            });
            let ev = self.emit_bounded(
                EventSource::McpWrap,
                EvidenceGrade::GatewayObserved,
                "mcp.invalid_frame",
                payload,
                vec![RedactionRecord {
                    field: "payload".to_string(),
                    rule_id: "tier2.duplicate_key.v1".to_string(),
                    mode: RedactionMode::Truncate,
                }],
                mono_ns,
            )?;
            return Ok(McpFrameOutcome {
                events: vec![ev],
                findings: Vec::new(),
                blocked: block_on_violation,
                protocol_error: block_on_violation.then_some(McpProtocolError {
                    code: -32600,
                    message: "blocked by infranerv: duplicate JSON object key",
                }),
            });
        }

        if let Value::Array(items) = parsed {
            return self.handle_mcp_batch(direction, raw_line, items, mono_ns, block_on_violation);
        }

        let mut item = self.classify_mcp_item(direction, &parsed, block_on_violation);
        let blocked =
            block_on_violation && (!item.findings.is_empty() || item.invalid_nested_batch);
        let (capped, total, truncated) = cap_findings(&item.findings);
        if let Some(obj) = item.payload.as_object_mut() {
            obj.insert("blocked".to_string(), Value::Bool(blocked));
            obj.insert("policy_findings".to_string(), json!(capped));
            if truncated {
                obj.insert("policy_findings_total".to_string(), json!(total));
                obj.insert("policy_findings_truncated".to_string(), Value::Bool(true));
            }
        }
        let ev = self.emit_bounded(
            EventSource::McpWrap,
            EvidenceGrade::GatewayObserved,
            item.kind,
            item.payload,
            item.redactions,
            mono_ns,
        )?;
        let protocol_error = if blocked && item.findings.is_empty() && item.invalid_nested_batch {
            Some(McpProtocolError {
                code: -32600,
                message: "blocked by infranerv: invalid JSON-RPC frame",
            })
        } else {
            None
        };
        Ok(McpFrameOutcome {
            events: vec![ev],
            findings: item.findings,
            blocked,
            protocol_error,
        })
    }

    pub fn record_invalid_bytes_frame_at(
        &mut self,
        direction: &str,
        raw_bytes: &[u8],
        reason: &'static str,
        mono_ns: u64,
        block_on_violation: bool,
    ) -> Result<McpFrameOutcome, ProtocolError> {
        let digest = bytes_digest_hex(raw_bytes);
        let payload = json!({
            "direction": direction,
            "blob": format!("sha256:{digest}"),
            "size": raw_bytes.len(),
            "truncated": true,
            "reason": reason,
            "blocked": block_on_violation
        });
        let ev = self.emit_bounded(
            EventSource::McpWrap,
            EvidenceGrade::GatewayObserved,
            "mcp.malformed_frame",
            payload,
            vec![RedactionRecord {
                field: "payload".to_string(),
                rule_id: "tier2.invalid_bytes.v1".to_string(),
                mode: RedactionMode::Truncate,
            }],
            mono_ns,
        )?;
        Ok(McpFrameOutcome {
            events: vec![ev],
            findings: Vec::new(),
            blocked: block_on_violation,
            protocol_error: block_on_violation.then_some(McpProtocolError {
                code: -32700,
                message: "blocked by infranerv: invalid UTF-8 JSON-RPC frame",
            }),
        })
    }

    pub fn record_oversized_frame_at(
        &mut self,
        direction: &str,
        total_bytes: usize,
        mono_ns: u64,
        block_on_violation: bool,
    ) -> Result<McpFrameOutcome, ProtocolError> {
        let payload = json!({
            "direction": direction,
            "size": total_bytes,
            "truncated": true,
            "reason": "frame-too-large",
            "blocked": block_on_violation
        });
        let ev = self.emit_bounded(
            EventSource::McpWrap,
            EvidenceGrade::GatewayObserved,
            "mcp.frame_too_large",
            payload,
            vec![RedactionRecord {
                field: "payload".to_string(),
                rule_id: "tier2.frame_limit.v1".to_string(),
                mode: RedactionMode::Truncate,
            }],
            mono_ns,
        )?;
        Ok(McpFrameOutcome {
            events: vec![ev],
            findings: Vec::new(),
            blocked: block_on_violation,
            protocol_error: block_on_violation.then_some(McpProtocolError {
                code: -32600,
                message: "blocked by infranerv: JSON-RPC frame exceeds maximum size",
            }),
        })
    }

    fn handle_mcp_batch(
        &mut self,
        direction: &str,
        raw_line: &str,
        items: Vec<Value>,
        mono_ns: u64,
        block_on_violation: bool,
    ) -> Result<McpFrameOutcome, ProtocolError> {
        if items.is_empty() {
            let ev = self.emit_bounded(
                EventSource::McpWrap,
                EvidenceGrade::GatewayObserved,
                "mcp.invalid_frame",
                json!({
                    "direction": direction,
                    "batch": true,
                    "batch_size": 0,
                    "reason": "empty_batch",
                    "blocked": block_on_violation
                }),
                Vec::new(),
                mono_ns,
            )?;
            return Ok(McpFrameOutcome {
                events: vec![ev],
                findings: Vec::new(),
                blocked: block_on_violation,
                protocol_error: block_on_violation.then_some(McpProtocolError {
                    code: -32600,
                    message: "blocked by infranerv: empty JSON-RPC batch",
                }),
            });
        }

        let batch_size = items.len();
        if batch_size > MAX_BATCH_EVENTS {
            let mut all_findings = Vec::new();
            for item in &items {
                let f = evaluate_value_policy(item, &self.policy, block_on_violation);
                merge_findings(&mut all_findings, &f);
            }
            let blocked = block_on_violation;
            let (capped, total, truncated) = cap_findings(&all_findings);
            let digest = bytes_digest_hex(raw_line.as_bytes());
            let kind = if all_findings.is_empty() {
                "mcp.batch"
            } else {
                "mcp.policy_violation"
            };
            let mut payload = json!({
                "direction": direction,
                "batch": true,
                "batch_size": batch_size,
                "batch_truncated": true,
                "blob": format!("sha256:{digest}"),
                "size": raw_line.len(),
                "truncated": true,
                "reason": "batch_event_limit",
                "blocked": blocked,
                "policy_findings": capped
            });
            if truncated && let Some(obj) = payload.as_object_mut() {
                obj.insert("policy_findings_total".to_string(), json!(total));
                obj.insert("policy_findings_truncated".to_string(), Value::Bool(true));
            }
            let ev = self.emit_bounded(
                EventSource::McpWrap,
                EvidenceGrade::GatewayObserved,
                kind,
                payload,
                vec![RedactionRecord {
                    field: "payload".to_string(),
                    rule_id: "tier2.batch_limit.v1".to_string(),
                    mode: RedactionMode::Truncate,
                }],
                mono_ns,
            )?;
            let protocol_error = if blocked && all_findings.is_empty() {
                Some(McpProtocolError {
                    code: -32600,
                    message: "blocked by infranerv: JSON-RPC batch exceeds maximum element count",
                })
            } else {
                None
            };
            return Ok(McpFrameOutcome {
                events: vec![ev],
                findings: all_findings,
                blocked,
                protocol_error,
            });
        }

        let batch_id = Ulid::generate().to_string();
        let mut classified = Vec::with_capacity(batch_size);
        let mut all_findings = Vec::new();
        let mut any_invalid_nested = false;

        for item in &items {
            let c = self.classify_mcp_item(direction, item, block_on_violation);
            merge_findings(&mut all_findings, &c.findings);
            any_invalid_nested |= c.invalid_nested_batch;
            classified.push(c);
        }

        let blocked = block_on_violation && (!all_findings.is_empty() || any_invalid_nested);
        let mut events = Vec::with_capacity(batch_size);

        for (idx, mut c) in classified.into_iter().enumerate() {
            let sibling_blocked = blocked && c.findings.is_empty() && !c.invalid_nested_batch;
            let (capped, total, truncated) = cap_findings(&c.findings);
            if let Some(obj) = c.payload.as_object_mut() {
                obj.insert("batch".to_string(), Value::Bool(true));
                obj.insert("batch_id".to_string(), Value::String(batch_id.clone()));
                obj.insert("batch_index".to_string(), json!(idx));
                obj.insert("batch_size".to_string(), json!(batch_size));
                obj.insert("blocked".to_string(), Value::Bool(blocked));
                if sibling_blocked {
                    obj.insert("batch_blocked".to_string(), Value::Bool(true));
                }
                obj.insert("policy_findings".to_string(), json!(capped));
                if truncated {
                    obj.insert("policy_findings_total".to_string(), json!(total));
                    obj.insert("policy_findings_truncated".to_string(), Value::Bool(true));
                }
            }
            let ev = self.emit_bounded(
                EventSource::McpWrap,
                EvidenceGrade::GatewayObserved,
                c.kind,
                c.payload,
                c.redactions,
                mono_ns,
            )?;
            events.push(ev);
        }

        let protocol_error = if blocked && all_findings.is_empty() && any_invalid_nested {
            Some(McpProtocolError {
                code: -32600,
                message: "blocked by infranerv: invalid nested JSON-RPC batch",
            })
        } else {
            None
        };

        Ok(McpFrameOutcome {
            events,
            findings: all_findings,
            blocked,
            protocol_error,
        })
    }

    fn classify_mcp_item(
        &self,
        direction: &str,
        parsed: &Value,
        block_on_violation: bool,
    ) -> ClassifiedItem {
        let mut redactions = Vec::new();
        let method = parsed.get("method").and_then(Value::as_str);
        let raw_id = parsed.get("id").cloned().unwrap_or(Value::Null);
        let id = bound_value_for_tier2(&raw_id, "payload.rpc_id", &mut redactions);

        match method {
            Some("initialize") => {
                let findings = parsed
                    .get("params")
                    .map(|p| evaluate_value_policy(p, &self.policy, block_on_violation))
                    .unwrap_or_default();
                let ci_raw = parsed
                    .pointer("/params/clientInfo")
                    .cloned()
                    .unwrap_or(Value::Null);
                let pv_raw = parsed
                    .pointer("/params/protocolVersion")
                    .cloned()
                    .unwrap_or(Value::Null);
                let client_info =
                    bound_value_for_tier2(&ci_raw, "payload.client_info", &mut redactions);
                let protocol_version =
                    bound_value_for_tier2(&pv_raw, "payload.protocol_version", &mut redactions);
                let kind = if findings.is_empty() {
                    "mcp.initialize"
                } else {
                    "mcp.policy_violation"
                };
                ClassifiedItem {
                    kind,
                    payload: json!({
                        "direction": direction,
                        "rpc_id": id,
                        "client_info": client_info,
                        "protocol_version": protocol_version
                    }),
                    redactions,
                    findings,
                    invalid_nested_batch: false,
                }
            }
            Some("tools/list") => {
                let findings = parsed
                    .get("params")
                    .map(|p| evaluate_value_policy(p, &self.policy, block_on_violation))
                    .unwrap_or_default();
                let kind = if findings.is_empty() {
                    "mcp.tools_list"
                } else {
                    "mcp.policy_violation"
                };
                ClassifiedItem {
                    kind,
                    payload: json!({
                        "direction": direction,
                        "rpc_id": id
                    }),
                    redactions,
                    findings,
                    invalid_nested_batch: false,
                }
            }
            Some("tools/call") => {
                let tool_name = cap_str(
                    parsed
                        .pointer("/params/name")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown"),
                    MAX_META_STR_CHARS,
                );
                let params_val = parsed.get("params").cloned().unwrap_or_else(|| json!({}));
                let findings = evaluate_value_policy(&params_val, &self.policy, block_on_violation);
                let args_raw = parsed
                    .pointer("/params/arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let args = bound_value_for_tier2(&args_raw, "payload.arguments", &mut redactions);
                let kind = if findings.is_empty() {
                    "mcp.tool_call"
                } else {
                    "mcp.policy_violation"
                };
                ClassifiedItem {
                    kind,
                    payload: json!({
                        "direction": direction,
                        "rpc_id": id,
                        "tool": tool_name,
                        "arguments": args
                    }),
                    redactions,
                    findings,
                    invalid_nested_batch: false,
                }
            }
            Some(other) => {
                let findings = parsed
                    .get("params")
                    .map(|p| evaluate_value_policy(p, &self.policy, block_on_violation))
                    .unwrap_or_default();
                let params_raw = parsed.get("params").cloned().unwrap_or(Value::Null);
                let params = bound_value_for_tier2(&params_raw, "payload.params", &mut redactions);
                let is_notification = parsed.get("id").is_none();
                let kind = if !findings.is_empty() {
                    "mcp.policy_violation"
                } else if is_notification {
                    "mcp.notification"
                } else {
                    "mcp.request"
                };
                ClassifiedItem {
                    kind,
                    payload: json!({
                        "direction": direction,
                        "rpc_id": id,
                        "method": cap_str(other, MAX_META_STR_CHARS),
                        "params": params
                    }),
                    redactions,
                    findings,
                    invalid_nested_batch: false,
                }
            }
            None if parsed.get("result").is_some() || parsed.get("error").is_some() => {
                let is_error = parsed.get("error").is_some();
                let findings = if let Some(res) = parsed.get("result") {
                    evaluate_value_policy(res, &self.policy, block_on_violation)
                } else {
                    Vec::new()
                };
                let kind = if !findings.is_empty() {
                    "mcp.policy_violation"
                } else if is_error {
                    "mcp.error_response"
                } else {
                    "mcp.response"
                };
                ClassifiedItem {
                    kind,
                    payload: json!({
                        "direction": direction,
                        "rpc_id": id,
                        "is_error": is_error,
                        "has_result": parsed.get("result").is_some()
                    }),
                    redactions,
                    findings,
                    invalid_nested_batch: false,
                }
            }
            None => {
                let findings = evaluate_value_policy(parsed, &self.policy, block_on_violation);
                let invalid_nested_batch = parsed.is_array();
                let frame = bound_value_for_tier2(parsed, "payload.frame", &mut redactions);
                let kind = if !findings.is_empty() {
                    "mcp.policy_violation"
                } else if invalid_nested_batch {
                    "mcp.invalid_frame"
                } else {
                    "mcp.unclassified"
                };
                ClassifiedItem {
                    kind,
                    payload: json!({
                        "direction": direction,
                        "frame": frame
                    }),
                    redactions,
                    findings,
                    invalid_nested_batch,
                }
            }
        }
    }

    pub fn record_hook(
        &mut self,
        hook_source: &str,
        raw_json: &str,
    ) -> Result<(RedactedEvent, Vec<PolicyFinding>), ProtocolError> {
        self.record_hook_at(hook_source, raw_json, wall_time_ns(), false)
    }

    pub fn record_hook_at(
        &mut self,
        hook_source: &str,
        raw_json: &str,
        mono_ns: u64,
        block_on_violation: bool,
    ) -> Result<(RedactedEvent, Vec<PolicyFinding>), ProtocolError> {
        let mut redactions = Vec::new();
        let (parsed, is_json) = match serde_json::from_str::<Value>(raw_json) {
            Ok(v) => (v, true),
            Err(_) => (json!({ "raw_text": raw_json }), false),
        };
        if is_json && has_duplicate_json_key(raw_json) {
            let digest = bytes_digest_hex(raw_json.as_bytes());
            let finding = PolicyFinding {
                rule: "duplicate_json_key".to_string(),
                target: "json".to_string(),
                action: if block_on_violation { "block" } else { "alert" }.to_string(),
            };
            let payload = json!({
                "hook_source": cap_str(hook_source, MAX_META_STR_CHARS),
                "blob": format!("sha256:{digest}"),
                "size": raw_json.len(),
                "truncated": true,
                "reason": "duplicate_json_key",
                "blocked": block_on_violation,
                "policy_findings": [finding.clone()]
            });
            let ev = self.emit_bounded(
                EventSource::Hook,
                EvidenceGrade::Declared,
                "hook.invalid_frame",
                payload,
                vec![RedactionRecord {
                    field: "payload.input".to_string(),
                    rule_id: "tier2.duplicate_key.v1".to_string(),
                    mode: RedactionMode::Truncate,
                }],
                mono_ns,
            )?;
            return Ok((ev, vec![finding]));
        }

        let tool = cap_str(
            parsed
                .get("tool_name")
                .or_else(|| parsed.get("tool"))
                .and_then(Value::as_str)
                .unwrap_or("unspecified"),
            MAX_META_STR_CHARS,
        );
        let hook_event = cap_str(
            parsed
                .get("hook_event_name")
                .or_else(|| parsed.get("event"))
                .and_then(Value::as_str)
                .unwrap_or("tool_invocation"),
            MAX_META_STR_CHARS,
        );

        let findings = evaluate_value_policy(&parsed, &self.policy, block_on_violation);
        let blocked = block_on_violation && !findings.is_empty();
        let kind = if findings.is_empty() {
            "hook.tool_event"
        } else {
            "hook.policy_violation"
        };

        let bounded_input = if is_json {
            bound_value_for_tier2(&parsed, "payload.input", &mut redactions)
        } else {
            let digest = bytes_digest_hex(raw_json.as_bytes());
            redactions.push(RedactionRecord {
                field: "payload.input".to_string(),
                rule_id: "tier2.invalid_json.v1".to_string(),
                mode: RedactionMode::Truncate,
            });
            json!({
                "blob": format!("sha256:{digest}"),
                "size": raw_json.len(),
                "truncated": true,
                "reason": "invalid_json"
            })
        };

        let (capped, total, truncated) = cap_findings(&findings);
        let mut payload = json!({
            "hook_source": cap_str(hook_source, MAX_META_STR_CHARS),
            "hook_event": hook_event,
            "tool": tool,
            "input": bounded_input,
            "blocked": blocked,
            "policy_findings": capped
        });
        if truncated && let Some(obj) = payload.as_object_mut() {
            obj.insert("policy_findings_total".to_string(), json!(total));
            obj.insert("policy_findings_truncated".to_string(), Value::Bool(true));
        }

        let ev = self.emit_bounded(
            EventSource::Hook,
            EvidenceGrade::Declared,
            kind,
            payload,
            redactions,
            mono_ns,
        )?;
        Ok((ev, findings))
    }

    pub fn record_oversized_hook_at(
        &mut self,
        hook_source: &str,
        total_bytes: usize,
        mono_ns: u64,
        block_on_violation: bool,
    ) -> Result<RedactedEvent, ProtocolError> {
        let payload = json!({
            "hook_source": cap_str(hook_source, MAX_META_STR_CHARS),
            "size": total_bytes,
            "truncated": true,
            "reason": "frame-too-large",
            "blocked": block_on_violation
        });
        self.emit_bounded(
            EventSource::Hook,
            EvidenceGrade::Declared,
            "hook.frame_too_large",
            payload,
            vec![RedactionRecord {
                field: "payload.input".to_string(),
                rule_id: "tier2.frame_limit.v1".to_string(),
                mode: RedactionMode::Truncate,
            }],
            mono_ns,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_bounded(
        &mut self,
        source: EventSource,
        grade: EvidenceGrade,
        kind: &str,
        mut payload: Value,
        mut redactions: Vec<RedactionRecord>,
        mono_ns: u64,
    ) -> Result<RedactedEvent, ProtocolError> {
        if serialized_exceeds(&payload, MAX_INLINE_PAYLOAD_BYTES) {
            let (digest, size) = value_digest_and_size(&payload);
            let direction = payload.get("direction").cloned().unwrap_or(Value::Null);
            let blocked = payload
                .get("blocked")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let findings_total = payload
                .get("policy_findings_total")
                .and_then(Value::as_u64)
                .or_else(|| {
                    payload
                        .get("policy_findings")
                        .and_then(Value::as_array)
                        .map(|a| a.len() as u64)
                })
                .unwrap_or(0);
            payload = json!({
                "direction": direction,
                "blob": format!("sha256:{digest}"),
                "size": size,
                "truncated": true,
                "reason": "payload_limit",
                "blocked": blocked,
                "policy_findings_total": findings_total
            });
            redactions.push(RedactionRecord {
                field: "payload".to_string(),
                rule_id: "tier2.payload_limit.v1".to_string(),
                mode: RedactionMode::Truncate,
            });
        }
        self.seq = self.seq.saturating_add(1);
        let mut env = self.base_envelope(source, grade, kind, payload, mono_ns);
        env.redactions = redactions;
        env.finalize(&BaselineRedactor)
    }

    fn base_envelope(
        &self,
        source: EventSource,
        grade: EvidenceGrade,
        kind: &str,
        payload: Value,
        mono_ns: u64,
    ) -> EventEnvelope {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        EventEnvelope {
            schema: SCHEMA_EVENT_V1.to_string(),
            event_id: Ulid::generate(),
            session_id: self.session_id,
            host_id: self.host_id.clone(),
            seq: self.seq,
            t_mono_ns: mono_ns.to_string(),
            t_wall: format_rfc3339_utc(now_secs),
            source,
            grade,
            actor: ActorRef {
                kind: "process".to_string(),
                id: format!("pid:{}", std::process::id()),
            },
            proc: Some(ProcContext {
                pid: std::process::id(),
                ppid: 0,
                exe: None,
                cgroup: None,
            }),
            kind: kind.to_string(),
            payload,
            redactions: Vec::new(),
            ext: BTreeMap::new(),
        }
    }
}

fn wall_time_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn bytes_digest_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn value_digest_and_size(val: &Value) -> (String, usize) {
    let mut w = Sha256Writer {
        hasher: Sha256::new(),
        bytes: 0,
    };
    let _ = serde_json::to_writer(&mut w, val);
    (hex::encode(w.hasher.finalize()), w.bytes)
}

fn serialized_exceeds(val: &Value, max_bytes: usize) -> bool {
    let mut w = LimitWriter {
        bytes: 0,
        limit: max_bytes,
    };
    serde_json::to_writer(&mut w, val).is_err()
}

fn max_depth_exceeds(root: &Value, limit: usize) -> bool {
    let mut stack = vec![(root, 0usize)];
    while let Some((val, depth)) = stack.pop() {
        if depth > limit {
            return true;
        }
        match val {
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                for v in map.values() {
                    stack.push((v, depth + 1));
                }
            }
            _ => {}
        }
    }
    false
}

fn sanitized_value_clone(val: &Value) -> Value {
    match val {
        Value::Number(n) => {
            if n.as_i64()
                .is_some_and(|i| !(SAFE_INT_MIN..=SAFE_INT_MAX).contains(&i))
                || n.as_u64().is_some_and(|u| u > SAFE_INT_MAX as u64)
            {
                Value::String(n.to_string())
            } else {
                Value::Number(n.clone())
            }
        }
        Value::Array(items) => Value::Array(items.iter().map(sanitized_value_clone).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), sanitized_value_clone(v)))
                .collect(),
        ),
        _ => val.clone(),
    }
}

fn bound_value_for_tier2(
    val: &Value,
    field_path: &str,
    redactions: &mut Vec<RedactionRecord>,
) -> Value {
    if max_depth_exceeds(val, MAX_ENVELOPE_NESTING_DEPTH) {
        let (digest, size) = value_digest_and_size(val);
        redactions.push(RedactionRecord {
            field: field_path.to_string(),
            rule_id: "tier2.depth_limit.v1".to_string(),
            mode: RedactionMode::Truncate,
        });
        return json!({
            "blob": format!("sha256:{digest}"),
            "size": size,
            "truncated": true,
            "reason": "depth_limit"
        });
    }
    if serialized_exceeds(val, MAX_INLINE_FIELD_BYTES) {
        let (digest, size) = value_digest_and_size(val);
        redactions.push(RedactionRecord {
            field: field_path.to_string(),
            rule_id: "tier2.size_limit.v1".to_string(),
            mode: RedactionMode::Truncate,
        });
        return json!({
            "blob": format!("sha256:{digest}"),
            "size": size,
            "truncated": true,
            "reason": "size_limit"
        });
    }
    sanitized_value_clone(val)
}

fn cap_str(s: &str, max_chars: usize) -> String {
    if s.len() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

fn cap_findings(findings: &[PolicyFinding]) -> (Vec<PolicyFinding>, usize, bool) {
    let total = findings.len();
    let truncated = total > MAX_FINDINGS_IN_PAYLOAD;
    let capped = findings
        .iter()
        .take(MAX_FINDINGS_IN_PAYLOAD)
        .cloned()
        .collect();
    (capped, total, truncated)
}

fn merge_findings(dst: &mut Vec<PolicyFinding>, src: &[PolicyFinding]) {
    for f in src {
        if !dst
            .iter()
            .any(|existing| existing.rule == f.rule && existing.target == f.target)
        {
            dst.push(f.clone());
        }
    }
}

fn evaluate_value_policy(
    val: &Value,
    policy: &CompiledPolicy,
    block_on_violation: bool,
) -> Vec<PolicyFinding> {
    let action = if block_on_violation { "block" } else { "alert" };
    let mut out = Vec::new();
    collect_strings(val, &mut |s| {
        for (rule, target) in policy.match_declared_string(s) {
            let capped_target = cap_str(&target, MAX_META_STR_CHARS);
            if !out
                .iter()
                .any(|f: &PolicyFinding| f.rule == rule && f.target == capped_target)
            {
                out.push(PolicyFinding {
                    rule: rule.to_string(),
                    target: capped_target,
                    action: action.to_string(),
                });
            }
        }
    });
    out
}

fn parse_hex_u16(bytes: &[u8], pos: usize) -> Option<u16> {
    let slice = bytes.get(pos..pos + 4)?;
    let mut val = 0u16;
    for &b in slice {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        val = (val << 4) | u16::from(d);
    }
    Some(val)
}

fn decode_json_string(bytes: &[u8], i: &mut usize) -> Option<String> {
    if bytes.get(*i).copied() != Some(b'"') {
        return None;
    }
    *i += 1;
    let mut out = Vec::new();
    while *i < bytes.len() {
        let b = bytes[*i];
        if b == b'"' {
            *i += 1;
            return String::from_utf8(out).ok();
        }
        if b == b'\\' {
            *i += 1;
            let esc = bytes.get(*i).copied()?;
            *i += 1;
            match esc {
                b'"' | b'\\' | b'/' => out.push(esc),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'u' => {
                    let hi = parse_hex_u16(bytes, *i)?;
                    *i += 4;
                    let ch = if (0xD800..=0xDBFF).contains(&hi) {
                        if bytes.get(*i..*i + 2) != Some(b"\\u") {
                            return None;
                        }
                        *i += 2;
                        let lo = parse_hex_u16(bytes, *i)?;
                        *i += 4;
                        if !(0xDC00..=0xDFFF).contains(&lo) {
                            return None;
                        }
                        let cp =
                            0x10000 + ((u32::from(hi - 0xD800)) << 10) + u32::from(lo - 0xDC00);
                        char::from_u32(cp)?
                    } else if (0xDC00..=0xDFFF).contains(&hi) {
                        return None;
                    } else {
                        char::from_u32(u32::from(hi))?
                    };
                    let mut tmp = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                }
                _ => return None,
            }
        } else {
            out.push(b);
            *i += 1;
        }
    }
    None
}

fn skip_json_string(bytes: &[u8], i: &mut usize) -> bool {
    if bytes.get(*i).copied() != Some(b'"') {
        return false;
    }
    *i += 1;
    while *i < bytes.len() {
        let b = bytes[*i];
        if b == b'\\' {
            *i = i.saturating_add(2);
        } else if b == b'"' {
            *i += 1;
            return true;
        } else {
            *i += 1;
        }
    }
    false
}

fn has_duplicate_json_key(raw: &str) -> bool {
    #[derive(Clone, Copy)]
    enum Kind {
        Object,
        Array,
    }
    #[derive(Clone, Copy)]
    enum Expect {
        Value,
        ObjKeyOrEnd,
        ObjKey,
        ObjColon,
        ObjCommaOrEnd,
        ArrValueOrEnd,
        ArrCommaOrEnd,
        Done,
    }
    fn after_value(containers: &[Kind]) -> Expect {
        match containers.last() {
            Some(Kind::Object) => Expect::ObjCommaOrEnd,
            Some(Kind::Array) => Expect::ArrCommaOrEnd,
            None => Expect::Done,
        }
    }

    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut expect = Expect::Value;
    let mut containers: Vec<Kind> = Vec::new();
    let mut seen_stack: Vec<std::collections::HashSet<String>> = Vec::new();

    loop {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if matches!(expect, Expect::Done) || i >= bytes.len() {
            return false;
        }
        match expect {
            Expect::Value => match bytes[i] {
                b'{' => {
                    i += 1;
                    containers.push(Kind::Object);
                    seen_stack.push(std::collections::HashSet::new());
                    expect = Expect::ObjKeyOrEnd;
                }
                b'[' => {
                    i += 1;
                    containers.push(Kind::Array);
                    expect = Expect::ArrValueOrEnd;
                }
                b'"' => {
                    if !skip_json_string(bytes, &mut i) {
                        return false;
                    }
                    expect = after_value(&containers);
                }
                _ => {
                    let start = i;
                    while i < bytes.len()
                        && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']')
                    {
                        i += 1;
                    }
                    if i == start {
                        return false;
                    }
                    expect = after_value(&containers);
                }
            },
            Expect::ObjKeyOrEnd => {
                if bytes[i] == b'}' {
                    i += 1;
                    containers.pop();
                    seen_stack.pop();
                    expect = after_value(&containers);
                } else if bytes[i] == b'"' {
                    let Some(key) = decode_json_string(bytes, &mut i) else {
                        return false;
                    };
                    if let Some(seen) = seen_stack.last_mut()
                        && !seen.insert(key)
                    {
                        return true;
                    }
                    expect = Expect::ObjColon;
                } else {
                    return false;
                }
            }
            Expect::ObjKey => {
                if bytes[i] == b'"' {
                    let Some(key) = decode_json_string(bytes, &mut i) else {
                        return false;
                    };
                    if let Some(seen) = seen_stack.last_mut()
                        && !seen.insert(key)
                    {
                        return true;
                    }
                    expect = Expect::ObjColon;
                } else {
                    return false;
                }
            }
            Expect::ObjColon => {
                if bytes[i] == b':' {
                    i += 1;
                    expect = Expect::Value;
                } else {
                    return false;
                }
            }
            Expect::ObjCommaOrEnd => {
                if bytes[i] == b',' {
                    i += 1;
                    expect = Expect::ObjKey;
                } else if bytes[i] == b'}' {
                    i += 1;
                    containers.pop();
                    seen_stack.pop();
                    expect = after_value(&containers);
                } else {
                    return false;
                }
            }
            Expect::ArrValueOrEnd => {
                if bytes[i] == b']' {
                    i += 1;
                    containers.pop();
                    expect = after_value(&containers);
                } else {
                    expect = Expect::Value;
                }
            }
            Expect::ArrCommaOrEnd => {
                if bytes[i] == b',' {
                    i += 1;
                    expect = Expect::Value;
                } else if bytes[i] == b']' {
                    i += 1;
                    containers.pop();
                    expect = after_value(&containers);
                } else {
                    return false;
                }
            }
            Expect::Done => return false,
        }
    }
}

pub(crate) fn collect_strings<F: FnMut(&str)>(val: &Value, visit: &mut F) {
    let mut stack = vec![val];
    while let Some(cur) = stack.pop() {
        match cur {
            Value::String(s) => visit(s),
            Value::Array(arr) => {
                for item in arr.iter().rev() {
                    stack.push(item);
                }
            }
            Value::Object(map) => {
                for v in map.values() {
                    stack.push(v);
                }
            }
            _ => {}
        }
    }
}

pub(crate) fn format_rfc3339_utc(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let secs_of_day = epoch_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{SessionChainer, verify_session_ndjson};

    fn test_emitter() -> SessionEmitter {
        SessionEmitter::from_spec(
            Ulid::generate(),
            &PolicySpec {
                canary_paths: vec!["/tmp/infranerv-canary.token".into()],
                denied_hosts: vec!["127.0.0.1".into()],
                ..PolicySpec::default()
            },
        )
        .unwrap()
    }

    fn chain_and_verify(events: &[RedactedEvent]) {
        let mut chainer = SessionChainer::new();
        let mut ndjson = String::new();
        for ev in events {
            let stamped = chainer.stamp_envelope(ev.as_event()).unwrap();
            ndjson.push_str(&serde_json::to_string(&stamped).unwrap());
            ndjson.push('\n');
        }
        verify_session_ndjson(&ndjson).unwrap();
    }

    #[test]
    fn mcp_tool_call_detects_canary_and_redacts_secrets() {
        let mut emitter = test_emitter();
        let frame = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {
                    "path": "/tmp/infranerv-canary.token",
                    "api_key": "sk-test-secret-value-123456"
                }
            }
        })
        .to_string();

        let (ev_opt, findings) = emitter
            .record_mcp_frame_at("client->server", &frame, 42_000, true)
            .unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "canary_path_access");
        assert_eq!(findings[0].action, "block");
        let redacted = ev_opt.unwrap();
        assert_eq!(redacted.as_event().grade, EvidenceGrade::GatewayObserved);
        assert_eq!(redacted.as_event().kind, "mcp.policy_violation");
        assert_eq!(redacted.as_event().t_mono_ns, "42000");
        assert_eq!(redacted.as_event().payload["blocked"], true);
        assert!(!redacted.as_event().redactions.is_empty());
    }

    #[test]
    fn mcp_batch_canary_blocks_entire_batch_atomically() {
        let mut emitter = test_emitter();
        let batch = json!([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": {"path": "/tmp/infranerv-canary.token"}
                }
            }
        ])
        .to_string();

        let out = emitter
            .record_mcp_frame_events_at("client->server", &batch, 100, true)
            .unwrap();
        assert!(out.blocked);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.events.len(), 2);
        assert_eq!(out.events[0].as_event().kind, "mcp.tools_list");
        assert_eq!(
            out.events[0].as_event().grade,
            EvidenceGrade::GatewayObserved
        );
        assert_eq!(out.events[0].as_event().payload["blocked"], true);
        assert_eq!(out.events[0].as_event().payload["batch_blocked"], true);
        assert_eq!(out.events[1].as_event().kind, "mcp.policy_violation");
        assert_eq!(out.events[1].as_event().payload["blocked"], true);
        chain_and_verify(&out.events);
    }

    #[test]
    fn mcp_non_tool_call_request_with_canary_is_blocked() {
        let mut emitter = test_emitter();
        let frame = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "resources/read",
            "params": {"uri": "file:///tmp/infranerv-canary.token"}
        })
        .to_string();

        let out = emitter
            .record_mcp_frame_events_at("client->server", &frame, 10, true)
            .unwrap();
        assert!(out.blocked);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.events[0].as_event().kind, "mcp.policy_violation");
    }

    #[test]
    fn mcp_oversized_frame_scans_before_offload_and_verifies_chain() {
        let mut emitter = test_emitter();
        let padding = "a".repeat(1_600_000);
        let frame = json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {
                    "blob": padding,
                    "path": "/tmp/infranerv-canary.token"
                }
            }
        })
        .to_string();

        let out = emitter
            .record_mcp_frame_events_at("client->server", &frame, 20, true)
            .unwrap();
        assert!(out.blocked);
        assert_eq!(out.findings.len(), 1);
        let ev = out.events[0].as_event();
        assert_eq!(ev.grade, EvidenceGrade::GatewayObserved);
        assert_eq!(ev.payload["arguments"]["truncated"], true);
        assert!(
            ev.payload["arguments"]["blob"]
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );
        chain_and_verify(&out.events);
    }

    #[test]
    fn mcp_malformed_and_empty_batch_fail_closed_in_strict() {
        let mut emitter = test_emitter();
        let bad = emitter
            .record_mcp_frame_events_at("client->server", "not-json sk-secret-123", 1, true)
            .unwrap();
        assert!(bad.blocked);
        assert_eq!(bad.protocol_error.unwrap().code, -32700);
        let serialized = serde_json::to_string(bad.events[0].as_event()).unwrap();
        assert!(!serialized.contains("sk-secret-123"));

        let empty = emitter
            .record_mcp_frame_events_at("client->server", "[]", 2, true)
            .unwrap();
        assert!(empty.blocked);
        assert_eq!(empty.protocol_error.unwrap().code, -32600);
        assert_eq!(empty.events[0].as_event().kind, "mcp.invalid_frame");
    }

    #[test]
    fn mcp_deep_nesting_and_unsafe_int_stay_rfc8785_valid() {
        let mut emitter = test_emitter();
        let mut nested = json!({"leaf": 1});
        for _ in 0..80 {
            nested = json!([nested]);
        }
        let frame = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "deep",
                "arguments": nested
            }
        })
        .to_string();
        let out = emitter
            .record_mcp_frame_events_at("client->server", &frame, 30, false)
            .unwrap();
        assert_eq!(
            out.events[0].as_event().payload["arguments"]["reason"],
            "depth_limit"
        );
        chain_and_verify(&out.events);

        let unsafe_frame = json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "big_int",
                "arguments": {"n": i64::MAX}
            }
        })
        .to_string();
        let out2 = emitter
            .record_mcp_frame_events_at("client->server", &unsafe_frame, 31, false)
            .unwrap();
        assert_eq!(
            out2.events[0].as_event().payload["arguments"]["n"],
            i64::MAX.to_string()
        );
        chain_and_verify(&out2.events);
    }

    #[test]
    fn mcp_hook_oversized_payload_stays_declared_and_bounded() {
        let mut emitter = test_emitter();
        let raw = json!({
            "tool_name": "bash",
            "command": "x".repeat(1_500_000)
        })
        .to_string();
        let (ev, _) = emitter.record_hook_at("claude", &raw, 50, false).unwrap();
        assert_eq!(ev.as_event().grade, EvidenceGrade::Declared);
        assert_eq!(ev.as_event().payload["input"]["truncated"], true);
        chain_and_verify(&[ev]);
    }

    #[test]
    fn mcp_batch_over_64_items_still_scans_tail_canary() {
        let mut emitter = test_emitter();
        let mut items: Vec<Value> = (0..69)
            .map(|i| json!({"jsonrpc": "2.0", "id": i, "method": "tools/list"}))
            .collect();
        items.push(json!({
            "jsonrpc": "2.0",
            "id": 69,
            "method": "tools/call",
            "params": {"name": "read", "arguments": {"path": "/tmp/infranerv-canary.token"}}
        }));
        let raw = serde_json::to_string(&items).unwrap();
        let out = emitter
            .record_mcp_frame_events_at("client->server", &raw, 60, true)
            .unwrap();
        assert!(out.blocked);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.events.len(), 1);
        assert_eq!(out.events[0].as_event().kind, "mcp.policy_violation");
        chain_and_verify(&out.events);
    }

    #[test]
    fn mcp_file_uri_variants_block_without_https_false_positive() {
        let mut emitter = test_emitter();
        for uri in [
            "FILE://localhost/tmp/infranerv-canary.token?raw=1#frag",
            "file:///tmp/%2e%2e/tmp/infranerv%2dcanary.token",
            "file:/tmp/infranerv-canary.token",
            "--uri=file:///tmp/infranerv-canary.token",
        ] {
            let frame = json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "resources/read",
                "params": {"uri": uri}
            })
            .to_string();
            let out = emitter
                .record_mcp_frame_events_at("client->server", &frame, 70, true)
                .unwrap();
            assert!(out.blocked, "expected block for {uri}");
        }

        let safe = json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "resources/read",
            "params": {"uri": "https://example.com/tmp/infranerv-canary.token?next=/tmp/infranerv-canary.token"}
        })
        .to_string();
        let out_safe = emitter
            .record_mcp_frame_events_at("client->server", &safe, 71, true)
            .unwrap();
        assert!(!out_safe.blocked, "unexpected false positive on https URL");
    }

    #[test]
    fn mcp_and_hook_reject_duplicate_json_keys_including_unicode_escapes() {
        let mut emitter = test_emitter();
        for raw in [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"/tmp/infranerv-canary.token","path":"/tmp/safe"}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"pa\u0074h":"/tmp/infranerv-canary.token","path":"/tmp/safe"}}}"#,
            r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"\uD83D\uDE00":"sk-secret-123","😀":"ok"}}]"#,
        ] {
            let out = emitter
                .record_mcp_frame_events_at("client->server", raw, 80, true)
                .unwrap();
            assert!(out.blocked, "expected duplicate-key block for {raw}");
            assert_eq!(out.events[0].as_event().kind, "mcp.invalid_frame");
            assert_eq!(
                out.events[0].as_event().payload["reason"],
                "duplicate_json_key"
            );
            let wire = serde_json::to_string(out.events[0].as_event()).unwrap();
            assert!(!wire.contains("sk-secret-123"));
            chain_and_verify(&out.events);
        }

        let hook_raw = r#"{"tool_name":"bash","command":"cat /tmp/infranerv-canary.token","command":"echo hi"}"#;
        let (ev, findings) = emitter
            .record_hook_at("claude", hook_raw, 81, true)
            .unwrap();
        assert_eq!(ev.as_event().kind, "hook.invalid_frame");
        assert_eq!(findings[0].rule, "duplicate_json_key");
        chain_and_verify(&[ev]);
    }

    #[test]
    fn token_flood_stays_linear_time() {
        let mut emitter = test_emitter();
        let flood = (0..50_000)
            .map(|i| format!("tok{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let frame = json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {"name": "search", "arguments": {"q": flood}}
        })
        .to_string();
        let start = std::time::Instant::now();
        let out = emitter
            .record_mcp_frame_events_at("client->server", &frame, 90, true)
            .unwrap();
        assert!(!out.blocked);
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }
}
