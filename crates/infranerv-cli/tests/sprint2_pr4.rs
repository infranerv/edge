use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use infranerv_protocol::chain::{ChainSigningKey, SessionChainer};
use infranerv_protocol::{ActorRef, EventEnvelope, EventSource, EvidenceGrade, SCHEMA_EVENT_V1};
use serde_json::json;
use ulid::Ulid;

fn make_event(sid: Ulid, seq: u64, kind: &str, payload: serde_json::Value) -> EventEnvelope {
    EventEnvelope {
        schema: SCHEMA_EVENT_V1.to_string(),
        event_id: Ulid::generate(),
        session_id: sid,
        host_id: "test-host".to_string(),
        seq,
        t_mono_ns: (seq * 1000).to_string(),
        t_wall: "2026-12-20T00:00:00Z".to_string(),
        source: EventSource::Ebpf,
        grade: EvidenceGrade::KernelVerified,
        actor: ActorRef {
            kind: "process".to_string(),
            id: "pid:99".to_string(),
        },
        proc: None,
        kind: kind.to_string(),
        payload,
        redactions: Vec::new(),
        ext: BTreeMap::new(),
    }
}

#[test]
fn session_keygen_and_verify_with_key_and_manifest() {
    let bin = env!("CARGO_BIN_EXE_infranerv");
    let dir = std::env::temp_dir().join(format!("infranerv-pr4-{}", Ulid::generate()));
    fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("k.hex");
    let log_path = dir.join("s.ndjson");
    let man_path = dir.join("s.ndjson.manifest.json");
    let wrong_key_path = dir.join("wrong.hex");

    let gen1 = Command::new(bin)
        .args(["session", "keygen", "--output", key_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(gen1.status.code(), Some(0), "{gen1:?}");

    // Refuses to overwrite existing key file
    let dup = Command::new(bin)
        .args(["session", "keygen", "--output", key_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_ne!(dup.status.code(), Some(0));

    let gen2 = Command::new(bin)
        .args([
            "session",
            "keygen",
            "--output",
            wrong_key_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(gen2.status.code(), Some(0));

    let key = ChainSigningKey::from_hex_trimmed(&fs::read_to_string(&key_path).unwrap()).unwrap();
    let sid = Ulid::generate();
    let mut chainer = SessionChainer::new_signed(key);
    let mut lines = Vec::new();
    for (seq, kind, payload) in [
        (1, "proc.exec", json!({"filename": "/usr/bin/true"})),
        (2, "file.open", json!({"path": "/etc/hosts"})),
    ] {
        let ev = chainer
            .stamp_envelope(&make_event(sid, seq, kind, payload))
            .unwrap();
        lines.push(serde_json::to_string(&ev).unwrap());
    }
    fs::write(&log_path, format!("{}\n", lines.join("\n"))).unwrap();
    let manifest = chainer.build_manifest(sid, 0).unwrap();
    fs::write(&man_path, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();

    // Valid keyed + manifest verification
    let ok = Command::new(bin)
        .args([
            "session",
            "verify",
            log_path.to_str().unwrap(),
            "--key-file",
            key_path.to_str().unwrap(),
            "--manifest",
            man_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0), "{ok:?}");
    let stdout = String::from_utf8(ok.stdout).unwrap();
    assert!(stdout.contains("mac=verified") && stdout.contains("manifest=verified"));

    // Wrong key exits 2
    let wrong = Command::new(bin)
        .args([
            "session",
            "verify",
            log_path.to_str().unwrap(),
            "--key-file",
            wrong_key_path.to_str().unwrap(),
            "--manifest",
            man_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(wrong.status.code(), Some(2));

    // Tail truncation exits 2
    let trunc_path = dir.join("trunc.ndjson");
    fs::write(&trunc_path, format!("{}\n", lines[0])).unwrap();
    let trunc = Command::new(bin)
        .args([
            "session",
            "verify",
            trunc_path.to_str().unwrap(),
            "--key-file",
            key_path.to_str().unwrap(),
            "--manifest",
            man_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(trunc.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}
