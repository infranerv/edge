use std::process::Command;

use serde_json::Value;

#[test]
fn doctor_json_reports_seccomp_lsm_and_distro_fields() {
    let bin = env!("CARGO_BIN_EXE_infranerv");
    let out = Command::new(bin)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v.pointer("/seccomp/supported").is_some());
    assert!(v.pointer("/seccomp/arch_supported").is_some());
    assert!(v.pointer("/lsm/active").and_then(Value::as_array).is_some());
    assert!(v.pointer("/os/distro_name").is_some());
}
