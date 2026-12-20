use std::process::Command;

#[test]
fn freeze_on_read_err_requires_freeze_on_policy() {
    let bin = env!("CARGO_BIN_EXE_infranerv");
    let out = Command::new(bin)
        .args(["trace", "--freeze-on-read-err", "--", "/usr/bin/true"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--freeze-on-policy"),
        "expected clap error mentioning --freeze-on-policy, got: {stderr}"
    );
}

#[test]
fn trace_help_documents_freeze_on_read_err_requirement() {
    let bin = env!("CARGO_BIN_EXE_infranerv");
    let out = Command::new(bin)
        .args(["trace", "--help"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("requires --freeze-on-policy"),
        "expected --freeze-on-read-err help to mention requirement, got: {stdout}"
    );
}
