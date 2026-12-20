use std::process::Command;

#[test]
fn trace_help_exposes_pr1_hardening_flags() {
    let out = Command::new(env!("CARGO_BIN_EXE_infranerv"))
        .args(["trace", "--help"])
        .output()
        .expect("trace --help");
    assert_eq!(out.status.code(), Some(0));
    let txt = String::from_utf8(out.stdout).unwrap();
    for needle in [
        "--keep-root",
        "--freeze-on-read-err",
        "--freeze-on-drop",
        "--strict",
        "required when running as root",
    ] {
        assert!(txt.contains(needle), "missing '{needle}' in trace --help");
    }
}
