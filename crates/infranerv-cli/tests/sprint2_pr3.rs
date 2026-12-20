use std::process::Command;

#[test]
fn trace_help_exposes_seccomp_flags() {
    let out = Command::new(env!("CARGO_BIN_EXE_infranerv"))
        .args(["trace", "--help"])
        .output()
        .expect("trace --help");
    assert_eq!(out.status.code(), Some(0));
    let txt = String::from_utf8(out.stdout).unwrap();
    for flag in [
        "--seccomp-strict-net",
        "--seccomp-block-io-uring",
        "--seccomp-block-unix",
    ] {
        assert!(txt.contains(flag), "missing {flag} in trace --help");
    }
}
