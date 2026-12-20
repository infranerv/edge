use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("infranerv-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn mcp_wrap_spawn_failure_exits_125_and_leaves_no_output_file() {
    let dir = temp_dir("mcp-spawn-fail");
    let out = dir.join("events.ndjson");

    let status = Command::new(env!("CARGO_BIN_EXE_infranerv"))
        .args([
            "mcp-wrap",
            "--output",
            out.to_str().unwrap(),
            "--",
            "/nonexistent/infranerv-test-server",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run mcp-wrap");

    assert_eq!(status.code(), Some(125));
    assert!(
        !out.exists(),
        "must not leave empty output file on exit 125"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn trace_init_failure_exits_125_and_leaves_no_output_file() {
    let dir = temp_dir("trace-init-fail");
    let out = dir.join("trace.ndjson");

    let status = Command::new(env!("CARGO_BIN_EXE_infranerv"))
        .args([
            "trace",
            "--ebpf-object",
            "/nonexistent/infranerv-ebpf.o",
            "--output",
            out.to_str().unwrap(),
            "--",
            "/bin/true",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run trace");

    assert_eq!(status.code(), Some(125));
    assert!(
        !out.exists(),
        "must not leave empty output file on exit 125"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn output_refuses_symlinks_and_preserves_target() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir("symlink-out");
    let target = dir.join("sentinel.txt");
    let link = dir.join("out.ndjson");
    fs::write(&target, "DO_NOT_CLOBBER").expect("write sentinel");
    symlink(&target, &link).expect("create symlink");

    let mcp_status = Command::new(env!("CARGO_BIN_EXE_infranerv"))
        .args([
            "mcp-wrap",
            "--output",
            link.to_str().unwrap(),
            "--",
            "/bin/true",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run mcp-wrap symlink");
    assert_eq!(mcp_status.code(), Some(125));
    assert_eq!(fs::read_to_string(&target).unwrap(), "DO_NOT_CLOBBER");

    let mut hook = Command::new(env!("CARGO_BIN_EXE_infranerv"))
        .args([
            "hook",
            "--source",
            "test",
            "--output",
            link.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn hook symlink");
    hook.stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"tool":"read","path":"/tmp/ok"}"#)
        .expect("write hook stdin");
    let hook_status = hook.wait().expect("wait hook");
    assert!(!hook_status.success());
    assert_eq!(fs::read_to_string(&target).unwrap(), "DO_NOT_CLOBBER");

    let _ = fs::remove_dir_all(&dir);
}
