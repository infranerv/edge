use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::{CStr, CString, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use infranerv_protocol::EventEnvelope;
use infranerv_protocol::policy::CompiledPolicy;
use infranerv_protocol::redact::RedactedEvent;
use serde_json::Value;
use thiserror::Error;
use ulid::Ulid;

use crate::landlock::{LandlockConfig, apply_ruleset_fd_in_child, build_ruleset};
use crate::seccomp::{
    SeccompConfig, SockFilter, apply_seccomp_in_child, build_filter as build_seccomp_filter,
};
use crate::{ProbeConfig, SensorError, run_probe_session};

const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";
const GO_BYTE: u8 = b'G';

#[derive(Debug, Error)]
pub enum TraceError {
    #[error("trace command must not be empty")]
    EmptyCommand,
    #[error("failed to create cgroup '{path}': {source}")]
    CreateCgroup {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("failed to stat cgroup '{path}': {source}")]
    StatCgroup {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("sensor error: {0}")]
    Sensor(#[from] SensorError),
}

pub struct TraceConfig {
    pub ebpf_object: PathBuf,
    pub command: Vec<String>,
    pub settle_ms: u64,
    pub kill_on_exit: bool,
    pub child_stdout_to_stderr: bool,
    pub session_id: Option<Ulid>,
    pub keep_root: bool,
    pub landlock: Option<LandlockConfig>,
    pub seccomp: Option<SeccompConfig>,
    pub freeze_policy: Option<CompiledPolicy>,
    pub freeze_on_drop: bool,
    pub freeze_on_read_err: bool,
}

#[derive(Debug, Clone)]
pub struct FreezeRecord {
    pub triggered_at_mono_ns: u64,
    pub triggered_by_event_id: Ulid,
    pub rule: &'static str,
    pub target: String,
    pub cgroup_id: u64,
    pub frozen_confirmed: bool,
    pub freeze_error: Option<String>,
}

#[derive(Debug)]
pub struct TraceSummary {
    pub session_id: Ulid,
    pub cgroup_path: PathBuf,
    pub cgroup_id: u64,
    pub root_pid: u32,
    pub exit_code: i32,
    pub events_captured: usize,
    pub by_kind: BTreeMap<String, usize>,
    pub freeze_event: Option<FreezeRecord>,
    pub read_err_count: u64,
    pub cleanup_warning: Option<String>,
}

struct CgroupGuard {
    path: PathBuf,
    cleaned: bool,
}

impl CgroupGuard {
    fn create(session_id: Ulid) -> Result<(Self, u64), TraceError> {
        let path = Path::new(CGROUP_V2_ROOT).join(cgroup_dir_name(session_id));
        fs::create_dir(&path).map_err(|source| TraceError::CreateCgroup {
            path: path.display().to_string(),
            source,
        })?;
        let guard = Self {
            path: path.clone(),
            cleaned: false,
        };
        let meta = fs::metadata(&path).map_err(|source| TraceError::StatCgroup {
            path: path.display().to_string(),
            source,
        })?;
        Ok((guard, meta.ino()))
    }

    fn freeze(&self) -> io::Result<bool> {
        fs::write(self.path.join("cgroup.freeze"), b"1")?;
        for _ in 0..20 {
            let events = fs::read_to_string(self.path.join("cgroup.events")).unwrap_or_default();
            if events.lines().any(|line| line.trim() == "frozen 1") {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(false)
    }

    fn kill_remaining(&self) -> io::Result<()> {
        let procs_path = self.path.join("cgroup.procs");
        let procs = fs::read_to_string(&procs_path).unwrap_or_default();
        if !procs.trim().is_empty() {
            // Linux 5.14+ kills frozen tasks directly via cgroup.kill without unfreezing first.
            if let Err(kill_err) = fs::write(self.path.join("cgroup.kill"), b"1") {
                let _ = fs::write(self.path.join("cgroup.freeze"), b"0");
                return Err(kill_err);
            }
            for _ in 0..20 {
                let rem = fs::read_to_string(&procs_path).unwrap_or_default();
                if rem.trim().is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        Ok(())
    }

    fn cleanup(&mut self) -> Option<String> {
        if self.cleaned {
            return None;
        }
        self.cleaned = true;
        for attempt in 0..10 {
            match fs::remove_dir(&self.path) {
                Ok(()) => return None,
                Err(err) if err.raw_os_error() == Some(libc::EBUSY) && attempt < 9 => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    return Some(format!(
                        "could not remove cgroup '{}': {err}",
                        self.path.display()
                    ));
                }
            }
        }
        None
    }
}

impl Drop for CgroupGuard {
    fn drop(&mut self) {
        if !self.cleaned {
            let procs = fs::read_to_string(self.path.join("cgroup.procs")).unwrap_or_default();
            if !procs.trim().is_empty() && fs::write(self.path.join("cgroup.kill"), b"1").is_err() {
                let _ = fs::write(self.path.join("cgroup.freeze"), b"0");
            }
            let _ = fs::remove_dir(&self.path);
        }
    }
}

struct ChildPipes {
    go_rd: libc::c_int,
    go_wr: libc::c_int,
    err_rd: libc::c_int,
    err_wr: libc::c_int,
}

struct TraceState {
    pid: libc::pid_t,
    exit_code: Option<i32>,
    exit_deadline: Option<Instant>,
}

fn match_freeze_trigger(
    policy: &CompiledPolicy,
    ev: &EventEnvelope,
    freeze_on_read_err: bool,
) -> Option<(&'static str, String)> {
    match ev.kind.as_str() {
        "proc.exec" => {
            if policy.canary_paths.is_empty() && policy.allowed_execs.is_empty() {
                return None;
            }
            let target = ev
                .payload
                .get("filename")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("<unreadable>");
            if freeze_on_read_err
                && ev.payload.get("read_err").and_then(Value::as_bool) == Some(true)
            {
                return Some(("exec_path_read_error_fail_closed", target.to_string()));
            }
            if ev.payload.get("truncated").and_then(Value::as_bool) == Some(true) {
                return Some(("exec_path_truncated_fail_closed", target.to_string()));
            }
            None
        }
        "file.open" => {
            let path = ev.payload.get("path").and_then(Value::as_str).unwrap_or("");
            if !policy.canary_paths.is_empty() {
                let target = if path.is_empty() {
                    "<unreadable>"
                } else {
                    path
                };
                if freeze_on_read_err
                    && ev.payload.get("read_err").and_then(Value::as_bool) == Some(true)
                {
                    return Some(("path_read_error_fail_closed", target.to_string()));
                }
                if ev.payload.get("truncated").and_then(Value::as_bool) == Some(true) {
                    return Some(("path_truncated_fail_closed", target.to_string()));
                }
            }
            if path.is_empty() {
                return None;
            }
            policy.match_canary_path(path)?;
            Some(("canary_path_access", path.to_string()))
        }
        "net.connect" => {
            let dst_addr = ev
                .payload
                .get("dst_addr")
                .and_then(Value::as_str)
                .unwrap_or("");
            if freeze_on_read_err
                && !policy.denied_cidrs.is_empty()
                && ev.payload.get("read_err").and_then(Value::as_bool) == Some(true)
            {
                let target = if dst_addr.is_empty() {
                    "<unreadable>"
                } else {
                    dst_addr
                };
                return Some(("net_addr_read_error_fail_closed", target.to_string()));
            }
            if dst_addr.is_empty() {
                return None;
            }
            policy.match_denied_ip(dst_addr)?;
            let target = match ev.payload.get("dst_port").and_then(Value::as_u64) {
                Some(port) => format!("{dst_addr}:{port}"),
                None => dst_addr.to_string(),
            };
            Some(("denied_egress_ip", target))
        }
        _ => None,
    }
}

/// Spawns `cfg.command` inside a fresh leaf cgroup v2 using direct `fork` + `O_CLOEXEC`
/// readiness and error pipes so `cgroup_id` is filtered, privileges dropped, and optional
/// Landlock rules applied before `execve` fires without deadlocking.
pub fn run_trace<F>(cfg: &TraceConfig, mut on_event: F) -> Result<TraceSummary, TraceError>
where
    F: FnMut(&RedactedEvent) -> bool,
{
    if cfg.command.is_empty() {
        return Err(TraceError::EmptyCommand);
    }

    let exe_path = resolve_executable(&cfg.command[0])
        .map_err(|e| SensorError::Callback(format!("cannot resolve '{}': {e}", cfg.command[0])))?;

    // Build Landlock ruleset fd in parent before creating cgroup or loading eBPF (fail-fast).
    let mut ruleset_fd = match &cfg.landlock {
        Some(ll_cfg) if ll_cfg.is_active() => {
            let mut effective = ll_cfg.clone();
            if effective.include_exe_path && effective.allow_exec_target.is_none() {
                effective.allow_exec_target = Some(exe_path.clone());
            }
            build_ruleset(&effective)?
        }
        _ => None,
    };

    let session_id = cfg.session_id.unwrap_or_else(Ulid::generate);
    let (mut cg_guard, cgroup_id) = CgroupGuard::create(session_id)?;
    let cg_path = cg_guard.path.clone();
    let settle = Duration::from_millis(cfg.settle_ms);

    let probe_cfg = ProbeConfig {
        ebpf_object: cfg.ebpf_object.clone(),
        all_cgroups: false,
        cgroup_ids: vec![cgroup_id],
        max_events: 0,
        ignore_self_pid: true,
        session_id: Some(session_id),
    };

    let state: RefCell<Option<TraceState>> = RefCell::new(None);
    let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut root_pid: u32 = 0;
    let mut freeze_event: Option<FreezeRecord> = None;
    let mut read_err_count: u64 = 0;

    let command = &cfg.command;
    let stdout_to_stderr = cfg.child_stdout_to_stderr;
    let drop_ids = resolve_sudo_ids(cfg.keep_root)?;

    let events_captured = run_probe_session(
        &probe_cfg,
        || {
            let raw_ruleset_fd = ruleset_fd.as_ref().map_or(-1, AsRawFd::as_raw_fd);
            let seccomp_filter = match cfg.seccomp.as_ref() {
                Some(sc) => build_seccomp_filter(sc).map_err(|e| {
                    SensorError::Callback(format!("seccomp filter build failed: {e}"))
                })?,
                None => None,
            };
            let (child_pid, go_wr, err_rd) = spawn_gated_child(
                &exe_path,
                command,
                session_id,
                drop_ids,
                raw_ruleset_fd,
                seccomp_filter.as_deref(),
                stdout_to_stderr,
            )?;
            drop(seccomp_filter);
            // Parent no longer needs the Landlock ruleset fd after fork().
            drop(ruleset_fd.take());
            root_pid = u32::try_from(child_pid).unwrap_or(0);

            let procs_path = cg_path.join("cgroup.procs");
            if let Err(err) = fs::write(&procs_path, child_pid.to_string()) {
                drop(go_wr);
                drop(err_rd);
                let _ = wait_child(child_pid, false);
                return Err(SensorError::Callback(format!(
                    "failed to move pid {child_pid} into '{}': {err}",
                    procs_path.display()
                )));
            }

            let mut wr_file = File::from(go_wr);
            if let Err(err) = wr_file.write_all(&[GO_BYTE]) {
                drop(wr_file);
                drop(err_rd);
                let _ = wait_child(child_pid, false);
                return Err(SensorError::Callback(format!(
                    "failed to signal child readiness pipe: {err}"
                )));
            }
            drop(wr_file);

            match read_exec_errno(err_rd) {
                Ok(None) => {}
                Ok(Some(errno)) => {
                    let _ = wait_child(child_pid, false);
                    return Err(SensorError::Callback(format!(
                        "child containment/execve '{}' failed: {}",
                        command[0],
                        io::Error::from_raw_os_error(errno)
                    )));
                }
                Err(err) => {
                    let _ = wait_child(child_pid, false);
                    return Err(SensorError::Callback(format!(
                        "failed reading child exec status pipe: {err}"
                    )));
                }
            }

            *state.borrow_mut() = Some(TraceState {
                pid: child_pid,
                exit_code: None,
                exit_deadline: None,
            });
            Ok(())
        },
        |ev| {
            let raw_ev = ev.as_event();
            *by_kind.entry(raw_ev.kind.clone()).or_insert(0) += 1;
            if raw_ev.payload.get("read_err").and_then(Value::as_bool) == Some(true) {
                read_err_count = read_err_count.saturating_add(1);
            }

            let freeze_hit = if freeze_event.is_none() {
                if cfg.freeze_on_drop && raw_ev.kind == "telemetry.events_dropped" {
                    let delta = raw_ev
                        .payload
                        .get("dropped_delta")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    (delta > 0).then(|| ("telemetry_events_dropped", format!("dropped={delta}")))
                } else {
                    cfg.freeze_policy.as_ref().and_then(|policy| {
                        match_freeze_trigger(policy, raw_ev, cfg.freeze_on_read_err)
                    })
                }
            } else {
                None
            };
            if let Some((rule, target)) = freeze_hit {
                let triggered_at_mono_ns = raw_ev.t_mono_ns.parse::<u64>().unwrap_or(0);
                let (frozen_confirmed, freeze_error) = match cg_guard.freeze() {
                    Ok(ok) => (ok, None),
                    Err(err) => (false, Some(err.to_string())),
                };
                freeze_event = Some(FreezeRecord {
                    triggered_at_mono_ns,
                    triggered_by_event_id: raw_ev.event_id,
                    rule,
                    target,
                    cgroup_id,
                    frozen_confirmed,
                    freeze_error,
                });
                if let Some(ts) = state.borrow_mut().as_mut()
                    && ts.exit_deadline.is_none()
                {
                    ts.exit_deadline = Some(Instant::now() + settle);
                }
            }

            on_event(ev)
        },
        || {
            let mut slot = state.borrow_mut();
            let Some(ts) = slot.as_mut() else {
                return true;
            };
            if let Some(deadline) = ts.exit_deadline {
                return Instant::now() >= deadline;
            }
            match wait_child(ts.pid, true) {
                Ok(Some(code)) => {
                    ts.exit_code = Some(code);
                    ts.exit_deadline = Some(Instant::now() + settle);
                }
                Err(_) => {
                    ts.exit_code = Some(1);
                    ts.exit_deadline = Some(Instant::now() + settle);
                }
                Ok(None) => {}
            }
            false
        },
    )?;

    // Kill BEFORE blocking waitpid so a frozen cgroup terminates immediately instead of hanging.
    let mut cleanup_warning = None;
    if (cfg.kill_on_exit || freeze_event.is_some())
        && let Err(err) = cg_guard.kill_remaining()
    {
        cleanup_warning = Some(format!("cgroup.kill failed: {err}"));
    }

    let mut exit_code = 0;
    if let Some(ts) = state.into_inner() {
        if let Some(code) = ts.exit_code {
            exit_code = code;
        } else if let Ok(Some(code)) = wait_child(ts.pid, false) {
            exit_code = code;
        }
    }

    if let Some(msg) = cg_guard.cleanup() {
        cleanup_warning = Some(match cleanup_warning {
            Some(prev) => format!("{prev}; {msg}"),
            None => msg,
        });
    }

    Ok(TraceSummary {
        session_id,
        cgroup_path: cg_path,
        cgroup_id,
        root_pid,
        exit_code,
        events_captured: events_captured.max(by_kind.values().copied().sum()),
        by_kind,
        freeze_event,
        read_err_count,
        cleanup_warning,
    })
}

#[derive(Clone, Copy)]
struct DropIds {
    uid: libc::uid_t,
    gid: libc::gid_t,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TargetUserInfo {
    user: OsString,
    home: OsString,
    shell: OsString,
}

fn resolve_drop_ids(
    keep_root: bool,
    euid: libc::uid_t,
    sudo_uid: Option<&str>,
    sudo_gid: Option<&str>,
) -> Result<Option<DropIds>, SensorError> {
    if euid != 0 || keep_root {
        return Ok(None);
    }
    let uid_raw = sudo_uid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SensorError::Callback(
            "refusing to run traced child as root without SUDO_UID (pass --keep-root to override)"
                .to_string(),
        )
        })?;
    let gid_raw = sudo_gid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SensorError::Callback(
            "refusing to run traced child as root without SUDO_GID (pass --keep-root to override)"
                .to_string(),
        )
        })?;
    let uid: libc::uid_t = uid_raw.parse().map_err(|_| {
        SensorError::Callback(format!(
            "invalid SUDO_UID '{uid_raw}' (pass --keep-root to override)"
        ))
    })?;
    let gid: libc::gid_t = gid_raw.parse().map_err(|_| {
        SensorError::Callback(format!(
            "invalid SUDO_GID '{gid_raw}' (pass --keep-root to override)"
        ))
    })?;
    if uid == 0 || gid == 0 {
        return Err(SensorError::Callback(
            "refusing to run traced child with root UID/GID 0 from SUDO_UID/SUDO_GID (pass --keep-root to override)"
                .to_string(),
        ));
    }
    Ok(Some(DropIds { uid, gid }))
}

fn resolve_sudo_ids(keep_root: bool) -> Result<Option<DropIds>, SensorError> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let sudo_uid = std::env::var("SUDO_UID").ok();
    let sudo_gid = std::env::var("SUDO_GID").ok();
    resolve_drop_ids(keep_root, euid, sudo_uid.as_deref(), sudo_gid.as_deref())
}

fn lookup_passwd_user(uid: libc::uid_t) -> Option<TargetUserInfo> {
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::zeroed();
    let mut buf_len = 4096usize;
    loop {
        let mut buf = vec![0u8; buf_len];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `pwd`, `buf`, and `result` are valid writable buffers for `getpwuid_r`.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf_len < 65_536 {
            buf_len *= 2;
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        // SAFETY: `getpwuid_r` succeeded and populated `pwd` with strings inside `buf`.
        let entry = unsafe { pwd.assume_init_ref() };
        let copy_field = |ptr: *const libc::c_char| -> OsString {
            if ptr.is_null() {
                return OsString::new();
            }
            // SAFETY: non-null passwd string pointers reference NUL-terminated bytes in `buf`.
            let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes().to_vec();
            OsString::from_vec(bytes)
        };
        return Some(TargetUserInfo {
            user: copy_field(entry.pw_name),
            home: copy_field(entry.pw_dir),
            shell: copy_field(entry.pw_shell),
        });
    }
}

fn build_child_env<I>(
    parent_vars: I,
    session_id: Ulid,
    dropping: bool,
    target_user: Option<&TargetUserInfo>,
) -> Result<Vec<CString>, SensorError>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut c_env = Vec::new();
    for (k, v) in parent_vars {
        let kb = k.as_bytes();
        let allow = matches!(kb, b"PATH" | b"LANG" | b"TERM" | b"TZ")
            || kb.starts_with(b"LC_")
            || (!dropping && matches!(kb, b"HOME" | b"USER" | b"LOGNAME" | b"SHELL" | b"TMPDIR"));
        if !allow {
            continue;
        }
        let mut entry = Vec::with_capacity(kb.len() + 1 + v.as_bytes().len());
        entry.extend_from_slice(kb);
        entry.push(b'=');
        entry.extend_from_slice(v.as_bytes());
        if let Ok(cstr) = CString::new(entry) {
            c_env.push(cstr);
        }
    }
    if dropping && let Some(info) = target_user {
        for (key, val) in [
            (&b"HOME"[..], &info.home),
            (&b"USER"[..], &info.user),
            (&b"LOGNAME"[..], &info.user),
            (&b"SHELL"[..], &info.shell),
        ] {
            if val.is_empty() {
                continue;
            }
            let mut entry = Vec::with_capacity(key.len() + 1 + val.as_bytes().len());
            entry.extend_from_slice(key);
            entry.push(b'=');
            entry.extend_from_slice(val.as_bytes());
            if let Ok(cstr) = CString::new(entry) {
                c_env.push(cstr);
            }
        }
    }
    c_env.push(
        CString::new(format!("INFRANERV_SESSION_ID={session_id}"))
            .map_err(|_| SensorError::Callback("session_id contains NUL byte".into()))?,
    );
    Ok(c_env)
}

#[derive(Clone, Copy)]
struct SeccompRaw {
    ptr: *const SockFilter,
    len: usize,
}

#[derive(Clone, Copy)]
struct ChildContainment {
    drop_ids: Option<DropIds>,
    ruleset_fd: libc::c_int,
    seccomp_raw: Option<SeccompRaw>,
    stdout_to_stderr: bool,
}

fn spawn_gated_child(
    exe_path: &Path,
    command: &[String],
    session_id: Ulid,
    drop_ids: Option<DropIds>,
    ruleset_fd: libc::c_int,
    seccomp_filter: Option<&[SockFilter]>,
    stdout_to_stderr: bool,
) -> Result<(libc::pid_t, OwnedFd, OwnedFd), SensorError> {
    let seccomp_raw = seccomp_filter.map(|f| SeccompRaw {
        ptr: f.as_ptr(),
        len: f.len(),
    });
    let c_exe = CString::new(exe_path.as_os_str().as_bytes())
        .map_err(|_| SensorError::Callback("executable path contains NUL byte".into()))?;

    let mut c_args = Vec::with_capacity(command.len());
    for arg in command {
        c_args.push(
            CString::new(arg.as_bytes())
                .map_err(|_| SensorError::Callback("command argument contains NUL byte".into()))?,
        );
    }
    let mut arg_ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    arg_ptrs.push(std::ptr::null());

    // Build scrubbed envp in the parent before fork() so the child stays async-signal-safe.
    let target_user = drop_ids.and_then(|ids| lookup_passwd_user(ids.uid));
    let c_env = build_child_env(
        std::env::vars_os(),
        session_id,
        drop_ids.is_some(),
        target_user.as_ref(),
    )?;
    let mut env_ptrs: Vec<*const libc::c_char> = c_env.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    let (go_rd, go_wr) = create_pipe_cloexec()
        .map_err(|e| SensorError::Callback(format!("pipe2 (go) failed: {e}")))?;
    let (err_rd, err_wr) = create_pipe_cloexec()
        .map_err(|e| SensorError::Callback(format!("pipe2 (err) failed: {e}")))?;

    let pipes = ChildPipes {
        go_rd: go_rd.as_raw_fd(),
        go_wr: go_wr.as_raw_fd(),
        err_rd: err_rd.as_raw_fd(),
        err_wr: err_wr.as_raw_fd(),
    };

    let _ = io::stdout().flush();
    let _ = io::stderr().flush();

    // SAFETY: No background threads exist yet in the tracer; child executes only async-signal-safe
    // libc syscalls and exits via `_exit` without dropping Rust allocations.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(SensorError::Callback(format!(
            "fork failed: {}",
            io::Error::last_os_error()
        )));
    }
    if pid == 0 {
        // SAFETY: Freshly forked child owns `pipes.go_rd`, `pipes.err_wr`, and `ruleset_fd`, and never returns.
        unsafe {
            child_entry(
                c_exe.as_ptr(),
                arg_ptrs.as_ptr(),
                env_ptrs.as_ptr(),
                pipes,
                ChildContainment {
                    drop_ids,
                    ruleset_fd,
                    seccomp_raw,
                    stdout_to_stderr,
                },
            )
        };
    }

    drop(go_rd);
    drop(err_wr);
    Ok((pid, go_wr, err_rd))
}

unsafe fn child_entry(
    exe: *const libc::c_char,
    argv: *const *const libc::c_char,
    envp: *const *const libc::c_char,
    pipes: ChildPipes,
    containment: ChildContainment,
) -> ! {
    let ChildContainment {
        drop_ids,
        ruleset_fd,
        seccomp_raw,
        stdout_to_stderr,
    } = containment;
    unsafe {
        libc::close(pipes.go_wr);
        libc::close(pipes.err_rd);

        if stdout_to_stderr {
            let _ = libc::dup2(libc::STDERR_FILENO, libc::STDOUT_FILENO);
        }

        let mut byte = 0u8;
        loop {
            let n = libc::read(pipes.go_rd, (&raw mut byte).cast::<libc::c_void>(), 1);
            if n < 0 {
                if *libc::__errno_location() == libc::EINTR {
                    continue;
                }
                let _ = libc::close(pipes.go_rd);
                libc::_exit(126);
            }
            if n == 0 || byte != GO_BYTE {
                let _ = libc::close(pipes.go_rd);
                libc::_exit(126);
            }
            break;
        }
        libc::close(pipes.go_rd);

        if let Some(ids) = drop_ids {
            let gid = ids.gid;
            if libc::setgroups(1, &gid) != 0
                || libc::setresgid(gid, gid, gid) != 0
                || libc::setresuid(ids.uid, ids.uid, ids.uid) != 0
            {
                let errno = *libc::__errno_location();
                let buf = errno.to_ne_bytes();
                let _ = libc::write(pipes.err_wr, buf.as_ptr().cast::<libc::c_void>(), buf.len());
                let _ = libc::close(pipes.err_wr);
                if ruleset_fd >= 0 {
                    let _ = libc::close(ruleset_fd);
                }
                libc::_exit(126);
            }
        }

        if libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        ) != 0
        {
            let errno = *libc::__errno_location();
            let buf = errno.to_ne_bytes();
            let _ = libc::write(pipes.err_wr, buf.as_ptr().cast::<libc::c_void>(), buf.len());
            let _ = libc::close(pipes.err_wr);
            if ruleset_fd >= 0 {
                let _ = libc::close(ruleset_fd);
            }
            libc::_exit(126);
        }

        if ruleset_fd >= 0
            && let Err(errno) = apply_ruleset_fd_in_child(ruleset_fd)
        {
            let buf = errno.to_ne_bytes();
            let _ = libc::write(pipes.err_wr, buf.as_ptr().cast::<libc::c_void>(), buf.len());
            let _ = libc::close(pipes.err_wr);
            libc::_exit(126);
        }

        if let Some(sc) = seccomp_raw
            && let Err(errno) = apply_seccomp_in_child(sc.ptr, sc.len)
        {
            let buf = errno.to_ne_bytes();
            let _ = libc::write(pipes.err_wr, buf.as_ptr().cast::<libc::c_void>(), buf.len());
            let _ = libc::close(pipes.err_wr);
            libc::_exit(126);
        }

        libc::execve(exe, argv, envp);

        let errno = *libc::__errno_location();
        let buf = errno.to_ne_bytes();
        let _ = libc::write(pipes.err_wr, buf.as_ptr().cast::<libc::c_void>(), buf.len());
        let _ = libc::close(pipes.err_wr);
        libc::_exit(127);
    }
}

fn read_exec_errno(err_rd: OwnedFd) -> io::Result<Option<i32>> {
    let mut reader = File::from(err_rd);
    let mut buf = [0u8; 4];
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    if filled == 0 {
        Ok(None)
    } else if filled == 4 {
        Ok(Some(i32::from_ne_bytes(buf)))
    } else {
        Ok(Some(libc::EIO))
    }
}

fn wait_child(pid: libc::pid_t, nonblocking: bool) -> io::Result<Option<i32>> {
    let mut status: libc::c_int = 0;
    let flags = if nonblocking { libc::WNOHANG } else { 0 };
    loop {
        // SAFETY: `status` points to writable stack memory for `waitpid`.
        let rc = unsafe { libc::waitpid(pid, &raw mut status, flags) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Ok(None);
        }
        return Ok(Some(wait_status_to_code(status)));
    }
}

fn wait_status_to_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

fn resolve_executable(program: &str) -> io::Result<PathBuf> {
    if program.contains('/') {
        return Ok(PathBuf::from(program));
    }
    let path_var =
        std::env::var_os("PATH").ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if let Ok(meta) = fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Ok(candidate);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("executable '{program}' not found in PATH"),
    ))
}

#[must_use]
pub fn cgroup_dir_name(session_id: Ulid) -> String {
    format!("infranerv-{session_id}")
}

fn create_pipe_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` points to a valid 2-element array of `c_int`.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe2` succeeded and returned two newly allocated unique FDs.
    let rd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let wr = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((rd, wr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_dir_name_is_safe_single_component() {
        let id = Ulid::generate();
        let name = cgroup_dir_name(id);
        assert!(name.starts_with("infranerv-"));
        assert!(!name.contains('/'));
        assert!(!name.contains(".."));
    }

    #[test]
    fn pipe_cloexec_delivers_go_byte_and_eof() {
        let (rd, wr) = create_pipe_cloexec().expect("pipe2");
        let mut wr_file = File::from(wr);
        wr_file.write_all(&[GO_BYTE]).expect("write");
        drop(wr_file);

        let mut rd_file = File::from(rd);
        let mut buf = [0u8; 2];
        let n = rd_file.read(&mut buf).expect("read");
        assert_eq!(n, 1);
        assert_eq!(buf[0], GO_BYTE);
        assert_eq!(rd_file.read(&mut buf).expect("eof"), 0);
    }

    #[test]
    fn resolve_executable_finds_sh_and_preserves_explicit_path() {
        let sh = resolve_executable("sh").expect("sh in PATH");
        assert!(sh.is_file());
        let explicit = resolve_executable("/bin/echo").expect("explicit path");
        assert_eq!(explicit, PathBuf::from("/bin/echo"));
    }
}

#[cfg(test)]
mod sprint2_pr1_tests {
    use super::*;
    use infranerv_protocol::policy::PolicySpec;
    use infranerv_protocol::{ActorRef, EventSource, EvidenceGrade, SCHEMA_EVENT_V1};
    use serde_json::json;

    fn sample_env(kind: &str, payload: Value) -> EventEnvelope {
        EventEnvelope {
            schema: SCHEMA_EVENT_V1.to_string(),
            event_id: Ulid::generate(),
            session_id: Ulid::generate(),
            host_id: "test-host".to_string(),
            seq: 1,
            t_mono_ns: "1".to_string(),
            t_wall: "2026-12-20T00:00:00Z".to_string(),
            source: EventSource::Ebpf,
            grade: EvidenceGrade::KernelVerified,
            actor: ActorRef {
                kind: "process".to_string(),
                id: "pid:1".to_string(),
            },
            proc: None,
            kind: kind.to_string(),
            payload,
            redactions: Vec::new(),
            ext: BTreeMap::new(),
        }
    }

    #[test]
    fn resolve_drop_ids_fails_closed_for_root() {
        assert!(resolve_drop_ids(false, 1000, None, None).unwrap().is_none());
        assert!(resolve_drop_ids(true, 0, None, None).unwrap().is_none());
        assert!(resolve_drop_ids(false, 0, None, None).is_err());
        assert!(resolve_drop_ids(false, 0, Some("1000"), None).is_err());
        assert!(resolve_drop_ids(false, 0, Some("bad"), Some("1000")).is_err());
        assert!(resolve_drop_ids(false, 0, Some("0"), Some("1000")).is_err());
        assert!(resolve_drop_ids(false, 0, Some("1000"), Some("0")).is_err());
        let ids = resolve_drop_ids(false, 0, Some("1000"), Some("1001"))
            .unwrap()
            .expect("expected drop ids");
        assert_eq!(ids.uid, 1000);
        assert_eq!(ids.gid, 1001);
    }

    #[test]
    fn build_child_env_scrubs_secrets_and_root_home() {
        let sid = Ulid::generate();
        let parent = vec![
            (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
            (OsString::from("LC_ALL"), OsString::from("C.UTF-8")),
            (OsString::from("SUDO_COMMAND"), OsString::from("/bin/id")),
            (OsString::from("LD_PRELOAD"), OsString::from("/tmp/evil.so")),
            (OsString::from("OPENAI_API_KEY"), OsString::from("sk-test")),
            (OsString::from("HOME"), OsString::from("/root")),
            (OsString::from("USER"), OsString::from("root")),
            (OsString::from("TMPDIR"), OsString::from("/root/tmp")),
            (
                OsString::from("INFRANERV_SESSION_ID"),
                OsString::from("old"),
            ),
        ];
        let target = TargetUserInfo {
            user: OsString::from("nerv"),
            home: OsString::from("/home/nerv"),
            shell: OsString::from("/bin/bash"),
        };
        let env: Vec<String> = build_child_env(parent, sid, true, Some(&target))
            .unwrap()
            .into_iter()
            .map(|c| c.into_string().unwrap())
            .collect();
        assert!(env.contains(&"PATH=/usr/bin:/bin".to_string()));
        assert!(env.contains(&"LC_ALL=C.UTF-8".to_string()));
        assert!(env.contains(&"HOME=/home/nerv".to_string()));
        assert!(env.contains(&"USER=nerv".to_string()));
        assert!(env.contains(&"LOGNAME=nerv".to_string()));
        assert!(env.contains(&"SHELL=/bin/bash".to_string()));
        assert!(env.contains(&format!("INFRANERV_SESSION_ID={sid}")));
        assert!(!env.iter().any(|e| e.starts_with("SUDO_")));
        assert!(!env.iter().any(|e| e.starts_with("LD_PRELOAD=")));
        assert!(!env.iter().any(|e| e.starts_with("OPENAI_API_KEY=")));
        assert!(!env.iter().any(|e| e.starts_with("TMPDIR=")));
        assert!(!env.contains(&"HOME=/root".to_string()));
        assert!(!env.contains(&"USER=root".to_string()));
    }

    #[test]
    fn build_child_env_drops_root_identity_without_passwd_entry() {
        let sid = Ulid::generate();
        let parent = vec![
            (OsString::from("PATH"), OsString::from("/usr/bin")),
            (OsString::from("HOME"), OsString::from("/root")),
            (OsString::from("USER"), OsString::from("root")),
        ];
        let env: Vec<String> = build_child_env(parent, sid, true, None)
            .unwrap()
            .into_iter()
            .map(|c| c.into_string().unwrap())
            .collect();
        assert!(env.contains(&"PATH=/usr/bin".to_string()));
        assert!(!env.iter().any(|e| e.starts_with("HOME=")));
        assert!(!env.iter().any(|e| e.starts_with("USER=")));
    }

    #[test]
    fn match_freeze_trigger_fails_closed_on_blind_spots() {
        let canary_policy = PolicySpec {
            canary_paths: vec!["/tmp/canary".to_string()],
            ..PolicySpec::default()
        }
        .compile()
        .unwrap();
        let net_policy = PolicySpec {
            denied_cidrs: vec!["10.0.0.0/8".to_string()],
            ..PolicySpec::default()
        }
        .compile()
        .unwrap();

        let trunc_open = sample_env(
            "file.open",
            json!({"path": "/tmp/long...", "truncated": true, "read_err": false}),
        );
        assert_eq!(
            match_freeze_trigger(&canary_policy, &trunc_open, false).map(|(r, _)| r),
            Some("path_truncated_fail_closed")
        );
        assert_eq!(match_freeze_trigger(&net_policy, &trunc_open, false), None);

        let err_open = sample_env(
            "file.open",
            json!({"path": "", "truncated": false, "read_err": true}),
        );
        assert_eq!(match_freeze_trigger(&canary_policy, &err_open, false), None);
        assert_eq!(
            match_freeze_trigger(&canary_policy, &err_open, true).map(|(r, _)| r),
            Some("path_read_error_fail_closed")
        );

        let trunc_exec = sample_env(
            "proc.exec",
            json!({"filename": "/tmp/deep/bin", "truncated": true, "read_err": false}),
        );
        assert_eq!(
            match_freeze_trigger(&canary_policy, &trunc_exec, false).map(|(r, _)| r),
            Some("exec_path_truncated_fail_closed")
        );

        let err_net = sample_env("net.connect", json!({"dst_addr": "", "read_err": true}));
        assert_eq!(match_freeze_trigger(&net_policy, &err_net, false), None);
        assert_eq!(
            match_freeze_trigger(&net_policy, &err_net, true).map(|(r, _)| r),
            Some("net_addr_read_error_fail_closed")
        );

        let ok_open = sample_env(
            "file.open",
            json!({"path": "/tmp/safe", "truncated": false, "read_err": false}),
        );
        assert_eq!(match_freeze_trigger(&canary_policy, &ok_open, true), None);
    }
}
