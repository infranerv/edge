use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use infranerv_doctor::{CoverageTier, run_diagnostics};
use infranerv_protocol::canonical::admit_and_canonicalize_raw;
use infranerv_protocol::chain::{
    ChainSigningKey, SessionChainer, SessionManifest, verify_session_ndjson_with_options,
};
use infranerv_protocol::correlate::correlate_ndjson;
use infranerv_protocol::mcp::{PolicyFinding, SessionEmitter};
use infranerv_protocol::policy::PolicySpec;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use infranerv_protocol::{
    ActorRef, EventEnvelope, EventSource, EvidenceGrade, ProcContext, SCHEMA_EVENT_V1,
};
use infranerv_sensor::format_rfc3339_utc;
use infranerv_sensor::landlock::LandlockConfig;
use infranerv_sensor::seccomp::SeccompConfig;
use infranerv_sensor::trace::{TraceConfig, run_trace};
use infranerv_sensor::{ProbeConfig, run_probe};
use serde::Serialize;
use serde_json::{Value, json};
use ulid::Ulid;

#[derive(Args, Debug, Clone, Default)]
struct PolicyArgs {
    /// Optional JSON policy file (supports canary_paths, denied_hosts, denied_cidrs, watch_paths, allowed_execs, allow_read, allow_write).
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Canary file path(s) that trigger policy alerts/blocks.
    #[arg(long = "canary")]
    canaries: Vec<String>,
    /// Denied hostname or IP/CIDR entry/entries.
    #[arg(long = "deny-host")]
    denied_hosts: Vec<String>,
    /// Denied IP/CIDR block(s) (e.g. 127.0.0.0/8, 169.254.169.254/32, ::1/128).
    #[arg(long = "deny-cidr")]
    denied_cidrs: Vec<String>,
    /// Additional path prefix(es) to flag when opened without being declared.
    #[arg(long = "watch-path")]
    watch_paths: Vec<String>,
    /// Binary path(s) allowed to exec after a tool call without flagging undeclared_proc_exec.
    #[arg(long = "allow-exec")]
    allowed_execs: Vec<String>,
    /// Allowed read-only path(s) when Landlock FS enforcement (--landlock) is active.
    #[arg(long = "allow-read")]
    allow_read: Vec<String>,
    /// Allowed read/write path(s) when Landlock FS enforcement (--landlock) is active.
    #[arg(long = "allow-write")]
    allow_write: Vec<String>,
    /// Allowed outbound TCP port(s) when --landlock-block-tcp is active (ABI v4+).
    #[arg(long = "allow-tcp-port")]
    allow_tcp_ports: Vec<u16>,
}

impl PolicyArgs {
    fn load_spec(&self) -> Result<PolicySpec> {
        let mut spec = match &self.policy {
            Some(path) => PolicySpec::from_json_file(path)
                .with_context(|| format!("failed to load policy '{}'", path.display()))?,
            None => PolicySpec::default(),
        };
        spec.merge_from(PolicySpec {
            canary_paths: self.canaries.clone(),
            denied_hosts: self.denied_hosts.clone(),
            denied_cidrs: self.denied_cidrs.clone(),
            watch_paths: self.watch_paths.clone(),
            allowed_execs: self.allowed_execs.clone(),
            allow_read: self.allow_read.clone(),
            allow_write: self.allow_write.clone(),
            allow_tcp_ports: self.allow_tcp_ports.clone(),
            allow_bind_ports: Vec::new(),
        });
        Ok(spec)
    }
}

#[derive(Parser)]
#[command(
    name = "infranerv",
    version,
    about = "Open-source kernel-verified observability, policy, and containment for AI agents."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Probe host kernel, BTF, cgroup v2, BPF ringbuf, Landlock ABI, and local agent configs.
    Doctor {
        /// Output deterministic JSON instead of a human-readable table.
        #[arg(long)]
        json: bool,
    },
    /// Stream kernel-verified exec, openat/openat2, and connect events via aya eBPF.
    Probe {
        /// Path to the compiled infranerv-ebpf ELF object.
        #[arg(
            long,
            default_value = "target/bpfel-unknown-none/release/infranerv-ebpf"
        )]
        ebpf_object: PathBuf,
        /// Trace all cgroups (opt-in smoke test; default fails closed to --cgroup-id).
        #[arg(long)]
        all_cgroups: bool,
        /// Specific cgroup v2 inode ID(s) to trace.
        #[arg(long = "cgroup-id")]
        cgroup_ids: Vec<u64>,
        /// Stop after emitting N events (0 = stream continuously).
        #[arg(long, default_value_t = 25)]
        max_events: usize,
        /// Output redacted infranerv.event/1 envelopes as NDJSON.
        #[arg(long)]
        json: bool,
    },
    /// Launch a command inside a fresh leaf cgroup v2 with pipe-ordered eBPF tracing.
    Trace {
        /// Path to the compiled infranerv-ebpf ELF object.
        #[arg(
            long,
            default_value = "target/bpfel-unknown-none/release/infranerv-ebpf"
        )]
        ebpf_object: PathBuf,
        /// Explicit ULID session ID (otherwise reads INFRANERV_SESSION_ID or generates one).
        #[arg(long)]
        session_id: Option<String>,
        /// Write redacted, hash-chained infranerv.event/1 NDJSON events to this file.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Emit NDJSON to stdout when --output is not specified (child stdout routes to stderr).
        #[arg(long)]
        json: bool,
        /// Milliseconds to keep draining ringbuf after the root command exits.
        #[arg(long, default_value_t = 120)]
        settle_ms: u64,
        /// Kill lingering processes in the session cgroup via cgroup.kill after root exits.
        #[arg(long)]
        kill_on_exit: bool,
        /// Explicitly allow running the traced child as UID/GID 0 (required when running as root without SUDO_UID/SUDO_GID).
        #[arg(long)]
        keep_root: bool,
        #[command(flatten)]
        policy: PolicyArgs,
        /// Enforce a Landlock LSM filesystem allowlist before execve (runtime paths + exe + --allow-read/write).
        #[arg(long)]
        landlock: bool,
        /// Enforce Landlock ABI v4+ outbound TCP port allowlist (denies all ports except --allow-tcp-port).
        #[arg(long)]
        landlock_block_tcp: bool,
        /// Enforce pre-execve seccomp-bpf filter blocking UDP/raw/non-TCP sockets and io_uring_* syscalls.
        #[arg(long)]
        seccomp_strict_net: bool,
        /// Enforce pre-execve seccomp-bpf filter blocking io_uring_setup/enter/register syscalls.
        #[arg(long)]
        seccomp_block_io_uring: bool,
        /// Also block AF_UNIX in socket()/socketpair() via seccomp-bpf.
        #[arg(long)]
        seccomp_block_unix: bool,
        /// Path to a hex HMAC-SHA256 signing key (>= 32 bytes) to authenticate chain events and manifest.
        #[arg(long)]
        sign_key: Option<PathBuf>,
        /// Output path for the end-of-stream session manifest (defaults to <output>.manifest.json with --sign-key).
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Reactively freeze the session cgroup via cgroup.freeze on the first kernel-verified canary/denied-IP breach or truncated path and exit 2.
        #[arg(long)]
        freeze_on_policy: bool,
        /// Also freeze on eBPF path/address read_err=true events (requires --freeze-on-policy; may false-positive on cold glibc userspace pages like locale-archive).
        #[arg(long, requires = "freeze_on_policy")]
        freeze_on_read_err: bool,
        /// Reactively freeze the session cgroup if the eBPF ring buffer drops events and exit 2.
        #[arg(long)]
        freeze_on_drop: bool,
        /// Fail with exit code 3 if the eBPF ring buffer drops any events during the trace.
        #[arg(long)]
        strict: bool,
        /// Command and arguments to trace.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Wrap a stdio MCP server, forwarding JSON-RPC transparently while recording hash-chained events.
    McpWrap {
        /// Explicit ULID session ID (otherwise reads INFRANERV_SESSION_ID or generates one).
        #[arg(long)]
        session_id: Option<String>,
        /// Write redacted, hash-chained infranerv.event/1 NDJSON events to this file.
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[command(flatten)]
        policy: PolicyArgs,
        /// Block violating requests/responses inline and exit 2 if any policy violation occurs.
        #[arg(long)]
        strict: bool,
        /// MCP server command and arguments.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        server_cmd: Vec<String>,
    },
    /// Normalize an agent hook payload from stdin into a redacted, hash-chained infranerv.event/1 envelope.
    Hook {
        /// Explicit ULID session ID (otherwise reads INFRANERV_SESSION_ID or generates one).
        #[arg(long)]
        session_id: Option<String>,
        /// Label identifying the hook origin (e.g. claude-code, custom-harness).
        #[arg(long, default_value = "agent-hook")]
        source: String,
        /// Write redacted, hash-chained infranerv.event/1 NDJSON event to this file (otherwise stdout).
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[command(flatten)]
        policy: PolicyArgs,
        /// Mark violation as blocked and exit 2 if a policy violation is detected.
        #[arg(long)]
        strict: bool,
    },
    /// Correlate kernel-verified eBPF events against declared MCP/hook event logs.
    Correlate {
        /// Path to kernel-verified eBPF NDJSON log.
        #[arg(long)]
        ebpf: PathBuf,
        /// Path(s) to declared MCP/hook NDJSON log(s).
        #[arg(long = "declared", required = true)]
        declared: Vec<PathBuf>,
        #[command(flatten)]
        policy: PolicyArgs,
        /// Write hash-chained finding events (infranerv.event/1 NDJSON) to this file.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Emit finding NDJSON to stdout instead of a human-readable summary.
        #[arg(long)]
        json: bool,
        /// Exit 2 if any undeclared action or policy breach is detected.
        #[arg(long)]
        strict: bool,
    },
    /// Print build, schema, and license metadata.
    Version {
        /// Output JSON metadata.
        #[arg(long)]
        json: bool,
    },
    /// Inspect and verify `infranerv.event/1` canonical envelopes.
    Event {
        #[command(subcommand)]
        action: EventAction,
    },
    /// Verify tamper-evident NDJSON session logs.
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
}

#[derive(Subcommand)]
enum EventAction {
    /// Verify RFC 8785 admission rules and compute the canonical SHA-256 digest of an event file.
    Verify {
        /// Path to a JSON file containing an `infranerv.event/1` envelope.
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum SessionAction {
    /// Verify RFC 8785 admission, single session_id, monotonic seq, SHA-256 chain, and optional HMAC/manifest.
    Verify {
        /// Path to an NDJSON session log file.
        file: PathBuf,
        /// Path to the hex HMAC-SHA256 signing key file used to verify chain_mac and manifest_mac.
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Path to an end-of-stream session manifest JSON file (detects tail truncation and drop-count edits).
        #[arg(long)]
        manifest: Option<PathBuf>,
    },
    /// Generate a fresh 256-bit (64 hex char) HMAC-SHA256 session signing key with 0600 permissions.
    Keygen {
        /// Destination path for the new signing key (refuses to overwrite existing files).
        #[arg(short, long)]
        output: PathBuf,
    },
}

#[derive(Serialize)]
struct VersionInfo {
    name: &'static str,
    version: &'static str,
    event_schema: &'static str,
    license: &'static str,
    repository: &'static str,
}

struct ChainedSink {
    writer: Box<dyn Write + Send>,
    chainer: SessionChainer,
}

fn main() -> ExitCode {
    match try_main() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}

fn try_main() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Doctor { json } => {
            let report = run_diagnostics();
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_doctor_table(&report);
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Probe {
            ebpf_object,
            all_cgroups,
            cgroup_ids,
            max_events,
            json,
        } => {
            if !all_cgroups && cgroup_ids.is_empty() {
                bail!(
                    "no filter specified (fail-closed): pass --cgroup-id <ID> or explicit --all-cgroups for smoke testing"
                );
            }
            let cfg = ProbeConfig {
                ebpf_object,
                all_cgroups,
                cgroup_ids,
                max_events,
                ignore_self_pid: true,
                session_id: None,
            };
            let stdout = io::stdout();
            let mut chainer = SessionChainer::new();
            let count = run_probe(&cfg, |redacted| {
                write_chained_line(&mut stdout.lock(), &mut chainer, redacted.as_event(), json)
            })
            .context("eBPF probe failed")?;
            eprintln!("captured {count} kernel-verified events");
            Ok(ExitCode::SUCCESS)
        }
        Commands::Trace {
            ebpf_object,
            session_id,
            output,
            json,
            settle_ms,
            kill_on_exit,
            keep_root,
            policy,
            landlock,
            landlock_block_tcp,
            seccomp_strict_net,
            seccomp_block_io_uring,
            seccomp_block_unix,
            sign_key,
            manifest,
            freeze_on_policy,
            freeze_on_read_err,
            freeze_on_drop,
            strict,
            command,
        } => {
            let launch = (|| -> anyhow::Result<_> {
                let resolved_sid = resolve_session_id(session_id)?;
                let policy_spec = policy.load_spec()?;
                let landlock_cfg = if landlock || landlock_block_tcp {
                    Some(LandlockConfig {
                        enforce_fs: landlock,
                        include_runtime_paths: landlock,
                        include_exe_path: landlock,
                        allow_exec_target: None,
                        allow_read: policy_spec.allow_read.clone(),
                        allow_write: policy_spec.allow_write.clone(),
                        block_tcp_connect: landlock_block_tcp,
                        allow_tcp_ports: policy_spec.allow_tcp_ports.clone(),
                        block_tcp_bind: false,
                        allow_bind_ports: policy_spec.allow_bind_ports.clone(),
                    })
                } else {
                    None
                };
                let seccomp_cfg =
                    if seccomp_strict_net || seccomp_block_io_uring || seccomp_block_unix {
                        Some(SeccompConfig {
                            block_io_uring: seccomp_block_io_uring,
                            block_non_tcp_sockets: seccomp_strict_net,
                            block_unix_sockets: seccomp_block_unix,
                        })
                    } else {
                        None
                    };
                if landlock_block_tcp && !seccomp_strict_net {
                    eprintln!(
                        "note: --landlock-block-tcp restricts TCP only; UDP, raw sockets, and io_uring remain allowed without --seccomp-strict-net"
                    );
                }
                let freeze_policy = if freeze_on_policy {
                    let compiled = policy_spec.compile().context("invalid freeze policy")?;
                    if compiled.canary_paths.is_empty() && compiled.denied_cidrs.is_empty() {
                        bail!(
                            "--freeze-on-policy requires at least one --canary, --deny-cidr, IP --deny-host, or --policy rule"
                        );
                    }
                    Some(compiled)
                } else {
                    None
                };

                if let Some(parent) = output
                    .as_deref()
                    .and_then(std::path::Path::parent)
                    .filter(|p| !p.as_os_str().is_empty() && !p.is_dir())
                {
                    bail!("output directory does not exist: '{}'", parent.display());
                }
                let signing_key = match sign_key.as_deref() {
                    Some(path) => Some(load_signing_key(path)?),
                    None => None,
                };
                let manifest_path = manifest.or_else(|| {
                    if signing_key.is_some() {
                        output.as_deref().map(default_manifest_path)
                    } else {
                        None
                    }
                });
                if let (Some(out_p), Some(man_p)) = (output.as_deref(), manifest_path.as_deref())
                    && out_p == man_p
                {
                    bail!("--manifest path must differ from --output path");
                }
                if let Some(parent) = manifest_path
                    .as_deref()
                    .and_then(std::path::Path::parent)
                    .filter(|p| !p.as_os_str().is_empty() && !p.is_dir())
                {
                    bail!(
                        "manifest output directory does not exist: '{}'",
                        parent.display()
                    );
                }
                if signing_key.is_some() && manifest_path.is_none() {
                    eprintln!(
                        "note: --sign-key without --output or --manifest signs events inline but writes no end-of-stream manifest"
                    );
                }
                let mut file_writer: Option<BufWriter<File>> = None;
                let mut open_err: Option<anyhow::Error> = None;
                let mut chainer = match signing_key {
                    Some(k) => SessionChainer::new_signed(k),
                    None => SessionChainer::new(),
                };
                let mut last_seq: u64 = 0;
                let mut dropped_total: u64 = 0;
                let stdout = io::stdout();
                let cfg = TraceConfig {
                    ebpf_object,
                    command,
                    settle_ms,
                    kill_on_exit,
                    child_stdout_to_stderr: output.is_none() && json,
                    session_id: Some(resolved_sid),
                    keep_root,
                    landlock: landlock_cfg,
                    seccomp: seccomp_cfg,
                    freeze_policy,
                    freeze_on_drop,
                    freeze_on_read_err,
                };

                let run_res = run_trace(&cfg, |redacted| {
                    let ev = redacted.as_event();
                    last_seq = last_seq.max(ev.seq);
                    if ev.kind == "telemetry.events_dropped" {
                        dropped_total = dropped_total.saturating_add(
                            ev.payload
                                .get("dropped_delta")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0),
                        );
                    }
                    if let Some(path) = &output {
                        if file_writer.is_none() {
                            match create_user_owned_file(path) {
                                Ok(file) => file_writer = Some(BufWriter::new(file)),
                                Err(err) => {
                                    open_err = Some(err);
                                    return false;
                                }
                            }
                        }
                        if let Some(writer) = file_writer.as_mut() {
                            write_chained_line(writer, &mut chainer, redacted.as_event(), true)
                        } else {
                            false
                        }
                    } else {
                        write_chained_line(
                            &mut stdout.lock(),
                            &mut chainer,
                            redacted.as_event(),
                            json,
                        )
                    }
                });
                if let Some(err) = open_err {
                    return Err(err);
                }
                let summary =
                    run_res.map_err(|err| anyhow::anyhow!("trace session failed: {err}"))?;
                Ok((
                    summary,
                    file_writer,
                    chainer,
                    last_seq,
                    dropped_total,
                    manifest_path,
                ))
            })();
            let (summary, mut file_writer, mut chainer, last_seq, dropped_total, manifest_path) =
                match launch {
                    Ok(ok) => ok,
                    Err(err) => {
                        eprintln!("trace error: {err}");
                        return Ok(ExitCode::from(125));
                    }
                };
            let stdout = io::stdout();

            if file_writer.is_none()
                && let Some(path) = &output
            {
                file_writer = Some(BufWriter::new(create_user_owned_file(path)?));
            }

            if let Some(fr) = &summary.freeze_event {
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let host_id = fs::read_to_string("/etc/hostname")
                    .map(|s| s.trim().to_string())
                    .ok()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "unknown".to_string());
                let freeze_env = EventEnvelope {
                    schema: SCHEMA_EVENT_V1.to_string(),
                    event_id: Ulid::generate(),
                    session_id: summary.session_id,
                    host_id,
                    seq: last_seq.saturating_add(1),
                    t_mono_ns: fr.triggered_at_mono_ns.to_string(),
                    t_wall: format_rfc3339_utc(now_secs),
                    source: EventSource::Policy,
                    grade: EvidenceGrade::Inferred,
                    actor: ActorRef {
                        kind: "process".to_string(),
                        id: format!("pid:{}", std::process::id()),
                    },
                    proc: Some(ProcContext {
                        pid: summary.root_pid,
                        ppid: std::process::id(),
                        exe: None,
                        cgroup: Some(format!("cgroup_id:{}", summary.cgroup_id)),
                    }),
                    kind: if fr.frozen_confirmed {
                        "containment.cgroup_frozen"
                    } else if fr.freeze_error.is_some() {
                        "containment.cgroup_freeze_failed"
                    } else {
                        "containment.cgroup_freeze_unconfirmed"
                    }
                    .to_string(),
                    payload: json!({
                        "rule": fr.rule,
                        "target": fr.target,
                        "triggered_by_event_id": fr.triggered_by_event_id.to_string(),
                        "cgroup_id": fr.cgroup_id,
                        "frozen_confirmed": fr.frozen_confirmed,
                        "freeze_error": fr.freeze_error,
                    }),
                    redactions: Vec::new(),
                    ext: BTreeMap::new(),
                };
                let wrote = if let Some(writer) = file_writer.as_mut() {
                    write_chained_line(writer, &mut chainer, &freeze_env, true)
                } else {
                    write_chained_line(&mut stdout.lock(), &mut chainer, &freeze_env, json)
                };
                if !wrote {
                    eprintln!("warning: failed to write containment event");
                }
            }

            if let Some(mut writer) = file_writer {
                writer.flush().context("failed to flush trace output")?;
            }

            if let Some(mpath) = manifest_path {
                if chainer.count() > 0 {
                    let manifest_obj = chainer
                        .build_manifest(summary.session_id, dropped_total)
                        .context("failed to build session manifest")?;
                    write_manifest_file(&mpath, &manifest_obj)?;
                    eprintln!("manifest written to: {}", mpath.display());
                } else {
                    eprintln!("warning: no events captured; skipping manifest write");
                }
            }

            let counts = summary
                .by_kind
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(", ");
            eprintln!(
                "trace complete: session={} cgroup_id={} root_pid={} exit={} events={} dropped={} ({counts})",
                summary.session_id,
                summary.cgroup_id,
                summary.root_pid,
                summary.exit_code,
                summary.events_captured,
                dropped_total
            );
            if let Some(fr) = &summary.freeze_event {
                eprintln!(
                    "containment: cgroup_frozen={} confirmed={} rule={} target={} trigger_event_id={}",
                    fr.frozen_confirmed,
                    fr.frozen_confirmed,
                    fr.rule,
                    fr.target,
                    fr.triggered_by_event_id
                );
                if let Some(err) = &fr.freeze_error {
                    eprintln!("containment error: {err}");
                }
            }
            if let Some(path) = output {
                eprintln!("events written to: {}", path.display());
            }
            if summary.read_err_count > 0 {
                if freeze_on_read_err {
                    eprintln!(
                        "warning: {} event(s) had unreadable kernel pointers (read_err=true)",
                        summary.read_err_count
                    );
                } else {
                    eprintln!(
                        "warning: {} event(s) had unreadable kernel pointers (read_err=true); pass --freeze-on-policy --freeze-on-read-err to freeze on them",
                        summary.read_err_count
                    );
                }
            }
            if let Some(warn) = summary.cleanup_warning {
                eprintln!("warning: {warn}");
            }

            if summary.freeze_event.is_some() {
                return Ok(ExitCode::from(2));
            }
            if strict && dropped_total > 0 {
                eprintln!(
                    "error: telemetry ring buffer dropped {dropped_total} event(s) in --strict mode"
                );
                return Ok(ExitCode::from(3));
            }
            let code = u8::try_from(summary.exit_code.clamp(0, 255)).unwrap_or(1);
            Ok(ExitCode::from(code))
        }
        Commands::McpWrap {
            session_id,
            output,
            policy,
            strict,
            server_cmd,
        } => {
            let sid = match resolve_session_id(session_id) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("error: {err:#}");
                    return Ok(ExitCode::from(125));
                }
            };
            let spec = match policy.load_spec() {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("error: {err:#}");
                    return Ok(ExitCode::from(125));
                }
            };
            run_mcp_wrap(sid, output, spec, strict, server_cmd)
        }
        Commands::Hook {
            session_id,
            source,
            output,
            policy,
            strict,
        } => {
            let sid = resolve_session_id(session_id)?;
            let spec = policy.load_spec()?;
            run_hook(sid, source, output, spec, strict)
        }
        Commands::Correlate {
            ebpf,
            declared,
            policy,
            output,
            json,
            strict,
        } => {
            let spec = policy.load_spec()?;
            run_correlate(ebpf, declared, spec, output, json, strict)
        }
        Commands::Version { json } => {
            let info = VersionInfo {
                name: "infranerv",
                version: env!("CARGO_PKG_VERSION"),
                event_schema: SCHEMA_EVENT_V1,
                license: "Apache-2.0",
                repository: "https://github.com/infranerv/infranerv",
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!(
                    "{} {} (schema: {}, license: {})",
                    info.name, info.version, info.event_schema, info.license
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Event { action } => match action {
            EventAction::Verify { file } => {
                let raw = fs::read(&file)
                    .with_context(|| format!("failed to read event file '{}'", file.display()))?;
                let _canonical = admit_and_canonicalize_raw(&raw)
                    .context("RFC 8785 JCS admission check failed")?;
                let envelope: EventEnvelope = serde_json::from_slice(&raw)
                    .context("failed to deserialize infranerv.event/1 envelope")?;
                let digest = envelope.digest_hex()?;
                println!(
                    "VALID  schema={}  event_id={}  sha256={}",
                    envelope.schema, envelope.event_id, digest
                );
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Session { action } => match action {
            SessionAction::Verify {
                file,
                key_file,
                manifest,
            } => {
                let raw = fs::read_to_string(&file)
                    .with_context(|| format!("failed to read session log '{}'", file.display()))?;
                let signing_key = match key_file.as_deref() {
                    Some(path) => Some(load_signing_key(path)?),
                    None => None,
                };
                let manifest_obj = match manifest.as_deref() {
                    Some(path) => {
                        let mraw = fs::read_to_string(path).with_context(|| {
                            format!("failed to read manifest file '{}'", path.display())
                        })?;
                        match serde_json::from_str::<SessionManifest>(&mraw) {
                            Ok(m) => Some(m),
                            Err(err) => {
                                eprintln!("INVALID  line 0: invalid manifest JSON: {err}");
                                return Ok(ExitCode::from(2));
                            }
                        }
                    }
                    None => None,
                };
                match verify_session_ndjson_with_options(
                    &raw,
                    signing_key.as_ref(),
                    manifest_obj.as_ref(),
                ) {
                    Ok(summary) => {
                        let mac_label = if summary.mac_verified {
                            "verified"
                        } else if summary.has_mac_fields {
                            "unverified"
                        } else {
                            "none"
                        };
                        let man_label = if summary.manifest_verified {
                            "verified"
                        } else {
                            "none"
                        };
                        println!(
                            "VALID  events={}  session_id={}  mac={}  manifest={}  dropped={}  head_sha256={}",
                            summary.events_verified,
                            summary.session_id,
                            mac_label,
                            man_label,
                            summary.dropped_total,
                            summary.head_sha256
                        );
                        if summary.has_mac_fields && !summary.mac_verified {
                            eprintln!(
                                "note: log contains chain_mac fields; pass --key-file to verify authenticity"
                            );
                        }
                        Ok(ExitCode::SUCCESS)
                    }
                    Err(err) => {
                        eprintln!("INVALID  {err}");
                        Ok(ExitCode::from(2))
                    }
                }
            }
            SessionAction::Keygen { output } => {
                let key_bytes = generate_random_key_bytes()?;
                let key_hex = hex::encode(key_bytes);
                let key = ChainSigningKey::from_bytes(key_bytes.to_vec())
                    .context("failed to derive key_id")?;
                write_new_secret_file(
                    &output,
                    &format!(
                        "{key_hex}
"
                    ),
                )?;
                eprintln!(
                    "generated signing key key_id={} path={}",
                    key.key_id(),
                    output.display()
                );
                Ok(ExitCode::SUCCESS)
            }
        },
    }
}

fn create_user_owned_file(path: &PathBuf) -> Result<File> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("failed to create output file '{}'", path.display()))?;
        let meta = f
            .metadata()
            .with_context(|| format!("failed to stat output file '{}'", path.display()))?;
        if !meta.file_type().is_file() {
            anyhow::bail!(
                "refusing to write output to non-regular file '{}'",
                path.display()
            );
        }
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to restrict permissions on '{}'", path.display()))?;
        f.set_len(0)
            .with_context(|| format!("failed to truncate output file '{}'", path.display()))?;
        f
    };
    #[cfg(not(unix))]
    let file = File::create(path)
        .with_context(|| format!("failed to create output file '{}'", path.display()))?;
    #[cfg(target_os = "linux")]
    fchown_to_sudo_owner(&file);
    Ok(file)
}

#[cfg(target_os = "linux")]
fn fchown_to_sudo_owner(file: &File) {
    unsafe extern "C" {
        fn geteuid() -> u32;
        fn fchown(fd: i32, owner: u32, group: u32) -> i32;
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { geteuid() } != 0 {
        return;
    }
    let (Some(uid), Some(gid)) = (
        std::env::var("SUDO_UID")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok()),
        std::env::var("SUDO_GID")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok()),
    ) else {
        return;
    };
    if uid == 0 {
        return;
    }
    // SAFETY: file.as_raw_fd() is a valid open descriptor owned by `file`.
    let _ = unsafe { fchown(file.as_raw_fd(), uid, gid) };
}

fn default_manifest_path(output: &std::path::Path) -> PathBuf {
    let mut os = output.as_os_str().to_os_string();
    os.push(".manifest.json");
    PathBuf::from(os)
}

fn load_signing_key(path: &std::path::Path) -> Result<ChainSigningKey> {
    use std::io::Read as _;
    #[cfg(unix)]
    let (mut file, meta) = {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("failed to open signing key '{}'", path.display()))?;
        let m = f
            .metadata()
            .with_context(|| format!("failed to stat signing key '{}'", path.display()))?;
        if !m.file_type().is_file() {
            anyhow::bail!(
                "signing key path '{}' is not a regular file",
                path.display()
            );
        }
        if (m.permissions().mode() & 0o077) != 0 {
            eprintln!(
                "warning: signing key '{}' is group/world-accessible (mode {:04o}; recommend 0600)",
                path.display(),
                m.permissions().mode() & 0o777
            );
        }
        (f, m)
    };
    #[cfg(not(unix))]
    let (mut file, meta) = {
        let f = File::open(path)
            .with_context(|| format!("failed to open signing key '{}'", path.display()))?;
        let m = f
            .metadata()
            .with_context(|| format!("failed to stat signing key '{}'", path.display()))?;
        (f, m)
    };
    if meta.len() > 4096 {
        anyhow::bail!(
            "signing key file '{}' exceeds 4096 bytes ({})",
            path.display(),
            meta.len()
        );
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .with_context(|| format!("failed to read signing key '{}'", path.display()))?;
    ChainSigningKey::from_hex_trimmed(&raw)
        .with_context(|| format!("invalid signing key in '{}'", path.display()))
}

fn generate_random_key_bytes() -> Result<[u8; 32]> {
    use std::io::Read as _;
    let mut f = File::open("/dev/urandom").context("failed to open /dev/urandom")?;
    let mut buf = [0u8; 32];
    f.read_exact(&mut buf)
        .context("failed to read 32 random bytes from /dev/urandom")?;
    Ok(buf)
}

fn write_new_secret_file(path: &std::path::Path, content: &str) -> Result<()> {
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("failed to create signing key '{}'", path.display()))?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("failed to create signing key '{}'", path.display()))?;
    #[cfg(target_os = "linux")]
    fchown_to_sudo_owner(&file);
    file.write_all(content.as_bytes())
        .with_context(|| format!("failed to write signing key '{}'", path.display()))?;
    file.flush()
        .with_context(|| format!("failed to flush signing key '{}'", path.display()))?;
    Ok(())
}

fn write_manifest_file(path: &PathBuf, manifest: &SessionManifest) -> Result<()> {
    let mut file = create_user_owned_file(path)?;
    let encoded = serde_json::to_string_pretty(manifest).context("failed to serialize manifest")?;
    file.write_all(encoded.as_bytes())
        .and_then(|()| {
            file.write_all(
                b"
",
            )
        })
        .and_then(|()| file.flush())
        .with_context(|| format!("failed to write manifest '{}'", path.display()))?;
    Ok(())
}

fn resolve_session_id(explicit: Option<String>) -> Result<Ulid> {
    if let Some(s) = explicit {
        return s
            .parse::<Ulid>()
            .with_context(|| format!("invalid --session-id ULID '{s}'"));
    }
    if let Ok(env_val) = std::env::var("INFRANERV_SESSION_ID") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return trimmed
                .parse::<Ulid>()
                .with_context(|| format!("invalid INFRANERV_SESSION_ID ULID '{trimmed}'"));
        }
    }
    Ok(Ulid::generate())
}

#[cfg(target_os = "linux")]
fn monotonic_now_ns() -> u64 {
    #[repr(C)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }
    unsafe extern "C" {
        fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
    }
    const CLOCK_MONOTONIC: i32 = 1;
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid stack-allocated Timespec writable by clock_gettime.
    let rc = unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) };
    if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    } else {
        0
    }
}

#[cfg(not(target_os = "linux"))]
fn monotonic_now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

const MAX_PROXY_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_HOOK_INPUT_BYTES: usize = 4 * 1024 * 1024;

enum BoundedLine {
    Eof,
    Line,
    TooLarge(usize),
}

fn read_line_bounded(
    reader: &mut impl BufRead,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<BoundedLine> {
    buf.clear();
    let mut total = 0usize;
    let mut overflow = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            if total == 0 {
                return Ok(BoundedLine::Eof);
            }
            return Ok(if overflow {
                BoundedLine::TooLarge(total)
            } else {
                BoundedLine::Line
            });
        }
        let nl = available.iter().position(|&b| b == b'\n');
        let consume = nl.map_or(available.len(), |idx| idx + 1);
        if !overflow {
            if buf.len().saturating_add(consume) <= max_bytes {
                buf.extend_from_slice(&available[..consume]);
            } else {
                overflow = true;
                buf.clear();
            }
        }
        total = total.saturating_add(consume);
        reader.consume(consume);
        if nl.is_some() {
            return Ok(if overflow {
                BoundedLine::TooLarge(total)
            } else {
                BoundedLine::Line
            });
        }
    }
}

fn read_bytes_bounded(
    reader: &mut impl BufRead,
    max_bytes: usize,
) -> io::Result<Result<Vec<u8>, usize>> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    let mut overflow = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            break;
        }
        let len = available.len();
        if !overflow {
            if buf.len().saturating_add(len) <= max_bytes {
                buf.extend_from_slice(available);
            } else {
                overflow = true;
                buf.clear();
            }
        }
        total = total.saturating_add(len);
        reader.consume(len);
    }
    if overflow {
        Ok(Err(total))
    } else {
        Ok(Ok(buf))
    }
}

fn json_rpc_protocol_error(code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": Value::Null,
        "error": {
            "code": code,
            "message": message
        }
    })
    .to_string()
}

fn json_rpc_error_for_line(raw: &str, findings: &[PolicyFinding]) -> Option<String> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let mut rules: Vec<&str> = Vec::new();
    for f in findings {
        if !rules.contains(&f.rule.as_str()) {
            rules.push(f.rule.as_str());
        }
    }
    let message = format!("blocked by infranerv policy ({})", rules.join(", "));
    match v {
        Value::Array(items) => {
            let errs: Vec<Value> = items
                .iter()
                .filter_map(|item| item.get("id"))
                .filter(|id| !id.is_null())
                .map(|id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32001,
                            "message": message
                        }
                    })
                })
                .collect();
            if errs.is_empty() {
                None
            } else {
                serde_json::to_string(&Value::Array(errs)).ok()
            }
        }
        Value::Object(_) => {
            let id = v.get("id")?;
            if id.is_null() {
                return None;
            }
            let resp = json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32001,
                    "message": message
                }
            });
            serde_json::to_string(&resp).ok()
        }
        _ => None,
    }
}

fn run_mcp_wrap(
    session_id: Ulid,
    output: Option<PathBuf>,
    policy_spec: PolicySpec,
    strict: bool,
    server_cmd: Vec<String>,
) -> Result<ExitCode> {
    let compiled_emitter = match SessionEmitter::from_spec(session_id, &policy_spec) {
        Ok(em) => em,
        Err(err) => {
            eprintln!("error: invalid policy configuration: {err:#}");
            return Ok(ExitCode::from(125));
        }
    };

    if server_cmd.is_empty() {
        eprintln!("error: missing MCP server command");
        return Ok(ExitCode::from(125));
    }

    let invalid_parent = output
        .as_deref()
        .and_then(std::path::Path::parent)
        .filter(|p| !p.as_os_str().is_empty() && !p.is_dir());
    if let Some(parent) = invalid_parent {
        eprintln!(
            "error: output directory does not exist: '{}'",
            parent.display()
        );
        return Ok(ExitCode::from(125));
    }

    let mut child: Child = match Command::new(&server_cmd[0])
        .args(&server_cmd[1..])
        .env("INFRANERV_SESSION_ID", session_id.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(c) => c,
        Err(err) => {
            eprintln!(
                "error: failed to spawn MCP server '{}': {err:#}",
                server_cmd[0]
            );
            return Ok(ExitCode::from(125));
        }
    };

    let (Some(mut child_stdin), Some(child_stdout)) = (child.stdin.take(), child.stdout.take())
    else {
        let _ = child.kill();
        let _ = child.wait();
        eprintln!("error: child stdio unavailable");
        return Ok(ExitCode::from(125));
    };

    let writer: Box<dyn Write + Send> = match output {
        Some(path) => match create_user_owned_file(&path) {
            Ok(file) => Box::new(BufWriter::new(file)),
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                eprintln!("error: {err:#}");
                return Ok(ExitCode::from(125));
            }
        },
        None => Box::new(BufWriter::new(io::stderr())),
    };

    let event_sink = Arc::new(Mutex::new(ChainedSink {
        writer,
        chainer: SessionChainer::new(),
    }));

    let stdout_shared = Arc::new(Mutex::new(BufWriter::new(io::stdout())));
    let mut compiled_emitter = compiled_emitter;
    if let Ok(start_ev) =
        compiled_emitter.record_server_start_at(child.id(), &server_cmd, monotonic_now_ns())
        && let Ok(mut sink) = event_sink.lock()
    {
        let s = &mut *sink;
        write_chained_line(&mut s.writer, &mut s.chainer, start_ev.as_event(), true);
        let _ = s.writer.flush();
    }
    let emitter = Arc::new(Mutex::new(compiled_emitter));
    let violations = Arc::new(Mutex::new(0usize));

    let sink_out = Arc::clone(&event_sink);
    let emitter_out = Arc::clone(&emitter);
    let violations_out = Arc::clone(&violations);
    let stdout_reader = Arc::clone(&stdout_shared);

    let reader_thread = thread::spawn(move || -> Result<()> {
        let mut reader = BufReader::new(child_stdout);
        let mut raw_buf = Vec::new();
        loop {
            let line_state = read_line_bounded(&mut reader, &mut raw_buf, MAX_PROXY_FRAME_BYTES)?;
            let mut blocked = false;
            let mut forward_bytes = true;
            let mut synthetic_err: Option<String> = None;

            match line_state {
                BoundedLine::Eof => break,
                BoundedLine::TooLarge(total) => {
                    forward_bytes = false;
                    let outcome = {
                        let mut em = emitter_out.lock().unwrap();
                        let mono = monotonic_now_ns();
                        let outcome =
                            em.record_oversized_frame_at("server->client", total, mono, strict)?;
                        let mut sink = sink_out.lock().unwrap();
                        let ChainedSink { writer, chainer } = &mut *sink;
                        for ev in &outcome.events {
                            if !write_chained_line(writer.as_mut(), chainer, ev.as_event(), true) {
                                eprintln!("error: failed writing hash-chained event");
                                if strict {
                                    return Err(anyhow::anyhow!("audit log write failed"));
                                }
                            }
                        }
                        outcome
                    };
                    if outcome.blocked {
                        *violations_out.lock().unwrap() += 1;
                        blocked = true;
                        synthetic_err = outcome
                            .protocol_error
                            .map(|e| json_rpc_protocol_error(e.code, e.message));
                    } else {
                        eprintln!(
                            "warning: dropped oversized server->client frame ({total} bytes > {MAX_PROXY_FRAME_BYTES})"
                        );
                    }
                }
                BoundedLine::Line => {
                    let is_ws = raw_buf.iter().all(|b| b.is_ascii_whitespace());
                    if !is_ws {
                        // Consistent lock order: emitter -> event_sink guarantees seq & hash-chain order match disk.
                        let outcome = {
                            let mut em = emitter_out.lock().unwrap();
                            let mono = monotonic_now_ns();
                            let outcome = match std::str::from_utf8(&raw_buf) {
                                Ok(s) => {
                                    let trimmed = s.trim_end_matches(&['\r', '\n'][..]);
                                    em.record_mcp_frame_events_at(
                                        "server->client",
                                        trimmed,
                                        mono,
                                        strict,
                                    )?
                                }
                                Err(_) => em.record_invalid_bytes_frame_at(
                                    "server->client",
                                    &raw_buf,
                                    "invalid_utf8",
                                    mono,
                                    strict,
                                )?,
                            };
                            let mut sink = sink_out.lock().unwrap();
                            let ChainedSink { writer, chainer } = &mut *sink;
                            for ev in &outcome.events {
                                if !write_chained_line(
                                    writer.as_mut(),
                                    chainer,
                                    ev.as_event(),
                                    true,
                                ) {
                                    eprintln!("error: failed writing hash-chained event");
                                    if strict {
                                        return Err(anyhow::anyhow!("audit log write failed"));
                                    }
                                }
                            }
                            outcome
                        };
                        if !outcome.findings.is_empty() {
                            *violations_out.lock().unwrap() += outcome.findings.len();
                        } else if outcome.blocked {
                            *violations_out.lock().unwrap() += 1;
                        }
                        if outcome.blocked {
                            blocked = true;
                            synthetic_err = if let Some(err) = outcome.protocol_error {
                                Some(json_rpc_protocol_error(err.code, err.message))
                            } else if let Ok(s) = std::str::from_utf8(&raw_buf) {
                                json_rpc_error_for_line(
                                    s.trim_end_matches(&['\r', '\n'][..]),
                                    &outcome.findings,
                                )
                            } else {
                                None
                            };
                        }
                    }
                }
            }

            if blocked {
                if let Some(err_json) = synthetic_err {
                    let mut out = stdout_reader.lock().unwrap();
                    writeln!(out, "{err_json}")?;
                    out.flush()?;
                }
            } else if forward_bytes {
                let mut out = stdout_reader.lock().unwrap();
                out.write_all(&raw_buf)?;
                out.flush()?;
            }
        }
        Ok(())
    });

    let mut stdin_reader = BufReader::new(io::stdin().lock());
    let mut raw_buf = Vec::new();
    let mut audit_failed = false;
    loop {
        let line_state = read_line_bounded(&mut stdin_reader, &mut raw_buf, MAX_PROXY_FRAME_BYTES)?;
        let mut blocked = false;
        let mut synthetic_err: Option<String> = None;

        match line_state {
            BoundedLine::Eof => break,
            BoundedLine::TooLarge(total) => {
                let outcome = {
                    let mut em = emitter.lock().unwrap();
                    let mono = monotonic_now_ns();
                    let outcome =
                        em.record_oversized_frame_at("client->server", total, mono, strict)?;
                    let mut sink = event_sink.lock().unwrap();
                    let ChainedSink { writer, chainer } = &mut *sink;
                    for ev in &outcome.events {
                        if !write_chained_line(writer.as_mut(), chainer, ev.as_event(), true) {
                            eprintln!("error: failed writing hash-chained event");
                            if strict {
                                audit_failed = true;
                            }
                        }
                    }
                    outcome
                };
                if audit_failed {
                    break;
                }
                if outcome.blocked {
                    *violations.lock().unwrap() += 1;
                    if let Some(err) = outcome.protocol_error {
                        let mut out = stdout_shared.lock().unwrap();
                        writeln!(out, "{}", json_rpc_protocol_error(err.code, err.message))?;
                        out.flush()?;
                    }
                } else {
                    eprintln!(
                        "warning: dropped oversized client->server frame ({total} bytes > {MAX_PROXY_FRAME_BYTES})"
                    );
                }
                continue;
            }
            BoundedLine::Line => {
                if raw_buf.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                // Consistent lock order: emitter -> event_sink.
                let outcome = {
                    let mut em = emitter.lock().unwrap();
                    let mono = monotonic_now_ns();
                    let outcome = match std::str::from_utf8(&raw_buf) {
                        Ok(s) => {
                            let trimmed = s.trim_end_matches(&['\r', '\n'][..]);
                            em.record_mcp_frame_events_at("client->server", trimmed, mono, strict)?
                        }
                        Err(_) => em.record_invalid_bytes_frame_at(
                            "client->server",
                            &raw_buf,
                            "invalid_utf8",
                            mono,
                            strict,
                        )?,
                    };
                    let mut sink = event_sink.lock().unwrap();
                    let ChainedSink { writer, chainer } = &mut *sink;
                    for ev in &outcome.events {
                        if !write_chained_line(writer.as_mut(), chainer, ev.as_event(), true) {
                            eprintln!("error: failed writing hash-chained event");
                            if strict {
                                audit_failed = true;
                            }
                        }
                    }
                    outcome
                };
                if audit_failed {
                    break;
                }
                if !outcome.findings.is_empty() {
                    *violations.lock().unwrap() += outcome.findings.len();
                } else if outcome.blocked {
                    *violations.lock().unwrap() += 1;
                }
                if outcome.blocked {
                    blocked = true;
                    synthetic_err = if let Some(err) = outcome.protocol_error {
                        Some(json_rpc_protocol_error(err.code, err.message))
                    } else if let Ok(s) = std::str::from_utf8(&raw_buf) {
                        json_rpc_error_for_line(
                            s.trim_end_matches(&['\r', '\n'][..]),
                            &outcome.findings,
                        )
                    } else {
                        None
                    };
                }
            }
        }

        if blocked {
            if let Some(err_json) = synthetic_err {
                let mut out = stdout_shared.lock().unwrap();
                writeln!(out, "{err_json}")?;
                out.flush()?;
            }
            continue;
        }
        child_stdin.write_all(&raw_buf)?;
        if !raw_buf.ends_with(b"\n") {
            child_stdin.write_all(b"\n")?;
        }
        child_stdin.flush()?;
    }
    drop(child_stdin);

    let status = child.wait().context("failed waiting for MCP server")?;
    reader_thread
        .join()
        .unwrap_or_else(|_| Err(anyhow::anyhow!("MCP stdout reader thread panicked")))?;

    if let Ok(mut sink) = event_sink.lock() {
        let _ = sink.writer.flush();
    }

    if audit_failed {
        return Ok(ExitCode::from(125));
    }

    let v_count = *violations.lock().unwrap();
    if strict && v_count > 0 {
        eprintln!("mcp-wrap policy violation count={v_count} (strict mode)");
        return Ok(ExitCode::from(2));
    }

    let code = status.code().unwrap_or(1);
    Ok(ExitCode::from(
        u8::try_from(code.clamp(0, 255)).unwrap_or(1),
    ))
}

fn run_hook(
    session_id: Ulid,
    source: String,
    output: Option<PathBuf>,
    policy_spec: PolicySpec,
    strict: bool,
) -> Result<ExitCode> {
    let mut emitter = match SessionEmitter::from_spec(session_id, &policy_spec) {
        Ok(em) => em,
        Err(err) => {
            eprintln!("error: invalid policy: {err:#}");
            return Ok(ExitCode::from(125));
        }
    };
    let mut stdin_reader = BufReader::new(io::stdin().lock());
    let (redacted, blocked) = match read_bytes_bounded(&mut stdin_reader, MAX_HOOK_INPUT_BYTES)
        .context("failed reading hook payload")?
    {
        Ok(bytes) => {
            let raw_input = String::from_utf8_lossy(&bytes);
            let (ev, findings) =
                emitter.record_hook_at(&source, &raw_input, monotonic_now_ns(), strict)?;
            (ev, strict && !findings.is_empty())
        }
        Err(total_bytes) => {
            let ev = emitter.record_oversized_hook_at(
                &source,
                total_bytes,
                monotonic_now_ns(),
                strict,
            )?;
            (ev, strict)
        }
    };
    let mut chainer = SessionChainer::new();
    let wrote_ok = match output {
        Some(path) => {
            let mut f = create_user_owned_file(&path)?;
            let ok = write_chained_line(&mut f, &mut chainer, redacted.as_event(), true);
            f.flush()?;
            ok
        }
        None => {
            let stdout = io::stdout();
            write_chained_line(&mut stdout.lock(), &mut chainer, redacted.as_event(), true)
        }
    };
    if !wrote_ok {
        eprintln!("error: failed writing hash-chained event");
        return Ok(ExitCode::from(125));
    }
    if blocked {
        return Ok(ExitCode::from(2));
    }
    Ok(ExitCode::SUCCESS)
}

fn run_correlate(
    ebpf: PathBuf,
    declared: Vec<PathBuf>,
    policy_spec: PolicySpec,
    output: Option<PathBuf>,
    json: bool,
    strict: bool,
) -> Result<ExitCode> {
    let ebpf_raw = fs::read_to_string(&ebpf)
        .with_context(|| format!("failed to read eBPF log '{}'", ebpf.display()))?;
    let mut declared_raw = String::new();
    for path in &declared {
        let part = fs::read_to_string(path)
            .with_context(|| format!("failed to read declared log '{}'", path.display()))?;
        declared_raw.push_str(&part);
        if !part.ends_with('\n') {
            declared_raw.push('\n');
        }
    }

    let report = correlate_ndjson(&ebpf_raw, &declared_raw, &policy_spec, monotonic_now_ns())
        .context("correlation failed")?;

    let mut chainer = SessionChainer::new();
    if let Some(path) = &output {
        let mut f = create_user_owned_file(path)?;
        for finding in &report.findings {
            write_chained_line(&mut f, &mut chainer, finding.as_event(), true);
        }
        f.flush()?;
    }

    if json && output.is_none() {
        let stdout = io::stdout();
        let mut lock = stdout.lock();
        for finding in &report.findings {
            write_chained_line(&mut lock, &mut chainer, finding.as_event(), true);
        }
    } else {
        println!("InfraNerv Correlation Report");
        println!("============================");
        println!(
            "Session Aligned : {} (ebpf={:?}, declared={:?})",
            report.summary.session_aligned,
            report.summary.session_ids_ebpf,
            report.summary.session_ids_declared
        );
        println!("Clock Aligned   : {}", report.summary.clock_aligned);
        println!(
            "Events Scanned  : kernel_verified={}, declared={}",
            report.summary.ebpf_events_count, report.summary.declared_events_count
        );
        println!("Findings        : {}", report.summary.findings_count);
        for f in &report.findings {
            let ev = f.as_event();
            let rule = ev
                .payload
                .get("rule")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let target = ev
                .payload
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let tool = ev
                .payload
                .get("linked_tool")
                .and_then(Value::as_str)
                .unwrap_or("unlinked");
            let rpc_id = ev
                .payload
                .get("linked_rpc_id")
                .map(Value::to_string)
                .unwrap_or_else(|| "null".to_string());
            let ambig = ev
                .payload
                .get("attribution_ambiguous")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let delta = ev
                .payload
                .get("delta_ns")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<i128>().ok())
                .map(|ns| format!("{:.3}ms", ns as f64 / 1_000_000.0))
                .unwrap_or_else(|| "n/a".to_string());
            let ambig_tag = if ambig { " ambiguous=true" } else { "" };
            println!(
                "  - [{}] rule={} target={} tool={} rpc_id={} delta={}{} grade={:?}",
                ev.kind, rule, target, tool, rpc_id, delta, ambig_tag, ev.grade
            );
        }
    }

    if strict && !report.findings.is_empty() {
        return Ok(ExitCode::from(2));
    }
    Ok(ExitCode::SUCCESS)
}

fn write_chained_line(
    out: &mut (impl Write + ?Sized),
    chainer: &mut SessionChainer,
    ev: &EventEnvelope,
    json: bool,
) -> bool {
    let Ok(stamped) = chainer.stamp_envelope(ev) else {
        return false;
    };
    let res = if json {
        match serde_json::to_string(&stamped) {
            Ok(line) => writeln!(out, "{line}").and_then(|()| out.flush()),
            Err(_) => return false,
        }
    } else {
        let pid = stamped.proc.as_ref().map(|p| p.pid).unwrap_or(0);
        let digest = stamped
            .ext
            .get(infranerv_protocol::chain::EXT_CHAIN_HASH)
            .and_then(Value::as_str)
            .unwrap_or("");
        let short = &digest[..digest.len().min(12)];
        writeln!(
            out,
            "[{:>4}] {:<12} grade={:?} pid={:<6} chain={}.. payload={}",
            stamped.seq, stamped.kind, stamped.grade, pid, short, stamped.payload
        )
    };
    res.is_ok()
}

fn print_doctor_table(report: &infranerv_doctor::DoctorReport) {
    let tier_label = match &report.coverage_tier {
        CoverageTier::Full => "FULL (kernel-verified + containment ready)".to_string(),
        CoverageTier::Degraded { reasons } => format!("DEGRADED ({})", reasons.join(", ")),
        CoverageTier::InventoryOnly { reasons } => {
            format!("INVENTORY-ONLY ({})", reasons.join(", "))
        }
    };

    println!("InfraNerv Host Diagnostics");
    println!("===========================");
    println!("Coverage Tier   : {tier_label}");
    if let Some(distro) = &report.os.distro_name {
        println!("OS / Distro     : {distro}");
    }
    println!(
        "Kernel / Arch   : {} ({}.{}.{}) / {}",
        report.os.release,
        report.os.kernel_major,
        report.os.kernel_minor,
        report.os.kernel_patch,
        report.os.machine
    );
    println!(
        "BTF vmlinux     : {} (readable={}, bytes={})",
        report.btf.path,
        report.btf.readable,
        report.btf.size_bytes.unwrap_or(0)
    );
    println!(
        "cgroup v2       : mounted={} (freeze={}, kill={})",
        report.cgroup_v2.mounted,
        report.cgroup_v2.freeze_supported,
        report.cgroup_v2.kill_supported
    );
    println!(
        "BPF Capabilities: ringbuf={}, CAP_BPF={}, CAP_PERFMON={}, CAP_SYS_ADMIN={}",
        report.ebpf.ringbuf_supported,
        report.ebpf.cap_bpf,
        report.ebpf.cap_perfmon,
        report.ebpf.cap_sys_admin
    );
    println!(
        "Landlock LSM    : supported={} (ABI v{})",
        report.landlock.supported, report.landlock.abi_version
    );
    println!(
        "Seccomp Filter  : supported={} (arch_supported={}, mode={}, filters={})",
        report.seccomp.supported,
        report.seccomp.arch_supported,
        report
            .seccomp
            .current_mode
            .map_or_else(|| "unknown".to_string(), |m| m.to_string()),
        report
            .seccomp
            .filter_count
            .map_or_else(|| "unknown".to_string(), |n| n.to_string())
    );
    let lsm_list = if report.lsm.active.is_empty() {
        "none".to_string()
    } else {
        report.lsm.active.join(",")
    };
    let selinux = match report.lsm.selinux_enforcing {
        Some(true) => "enforcing",
        Some(false) => "permissive",
        None => "absent",
    };
    let apparmor = match report.lsm.apparmor_enabled {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "absent",
    };
    println!("Active LSMs     : {lsm_list} (selinux={selinux}, apparmor={apparmor})");
    println!(
        "Local Agents    : claude_code={}, .mcp.json={}, cursor={}, codex={}",
        report.local_agents.claude_code_detected,
        report.local_agents.mcp_project_config_detected,
        report.local_agents.cursor_detected,
        report.local_agents.codex_detected
    );

    if !report.remediation_hints.is_empty() {
        println!("\nNext Steps:");
        for hint in &report.remediation_hints {
            println!("  - {hint}");
        }
    }
}
