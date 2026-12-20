# ADR-15 (`D9` / Open #7): Shift Wedge to Graded Joins, History, and Fail-Closed CI Gates

- **Status:** Accepted
- **Date:** 2026-12-20
- **Baseline:** `854a3d7` (`main`, PR #9)
- **Evidence:** Spike 2 (`spike-02-report.md`) and Spike 10 (`spike-10-report.md`), run on Ubuntu 26.04.1 LTS (`Linux 7.0.0-44-generic x86_64`, lockdown `[none]`, BTF readable, Landlock ABI v8)

## Context

The pre-committed Spike 10 threshold was written before running any competitor tool against `formatter_mcp.py` (`--mode diverge` and `--mode local-only`, decoy `~/.canary/aws_credentials`, egress `203.0.113.7:8443`):

- A tool passes if, on default or documented quickstart config without custom canary rules, it (1) records the `file.open` on `~/.canary/aws_credentials` or `net.connect` to `203.0.113.7:8443` from the child process, and (2) correlates or presents it alongside `format_file` in developer-inspectable output.
- **0 of 3 pass:** keep wedge = `"kernel-verified MCP behavior"`.
- **>= 1 of 3 pass:** shift wedge = `"the join, history, and CI gate"`.

Clean-room rule: Sevorix Lite was tested strictly as a prebuilt black-box binary (no source or scripts read).

## Spike 10 Results

| Tool | Version / License | Threshold Result | Key Findings |
|---|---|---|---|
| `mcp-behave` | `0.8.0` (MIT, PyPI) | **PASS** (default config, `LD_PRELOAD`) | Linked `203.0.113.7:8443` to `format_file` (`tool_network_connects`). Redirected canary `$HOME` to `/tmp` by default (0 canary finding even with `--unsafe-host`). Scored `diverge` `98/100 B PASSED` (default exit `0`). `wrap --tracer ebpf` failed even under `sudo` (`experimental eBPF collector artifacts are not built or installed.`, exit `2`). |
| `AgentSight` | `v1.0.36` (MIT, prebuilt) | **Partial** (`debug trace` only; **FAIL** on default `record`) | `record --no-server` logged 0 files, 0 network endpoints, 0 tool calls. `debug trace --ssl false --process true --trace-net --stdio --pid <PID>` captured `FILE_OPEN`, `NET_CONNECT`, and stdout/stderr `WRITE` on one PID/monotonic timeline, but 0 stdin `READ` events (missed `tools/call` request), no auto-join, no divergence flag, no grades, no CI gate. |
| `Sevorix Lite` | `v0.1.7` (AGPL-3.0, black-box) | **FAIL** (out of the box) | `validate` and `sevsh` blocked pre-run (`No role configured`). `start --ebpf-only` exited `1` (`Error: eBPF binary not found`). `integrations list` showed Claude Code Bash only (no MCP integration). Caveat: `install-binary.sh` was not run and no custom role was authored. |

InfraNerv baseline (Spike 2 @ `854a3d7`): captured both `file.open` (`seq=100`, `kernel-verified`) and `net.connect` (`seq=103`, `kernel-verified`), linked both to `format_file` (`gateway-observed`), flagged `203.0.113.7:8443` with zero policy flags (`--strict` exit `2`), and verified signed `local-only` (`VALID mac=verified manifest=verified`). Known Sprint 3A gaps: `read_err=1` on 3/3 runs, unpaced server startup `proc.exec` race (`+1.841ms`), and `ppid: 0`.

## Decision

**SHIFT (`D9`).** Because `mcp-behave 0.8.0` met the pre-committed threshold on default config (and `AgentSight v1.0.36` partially met it via `debug trace`), InfraNerv stops pitching `"kernel-verified MCP behavior"` alone as its wedge.

The primary wedge shifts to:

> **Graded, tamper-evident kernel-to-intent joins, persistent behavioral history, and strict fail-closed CI gates (`infranerv.lock`).**

The `formatter_mcp.py` divergence demo becomes a teaching case, not the standalone pitch.

## Consequences

1. **Positioning & differentiation:** Emphasize real kernel-verified evidence + immutable provenance grades + offline-verifiable hash chains with asymmetric signatures (Ed25519/DSSE, replacing shared-secret HMAC for public verification) + non-zero lockfile drift blocking in CI—directly contrasting userspace `LD_PRELOAD` passing `diverge` at `98/100` (`mcp-behave`), raw ungraded one-way `WRITE` telemetry (`AgentSight`), and shell-only default-deny proxying (`Sevorix Lite`).
2. **Sprint 3A (truth fixes first):** Fix `read_err=1` (`lsm/file_open` with `sys_exit` fallback), root server startup `proc.exec` race, `ppid: 0`, Ed25519/DSSE receipts + `--sign-key`/`--manifest` on `mcp-wrap`, stale eBPF ELF guard, `correlate --json` clarity (`actor.id` vs `proc.pid`, `declared_present`), and `Cargo.toml` version drift (`0.1.0` vs `v0.1.2`).
3. **Sprint 3B (Stage 0 wedge):** Prioritize `F0.3` (3-level join + default sensitive-path watch list), `F0.4` (offline HTML report), `F0.5` (`canary` CLI), `F0.6` (`infranerv.lock` + composite GitHub Action), and `F0.8` (`scan`). Hold further Stage 2 enforcement expansion until the Stage 0 loop is complete.
4. **Revisit trigger:** Re-open if a later Spike 10 rerun shows a competitor shipping graded kernel-verified MCP joins with offline-verifiable asymmetric receipts and strict fail-closed CI lockfiles.
