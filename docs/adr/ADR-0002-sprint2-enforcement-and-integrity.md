# ADR-0002: Sprint 2 Enforcement Boundary, Fail-Closed Sensor Handling, and Log Integrity

- **Status:** Accepted (PRs #3–#9 merged at `854a3d7`; items 5–6 carried forward to Sprint 3A)
- **Date:** 2026-12-20
- **Baseline:** commit `c17a097` (`fix/sprint2-housekeeping`); Sprint 2 closed at `854a3d7` (`main`, PR #9), Linux `7.0.0-44-generic`

## Context

Adversarial testing against the Sprint 1 / Slice 1F baseline reproduced concrete gaps across containment timing, kernel path visibility, privilege dropping, redaction/policy parsing, ring-buffer saturation, and log tamper resistance:

| Surface | Probe | Measured Result | Root Cause |
| :--- | :--- | :--- | :--- |
| Redactor (`hook`) | `task-123/disk-0/risk-free.txt` | `FALSE_POS` (`redactions=1`) | Unanchored `"sk-"` substring match in `BaselineRedactor` (`redact.rs:39`) |
| Redactor (`hook`) | Bearer JWT, `postgres://` DSN, `API_KEY=`, `sk%2D` | `BYPASS` (`redactions=0`) | Fixed 10-prefix list; no URI credential, assignment, Bearer/JWT, or percent-decode rules (`redact.rs:36-48`) |
| Policy (`hook --strict`) | `cat(canary)`, `$(<canary)`, `[canary]` | `BYPASS` (`rc=0`) | `match_declared_string` splits only on whitespace, `"`, `'`, `,`, `;` (`policy.rs:171-173`) |
| Policy (`hook --strict`) | `file://%2F...`, double-`%2565`, `file://127.0.0.1/...` | `BYPASS` (`rc=0`) | `extract_file_uri_path` skips encoded leading slash, does single decode, and rejects non-`localhost` authorities (`policy.rs:393-421`) |
| Freeze timing | Symlink to canary (`--freeze-on-policy`) | `rc=2`, `cgroup_frozen=true`, `leaked_stdout=1` | Userspace `cgroup.freeze` runs asynchronously after ring-buffer drain; `/bin/cat` read and exited first (`trace.rs:323-339`) |
| Relative `openat` | `cd $WORK && /bin/cat secret_canary.txt` | `rc=0`, `leaked_stdout=1`, no freeze | Probe reads raw userspace path without `dirfd`/CWD; `normalize_path` uses tracer CWD (`policy.rs:423-460`) |
| Path >192 bytes | ~226-byte path (`--freeze-on-policy`) | `rc=0`, `leaked_stdout=1`, no freeze | `MAX_PATH_LEN = 192` (`ebpf-common/src/lib.rs:3`); `match_freeze_trigger` ignores `truncated` and `read_err` (`trace.rs:184-205`). Sensor emits `payload.truncated` (`sensor/src/lib.rs:289,301`), not `path_truncated` (live boolean count not asserted during probe). |
| Privilege drop | `sudo env -u SUDO_UID -u SUDO_GID infranerv trace -- /usr/bin/id` | `uid=0(root) gid=0(root)` | `resolve_sudo_ids` returns `None` when `SUDO_UID`/`SUDO_GID` are absent, invalid, or `0`; full parent `envp` inherited (`trace.rs:416-472`) |
| Ringbuf saturation | 50k `open("/dev/null")` burst | `events=17455`, `dropped=32579`, `rc=0`, `session verify` `VALID` | `RING_BUF_BYTES = 4 MiB` saturates cleanly with accurate drop counter (`telemetry.events_dropped`), but drops do not fail `--strict` or trigger containment |
| Network containment | `--landlock-block-tcp` | `TCP=BLOCKED (EACCES)`, `UDP=SENT_OK` | Landlock ABI v4+ enforces TCP `bind`/`connect` only; UDP, raw sockets, `AF_UNIX`, and `io_uring` remain open (`landlock.rs:169-193`) |
| Hash chain | Offline envelope rewrite (`payload.hook_event`) | `FORGED_VERIFY_RC=0`, `VALID` (`CHAIN_ALGO_MATCH=True`) | `SessionChainer` uses unkeyed `SHA256(prev_hash || RFC8785(event))` from `[0u8; 32]` (`chain.rs:10-57`); `chain_prev`/`chain_hash` serialize at top level |

Additionally, static review identified three unprobed gaps in `crates/infranerv-ebpf/src/main.rs`:
- Exact leaf matching on `TARGET_CGROUPS` misses nested child cgroups.
- `raw_syscalls/sys_enter` hardcodes x86_64 `SYS_OPENAT` (257) and `SYS_OPENAT2` (437), omitting `open`/`creat`, compat syscalls, `io_uring`, `sendto`/`sendmsg`, and `sys_exit` return codes.
- `AF_UNIX` uses `bpf_probe_read_user_str_bytes`, truncating abstract sockets at the leading `\0`.

## Decisions

1. **Privilege Drop & Child Hygiene (Fail-Closed):**
   - `infranerv trace` must refuse to execute a target process as UID/GID 0 unless an explicit opt-in flag (`--allow-root` or keeping/renaming `--keep-root`) is supplied. Missing `SUDO_UID`/`SUDO_GID` must fail closed (exit `125`) instead of silently inheriting root.
   - Set `PR_SET_NO_NEW_PRIVS` unconditionally in `child_entry` before `execve`, not only when Landlock is enabled (`landlock.rs:411`).
   - Replace full root `envp` inheritance with an explicit safe allowlist (e.g., `PATH`, `LANG`, `LC_*`, `TERM`, `HOME` for target user, `INFRANERV_SESSION_ID`).

2. **Separate Prevention From Post-Hoc Containment:**
   - Userspace `cgroup.freeze` is classified strictly as **post-hoc containment / blast-radius reduction**, never as synchronous read/exfil prevention.
   - Synchronous prevention relies on kernel-enforced pre-`execve` controls: Landlock (FS + TCP ABI v4+) paired with `seccomp-bpf` covering non-TCP network and escape surfaces (UDP/raw/`AF_UNIX` where disallowed by policy, plus `io_uring_*` syscalls).

3. **Fail-Closed Sensor & Drop Accounting:**
   - In containment mode (`--freeze-on-policy`), `payload.truncated == true` on `file.open` / `proc.exec` freezes fail-closed.
   - `payload.read_err == true` is counted and warned on stderr by default, and gated behind opt-in `--freeze-on-read-err` until PR 5 resolves paths via `sys_exit` / `bpf_d_path`: live testing showed non-sleepable `bpf_probe_read_user_str_bytes` deterministically hits `-EFAULT` on glibc's `/usr/lib/locale/locale-archive` `openat` inside benign `/usr/bin/grep`.
   - Add explicit policy behavior for `telemetry.events_dropped > 0` (fail `--strict` with a dedicated non-zero status; optional freeze trigger for ring-buffer exhaustion attacks).
   - Roadmap kernel-side path visibility to BPF LSM / `bpf_d_path` (fixing symlink TOCTOU, relative `dirfd` resolution, and 192-byte truncation), nested cgroup ancestry checks, `sendto`/`sendmsg` telemetry, `sys_exit` status correlation, and leading-`\0` abstract `AF_UNIX` formatting.

4. **Redaction & Policy Parser Hardening (`infranerv-protocol`):**
   - Replace raw `"sk-"` substring checks with boundary-aware credential rules covering Bearer/JWT tokens, URI userinfo credentials (`scheme://user:pass@`), common secret assignments (`API_KEY=`, `TOKEN=`, `SECRET=`, `PASSWORD=`), and bounded percent-decoded text without matching benign identifiers like `task-123`, `disk-0`, or `risk-free`.
   - Expand `match_declared_string` tokenization to break on shell/code delimiters (`(`, `)`, `[`, `]`, `<`, `>`, `{`, `}`, `:`, `=`, `$`, quotes, whitespace).
   - Apply bounded iterative percent-decoding (max 3 passes) and recognize loopback IP authorities (`localhost`, `127.0.0.1`, `[::1]`) in `extract_file_uri_path`.

5. **Log Integrity Guarantees (`infranerv-protocol::chain`):**
   - Explicitly document the unkeyed SHA-256 chain as **corruption and intra-stream ordering verification** only—not resistance to offline forgery or tail truncation by an adversary with write access to the log.
   - Add optional keyed authentication (HMAC-SHA256 or Ed25519 key held outside the traced child) plus a signed end-of-stream manifest (`session_id`, `event_count`, `dropped_total`, `head_sha256`) validated by `infranerv session verify`. **Implementation status:** Sprint 2 PR #7 (`0c8a407`) shipped HMAC-SHA256 + `infranerv.session-manifest/1` for local tamper checks; per `D6` and `ADR-0015`, Sprint 3A adds asymmetric Ed25519/DSSE signing for public offline verification (keeping HMAC optional/local-only).

## Consequences & Phased Delivery Order

1. **PR 1 — `fix/sprint2-fail-closed-root-and-drops` (merged: PR #4, `f701d29`):** Refuse silent UID 0, unconditional `PR_SET_NO_NEW_PRIVS`, scrubbed child `envp`, fail-closed `truncated`/`read_err` containment handling, and `--strict` failure on `telemetry.events_dropped > 0`.
2. **PR 2 — `fix/sprint2-redactor-and-policy-parser` (merged: PR #5, `4d38740`):** Boundary-aware `BaselineRedactor` and hardened `policy.rs` parser with regression tests for every Batch 7 & Batch 8 `FALSE_POS` / `BYPASS` case.
3. **PR 3 — `feat/sprint2-seccomp-boundary` (merged: PR #6, `bcca84a`):** Pre-`execve` `seccomp-bpf` filter closing UDP/raw/`io_uring` gaps under strict network policies.
4. **PR 4 — `feat/sprint2-signed-chain-manifest` (merged: PR #7, `0c8a407`; followed by PR #8 `b3ec515` portability and PR #9 `854a3d7` `--freeze-on-read-err` UX):** Optional keyed signing and signed end-of-stream manifest checked by `session verify`.
5. **PR 5 — `feat/sprint2-ebpf-lsm-paths` (deferred to Sprint 3A; add `sys_exit` fallback for kernels without BPF LSM):** Kernel `d_path`/LSM path resolution, nested cgroup coverage, abstract `AF_UNIX`, and `sys_exit` return codes.
6. **PR 6 — `feat/sprint2-adversarial-ci-smoke` (pending — Sprint 3A):** Automated smoke runner asserting containment, redaction, policy, and drop guarantees on each release.

## Non-Goals

- Unprivileged tracing of arbitrary host processes without kernel capabilities/LSM support.
- Preventing kernel-compromise or root-level tampering inside the same host trust domain without external key storage / remote attestation.
