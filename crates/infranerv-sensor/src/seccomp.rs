use thiserror::Error;

/// Target Linux syscall ABI architecture for classic BPF seccomp filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetArch {
    X86_64,
    Aarch64,
}

impl TargetArch {
    /// Returns the host architecture if supported by the seccomp-bpf builder.
    #[must_use]
    pub const fn current() -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        {
            Some(Self::X86_64)
        }
        #[cfg(target_arch = "aarch64")]
        {
            Some(Self::Aarch64)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            None
        }
    }
}

/// Configuration for the pre-`execve` classic BPF seccomp filter applied to traced children.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeccompConfig {
    /// Block `io_uring_setup`, `io_uring_enter`, and `io_uring_register` with `EPERM`.
    pub block_io_uring: bool,
    /// Restrict `AF_INET`/`AF_INET6` sockets to TCP (`SOCK_STREAM` + protocol `0` or `IPPROTO_TCP`),
    /// block non-TCP/non-UNIX socket domains (UDP, raw, `AF_PACKET`, etc.), and also block `io_uring_*`.
    pub block_non_tcp_sockets: bool,
    /// Block `AF_UNIX` in `socket()` and `socketpair()` with `EPERM`.
    pub block_unix_sockets: bool,
}

impl SeccompConfig {
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.block_io_uring || self.block_non_tcp_sockets || self.block_unix_sockets
    }

    #[must_use]
    pub const fn effective_block_io_uring(&self) -> bool {
        self.block_io_uring || self.block_non_tcp_sockets
    }
}

#[derive(Debug, Error)]
pub enum SeccompError {
    #[error("seccomp-bpf filter is currently only implemented for x86_64 and aarch64")]
    UnsupportedArch,
    #[error("seccomp-bpf jump offset out of range ({dist})")]
    JumpOutOfRange { dist: usize },
    #[error("seccomp-bpf filter exceeds BPF_MAXINSNS ({len} > 4096)")]
    FilterTooLarge { len: usize },
}

/// Linux UAPI `struct sock_filter`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Linux UAPI `struct sock_fprog`.
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_ALU_AND_K: u16 = 0x54;
const BPF_JMP_JA: u16 = 0x05;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JSET_K: u16 = 0x45;
const BPF_RET_K: u16 = 0x06;

const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

const BPF_MAXINSNS: usize = 4096;

const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARG0: u32 = 16;
const OFFSET_ARG1: u32 = 24;
const OFFSET_ARG2: u32 = 32;

const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const SOCK_TYPE_MASK: u32 = 0x0F;
const AF_UNIX: u32 = 1;
const AF_INET: u32 = 2;
const AF_INET6: u32 = 10;
const SOCK_STREAM: u32 = 1;
const IPPROTO_TCP: u32 = 6;

const EPERM_VAL: u32 = 1;

#[derive(Debug, Clone, Copy)]
struct ArchSyscalls {
    audit_arch: u32,
    reject_x32_bit: bool,
    sys_socket: u32,
    sys_socketpair: u32,
    sys_io_uring_setup: u32,
    sys_io_uring_enter: u32,
    sys_io_uring_register: u32,
}

impl ArchSyscalls {
    const fn for_arch(arch: TargetArch) -> Self {
        match arch {
            TargetArch::X86_64 => Self {
                audit_arch: 0xC000_003E,
                reject_x32_bit: true,
                sys_socket: 41,
                sys_socketpair: 53,
                sys_io_uring_setup: 425,
                sys_io_uring_enter: 426,
                sys_io_uring_register: 427,
            },
            TargetArch::Aarch64 => Self {
                audit_arch: 0xC000_00B7,
                reject_x32_bit: false,
                sys_socket: 198,
                sys_socketpair: 199,
                sys_io_uring_setup: 425,
                sys_io_uring_enter: 426,
                sys_io_uring_register: 427,
            },
        }
    }
}

enum Patch {
    Jt(usize),
    Jf(usize),
    Ja(usize),
}

#[derive(Default)]
struct BpfBuilder {
    insns: Vec<SockFilter>,
}

impl BpfBuilder {
    fn emit(&mut self, code: u16, jt: u8, jf: u8, k: u32) -> usize {
        let idx = self.insns.len();
        self.insns.push(SockFilter { code, jt, jf, k });
        idx
    }

    fn label(&self) -> usize {
        self.insns.len()
    }

    fn emit_jeq(&mut self, k: u32) -> Patch {
        Patch::Jt(self.emit(BPF_JMP_JEQ_K, 0, 0, k))
    }

    fn emit_jne(&mut self, k: u32) -> Patch {
        Patch::Jf(self.emit(BPF_JMP_JEQ_K, 0, 0, k))
    }

    fn emit_jset(&mut self, k: u32) -> Patch {
        Patch::Jt(self.emit(BPF_JMP_JSET_K, 0, 0, k))
    }

    fn emit_ja(&mut self) -> Patch {
        Patch::Ja(self.emit(BPF_JMP_JA, 0, 0, 0))
    }

    fn patch(&mut self, p: Patch, target: usize) -> Result<(), SeccompError> {
        let idx = match p {
            Patch::Jt(i) | Patch::Jf(i) | Patch::Ja(i) => i,
        };
        let dist = target
            .checked_sub(idx + 1)
            .ok_or(SeccompError::JumpOutOfRange { dist: 0 })?;
        match p {
            Patch::Jt(i) => {
                self.insns[i].jt =
                    u8::try_from(dist).map_err(|_| SeccompError::JumpOutOfRange { dist })?;
            }
            Patch::Jf(i) => {
                self.insns[i].jf =
                    u8::try_from(dist).map_err(|_| SeccompError::JumpOutOfRange { dist })?;
            }
            Patch::Ja(i) => {
                self.insns[i].k =
                    u32::try_from(dist).map_err(|_| SeccompError::JumpOutOfRange { dist })?;
            }
        }
        Ok(())
    }
}

/// Compiles `cfg` into a classic BPF seccomp filter for `arch`.
/// Returns `Ok(None)` when no seccomp restriction is enabled.
pub fn build_filter_for_arch(
    cfg: &SeccompConfig,
    arch: TargetArch,
) -> Result<Option<Vec<SockFilter>>, SeccompError> {
    if !cfg.is_active() {
        return Ok(None);
    }

    let abi = ArchSyscalls::for_arch(arch);
    let mut b = BpfBuilder::default();
    let mut allow_patches = Vec::new();
    let mut deny_patches = Vec::new();

    // 1. Require native syscall ABI.
    b.emit(BPF_LD_W_ABS, 0, 0, OFFSET_ARCH);
    deny_patches.push(b.emit_jne(abi.audit_arch));

    // 2. Load syscall number (and deny x32 ABI syscalls on x86_64).
    b.emit(BPF_LD_W_ABS, 0, 0, OFFSET_NR);
    if abi.reject_x32_bit {
        deny_patches.push(b.emit_jset(X32_SYSCALL_BIT));
    }

    // 3. Deny io_uring_* syscalls so async ops cannot bypass syscall-entry probes or socket rules.
    if cfg.effective_block_io_uring() {
        for nr in [
            abi.sys_io_uring_setup,
            abi.sys_io_uring_enter,
            abi.sys_io_uring_register,
        ] {
            deny_patches.push(b.emit_jeq(nr));
        }
    }

    // 4. Restrict socket(domain, type, protocol).
    if cfg.block_non_tcp_sockets || cfg.block_unix_sockets {
        let after_socket = b.emit_jne(abi.sys_socket);
        b.emit(BPF_LD_W_ABS, 0, 0, OFFSET_ARG0);
        if cfg.block_unix_sockets {
            deny_patches.push(b.emit_jeq(AF_UNIX));
        } else {
            allow_patches.push(b.emit_jeq(AF_UNIX));
        }
        if cfg.block_non_tcp_sockets {
            let check_tcp_inet = b.emit_jeq(AF_INET);
            let check_tcp_inet6 = b.emit_jeq(AF_INET6);
            deny_patches.push(b.emit_ja());

            let tcp_check = b.label();
            b.patch(check_tcp_inet, tcp_check)?;
            b.patch(check_tcp_inet6, tcp_check)?;

            b.emit(BPF_LD_W_ABS, 0, 0, OFFSET_ARG1);
            b.emit(BPF_ALU_AND_K, 0, 0, SOCK_TYPE_MASK);
            deny_patches.push(b.emit_jne(SOCK_STREAM));

            b.emit(BPF_LD_W_ABS, 0, 0, OFFSET_ARG2);
            allow_patches.push(b.emit_jeq(0));
            allow_patches.push(b.emit_jeq(IPPROTO_TCP));
            deny_patches.push(b.emit_ja());
        } else {
            allow_patches.push(b.emit_ja());
        }
        let after_socket_lbl = b.label();
        b.patch(after_socket, after_socket_lbl)?;
    }

    // 5. Restrict socketpair(domain, type, protocol, sv); A still holds `nr` from `after_socket`.
    if cfg.block_non_tcp_sockets || cfg.block_unix_sockets {
        let after_sp = b.emit_jne(abi.sys_socketpair);
        b.emit(BPF_LD_W_ABS, 0, 0, OFFSET_ARG0);
        if cfg.block_unix_sockets {
            deny_patches.push(b.emit_jeq(AF_UNIX));
        } else {
            allow_patches.push(b.emit_jeq(AF_UNIX));
        }
        if cfg.block_non_tcp_sockets {
            deny_patches.push(b.emit_ja());
        } else {
            allow_patches.push(b.emit_ja());
        }
        let after_sp_lbl = b.label();
        b.patch(after_sp, after_sp_lbl)?;
    }

    let allow_lbl = b.label();
    b.emit(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW);

    let deny_lbl = b.label();
    let eperm = u32::try_from(libc::EPERM).unwrap_or(EPERM_VAL) & 0xffff;
    b.emit(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | eperm);

    for p in allow_patches {
        b.patch(p, allow_lbl)?;
    }
    for p in deny_patches {
        b.patch(p, deny_lbl)?;
    }

    if b.insns.len() > BPF_MAXINSNS {
        return Err(SeccompError::FilterTooLarge { len: b.insns.len() });
    }
    Ok(Some(b.insns))
}

/// Compiles `cfg` into a classic BPF seccomp filter for the host architecture.
/// Returns `Ok(None)` when no seccomp restriction is enabled.
pub fn build_filter(cfg: &SeccompConfig) -> Result<Option<Vec<SockFilter>>, SeccompError> {
    if !cfg.is_active() {
        return Ok(None);
    }
    let Some(arch) = TargetArch::current() else {
        return Err(SeccompError::UnsupportedArch);
    };
    build_filter_for_arch(cfg, arch)
}

/// Installs a precompiled seccomp-bpf filter on the calling process.
///
/// # Safety
/// Async-signal-safe: executes only `prctl(PR_SET_SECCOMP, ...)` and reads errno.
/// Caller must ensure `filter_ptr` references `filter_len` initialized `SockFilter` entries
/// and that `PR_SET_NO_NEW_PRIVS` has already been enabled.
pub unsafe fn apply_seccomp_in_child(
    filter_ptr: *const SockFilter,
    filter_len: usize,
) -> Result<(), libc::c_int> {
    let Ok(len) = u16::try_from(filter_len) else {
        return Err(libc::EINVAL);
    };
    let prog = SockFprog {
        len,
        filter: filter_ptr,
    };
    // SAFETY: `prog` lives on the stack for the duration of `prctl`, and `filter_ptr`
    // references `len` initialized `SockFilter` instructions owned by the parent.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            (&raw const prog) as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc != 0 {
        // SAFETY: `__errno_location` returns the calling thread's errno slot.
        return Err(unsafe { *libc::__errno_location() });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_cbpf(insns: &[SockFilter], arch: u32, nr: u32, args: [u64; 3]) -> u32 {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_le_bytes());
        data[4..8].copy_from_slice(&arch.to_le_bytes());
        data[16..24].copy_from_slice(&args[0].to_le_bytes());
        data[24..32].copy_from_slice(&args[1].to_le_bytes());
        data[32..40].copy_from_slice(&args[2].to_le_bytes());

        let mut pc = 0usize;
        let mut a = 0u32;
        loop {
            let insn = insns[pc];
            pc += 1;
            match insn.code {
                BPF_LD_W_ABS => {
                    let off = insn.k as usize;
                    a = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
                }
                BPF_ALU_AND_K => a &= insn.k,
                BPF_JMP_JA => pc += insn.k as usize,
                BPF_JMP_JEQ_K => pc += usize::from(if a == insn.k { insn.jt } else { insn.jf }),
                BPF_JMP_JSET_K => {
                    pc += usize::from(if (a & insn.k) != 0 { insn.jt } else { insn.jf });
                }
                BPF_RET_K => return insn.k,
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
    }

    #[test]
    fn uapi_struct_sizes_match_linux_kernel_abi() {
        assert_eq!(std::mem::size_of::<SockFilter>(), 8);
        assert_eq!(std::mem::size_of::<SockFprog>(), 16);
    }

    #[test]
    fn inactive_config_returns_none() {
        assert!(build_filter(&SeccompConfig::default()).unwrap().is_none());
    }

    #[test]
    fn cross_arch_filters_enforce_rules_on_x86_64_and_aarch64() {
        let eperm_ret = SECCOMP_RET_ERRNO | (u32::try_from(libc::EPERM).unwrap() & 0xffff);
        let cfg = SeccompConfig {
            block_io_uring: false,
            block_non_tcp_sockets: true,
            block_unix_sockets: true,
        };
        for arch in [TargetArch::X86_64, TargetArch::Aarch64] {
            let abi = ArchSyscalls::for_arch(arch);
            let f = build_filter_for_arch(&cfg, arch).unwrap().unwrap();
            let wrong_arch = match arch {
                TargetArch::X86_64 => ArchSyscalls::for_arch(TargetArch::Aarch64).audit_arch,
                TargetArch::Aarch64 => ArchSyscalls::for_arch(TargetArch::X86_64).audit_arch,
            };
            assert_eq!(eval_cbpf(&f, wrong_arch, abi.sys_socket, [0; 3]), eperm_ret);
            if abi.reject_x32_bit {
                assert_eq!(
                    eval_cbpf(&f, abi.audit_arch, abi.sys_socket | X32_SYSCALL_BIT, [0; 3]),
                    eperm_ret
                );
            }
            assert_eq!(
                eval_cbpf(
                    &f,
                    abi.audit_arch,
                    abi.sys_socket,
                    [u64::from(AF_INET), u64::from(SOCK_STREAM) | 0o200_0000, 0]
                ),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_cbpf(
                    &f,
                    abi.audit_arch,
                    abi.sys_socket,
                    [
                        u64::from(AF_INET6),
                        u64::from(SOCK_STREAM),
                        u64::from(IPPROTO_TCP)
                    ]
                ),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_cbpf(
                    &f,
                    abi.audit_arch,
                    abi.sys_socket,
                    [u64::from(AF_INET), 2, 0]
                ),
                eperm_ret
            );
            assert_eq!(
                eval_cbpf(
                    &f,
                    abi.audit_arch,
                    abi.sys_socket,
                    [u64::from(AF_UNIX), u64::from(SOCK_STREAM), 0]
                ),
                eperm_ret
            );
            assert_eq!(
                eval_cbpf(
                    &f,
                    abi.audit_arch,
                    abi.sys_socketpair,
                    [u64::from(AF_UNIX), u64::from(SOCK_STREAM), 0]
                ),
                eperm_ret
            );
            assert_eq!(
                eval_cbpf(&f, abi.audit_arch, abi.sys_io_uring_setup, [1, 0, 0]),
                eperm_ret
            );
            assert_eq!(
                eval_cbpf(&f, abi.audit_arch, 257, [0; 3]),
                SECCOMP_RET_ALLOW
            );
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn unprivileged_child_enforces_strict_net_and_io_uring_block() {
        let native_abi = ArchSyscalls::for_arch(TargetArch::current().unwrap());
        let run_probe = |cfg: &SeccompConfig| -> (i32, i32, i32, i32, i32) {
            let filter = build_filter(cfg).unwrap().expect("active filter");
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: `fds` is a valid 2-element array.
            assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
            // SAFETY: fork in test child; child performs only libc syscalls and `_exit`.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0);
            if pid == 0 {
                unsafe {
                    libc::close(fds[0]);
                    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                        libc::_exit(10);
                    }
                    if apply_seccomp_in_child(filter.as_ptr(), filter.len()).is_err() {
                        libc::_exit(11);
                    }
                    let check_fd = |fd: libc::c_int| -> i32 {
                        if fd >= 0 {
                            libc::close(fd);
                            0
                        } else {
                            *libc::__errno_location()
                        }
                    };
                    let tcp_rc = check_fd(libc::socket(
                        libc::AF_INET,
                        libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                        0,
                    ));
                    let udp_rc = check_fd(libc::socket(
                        libc::AF_INET,
                        libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                        0,
                    ));
                    let raw_rc = check_fd(libc::socket(
                        libc::AF_INET,
                        libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                        libc::IPPROTO_ICMP,
                    ));
                    let unix_rc = check_fd(libc::socket(
                        libc::AF_UNIX,
                        libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                        0,
                    ));
                    let ur_ret = libc::syscall(
                        libc::c_long::from(native_abi.sys_io_uring_setup),
                        1u32,
                        std::ptr::null_mut::<libc::c_void>(),
                    );
                    let ur_rc = if ur_ret == 0 {
                        0
                    } else {
                        *libc::__errno_location()
                    };
                    let out = [tcp_rc, udp_rc, raw_rc, unix_rc, ur_rc];
                    let bytes = out.map(i32::to_ne_bytes);
                    let flat = bytes.as_flattened();
                    let _ = libc::write(fds[1], flat.as_ptr().cast::<libc::c_void>(), flat.len());
                    libc::close(fds[1]);
                    libc::_exit(0);
                }
            }
            unsafe { libc::close(fds[1]) };
            let mut buf = [0u8; 20];
            let mut read_n = 0usize;
            while read_n < buf.len() {
                let n = unsafe {
                    libc::read(
                        fds[0],
                        buf[read_n..].as_mut_ptr().cast::<libc::c_void>(),
                        buf.len() - read_n,
                    )
                };
                assert!(n > 0);
                read_n += n as usize;
            }
            unsafe { libc::close(fds[0]) };
            let mut status = 0;
            assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
            assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
            let rd = |idx: usize| -> i32 {
                i32::from_ne_bytes(buf[idx * 4..(idx + 1) * 4].try_into().unwrap())
            };
            (rd(0), rd(1), rd(2), rd(3), rd(4))
        };

        let strict_net = SeccompConfig {
            block_io_uring: false,
            block_non_tcp_sockets: true,
            block_unix_sockets: false,
        };
        let (tcp, udp, raw, unix, uring) = run_probe(&strict_net);
        assert_eq!(tcp, 0, "TCP socket creation should stay allowed");
        assert_eq!(udp, libc::EPERM, "UDP socket must be blocked with EPERM");
        assert_eq!(raw, libc::EPERM, "RAW socket must be blocked with EPERM");
        assert_eq!(unix, 0, "AF_UNIX should stay allowed without block_unix");
        assert_eq!(
            uring,
            libc::EPERM,
            "io_uring_setup must be blocked with EPERM"
        );

        let block_unix = SeccompConfig {
            block_io_uring: false,
            block_non_tcp_sockets: true,
            block_unix_sockets: true,
        };
        let (tcp2, udp2, _raw2, unix2, _uring2) = run_probe(&block_unix);
        assert_eq!(tcp2, 0);
        assert_eq!(udp2, libc::EPERM);
        assert_eq!(unix2, libc::EPERM, "AF_UNIX must be blocked with EPERM");
    }
}
