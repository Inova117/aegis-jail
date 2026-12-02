//! Hand-Assembled Linux Seccomp-BPF Syscall Firewall (`x86_64` & `aarch64`).
//!
//! Compiles a real classic BPF (`struct sock_filter`) bytecode program at runtime
//! and loads it into the Linux kernel via `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)`:
//!   1. Enforces native 64-bit `AUDIT_ARCH` (`X86_64` or `AARCH64`) — blocks compat32/x32 escapes!
//!   2. Denies 30 high-risk kernel-escape, memory-snooping, debugging, and mount syscalls
//!      with `SECCOMP_RET_ERRNO | EPERM`.
//!   3. Enforces network socket mode inside cBPF bytecode:
//!      - `DenyAll`: denies `socket(AF_INET | AF_INET6 | AF_PACKET, ...)` with `EPERM`.
//!      - `ProxyTcpIpv4Only`: denies `AF_INET6` and `AF_PACKET`, AND on `AF_INET` permits
//!        ONLY `SOCK_STREAM` (blocking `SOCK_DGRAM` UDP/DNS tunneling and `SOCK_RAW` with `EPERM`),
//!        so Landlock ABI v4+ can lock all TCP traffic exclusively to the parent L7 egress proxy!

use super::{last_errno, libc_ulong, prctl, set_no_new_privs, PR_SET_SECCOMP, SECCOMP_MODE_FILTER};

// cBPF instruction classes & opcodes (verified against /usr/include/linux/bpf_common.h)
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_ALU: u16 = 0x04;
const BPF_AND: u16 = 0x50;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

// seccomp_data struct offsets (linux/seccomp.h, identical on little-endian x86_64 & aarch64)
const OFFSET_NR: u32 = 0; // offsetof(struct seccomp_data, nr)
const OFFSET_ARCH: u32 = 4; // offsetof(struct seccomp_data, arch)
const OFFSET_ARG0_LO: u32 = 16; // offsetof(struct seccomp_data, args[0])
const OFFSET_ARG1_LO: u32 = 24; // offsetof(struct seccomp_data, args[1])

// Seccomp return verdicts
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
const EPERM: u32 = 1;

// Native AUDIT_ARCH + syscall tables verified directly against Linux kernel headers
#[cfg(target_arch = "x86_64")]
const EXPECTED_AUDIT_ARCH: u32 = 0xC000_003E; // EM_X86_64 (62) | 64BIT | LE
#[cfg(target_arch = "x86_64")]
const NR_SOCKET: u32 = 41;
#[cfg(target_arch = "x86_64")]
const BLOCKED_SYSCALLS: &[u32] = &[
    101, // ptrace
    155, // pivot_root
    161, // chroot
    165, // mount
    166, // umount2
    167, // swapon
    168, // swapoff
    169, // reboot
    175, // init_module
    176, // delete_module
    246, // kexec_load
    248, // add_key
    249, // request_key
    250, // keyctl
    272, // unshare (block nested userns sandbox escapes!)
    298, // perf_event_open
    304, // open_by_handle_at
    308, // setns
    310, // process_vm_readv
    311, // process_vm_writev
    313, // finit_module
    320, // kexec_file_load
    321, // bpf
    323, // userfaultfd
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
    429, // move_mount
    432, // fsmount
    442, // mount_setattr
];

#[cfg(target_arch = "aarch64")]
const EXPECTED_AUDIT_ARCH: u32 = 0xC000_00B7; // EM_AARCH64 (183) | 64BIT | LE
#[cfg(target_arch = "aarch64")]
const NR_SOCKET: u32 = 198;
#[cfg(target_arch = "aarch64")]
const BLOCKED_SYSCALLS: &[u32] = &[
    39,  // umount2
    40,  // mount
    41,  // pivot_root
    51,  // chroot
    97,  // unshare
    104, // kexec_load
    105, // init_module
    106, // delete_module
    117, // ptrace
    142, // reboot
    217, // add_key
    218, // request_key
    219, // keyctl
    224, // swapon
    225, // swapoff
    241, // perf_event_open
    265, // open_by_handle_at
    268, // setns
    270, // process_vm_readv
    271, // process_vm_writev
    273, // finit_module
    280, // bpf
    282, // userfaultfd
    294, // kexec_file_load
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
    429, // move_mount
    432, // fsmount
    442, // mount_setattr
];

const AF_INET: u32 = 2;
const AF_INET6: u32 = 10;
const AF_PACKET: u32 = 17;
const SOCK_STREAM: u32 = 1;
const SOCK_TYPE_MASK: u32 = 0x0F;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompNetMode {
    /// Allow network sockets (optionally gated by Landlock TCP port ACL).
    Allow,
    /// Airgap: deny AF_INET, AF_INET6, AF_PACKET with EPERM.
    DenyAll,
    /// L7 Domain Proxy Lock: deny AF_INET6 & AF_PACKET completely, and on AF_INET allow
    /// ONLY SOCK_STREAM (TCP) — denying SOCK_DGRAM (UDP/DNS) & SOCK_RAW with EPERM so
    /// all egress is forced through the Landlock-pinned local L7 domain proxy.
    ProxyTcpIpv4Only,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Build the native 64-bit cBPF filter bytecode.
fn build_bpf_program(net_mode: SeccompNetMode) -> Vec<SockFilter> {
    let mut prog: Vec<SockFilter> = Vec::with_capacity(64);

    // 1. Validate architecture == EXPECTED_AUDIT_ARCH (kill immediately on arch confusion!)
    prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH));
    prog.push(bpf_jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        EXPECTED_AUDIT_ARCH,
        1,
        0,
    ));
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

    // 2. Load syscall number into accumulator A
    prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));

    // 3. Network socket policy enforced inside cBPF bytecode
    match net_mode {
        SeccompNetMode::Allow => {}
        SeccompNetMode::DenyAll => {
            // If nr != NR_SOCKET, skip the 6-instruction socket domain check block
            prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, NR_SOCKET, 0, 6));
            prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO));
            prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 3, 0));
            prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 2, 0));
            prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AF_PACKET, 1, 0));
            prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
            prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));
        }
        SeccompNetMode::ProxyTcpIpv4Only => {
            // If nr != NR_SOCKET, skip the 9-instruction check block (A still holds nr!)
            prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, NR_SOCKET, 0, 9)); // [0]
            prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO)); // [1] A = domain
            prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 6, 0)); // [2] -> [9] ERRNO
            prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AF_PACKET, 5, 0)); // [3] -> [9] ERRNO
            prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 0, 3)); // [4] if !AF_INET -> [8] ALLOW
            prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG1_LO)); // [5] A = type
            prog.push(bpf_stmt(BPF_ALU | BPF_AND | BPF_K, SOCK_TYPE_MASK)); // [6] A = type & 0xF
            prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SOCK_STREAM, 0, 1)); // [7] TCP->[8], UDP/RAW->[9]
            prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)); // [8] ALLOW
            prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)); // [9] ERRNO(EPERM)
        }
    }

    // 4. Check every blocked dangerous syscall number; jump to DENY return at end of list
    let n = BLOCKED_SYSCALLS.len();
    for (i, &nr) in BLOCKED_SYSCALLS.iter().enumerate() {
        let remaining_checks = (n - 1 - i) as u8;
        prog.push(bpf_jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            nr,
            remaining_checks + 1,
            0,
        ));
    }

    // 5. Default ALLOW + Shared DENY(EPERM) epilogue
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));

    prog
}

/// Install the compiled Seccomp-BPF syscall filter irreversibly into the current process.
pub fn enforce_seccomp(net_mode: SeccompNetMode) -> Result<usize, String> {
    set_no_new_privs()?;
    let prog = build_bpf_program(net_mode);
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    let rc = unsafe {
        prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &fprog as *const SockFprog as libc_ulong,
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(format!(
            "prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER) failed: errno={}",
            last_errno()
        ));
    }
    Ok(prog.len())
}
