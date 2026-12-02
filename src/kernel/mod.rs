//! Low-level Linux Kernel Enforcement Primitives (Zero External Crates).
//!
//! Direct Linux `x86_64` syscalls for:
//!   - Landlock LSM (ABI v1–v6+: Filesystem, TCP Ports, Abstract Unix Socket & Signal Scoping)
//!   - Seccomp-BPF (`AUDIT_ARCH_X86_64` verification + hand-assembled cBPF syscall filter)
//!   - Unprivileged User & Network Namespaces (`CLONE_NEWUSER | CLONE_NEWNET`)
//!   - Resource Limits & Anti-Memory-Dump (`setrlimit` + `PR_SET_DUMPABLE=0`)

pub mod landlock;
pub mod namespaces;
pub mod rlimits;
pub mod seccomp;

use std::ffi::c_int;

extern "C" {
    pub fn __errno_location() -> *mut c_int;
    pub fn syscall(num: libc_long, ...) -> libc_long;
    pub fn prctl(
        option: c_int,
        arg2: libc_ulong,
        arg3: libc_ulong,
        arg4: libc_ulong,
        arg5: libc_ulong,
    ) -> c_int;
    pub fn open(pathname: *const i8, flags: c_int, ...) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn unshare(flags: c_int) -> c_int;
    pub fn getuid() -> u32;
    pub fn getgid() -> u32;
}

#[allow(non_camel_case_types)]
pub type libc_long = i64;
#[allow(non_camel_case_types)]
pub type libc_ulong = u64;

pub const PR_SET_DUMPABLE: c_int = 4;
pub const PR_SET_SECCOMP: c_int = 22;
pub const PR_SET_NO_NEW_PRIVS: c_int = 38;
pub const SECCOMP_MODE_FILTER: libc_ulong = 2;

pub fn last_errno() -> i32 {
    unsafe { *__errno_location() }
}

pub fn set_no_new_privs() -> Result<(), String> {
    let rc = unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(format!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: errno={}",
            last_errno()
        ));
    }
    Ok(())
}
