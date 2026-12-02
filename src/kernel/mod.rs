//! Cross-Platform Kernel Enforcement Primitives (Zero External Crates).
//!
//! - **Linux (`x86_64` & `aarch64`)**:
//!   - Landlock LSM (ABI v1–v8: Filesystem, TCP Ports, Abstract Unix Socket & Signal Scoping)
//!   - Seccomp-BPF (`AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64` + hand-assembled cBPF syscall filter)
//!   - Unprivileged User & Network Namespaces (`CLONE_NEWUSER | CLONE_NEWNET`)
//!   - Resource Limits & Anti-Memory-Dump (`setrlimit` + `PR_SET_DUMPABLE=0`)
//! - **macOS (`aarch64` Apple Silicon & `x86_64`)**:
//!   - Apple XNU Seatbelt (`Sandbox.kext` deny-by-default SBPL profile for FS + TCP/UDP lock)
//!   - Resource Limits & Anti-Core-Dump (`setrlimit` `RLIMIT_CORE=0`)

#[cfg(target_os = "linux")]
pub mod landlock;
pub mod macos_seatbelt;
#[cfg(target_os = "linux")]
pub mod namespaces;
pub mod rlimits;
#[cfg(target_os = "linux")]
pub mod seccomp;

use std::ffi::c_int;

#[cfg(target_os = "linux")]
use std::ffi::c_char;

#[cfg(target_os = "linux")]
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
    pub fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn unshare(flags: c_int) -> c_int;
    pub fn getuid() -> u32;
    pub fn getgid() -> u32;
}

#[cfg(target_os = "macos")]
extern "C" {
    pub fn __error() -> *mut c_int;
}

#[cfg(target_os = "linux")]
#[allow(non_camel_case_types)]
pub type libc_long = i64;
#[cfg(target_os = "linux")]
#[allow(non_camel_case_types)]
pub type libc_ulong = u64;

#[cfg(target_os = "linux")]
pub const PR_SET_DUMPABLE: c_int = 4;
#[cfg(target_os = "linux")]
pub const PR_SET_SECCOMP: c_int = 22;
#[cfg(target_os = "linux")]
pub const PR_SET_NO_NEW_PRIVS: c_int = 38;
#[cfg(target_os = "linux")]
pub const SECCOMP_MODE_FILTER: libc_ulong = 2;

#[cfg(target_os = "linux")]
pub fn last_errno() -> i32 {
    unsafe { *__errno_location() }
}

#[cfg(target_os = "macos")]
pub fn last_errno() -> i32 {
    unsafe { *__error() }
}

#[cfg(target_os = "linux")]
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
