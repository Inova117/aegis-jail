//! Cross-Platform Kernel Resource Limits (`setrlimit`) & Anti-Core-Dump Hardening.
//!
//! Hardens the sandboxed process against fork bombs, memory exhaustion, CPU DoS,
//! core-dump credential leakage, and (on Linux) `/proc/<pid>/mem` snooping via `PR_SET_DUMPABLE=0`.

use std::ffi::c_int;

use super::last_errno;
#[cfg(target_os = "linux")]
use super::{prctl, PR_SET_DUMPABLE};

const RLIMIT_CPU: c_int = 0;
const RLIMIT_FSIZE: c_int = 1;
const RLIMIT_CORE: c_int = 4;

#[cfg(target_os = "linux")]
const RLIMIT_NPROC: c_int = 6;
#[cfg(target_os = "linux")]
const RLIMIT_AS: c_int = 9;

#[cfg(target_os = "macos")]
const RLIMIT_AS: c_int = 5;
#[cfg(target_os = "macos")]
const RLIMIT_NPROC: c_int = 7;

#[repr(C)]
struct RLimit {
    rlim_cur: u64,
    rlim_max: u64,
}

extern "C" {
    fn setrlimit(resource: c_int, rlim: *const RLimit) -> c_int;
}

fn apply_limit(resource: c_int, value: u64) -> Result<(), String> {
    let lim = RLimit {
        rlim_cur: value,
        rlim_max: value,
    };
    let rc = unsafe { setrlimit(resource, &lim) };
    if rc != 0 {
        return Err(format!(
            "setrlimit({}) failed: errno={}",
            resource,
            last_errno()
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Default)]
pub struct ResourceLimits {
    pub max_mem_mb: Option<u64>,
    pub max_procs: Option<u64>,
    pub max_cpu_sec: Option<u64>,
    pub max_fsize_mb: Option<u64>,
}

/// Enforce non-dumpable process state (`RLIMIT_CORE=0`, plus `PR_SET_DUMPABLE=0` on Linux) + quotas.
pub fn enforce_rlimits(limits: &ResourceLimits) -> Result<(), String> {
    // Always disable core dumps so process secrets cannot be written to disk
    apply_limit(RLIMIT_CORE, 0)?;

    #[cfg(target_os = "linux")]
    {
        let rc = unsafe { prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc != 0 {
            return Err(format!(
                "prctl(PR_SET_DUMPABLE, 0) failed: errno={}",
                last_errno()
            ));
        }
    }

    if let Some(mb) = limits.max_mem_mb {
        apply_limit(RLIMIT_AS, mb.saturating_mul(1024 * 1024))?;
    }
    if let Some(procs) = limits.max_procs {
        apply_limit(RLIMIT_NPROC, procs)?;
    }
    if let Some(cpu) = limits.max_cpu_sec {
        apply_limit(RLIMIT_CPU, cpu)?;
    }
    if let Some(fsize_mb) = limits.max_fsize_mb {
        apply_limit(RLIMIT_FSIZE, fsize_mb.saturating_mul(1024 * 1024))?;
    }
    Ok(())
}
