//! Unprivileged Linux User & Network Namespace Isolation (`CLONE_NEWUSER | CLONE_NEWNET`).
//!
//! Creates a kernel-isolated empty network namespace (only `lo` down, ZERO external NICs,
//! ZERO routing table) WITHOUT requiring root privileges, then maps the calling UID/GID
//! cleanly via `/proc/self/uid_map` and `/proc/self/gid_map`.

use std::ffi::c_int;
use std::fs;

use super::{getgid, getuid, last_errno, unshare};

const CLONE_NEWUSER: c_int = 0x1000_0000;
const CLONE_NEWNET: c_int = 0x4000_0000;

/// Isolate the calling process into a new unprivileged user + empty network namespace.
pub fn enter_airgapped_network_namespace() -> Result<(), String> {
    let uid = unsafe { getuid() };
    let gid = unsafe { getgid() };

    let rc = unsafe { unshare(CLONE_NEWUSER | CLONE_NEWNET) };
    if rc != 0 {
        return Err(format!(
            "unshare(CLONE_NEWUSER | CLONE_NEWNET) failed: errno={}",
            last_errno()
        ));
    }

    // Kernel requires writing "deny" to /proc/self/setgroups before writing gid_map unprivileged
    let _ = fs::write("/proc/self/setgroups", "deny\n");
    fs::write("/proc/self/uid_map", format!("{} {} 1\n", uid, uid))
        .map_err(|e| format!("failed to write /proc/self/uid_map: {}", e))?;
    fs::write("/proc/self/gid_map", format!("{} {} 1\n", gid, gid))
        .map_err(|e| format!("failed to write /proc/self/gid_map: {}", e))?;

    Ok(())
}
