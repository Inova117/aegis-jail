//! Real Linux Landlock LSM Enforcement (ABI v1 through v6+, Zero Root Required).
//!
//! Directly invokes:
//!   - `SYS_landlock_create_ruleset` (444 on x86_64)
//!   - `SYS_landlock_add_rule`       (445 on x86_64)
//!   - `SYS_landlock_restrict_self`  (446 on x86_64)
//!
//! Dynamically probes the host kernel's Landlock ABI version and enables:
//!   - ABI v1+: Strict filesystem path-beneath allowlisting
//!   - ABI v2+: `LANDLOCK_ACCESS_FS_REFER`
//!   - ABI v3+: `LANDLOCK_ACCESS_FS_TRUNCATE`
//!   - ABI v4+: `LANDLOCK_ACCESS_NET_BIND_TCP` & `LANDLOCK_ACCESS_NET_CONNECT_TCP`
//!   - ABI v5+: `LANDLOCK_ACCESS_FS_IOCTL_DEV`
//!   - ABI v6+: `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` & `LANDLOCK_SCOPE_SIGNAL`

use std::ffi::{c_int, CString};
use std::path::{Path, PathBuf};

use super::{close, last_errno, libc_long, open, set_no_new_privs, syscall};

const SYS_LANDLOCK_CREATE_RULESET: libc_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc_long = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;

const O_PATH: c_int = 0o10000000;
const O_CLOEXEC: c_int = 0o2000000;

// Filesystem Access Flags (linux/landlock.h)
const FS_EXECUTE: u64 = 1 << 0;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_CHAR: u64 = 1 << 6;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SOCK: u64 = 1 << 9;
const FS_MAKE_FIFO: u64 = 1 << 10;
const FS_MAKE_BLOCK: u64 = 1 << 11;
const FS_MAKE_SYM: u64 = 1 << 12;
const FS_REFER: u64 = 1 << 13;
const FS_TRUNCATE: u64 = 1 << 14;
const FS_IOCTL_DEV: u64 = 1 << 15;

// Network Access Flags (ABI v4+)
const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;

// IPC Scope Flags (ABI v6+)
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

/// Probe the running Linux kernel's Landlock ABI version (returns 0 if unavailable).
pub fn probe_abi_version() -> i64 {
    let ver = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            0usize,
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION as libc_long,
        )
    };
    if ver < 0 {
        0
    } else {
        ver
    }
}

fn handled_fs_for_abi(abi: i64) -> u64 {
    let mut mask = FS_EXECUTE
        | FS_WRITE_FILE
        | FS_READ_FILE
        | FS_READ_DIR
        | FS_REMOVE_DIR
        | FS_REMOVE_FILE
        | FS_MAKE_CHAR
        | FS_MAKE_DIR
        | FS_MAKE_REG
        | FS_MAKE_SOCK
        | FS_MAKE_FIFO
        | FS_MAKE_BLOCK
        | FS_MAKE_SYM;
    if abi >= 2 {
        mask |= FS_REFER;
    }
    if abi >= 3 {
        mask |= FS_TRUNCATE;
    }
    if abi >= 5 {
        mask |= FS_IOCTL_DEV;
    }
    mask
}

fn read_only_access(handled_fs: u64, is_dir: bool) -> u64 {
    let mut base = FS_READ_FILE | FS_EXECUTE;
    if is_dir {
        base |= FS_READ_DIR;
    }
    base & handled_fs
}

fn read_write_access(handled_fs: u64, is_dir: bool) -> u64 {
    let mut base = FS_READ_FILE | FS_WRITE_FILE | FS_EXECUTE | FS_TRUNCATE;
    if is_dir {
        base |= FS_READ_DIR
            | FS_REMOVE_DIR
            | FS_REMOVE_FILE
            | FS_MAKE_DIR
            | FS_MAKE_REG
            | FS_MAKE_SOCK
            | FS_MAKE_FIFO
            | FS_MAKE_SYM
            | FS_REFER;
    }
    base & handled_fs
}

fn add_path_rule(ruleset_fd: i32, path: &Path, allowed_access: u64) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    let path_str = path.to_string_lossy();
    let cpath = CString::new(path_str.as_ref()).map_err(|e| format!("invalid path: {}", e))?;
    let fd = unsafe { open(cpath.as_ptr(), O_PATH | O_CLOEXEC) };
    if fd < 0 {
        return Err(format!(
            "open(O_PATH, {}) failed: errno={}",
            path_str,
            last_errno()
        ));
    }
    let attr = LandlockPathBeneathAttr {
        allowed_access,
        parent_fd: fd,
    };
    let rc = unsafe {
        syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd as libc_long,
            LANDLOCK_RULE_PATH_BENEATH as libc_long,
            &attr as *const LandlockPathBeneathAttr as libc_long,
            0 as libc_long,
        )
    };
    unsafe { close(fd) };
    if rc < 0 {
        return Err(format!(
            "landlock_add_rule(PATH_BENEATH, {}) failed: errno={}",
            path_str,
            last_errno()
        ));
    }
    Ok(())
}

fn add_net_port_rule(ruleset_fd: i32, port: u16, access: u64) -> Result<(), String> {
    let attr = LandlockNetPortAttr {
        allowed_access: access,
        port: port as u64,
    };
    let rc = unsafe {
        syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd as libc_long,
            LANDLOCK_RULE_NET_PORT as libc_long,
            &attr as *const LandlockNetPortAttr as libc_long,
            0 as libc_long,
        )
    };
    if rc < 0 {
        return Err(format!(
            "landlock_add_rule(NET_PORT, {}) failed: errno={}",
            port,
            last_errno()
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct LandlockConfig {
    pub allow_read: Vec<PathBuf>,
    pub allow_rw: Vec<PathBuf>,
    pub restrict_net_ports: bool,
    pub allow_connect_tcp_ports: Vec<u16>,
    pub allow_bind_tcp_ports: Vec<u16>,
    pub enforce_ipc_scope: bool,
}

/// Apply kernel-enforced Landlock LSM ruleset to the current process (irreversible!).
pub fn enforce_landlock(cfg: &LandlockConfig) -> Result<i64, String> {
    let abi = probe_abi_version();
    if abi <= 0 {
        return Err("Linux Landlock LSM is not supported on this kernel".to_string());
    }

    let handled_fs = handled_fs_for_abi(abi);
    let handled_net = if abi >= 4 && cfg.restrict_net_ports {
        NET_BIND_TCP | NET_CONNECT_TCP
    } else {
        0
    };
    let scoped = if abi >= 6 && cfg.enforce_ipc_scope {
        SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
    } else {
        0
    };

    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: handled_net,
        scoped,
    };

    // Match struct size to supported ABI so older kernels never return E2BIG
    let attr_size: usize = if abi >= 6 {
        std::mem::size_of::<LandlockRulesetAttr>()
    } else if abi >= 4 {
        16 // handled_access_fs + handled_access_net
    } else {
        8 // handled_access_fs only
    };

    let ruleset_fd = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr as libc_long,
            attr_size as libc_long,
            0 as libc_long,
        )
    };
    if ruleset_fd < 0 {
        return Err(format!(
            "landlock_create_ruleset(abi={}) failed: errno={}",
            abi,
            last_errno()
        ));
    }
    let fd = ruleset_fd as i32;

    // 1. Minimal OS runtime read-only paths (dynamic linker, libc, interpreters, CA certs, /dev/null)
    //    Explicitly NEVER includes /home, ~/.ssh, ~/.aws, ~/.kube, /etc/shadow, or arbitrary /etc!
    let minimal_ro_dirs = [
        "/usr",
        "/lib",
        "/lib64",
        "/bin",
        "/sbin",
        "/etc/ssl",
        "/etc/ca-certificates",
        "/etc/alternatives",
        "/proc/self",
    ];
    for p in minimal_ro_dirs {
        let path = Path::new(p);
        if path.exists() {
            let is_dir = path.is_dir();
            let _ = add_path_rule(fd, path, read_only_access(handled_fs, is_dir));
        }
    }

    let minimal_ro_files = [
        "/etc/ld.so.cache",
        "/etc/ld.so.preload",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/nsswitch.conf",
        "/etc/localtime",
        "/etc/timezone",
        "/dev/urandom",
        "/dev/random",
        "/dev/zero",
    ];
    for p in minimal_ro_files {
        let path = Path::new(p);
        if path.exists() {
            let _ = add_path_rule(fd, path, read_only_access(handled_fs, false));
        }
    }

    // Allow read+write on /dev/null (required by virtually all CLI/runtime tools)
    let dev_null = Path::new("/dev/null");
    if dev_null.exists() {
        let _ = add_path_rule(fd, dev_null, (FS_READ_FILE | FS_WRITE_FILE) & handled_fs);
    }

    // 2. User-authorized read-only paths
    for p in &cfg.allow_read {
        let canon = p.canonicalize().unwrap_or_else(|_| p.clone());
        let is_dir = canon.is_dir();
        add_path_rule(fd, &canon, read_only_access(handled_fs, is_dir))?;
    }

    // 3. User-authorized read-write paths
    for p in &cfg.allow_rw {
        let canon = p.canonicalize().unwrap_or_else(|_| p.clone());
        let is_dir = canon.is_dir();
        add_path_rule(fd, &canon, read_write_access(handled_fs, is_dir))?;
    }

    // 4. Kernel TCP Port Allowlist rules (Landlock ABI v4+)
    if handled_net != 0 {
        for &port in &cfg.allow_connect_tcp_ports {
            add_net_port_rule(fd, port, NET_CONNECT_TCP)?;
        }
        for &port in &cfg.allow_bind_tcp_ports {
            add_net_port_rule(fd, port, NET_BIND_TCP)?;
        }
    }

    // 5. Commit Landlock domain irreversibly to the current process
    set_no_new_privs()?;
    let rc = unsafe { syscall(SYS_LANDLOCK_RESTRICT_SELF, fd as libc_long, 0 as libc_long) };
    unsafe { close(fd) };
    if rc < 0 {
        return Err(format!(
            "landlock_restrict_self failed: errno={}",
            last_errno()
        ));
    }
    Ok(abi)
}
