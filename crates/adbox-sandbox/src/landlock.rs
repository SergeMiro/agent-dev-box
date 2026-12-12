//! Landlock, through raw syscalls (no C library, no crate): the filesystem the sandboxed tree may touch.
//!
//! Everything not listed is out of reach, including `~/.ssh`, `~/.aws`, `~/.config`, the signing key
//! directory and adbox's own state. Landlock also stops a sandboxed process from ptracing or reading
//! `/proc/<pid>/environ|mem` of any process outside its domain (the trusted adbox side included).

use anyhow::{bail, Context, Result};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const SYS_CREATE_RULESET: libc::c_long = 444;
const SYS_ADD_RULE: libc::c_long = 445;
const SYS_RESTRICT_SELF: libc::c_long = 446;
const CREATE_RULESET_VERSION: u32 = 1;
const RULE_PATH_BENEATH: libc::c_int = 1;

pub const EXECUTE: u64 = 1 << 0;
pub const WRITE_FILE: u64 = 1 << 1;
pub const READ_FILE: u64 = 1 << 2;
pub const READ_DIR: u64 = 1 << 3;
const TRUNCATE: u64 = 1 << 14;
const IOCTL_DEV: u64 = 1 << 15;

/// Rights for files (not directories) a rule may carry.
const FILE_RIGHTS: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV;

pub fn abi() -> i64 {
    unsafe { libc::syscall(SYS_CREATE_RULESET, std::ptr::null::<u8>(), 0usize, CREATE_RULESET_VERSION) as i64 }
}

/// Every filesystem right this kernel's ABI knows: v1 13 rights, v2 REFER, v3 TRUNCATE, v5 IOCTL_DEV.
pub fn all_rights(abi: i64) -> u64 {
    let mut r = (1u64 << 13) - 1;
    if abi >= 2 {
        r |= 1 << 13;
    }
    if abi >= 3 {
        r |= TRUNCATE;
    }
    if abi >= 5 {
        r |= IOCTL_DEV;
    }
    r
}

pub const RO: u64 = EXECUTE | READ_FILE | READ_DIR;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

/// A ruleset built in the parent; the child only calls `restrict_self` (async-signal-safe).
pub struct Ruleset {
    fd: OwnedFd,
    handled: u64,
}

impl Ruleset {
    pub fn new() -> Result<Self> {
        let abi = abi();
        if abi < 1 {
            bail!(
                "Landlock is not available on this kernel (ABI {abi}); the sandbox refuses to run unconfined. \
                 Linux 5.13+ with landlock in the LSM list is required"
            );
        }
        let handled = all_rights(abi);
        let attr = RulesetAttr { handled_access_fs: handled };
        let fd = unsafe {
            libc::syscall(SYS_CREATE_RULESET, &attr as *const RulesetAttr, std::mem::size_of::<RulesetAttr>(), 0u32)
        };
        if fd < 0 {
            bail!("landlock_create_ruleset: {}", std::io::Error::last_os_error());
        }
        Ok(Self { fd: unsafe { OwnedFd::from_raw_fd(fd as i32) }, handled })
    }

    pub fn rw(&self) -> u64 {
        self.handled
    }

    /// Allow `rights` beneath `path`. A missing path is skipped (toolchains differ per machine).
    pub fn allow(&mut self, path: &Path, rights: u64) -> Result<bool> {
        let c = std::ffi::CString::new(path.as_os_str().as_bytes())?;
        let pfd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if pfd < 0 {
            return Ok(false);
        }
        let pfd = unsafe { OwnedFd::from_raw_fd(pfd) };
        let is_dir = std::fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false);
        let mut access = rights & self.handled;
        if !is_dir {
            access &= FILE_RIGHTS;
        }
        let attr = PathBeneath { allowed_access: access, parent_fd: pfd.as_raw_fd() };
        let r = unsafe {
            libc::syscall(SYS_ADD_RULE, self.fd.as_raw_fd(), RULE_PATH_BENEATH, &attr as *const PathBeneath, 0u32)
        };
        if r < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("landlock rule for {}", path.display()));
        }
        Ok(true)
    }

    pub fn raw(&self) -> i32 {
        self.fd.as_raw_fd()
    }
}

/// In the child, after fork: async-signal-safe.
pub fn restrict_self(fd: i32) -> i32 {
    unsafe { libc::syscall(SYS_RESTRICT_SELF, fd, 0u32) as i32 }
}
