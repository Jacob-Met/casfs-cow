//! Point-in-time diagnostics for an owned Linux mount session.
mod cleanup;
pub use cleanup::{cleanup_ephemeral, preflight_ephemeral};

use std::{
    ffi::c_char,
    fs::{self, File},
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::FileTypeExt,
    },
};

extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
    fn openat(dirfd: i32, pathname: *const c_char, flags: i32, ...) -> i32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpperEvidence {
    /// An exclusive flock conflicted with a momentary shared probe.
    pub lock_held: bool,
    pub control_socket: bool,
    pub payload_dir: bool,
    pub session_record: bool,
    /// Extra entries, including expected names with unexpected types.
    pub unexpected_entries: u64,
}

fn lock_directory(upper: &File, operation: i32) -> io::Result<File> {
    // Linux O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC; O_RDONLY is zero.
    const FLAGS: i32 = 0o200000 | 0o400000 | 0o2000000;
    // SAFETY: upper stays open and "." is a static, terminated C pathname.
    let fd = unsafe { openat(upper.as_raw_fd(), b".\0".as_ptr().cast(), FLAGS) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new independent descriptor owned by this call.
    let file = unsafe { File::from_raw_fd(fd) };
    loop {
        // SAFETY: operation is LOCK_SH or LOCK_EX, combined with LOCK_NB.
        if unsafe { flock(file.as_raw_fd(), operation | 4) } == 0 {
            return Ok(file);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Acquire an exclusive, nonblocking lease on a caller-pinned directory.
/// The returned file owns the lease independently of the input descriptor.
/// A live mount's existing exclusive lease yields WouldBlock. No entries are
/// examined or modified. Caller validates its upper and session identity.
pub fn try_lock_upper(upper: &File) -> io::Result<File> {
    lock_directory(upper, 2)
}

/// Caller pins and validates the identity and ownership of its upper. Open a
/// separate file description so the probe cannot convert or release a caller
/// lock. No upper entries are followed, opened, created, removed or renamed.
pub fn inspect_upper(upper: &File) -> io::Result<UpperEvidence> {
    let lock_held = match lock_directory(upper, 1) {
        Ok(probe) => {
            drop(probe);
            false
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => true,
        Err(e) => return Err(e),
    };
    let mut evidence = UpperEvidence {
        lock_held,
        control_socket: false,
        payload_dir: false,
        session_record: false,
        unexpected_entries: 0,
    };
    // Mount setup/teardown may change state between probing and enumeration.
    for entry in fs::read_dir(format!("/proc/self/fd/{}", upper.as_raw_fd()))? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let name = entry.file_name();
        if name == ".casfs-control.sock" && kind.is_socket() {
            evidence.control_socket = true;
        } else if name == ".casfs-session" && kind.is_file() && entry.metadata()?.len() <= 4096 {
            evidence.session_record = true;
        } else if name == ".casfs-data" && kind.is_dir() {
            evidence.payload_dir = true;
        } else {
            evidence.unexpected_entries += 1;
        }
    }
    Ok(evidence)
}

/// FUSE open descriptions. Duplicated process fds share a description and
/// O_PATH lookups do not issue an open callback.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OpenCounts {
    pub read_only: u64,
    pub writable: u64,
    pub directories: u64,
}
