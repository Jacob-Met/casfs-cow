use super::Space;
use std::{fs::File, io, os::{fd::AsRawFd, raw::{c_int, c_ulong}}};

// Linux glibc statvfs64 and musl statvfs put these five fields first. The
// trailing storage accommodates inode counts, flags and libc's reserved fields;
// only the common prefix is read. Use the large-file ABI on 32-bit glibc.
#[repr(C)]
#[derive(Default)]
struct Raw {
    block_size: c_ulong,
    fragment_size: c_ulong,
    blocks: u64,
    free: u64,
    available: u64,
    tail: [u64; 24],
}

extern "C" {
    #[cfg_attr(target_env = "gnu", link_name = "fstatvfs64")]
    #[cfg_attr(not(target_env = "gnu"), link_name = "fstatvfs")]
    fn space_for_fd(fd: c_int, output: *mut Raw) -> c_int;
}

pub(super) fn sample(file: &File) -> io::Result<Space> {
    let mut raw = Raw::default();
    if unsafe { space_for_fd(file.as_raw_fd(), &mut raw) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let unit = raw.fragment_size as u64;
    if unit == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "filesystem reported zero fragment size"));
    }
    Ok(Space {
        fragment_bytes: unit,
        total_bytes: u128::from(raw.blocks) * u128::from(unit),
        free_bytes: u128::from(raw.free) * u128::from(unit),
        available_bytes: u128::from(raw.available) * u128::from(unit),
    })
}
