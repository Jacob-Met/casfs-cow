//! Linux fd-based xattrs for regular files and directories in private trees.
use super::{invalid, xattrs::{valid_name, MAX_VALUE}, UserXattrs};
use std::{ffi::{c_char, c_void, CString}, fs::File, io, os::fd::AsRawFd, ptr};

extern "C" {
    fn flistxattr(fd: i32, list: *mut c_char, size: usize) -> isize;
    fn fgetxattr(fd: i32, name: *const c_char, value: *mut c_void, size: usize) -> isize;
    fn fsetxattr(fd: i32, name: *const c_char, value: *const c_void, size: usize, flags: i32) -> i32;
}

fn length(n: isize) -> io::Result<usize> {
    if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
}

fn charge(room: &mut usize, n: usize) -> io::Result<()> {
    *room = room.checked_sub(n).ok_or_else(|| invalid("captured xattrs exceed manifest budget"))?;
    Ok(())
}

pub(super) fn read(file: &File, room: &mut usize) -> io::Result<UserXattrs> {
    let fd = file.as_raw_fd();
    let size = match length(unsafe { flistxattr(fd, ptr::null_mut(), 0) }) {
        // A filesystem without xattr support has no user attributes to capture.
        Err(e) if e.raw_os_error() == Some(95) => return Ok(UserXattrs::new()),
        other => other?,
    };
    if size > MAX_VALUE { return Err(invalid("Linux xattr name list exceeds 64 KiB")); }
    let mut attrs = UserXattrs::new();
    if size == 0 { return Ok(attrs); }
    let mut names = vec![0; size];
    if length(unsafe { flistxattr(fd, names.as_mut_ptr().cast(), size) })? != size || names.last() != Some(&0) {
        return Err(invalid("xattr list changed during capture"));
    }
    for name in names[..size-1].split(|&b| b == 0).filter(|name| name.starts_with(b"user.")) {
        if !valid_name(name) { return Err(invalid("invalid user xattr name")); }
        let key = CString::new(name).map_err(io::Error::other)?;
        let size = length(unsafe { fgetxattr(fd, key.as_ptr(), ptr::null_mut(), 0) })?;
        if size > MAX_VALUE { return Err(invalid("user xattr value exceeds 64 KiB")); }
        charge(room, 8 + name.len() + size)?;
        let mut value = vec![0; size];
        if length(unsafe { fgetxattr(fd, key.as_ptr(), value.as_mut_ptr().cast(), size) })? != size {
            return Err(invalid("xattr value changed during capture"));
        }
        attrs.insert(name.to_vec(), value);
    }
    Ok(attrs)
}

pub(super) fn write(file: &File, attrs: &UserXattrs) -> io::Result<()> {
    for (name, value) in attrs {
        let key = CString::new(name.as_slice()).map_err(io::Error::other)?;
        if unsafe { fsetxattr(file.as_raw_fd(), key.as_ptr(), value.as_ptr().cast(), value.len(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
