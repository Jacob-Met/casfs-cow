//! Pinned, no-follow directory walks on Linux. Readable regular data is opened
//! through its pinned O_PATH descriptor, so a name swap cannot redirect I/O.
use super::{invalid, MAX_PATH};
pub(super) use crate::pinned::{fdpath, pin};
use std::{
    ffi::OsStr,
    fs::File,
    io,
    os::raw::{c_char, c_int},
    os::unix::io::AsRawFd,
    path::{Component, Path},
};

extern "C" {
    fn readlinkat(fd: c_int, path: *const c_char, out: *mut c_char, len: usize) -> isize;
}

pub(super) fn dir(path: &Path) -> io::Result<File> {
    let mut current = pin(if path.is_absolute() {
        Path::new("/")
    } else {
        Path::new(".")
    })?;
    for component in path.components() {
        let next = match component {
            Component::Normal(name) => name,
            Component::ParentDir => OsStr::new(".."),
            Component::RootDir | Component::CurDir => continue,
            Component::Prefix(_) => return Err(invalid("unsupported path prefix")),
        };
        current = pin(&fdpath(&current).join(next))?;
        if !current.metadata()?.is_dir() {
            return Err(io::Error::from_raw_os_error(20)); // ENOTDIR
        }
    }
    Ok(current)
}

pub(super) fn symlink_target(link: &File) -> io::Result<Vec<u8>> {
    let mut buffer = vec![0; MAX_PATH + 1];
    // Linux permits an empty path with an O_PATH descriptor for the link itself.
    let n = unsafe {
        readlinkat(
            link.as_raw_fd(),
            b"\0".as_ptr().cast(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n == 0 || n as usize > MAX_PATH {
        return Err(invalid("invalid symlink target length"));
    }
    buffer.truncate(n as usize);
    Ok(buffer)
}

pub(super) fn publish(stage: &File, parent: &File, name: &OsStr) -> io::Result<()> {
    crate::pinned::rename_noreplace(stage, OsStr::new("tree"), parent, name)
}
