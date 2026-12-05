//! Pin a Linux directory entry without following its final symlink.
use std::{
    ffi::{CString, OsStr},
    fs::{self, File, Metadata, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
};

const O_PATH: i32 = 0o10000000;
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
pub(crate) const O_NOFOLLOW: i32 = 0o100000;
#[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64"))]
pub(crate) const O_NOFOLLOW: i32 = 0o400000;

pub(crate) fn fdpath(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

pub(crate) fn pin(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(O_PATH | O_NOFOLLOW)
        .open(path)
}

/// Open an independent readable directory description for a whole-operation
/// flock. O_NONBLOCK prevents accidental blocking on a non-directory input.
pub(crate) fn directory_reader(path: &Path) -> io::Result<File> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(io::Error::new(ErrorKind::InvalidInput, "expected local directory"));
    }
    let file = OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | 0o4000).open(path)?;
    if !file.metadata()?.is_dir() {
        return Err(io::Error::new(ErrorKind::InvalidData, "local directory changed"));
    }
    Ok(file)
}

/// Open a local regular object without following a final symlink or depending
/// on procfs. The initial type check avoids opening device nodes in the trusted
/// object directory; the open itself cannot hang on a racing FIFO.
pub(crate) fn regular_reader(path: &Path) -> io::Result<File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "expected regular local object",
        ));
    }
    const O_NONBLOCK: i32 = 0o4000;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "expected regular local object",
        ));
    }
    Ok(file)
}

/// Hash at most the measured length of this descriptor. The caller controls
/// allocation and budget reservation before any bytes are copied.
pub(crate) fn read_verified(
    mut file: File,
    before: &Metadata,
    id: crate::ObjectId,
    output: impl Write,
) -> io::Result<u64> {
    let size = before.len();
    let (actual, count) = crate::digest::transfer((&mut file).take(size), output)?;
    let after = file.metadata()?;
    if actual != id
        || count != size
        || after.len() != size
        || (after.ctime(), after.ctime_nsec()) != (before.ctime(), before.ctime_nsec())
    {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "local object changed or hash/length mismatch",
        ));
    }
    Ok(count)
}

/// Move one entry between pinned directories with Linux RENAME_NOREPLACE.
/// An existing name is left intact; success removes the source in the same
/// namespace operation that exposes the destination.
pub(crate) fn rename_noreplace(source_dir: &File, source: &OsStr, dest_dir: &File, dest: &OsStr) -> io::Result<()> {
    extern "C" {
        fn renameat2(srcfd: i32, src: *const std::ffi::c_char,
                     dstfd: i32, dst: *const std::ffi::c_char, flags: u32) -> i32;
    }
    let src = CString::new(source.as_bytes())?;
    let dst = CString::new(dest.as_bytes())?;
    if unsafe { renameat2(source_dir.as_raw_fd(), src.as_ptr(), dest_dir.as_raw_fd(), dst.as_ptr(), 1) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
