//! Linux extent queries are bounded by logical EOF even when a verified CAS
//! donor contains a longer file. Sparse copies also leave trailing holes intact.
use std::{fs::File, io, os::unix::{fs::FileExt, io::AsRawFd}};

pub(super) const SEEK_DATA: i32 = 3;
pub(super) const SEEK_HOLE: i32 = 4;
const ENXIO: i32 = 6;

extern "C" {
    fn lseek64(fd: i32, offset: i64, whence: i32) -> i64;
    fn fallocate64(fd: i32, mode: i32, offset: i64, len: i64) -> i32;
}

fn cursor(file: &File) -> io::Result<File> {
    // A dup shares its kernel position with the original open description.
    File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn seek(file: &File, offset: i64, whence: i32) -> io::Result<u64> {
    let result = unsafe { lseek64(file.as_raw_fd(), offset, whence) };
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result as u64) }
}

/// Return the next data or hole offset in a bounded view of a backing file.
pub fn seek_extent(file: &File, size: u64, offset: i64, whence: i32) -> io::Result<i64> {
    if !matches!(whence, SEEK_DATA | SEEK_HOLE) {
        return Err(io::Error::from_raw_os_error(22));
    }
    if offset < 0 || offset as u64 >= size { return Err(io::Error::from_raw_os_error(ENXIO)); }
    let found = seek(&cursor(file)?, offset, whence)?;
    if whence == SEEK_DATA && found >= size { return Err(io::Error::from_raw_os_error(ENXIO)); }
    Ok(found.min(size) as i64)
}

pub(super) fn allocate(file: &File, mode: i32, offset: i64, len: i64) -> io::Result<()> {
    if unsafe { fallocate64(file.as_raw_fd(), mode, offset, len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn copy_bytes(source: &File, dest: &File, mut offset: u64, end: u64,
              buffer: &mut [u8]) -> io::Result<()> {
    while offset < end {
        let count = (end - offset).min(buffer.len() as u64) as usize;
        source.read_exact_at(&mut buffer[..count], offset)?;
        dest.write_all_at(&buffer[..count], offset)?;
        offset += count as u64;
    }
    Ok(())
}

// dest is a newly created empty upper. On error mutate() discards it.
pub(super) fn copy_up(source: &File, dest: &File, length: u64) -> io::Result<()> {
    if length == 0 { return Ok(()); }
    let search = cursor(source)?;
    let mut buf = [0u8; 65536];
    let mut offset = 0;
    while offset < length {
        let start = match seek(&search, offset as i64, SEEK_DATA) {
            Ok(start) if start >= length => break,
            Ok(start) => start,
            Err(e) if e.raw_os_error() == Some(ENXIO) => break,
            Err(e) if matches!(e.raw_os_error(), Some(22 | 95)) => {
                copy_bytes(source, dest, offset, length, &mut buf)?;
                break;
            }
            Err(e) => return Err(e),
        };
        let end = seek(&search, start as i64, SEEK_HOLE)?.min(length);
        if start < offset || end <= start { return Err(io::Error::from_raw_os_error(5)); }
        copy_bytes(source, dest, start, end, &mut buf)?;
        offset = end;
    }
    dest.set_len(length)
}
