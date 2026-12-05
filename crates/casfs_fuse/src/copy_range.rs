//! Byte copies between two open descriptions on one writable FUSE mount.
//! Source bounds come from the virtual inode, including bounded CAS prefixes.
//! Whole immutable sources can be rebound without copying payload bytes.
//! Other destination writes use the same mutation and journal path as WRITE.
use casfs_cli::overlay::Overlay;
use std::{fs::File, io::{self, Write}, os::unix::fs::FileExt};

const BUFFER_BYTES: usize = 64 * 1024;
const MAX_REPLY: usize = 1024 * 1024;

#[derive(Default)]
pub(super) struct Counters {
    pub requests: u64,
    pub copied_requests: u64,
    pub bytes: u64,
}

impl Counters {
    pub fn report(&self) {
        if self.requests != 0 {
            let _ = writeln!(std::io::stderr().lock(),
                r#"{{"schema":"casfs.fuse.copy_file_range.v1","requests":{},"copied_requests":{},"bytes":{}}}"#,
                self.requests, self.copied_requests, self.bytes);
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Endpoint {
    ino: u64,
    handle: u64,
    offset: u64,
}

impl Endpoint {
    pub fn new(ino: u64, handle: u64, offset: i64) -> io::Result<Self> {
        let offset = u64::try_from(offset).map_err(|_| io::Error::from_raw_os_error(22))?;
        Ok(Self { ino, handle, offset })
    }

    fn checked_end(self, len: usize) -> io::Result<u64> {
        self.offset.checked_add(len as u64)
            .filter(|end| *end <= i64::MAX as u64)
            .ok_or_else(|| io::Error::from_raw_os_error(75))
    }
}

fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    loop {
        match file.read_at(buffer, offset) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

pub(super) fn copy(overlay: &mut Overlay, quota: &mut crate::quota::Quota, source: Endpoint, destination: Endpoint,
                   requested: usize, flags: i32) -> io::Result<usize> {
    if flags != 0 {
        return Err(io::Error::from_raw_os_error(22));
    }
    // The kernel validates live O_APPEND and forwards no open-status flags in
    // FUSE_COPY_FILE_RANGE. A zero-byte positioned write checks the handle's
    // immutable access rights and the mount's write fence, including at EOF.
    overlay.write_with_flags(destination.handle, destination.offset, &[], 0)?;
    let available = overlay.readable_bytes(source.handle, source.offset, requested)?;
    let source_end = source.checked_end(available)?;
    let destination_end = destination.checked_end(available)?;
    if available == 0 {
        return Ok(0);
    }
    // Compare complete logical ranges before shortening the reply. Hardlinks
    // are the same inode even when the two open handles or names differ.
    if source.ino == destination.ino
        && source.offset < destination_end && destination.offset < source_end
    {
        return Err(io::Error::from_raw_os_error(22));
    }
    if source.offset == 0 && destination.offset == 0 && available <= i32::MAX as usize {
        match quota.clone_whole(overlay, source.handle, destination.handle, available as u64) {
            Ok(true) => return Ok(available),
            // Preserve partial-copy progress when only part of the request fits.
            Err(e) if e.raw_os_error() == Some(122) => (),
            Ok(false) => (),
            Err(e) => return Err(e),
        }
    }
    let limit = available.min(MAX_REPLY);
    let (file, backing, _) = overlay.read_span(source.handle, source.offset, limit)?;
    let size = limit.min(BUFFER_BYTES);
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(size).map_err(|_| io::Error::from_raw_os_error(12))?;
    buffer.resize(size, 0);
    let mut copied = 0;
    while copied < limit {
        let chunk = (limit - copied).min(buffer.len());
        let result = (|| {
            let pos = backing.checked_add(copied as u64)
                .ok_or_else(|| io::Error::from_raw_os_error(75))?;
            let read = read_at(&file, &mut buffer[..chunk], pos)?;
            if read == 0 {
                // The locked overlay already proved these bytes logically exist.
                return Err(io::Error::from_raw_os_error(5));
            }
            let written = quota.write(overlay, destination.handle,
                destination.offset + copied as u64, &buffer[..read], 0)?;
            if written == 0 || written > read {
                return Err(io::Error::from_raw_os_error(5));
            }
            Ok((written, written != read))
        })();
        match result {
            Ok((written, short_write)) => {
                copied += written;
                if short_write { break; }
            }
            Err(e) if copied == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(copied)
}
