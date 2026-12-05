//! Bounded Linux FIEMAP observations of a single regular inode. Records are
//! filesystem-reported mappings, including flags whose meaning is not known
//! to this implementation. Physical addresses are device/domain-specific.
//! No allocation, exclusivity or sharing result is derived from these rows.
use super::root_file;
use crate::pinned;
use std::{fs::{File, Metadata}, io, os::{fd::AsRawFd, raw::{c_int, c_ulong}, unix::fs::MetadataExt}, path::Path};

const PAGE: usize = 64;
// _IOWR('f', 11, struct fiemap), 32-byte UAPI header on the supported Linux architectures.
const FS_IOC_FIEMAP: c_ulong = 0xc020_660b;
const SYNC: u32 = 1;
pub const EXTENT_LAST: u32 = 0x0001;
pub const EXTENT_UNKNOWN: u32 = 0x0002;
pub const EXTENT_DELALLOC: u32 = 0x0004;
pub const EXTENT_ENCODED: u32 = 0x0008;
pub const EXTENT_DATA_ENCRYPTED: u32 = 0x0080;
pub const EXTENT_NOT_ALIGNED: u32 = 0x0100;
pub const EXTENT_DATA_INLINE: u32 = 0x0200;
pub const EXTENT_DATA_TAIL: u32 = 0x0400;
pub const EXTENT_UNWRITTEN: u32 = 0x0800;
pub const EXTENT_MERGED: u32 = 0x1000;
pub const EXTENT_SHARED: u32 = 0x2000;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawExtent {
    logical: u64,
    physical: u64,
    length: u64,
    reserved64: [u64; 2],
    flags: u32,
    reserved: [u32; 3],
}

#[repr(C)]
struct Page {
    start: u64,
    length: u64,
    flags: u32,
    mapped: u32,
    count: u32,
    reserved: u32,
    rows: [RawExtent; PAGE],
}

const _: () = assert!(std::mem::size_of::<RawExtent>() == 56);
const _: () = assert!(std::mem::size_of::<Page>() == 32 + PAGE * 56);
extern "C" { fn ioctl(fd: c_int, code: c_ulong, ...) -> c_int; }

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub max_extents: usize,
    /// Includes interrupted calls and a possible final end-of-range probe.
    pub max_calls: usize,
    /// Ask the filesystem to synchronize dirty file data before mapping. This
    /// may change allocation. Both inode observations remain in the result.
    pub sync: bool,
}
impl Default for Options {
    fn default() -> Self { Self { max_extents: 65_536, max_calls: 4096, sync: false } }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InodeState {
    pub device: u64,
    pub inode: u64,
    pub size_bytes: u64,
    pub blocks_512: u64,
    pub links: u64,
    pub mode: u32,
    pub mtime: (i64,i64),
    pub ctime: (i64,i64),
}
impl From<&Metadata> for InodeState {
    fn from(m: &Metadata) -> Self {
        Self {device:m.dev(),inode:m.ino(),size_bytes:m.len(),blocks_512:m.blocks(),links:m.nlink(),
            mode:m.mode(),mtime:(m.mtime(),m.mtime_nsec()),ctime:(m.ctime(),m.ctime_nsec())}
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub logical: u64,
    pub physical: u64,
    pub length: u64,
    pub flags: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure { pub kind: io::ErrorKind, pub errno: Option<i32> }
impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self { Self { kind: e.kind(), errno: e.raw_os_error() } }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    LastExtent,
    EmptyTail,
    EndOfAddressRange,
    ExtentLimit,
    CallLimit,
    Unsupported(Failure),
    Io(Failure),
    InvalidResponse,
}

#[derive(Debug)]
pub struct Observation {
    pub before: InodeState,
    pub after: Result<InodeState, Failure>,
    pub extents: Vec<Extent>,
    pub calls: usize,
    /// End of the last accepted extent; no later mapping has been inferred.
    pub next_logical: u64,
    pub request_flags: u32,
    /// Last fm_flags returned by the kernel, including unsupported request bits.
    pub response_flags: Option<u32>,
    pub end: End,
}

impl Observation {
    /// Equality of two pinned-descriptor metadata observations. A filesystem
    /// can change mappings without exposing a detectable metadata difference.
    pub fn stable(&self) -> Option<bool> {
        self.after.as_ref().ok().map(|after| *after == self.before)
    }

    /// True only when enumeration reached an explicit end and the before and
    /// after inode metadata agreed. Unresolved/encoded extents keep their flags.
    pub fn complete(&self) -> bool {
        matches!(self.end, End::LastExtent | End::EmptyTail | End::EndOfAddressRange)
            && self.stable() == Some(true)
    }
}

/// Pin every path component without traversing symlinks, then open the pinned
/// regular inode. A path/open failure is returned as an error; no zero rows
/// are manufactured for an unreadable path.
pub fn observe(path: &Path, options: Options) -> io::Result<Observation> {
    let pin = root_file(path)?;
    if !pin.metadata()?.is_file() { return Err(io::Error::new(io::ErrorKind::InvalidInput, "FIEMAP requires a regular file")); }
    observe_file(&File::open(pinned::fdpath(&pin))?, options)
}

/// Read the full address space, including reported preallocation past EOF.
/// The descriptor stays open throughout. Each ioctl uses a fixed-size page;
/// the caller's extent budget bounds the accumulated vector.
pub fn observe_file(file: &File, options: Options) -> io::Result<Observation> {
    let metadata = file.metadata()?;
    if !metadata.is_file() { return Err(io::Error::new(io::ErrorKind::InvalidInput, "FIEMAP requires a regular file")); }
    let before = InodeState::from(&metadata);
    let request_flags = if options.sync { SYNC } else { 0 };
    let mut extents = Vec::new();
    let mut calls = 0;
    let mut next = 0;
    let mut response_flags = None;
    let end = 'pages: loop {
        if calls == options.max_calls { break End::CallLimit; }
        // A one-row lookahead distinguishes an exactly-full budget from a
        // known omission, even when the filesystem omits LAST on a full page.
        let capacity = (options.max_extents - extents.len()).saturating_add(1).min(PAGE);
        let mut page = Page {start:next,length:u64::MAX-next,flags:request_flags,mapped:0,
            count:capacity as u32,reserved:0,rows:[RawExtent::default(); PAGE]};
        calls += 1;
        let rc = unsafe { ioctl(file.as_raw_fd(), FS_IOC_FIEMAP, &mut page as *mut Page) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(53) { response_flags = Some(page.flags); }
            if err.kind() == io::ErrorKind::Interrupted { continue; }
            let failure = Failure::from(err);
            // ENOTTY, ENOSYS, EBADR (unsupported fm_flags), EOPNOTSUPP.
            if matches!(failure.errno, Some(25 | 38 | 53 | 95)) { break End::Unsupported(failure); }
            break End::Io(failure);
        }
        response_flags = Some(page.flags);
        let count = page.mapped as usize;
        if count > capacity { break End::InvalidResponse; }
        if count == 0 { break End::EmptyTail; }
        let needed = extents.len() + count.min(options.max_extents - extents.len());
        if needed > extents.capacity() {
            let target = needed.max(extents.capacity().saturating_mul(2)).min(options.max_extents);
            extents.try_reserve_exact(target - extents.len()).map_err(io::Error::other)?;
        }
        for (i, row) in page.rows[..count].iter().enumerate() {
            if extents.len() == options.max_extents { break 'pages End::ExtentLimit; }
            let Some(end) = row.logical.checked_add(row.length) else { break 'pages End::InvalidResponse; };
            let last = row.flags & EXTENT_LAST != 0;
            if row.length == 0 || row.logical < next || (last && i + 1 != count) {
                break 'pages End::InvalidResponse;
            }
            extents.push(Extent {logical:row.logical,physical:row.physical,length:row.length,flags:row.flags});
            next = end;
            if last { break 'pages End::LastExtent; }
        }
        if next == u64::MAX { break End::EndOfAddressRange; }
    };
    let after = file.metadata().map(|m| InodeState::from(&m)).map_err(Failure::from);
    Ok(Observation {before,after,extents,calls,next_logical:next,request_flags,response_flags,end})
}
