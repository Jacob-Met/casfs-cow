//! A dense, verified immutable lower plus sparse private byte ranges. Only
//! successful in-bounds writes own ranges. Open aliases share this inode state.
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    os::{fd::{AsRawFd, FromRawFd}, raw::c_char, unix::fs::FileExt},
};

pub(super) fn scratch_file() -> io::Result<File> {
    unsafe extern "C" { fn memfd_create(name: *const c_char, flags: u32) -> i32; }
    let fd = unsafe { memfd_create(b"casfs-extent-read\0".as_ptr().cast(), 1) }; // MFD_CLOEXEC
    if fd < 0 { return Err(io::Error::last_os_error()); }
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) struct DirtyExtents {
    lower: File,
    pub(super) size: u64,
    pub(super) blocks: u64,
    // Disjoint half-open dirty ranges, coalesced when adjacent.
    ranges: BTreeMap<u64, u64>,
}

impl DirtyExtents {
    pub(super) fn new(lower: File, size: u64, blocks: u64) -> Self {
        Self { lower, size, blocks, ranges: BTreeMap::new() }
    }

    pub(super) fn record(&mut self, mut start: u64, mut end: u64) {
        if start == end { return; }
        if let Some((&left, &right)) = self.ranges.range(..=start).next_back() {
            if right >= end { return; }
            if right >= start {
                start = left;
                self.ranges.remove(&left);
            }
        }
        while let Some((&left, &right)) = self.ranges.range(start..=end).next() {
            self.ranges.remove(&left);
            end = end.max(right);
        }
        self.ranges.insert(start, end);
    }

    fn segment<'a>(&'a self, upper: &'a File, offset: u64) -> (&'a File, u64) {
        if let Some((_, &end)) = self.ranges.range(..=offset).next_back() {
            if offset < end { return (upper, end); }
        }
        let end = self.ranges.range(offset..).next().map_or(self.size, |(&start, _)| start);
        (&self.lower, end)
    }

    pub(super) fn reader<'a>(&'a self, upper: &'a File, start: u64, end: u64) -> Reader<'a> {
        Reader { extents: self, upper, offset: start, end }
    }

    pub(super) fn span(&self, upper: &File, offset: u64, count: usize) -> io::Result<(File, u64, usize)> {
        if count == 0 { return Ok((upper.try_clone()?, offset, 0)); }
        let (file, end) = self.segment(upper, offset);
        if end - offset >= count as u64 { return Ok((file.try_clone()?, offset, count)); }
        // libfuse's FD reply and legacy read_span accept one description. Only
        // mixed requests need a contiguous, offset-zero view of the requested bytes.
        Ok((self.snapshot_fd(upper, offset, offset + count as u64)?, 0, count))
    }

    pub(super) fn snapshot_fd(&self, upper: &File, start: u64, end: u64) -> io::Result<File> {
        let mut tmp = scratch_file()?;
        io::copy(&mut self.reader(upper, start, end), &mut tmp)?;
        // An independent read-only description starts at offset zero.
        File::open(format!("/proc/self/fd/{}", tmp.as_raw_fd()))
    }
}

pub(super) struct Reader<'a> {
    extents: &'a DirtyExtents,
    upper: &'a File,
    offset: u64,
    end: u64,
}

impl Read for Reader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.offset == self.end || buffer.is_empty() { return Ok(0); }
        let (file, end) = self.extents.segment(self.upper, self.offset);
        let count = (end.min(self.end) - self.offset).min(buffer.len() as u64) as usize;
        file.read_exact_at(&mut buffer[..count], self.offset)?;
        self.offset += count as u64;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_and_adjacent_byte_writes_preserve_clean_boundaries() -> io::Result<()> {
        let lower = scratch_file()?;
        let mut expected = *b"abcdefghijklmnopqrstuvwx";
        lower.write_all_at(&expected, 0)?;
        let upper = scratch_file()?;
        let size = expected.len() as u64;
        upper.set_len(size)?;
        let mut extents = DirtyExtents::new(lower, size, 0);

        // Insert out of order, bridge two ranges, overwrite an interior, then
        // extend the merged interval on both sides. The upper begins as holes.
        for (at,bytes) in [(10,b"XY".as_slice()), (4,b"qrs"), (7,b"tuv"),
                           (8,b"!"), (2,b"123"), (11,b"4567"), (20,b"z")]
        {
            upper.write_all_at(bytes, at)?;
            extents.record(at, at + bytes.len() as u64);
            expected[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
        }
        assert_eq!(extents.ranges, BTreeMap::from([(2,15), (20,21)]));
        for start in 0..=size {
            for end in start..=size {
                let count = (end-start) as usize;
                let (fd, offset, n) = extents.span(&upper, start, count)?;
                let mut actual = vec![0; n];
                fd.read_exact_at(&mut actual, offset)?;
                assert_eq!(actual, expected[start as usize..end as usize]);
            }
        }
        Ok(())
    }
}
