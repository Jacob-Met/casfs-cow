//! Ordinary sparse byte edits over a typed generation's authenticated recipe.
use super::*;
use casfs_core::pack::fastcdc::{ChunkIndex, ChunkLimits, ChunkSpan};
use std::{io::Read, ops::Bound::{Excluded, Unbounded}, os::unix::fs::FileExt, sync::{Arc, Mutex, OnceLock, Weak}};

#[derive(Clone, Copy, Eq, PartialEq)]
enum Source { Lower, Upper, Hole, Zero }

/// One immutable identity per recipe in this overlay. The storage limits and
/// source are fixed for the mount. Idle recipes keep only their validated size.
pub(super) struct RecipeMetadata {
    id: ObjectId,
    limits: ChunkLimits,
    original_size: OnceLock<u64>,
    active_index: Mutex<Weak<ChunkIndex>>,
}

impl RecipeMetadata {
    pub(super) fn new(id: ObjectId, limits: ChunkLimits) -> Self {
        Self { id, limits, original_size: OnceLock::new(), active_index: Mutex::default() }
    }

    fn pin(&self, store: &Store) -> io::Result<Arc<ChunkIndex>> {
        let mut active = self.active_index.lock().map_err(|_| errno(5))?;
        if let Some(index) = active.upgrade() { return Ok(index); }
        let index = Arc::new(ChunkIndex::open(store, self.id, self.limits)?);
        self.original_size.get_or_init(|| index.recipe().logical_bytes);
        *active = Arc::downgrade(&index);
        Ok(index)
    }

    fn size(&self, store: &Store) -> io::Result<u64> {
        if let Some(&size) = self.original_size.get() { return Ok(size); }
        let size = store.load_chunk_recipe(self.id, self.limits)?.logical_bytes;
        Ok(*self.original_size.get_or_init(|| size))
    }
}

pub(super) struct RecipeFile {
    metadata: Arc<RecipeMetadata>,
    index: OnceCell<Arc<ChunkIndex>>,
    size: Cell<Option<u64>>,
    block: u64,
    // A marker selects a source until the next marker. The initial source
    // is the recipe; bytes past its EOF are holes until written.
    sources: BTreeMap<u64, Source>,
}

impl RecipeFile {
    pub(super) fn new(metadata: Arc<RecipeMetadata>, block: u64) -> Self {
        Self { metadata, index: OnceCell::new(), size: Cell::new(None), block, sources: BTreeMap::new() }
    }

    pub(super) fn id(&self) -> ObjectId { self.metadata.id }

    pub(super) fn pin(&self, store: &Store) -> io::Result<&Arc<ChunkIndex>> {
        if let Some(index) = self.index.get() { return Ok(index); }
        let index = self.metadata.pin(store)?;
        if self.size.get().is_none() { self.size.set(Some(index.recipe().logical_bytes)); }
        Ok(self.index.get_or_init(|| index))
    }

    /// Clones share only the authenticated lower. Content edits, current size
    /// and upper FDs continue to belong to the destination inode.
    pub(super) fn verified_binding(&self, store: &Store) -> io::Result<Box<Self>> {
        self.pin(store)?.verify_content(store)?;
        Ok(Box::new(Self::new(self.metadata.clone(), self.block)))
    }

    pub(super) fn unpin(&mut self) { self.index.take(); }

    pub(super) fn size(&self, store: &Store) -> io::Result<u64> {
        if let Some(size) = self.size.get() { return Ok(size); }
        let size = self.metadata.size(store)?;
        self.size.set(Some(size));
        Ok(size)
    }

    fn at(&self, offset: u64) -> Source {
        self.sources.range(..=offset).next_back().map_or(Source::Lower, |(_, &source)| source)
    }

    fn assign(&mut self, start: u64, end: u64, source: Source) {
        if start >= end { return; }
        let before = self.sources.range(..start).next_back().map_or(Source::Lower, |(_, &v)| v);
        let after = self.at(end);
        while let Some((&point, _)) = self.sources.range(start..=end).next() {
            self.sources.remove(&point);
        }
        if before != source { self.sources.insert(start, source); }
        if after != source { self.sources.insert(end, after); }
    }

    fn region(&self, offset: u64, end: u64, lower_size: u64) -> (Source, u64) {
        let next = self.sources.range((Excluded(offset),Unbounded)).next().map_or(end, |(&at,_)| at.min(end));
        match self.at(offset) {
            Source::Lower if offset >= lower_size => (Source::Hole, next),
            Source::Lower => (Source::Lower, next.min(lower_size)),
            source => (source, next),
        }
    }

    pub(super) fn write(&mut self, start: u64, count: usize) {
        let end = start + count as u64;
        self.assign(start, end, Source::Upper);
        self.size.set(Some(self.size.get().expect("pinned recipe").max(end)));
    }

    pub(super) fn resize(&mut self, size: u64) {
        let old = self.size.get().expect("pinned recipe");
        if size < old {
            // Later extension must never revive truncated lower or upper bytes.
            self.sources.split_off(&size);
            self.sources.insert(size, Source::Hole);
        }
        self.size.set(Some(size));
    }

    pub(super) fn allocate(&mut self, mode: i32, start: u64, end: u64) {
        let old = self.size.get().expect("pinned recipe");
        if mode & 1 == 0 { self.size.set(Some(old.max(end))); }
        if mode == 3 {
            self.assign(start, end, Source::Hole);
        } else if mode & 16 != 0 {
            self.assign(start, end, Source::Zero);
        } else {
            let lower_size = self.index.get().unwrap().recipe().logical_bytes;
            let mut at = start;
            while at < end {
                let (source, next) = self.region(at, end, lower_size);
                if source == Source::Hole { self.assign(at, next, Source::Zero); }
                at = next;
            }
        }
    }

    // SEEK_DATA/HOLE describe allocated blocks. A partial-page zero or punch
    // can mask lower bytes while the remainder of that page is still data.
    fn allocated_runs(&self, size: u64, mut visit: impl FnMut(u64,u64) -> bool) {
        let mut pending: Option<(u64,u64)> = None;
        let mut at = 0;
        let lower = *self.metadata.original_size.get().expect("sized recipe");
        while at < size {
            let (source,next) = self.region(at,size,lower);
            if source != Source::Hole {
                let start = at / self.block * self.block;
                let end = next.div_ceil(self.block) * self.block;
                match pending {
                    Some((left,right)) if start <= right => pending = Some((left,end.max(right))),
                    Some((left,right)) => {
                        if !visit(left,right) { return; }
                        pending = Some((start,end));
                    },
                    None => pending = Some((start,end)),
                }
            }
            at = next;
        }
        if let Some((left,right)) = pending { visit(left,right); }
    }

    pub(super) fn stat(&self, store: &Store) -> io::Result<(u64,u64)> {
        let size = self.size(store)?;
        let mut bytes = 0;
        self.allocated_runs(size, |a,b| { bytes += b-a; true });
        Ok((size,bytes.div_ceil(512)))
    }

    pub(super) fn seek(&self, store: &Store, offset: i64, whence: i32) -> io::Result<i64> {
        if !matches!(whence, sparse::SEEK_DATA | sparse::SEEK_HOLE) { return Err(errno(22)); }
        let size = self.size(store)?;
        if offset < 0 || offset as u64 >= size { return Err(errno(6)); }
        let at = offset as u64;
        let mut found = (whence == sparse::SEEK_HOLE).then_some(at);
        self.allocated_runs(size, |left,right| {
            if at >= right { return true; }
            found = Some(if whence == sparse::SEEK_DATA { at.max(left) }
                         else if at >= left { right.min(size) } else { at });
            false
        });
        found.map(|at| at as i64).ok_or_else(|| errno(6))
    }

    pub(super) fn reader<'a>(&'a self, store: &'a Store, upper: Option<&'a File>, start: u64, end: u64)
        -> io::Result<RecipeReader<'a>>
    {
        let index = self.pin(store)?;
        Ok(RecipeReader { recipe: self, index, store, upper, offset: start, end, cached: None })
    }

    pub(super) fn span(&self, store: &Store, upper: Option<&File>, start: u64, count: usize)
        -> io::Result<(File, u64, usize)>
    {
        let index = self.pin(store)?;
        if count == 0 { return Ok((extents::scratch_file()?, 0, 0)); }
        let end = start + count as u64;
        let (source, next) = self.region(start, end, index.recipe().logical_bytes);
        if next == end {
            if source == Source::Upper { return Ok((upper.ok_or_else(|| errno(5))?.try_clone()?, start, count)); }
            if source == Source::Lower {
                let span = index.spans(start, count as u64).next().ok_or_else(|| errno(5))?;
                if span.length == count as u64 { return Ok((span.open(store)?, span.chunk_offset, count)); }
            }
        }
        Ok((self.exact(store, upper, start, end)?, 0, count))
    }

    pub(super) fn exact(&self, store: &Store, upper: Option<&File>, start: u64, end: u64) -> io::Result<File> {
        use std::os::fd::AsRawFd;
        let mut tmp = extents::scratch_file()?;
        io::copy(&mut self.reader(store, upper, start, end)?, &mut tmp)?;
        File::open(format!("/proc/self/fd/{}", tmp.as_raw_fd()))
    }
}

pub(super) struct RecipeReader<'a> {
    recipe: &'a RecipeFile,
    index: &'a ChunkIndex,
    store: &'a Store,
    upper: Option<&'a File>,
    offset: u64,
    end: u64,
    cached: Option<(ChunkSpan, Vec<u8>)>,
}

impl Read for RecipeReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.offset >= self.end || buffer.is_empty() { return Ok(0); }
        let (source, end) = self.recipe.region(self.offset, self.end, self.index.recipe().logical_bytes);
        let mut count = (end - self.offset).min(buffer.len() as u64) as usize;
        match source {
            Source::Hole | Source::Zero => buffer[..count].fill(0),
            Source::Upper => self.upper.ok_or_else(|| errno(5))?.read_exact_at(&mut buffer[..count], self.offset)?,
            Source::Lower => {
                if !self.cached.as_ref().is_some_and(|(s,_)| self.offset >= s.logical_offset && self.offset - s.logical_offset < s.length) {
                    let span = self.index.spans(self.offset, u64::MAX).next().ok_or_else(|| errno(5))?;
                    // Release the previous buffer first so crossing a boundary
                    // never retains more than one authenticated chunk here.
                    self.cached.take();
                    self.cached = Some((span, span.read_verified(self.store)?));
                }
                let (span, bytes) = self.cached.as_ref().unwrap();
                let within = self.offset - span.logical_offset;
                count = count.min((span.length - within) as usize);
                let start = (span.chunk_offset + within) as usize;
                buffer[..count].copy_from_slice(&bytes[start..start + count]);
            }
        }
        self.offset += count as u64;
        Ok(count)
    }
}

#[cfg(test)]
mod tests;
