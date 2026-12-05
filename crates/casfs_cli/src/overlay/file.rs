use super::*;
use std::{
    fs::OpenOptions,
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
};

pub(super) const ACCMODE: i32 = 3;
const WRONLY: i32 = 1;
const EXCL: i32 = 0o200;
const TRUNC: i32 = 0o1000;
const APPEND: i32 = 0o2000;
const COMPOSE_LIMIT: u64 = 64 * 1024;

impl Regular {
    fn visible_size(&self, physical: u64) -> u64 {
        match self.backing {
            Backing::Prefix { length, .. } => u64::from(length),
            _ => physical,
        }
    }

    pub(super) fn prefix_object(
        &self,
        store: &Store,
        donor: ObjectId,
        length: u16,
    ) -> io::Result<ObjectId> {
        if let Some(Materialized::PrefixObject(id)) = self.materialized.get() {
            match store.local_object_len_unverified(id) {
                Ok(_) => return Ok(id),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }
        let mut bytes = vec![0; usize::from(length)];
        match &self.file {
            Some(file) => file.read_exact_at(&mut bytes, 0)?,
            None => store
                .open_verified_sized(donor, u64::from(length) + 1)?
                .read_exact_at(&mut bytes, 0)?,
        }
        let id = store.put(&bytes)?;
        self.materialized.set(Some(Materialized::PrefixObject(id)));
        Ok(id)
    }

    fn compatibility_fd(&self, store: &Store, donor: ObjectId, length: u16) -> io::Result<&File> {
        let _mutation = store.mutation_lease()?;
        if let Some(file) = self.exact_fd.get() {
            return Ok(file);
        }
        let id = self.prefix_object(store, donor, length)?;
        let file = store.open_verified_sized(id, u64::from(length))?;
        Ok(self.exact_fd.get_or_init(|| file))
    }
}

impl Overlay {
    pub(super) fn regular(&self, ino: u64) -> io::Result<&Regular> {
        match &self.node(ino)?.data {
            Data::File(f) => Ok(f),
            Data::Dir(_) => Err(errno(21)),
            Data::Link(_) => Err(errno(40)),
        }
    }

    pub(super) fn regular_mut(&mut self, ino: u64) -> &mut Regular {
        match &mut self.nodes.get_mut(&ino).unwrap().data {
            Data::File(f) => f,
            _ => unreachable!("validated regular inode"),
        }
    }

    fn new_payload(&self, ino: u64) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.payload(ino))
    }

    pub(super) fn remove_payload(&self, ino: u64) -> io::Result<()> {
        if matches!(
            &self.nodes[&ino].data,
            Data::File(Regular {
                backing: Backing::Upper(_),
                ..
            })
        ) {
            fs::remove_file(self.payload(ino))?;
        }
        Ok(())
    }

    pub(super) fn open_backing(&self, ino: u64) -> io::Result<File> {
        match self.regular(ino)?.backing {
            Backing::Recipe => Err(errno(95)), // A recipe has no single payload FD.
            Backing::Lower(id) => self.store.open_verified(id),
            Backing::Prefix { donor, length, .. } => {
                self.store.open_verified_sized(donor, u64::from(length) + 1)
            }
            Backing::Upper(_) => OpenOptions::new()
                .read(true)
                .write(self.journal.is_none())
                .open(self.payload(ino)),
        }
    }

    fn pin(&mut self, ino: u64) -> io::Result<()> {
        let regular = self.regular(ino)?;
        if let Some(recipe) = &regular.recipe {
            recipe.pin(&self.store)?;
            if matches!(regular.backing, Backing::Recipe) { return Ok(()); }
        }
        if self.regular(ino)?.file.is_none() {
            let file = self.open_backing(ino)?;
            self.regular_mut(ino).file = Some(file);
        }
        Ok(())
    }

    pub(super) fn file_stat(&mut self, ino: u64) -> io::Result<(u64, u64)> {
        let r = self.regular(ino)?;
        if let Some(recipe) = &r.recipe {
            return recipe.stat(&self.store);
        }
        if let Some(extents) = &r.extents { return Ok((extents.size, extents.blocks)); }
        if let Some(f) = &r.file {
            let m = f.metadata()?;
            return Ok((r.visible_size(m.len()), m.blocks()));
        }
        if let Some(stat) = r.lower_stat {
            return Ok(stat);
        }
        let m = self.open_backing(ino)?.metadata()?;
        let stat = (r.visible_size(m.len()), m.blocks());
        if !matches!(r.backing, Backing::Upper(_)) {
            self.regular_mut(ino).lower_stat = Some(stat);
        }
        Ok(stat)
    }

    // Install the upper only after both the copy and the original mutation
    // succeed. A failed first write must not strand a full copy on tmpfs.
    fn mutate<R>(
        &mut self,
        ino: u64,
        copy_limit: Option<u64>,
        change: impl FnOnce(&File) -> io::Result<R>,
    ) -> io::Result<R> {
        self.ensure_mutable()?;
        self.pin(ino)?;
        let r = self.regular(ino)?;
        let source = r.file.as_ref().unwrap();
        if let Some(extents) = &r.extents {
            let stage = journal::Stage::new(&self.upper)?;
            let end = extents.size.min(copy_limit.unwrap_or(extents.size));
            let mut writer = stage.fd();
            io::copy(&mut extents.reader(source, 0, end), &mut writer)?;
            let changed = change(stage.fd())?;
            let file = stage.publish(&self.payload(ino))?;
            let node = self.regular_mut(ino);
            node.file = Some(file);
            node.extents = None;
            node.exact_fd.take();
            node.backing = Backing::Upper(None);
            self.nodes.get_mut(&ino).unwrap().times.modify(realtime_ns());
            return Ok(changed);
        }
        if matches!(r.backing, Backing::Upper(_)) {
            // Re-read the upper after any attempted in-place content change.
            let regular = self.regular_mut(ino);
            regular.materialized.set(None);
            regular.exact_fd.take();
            regular.backing = Backing::Upper(None);
            let changed = change(regular.file.as_ref().expect("pinned upper"))?;
            self.nodes
                .get_mut(&ino)
                .unwrap()
                .times
                .modify(realtime_ns());
            return Ok(changed);
        }
        let original = r.visible_size(source.metadata()?.len());
        let extent = copy_limit.unwrap_or(original).min(original);
        let upper = self.new_payload(ino)?;
        let result = (|| {
            sparse::copy_up(source, &upper, extent)?;
            change(&upper)
        })();
        let changed = match result {
            Ok(value) => value,
            Err(e) => {
                drop(upper);
                fs::remove_file(self.payload(ino))?;
                return Err(e);
            }
        };
        let r = self.regular_mut(ino);
        r.exact_fd.take();
        r.materialized.set(None);
        r.file = Some(upper);
        r.retained = false;
        r.backing = Backing::Upper(None);
        r.lower_stat = None;
        self.nodes
            .get_mut(&ino)
            .unwrap()
            .times
            .modify(realtime_ns());
        Ok(changed)
    }

    fn unpin_idle(&mut self, ino: u64) {
        let node = self.nodes.get_mut(&ino).unwrap();
        if node.opens == 0 {
            if let Data::File(f) = &mut node.data {
                if let Some(recipe) = &mut f.recipe { recipe.unpin(); }
                if !f.retained { f.file = None; }
                f.exact_fd.take();
            }
        }
    }

    fn next_fh(&mut self) -> io::Result<u64> {
        let h = self.next_handle;
        // The adapter packs the file/directory tag in the low bit.
        if h > u64::MAX / 2 {
            return Err(errno(75));
        }
        self.next_handle += 1;
        Ok(h)
    }

    fn register(&mut self, h: u64, ino: u64, flags: i32) {
        self.handles.insert(h, Handle { ino, flags });
        self.nodes.get_mut(&ino).unwrap().opens += 1;
    }

    pub fn open_dir(&mut self, path: &[u8]) -> io::Result<u64> {
        let ino = self.resolve(path)?;
        self.open_dir_ino(ino)
    }

    pub fn open_dir_ino(&mut self, ino: u64) -> io::Result<u64> {
        self.directory(ino)?;
        let h = self.next_fh()?;
        self.register(h, ino, 0);
        Ok(h)
    }

    pub fn open(&mut self, path: &[u8], flags: i32) -> io::Result<u64> {
        let ino = self.resolve(path)?;
        self.open_ino(ino, flags)
    }

    pub fn open_ino(&mut self, ino: u64, flags: i32) -> io::Result<u64> {
        if flags & (ACCMODE | TRUNC) != 0 {
            self.ensure_mutable()?;
        }
        if flags & ACCMODE == ACCMODE {
            return Err(errno(22));
        }
        let h = self.next_fh()?;
        self.pin(ino)?;
        if flags & TRUNC != 0 {
            let result = if self.journal.is_some() {
                self.setattr_ino(ino, Some(0), None, 0, None, None)
            } else if self.regular(ino)?.recipe.is_some() {
                self.edit_recipe(ino, |file, recipe| {
                    file.set_len(0)?;
                    recipe.resize(0);
                    Ok(())
                })
            } else {
                self.mutate(ino, Some(0), |f| f.set_len(0))
            };
            if let Err(e) = result {
                self.unpin_idle(ino);
                return Err(e);
            }
        }
        self.register(h, ino, flags);
        Ok(h)
    }

    pub fn create(&mut self, path: &[u8], mode: u32, flags: i32) -> io::Result<u64> {
        self.ensure_mutable()?;
        if flags & ACCMODE == ACCMODE {
            return Err(errno(22));
        }
        let (dir, name) = match self.vacant(path) {
            Err(e) if e.raw_os_error() == Some(17) && flags & EXCL == 0 => {
                return self.open(path, flags)
            }
            other => other?,
        };
        let h = self.next_fh()?;
        if self.journal.is_some() {
            let ino = self.journal_create(dir, name, mode)?;
            self.register(h, ino, flags);
            return Ok(h);
        }
        let ino = self.allocate(
            mode,
            Data::File(Regular {
                recipe: None,
                extents: None,
                backing: Backing::Upper(None),
                file: None,
                retained: false,
                lower_stat: None,
                exact_fd: OnceCell::new(),
                materialized: Cell::new(None),
            }),
        )?;
        let file = match self.new_payload(ino) {
            Ok(f) => f,
            Err(e) => {
                self.nodes.remove(&ino);
                return Err(e);
            }
        };
        self.regular_mut(ino).file = Some(file);
        self.attach_live(dir, name, ino);
        self.register(h, ino, flags);
        Ok(h)
    }

    fn readable(&self, h: u64) -> io::Result<&Regular> {
        let handle = self.by_handle(h)?;
        if handle.flags & ACCMODE == WRONLY {
            return Err(errno(9));
        }
        if self.journal.is_none() { self.node(handle.ino)?.times.read(); }
        self.regular(handle.ino)
    }

    /// Return a descriptor whose EOF is the logical EOF. On a donor prefix this
    /// materializes a bounded immutable object in the CAS tier, shared by
    /// digest across inodes and snapshots. Mounted reads use `read_span`.
    pub fn read_fd(&self, h: u64) -> io::Result<&File> {
        let r = self.readable(h)?;
        if let Some(recipe) = &r.recipe {
            if let Some(cached) = r.exact_fd.get() { return Ok(cached); }
            let fd = recipe.exact(&self.store, r.file.as_ref(), 0, recipe.size(&self.store)?)?;
            return Ok(r.exact_fd.get_or_init(|| fd));
        }
        if let Some(extents) = &r.extents {
            if let Some(cached) = r.exact_fd.get() { return Ok(cached); }
            let upper = r.file.as_ref().expect("open handle pins upper");
            let snapshot = extents.snapshot_fd(upper, 0, extents.size)?;
            return Ok(r.exact_fd.get_or_init(|| snapshot));
        }
        if let Backing::Prefix { donor, length } = r.backing {
            return r.compatibility_fd(&self.store, donor, length);
        }
        Ok(r.file.as_ref().expect("open handle pins inode"))
    }

    /// Bound overlap checks before assembling any mixed backing range.
    pub fn readable_bytes(&self, h: u64, offset: u64, count: usize) -> io::Result<usize> {
        let regular = self.readable(h)?;
        let len = self.logical_regular_len(self.by_handle(h)?.ino, regular)?;
        Ok(len.saturating_sub(offset).min(count as u64) as usize)
    }

    /// Duplicate the immutable/current file while under the overlay lock.
    /// Only the returned range is part of the logical inode.
    pub fn read_span(&self, h: u64, offset: u64, count: usize) -> io::Result<(File, u64, usize)> {
        let r = self.readable(h)?;
        if let Some(recipe) = &r.recipe {
            let available = recipe.size(&self.store)?.saturating_sub(offset).min(count as u64);
            if available != 0 && matches!(r.backing, Backing::Recipe) {
                if let Some(readers) = &self.read_ahead {
                    return readers.span(h, self.by_handle(h)?.ino, recipe, &self.store, offset, available as usize);
                }
            }
            return recipe.span(&self.store, r.file.as_ref(), offset, available as usize);
        }
        let file = r.file.as_ref().expect("open handle pins inode");
        let length = r.visible_size(file.metadata()?.len());
        let available = length.saturating_sub(offset).min(count as u64) as usize;
        if let Some(extents) = &r.extents { return extents.span(file, offset, available); }
        Ok((file.try_clone()?, offset, available))
    }

    pub fn write(&mut self, h: u64, offset: u64, bytes: &[u8]) -> io::Result<usize> {
        let flags = self.by_handle(h)?.flags;
        self.write_with_flags(h, offset, bytes, flags)
    }

    /// F_SETFL can change O_APPEND on a live open description. The FUSE
    /// request supplies its current status flags; access rights remain those
    /// of the original handle. For dirty mmap pages the caller clears APPEND
    /// so the kernel's writeback offset selects the page being flushed.
    pub fn write_with_flags(
        &mut self,
        h: u64,
        offset: u64,
        bytes: &[u8],
        request_flags: i32,
    ) -> io::Result<usize> {
        self.ensure_mutable()?;
        let handle = self.by_handle(h)?;
        if handle.flags & ACCMODE == 0 {
            return Err(errno(9));
        }
        if bytes.is_empty() {
            return Ok(0);
        }
        let size = if let Some(recipe) = &self.regular(handle.ino)?.recipe {
            recipe.size(&self.store)?
        } else {
            self.file_stat(handle.ino)?.0
        };
        let position = if request_flags & APPEND != 0 {
            size
        } else {
            offset
        };
        if self.journal.is_some() {
            return self.journal_write(handle.ino, size, position, bytes);
        }
        if self.chunk_limits.is_some() {
            if self.regular(handle.ino)?.recipe.is_some() {
                return self.edit_recipe(handle.ino, |file, recipe| {
                    let written = file.write_at(bytes, position)?;
                    recipe.write(position, written);
                    Ok(written)
                });
            }
            return self.mutate(handle.ino, None, |file| file.write_at(bytes, position));
        }
        let reused = if position == 0 && bytes.len() as u64 >= size {
            self.reuse_object(handle.ino, bytes)?
        } else {
            self.reuse_composed(handle.ino, size, position, bytes)?
        };
        if reused {
            return Ok(bytes.len());
        }
        if let Some(written) = self.write_extent(handle.ino, size, position, bytes)? {
            return Ok(written);
        }
        self.mutate(handle.ino, None, |f| f.write_at(bytes, position))
    }

    fn edit_recipe<R>(&mut self, ino: u64,
                      edit: impl FnOnce(&File, &mut recipe::RecipeFile) -> io::Result<R>) -> io::Result<R> {
        self.ensure_mutable()?;
        self.pin(ino)?;
        let first = matches!(self.regular(ino)?.backing, Backing::Recipe);
        if first {
            if let Some(readers) = &mut self.read_ahead { readers.invalidate(ino); }
            let size = self.file_stat(ino)?.0;
            let upper = self.new_payload(ino)?;
            if let Err(error) = upper.set_len(size) {
                fs::remove_file(self.payload(ino))?;
                return Err(error);
            }
            self.regular_mut(ino).file = Some(upper);
        }
        let regular = self.regular_mut(ino);
        regular.materialized.set(None);
        regular.exact_fd.take();
        let result = edit(regular.file.as_ref().unwrap(), regular.recipe.as_deref_mut().unwrap());
        if result.is_ok() {
            regular.backing = Backing::Upper(None);
            self.nodes.get_mut(&ino).unwrap().times.modify(realtime_ns());
        } else if first {
            regular.file.take();
            fs::remove_file(self.payload(ino))?;
        }
        result
    }

    /// Keep a private sparse payload for in-bounds edits to a dense local
    /// lower. Origin mounts use ordinary copy-up so idle dirty inodes do not
    /// pin verified files in the bounded origin cache.
    fn write_extent(
        &mut self, ino: u64, size: u64, offset: u64, bytes: &[u8],
    ) -> io::Result<Option<usize>> {
        let length = bytes.len() as u64;
        if size <= COMPOSE_LIMIT || length >= size || length > size.saturating_sub(offset)
            || self.store.origin_enabled()
        {
            return Ok(None);
        }
        let regular = self.regular(ino)?;
        let pinned = regular.file.as_ref().expect("open handle pins file");
        let written = if regular.extents.is_some() {
            pinned.write_at(bytes, offset)?
        } else {
            if !matches!(regular.backing, Backing::Lower(_)) {
                return Ok(None);
            }
            // A dense lower remains logically dense after in-bounds writes.
            // Keep existing hole semantics for sparse lowers.
            match sparse::seek_extent(pinned, size, 0, sparse::SEEK_HOLE) {
                Ok(hole) if hole as u64 == size => (),
                Ok(_) => return Ok(None),
                Err(e) if matches!(e.raw_os_error(), Some(22 | 95)) => return Ok(None),
                Err(e) => return Err(e),
            }
            let extents = extents::DirtyExtents::new(
                pinned.try_clone()?, size, pinned.metadata()?.blocks(),
            );
            let file = self.new_payload(ino)?;
            let written = match file.set_len(size).and_then(|()| file.write_at(bytes, offset)) {
                Ok(written) => written,
                Err(error) => {
                    fs::remove_file(self.payload(ino))?;
                    return Err(error);
                }
            };
            let regular = self.regular_mut(ino);
            regular.file = Some(file);
            regular.extents = Some(Box::new(extents));
            regular.lower_stat = None;
            regular.retained = false;
            written
        };
        let regular = self.regular_mut(ino);
        regular.extents.as_mut().expect("installed dirty upper").record(offset, offset + written as u64);
        regular.exact_fd.take();
        regular.backing = Backing::Upper(None);
        self.nodes.get_mut(&ino).unwrap().times.modify(realtime_ns());
        Ok(Some(written))
    }

    // A series of writes may finish an immutable object. Bound speculative
    // reads and hashing, retaining the untouched suffix and any sparse gap.
    fn reuse_composed(
        &mut self,
        ino: u64,
        size: u64,
        position: u64,
        bytes: &[u8],
    ) -> io::Result<bool> {
        let Some(end) = position.checked_add(bytes.len() as u64) else {
            return Ok(false);
        };
        let new_size = size.max(end);
        if new_size > COMPOSE_LIMIT {
            return Ok(false);
        }
        let mut composed = vec![0; new_size as usize];
        let file = self.regular(ino)?.file.as_ref().expect("handle pins file");
        file.read_exact_at(&mut composed[..size as usize], 0)?;
        composed[position as usize..end as usize].copy_from_slice(bytes);
        self.reuse_object(ino, &composed)
    }

    fn reuse_object(&mut self, ino: u64, bytes: &[u8]) -> io::Result<bool> {
        let id = ObjectId::of(bytes);
        let length = bytes.len() as u64;
        let (file, backing, physical_len) = match self.store.open_verified_sized(id, length) {
            Ok(file) => (file, Backing::Lower(id), length),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let Some((donor, file)) = self.store.find_prefix_donor(bytes, &self.donors)? else {
                    return Ok(false);
                };
                let visible = u16::try_from(length).map_err(|_| errno(75))?;
                (
                    file,
                    Backing::Prefix {
                        donor,
                        length: visible,
                    },
                    length + 1,
                )
            }
            Err(e) => return Err(e),
        };
        let stat = file.metadata()?;
        if stat.len() != physical_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "object length mismatch",
            ));
        }
        let retained = matches!(backing, Backing::Lower(id) if !self.donors.contains(&id));
        self.install_immutable(ino, file, backing, retained, (length, stat.blocks()))?;
        Ok(true)
    }

    fn install_immutable(&mut self, ino: u64, file: File, backing: Backing,
                         retained: bool, stat: (u64, u64)) -> io::Result<()> {
        // All handles and aliases resolve through this inode. Stage the new
        // backing before unlinking its old private payload.
        self.remove_payload(ino)?;
        if let Some(readers) = &mut self.read_ahead { readers.invalidate(ino); }
        let regular = self.regular_mut(ino);
        regular.exact_fd.take();
        regular.materialized.set(None);
        regular.file = Some(file);
        regular.extents = None;
        regular.retained = retained;
        regular.backing = backing;
        regular.lower_stat = Some(stat);
        self.nodes.get_mut(&ino).unwrap().times.modify(realtime_ns());
        Ok(())
    }

    /// Bind a complete immutable source to a distinct destination inode. The
    /// caller has established zero offsets; partial ranges and journal writes
    /// continue through their ordinary byte-copy paths. Charge logical growth
    /// before publishing, even though an immutable clone needs no upper blocks.
    pub fn try_clone_whole_file(&mut self, source: u64, destination: u64, length: u64,
                                reserve: impl FnOnce(&Self, u64) -> io::Result<()>) -> io::Result<bool> {
        self.ensure_mutable()?;
        let target = self.by_handle(destination)?;
        if target.flags & ACCMODE == 0 { return Err(errno(9)); }
        if self.journal.is_some() || self.by_handle(source)?.ino == target.ino || length == 0 {
            return Ok(false);
        }
        let regular = self.readable(source)?;
        if matches!(regular.backing, Backing::Upper(_)) { return Ok(false); }
        if matches!(regular.backing, Backing::Recipe) {
            let recipe = regular.recipe.as_ref().ok_or_else(|| errno(5))?;
            if recipe.size(&self.store)? != length { return Ok(false); }
            let old_size = self.logical_regular_len(target.ino, self.regular(target.ino)?)?;
            if old_size > length { return Ok(false); }
            reserve(self, length - old_size)?;
            let new = recipe.verified_binding(&self.store)?;
            // Only original generation recipes and their verified clones have
            // Backing::Recipe. Dirty snapshots may be unreferenced and cannot
            // be used as immutable clone sources.
            self.remove_payload(target.ino)?;
            if let Some(readers) = &mut self.read_ahead { readers.invalidate(target.ino); }
            *self.regular_mut(target.ino) = Regular::immutable(Backing::Recipe, Some(new));
            self.nodes.get_mut(&target.ino).unwrap().times.modify(realtime_ns());
            return Ok(true);
        }
        let source_file = regular.file.as_ref().expect("open source pins inode");
        let metadata = source_file.metadata()?;
        if regular.visible_size(metadata.len()) != length { return Ok(false); }
        let backing = regular.backing;
        let retained = regular.retained;
        let file = source_file.try_clone()?;
        let old_size = self.file_stat(target.ino)?.0;
        if old_size > length { return Ok(false); } // Keep an untouched destination suffix.
        reserve(self, length - old_size)?;
        self.install_immutable(target.ino, file, backing, retained, (length, metadata.blocks()))?;
        Ok(true)
    }

    pub fn truncate(&mut self, path: &[u8], size: u64, h: Option<u64>) -> io::Result<()> {
        if let Some(h) = h {
            if self.by_handle(h)?.flags & ACCMODE == 0 {
                return Err(errno(22));
            }
        }
        let ino = self.find(path, h)?;
        self.truncate_ino(ino, size)
    }

    pub fn truncate_ino(&mut self, ino: u64, size: u64) -> io::Result<()> {
        if self.journal.is_some() {
            return self.setattr_ino(ino, Some(size), None, 0, None, None);
        }
        let result = if self.regular(ino)?.recipe.is_some() {
            self.edit_recipe(ino, |file, recipe| {
                file.set_len(size)?;
                recipe.resize(size);
                Ok(())
            })
        } else {
            self.mutate(ino, Some(size), |f| f.set_len(size))
        };
        self.unpin_idle(ino);
        result
    }

    /// Query a pinned inode, including an unlinked or write-only handle.
    pub fn seek_extent(&self, h: u64, offset: i64, whence: i32) -> io::Result<i64> {
        let node = self.regular(self.by_handle(h)?.ino)?;
        if let Some(recipe) = &node.recipe { return recipe.seek(&self.store, offset, whence); }
        if let Some(extents) = &node.extents {
            if !matches!(whence, sparse::SEEK_DATA | sparse::SEEK_HOLE) { return Err(errno(22)); }
            if offset < 0 || offset as u64 >= extents.size { return Err(errno(6)); }
            return Ok(if whence == sparse::SEEK_DATA { offset } else { extents.size as i64 });
        }
        let file = node.file.as_ref().expect("open handle pins inode");
        sparse::seek_extent(file, node.visible_size(file.metadata()?.len()), offset, whence)
    }

    /// Apply Linux allocation to the private upper through the write fence.
    /// Journaled images require a durable allocation record before this can run.
    pub fn fallocate(&mut self, h: u64, mode: i32, offset: i64, len: i64) -> io::Result<()> {
        self.ensure_mutable()?;
        let handle = self.by_handle(h)?;
        if handle.flags & ACCMODE == 0 { return Err(errno(9)); }
        if offset < 0 || len <= 0 { return Err(errno(22)); }
        offset.checked_add(len).ok_or_else(|| errno(27))?;
        // Allocate, KEEP_SIZE, PUNCH_HOLE|KEEP_SIZE, and ZERO_RANGE (+ KEEP_SIZE).
        if !matches!(mode, 0 | 1 | 3 | 16 | 17) || self.journal.is_some() {
            return Err(errno(95));
        }
        if self.regular(handle.ino)?.recipe.is_some() {
            return self.edit_recipe(handle.ino, |file, recipe| {
                sparse::allocate(file, mode, offset, len)?;
                recipe.allocate(mode, offset as u64, (offset + len) as u64);
                Ok(())
            });
        }
        self.mutate(handle.ino, None, |file| sparse::allocate(file, mode, offset, len))
    }

    pub fn sync(&self, h: u64, data_only: bool) -> io::Result<()> {
        self.journal_health()?;
        let ino = self.by_handle(h)?.ino;
        let regular = self.regular(ino)?;
        if matches!(regular.backing, Backing::Recipe) { return Ok(()); }
        let f = regular.file.as_ref().unwrap();
        if data_only {
            f.sync_data()
        } else {
            f.sync_all()
        }
    }

    pub fn release(&mut self, h: u64) -> io::Result<()> {
        let handle = self.by_handle(h)?;
        if let Some(readers) = &mut self.read_ahead { readers.release(h); }
        let ino = handle.ino;
        let n = &self.nodes[&ino];
        let dead = ino != ROOT && n.opens == 1 && n.links.is_empty() && n.lookups == 0;
        let cleanup = if dead {
            self.remove_payload(ino)
        } else {
            Ok(())
        };
        self.handles.remove(&h);
        self.nodes.get_mut(&ino).unwrap().opens -= 1;
        if dead && cleanup.is_ok() {
            self.nodes.remove(&ino);
        } else {
            self.unpin_idle(ino);
        }
        cleanup
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use casfs_core::chunked_generation::{Entry, Kind};

    #[test]
    fn failed_in_place_edits_discard_snapshot_and_descriptor_hints() -> io::Result<()> {
        struct Temp(PathBuf);
        impl Drop for Temp {
            fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
        }
        let root = Temp(std::env::temp_dir().join(format!("casfs-partial-edit-{}", std::process::id())));
        fs::create_dir(&root.0)?;
        let objects = root.0.join("objects");
        let upper = root.0.join("upper");
        fs::create_dir(&objects)?;
        fs::create_dir(&upper)?;
        let store = Store::open(objects)?;
        let limits = ChunkLimits::default();
        let recipe = store.put_chunked(&b"abc"[..], limits)?.0;
        let row = Entry { path: b"base", kind: Kind::Regular { mode: 0o600, recipe } };
        let generation = ChunkedGeneration::from_entries(0o700, &[row], Default::default())?;
        let mut view = Overlay::from_chunked_generation(store.clone(), &generation, &upper, limits)?;
        let h = view.open(b"base", 2)?;
        view.write(h, 1, b"B")?;
        view.release(h)?;
        let h = view.create(b"new", 0o600, 2)?;
        view.write(h, 0, b"new")?;
        view.release(h)?;
        let before = view.snapshot_chunked()?;
        let read = view.open(b"base", 0)?;
        let mut bytes = [0; 3];
        view.read_fd(read)?.read_exact_at(&mut bytes, 0)?;
        assert_eq!(&bytes, b"aBc");

        // Model a callback which changed an already-owned byte before reporting
        // an error. The real upper write succeeds; the callback's result is ENOSPC.
        let ino = view.getattr(b"base", None)?.ino;
        let error = view.edit_recipe(ino, |file, _| -> io::Result<()> {
            file.write_all_at(b"C", 1)?;
            Err(errno(28))
        }).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(28));
        view.read_fd(read)?.read_exact_at(&mut bytes, 0)?;
        assert_eq!(&bytes, b"aCc");
        view.release(read)?;

        let ino = view.getattr(b"new", None)?.ino;
        let error = view.mutate(ino, None, |file| -> io::Result<()> {
            file.write_all_at(b"N", 0)?;
            Err(errno(28))
        }).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(28));
        let after = view.snapshot_chunked()?;
        for (path, expected) in [(b"base".as_slice(), b"aCc"), (b"new", b"New")] {
            let old = before.open_file(&store, path, limits)?.recipe_id();
            let new = after.open_file(&store, path, limits)?;
            assert_ne!(new.recipe_id(), old);
            assert_eq!(new.verify_content(&store)?, ObjectId::of(expected));
        }
        Ok(())
    }
}
