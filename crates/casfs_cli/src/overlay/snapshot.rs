use super::*;
use casfs_core::manifest::{Entry, ManifestXattrs};

impl Overlay {
    pub(super) fn ensure_mutable(&self) -> io::Result<()> {
        self.journal_health()?;
        if self.frozen {
            Err(errno(16))
        } else {
            Ok(())
        }
    }

    fn ensure_no_writers(&self) -> io::Result<()> {
        if self.handles.values().any(|h| h.flags & file::ACCMODE != 0) {
            return Err(errno(16));
        }
        Ok(())
    }

    /// Block new opens for writing and namespace, mode, and content mutations.
    /// Callers quiesce writers and sync the mounted filesystem before export.
    pub fn freeze(&mut self) -> io::Result<()> {
        self.allow_namespace()?;
        self.ensure_mutable()?;
        self.ensure_no_writers()?;
        self.frozen = true;
        Ok(())
    }

    pub fn thaw(&mut self) {
        self.frozen = false;
    }

    /// Enumerate the visible tree, ignoring retained unlinked inodes. A raw
    /// full-path sort is needed: a sibling such as a- sorts before a/child.
    fn snapshot_paths(&self) -> io::Result<Vec<(Vec<u8>, u64)>> {
        let mut paths = Vec::new();
        let mut dirs = vec![(Vec::new(), ROOT)];
        while let Some((prefix, dir)) = dirs.pop() {
            for (name, &ino) in &self.directory(dir)?.names {
                let mut path = prefix.clone();
                if !path.is_empty() {
                    path.push(b'/');
                }
                path.extend_from_slice(name);
                if matches!(self.node(ino)?.data, Data::Dir(_)) {
                    dirs.push((path.clone(), ino));
                }
                paths.push((path, ino));
            }
        }
        paths.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Ok(paths)
    }

    fn snapshot_object(&mut self, ino: u64, backing: Backing) -> io::Result<ObjectId> {
        match backing {
            Backing::Recipe => Err(errno(95)),
            Backing::Lower(id) => {
                let regular = self.regular(ino)?;
                if regular.retained {
                    let file = regular.file.as_ref().ok_or_else(|| io::Error::other("retained inode lacks file"))?;
                    match self.store.local_object_len_unverified(id) {
                        Ok(_) => (),
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {
                            use std::os::fd::AsRawFd;
                            let source = File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
                            if self.store.put_reader(source)? != id {
                                return Err(io::Error::other("retained snapshot object changed"));
                            }
                        },
                        Err(error) => return Err(error),
                    }
                }
                Ok(id)
            },
            Backing::Upper(Some(id)) => match self.store.local_object_len_unverified(id) {
                Ok(_) => Ok(id),
                Err(error) if error.kind() == io::ErrorKind::NotFound => self.snapshot_object(ino, Backing::Upper(None)),
                Err(error) => Err(error),
            },
            Backing::Prefix { donor, length } => match &self.node(ino)?.data {
                Data::File(file) => file.prefix_object(&self.store, donor, length),
                _ => unreachable!("snapshot of a non-regular inode"),
            },
            Backing::Upper(None) => {
                // Use an independent open description. An FD returned to FUSE
                // can still be in use while the server holds the overlay mutex.
                let upper = File::open(self.payload(ino))?;
                let id = match &self.regular(ino)?.extents {
                    Some(extents) => self.store.put_reader(extents.reader(&upper, 0, extents.size))?,
                    None => self.store.put_reader(upper)?,
                };
                if let Data::File(f) = &mut self.nodes.get_mut(&ino).unwrap().data {
                    f.backing = Backing::Upper(Some(id));
                }
                Ok(id)
            }
        }
    }

    /// Construct a canonical manifest without rereading immutable lower objects.
    /// Each dirty upper is ingested once per content version. An interrupted
    /// snapshot can leave complete unreachable objects, never a published ref.
    pub fn snapshot(&mut self) -> io::Result<Manifest> {
        self.snapshot_with_budget(None)
    }

    pub(super) fn snapshot_with_budget(
        &mut self,
        max_logical_bytes: Option<u64>,
    ) -> io::Result<Manifest> {
        if self.chunk_limits.is_some() { return Err(errno(95)); }
        let _mutation = self.store.mutation_lease()?;
        self.allow_namespace()?;
        self.ensure_no_writers()?;
        let paths = self.snapshot_paths()?;
        if let Some(limit) = max_logical_bytes {
            self.check_logical_bytes(&paths, limit)?;
        }
        let mut entries = Vec::with_capacity(paths.len());
        let mut xattrs = ManifestXattrs::new();
        if let Some(attrs) = self.node(ROOT)?.user_xattrs.as_deref() {
            xattrs.insert(Vec::new(), attrs.clone());
        }
        let mut primary = HashMap::<u64, usize>::new();
        for (path, ino) in paths {
            let node = self.node(ino)?;
            let mode = node.mode as u16;
            let kind = if let Some(&index) = primary.get(&ino) {
                EntryKind::Alias { primary: index }
            } else {
                if let Some(attrs) = node.user_xattrs.as_deref() {
                    xattrs.insert(path.clone(), attrs.clone());
                }
                match &node.data {
                    Data::Dir(_) => EntryKind::Directory { mode },
                    Data::Link(target) => {
                        primary.insert(ino, entries.len());
                        EntryKind::Symlink {
                            mode,
                            target: target.clone(),
                        }
                    }
                    Data::File(f) => {
                        let backing = f.backing;
                        primary.insert(ino, entries.len());
                        EntryKind::Regular {
                            mode,
                            id: self.snapshot_object(ino, backing)?,
                        }
                    }
                }
            };
            entries.push(Entry { path, kind });
        }
        Manifest::from_entries(self.node(ROOT)?.mode as u16, entries)?.with_xattrs(xattrs)
    }

    /// Snapshot the current typed namespace. Keep untouched recipe identities
    /// and feed only dirty files through the canonical chunk splitter. No
    /// whole-file object is installed, including for newly created files.
    pub fn snapshot_chunked(&mut self) -> io::Result<ChunkedGeneration> {
        let limits = self.chunk_limits.ok_or_else(|| errno(95))?;
        let _mutation = self.store.mutation_lease()?;
        self.allow_namespace()?;
        self.ensure_no_writers()?;
        let paths = self.snapshot_paths()?;
        let mut entries = Vec::with_capacity(paths.len());
        let mut attrs = ManifestXattrs::new();
        if let Some(root_attrs) = self.node(ROOT)?.user_xattrs.as_deref() {
            attrs.insert(Vec::new(), root_attrs.clone());
        }
        let mut primaries = HashMap::new();
        for (path, ino) in &paths {
            let node = self.node(*ino)?;
            let mode = node.mode as u16;
            let kind = if let Some(&primary) = primaries.get(ino) {
                chunked_generation::Kind::Alias { primary }
            } else {
                if let Some(row) = node.user_xattrs.as_deref() { attrs.insert(path.clone(), row.clone()); }
                match &node.data {
                    Data::Dir(_) => chunked_generation::Kind::Directory { mode },
                    Data::Link(target) => {
                        primaries.insert(*ino, entries.len());
                        chunked_generation::Kind::Symlink { mode, target }
                    }
                    Data::File(file) => {
                        primaries.insert(*ino, entries.len());
                        let recipe = self.snapshot_recipe(*ino, file, limits)?;
                        chunked_generation::Kind::Regular { mode, recipe }
                    }
                }
            };
            entries.push(chunked_generation::Entry { path, kind });
        }
        ChunkedGeneration::from_entries(self.node(ROOT)?.mode as u16, &entries, attrs)
    }

    fn snapshot_recipe(&self, ino: u64, file: &Regular, limits: ChunkLimits) -> io::Result<ObjectId> {
        if matches!(file.backing, Backing::Recipe) {
            return file.recipe.as_ref().map(|recipe| recipe.id()).ok_or_else(|| errno(5));
        }
        if !matches!(file.backing, Backing::Upper(_)) { return Err(errno(5)); }
        if let Some(Materialized::ChunkRecipe(id)) = file.materialized.get() {
            // The previous successful put_chunked established canonical cuts and
            // the complete content hash. No intervening content edit has occurred.
            // Authenticate that exact recipe and every bounded chunk still present.
            // An unpublished snapshot can be collected while this mount is live.
            let verified = (|| -> io::Result<()> {
                let index = casfs_core::pack::fastcdc::ChunkIndex::open(&self.store, id, limits)?;
                for span in index.spans(0, index.recipe().logical_bytes) {
                    span.read_verified(&self.store)?;
                }
                Ok(())
            })();
            match verified {
                Ok(()) => return Ok(id),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }
        let upper = File::open(self.payload(ino))?;
        let id = if let Some(recipe) = &file.recipe {
            let reader = recipe.reader(&self.store, Some(&upper), 0, recipe.size(&self.store)?)?;
            self.store.put_chunked(reader, limits)?.0
        } else {
            self.store.put_chunked(upper, limits)?.0
        };
        file.materialized.set(Some(Materialized::ChunkRecipe(id)));
        Ok(id)
    }

    fn check_logical_bytes(&self, paths: &[(Vec<u8>, u64)], limit: u64) -> io::Result<()> {
        let mut charged = HashSet::new();
        let mut total = 0u64;
        for (_, ino) in paths {
            let Data::File(file) = &self.node(*ino)?.data else {
                continue;
            };
            if !charged.insert(*ino) {
                continue;
            }
            // A sparse upper is ingested as logical bytes. Untouched lowers
            // also count: the manager verifies their payloads before success.
            let len = self.logical_regular_len(*ino, file)?;
            total = total.checked_add(len).filter(|&bytes| bytes <= limit).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "journal export exceeds logical byte limit")
            })?;
        }
        Ok(())
    }

    /// Count all live nodes, including open or lookup-held unlinked inodes.
    pub fn mount_quota_usage(&self) -> io::Result<(u64, u64)> {
        if !self.directory_plus_enabled() || self.journal.is_some() {
            return Err(io::Error::from_raw_os_error(95));
        }
        let mut bytes = 0u64;
        for (ino, node) in &self.nodes {
            let size = match &node.data {
                Data::File(file) => self.logical_regular_len(*ino, file)?,
                Data::Link(target) => target.len() as u64,
                Data::Dir(_) => 0,
            };
            bytes = bytes.checked_add(size).ok_or_else(|| io::Error::other("quota byte count overflow"))?;
        }
        Ok((bytes, u64::try_from(self.nodes.len()).map_err(io::Error::other)?))
    }

    /// Query logical EOF for accounting. This neither reads nor hashes file contents.
    pub(super) fn logical_regular_len(&self, ino: u64, file: &Regular) -> io::Result<u64> {
        if let Some(recipe) = &file.recipe { return recipe.size(&self.store); }
        match file.backing {
            Backing::Recipe => Err(errno(5)),
            Backing::Lower(id) => match &file.file {
                Some(file) => Ok(file.metadata()?.len()), None => self.store.local_object_len_unverified(id),
            },
            Backing::Prefix { length, .. } => Ok(u64::from(length)),
            Backing::Upper(_) => match &file.file {
                Some(fd) => Ok(fd.metadata()?.len()),
                None => Ok(fs::metadata(self.payload(ino))?.len()),
            },
        }
    }
}
