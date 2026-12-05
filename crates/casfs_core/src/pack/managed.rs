//! Installed packs are immutable. Publish and sync a complete pack before
//! unlinking any of its loose objects. The directory flock excludes collectors
//! and writers, while readers keep pinned loose or pack file descriptors.
use super::{indexed::PackIndex, PackLimits, PackReader};
use crate::{digest::IncrementalHash, pinned, ObjectId, Pending, Store};
use std::{
    fs::{self, File, Metadata},
    io::{self, ErrorKind, Seek, Write},
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::{Arc, Mutex},
};

pub const PACK_DIRECTORY: &str = ".casfs-packs";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Compaction {
    pub packs_created: u32,
    pub loose_removed: u32,
    pub logical_bytes: u64,
}

#[derive(Debug, Default)]
pub(crate) struct Catalog {
    stamp: Option<(u64, u64, i64, i64)>,
    indexes: Vec<(PathBuf, Arc<PackIndex>)>,
}

pub(crate) type SharedCatalog = Arc<Mutex<Catalog>>;

pub(crate) enum LocalObject {
    Loose(File, Metadata),
    Packed(PackReader, u64),
}

impl LocalObject {
    pub(crate) fn len(&self) -> u64 {
        match self { Self::Loose(_, m) => m.len(), Self::Packed(_, len) => *len }
    }

    // Callers only pass private buffers, staging files, or io::sink().
    pub(crate) fn read(self, id: ObjectId, out: impl Write) -> io::Result<u64> {
        match self {
            Self::Loose(f, m) => pinned::read_verified(f, &m, id, out),
            Self::Packed(p, _) => p.read_into_private(id, out),
        }
    }

    pub(crate) fn verified_file(self, id: ObjectId) -> io::Result<File> {
        match self {
            Self::Loose(mut f, m) => {
                pinned::read_verified(f.try_clone()?, &m, id, io::sink())?;
                f.rewind()?;
                Ok(f)
            }
            Self::Packed(p, _) => {
                // A File has no bounded slice view. Give FD consumers an
                // anonymous verified snapshot; ordinary get reads the pack directly.
                let (name, mut out) = Pending::create(&std::env::temp_dir(), "casfs-packed")?;
                let reader = File::open(name.path())?;
                name.unlink()?;
                p.read_into_private(id, &mut out)?;
                Ok(reader)
            }
        }
    }
}

impl Store {
    fn with_packs<T>(&self, read: impl FnOnce(&[(PathBuf, Arc<PackIndex>)]) -> T) -> io::Result<T> {
        let path = self.root.join(PACK_DIRECTORY);
        let m = match fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() => m,
            Ok(_) => return Err(io::Error::new(ErrorKind::InvalidData, "invalid managed pack directory")),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(read(&[])),
            Err(e) => return Err(e),
        };
        let stamp = (m.dev(), m.ino(), m.ctime(), m.ctime_nsec());
        let mut catalog = self.packs.lock().map_err(|_| io::Error::other("pack catalog lock poisoned"))?;
        if catalog.stamp != Some(stamp) {
            let mut indexes = Vec::new();
            for row in fs::read_dir(path)? {
                let row = row?;
                let name = row.file_name();
                let name = name.to_str().ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid pack name"))?;
                if name.starts_with(".pack-") { continue; } // private build temporary
                let _: ObjectId = name.parse()?;
                // The absolute managed reader limits cover every supported
                // PackLimits profile. Compaction checks the caller's limits.
                let path = row.path();
                let reader = match PackReader::open(&path, PackLimits::maximum()) {
                    Ok(reader) => reader,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                // Dropping the reader releases its FD. The catalog must never
                // retain an inode after GC has unlinked its last name.
                indexes.push((path, reader.into_index()));
            }
            catalog.indexes = indexes;
            catalog.stamp = Some(stamp);
        }
        Ok(read(&catalog.indexes))
    }

    pub(crate) fn packed(&self, id: ObjectId) -> io::Result<Option<LocalObject>> {
        self.with_packs(|packs| {
            for (path, index) in packs {
                if let Some(len) = index.object_len(id) {
                    match index.pin(path) {
                        Ok(reader) => return Ok(Some(LocalObject::Packed(reader, len))),
                        Err(e) if e.kind() == ErrorKind::NotFound => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
            Ok(None)
        })?
    }

    pub(crate) fn local_object(&self, id: ObjectId) -> io::Result<LocalObject> {
        match pinned::regular_reader(&self.path(id)) {
            Ok(f) => { let m = f.metadata()?; Ok(LocalObject::Loose(f, m)) }
            Err(e) if e.kind() == ErrorKind::NotFound => self.packed(id)?.ok_or(e),
            Err(e) => Err(e),
        }
    }

    /// Verified index roster of installed packs, excluding loose objects.
    pub fn packed_ids(&self) -> io::Result<Vec<ObjectId>> {
        self.with_packs(|packs| packs.iter().flat_map(|(_, index)| index.ids()).collect())
    }

    /// Compact canonical loose names into a new indexed pack and reclaim the
    /// loose links. Re-running finishes cleanup after interruption.
    pub fn compact_loose(&self, limits: PackLimits) -> io::Result<Compaction> {
        limits.check()?;
        self.chunk_local()?;
        let _guard = self.directory_lease(2)?;
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if let Some(id) = entry.file_name().to_str().and_then(|s| s.parse::<ObjectId>().ok()) {
                if ids.len() >= limits.max_objects as usize {
                    return Err(io::Error::new(ErrorKind::InvalidInput, "loose object count exceeds pack budget"));
                }
                ids.push(id);
            }
        }
        let mut counts = Compaction::default();
        if ids.is_empty() { return Ok(counts); }
        ids.sort_unstable();
        let mut fresh = Vec::new();
        for &id in &ids {
            if self.packed(id)?.is_none() { fresh.push(id); }
        }
        if !fresh.is_empty() {
            let directory = self.root.join(PACK_DIRECTORY);
            match fs::create_dir(&directory) {
                Ok(()) => self.sync_dir()?,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    pinned::directory_reader(&directory)?;
                }
                Err(e) => return Err(e),
            }
            let mut name = IncrementalHash::new()?;
            for id in &fresh { name.update(&id.0)?; }
            let destination = directory.join(name.finish()?.0.to_string());
            PackReader::build_held(self, fresh, &destination, limits)?;
            // A userspace cache must also observe changes on coarse timestamp filesystems.
            self.packs.lock().map_err(|_| io::Error::other("pack catalog lock poisoned"))?.stamp = None;
            counts.packs_created = 1;
        }
        for id in ids {
            let packed = self.packed(id)?.ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "published pack missing object"))?;
            let len = packed.read(id, io::sink())?;
            // Also authenticate any duplicate loose entry left by an earlier
            // run. Preserve contrary evidence instead of unlinking damaged data.
            let loose = pinned::regular_reader(&self.path(id))?;
            let meta = loose.metadata()?;
            pinned::read_verified(loose, &meta, id, io::sink())?;
            fs::remove_file(self.path(id))?;
            counts.loose_removed += 1;
            counts.logical_bytes += len;
        }
        self.sync_dir()?;
        Ok(counts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn open_pack_files(directory: &std::path::Path) -> io::Result<Vec<PathBuf>> {
        let mut names = Vec::new();
        for fd in fs::read_dir("/proc/self/fd")? {
            match fs::read_link(fd?.path()) {
                Ok(target) if target.starts_with(directory) => names.push(target),
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(names)
    }

    #[test]
    fn cached_roster_pins_only_the_pack_being_read() -> io::Result<()> {
        let n = crate::TEMP.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("casfs-pack-fds-{}-{n}", std::process::id()));
        fs::create_dir(&root)?;
        struct Cleanup(PathBuf);
        impl Drop for Cleanup { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
        let _cleanup = Cleanup(root.clone());
        let store = Store::open(&root)?;
        let first = store.put(b"live")?;
        store.compact_loose(Default::default())?;
        store.put(b"orphan")?;
        store.compact_loose(Default::default())?;
        let directory = root.join(PACK_DIRECTORY);
        assert_eq!(store.packed_ids()?.len(), 2);
        assert!(open_pack_files(&directory)?.is_empty());
        let object = store.local_object(first)?;
        let pins = open_pack_files(&directory)?;
        assert_eq!(pins.len(), 1);
        let orphan = fs::read_dir(&directory)?.collect::<io::Result<Vec<_>>>()?
            .into_iter().map(|p| p.path()).find(|p| p != &pins[0]).unwrap();
        fs::remove_file(orphan)?;
        assert_eq!(open_pack_files(&directory)?, pins);
        // An actual read already owns its descriptor. Losing the directory
        // entry during GC must not invalidate authenticated immutable bytes.
        fs::remove_file(&pins[0])?;
        let mut bytes = Vec::new();
        object.read(first, &mut bytes)?;
        assert_eq!(bytes, b"live");
        assert!(open_pack_files(&directory)?.is_empty());
        Ok(())
    }
}
