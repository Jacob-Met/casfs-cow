//! Read-only Linux OverlayFS lowerdirs for verified flat or nested Prolly manifests.
//! The cache directory is private to the materializer and must share a filesystem
//! with the immutable loose objects. Consumers mount the published path as a lowerdir.
use casfs_core::Store;
use casfs_prolly::{Digest, Directory};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{CString, OsStr};
use std::fs::{self, File, Permissions};
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct VerifiedSnapshot {
    root: Digest,
    _lease: File,
    object_dir: File,
    objects: Vec<CString>,
    links: Vec<(CString, usize)>,
    dirs: BTreeSet<PathBuf>,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

impl VerifiedSnapshot {
    /// Verify the manifest and each loose object under a shared store lease. An invalid
    /// commit never reaches publication. File names are relative Unix byte strings.
    pub fn verify(
        store: &Store,
        root: Digest,
        entries: &BTreeMap<Vec<u8>, Digest>,
    ) -> io::Result<Self> {
        if Directory::default().commit(entries) != root {
            return Err(invalid("Prolly root mismatch"));
        }
        let mut result = Self {
            root,
            _lease: store.mutation_lease()?,
            object_dir: File::open(store.object_directory())?,
            objects: vec![],
            links: vec![],
            dirs: BTreeSet::new(),
        };
        let mut pinned = HashMap::new();
        for (name, id) in entries {
            if name
                .split(|&b| b == b'/')
                .any(|part| part.is_empty() || part == b"." || part == b"..")
            {
                return Err(invalid("noncanonical path"));
            }
            let path = Path::new(OsStr::from_bytes(name));
            for dir in path
                .ancestors()
                .skip(1)
                .take_while(|p| !p.as_os_str().is_empty())
            {
                if entries.contains_key(dir.as_os_str().as_bytes()) {
                    return Err(invalid("file is also a directory"));
                }
                result.dirs.insert(dir.to_owned());
            }
            let name = CString::new(name.as_slice()).map_err(|_| invalid("NUL in path"))?;
            let index = match pinned.get(id) {
                Some(&index) => index,
                None => {
                    let file = store.open_verified(*id)?;
                    let meta = file.metadata()?;
                    if !meta.is_file() || meta.permissions().mode() & 0o222 != 0 {
                        return Err(invalid("expected immutable loose object"));
                    }
                    let index = result.objects.len();
                    let object = id.to_string();
                    let named = fs::symlink_metadata(store.object_directory().join(&object))?;
                    if (named.dev(), named.ino()) != (meta.dev(), meta.ino()) {
                        return Err(invalid("loose object identity mismatch"));
                    }
                    result.objects.push(CString::new(object).unwrap());
                    pinned.insert(*id, index);
                    index
                }
            };
            result.links.push((name, index));
        }
        Ok(result)
    }

    /// Materialize one ordinary directory tree. The returned path is suitable for
    /// applications which require a single lowerdir.
    pub fn materialize(&self, cache: &Path) -> io::Result<PathBuf> {
        let dst = cache.join(self.root.to_string());
        publish(cache, &dst, |stage| {
            for dir in &self.dirs {
                fs::create_dir(stage.join(dir))?;
            }
            let parent = File::open(stage)?;
            if self.links.len() < 1024 || self.dirs.is_empty() {
                self.link_batch(&parent, &self.links)?;
            } else {
                parallel_batches(&self.links, |_, batch| self.link_batch(&parent, batch))?;
            }
            for dir in self.dirs.iter().rev() {
                freeze(&stage.join(dir))?;
            }
            Ok(())
        })?;
        Ok(dst)
    }

    /// Materialize a native OverlayFS lowerdir stack. Each file occurs in exactly
    /// one layer. Directories appearing in several layers are ordinary mergeable
    /// directories. Layers are immutable and have no whiteouts or opaque markers.
    /// Cold construction can therefore spread a flat tree's hardlinks across
    /// independent directory inodes. The layer paths are returned in stack order.
    pub fn materialize_layers(&self, cache: &Path) -> io::Result<Vec<PathBuf>> {
        if self.links.len() < 1024 {
            return self.materialize(cache).map(|p| vec![p]);
        }
        let dst = cache.join(format!(".layers-v1-{}", self.root));
        let chunk = self.links.len().div_ceil(WORKERS);
        let count = self.links.len().div_ceil(chunk);
        publish(cache, &dst, |stage| {
            parallel_batches(&self.links, |i, batch| {
                let layer = stage.join(i.to_string());
                fs::create_dir(&layer)?;
                let mut dirs = BTreeSet::new();
                if !self.dirs.is_empty() {
                    for (name, _) in batch {
                        let path = Path::new(OsStr::from_bytes(name.as_bytes()));
                        dirs.extend(
                            path.ancestors()
                                .skip(1)
                                .take_while(|p| !p.as_os_str().is_empty()),
                        );
                    }
                }
                for dir in &dirs {
                    fs::create_dir(layer.join(dir))?;
                }
                self.link_batch(&File::open(&layer)?, batch)?;
                for dir in dirs.iter().rev() {
                    freeze(&layer.join(dir))?;
                }
                freeze(&layer)
            })
        })?;
        (0..count)
            .map(|i| {
                let layer = dst.join(i.to_string());
                if existing(&layer)? {
                    Ok(layer)
                } else {
                    Err(invalid("missing published layer"))
                }
            })
            .collect()
    }

    fn link_batch(&self, parent: &File, batch: &[(CString, usize)]) -> io::Result<()> {
        unsafe extern "C" {
            fn linkat(
                fd: i32,
                from: *const std::ffi::c_char,
                tofd: i32,
                to: *const std::ffi::c_char,
                flags: i32,
            ) -> i32;
        }
        for (name, index) in batch {
            // Both directories and the NUL-terminated paths are live for this
            // call. The store lease protects canonical objects during publication.
            let rc = unsafe {
                linkat(
                    self.object_dir.as_raw_fd(),
                    self.objects[*index].as_ptr(),
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    0,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

const WORKERS: usize = 8;
fn parallel_batches<T: Sync>(
    items: &[T],
    run: impl Fn(usize, &[T]) -> io::Result<()> + Sync,
) -> io::Result<()> {
    std::thread::scope(|s| {
        let jobs: Vec<_> = items
            .chunks(items.len().div_ceil(WORKERS))
            .enumerate()
            .map(|(i, batch)| {
                let run = &run;
                s.spawn(move || run(i, batch))
            })
            .collect();
        for job in jobs {
            job.join()
                .map_err(|_| io::Error::other("link worker panicked"))??;
        }
        Ok(())
    })
}

fn freeze(dir: &Path) -> io::Result<()> {
    fs::set_permissions(dir, Permissions::from_mode(0o555))
}

fn existing(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() && m.mode() & 0o222 == 0 => Ok(true),
        Ok(_) => Err(invalid("published lowerdir must be a read-only directory")),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn publish(
    cache: &Path,
    dst: &Path,
    build: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    if existing(dst)? {
        return Ok(());
    }
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let stage = loop {
        let path = cache.join(format!(
            ".build-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => break path,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let result = build(&stage)
        .and_then(|()| freeze(&stage))
        .and_then(|()| fs::rename(&stage, dst));
    if let Err(error) = result {
        // Thaw private directories only. Mode bits of linked store objects
        // are shared with the CAS and must never change during cleanup.
        fn discard(dir: &Path) -> io::Result<()> {
            fs::set_permissions(dir, Permissions::from_mode(0o700))?;
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    discard(&entry.path())?;
                } else {
                    fs::remove_file(entry.path())?;
                }
            }
            fs::remove_dir(dir)
        }
        discard(&stage)?;
        if !matches!(error.raw_os_error(), Some(17 | 39)) || !existing(dst)? {
            return Err(error);
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::time::Instant;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let p = std::env::temp_dir().join(format!(
                "cas-overlay-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&p).unwrap();
            fs::create_dir(p.join("cas")).unwrap();
            fs::create_dir(p.join("views")).unwrap();
            Self(p)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fn thaw(d: &Path) {
                fs::set_permissions(d, Permissions::from_mode(0o700)).unwrap();
                for f in fs::read_dir(d).unwrap() {
                    let f = f.unwrap();
                    if f.file_type().unwrap().is_dir() {
                        thaw(&f.path());
                    }
                }
            }
            thaw(&self.0);
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn rejects_bad_commit_names_and_payloads() {
        let f = Fixture::new();
        let store = Store::open(f.0.join("cas")).unwrap();
        let id = store.put(b"payload").unwrap();
        for name in ["../outside", "/absolute", "a//b", "a/.", "a\0b"] {
            let entries = BTreeMap::from([(name.as_bytes().to_vec(), id)]);
            let root = Directory::default().commit(&entries);
            assert!(VerifiedSnapshot::verify(&store, root, &entries).is_err());
        }
        let entries = BTreeMap::from([(b"safe".to_vec(), id)]);
        assert!(VerifiedSnapshot::verify(&store, id, &entries).is_err());
        let root = Directory::default().commit(&entries);
        let object = store.object_directory().join(id.to_string());
        fs::set_permissions(&object, Permissions::from_mode(0o600)).unwrap();
        fs::write(&object, b"corrupt").unwrap();
        fs::set_permissions(&object, Permissions::from_mode(0o400)).unwrap();
        assert!(VerifiedSnapshot::verify(&store, root, &entries).is_err());
    }
    #[test]
    fn writable_or_symbolic_publication_roots_are_rejected() {
        let f = Fixture::new();
        let store = Store::open(f.0.join("cas")).unwrap();
        let entries = BTreeMap::from([(b"file".to_vec(), store.put(b"bytes").unwrap())]);
        let root = Directory::default().commit(&entries);
        let view = VerifiedSnapshot::verify(&store, root, &entries).unwrap();
        let cache = f.0.join("views");
        let path = cache.join(root.to_string());
        fs::create_dir(&path).unwrap();
        assert!(view.materialize(&cache).is_err());
        fs::remove_dir(&path).unwrap();
        std::os::unix::fs::symlink(f.0.join("cas"), &path).unwrap();
        assert!(view.materialize(&cache).is_err());
        fs::remove_file(&path).unwrap();
    }
    #[test]
    fn atomic_racing_publishers_share_inodes() {
        let f = Fixture::new();
        let store = Store::open(f.0.join("cas")).unwrap();
        let id = store.put(b"payload").unwrap();
        let entries = BTreeMap::from([(b"a/b".to_vec(), id), (b"alias".to_vec(), id)]);
        let root = Directory::default().commit(&entries);
        let snapshot = VerifiedSnapshot::verify(&store, root, &entries).unwrap();
        let cache = f.0.join("views");
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    barrier.wait();
                    snapshot.materialize(&cache).unwrap();
                });
            }
        });
        let dst = snapshot.materialize(&cache).unwrap();
        assert_eq!(fs::read_dir(&cache).unwrap().count(), 1);
        let source = fs::metadata(store.object_directory().join(id.to_string())).unwrap();
        for p in [dst.join("a/b"), dst.join("alias")] {
            let m = fs::metadata(&p).unwrap();
            assert_eq!((m.dev(), m.ino()), (source.dev(), source.ino()));
            assert_eq!(fs::read(p).unwrap(), b"payload");
        }
        for p in [&dst, &dst.join("a")] {
            assert_eq!(fs::metadata(p).unwrap().mode() & 0o222, 0);
        }
    }
    #[test]
    fn measured_5000_entry_tree() {
        let f = Fixture::new();
        let store = Store::open(f.0.join("cas")).unwrap();
        let ids: Vec<_> = (0..5000u32)
            .map(|i| store.put(&i.to_le_bytes()).unwrap())
            .collect();
        for nested in [false, true] {
            let entries = (0..5000)
                .map(|n| {
                    let name = if nested {
                        format!("dir-{:03}/file-{n}", n % 64)
                    } else {
                        format!("file-{n}")
                    };
                    (name.into_bytes(), ids[n])
                })
                .collect();
            let root = Directory::default().commit(&entries);
            let t = Instant::now();
            let v = VerifiedSnapshot::verify(&store, root, &entries).unwrap();
            let verification = t.elapsed();
            let cache = f.0.join("views");
            let t = Instant::now();
            let dir = v.materialize(&cache).unwrap();
            let cold = t.elapsed();
            let t = Instant::now();
            assert_eq!(dir, v.materialize(&cache).unwrap());
            let warm = t.elapsed();
            for (name, id) in &entries {
                let source = fs::metadata(store.object_directory().join(id.to_string())).unwrap();
                let dest = fs::metadata(dir.join(OsStr::from_bytes(name))).unwrap();
                assert_eq!((source.dev(), source.ino()), (dest.dev(), dest.ino()));
            }
            let t = Instant::now();
            let layers = v.materialize_layers(&cache).unwrap();
            let layered = t.elapsed();
            assert!(layers.len() > 1);
            let mut seen = BTreeMap::new();
            fn visit(dir: &Path, base: &Path, seen: &mut BTreeMap<Vec<u8>, (u64, u64)>) {
                for e in fs::read_dir(dir).unwrap() {
                    let path = e.unwrap().path();
                    let m = fs::symlink_metadata(&path).unwrap();
                    assert_eq!(m.mode() & 0o222, 0);
                    if m.is_dir() {
                        visit(&path, base, seen);
                    } else {
                        assert!(m.is_file());
                        let key = path
                            .strip_prefix(base)
                            .unwrap()
                            .as_os_str()
                            .as_bytes()
                            .to_vec();
                        assert!(seen.insert(key, (m.dev(), m.ino())).is_none());
                    }
                }
            }
            for layer in &layers {
                assert_eq!(fs::metadata(layer).unwrap().mode() & 0o222, 0);
                visit(layer, layer, &mut seen);
            }
            assert_eq!(seen.len(), entries.len());
            for (name, id) in &entries {
                let source = fs::metadata(store.object_directory().join(id.to_string())).unwrap();
                assert_eq!(seen[name], (source.dev(), source.ino()));
            }
            assert_eq!(v.materialize_layers(&cache).unwrap(), layers);
            eprintln!(
                "5000 files, {} parent dirs: cold native lowerdir stack {layered:?}",
                if nested { 64 } else { 1 }
            );
            eprintln!("5000 files, {} parent dirs: verify {verification:?}, cold {cold:?}, published {warm:?}", if nested {64} else {1});
        }
    }
}
