//! Transactional namespace over the CASFS manager's loose store and durable epoch head.
pub mod store_layout;
use casfs_cli::gc::{self, LivePin, Root};
use casfs_core::{
    manifest::{Entry, EntryKind, Manifest},
    ObjectId, Store,
};
use casfs_merkle_sync::Files;
pub use casfs_merkle_sync::Limits as SyncLimits;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io,
    ops::Range,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

type Names = BTreeMap<Vec<u8>, ObjectId>;
fn invalid(m: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m)
}
fn manifest(names: &Names) -> io::Result<Manifest> {
    let mut nodes = BTreeMap::new();
    for (name, id) in names {
        if name.is_empty()
            || name.contains(&0)
            || name
                .split(|b| *b == b'/')
                .any(|n| n.is_empty() || n == b"." || n == b"..")
        {
            return Err(invalid("invalid file name"));
        }
        for (i, b) in name.iter().enumerate() {
            if *b == b'/' {
                let dir = name[..i].to_vec();
                if names.contains_key(&dir) {
                    return Err(invalid("file is also a directory"));
                }
                nodes.insert(dir, EntryKind::Directory { mode: 0o755 });
            }
        }
        nodes.insert(
            name.clone(),
            EntryKind::Regular {
                mode: 0o644,
                id: *id,
            },
        );
    }
    Manifest::from_entries(
        0o755,
        nodes
            .into_iter()
            .map(|(path, kind)| Entry { path, kind })
            .collect(),
    )
}
fn files_of(man: &Manifest) -> io::Result<Names> {
    let mut m = BTreeMap::new();
    for e in man.entries() {
        match e.kind {
            EntryKind::Regular { id, .. } => {
                m.insert(e.path.clone(), id);
            }
            EntryKind::Directory { .. } => {}
            _ => return Err(invalid("unsupported runtime entry")),
        }
    }
    Ok(m)
}
fn pin_id(s: &casfs_epoch_gc::Snapshot) -> io::Result<Option<ObjectId>> {
    let mut ids = s.ids();
    let Some(id) = ids.next() else {
        return Ok(None);
    };
    if ids.next().is_some() {
        return Err(invalid("ambiguous epoch head"));
    }
    let bytes = s.get(id)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid("invalid manifest pointer"))?;
    text.parse()
        .map(Some)
        .map_err(|_| invalid("invalid manifest pointer"))
}
pub struct CasFsRuntime {
    manager: PathBuf,
    objects: Arc<Store>,
    epochs: casfs_epoch_gc::Store,
    head: ObjectId,
    names: Names,
    _writer: File,
}
pub struct Snapshot {
    pub manifest_id: ObjectId,
    pub directory_id: ObjectId,
    objects: Arc<Store>,
    names: Names,
    lookup: casfs_vfs_dcache::Handle,
    _pin: LivePin,
}
impl Snapshot {
    pub fn read(&self, name: &[u8]) -> io::Result<Vec<u8>> {
        let n = self
            .lookup
            .resolve(name)
            .map_err(|e| io::Error::from_raw_os_error(e.errno()))?;
        self.objects
            .get(n.file_id().ok_or_else(|| invalid("not a regular file"))?)
    }
    pub fn materialize(&self, cache: &Path) -> io::Result<PathBuf> {
        // Overlay lowerdirs hardlink canonical object files. The private GC requires
        // its own object names to have a single link, so materialized trees use a
        // separately verified cache store and remain usable after namespace reclamation.
        let cached = cache.join(".view-objects");
        fs::create_dir_all(&cached)?;
        if !fs::symlink_metadata(&cached)?.is_dir() {
            return Err(invalid("invalid view cache"));
        }
        let backing = Store::open(cached)?;
        for id in self.names.values() {
            let input = self.objects.open_verified(*id)?;
            if backing.put_reader(input)? != *id {
                return Err(invalid("view object mismatch"));
            }
        }
        casfs_overlay_view::VerifiedSnapshot::verify(&backing, self.directory_id, &self.names)?
            .materialize(cache)
    }
    pub fn files(&self) -> io::Result<Files> {
        self.names
            .keys()
            .map(|p| Ok((p.clone(), self.read(p)?)))
            .collect()
    }
}
impl CasFsRuntime {
    pub fn mount(root: &Path) -> io::Result<Self> {
        Self::open_namespace(root, true)
    }
    /// Open a published namespace without creating an empty source on a typo.
    pub fn open_existing(root: &Path) -> io::Result<Self> {
        Self::open_namespace(root, false)
    }
    fn open_namespace(root: &Path, create: bool) -> io::Result<Self> {
        if create {
            fs::create_dir_all(root)?;
        }
        let writer = OpenOptions::new()
            .create(create)
            .truncate(false)
            .read(true)
            .write(true)
            .custom_flags(0x20000)
            .open(root.join("runtime.lock"))?;
        writer
            .try_lock()
            .map_err(|e| io::Error::other(e.to_string()))?;
        let manager = root.join("store");
        let epoch_dir = manager.join(gc::runtime::EPOCHS);
        let legacy_dir = root.join("epochs");
        let existing = if fs::symlink_metadata(&legacy_dir).is_ok() {
            &legacy_dir
        } else {
            &epoch_dir
        };
        if !existing.join("CURRENT").try_exists()? {
            if !create {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no published runtime epoch",
                ));
            }
            if existing.try_exists()? && fs::read_dir(existing)?.next().transpose()?.is_some() {
                return Err(invalid("nonempty epoch directory is missing CURRENT"));
            }
        }
        let objects = Arc::new(store_layout::open(&manager)?);
        let _mutation = objects.mutation_lease()?;
        gc::runtime::install(&manager, &objects)?;
        match fs::symlink_metadata(&legacy_dir) {
            Ok(meta) => {
                if !meta.is_dir() || epoch_dir.try_exists()? {
                    return Err(invalid("ambiguous legacy epoch directory"));
                }
                fs::set_permissions(&legacy_dir, fs::Permissions::from_mode(0o700))?;
                fs::rename(&legacy_dir, &epoch_dir)?;
                File::open(root)?.sync_all()?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        match fs::DirBuilder::new().mode(0o700).create(&epoch_dir) {
            Ok(()) => {}
            Err(e)
                if e.kind() == io::ErrorKind::AlreadyExists
                    && fs::symlink_metadata(&epoch_dir)?.is_dir() => {}
            Err(e) => return Err(e),
        }
        File::open(&manager)?.sync_all()?;
        let epochs = casfs_epoch_gc::Store::open(epoch_dir)?;
        let s = epochs.snapshot();
        let head = match pin_id(&s)? {
            Some(id) => id,
            None => {
                let id = manifest(&Names::new())?.store(&objects)?;
                epochs.commit(&[], &[id.to_string().as_bytes()])?;
                id
            }
        };
        let names = files_of(&Manifest::load(&objects, head)?)?;
        Ok(Self {
            manager,
            objects,
            epochs,
            head,
            names,
            _writer: writer,
        })
    }
    fn publish(&mut self, names: Names) -> io::Result<ObjectId> {
        let id = manifest(&names)?.store(&self.objects)?;
        if id == self.head {
            return Ok(id);
        }
        let old: Vec<_> = self.epochs.snapshot().ids().collect();
        self.epochs.commit(&old, &[id.to_string().as_bytes()])?;
        self.head = id;
        self.names = names;
        Ok(id)
    }
    pub fn write(&mut self, name: &[u8], data: &[u8]) -> io::Result<ObjectId> {
        let _mutation = self.objects.mutation_lease()?;
        let mut next = self.names.clone();
        let id = self.objects.put(data)?;
        next.insert(name.to_vec(), id);
        self.publish(next)
    }
    pub fn remove(&mut self, name: &[u8]) -> io::Result<ObjectId> {
        let _mutation = self.objects.mutation_lease()?;
        let mut next = self.names.clone();
        if next.remove(name).is_none() {
            return Err(io::ErrorKind::NotFound.into());
        }
        self.publish(next)
    }
    pub fn snapshot(&self) -> io::Result<Snapshot> {
        let m = Manifest::load(&self.objects, self.head)?;
        let mut builder = casfs_vfs_dcache::Builder::default();
        for e in m.entries() {
            let r = match e.kind {
                EntryKind::Directory { .. } => builder.directory(&e.path),
                EntryKind::Regular { id, .. } => builder.file(&e.path, id),
                _ => return Err(invalid("unsupported directory entry")),
            };
            r.map_err(|e| io::Error::from_raw_os_error(e.errno()))?;
        }
        let directory_id = casfs_prolly::Directory::default().commit(&self.names);
        Ok(Snapshot {
            manifest_id: self.head,
            directory_id,
            objects: Arc::clone(&self.objects),
            names: self.names.clone(),
            lookup: builder.finish(256),
            _pin: LivePin::new(&self.manager, &self.objects, Root::Manifest(self.head))?,
        })
    }
    /// Blocks until the foreground kernel mount exits. Snapshot/materialize supports
    /// unprivileged lower-directory consumers without opening a FUSE device.
    pub fn prepare_kernel_mount(&self, upper: &Path, source: &str) -> io::Result<KernelMount> {
        if !casfs_fuse::is_mount_source(source.as_bytes()) {
            return Err(invalid("invalid FUSE source"));
        }
        let m = Manifest::load(&self.objects, self.head)?;
        let pin = LivePin::new(&self.manager, &self.objects, Root::Manifest(self.head))?;
        let overlay = casfs_cli::overlay::Overlay::new(
            Store::open(self.objects.object_directory())?,
            &m,
            upper,
        )?;
        Ok(KernelMount {
            source: source.into(),
            overlay: Arc::new(Mutex::new(overlay)),
            _pin: pin,
        })
    }
    pub fn sync(
        &mut self,
        source: &Snapshot,
        limits: casfs_merkle_sync::Limits,
    ) -> io::Result<casfs_merkle_sync::Stats> {
        let _mutation = self.objects.mutation_lease()?;
        let mut sender = casfs_merkle_sync::Store::default();
        let head = sender.commit(&source.files()?)?;
        let mut receiver = casfs_merkle_sync::Store::default();
        receiver.commit(&self.snapshot()?.files()?)?;
        let stats = receiver.pull(&mut &sender, head, limits)?;
        let mut names = BTreeMap::new();
        for (k, v) in receiver.files()? {
            names.insert(k, self.objects.put(&v)?);
        }
        if casfs_prolly::Directory::default().commit(&names) != source.directory_id {
            return Err(invalid("peer root mismatch"));
        }
        self.publish(names)?;
        Ok(stats)
    }
    pub fn collect(&self) -> io::Result<gc::Report> {
        let s = {
            let _mutation = self.objects.mutation_lease()?;
            self.epochs.compact()?
        };
        if pin_id(&s)? != Some(self.head) {
            return Err(invalid("compaction changed head"));
        }
        gc::collect(
            &self.manager,
            &[Root::Manifest(self.head)],
            true,
            gc::Limits::default(),
        )
    }
    pub fn verify_store(&self) -> io::Result<()> {
        if !casfs_cli::fsck(self.objects.object_directory(), None)?.is_clean() {
            return Err(invalid("store integrity check failed"));
        }
        Ok(())
    }
    pub fn certify_recovery(&self) -> io::Result<(usize, std::time::Duration)> {
        self.verify_store()?;
        Ok((
            casfs_e2e_seal::four_shard_bitrot()?,
            casfs_e2e_seal::rollback_10k()?,
        ))
    }
}

pub struct KernelMount {
    source: String,
    overlay: Arc<Mutex<casfs_cli::overlay::Overlay>>,
    _pin: LivePin,
}
impl KernelMount {
    pub fn serve(
        self,
        mountpoint: &Path,
        ready: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        casfs_fuse::mount_with_ready_named(self.overlay, mountpoint, &self.source, ready)
    }
}

pub struct Archive {
    pub directory_id: ObjectId,
    pub files: BTreeMap<Vec<u8>, Vec<ObjectId>>,
    pub parts: Vec<casfs_b2_stream::Id>,
    pub transport: casfs_b2_stream::PackRef,
    pub parity: casfs_rs_healer::Manifest,
    pub shards: casfs_rs_healer::Shards,
}
struct PackedBytes<'a>(&'a [u8]);
impl casfs_b2_stream::RangeSource for PackedBytes<'_> {
    fn get(&mut self, r: &casfs_b2_stream::PackRef, range: Range<u64>) -> io::Result<Vec<u8>> {
        if r.total != self.0.len() as u64 {
            return Err(invalid("remote extent mismatch"));
        }
        let start = usize::try_from(range.start).map_err(|_| invalid("offset overflow"))?;
        let end = usize::try_from(range.end).map_err(|_| invalid("offset overflow"))?;
        self.0
            .get(start..end)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| invalid("remote extent out of range"))
    }
}
impl Snapshot {
    pub fn archive(&self) -> io::Result<Archive> {
        let mut delta = casfs_delta_pack::Pack::default();
        let mut files = BTreeMap::new();
        for (path, bytes) in self.files()? {
            let ids = casfs_prolly::chunks(&bytes)
                .map(|chunk| delta.insert(chunk))
                .collect::<io::Result<Vec<_>>>()?;
            files.insert(path, ids);
        }
        let encoded = delta.encode();
        let parts = encoded
            .chunks(1 << 20)
            .map(casfs_b2_stream::content_id)
            .collect();
        let packed = casfs_b2_stream::Pack::build(encoded.chunks(1 << 20))?;
        let (parity, shards) = casfs_rs_healer::encode(packed.bytes());
        Ok(Archive {
            directory_id: self.directory_id,
            files,
            parts,
            transport: packed.descriptor(),
            parity,
            shards,
        })
    }
}
impl CasFsRuntime {
    /// Restore only after Reed-Solomon recovery, range-index authentication,
    /// delta reconstruction and comparison to the caller's pinned directory ID.
    pub fn heal(
        &mut self,
        archive: &mut Archive,
        expected: ObjectId,
    ) -> io::Result<casfs_rs_healer::Report> {
        let _mutation = self.objects.mutation_lease()?;
        if archive.directory_id != expected {
            return Err(invalid("unexpected directory"));
        }
        let (bytes, report) = casfs_rs_healer::read(&archive.parity, &mut archive.shards)
            .map_err(|_| invalid("unrecoverable parity stripe"))?;
        if casfs_b2_stream::content_id(&bytes) != archive.transport.object {
            return Err(invalid("transport pack identity mismatch"));
        }
        let mut source = PackedBytes(&bytes);
        let ix = casfs_b2_stream::Index::open(&mut source, archive.transport, 1)?;
        let mut encoded = Vec::new();
        for part in &archive.parts {
            encoded.extend(ix.get(&mut source, *part, 1)?);
        }
        let pack = casfs_delta_pack::Pack::open(&encoded)?;
        let mut names = BTreeMap::new();
        for (path, ids) in &archive.files {
            let mut contents = Vec::new();
            for id in ids {
                contents.extend(pack.read(*id)?);
            }
            names.insert(path.clone(), self.objects.put(&contents)?);
        }
        if casfs_prolly::Directory::default().commit(&names) != expected {
            return Err(invalid("restored directory identity mismatch"));
        }
        self.publish(names)?;
        Ok(report)
    }
}
